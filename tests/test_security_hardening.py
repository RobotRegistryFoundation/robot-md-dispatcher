"""Security & stability hardening regression tests.

Covers:
1. Unsigned HiTL delegation_chain rejected by default (fail-closed) and signed
   Ed25519 delegation entries verified + bound to msg_id + expiry.
2. Malformed envelopes on /v1/invoke return signed 403 denies instead of 500s
   (non-dict envelope_signature, bad base64, bool/Inf timestamp_ms, null payload,
   non-numeric confidence, non-dict delegation_chain item, revocation resolver error).
3. Bounded `_GLOBAL_REPORT.properties` prevents unbounded memory growth.
4. `RRFResolverFromEnv` strict `kid` validation + TTL expiry, and
   `RRFRevocationResolverFromEnv` HTTP 200 / 410 / error handling.
5. `serve` hardened fail-closed defaults vs `--insecure-dev` + wiring of
   `revocation_resolver` and `confidence_policy`.
6. FastAPI app version tracks `robot_md_gateway.__version__` (not hardcoded 0.4.0a1).
"""

from __future__ import annotations

import base64
import json
import sys
import urllib.error
from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from robot_md_gateway import __main__ as gw_main
from robot_md_gateway import __version__
from robot_md_gateway.attestation import SigningIdentity
from robot_md_gateway.auth import (
    RRFResolverFromEnv,
    RRFRevocationResolverFromEnv,
    is_valid_kid,
)
from robot_md_gateway.cert import report as cert_report
from robot_md_gateway.cert.envelope import (
    FreshnessPolicy,
    check_freshness,
    sign_envelope,
    verify_envelope,
)
from robot_md_gateway.cert.gates import (
    ConfidencePolicy,
    HiTLPolicy,
    check_confidence,
    check_hitl,
    sign_hitl_approval,
)
from robot_md_gateway.cert.policy import ToolAllowlist
from robot_md_gateway.receiver import make_app

FIXTURES = Path(__file__).parent / "fixtures" / "manifests"


@pytest.fixture(autouse=True)
def _reset_report():
    cert_report.reset()
    yield
    cert_report.reset()


def _keypair():
    priv = Ed25519PrivateKey.generate()
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv, pub_pem


def _hardened_client(
    *,
    env_pub: bytes | None = None,
    approver_pub: bytes | None = None,
    revocation_resolver=None,
    confidence_policy=None,
    hitl_policy=None,
    require_envelope_signature: bool = True,
):
    manifest_kid = (FIXTURES / "signing-key.kid").read_text().strip()
    manifest_pub = (FIXTURES / "signing-key.pub").read_bytes()
    att_priv, _ = _keypair()

    class _Resolver:
        def resolve_public_key_pem(self, kid: str):
            if kid == manifest_kid:
                return manifest_pub
            if kid == "env-kid" and env_pub is not None:
                return env_pub
            if kid == "approver-kid" and approver_pub is not None:
                return approver_pub
            return None

    app = make_app(
        resolver=_Resolver(),
        tool_allowlist=ToolAllowlist(allowed_tools=("mcp__robot__execute_capability",)),
        bearer_tiers={"tok-actuate": "actuate"},
        require_envelope_signature=require_envelope_signature,
        revocation_resolver=revocation_resolver,
        confidence_policy=confidence_policy,
        hitl_policy=hitl_policy,
        signing_identity=SigningIdentity(priv=att_priv, kid="gw-attest", ran=None),
    )
    return TestClient(app), app


# --- 1. Cryptographic HiTL delegation verification --------------------------


def test_hitl_rejects_unsigned_and_accepts_signed_bound_approval():
    env_priv, env_pub = _keypair()
    app_priv, app_pub = _keypair()
    client, _ = _hardened_client(
        env_pub=env_pub,
        approver_pub=app_pub,
        hitl_policy=HiTLPolicy(),
    )

    # Unsigned self-forged delegation_chain must be rejected (signed 403).
    forged = sign_envelope(
        env_priv,
        {
            "msg_id": "m-forged",
            "type": "INVOKE",
            "ruri": "rcan://RRN-000000000011/arm",
            "scope": "MANIPULATE",
            "tool_name": "mcp__robot__execute_capability",
            "tool_args": {},
            "manifest_path": str(FIXTURES / "signed-good.md"),
            "delegation_chain": [{"scope": "MANIPULATE", "human_subject": "self"}],
        },
        "env-kid",
    )
    r = client.post("/v1/invoke", headers={"Authorization": "Bearer tok-actuate"}, json=forged)
    assert r.status_code == 403
    assert r.json()["detail"]["deny"] == "hitl_required"
    assert r.json()["detail"]["attestation"] == "attested"

    # Approval bound to a different msg_id must be rejected.
    wrong_msg_approval = sign_hitl_approval(
        app_priv,
        msg_id="m-other",
        scope="MANIPULATE",
        human_subject="craig@example.com",
        kid="approver-kid",
    )
    replayed = sign_envelope(
        env_priv,
        {
            "msg_id": "m-valid-1",
            "type": "INVOKE",
            "ruri": "rcan://RRN-000000000011/arm",
            "scope": "MANIPULATE",
            "tool_name": "mcp__robot__execute_capability",
            "tool_args": {},
            "manifest_path": str(FIXTURES / "signed-good.md"),
            "delegation_chain": [wrong_msg_approval],
        },
        "env-kid",
    )
    r2 = client.post("/v1/invoke", headers={"Authorization": "Bearer tok-actuate"}, json=replayed)
    assert r2.status_code == 403
    assert "msg_id" in r2.json()["detail"]["reason"]

    # Properly signed approval bound to this msg_id succeeds.
    good_approval = sign_hitl_approval(
        app_priv,
        msg_id="m-valid-2",
        scope="MANIPULATE",
        human_subject="craig@example.com",
        kid="approver-kid",
    )
    good = sign_envelope(
        env_priv,
        {
            "msg_id": "m-valid-2",
            "type": "INVOKE",
            "ruri": "rcan://RRN-000000000011/arm",
            "scope": "MANIPULATE",
            "tool_name": "mcp__robot__execute_capability",
            "tool_args": {},
            "manifest_path": str(FIXTURES / "signed-good.md"),
            "delegation_chain": [good_approval],
        },
        "env-kid",
    )
    r3 = client.post("/v1/invoke", headers={"Authorization": "Bearer tok-actuate"}, json=good)
    assert r3.status_code == 200, r3.text


def test_hitl_rejects_expired_and_tampered_signed_approval():
    app_priv, app_pub = _keypair()

    class _Res:
        def resolve_public_key_pem(self, kid: str):
            return app_pub if kid == "approver-kid" else None

    expired = sign_hitl_approval(
        app_priv,
        msg_id="m-exp",
        scope="MANIPULATE",
        human_subject="craig@example.com",
        kid="approver-kid",
        expires_at=100,
    )
    ok, reason = check_hitl(
        {"msg_id": "m-exp", "scope": "MANIPULATE", "delegation_chain": [expired]},
        HiTLPolicy(),
        resolver=_Res(),
        now_s=200.0,
    )
    assert ok is False
    assert "expired" in reason

    tampered = dict(expired)
    tampered["human_subject"] = "mallory@example.com"
    ok2, reason2 = check_hitl(
        {"msg_id": "m-exp", "scope": "MANIPULATE", "delegation_chain": [tampered]},
        HiTLPolicy(),
        resolver=_Res(),
        now_s=50.0,
    )
    assert ok2 is False
    assert "signature did not verify" in reason2


# --- 2. Malformed envelope handling (signed 403, never unhandled 500) -------


@pytest.mark.parametrize(
    "bad_sig",
    [
        "not-a-dict",
        123,
        {"kid": "env-kid"},
        {"kid": "env-kid", "sig": "!!!not-base64!!!"},
        {"kid": "env-kid", "sig": 42},
        {"kid": None, "sig": base64.b64encode(b"x" * 64).decode()},
    ],
)
def test_malformed_envelope_signature_returns_signed_403(bad_sig):
    _, env_pub = _keypair()
    client, _ = _hardened_client(env_pub=env_pub, require_envelope_signature=True)
    body = {
        "msg_id": "m-bad-sig",
        "type": "INVOKE",
        "ruri": "rcan://RRN-000000000011/arm",
        "scope": "OBSERVE",
        "tool_name": "mcp__robot__execute_capability",
        "manifest_path": str(FIXTURES / "signed-good.md"),
        "envelope_signature": bad_sig,
    }
    r = client.post("/v1/invoke", headers={"Authorization": "Bearer tok-actuate"}, json=body)
    assert r.status_code == 403
    assert r.json()["detail"]["deny"] == "envelope_signature"
    assert r.json()["detail"]["attestation"] == "attested"


def test_malformed_freshness_confidence_and_hitl_never_raise():
    ok, _ = check_freshness({"msg_id": "1", "timestamp_ms": True}, FreshnessPolicy())
    assert ok is False
    ok, _ = check_freshness({"msg_id": "2", "timestamp_ms": float("inf")}, FreshnessPolicy())
    assert ok is False

    ok, _ = check_confidence({"msg_id": "3", "scope": "MANIPULATE", "payload": None},
                             ConfidencePolicy())
    assert ok is False
    ok, _ = check_confidence(
        {"msg_id": "4", "scope": "MANIPULATE", "payload": {"inference_confidence": "0.99"}},
        ConfidencePolicy(),
    )
    assert ok is False
    ok, _ = check_confidence(
        {"msg_id": "5", "scope": "MANIPULATE", "payload": {"inference_confidence": float("nan")}},
        ConfidencePolicy(),
    )
    assert ok is False

    ok, _ = check_hitl(
        {"msg_id": "6", "scope": "MANIPULATE", "delegation_chain": ["not-a-dict"]},
        HiTLPolicy(allow_unsigned_delegation=True),
    )
    assert ok is False


def test_revocation_resolver_error_returns_signed_403():
    env_priv, env_pub = _keypair()

    class _ExplodingRevoker:
        def is_revoked(self, kid: str):
            raise RuntimeError("registry down")

    client, _ = _hardened_client(
        env_pub=env_pub,
        revocation_resolver=_ExplodingRevoker(),
        require_envelope_signature=True,
    )
    body = sign_envelope(
        env_priv,
        {
            "msg_id": "m-rev-err",
            "type": "INVOKE",
            "ruri": "rcan://RRN-000000000011/arm",
            "scope": "OBSERVE",
            "tool_name": "mcp__robot__execute_capability",
            "tool_args": {},
            "manifest_path": str(FIXTURES / "signed-good.md"),
        },
        "env-kid",
    )
    r = client.post("/v1/invoke", headers={"Authorization": "Bearer tok-actuate"}, json=body)
    assert r.status_code == 403
    assert r.json()["detail"]["deny"] == "revoked_key"
    assert r.json()["detail"]["attestation"] == "attested"


def test_verify_envelope_rejects_non_dict_input():
    res = verify_envelope("not-a-dict", resolver=RRFResolverFromEnv("https://example.test"))  # type: ignore[arg-type]
    assert res.accepted is False


# --- 3. Bounded _GLOBAL_REPORT ----------------------------------------------


def test_global_report_is_bounded():
    assert cert_report._GLOBAL_REPORT.max_records == cert_report.DEFAULT_MAX_REPORT_RECORDS
    # Verify eviction caps memory rather than growing forever while keeping list semantics.
    assert cert_report._GLOBAL_REPORT.properties == []
    for i in range(cert_report.DEFAULT_MAX_REPORT_RECORDS + 50):
        cert_report.record_property_pass(property_id="GW-002", evidence={"i": i})
    assert len(cert_report._GLOBAL_REPORT.properties) == cert_report.DEFAULT_MAX_REPORT_RECORDS
    assert cert_report._GLOBAL_REPORT.properties[-1].evidence["i"] == (
        cert_report.DEFAULT_MAX_REPORT_RECORDS + 49
    )


# --- 4. RRFResolverFromEnv kid validation + TTL & RRFRevocationResolver -----


@pytest.mark.parametrize("bad_kid", ["", "../admin", "a/b", "kid?x=1", "kid#frag", "bad kid", 123])
def test_invalid_kids_rejected_without_network(bad_kid):
    assert is_valid_kid(bad_kid) is False
    resolver = RRFResolverFromEnv("https://example.test")
    revoker = RRFRevocationResolverFromEnv("https://example.test")
    with patch("urllib.request.urlopen") as mocked:
        assert resolver.resolve_public_key_pem(bad_kid) is None  # type: ignore[arg-type]
        assert revoker.is_revoked(bad_kid) is None  # type: ignore[arg-type]
        mocked.assert_not_called()


def test_resolver_cache_expires_after_ttl():
    now = [100.0]
    resolver = RRFResolverFromEnv("https://example.test", ttl_s=60.0, clock=lambda: now[0])
    calls = [0]

    class _Resp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def read(self):
            return json.dumps({"public_key_pem": "-----BEGIN PUBLIC KEY-----\nA\n"}).encode()

    def _fake_urlopen(req, timeout=None):
        calls[0] += 1
        return _Resp()

    with patch("urllib.request.urlopen", side_effect=_fake_urlopen):
        assert resolver.resolve_public_key_pem("bob-2026") is not None
        assert calls[0] == 1
        now[0] = 150.0
        assert resolver.resolve_public_key_pem("bob-2026") is not None
        assert calls[0] == 1  # cache hit within TTL
        now[0] = 161.0
        assert resolver.resolve_public_key_pem("bob-2026") is not None
        assert calls[0] == 2  # refetched after TTL expiry


def test_revocation_resolver_handles_active_revoked_410_and_error():
    revoker = RRFRevocationResolverFromEnv("https://example.test")

    class _Resp:
        def __init__(self, body: dict):
            self.status = 200
            self._body = body

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def read(self):
            return json.dumps(self._body).encode()

    with patch("urllib.request.urlopen", return_value=_Resp({"status": "active", "revoked": False})):
        assert revoker.is_revoked("k1") is False
    with patch("urllib.request.urlopen", return_value=_Resp({"status": "revoked"})):
        assert revoker.is_revoked("k2") is True
    with patch(
        "urllib.request.urlopen",
        side_effect=urllib.error.HTTPError("https://example.test/v2/keys/k3", 410, "Gone", {}, None),
    ):
        assert revoker.is_revoked("k3") is True
    with patch("urllib.request.urlopen", side_effect=OSError("timeout")):
        assert revoker.is_revoked("k4") is None


# --- 5. Hardened `serve` defaults + `--insecure-dev` + RC-003/RR-001 wiring -


def test_serve_defaults_fail_closed_and_wires_revocation(monkeypatch):
    for var in (
        "ROBOT_MD_REQUIRE_ENVELOPE_SIGNATURE",
        "ROBOT_MD_HITL_FROM_MANIFEST",
        "ROBOT_MD_REQUIRE_RRN_BINDING",
        "ROBOT_MD_CHECK_REVOCATION",
        "ROBOT_MD_ENFORCE_CONFIDENCE",
        "STATE_DIRECTORY",
    ):
        monkeypatch.delenv(var, raising=False)

    captured: dict = {}

    def _fake_make_app(**kwargs):
        captured.update(kwargs)
        return object()

    with (
        patch("robot_md_gateway.receiver.make_app", side_effect=_fake_make_app),
        patch("uvicorn.run"),
        patch.object(sys, "argv", ["robot-md-gateway", "serve"]),
    ):
        gw_main.main()

    from robot_md_gateway.auth import RRFRevocationResolverFromEnv as _RevCls

    assert captured["require_envelope_signature"] is True
    assert captured["hitl_from_manifest"] is True
    assert captured["require_rrn_binding"] is True
    assert isinstance(captured["revocation_resolver"], _RevCls)
    assert captured["confidence_policy"] is None


def test_serve_insecure_dev_and_confidence_env(monkeypatch):
    for var in (
        "ROBOT_MD_REQUIRE_ENVELOPE_SIGNATURE",
        "ROBOT_MD_HITL_FROM_MANIFEST",
        "ROBOT_MD_REQUIRE_RRN_BINDING",
        "ROBOT_MD_CHECK_REVOCATION",
        "STATE_DIRECTORY",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("ROBOT_MD_ENFORCE_CONFIDENCE", "1")
    monkeypatch.setenv("ROBOT_MD_CONFIDENCE_THRESHOLDS", "MANIPULATE:0.92,READ:0.4")

    captured: dict = {}

    def _fake_make_app(**kwargs):
        captured.update(kwargs)
        return object()

    with (
        patch("robot_md_gateway.receiver.make_app", side_effect=_fake_make_app),
        patch("uvicorn.run"),
        patch.object(sys, "argv", ["robot-md-gateway", "serve", "--insecure-dev"]),
    ):
        gw_main.main()

    from robot_md_gateway.cert.gates import ConfidencePolicy as _ConfCls

    assert captured["require_envelope_signature"] is False
    assert captured["hitl_from_manifest"] is False
    assert captured["require_rrn_binding"] is False
    assert captured["revocation_resolver"] is None
    assert isinstance(captured["confidence_policy"], _ConfCls)
    assert captured["confidence_policy"].thresholds["MANIPULATE"] == pytest.approx(0.92)
    assert captured["confidence_policy"].thresholds["READ"] == pytest.approx(0.4)


# --- 6. FastAPI app version tracks __version__ ------------------------------


def test_app_version_matches_package_version():
    _, app = _hardened_client(require_envelope_signature=False)
    assert app.version == __version__
    assert app.version != "0.4.0a1"
