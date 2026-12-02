"""Input-hardening regression tests (the part of PR #40 that changes nothing for
valid input; the fail-closed serve defaults and signed HiTL approvals come later).

Covers:
2. Malformed envelopes on /v1/invoke return signed 403 denies instead of 500s
   (non-dict envelope_signature, bad base64, bool/Inf timestamp_ms, null payload,
   non-numeric confidence, non-dict delegation_chain item, revocation resolver error).
3. Bounded `_GLOBAL_REPORT.properties` prevents unbounded memory growth.
4. `RRFResolverFromEnv` strict `kid` validation, bounded cache, optional TTL.
6. FastAPI app version tracks `robot_md_gateway.__version__` (not hardcoded 0.4.0a1).
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from robot_md_gateway import __version__
from robot_md_gateway.attestation import SigningIdentity
from robot_md_gateway.auth import (
    RRFResolverFromEnv,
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
        HiTLPolicy(),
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


# --- 4. RRFResolverFromEnv kid validation, cache bounds, optional TTL --------


@pytest.mark.parametrize("bad_kid", ["", "../admin", "a/b", "kid?x=1", "kid#frag", "bad kid", 123])
def test_invalid_kids_rejected_without_network(bad_kid):
    assert is_valid_kid(bad_kid) is False
    resolver = RRFResolverFromEnv("https://example.test")
    with patch("urllib.request.urlopen") as mocked:
        assert resolver.resolve_public_key_pem(bad_kid) is None  # type: ignore[arg-type]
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


def test_resolver_cache_never_expires_by_default():
    """Default keeps a key for the process's lifetime (no TTL), as before: a robot
    that loses its RRF link keeps verifying kids it has already resolved."""
    now = [0.0]
    resolver = RRFResolverFromEnv("https://example.test", clock=lambda: now[0])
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
        now[0] = 10 * 365 * 86400.0
        assert resolver.resolve_public_key_pem("bob-2026") is not None
    assert calls[0] == 1


def test_resolver_cache_is_bounded():
    resolver = RRFResolverFromEnv("https://example.test", max_entries=2)

    class _Resp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def read(self):
            return json.dumps({"public_key_pem": "PEM"}).encode()

    with patch("urllib.request.urlopen", return_value=_Resp()):
        for kid in ("k1", "k2", "k3"):
            assert resolver.resolve_public_key_pem(kid) == b"PEM"
    assert list(resolver._cache) == ["k2", "k3"]


def test_report_counts_dropped_records():
    report = cert_report._GLOBAL_REPORT
    old = report.max_records
    report.max_records = 3
    try:
        for i in range(5):
            cert_report.record_property_pass(property_id="GW-002", evidence={"i": i})
        out = cert_report.serialize(repo="r", sha="s")
        assert out["dropped_records"] == 2
        assert [p["evidence"]["i"] for p in out["properties"]] == [2, 3, 4]
    finally:
        report.max_records = old
    cert_report.reset()
    assert "dropped_records" not in cert_report.serialize(repo="r", sha="s")


# --- 6. FastAPI app version tracks __version__ ------------------------------


def test_app_version_matches_package_version():
    _, app = _hardened_client(require_envelope_signature=False)
    assert app.version == __version__
    assert app.version != "0.4.0a1"
