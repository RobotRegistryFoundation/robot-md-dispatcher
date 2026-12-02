"""RC-004 — a signed RCAN AUTHORIZE (§16.4) approves exactly one gated INVOKE."""

from __future__ import annotations

import base64
import hashlib
import time
import uuid
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from rcan.crypto import generate_ml_dsa_keypair
from rcan.message_signing import sign_message_v1

from robot_md_gateway.actuator import NoOpActuator
from robot_md_gateway.cert.audit import AuditChain
from robot_md_gateway.cert.authorize import (
    Approver,
    approvers_from_manifest,
    invoke_thought_id,
    verify_authorize,
)
from robot_md_gateway.cert.gates import HiTLPolicy, check_hitl
from robot_md_gateway.cert.policy import ToolAllowlist
from robot_md_gateway.manifest_provenance import MANIFEST_SIG_CONTEXT
from robot_md_gateway.receiver import make_app


class _Signer:
    """An approver's hybrid key pair (what `robot-md approver init` makes)."""

    def __init__(self, principal_id: str = "craig") -> None:
        self.principal_id = principal_id
        self.pq = generate_ml_dsa_keypair()
        ed = Ed25519PrivateKey.generate()
        self.ed_secret = ed.private_bytes(serialization.Encoding.Raw,
                                          serialization.PrivateFormat.Raw,
                                          serialization.NoEncryption())
        self.ed_public = ed.public_key().public_bytes(serialization.Encoding.Raw,
                                                      serialization.PublicFormat.Raw)

    @property
    def approver(self) -> Approver:
        return Approver(self.principal_id, self.ed_public,
                        hashlib.sha256(self.pq.public_key_bytes).hexdigest())

    def manifest_entry(self) -> str:
        return (f"    - principal_id: {self.principal_id}\n"
                f"      ed25519_pub: {base64.b64encode(self.ed_public).decode()}\n"
                f"      pq_pub_sha256: {self.approver.pq_pub_sha256}\n")

    def authorize(self, envelope: dict, **overrides) -> dict:
        msg = {
            "message_type": 45,
            "ruri": envelope["ruri"],
            "thought_id": invoke_thought_id(envelope),
            "principal_id": self.principal_id,
            "decision": "APPROVE",
            "timestamp_ms": int(time.time() * 1000),
            "message_id": str(uuid.uuid4()),
        }
        msg.update(overrides)
        return sign_message_v1(msg, self.pq, ed25519_secret=self.ed_secret,
                               ed25519_public=self.ed_public, include_public_key=True)


SIGNER = _Signer()
GATED = HiTLPolicy(required_for_scopes=frozenset({"MANIPULATE"}))


def _envelope(**kw) -> dict:
    env = {"msg_id": str(uuid.uuid4()), "type": "rcan/v1/invoke",
           "ruri": "rcan://RRN-000000000011/arm", "scope": "MANIPULATE",
           "tool_name": "arm.home", "tool_args": {"speed": 0.2}}
    env.update(kw)
    return env


def _check(env, **kw):
    kw.setdefault("approvers", (SIGNER.approver,))
    return check_hitl(env, GATED, **kw)


# --- unit --------------------------------------------------------------------


def test_a_signed_authorize_from_a_declared_approver_passes():
    env = _envelope()
    env["authorization"] = SIGNER.authorize(env)
    ok, reason = _check(env, require_authorize=True)
    assert ok, reason


def test_it_names_one_command_only():
    env = _envelope()
    auth = SIGNER.authorize(env)
    for change in ({"tool_args": {"speed": 1.0}}, {"tool_name": "arm.reach"},
                   {"ruri": "rcan://RRN-000000000012/arm"}, {"msg_id": "other"},
                   {"scope": "NAVIGATE"}):
        other = {**env, **change, "authorization": auth}
        ok, reason = check_hitl(other, HiTLPolicy(required_for_scopes=frozenset(
            {"MANIPULATE", "NAVIGATE"})), approvers=(SIGNER.approver,))
        assert not ok, change
        assert "AUTHORIZE" in reason


def test_reject_tampering_and_strangers_are_denied():
    env = _envelope()
    assert "REJECT" in _check({**env, "authorization": SIGNER.authorize(env, decision="REJECT")})[1]
    tampered = SIGNER.authorize(env)
    tampered["principal_id"] = "mallory"
    assert not _check({**env, "authorization": tampered})[0]
    stranger = _Signer("craig")
    ok, reason = _check({**env, "authorization": stranger.authorize(env)})
    assert not ok and "hitl_approvers" in reason
    # the declared approver's keys, but a different principal_id in the message
    ok, reason = _check({**env, "authorization": SIGNER.authorize(env, principal_id="someone")})
    assert not ok and "principal_id" in reason


def test_stale_future_and_unsigned_are_denied():
    env = _envelope()
    now = int(time.time() * 1000)
    old = SIGNER.authorize(env, timestamp_ms=now - 301_000)
    assert "older" in _check({**env, "authorization": old})[1]
    future = SIGNER.authorize(env, timestamp_ms=now + 120_000)
    assert "future" in _check({**env, "authorization": future})[1]
    unsigned = {k: v for k, v in SIGNER.authorize(env).items() if k != "sig"}
    assert not _check({**env, "authorization": unsigned})[0]
    # a pq_signing_pub swapped for another key that has the same 32-bit pq_kid
    # is not even needed: the full-key hash must match
    other = _Signer()
    swapped = SIGNER.authorize(env)
    swapped["pq_signing_pub"] = base64.b64encode(other.pq.public_key_bytes).decode()
    assert not _check({**env, "authorization": swapped})[0]


def test_no_approvers_declared_is_a_deny():
    env = _envelope()
    ok, reason = _check({**env, "authorization": SIGNER.authorize(env)}, approvers=())
    assert not ok and "hitl_approvers" in reason


@pytest.mark.parametrize("junk", ["x", 7, [], {"message_type": True}, {"message_type": 45}])
def test_malformed_authorization_is_a_deny_never_an_exception(junk):
    env = _envelope(authorization=junk)
    ok, _ = _check(env)
    assert ok is False
    assert verify_authorize(junk, envelope=env, approvers=(SIGNER.approver,),
                            now_ms=0).accepted is False


def test_a_bad_authorize_never_falls_back_to_the_chain():
    env = _envelope(delegation_chain=[{"scope": "MANIPULATE", "human_subject": "op"}])
    env["authorization"] = SIGNER.authorize(env, decision="REJECT")
    assert _check(env)[0] is False


def test_require_authorize_refuses_the_unsigned_chain_and_names_the_thought_id():
    env = _envelope(delegation_chain=[{"scope": "MANIPULATE", "human_subject": "op"}])
    assert _check(env)[0] is True  # off: the old chain still passes
    ok, reason = _check(env, require_authorize=True)
    assert not ok and invoke_thought_id(env) in reason


def test_thought_id_is_stable_and_treats_absent_args_as_empty():
    env = _envelope()
    assert invoke_thought_id(env) == invoke_thought_id(dict(reversed(list(env.items()))))
    no_args = {k: v for k, v in env.items() if k != "tool_args"}
    assert invoke_thought_id(no_args) == invoke_thought_id({**no_args, "tool_args": {}})
    assert invoke_thought_id(env).startswith("invoke-sha256:")


@pytest.mark.parametrize("raw", [
    "oops", [{"principal_id": "x"}],
    [{"principal_id": "x", "ed25519_pub": "AAAA", "pq_pub_sha256": "0" * 64}],
    [{"principal_id": "x", "ed25519_pub": base64.b64encode(b"k" * 32).decode(),
      "pq_pub_sha256": "zz"}],
])
def test_malformed_approver_lists_raise(raw):
    with pytest.raises(ValueError):
        approvers_from_manifest({"hitl_approvers": raw})


# --- through the gateway -------------------------------------------------------

KID = "test-authorize-manifest"
PRIV = Ed25519PrivateKey.generate()
PUB_PEM = PRIV.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


class _Resolver:
    def resolve_public_key_pem(self, kid: str) -> bytes | None:
        return PUB_PEM if kid == KID else None


def _manifest(tmp_path: Path, approvers: str | None) -> Path:
    fm = ("rrn: RRN-000000000011\nsafety:\n  hitl_gates:\n"
          "    - scope: destructive\n      require_auth: true\n")
    if approvers is not None:
        fm += "  hitl_approvers:\n" + approvers
    body = f"---\n{fm}---\n\n# testbot\n"
    sig = base64.b64encode(PRIV.sign(MANIFEST_SIG_CONTEXT + body.encode())).decode()
    path = tmp_path / "ROBOT.md"
    path.write_text(body + f"\n<!-- ROBOT-MD-SIG v=2 kid={KID} sig={sig} -->\n")
    return path


def _app(**kw):
    chain = AuditChain()
    app = make_app(resolver=_Resolver(), actuator=NoOpActuator(), actuator_config={},
                   tool_allowlist=ToolAllowlist(allowed_tools=("arm.home",)),
                   audit_chain=chain, hitl_from_manifest=True,
                   bearer_tiers={"tok-actuate": "actuate"}, **kw)
    client = TestClient(app, raise_server_exceptions=False)
    client.headers["Authorization"] = "Bearer tok-actuate"
    return client, chain


def test_gateway_denies_then_allows_with_the_named_authorize(tmp_path):
    client, chain = _app(hitl_require_authorize=True)
    env = _envelope(manifest_path=str(_manifest(tmp_path, SIGNER.manifest_entry())))
    first = client.post("/v1/invoke", json=env)
    assert first.status_code == 403, first.text
    detail = first.json()["detail"]
    assert detail["deny"] == "hitl_required"
    assert detail["thought_id"] == invoke_thought_id(env)
    # a fresh msg_id (the first was spent) and a human's AUTHORIZE for it
    env2 = {**env, "msg_id": str(uuid.uuid4())}
    env2["authorization"] = SIGNER.authorize(env2)
    second = client.post("/v1/invoke", json=env2)
    assert second.status_code == 200, second.text
    assert chain.entries[-1].decision == "allow"


def test_gateway_malformed_approvers_is_a_signed_deny(tmp_path):
    client, chain = _app()
    env = _envelope(manifest_path=str(_manifest(tmp_path, "    - oops\n")))
    env["authorization"] = SIGNER.authorize(env)
    r = client.post("/v1/invoke", json=env)
    assert r.status_code == 403
    assert "hitl_approvers" in r.json()["detail"]["reason"]
    assert chain.entries[-1].decision == "deny"


@pytest.mark.parametrize("env,want", [
    ({}, (False, None)),
    ({"ROBOT_MD_HITL_REQUIRE_AUTHORIZE": "1"}, (True, None)),
    ({"ROBOT_MD_HITL_AUTHORIZE_MAX_AGE_S": "60"}, (False, 60.0)),
    ({"ROBOT_MD_HITL_AUTHORIZE_MAX_AGE_S": "-5"}, (False, None)),
    ({"ROBOT_MD_HITL_AUTHORIZE_MAX_AGE_S": "inf"}, (False, None)),
    ({"ROBOT_MD_HITL_AUTHORIZE_MAX_AGE_S": "soon"}, (False, None)),
])
def test_serve_reads_the_authorize_settings(monkeypatch, env, want):
    from robot_md_gateway.__main__ import _hitl_authorize_from_env

    monkeypatch.delenv("ROBOT_MD_HITL_REQUIRE_AUTHORIZE", raising=False)
    monkeypatch.delenv("ROBOT_MD_HITL_AUTHORIZE_MAX_AGE_S", raising=False)
    monkeypatch.setenv("ROBOT_MD_GATEWAY_PROFILE", "compat")
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    assert _hitl_authorize_from_env() == want


def test_an_approval_is_good_once_even_without_envelope_signatures(tmp_path):
    from robot_md_gateway.cert.authorize import SpentApprovals

    env = _envelope()
    env["authorization"] = SIGNER.authorize(env)
    spent = SpentApprovals()
    assert _check(env, spent=spent)[0] is True
    ok, reason = _check(env, spent=spent)
    assert not ok and "already used" in reason
    # a second, fresh AUTHORIZE for the same command (same msg_id) is spent too
    env2 = {**env, "authorization": SIGNER.authorize(env)}
    assert _check(env2, spent=spent)[0] is False


def test_spent_approvals_forget_what_could_no_longer_pass():
    from robot_md_gateway.cert.authorize import SpentApprovals

    spent = SpentApprovals()
    assert spent.consume(("a",), now_ms=0, until_ms=10)
    assert not spent.consume(("a",), now_ms=5, until_ms=10)
    assert spent.consume(("b",), now_ms=11, until_ms=20)
    assert len(spent) == 1  # "a" pruned


def test_gateway_refuses_a_replayed_approval(tmp_path):
    client, _ = _app()  # envelope signatures not required
    env = _envelope(manifest_path=str(_manifest(tmp_path, SIGNER.manifest_entry())))
    env["authorization"] = SIGNER.authorize(env)
    assert client.post("/v1/invoke", json=env).status_code == 200
    again = client.post("/v1/invoke", json=env)
    assert again.status_code == 403
    assert "already used" in again.json()["detail"]["reason"]
