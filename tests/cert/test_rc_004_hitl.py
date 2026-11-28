"""RC-004 — HiTL authorization chain."""

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from robot_md_gateway.cert.gates import HiTLPolicy, check_hitl, sign_hitl_approval


def _approver():
    priv = Ed25519PrivateKey.generate()
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    class _Resolver:
        def resolve_public_key_pem(self, kid: str):
            return pub_pem if kid == "approver-1" else None

    return priv, _Resolver()


def test_rc_004_manipulate_with_signed_chain_allowed():
    priv, resolver = _approver()
    approval = sign_hitl_approval(
        priv, msg_id="1", scope="MANIPULATE", human_subject="operator@x.com", kid="approver-1",
    )
    env = {"msg_id": "1", "scope": "MANIPULATE", "delegation_chain": [approval]}
    assert check_hitl(env, HiTLPolicy(), resolver=resolver)[0]


def test_rc_004_manipulate_with_unsigned_chain_denied_by_default():
    env = {"msg_id": "1", "scope": "MANIPULATE",
           "delegation_chain": [{"scope": "MANIPULATE", "human_subject": "operator@x.com"}]}
    ok, reason = check_hitl(env, HiTLPolicy())
    assert not ok
    assert "unsigned" in reason


def test_rc_004_manipulate_with_unsigned_chain_allowed_when_opted_in():
    env = {"msg_id": "1", "scope": "MANIPULATE",
           "delegation_chain": [{"scope": "MANIPULATE", "human_subject": "operator@x.com"}]}
    assert check_hitl(env, HiTLPolicy(allow_unsigned_delegation=True))[0]


def test_rc_004_manipulate_without_chain_denied():
    env = {"msg_id": "2", "scope": "MANIPULATE", "delegation_chain": []}
    ok, _ = check_hitl(env, HiTLPolicy())
    assert not ok


def test_rc_004_navigate_does_not_require_hitl():
    env = {"msg_id": "3", "scope": "NAVIGATE"}
    assert check_hitl(env, HiTLPolicy())[0]


def test_rc_004_chain_scope_mismatch_denied():
    env = {"msg_id": "4", "scope": "MANIPULATE",
           "delegation_chain": [{"scope": "READ", "human_subject": "operator@x.com"}]}
    ok, reason = check_hitl(env, HiTLPolicy())
    assert not ok
    assert "scope" in reason


def test_rc_004_chain_missing_human_subject_denied():
    env = {"msg_id": "5", "scope": "MANIPULATE",
           "delegation_chain": [{"scope": "MANIPULATE"}]}
    ok, reason = check_hitl(env, HiTLPolicy())
    assert not ok
    assert "human_subject" in reason
