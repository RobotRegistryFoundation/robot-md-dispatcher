"""pqc-hybrid-v1 (ML-DSA-65 + Ed25519) for the gateway's own signatures and
for ROBOT.md manifest signatures (footer v=3), under the no-downgrade policy:

- hybrid: both halves must verify;
- Ed25519-only: verifies as "classical signature only", unless the signer's key
  on record has an ML-DSA-65 half (then refused), or require_pq is on.
"""

from __future__ import annotations

import base64
import copy
import json
import time
import uuid
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from robot_md_gateway import auth
from robot_md_gateway.actuator import NoOpActuator
from robot_md_gateway.attestation import load_signing_identity_from_env
from robot_md_gateway.cert.audit import AuditChain, AuditEntry, verify_audit_bundle
from robot_md_gateway.cert.envelope import sign_envelope, verify_envelope
from robot_md_gateway.cert.policy import ToolAllowlist
from robot_md_gateway.manifest_provenance import MANIFEST_SIG_CONTEXT, verify_manifest
from robot_md_gateway.operator import load_signing_key
from robot_md_gateway.pq import (
    PQC_HYBRID_ALG,
    HybridSigner,
    MlDsaSigner,
    decode_hybrid,
    encode_hybrid,
    generate_key_file,
    load_signer,
    pq_kid_of,
)
from robot_md_gateway.receiver import make_app

KID = "pq-test-kid"


def _hybrid() -> HybridSigner:
    ml, _seed = MlDsaSigner.generate()
    return HybridSigner(ed25519=Ed25519PrivateKey.generate(), ml_dsa=ml)


def _pem(signer: HybridSigner) -> bytes:
    return signer.ed25519.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


class _Resolver:
    """kid -> (Ed25519 PEM, ML-DSA-65 raw pub or None), like RRF /v2/keys."""

    def __init__(self, signer: HybridSigner, *, with_pq: bool = True) -> None:
        self._pem = _pem(signer)
        self._pq = signer.ml_dsa_public if with_pq else None

    def resolve_public_key_pem(self, kid):
        return self._pem if kid == KID else None

    def resolve_pq_public_key(self, kid):
        return self._pq if kid == KID else None


class _ClassicalResolver:
    """A resolver from before hybrid signing: no resolve_pq_public_key at all."""

    def __init__(self, signer: HybridSigner) -> None:
        self._pem = _pem(signer)

    def resolve_public_key_pem(self, kid):
        return self._pem if kid == KID else None


SIGNER = _hybrid()


# ---------------------------------------------------------------- the format


def test_combined_value_round_trips_and_names_its_profile():
    value = SIGNER.sign(b"bytes")
    assert value.startswith("pqc-hybrid-v1.")
    assert "=" not in value and "+" not in value and "/" not in value
    ed, ml = decode_hybrid(value)
    assert encode_hybrid(ed, ml) == value
    assert len(ed) == 64 and len(ml) == 3309
    assert SIGNER.pq_kid == pq_kid_of(SIGNER.ml_dsa_public) and len(SIGNER.pq_kid) == 8


@pytest.mark.parametrize("junk", [None, "", "pqc-hybrid-v1.abc", "pqc-hybrid-v2.a.b",
                                  "pqc-hybrid-v1.a+b.c", "Ed25519.x.y"])
def test_malformed_combined_values_decode_to_none(junk):
    assert decode_hybrid(junk) is None


# ---------------------------------------------------------------- key files


def test_generated_key_file_is_seed_based_hybrid_and_never_overwritten(tmp_path):
    path = tmp_path / "attest.json"
    signer = generate_key_file(path)
    data = json.loads(path.read_text())
    assert data["pq_kid"] == signer.pq_kid
    assert len(base64.b64decode(data["ml_dsa"]["seed"])) == 32
    assert path.stat().st_mode & 0o777 == 0o600
    again = load_signer(path)
    assert again.hybrid and again.ml_dsa_public == signer.ml_dsa_public
    with pytest.raises(FileExistsError):
        generate_key_file(path)


def test_robot_md_expanded_ml_dsa_key_signs_via_dilithium(tmp_path):
    """robot-md keystores written before seeds hold the 4032-byte expanded key."""
    pytest.importorskip("dilithium_py")
    from dilithium_py.ml_dsa import ML_DSA_65

    pk, sk = ML_DSA_65.keygen()
    ed = Ed25519PrivateKey.generate()
    path = tmp_path / "RRN-1.signing.json"
    path.write_text(json.dumps({
        "pq_kid": pq_kid_of(pk),
        "ml_dsa": {"pub": base64.b64encode(pk).decode(), "sec": base64.b64encode(sk).decode()},
        "ed25519": {"pub": "", "sec": base64.b64encode(ed.private_bytes_raw()).decode()},
    }))
    signer, kid = load_signing_key(str(path))
    assert signer.hybrid and kid == pq_kid_of(pk)
    body = sign_envelope(signer, {"msg_id": "m", "type": "ESTOP_CLEAR"}, KID)
    assert body["envelope_signature"]["alg"] == PQC_HYBRID_ALG
    assert verify_envelope(body, resolver=_Resolver(signer)).profile == PQC_HYBRID_ALG


def test_a_key_file_whose_pq_kid_lies_is_refused(tmp_path):
    path = tmp_path / "k.json"
    generate_key_file(path)
    data = json.loads(path.read_text())
    data["pq_kid"] = "00000000"
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="pq_kid"):
        load_signer(path)


# ---------------------------------------------------------------- envelopes


def _signed_envelope(signer=SIGNER) -> dict:
    return sign_envelope(signer, {"msg_id": str(uuid.uuid4()), "type": "rcan/v1/invoke",
                                  "ruri": "rcan://RRN-000000000011/x", "tool_name": "t"}, KID)


def test_hybrid_envelope_round_trip():
    env = _signed_envelope()
    sig = env["envelope_signature"]
    assert sig["alg"] == PQC_HYBRID_ALG and sig["pq_kid"] == SIGNER.pq_kid
    result = verify_envelope(env, resolver=_Resolver(SIGNER))
    assert result.accepted and result.profile == PQC_HYBRID_ALG


def test_hybrid_envelope_with_a_tampered_ml_dsa_half_is_refused():
    env = _signed_envelope()
    ed, ml = decode_hybrid(env["envelope_signature"]["sig"])
    env["envelope_signature"]["sig"] = encode_hybrid(ed, bytes([ml[0] ^ 1]) + ml[1:])
    result = verify_envelope(env, resolver=_Resolver(SIGNER))
    assert not result.accepted and "ML-DSA-65" in result.reason


def test_hybrid_envelope_with_a_tampered_body_is_refused():
    env = _signed_envelope()
    env["tool_name"] = "u"
    assert not verify_envelope(env, resolver=_Resolver(SIGNER)).accepted


def test_stripping_the_ml_dsa_half_never_yields_a_valid_classical_envelope():
    env = _signed_envelope()
    ed, _ml = decode_hybrid(env["envelope_signature"]["sig"])
    env["envelope_signature"] = {"kid": KID, "alg": "Ed25519",
                                 "sig": base64.b64encode(ed).decode()}
    result = verify_envelope(env, resolver=_Resolver(SIGNER))
    assert not result.accepted and "no downgrade" in result.reason
    del env["envelope_signature"]["alg"]       # an older client sends no alg
    assert not verify_envelope(env, resolver=_Resolver(SIGNER)).accepted


def test_hybrid_envelope_needs_an_ml_dsa_key_on_record():
    result = verify_envelope(_signed_envelope(), resolver=_ClassicalResolver(SIGNER))
    assert not result.accepted and "no ML-DSA-65 key on record" in result.reason


def test_hybrid_envelope_with_a_wrong_pq_kid_is_refused():
    env = _signed_envelope()
    env["envelope_signature"]["pq_kid"] = "ffffffff"
    assert not verify_envelope(env, resolver=_Resolver(SIGNER)).accepted


def test_legacy_ed25519_envelope_verifies_as_classical_only_and_require_pq_refuses_it():
    classical = HybridSigner(ed25519=SIGNER.ed25519)
    env = _signed_envelope(classical)
    assert env["envelope_signature"]["alg"] == "Ed25519"
    assert "pq_kid" not in env["envelope_signature"]
    for resolver in (_ClassicalResolver(SIGNER), _Resolver(SIGNER, with_pq=False)):
        result = verify_envelope(env, resolver=resolver)
        assert result.accepted and result.profile == "ed25519"
        assert "classical signature only" in result.reason
        refused = verify_envelope(env, resolver=resolver, require_pq=True)
        assert not refused.accepted and "classical signature only" in refused.reason


def test_sign_envelope_with_a_bare_ed25519_key_is_byte_for_byte_the_old_recipe():
    from robot_md_gateway.canonical import canonical_json

    priv = Ed25519PrivateKey.generate()
    body = sign_envelope(priv, {"a": 1}, "k")
    assert body["envelope_signature"] == {
        "kid": "k", "alg": "Ed25519",
        "sig": base64.b64encode(priv.sign(canonical_json({"a": 1}))).decode()}


# ---------------------------------------------------------------- manifests


def _manifest(tmp_path: Path, footer: str, body: str = "---\nrrn: RRN-1\n---\n\n# bot\n"):
    path = tmp_path / "ROBOT.md"
    path.write_text(body + "\n" + footer + "\n")
    return path


def _v3(body: str, signer=SIGNER, kid=KID) -> str:
    sig = signer.sign(MANIFEST_SIG_CONTEXT + body.encode())
    return f"<!-- ROBOT-MD-SIG v=3 kid={kid} pq_kid={signer.pq_kid} sig={sig} -->"


def _v2(body: str, priv: Ed25519PrivateKey) -> str:
    sig = base64.b64encode(priv.sign(MANIFEST_SIG_CONTEXT + body.encode())).decode()
    return f"<!-- ROBOT-MD-SIG v=2 kid={KID} sig={sig} -->"


BODY = "---\nrrn: RRN-1\n---\n\n# bot\n"


def test_v3_manifest_round_trip(tmp_path):
    result = verify_manifest(_manifest(tmp_path, _v3(BODY)), resolver=_Resolver(SIGNER))
    assert result.accepted and result.profile == PQC_HYBRID_ALG and result.reason == "ok"
    assert not result.classical_only


def test_v3_manifest_with_an_edited_body_is_refused(tmp_path):
    footer = _v3(BODY)
    path = _manifest(tmp_path, footer, body=BODY.replace("# bot", "# b0t"))
    assert not verify_manifest(path, resolver=_Resolver(SIGNER)).accepted


def test_v3_manifest_with_a_tampered_ml_dsa_half_is_refused(tmp_path):
    sig = SIGNER.sign(MANIFEST_SIG_CONTEXT + BODY.encode())
    ed, ml = decode_hybrid(sig)
    bad = encode_hybrid(ed, ml[:-1] + bytes([ml[-1] ^ 1]))
    footer = f"<!-- ROBOT-MD-SIG v=3 kid={KID} pq_kid={SIGNER.pq_kid} sig={bad} -->"
    result = verify_manifest(_manifest(tmp_path, footer), resolver=_Resolver(SIGNER))
    assert not result.accepted and "ML-DSA-65" in result.reason


def test_v3_stripped_to_its_ed25519_half_and_relabelled_v2_is_refused(tmp_path):
    """The no-downgrade rule: v2 and v3 sign the same bytes, so the Ed25519 half
    of a v3 footer IS a valid v2 signature. Only the signer's key on record
    (it has an ML-DSA-65 half) stops it."""
    ed, _ml = decode_hybrid(SIGNER.sign(MANIFEST_SIG_CONTEXT + BODY.encode()))
    footer = f"<!-- ROBOT-MD-SIG v=2 kid={KID} sig={base64.b64encode(ed).decode()} -->"
    path = _manifest(tmp_path, footer)
    result = verify_manifest(path, resolver=_Resolver(SIGNER))
    assert not result.accepted and "no downgrade" in result.reason
    # The same footer against a key with no ML-DSA half on record is a valid v2.
    assert verify_manifest(path, resolver=_Resolver(SIGNER, with_pq=False)).accepted


def test_v3_with_its_ml_dsa_half_removed_is_refused(tmp_path):
    ed, _ml = decode_hybrid(SIGNER.sign(MANIFEST_SIG_CONTEXT + BODY.encode()))
    for sig in (f"pqc-hybrid-v1.{base64.urlsafe_b64encode(ed).decode().rstrip('=')}",
                f"pqc-hybrid-v1.{base64.urlsafe_b64encode(ed).decode().rstrip('=')}."):
        footer = f"<!-- ROBOT-MD-SIG v=3 kid={KID} pq_kid={SIGNER.pq_kid} sig={sig} -->"
        result = verify_manifest(_manifest(tmp_path, footer), resolver=_Resolver(SIGNER))
        assert not result.accepted and "malformed" in result.reason


def test_v3_needs_pq_kid_and_an_ml_dsa_key_on_record(tmp_path):
    footer = _v3(BODY).replace(f" pq_kid={SIGNER.pq_kid}", "")
    assert not verify_manifest(_manifest(tmp_path, footer), resolver=_Resolver(SIGNER)).accepted
    result = verify_manifest(_manifest(tmp_path, _v3(BODY)),
                             resolver=_ClassicalResolver(SIGNER))
    assert not result.accepted and "no ML-DSA-65 key on record" in result.reason
    wrong = _v3(BODY).replace(f"pq_kid={SIGNER.pq_kid}", "pq_kid=00000000")
    assert not verify_manifest(_manifest(tmp_path, wrong), resolver=_Resolver(SIGNER)).accepted


def test_v2_legacy_verifies_as_classical_only(tmp_path):
    priv = Ed25519PrivateKey.generate()
    legacy = HybridSigner(ed25519=priv)
    path = _manifest(tmp_path, _v2(BODY, priv))
    result = verify_manifest(path, resolver=_ClassicalResolver(legacy))
    assert result.accepted and result.profile == "ed25519" and result.classical_only
    assert result.reason == "ok (classical signature only)"


def test_require_pq_refuses_v2(tmp_path):
    priv = Ed25519PrivateKey.generate()
    path = _manifest(tmp_path, _v2(BODY, priv))
    result = verify_manifest(path, resolver=_ClassicalResolver(HybridSigner(ed25519=priv)),
                             require_pq=True)
    assert not result.accepted and "requires a v=3" in result.reason
    assert verify_manifest(_manifest(tmp_path, _v3(BODY)), resolver=_Resolver(SIGNER),
                           require_pq=True).accepted


def test_unknown_footer_versions_are_refused(tmp_path):
    footer = _v3(BODY).replace("v=3", "v=4")
    result = verify_manifest(_manifest(tmp_path, footer), resolver=_Resolver(SIGNER))
    assert not result.accepted and "v=4" in result.reason


def test_the_gateway_refuses_v2_under_require_pq_and_records_the_profile(tmp_path):
    priv = Ed25519PrivateKey.generate()
    legacy_path = _manifest(tmp_path, _v2(BODY, priv))

    def app(resolver, **kw):
        chain = AuditChain()
        return make_app(resolver=resolver, actuator=NoOpActuator(), actuator_config={},
                        tool_allowlist=ToolAllowlist(allowed_tools=("status.report",)),
                        audit_chain=chain, **kw), chain

    def invoke(a, manifest):
        return TestClient(a, raise_server_exceptions=False).post("/v1/invoke", json={
            "msg_id": str(uuid.uuid4()), "type": "rcan/v1/invoke", "ruri": "rcan://RRN-1/x",
            "scope": "OBSERVE", "tool_name": "status.report", "tool_args": {},
            "manifest_path": str(manifest)})

    resolver = _ClassicalResolver(HybridSigner(ed25519=priv))
    a, _ = app(resolver)
    assert invoke(a, legacy_path).status_code == 200
    a, chain = app(resolver, require_pq=True)
    response = invoke(a, legacy_path)
    assert response.status_code == 403
    assert response.json()["detail"]["deny"] == "manifest_provenance"
    assert chain.entries[-1].decision == "deny"
    hybrid_dir = tmp_path / "h"
    hybrid_dir.mkdir()
    a, _ = app(_Resolver(SIGNER), require_pq=True)
    assert invoke(a, _manifest(hybrid_dir, _v3(BODY))).status_code == 200


# ---------------------------------------------------------------- attestation


def test_hybrid_attestation_key_signs_receipts_both_halves(tmp_path, monkeypatch):
    key = tmp_path / "attest.json"
    signer = generate_key_file(key)
    monkeypatch.setenv("ROBOT_MD_ATTESTATION_KEY_FILE", str(key))
    monkeypatch.setenv("ROBOT_MD_ATTESTATION_KID", KID)
    identity = load_signing_identity_from_env()
    assert identity is not None and identity.signer.hybrid
    priv = Ed25519PrivateKey.generate()
    manifest = _manifest(tmp_path, _v2(BODY, priv))
    app = make_app(resolver=_ClassicalResolver(HybridSigner(ed25519=priv)),
                   actuator=NoOpActuator(), actuator_config={},
                   tool_allowlist=ToolAllowlist(allowed_tools=("status.report",)),
                   signing_identity=identity)
    response = TestClient(app).post("/v1/invoke", json={
        "msg_id": "m-1", "type": "rcan/v1/invoke", "ruri": "rcan://RRN-1/x",
        "scope": "OBSERVE", "tool_name": "status.report", "tool_args": {},
        "manifest_path": str(manifest)})
    assert response.status_code == 200, response.text
    outcome = response.json()["outcome"]
    assert outcome["envelope_signature"]["alg"] == PQC_HYBRID_ALG
    assert outcome["envelope_signature"]["pq_kid"] == signer.pq_kid
    assert verify_envelope(outcome, resolver=_Resolver(signer)).profile == PQC_HYBRID_ALG

    # The standalone receipt verifier agrees, and refuses the stripped copy.
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "verify_receipt", Path(__file__).parent.parent / "scripts" / "verify_receipt.py")
    vr = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vr)
    pub = signer.ed25519.public_key()
    assert vr.check(outcome, pub, signer.ml_dsa_public) == (True, PQC_HYBRID_ALG)
    assert not vr.verify(outcome, pub)                    # hybrid needs --pq-pubkey
    stripped = copy.deepcopy(outcome)
    ed, _ = decode_hybrid(stripped["envelope_signature"]["sig"])
    stripped["envelope_signature"] = {"kid": KID, "alg": "Ed25519",
                                      "sig": base64.b64encode(ed).decode()}
    assert not vr.verify(stripped, pub, signer.ml_dsa_public)
    assert vr.verify(stripped, pub)        # no ML-DSA key given: classical only...
    assert not vr.verify(stripped, pub, require_pq=True)   # ...unless required


def test_pem_attestation_key_still_signs_classical(tmp_path, monkeypatch):
    priv = Ed25519PrivateKey.generate()
    key = tmp_path / "attest.pem"
    key.write_bytes(priv.private_bytes(serialization.Encoding.PEM,
                                       serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    monkeypatch.setenv("ROBOT_MD_ATTESTATION_KEY_FILE", str(key))
    monkeypatch.setenv("ROBOT_MD_ATTESTATION_KID", KID)
    identity = load_signing_identity_from_env()
    assert identity is not None and not identity.signer.hybrid
    body = sign_envelope(identity.signer, {"a": 1}, KID)
    assert body["envelope_signature"]["alg"] == "Ed25519"


# ---------------------------------------------------------------- audit bundle


def _chain() -> AuditChain:
    chain = AuditChain()
    chain.append(AuditEntry(msg_id="m", timestamp_ms=int(time.time() * 1000),
                            decision="allow", decision_reason="ok", envelope_kid=None))
    return chain


def test_audit_bundle_hybrid_round_trip_and_no_downgrade(tmp_path):
    key = tmp_path / "audit.json"
    signer = generate_key_file(key)
    bundle = _chain().export_signed(signing_key_pem=key.read_bytes(), kid=KID)
    assert bundle["signature"]["alg"] == PQC_HYBRID_ALG
    pems, pqs = {KID: _pem(signer)}, {KID: signer.ml_dsa_public}
    assert verify_audit_bundle(bundle, kid_to_pem=pems, kid_to_ml_dsa_pub=pqs)
    assert not verify_audit_bundle(bundle, kid_to_pem=pems)    # hybrid needs the PQ key
    stripped = copy.deepcopy(bundle)
    ed, _ = decode_hybrid(stripped["signature"]["sig"])
    stripped["signature"] = {"kid": KID, "alg": "Ed25519", "sig": base64.b64encode(ed).decode()}
    assert not verify_audit_bundle(stripped, kid_to_pem=pems, kid_to_ml_dsa_pub=pqs)
    tampered = copy.deepcopy(bundle)
    tampered["entries"][0]["decision"] = "deny"
    assert not verify_audit_bundle(tampered, kid_to_pem=pems, kid_to_ml_dsa_pub=pqs)


def test_audit_bundle_legacy_pem_and_require_pq():
    priv = Ed25519PrivateKey.generate()
    pem = priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())
    bundle = _chain().export_signed(signing_key_pem=pem, kid=KID)
    pems = {KID: _pem(HybridSigner(ed25519=priv))}
    assert bundle["signature"]["alg"] == "Ed25519"
    assert verify_audit_bundle(bundle, kid_to_pem=pems)
    assert not verify_audit_bundle(bundle, kid_to_pem=pems, require_pq=True)


# ---------------------------------------------------------------- the RRF resolver


class _Resp:
    def __init__(self, payload):
        self.status = 200
        self._raw = json.dumps(payload).encode()

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _rrf(monkeypatch, payload):
    calls = []

    def fake(req, timeout=None):
        calls.append(req.full_url)
        return _Resp(payload)

    monkeypatch.setattr("urllib.request.urlopen", fake)
    return auth.RRFResolverFromEnv("https://rrf.example"), calls


def test_rrf_resolver_reads_the_ml_dsa_key_in_one_fetch(monkeypatch):
    payload = {"kid": KID, "public_key_pem": _pem(SIGNER).decode(), "pq_alg": "ML-DSA-65",
               "pq_public_key_b64": base64.b64encode(SIGNER.ml_dsa_public).decode(),
               "pq_kid": SIGNER.pq_kid}
    resolver, calls = _rrf(monkeypatch, payload)
    assert resolver.resolve_public_key_pem(KID) == _pem(SIGNER)
    assert resolver.resolve_pq_public_key(KID) == SIGNER.ml_dsa_public
    assert len(calls) == 1


def test_rrf_resolver_without_ml_dsa_key(monkeypatch):
    resolver, _ = _rrf(monkeypatch, {"public_key_pem": _pem(SIGNER).decode()})
    assert resolver.resolve_public_key_pem(KID) == _pem(SIGNER)
    assert resolver.resolve_pq_public_key(KID) is None


@pytest.mark.parametrize("bad", ["not base64!", base64.b64encode(b"short").decode(), 7])
def test_rrf_resolver_fails_closed_on_a_malformed_ml_dsa_key(monkeypatch, bad):
    """A damaged ML-DSA field must not read as "no ML-DSA key", which would turn
    off the no-downgrade rule for that signer."""
    resolver, _ = _rrf(monkeypatch, {"public_key_pem": _pem(SIGNER).decode(),
                                     "pq_public_key_b64": bad})
    assert resolver.resolve_public_key_pem(KID) is None
    assert resolver.resolve_pq_public_key(KID) is None


# ---------------------------------------------------------------- AUTHORIZE (unchanged)


def test_authorize_with_its_ml_dsa_half_stripped_is_refused():
    """cert/authorize.py already verifies RCAN message-signing v1 hybrid; confirm
    a stripped ML-DSA half does not pass."""
    from rcan.crypto import generate_ml_dsa_keypair
    from rcan.message_signing import sign_message_v1

    from robot_md_gateway.cert.authorize import Approver, invoke_thought_id, verify_authorize

    pq = generate_ml_dsa_keypair()
    ed = Ed25519PrivateKey.generate()
    import hashlib

    approver = Approver("craig", ed.public_key().public_bytes_raw(),
                        hashlib.sha256(pq.public_key_bytes).hexdigest())
    env = {"msg_id": "m", "ruri": "rcan://RRN-1/arm", "scope": "MANIPULATE",
           "tool_name": "arm.home", "tool_args": {}}
    msg = sign_message_v1({
        "message_type": 45, "ruri": env["ruri"], "thought_id": invoke_thought_id(env),
        "principal_id": "craig", "decision": "APPROVE",
        "timestamp_ms": int(time.time() * 1000), "message_id": "a-1"},
        pq, ed25519_secret=ed.private_bytes_raw(),
        ed25519_public=ed.public_key().public_bytes_raw(), include_public_key=True)
    now = int(time.time() * 1000)
    assert verify_authorize(msg, envelope=env, approvers=(approver,), now_ms=now).accepted
    stripped = copy.deepcopy(msg)
    del stripped["sig"]["ml_dsa"]
    assert not verify_authorize(stripped, envelope=env, approvers=(approver,),
                                now_ms=now).accepted
