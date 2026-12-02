"""Tests for manifest_provenance — MF-001 (accept) + MF-002 (reject) prep."""

from __future__ import annotations

from pathlib import Path

import pytest

from robot_md_gateway.manifest_provenance import (
    ManifestProvenanceResult,
    verify_manifest,
)

FIXTURES = Path(__file__).parent / "fixtures" / "manifests"


class _FakeRRFResolver:
    """In-memory resolver that returns the public key for a known kid."""

    def __init__(self, kid_to_pubkey_pem: dict[str, bytes]) -> None:
        self._map = kid_to_pubkey_pem

    def resolve_public_key_pem(self, kid: str) -> bytes | None:
        return self._map.get(kid)


@pytest.fixture
def resolver() -> _FakeRRFResolver:
    kid = (FIXTURES / "signing-key.kid").read_text().strip()
    pub_pem = (FIXTURES / "signing-key.pub").read_bytes()
    return _FakeRRFResolver({kid: pub_pem})


def test_signed_good_manifest_accepted(resolver):
    result = verify_manifest(FIXTURES / "signed-good.md", resolver=resolver)
    assert result.accepted, f"expected accept, got reject: {result.reason}"
    assert result.kid is not None


def test_tampered_manifest_rejected(resolver):
    result = verify_manifest(FIXTURES / "signed-tampered.md", resolver=resolver)
    assert not result.accepted
    assert "signature" in result.reason.lower() or "verify" in result.reason.lower()


def test_unknown_kid_rejected():
    """If the resolver doesn't know the kid, reject."""
    empty_resolver = _FakeRRFResolver({})
    result = verify_manifest(FIXTURES / "signed-good.md", resolver=empty_resolver)
    assert not result.accepted
    assert "kid" in result.reason.lower() or "key" in result.reason.lower()


def test_missing_signature_block_rejected(tmp_path):
    """A manifest without a `<!-- ROBOT-MD-SIG ... -->` footer is rejected."""
    unsigned = tmp_path / "unsigned.md"
    unsigned.write_text("---\nrrn: RRN-000\n---\n\n# Unsigned\n")
    empty_resolver = _FakeRRFResolver({})
    result = verify_manifest(unsigned, resolver=empty_resolver)
    assert not result.accepted
    assert "signature" in result.reason.lower()


def test_result_is_typed():
    """The return value is a ManifestProvenanceResult dataclass."""
    empty_resolver = _FakeRRFResolver({})
    result = verify_manifest(FIXTURES / "signed-good.md", resolver=empty_resolver)
    assert isinstance(result, ManifestProvenanceResult)
    assert hasattr(result, "accepted")
    assert hasattr(result, "kid")
    assert hasattr(result, "reason")


def _sign_v2(priv, body: str, kid: str) -> str:
    import base64

    from robot_md_gateway.manifest_provenance import MANIFEST_SIG_CONTEXT

    sig = base64.b64encode(priv.sign(MANIFEST_SIG_CONTEXT + body.encode())).decode()
    return f"{body}\n<!-- ROBOT-MD-SIG v=2 kid={kid} sig={sig} -->\n"


def _resolver_for(priv, kid: str) -> _FakeRRFResolver:
    from cryptography.hazmat.primitives import serialization

    pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return _FakeRRFResolver({kid: pem})


def test_legacy_unversioned_footer_refused_with_resign_hint(tmp_path):
    """The pre-v2 footer signed the bare body; it is refused, even when it verifies."""
    import base64

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv = Ed25519PrivateKey.generate()
    body = "---\nrrn: RRN-1\n---\n\n# legacy"
    sig = base64.b64encode(priv.sign(body.encode())).decode()
    path = tmp_path / "ROBOT.md"
    path.write_text(f"{body}\n<!-- ROBOT-MD-SIG kid=op sig={sig} -->\n")
    result = verify_manifest(path, resolver=_resolver_for(priv, "op"))
    assert not result.accepted
    assert result.kid == "op"
    assert "legacy" in result.reason and "sign-manifest" in result.reason


def test_envelope_signature_cannot_pass_as_manifest_signature(tmp_path):
    """Domain separation: canonical-JSON envelope bytes plus their signature, written
    as a manifest, do not verify (the manifest pre-image carries a fixed prefix)."""
    import base64

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from robot_md_gateway.canonical import canonical_json

    priv = Ed25519PrivateKey.generate()
    envelope = {"type": "INVOKE", "tool": "status.report", "envelope_signature": None}
    pre = canonical_json(envelope, exclude="envelope_signature")
    sig = base64.b64encode(priv.sign(pre)).decode()
    path = tmp_path / "ROBOT.md"
    path.write_text(pre.decode() + f"\n<!-- ROBOT-MD-SIG v=2 kid=op sig={sig} -->\n")
    result = verify_manifest(path, resolver=_resolver_for(priv, "op"))
    assert not result.accepted
    assert "did not verify" in result.reason


def test_v2_signature_roundtrip(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv = Ed25519PrivateKey.generate()
    path = tmp_path / "ROBOT.md"
    path.write_text(_sign_v2(priv, "---\nrrn: RRN-1\n---\n\n# ok", "op"))
    result = verify_manifest(path, resolver=_resolver_for(priv, "op"))
    assert result.accepted, result.reason
