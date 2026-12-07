"""Manifest provenance verification for cert properties MF-001 / MF-002.

Reads a ROBOT.md, extracts its signature footer, resolves the signing
key via an RRF resolver, and verifies the body signature. Returns a typed
result.

Signature footers:

    <!-- ROBOT-MD-SIG v=3 kid=<kid> pq_kid=<8 hex> sig=pqc-hybrid-v1.<ed25519>.<ml-dsa> -->
    <!-- ROBOT-MD-SIG v=2 kid=<kid> sig=<base64> -->

v3 is pqc-hybrid-v1: Ed25519 and ML-DSA-65 (FIPS 204) over the same bytes,
both halves base64url without padding. Both must verify, against the keys the
resolver holds for ``kid``. v2 is Ed25519 only; it still verifies, reported as
"classical signature only", except (a) when the signer's key on record has an
ML-DSA-65 half (no downgrade: a v3 footer stripped to its Ed25519 half and
relabelled v2 must not pass), and (b) when the caller requires v3.

Both versions sign the same bytes: ``MANIFEST_SIG_CONTEXT`` followed by the
body, the file's content up to (but not including) the newline that
immediately precedes the footer comment. The prefix is domain separation: the
same key may sign INVOKE envelopes, whose pre-image is canonical JSON, and
without it an envelope and its signature could be replayed as a manifest whose
body is that JSON. `robot-md sign-manifest` (robot_md.manifest_sig) is the
producer; keep the two in lock-step.

The earlier unversioned footer (``ROBOT-MD-SIG kid=.. sig=..``, signature over
the bare body) is recognised and refused with a reason that says to re-sign.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .pq import CLASSICAL_ONLY, ED25519_ALG, PQC_HYBRID_ALG, resolve_ml_dsa_pub, verify_detached

#: Domain-separation prefix of the manifest signature pre-image. Must match
#: robot_md.manifest_sig.MANIFEST_SIG_CONTEXT byte for byte. v3 signs the same
#: bytes as v2 (only the signature changes), so the prefix keeps its v2 name.
MANIFEST_SIG_CONTEXT = b"robot-md/manifest-signature/v2\n"

#: Footer version of a pqc-hybrid-v1 manifest signature.
MANIFEST_SIG_VERSION_HYBRID = "3"
#: Footer version of an Ed25519-only manifest signature.
MANIFEST_SIG_VERSION_CLASSICAL = "2"

# Must match robot_md.manifest_sig._SIG_RE byte for byte.
_SIG_RE = re.compile(
    r"\n<!--\s*ROBOT-MD-SIG\s+(?:v=(?P<v>\d+)\s+)?kid=(?P<kid>\S+)"
    r"(?:\s+pq_kid=(?P<pq_kid>[0-9a-f]{8}))?"
    r"\s+sig=(?P<sig>[A-Za-z0-9+/=._-]+)\s*-->\s*\Z",
)


@runtime_checkable
class RRFResolver(Protocol):
    """Minimal interface for the RRF public-key lookup."""

    def resolve_public_key_pem(self, kid: str) -> bytes | None: ...


@dataclass(frozen=True)
class ManifestProvenanceResult:
    accepted: bool
    kid: str | None
    reason: str
    #: ``pqc-hybrid-v1`` or ``ed25519`` (classical signature only) when accepted.
    profile: str | None = None

    @property
    def classical_only(self) -> bool:
        return self.accepted and self.profile == "ed25519"


def verify_manifest(
    path: Path, *, resolver: RRFResolver, require_pq: bool = False,
) -> ManifestProvenanceResult:
    """Verify ``path``'s footer. ``require_pq`` refuses v2 (classical) footers."""
    try:
        text = path.read_text()
    except (OSError, ValueError) as exc:
        # ValueError covers UnicodeDecodeError: one non-UTF-8 byte in a
        # hand-edited ROBOT.md used to escape as a 500 (review of #35, finding 1).
        # An unreadable manifest_path is a caller-supplied value: a missing file,
        # a directory, or an empty string must fail closed as an audited, signed
        # DENY — never an unhandled 500, which yields no receipt and no audit
        # entry (and which clients such as the iOS app cannot consume at all).
        return ManifestProvenanceResult(
            accepted=False, kid=None,
            reason=f"manifest unreadable: {type(exc).__name__}",
        )
    match = _SIG_RE.search(text)
    if match is None:
        return ManifestProvenanceResult(
            accepted=False, kid=None,
            reason="no ROBOT-MD-SIG footer (signature absent)",
        )
    kid = match.group("kid")
    version = match.group("v")
    if version is None:
        return ManifestProvenanceResult(
            accepted=False, kid=kid,
            reason="legacy ROBOT-MD-SIG footer (no v=2, signature not domain-separated); "
            "re-sign with `robot-md sign-manifest`",
        )
    if version == MANIFEST_SIG_VERSION_HYBRID:
        alg = PQC_HYBRID_ALG
        if match.group("pq_kid") is None:
            return ManifestProvenanceResult(
                accepted=False, kid=kid, reason="v=3 footer carries no pq_kid",
            )
    elif version == MANIFEST_SIG_VERSION_CLASSICAL:
        alg = ED25519_ALG
        if match.group("pq_kid") is not None or match.group("sig").startswith(PQC_HYBRID_ALG):
            return ManifestProvenanceResult(
                accepted=False, kid=kid, reason="v=2 footer carries a hybrid signature",
            )
    else:
        return ManifestProvenanceResult(
            accepted=False, kid=kid,
            reason=f"unknown ROBOT-MD-SIG footer version v={version}",
        )
    body = MANIFEST_SIG_CONTEXT + text[: match.start()].encode("utf-8")

    pub_pem = resolver.resolve_public_key_pem(kid)
    if pub_pem is None:
        return ManifestProvenanceResult(
            accepted=False, kid=kid,
            reason=f"signing kid {kid} not registered with resolver",
        )

    try:
        pub = serialization.load_pem_public_key(pub_pem)
    except ValueError as exc:
        return ManifestProvenanceResult(
            accepted=False, kid=kid,
            reason=f"public key PEM invalid: {exc}",
        )
    if not isinstance(pub, Ed25519PublicKey):
        return ManifestProvenanceResult(
            accepted=False, kid=kid,
            reason="public key is not Ed25519",
        )
    try:
        ml_dsa_pub = resolve_ml_dsa_pub(resolver, kid)
    except ValueError as exc:
        return ManifestProvenanceResult(accepted=False, kid=kid, reason=str(exc))

    checked = verify_detached(
        alg=alg, value=match.group("sig"), message=body, ed25519_pub=pub,
        ml_dsa_pub=ml_dsa_pub, pq_kid=match.group("pq_kid"), require_pq=require_pq,
        legacy_b64_validate=False,
    )
    if not checked.ok:
        reason = checked.reason
        if reason == "signature did not verify":
            reason = "signature did not verify against the body"
        elif version == MANIFEST_SIG_VERSION_CLASSICAL and require_pq and ml_dsa_pub is None:
            reason = (f"v=2 footer is {CLASSICAL_ONLY}; this gateway requires a v=3 "
                      f"({PQC_HYBRID_ALG}) footer: re-sign with `robot-md sign-manifest`")
        return ManifestProvenanceResult(accepted=False, kid=kid, reason=reason)
    return ManifestProvenanceResult(
        accepted=True, kid=kid,
        reason="ok" if checked.profile == PQC_HYBRID_ALG else f"ok ({CLASSICAL_ONLY})",
        profile=checked.profile,
    )
