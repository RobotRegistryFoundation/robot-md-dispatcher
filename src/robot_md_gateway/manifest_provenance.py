"""Manifest provenance verification for cert properties MF-001 / MF-002.

Reads a ROBOT.md, extracts its signature footer, resolves the signing
key's public-key PEM via an RRF resolver, and verifies the body
signature. Returns a typed result.

Signature footer format (transitional — robot-md's spec/v0.2-design.md
describes a detached .sig that nothing implements yet):

    <!-- ROBOT-MD-SIG v=2 kid=<kid> sig=<base64> -->

The signature covers ``MANIFEST_SIG_CONTEXT`` followed by the body: the file's
content up to (but not including) the newline that immediately precedes the
footer comment. The prefix is domain separation: the same Ed25519 key may sign
INVOKE envelopes, whose pre-image is canonical JSON, and without it an envelope
and its signature could be replayed as a manifest whose body is that JSON.
`robot-md sign-manifest` (robot_md.manifest_sig) is the producer; keep the two
in lock-step.

The earlier unversioned footer (``ROBOT-MD-SIG kid=.. sig=..``, signature over
the bare body) is recognised and refused with a reason that says to re-sign.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

#: Domain-separation prefix of the manifest signature pre-image. Must match
#: robot_md.manifest_sig.MANIFEST_SIG_CONTEXT byte for byte.
MANIFEST_SIG_CONTEXT = b"robot-md/manifest-signature/v2\n"

_SIG_RE = re.compile(
    r"\n<!--\s*ROBOT-MD-SIG\s+(?:v=(?P<v>\d+)\s+)?kid=(?P<kid>\S+)"
    r"\s+sig=(?P<sig>[A-Za-z0-9+/=]+)\s*-->\s*\Z",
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


def verify_manifest(path: Path, *, resolver: RRFResolver) -> ManifestProvenanceResult:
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
    if match.group("v") != "2":
        return ManifestProvenanceResult(
            accepted=False, kid=kid,
            reason="legacy ROBOT-MD-SIG footer (no v=2, signature not domain-separated); "
            "re-sign with `robot-md sign-manifest`",
        )
    try:
        sig = base64.b64decode(match.group("sig"))
    except ValueError:  # binascii.Error: bad padding in a hand-edited footer
        return ManifestProvenanceResult(
            accepted=False, kid=kid, reason="signature is not valid base64",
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
        pub.verify(sig, body)
    except InvalidSignature:
        return ManifestProvenanceResult(
            accepted=False, kid=kid,
            reason="signature did not verify against the body",
        )
    return ManifestProvenanceResult(accepted=True, kid=kid, reason="ok")
