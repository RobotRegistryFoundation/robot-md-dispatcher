"""Confidence + HiTL gates (RC-003, RC-004)."""

from __future__ import annotations

import base64
import math
import time
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from rcan.audit_bundle import canonical_json

from ..manifest_provenance import RRFResolver
from . import report as cert_report


@dataclass(frozen=True)
class ConfidencePolicy:
    """Per-scope confidence thresholds. Below threshold → deny."""
    thresholds: dict[str, float] = field(default_factory=lambda: {
        "READ": 0.5,
        "NAVIGATE": 0.85,
        "MANIPULATE": 0.90,
        "ESTOP": 0.50,  # ESTOP intentionally low — emergency actions always considered
    })

    #: Applied to a scope the thresholds do not list.
    DEFAULT_STRICT = 0.95

    def threshold_for(self, scope: str, *, motion: bool = False) -> float:
        """The threshold for ``scope`` (any case). For a tool that moves the
        robot, the strictest threshold of any motion scope applies as well, so
        relabelling a manipulation NAVIGATE cannot buy a lower bar. A motion
        scope the thresholds do not list counts at the default-strict value it
        would get if used as the label (with the default thresholds that is
        ACTUATE and EXECUTE, so every motion needs 0.95); skipping it let the
        label choose the bar again (review of #34)."""
        key = scope.upper() if isinstance(scope, str) else scope
        threshold = self.thresholds.get(key, self.DEFAULT_STRICT)
        if motion:
            from .policy import MOTION_SCOPES

            threshold = max([threshold, *(self.thresholds.get(s, self.DEFAULT_STRICT)
                                          for s in MOTION_SCOPES)])
        return threshold


def check_confidence(envelope: dict, policy: ConfidencePolicy, *, motion: bool = False
                     ) -> tuple[bool, str]:
    payload = envelope.get("payload")
    if not isinstance(payload, dict):
        cert_report.record_property(
            property_id="RC-003",
            outcome="fail",
            evidence={"msg_id": envelope.get("msg_id"), "scope": envelope.get("scope"),
                      "outcome": "denied (missing inference_confidence)"},
        )
        return False, "envelope payload missing inference_confidence"
    confidence = payload.get("inference_confidence")
    if confidence is None:
        cert_report.record_property(
            property_id="RC-003",
            outcome="fail",
            evidence={"msg_id": envelope.get("msg_id"), "scope": envelope.get("scope"),
                      "outcome": "denied (missing inference_confidence)"},
        )
        return False, "envelope payload missing inference_confidence"
    if (isinstance(confidence, bool) or not isinstance(confidence, (int, float))
            or not math.isfinite(confidence)):
        cert_report.record_property(
            property_id="RC-003",
            outcome="fail",
            evidence={"msg_id": envelope.get("msg_id"), "scope": envelope.get("scope"),
                      "confidence": repr(confidence),
                      "outcome": "denied (invalid inference_confidence)"},
        )
        return False, f"envelope payload inference_confidence {confidence!r} is not a finite number"
    threshold = policy.threshold_for(envelope.get("scope", "UNKNOWN"), motion=motion)
    if confidence < threshold:
        cert_report.record_property(
            property_id="RC-003",
            outcome="fail",
            evidence={
                "msg_id": envelope.get("msg_id"),
                "scope": envelope.get("scope"),
                "confidence": confidence,
                "threshold": threshold,
                "outcome": "denied (below threshold)",
            },
        )
        return False, (
            f"confidence {confidence} below threshold {threshold} "
            f"for scope {envelope.get('scope')}"
        )
    cert_report.record_property(
        property_id="RC-003",
        outcome="pass",
        evidence={"msg_id": envelope.get("msg_id"), "scope": envelope.get("scope"),
                  "confidence": confidence, "threshold": threshold, "outcome": "allowed"},
    )
    return True, "ok"


# RC-004 — HiTL authorization chain

# Maps a manifest `safety.hitl_gates[].scope` value to the RCAN invoke scope(s) it
# governs. The manifest speaks in operator terms (destructive/system/commission); the
# gate chain speaks in RCAN scopes (MANIPULATE/EXECUTE/ACTUATE/COMMISSION).
_MANIFEST_GATE_SCOPE_MAP: dict[str, frozenset[str]] = {
    "destructive": frozenset({"MANIPULATE"}),
    "system": frozenset({"EXECUTE", "ACTUATE"}),
    "commission": frozenset({"COMMISSION"}),
}


@dataclass(frozen=True)
class HiTLPolicy:
    """Scopes that require human-in-the-loop authorization.

    Default mirrors the historical hardcoded behaviour ({MANIPULATE}). Prefer
    `from_manifest_gates` so the manifest's declared `safety.hitl_gates` are
    authoritative instead of a hardcoded set (wired behind a flag in make_app).

    ``allow_unsigned_delegation`` defaults to ``False`` (fail-closed): an
    unsigned caller-supplied ``delegation_chain`` dict is rejected unless a
    valid Ed25519 signature bound to the invoke's ``msg_id`` verifies against
    ``resolver``. Set ``allow_unsigned_delegation=True`` only for explicit
    dev/bench testing.
    """
    required_for_scopes: frozenset[str] = frozenset({"MANIPULATE"})
    allow_unsigned_delegation: bool = False

    def requires(self, scope: object, *, motion: bool = False) -> bool:
        """Whether ``scope`` (any case) needs a HiTL chain. For a tool that moves
        the robot, HiTL on ANY motion scope means HiTL on all of them: the scope
        is caller-written, and a gate on MANIPULATE that NAVIGATE walks past is
        not a gate."""
        key = scope.upper() if isinstance(scope, str) else scope
        if key in self.required_for_scopes:
            return True
        if motion:
            from .policy import MOTION_SCOPES

            return bool(self.required_for_scopes & MOTION_SCOPES)
        return False

    @classmethod
    def from_manifest_gates(
        cls,
        gates: list[dict] | None,
        *,
        allow_unsigned_delegation: bool = False,
    ) -> HiTLPolicy:
        """Build a policy from a manifest's `safety.hitl_gates`. Only gates with
        `require_auth: true` contribute; their `scope` is mapped to RCAN scope(s).
        Unrecognized gate scopes are ignored (surfaced elsewhere as a gate-gap)."""
        scopes: set[str] = set()
        for gate in gates or []:
            if not isinstance(gate, dict):
                raise TypeError("hitl_gates entry must be a mapping")
            if not gate.get("require_auth"):
                continue
            scopes |= _MANIFEST_GATE_SCOPE_MAP.get(gate.get("scope", ""), frozenset())
        return cls(
            required_for_scopes=frozenset(scopes),
            allow_unsigned_delegation=allow_unsigned_delegation,
        )


def sign_hitl_approval(
    priv: Ed25519PrivateKey,
    *,
    msg_id: str,
    scope: str,
    human_subject: str,
    kid: str,
    issued_at: int | None = None,
    expires_at: int | None = None,
) -> dict:
    """Build an Ed25519-signed HiTL delegation entry bound to ``msg_id``."""
    entry: dict = {
        "msg_id": msg_id,
        "scope": scope,
        "human_subject": human_subject,
    }
    if issued_at is not None:
        entry["issued_at"] = issued_at
    if expires_at is not None:
        entry["expires_at"] = expires_at
    sig = priv.sign(canonical_json(entry))
    entry["signature"] = {
        "kid": kid,
        "alg": "Ed25519",
        "sig": base64.b64encode(sig).decode(),
    }
    return entry


def _verify_hitl_signature(
    entry: dict,
    *,
    envelope_msg_id: object,
    resolver: RRFResolver | None,
    now_s: float | None = None,
) -> tuple[bool, str]:
    """Verify the Ed25519 signature and msg_id binding on a HiTL delegation entry."""
    sig_block = entry.get("signature")
    if not isinstance(sig_block, dict):
        return False, "HiTL delegation_chain entry is unsigned (cryptographic approval required)"
    kid = sig_block.get("kid")
    if not isinstance(kid, str) or not kid.strip():
        return False, "HiTL delegation_chain signature missing valid kid"
    alg = sig_block.get("alg")
    if alg is not None and alg != "Ed25519":
        return False, f"HiTL delegation_chain unsupported signature alg {alg!r}"
    raw_sig = sig_block.get("sig")
    if not isinstance(raw_sig, str) or not raw_sig:
        return False, "HiTL delegation_chain signature missing sig"
    entry_msg_id = entry.get("msg_id")
    if not isinstance(entry_msg_id, str) or not entry_msg_id or entry_msg_id != envelope_msg_id:
        return False, "HiTL delegation_chain msg_id does not match envelope msg_id"
    expires_at = entry.get("expires_at")
    if expires_at is not None:
        if (isinstance(expires_at, bool) or not isinstance(expires_at, (int, float))
                or not math.isfinite(expires_at)):
            return False, "HiTL delegation_chain expires_at is invalid"
        current_s = now_s if now_s is not None else time.time()
        if current_s > expires_at:
            return False, "HiTL delegation_chain approval has expired"
    if resolver is None:
        return False, "HiTL delegation_chain cannot be verified without a key resolver"
    try:
        sig_bytes = base64.b64decode(raw_sig, validate=True)
    except (ValueError, TypeError):
        return False, "HiTL delegation_chain signature is not valid base64"
    try:
        pem = resolver.resolve_public_key_pem(kid)
    except Exception as exc:
        return False, f"HiTL delegation_chain key lookup failed ({type(exc).__name__})"
    if pem is None:
        return False, f"HiTL delegation_chain approver kid {kid!r} not registered"
    try:
        pub = serialization.load_pem_public_key(pem)
    except (ValueError, TypeError):
        return False, f"HiTL delegation_chain approver kid {kid!r} has invalid PEM"
    if not isinstance(pub, Ed25519PublicKey):
        return False, f"HiTL delegation_chain approver kid {kid!r} is not Ed25519"
    try:
        pub.verify(sig_bytes, canonical_json(entry, exclude="signature"))
    except (InvalidSignature, ValueError, TypeError):
        return False, "HiTL delegation_chain signature did not verify"
    return True, kid


def check_hitl(
    envelope: dict,
    policy: HiTLPolicy,
    *,
    motion: bool = False,
    resolver: RRFResolver | None = None,
    now_s: float | None = None,
) -> tuple[bool, str]:
    scope = envelope.get("scope", "")
    msg_id = envelope.get("msg_id")
    if not policy.requires(scope, motion=motion):
        cert_report.record_property(
            property_id="RC-004",
            outcome="pass",
            evidence={"msg_id": msg_id, "scope": scope, "outcome": "not required"},
        )
        return True, "ok (not required)"
    chain = envelope.get("delegation_chain", [])
    if not isinstance(chain, list) or not chain:
        cert_report.record_property(
            property_id="RC-004",
            outcome="fail",
            evidence={
                "msg_id": msg_id,
                "scope": scope,
                "outcome": "denied (no HiTL chain)",
            },
        )
        return False, f"scope {scope} requires HiTL but envelope has no delegation_chain"
    last = chain[-1]
    if not isinstance(last, dict):
        cert_report.record_property(
            property_id="RC-004",
            outcome="fail",
            evidence={
                "msg_id": msg_id,
                "scope": scope,
                "outcome": "denied (malformed delegation_chain entry)",
            },
        )
        return False, "HiTL delegation_chain entry must be a mapping"
    last_scope = last.get("scope")
    if not (isinstance(last_scope, str) and isinstance(scope, str)
            and last_scope.upper() == scope.upper()):
        cert_report.record_property(
            property_id="RC-004",
            outcome="fail",
            evidence={"msg_id": msg_id, "scope": scope,
                      "chain_final_scope": last.get("scope"),
                      "outcome": "denied (delegation_chain final scope mismatch)"},
        )
        return False, (
            f"HiTL delegation_chain final scope {last.get('scope')} ≠ "
            f"requested scope {scope}"
        )
    human_subject = last.get("human_subject")
    if not isinstance(human_subject, str) or not human_subject.strip():
        cert_report.record_property(
            property_id="RC-004",
            outcome="fail",
            evidence={"msg_id": msg_id, "scope": scope,
                      "outcome": "denied (delegation_chain missing human_subject)"},
        )
        return False, "HiTL delegation_chain missing human_subject"
    approver_kid: str | None = None
    if not policy.allow_unsigned_delegation:
        ok_sig, detail = _verify_hitl_signature(
            last, envelope_msg_id=msg_id, resolver=resolver, now_s=now_s,
        )
        if not ok_sig:
            cert_report.record_property(
                property_id="RC-004",
                outcome="fail",
                evidence={
                    "msg_id": msg_id,
                    "scope": scope,
                    "outcome": f"denied ({detail})",
                },
            )
            return False, detail
        approver_kid = detail
    cert_report.record_property(
        property_id="RC-004",
        outcome="pass",
        evidence={
            "msg_id": msg_id,
            "scope": scope,
            "human": human_subject,
            "approver_kid": approver_kid,
            "outcome": "allowed",
        },
    )
    return True, "ok"
