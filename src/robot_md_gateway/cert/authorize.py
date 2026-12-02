"""RC-004 — a signed RCAN AUTHORIZE (§16.4) as a HiTL approval.

A HiTL-gated INVOKE can carry, in its ``authorization`` member, an RCAN
AUTHORIZE message (MessageType 45) signed under RCAN message-signing v1
(ML-DSA-65 + Ed25519, rcan-spec ``spec/message-signing-v1.md``). The gateway
accepts it when all of these hold:

* ``message_type`` is 45 and ``decision`` is ``APPROVE`` (``REJECT`` is a deny);
* ``ruri`` is the INVOKE's ``ruri``;
* ``thought_id`` is :func:`invoke_thought_id` of the INVOKE: a SHA-256 over the
  INVOKE's ``msg_id``, ``ruri``, ``scope``, ``tool_name`` and ``tool_args``.
  The AUTHORIZE schema admits no other members, and this is how one approval
  names exactly one command: change an argument and it no longer matches.
  :class:`SpentApprovals` then makes it good for one dispatch;
* ``timestamp_ms`` is at most ``max_age_s`` old and not in the future (beyond a
  small clock skew);
* the signer is one of the manifest's ``safety.hitl_approvers``, the robot
  owner's declaration of who may approve (§16.4: OWNER or above). An approver
  is pinned by its full Ed25519 public key and the SHA-256 of its full
  ML-DSA-65 public key, which the AUTHORIZE carries as ``pq_signing_pub``.
  ``pq_kid`` alone is 32 bits and is not trusted as an identity;
* ``principal_id`` is the approver's declared ``principal_id``;
* both signature halves verify (``rcan.message_signing.verify_message_v1``).

Manifest shape::

    safety:
      hitl_approvers:
        - principal_id: craig
          ed25519_pub: <base64, 32 bytes raw>
          pq_pub_sha256: <hex SHA-256 of the raw ML-DSA-65 public key>

``robot-md approver init`` writes such a key pair and prints its entry.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import math
import threading
from dataclasses import dataclass

from robot_md_gateway.canonical import canonical_json

#: RCAN MessageType of AUTHORIZE (rcan-spec §3.2, §16.4).
AUTHORIZE_MESSAGE_TYPE = 45

#: ``thought_id`` prefix for an approval of one INVOKE.
THOUGHT_ID_PREFIX = "invoke-sha256:"

#: The INVOKE members an approval binds.
_BOUND_MEMBERS = ("msg_id", "ruri", "scope", "tool_name", "tool_args")

#: How old an AUTHORIZE may be when it arrives (ROBOT_MD_HITL_AUTHORIZE_MAX_AGE_S).
DEFAULT_MAX_AGE_S = 300.0

#: Allowed clock skew for an AUTHORIZE timestamped slightly in the future.
CLOCK_SKEW_S = 30.0


def invoke_thought_id(envelope: dict) -> str:
    """The ``thought_id`` an AUTHORIZE for this INVOKE must carry.

    SHA-256 (hex) over the RFC 8785 canonical JSON of the INVOKE's ``msg_id``,
    ``ruri``, ``scope``, ``tool_name`` and ``tool_args`` (absent members as
    null; absent ``tool_args`` as ``{}``), prefixed ``invoke-sha256:``.
    """
    bound = {k: envelope.get(k) for k in _BOUND_MEMBERS}
    if bound["tool_args"] is None:
        bound["tool_args"] = {}
    return THOUGHT_ID_PREFIX + hashlib.sha256(canonical_json(bound)).hexdigest()


@dataclass(frozen=True)
class Approver:
    """One entry of a manifest's ``safety.hitl_approvers``."""

    principal_id: str
    ed25519_pub: bytes
    pq_pub_sha256: str


def approvers_from_manifest(safety: object) -> tuple[Approver, ...]:
    """Parse ``safety.hitl_approvers``. Raises ``ValueError`` on a malformed
    entry, so a typo in the owner's list fails closed instead of dropping an
    approver silently."""
    if safety is None:
        return ()
    if not isinstance(safety, dict):
        raise ValueError("safety must be a mapping")
    raw = safety.get("hitl_approvers")
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ValueError("safety.hitl_approvers must be a list")
    out: list[Approver] = []
    for i, entry in enumerate(raw):
        if not isinstance(entry, dict):
            raise ValueError(f"safety.hitl_approvers[{i}] must be a mapping")
        pid = entry.get("principal_id")
        ed = entry.get("ed25519_pub")
        pq = entry.get("pq_pub_sha256")
        if not isinstance(pid, str) or not pid.strip():
            raise ValueError(f"safety.hitl_approvers[{i}].principal_id is missing")
        try:
            ed_bytes = base64.b64decode(ed, validate=True) if isinstance(ed, str) else b""
        except (binascii.Error, ValueError):
            ed_bytes = b""
        if len(ed_bytes) != 32:
            raise ValueError(
                f"safety.hitl_approvers[{i}].ed25519_pub is not a 32-byte base64 key")
        if not (isinstance(pq, str) and len(pq) == 64
                and all(c in "0123456789abcdef" for c in pq.lower())):
            raise ValueError(
                f"safety.hitl_approvers[{i}].pq_pub_sha256 is not a SHA-256 hex digest")
        out.append(Approver(principal_id=pid, ed25519_pub=ed_bytes, pq_pub_sha256=pq.lower()))
    return tuple(out)


class SpentApprovals:
    """AUTHORIZE messages already used, so each approves one dispatch.

    The INVOKE replay cache runs only when envelope signatures are required;
    this runs whatever that setting. It holds an entry until the approval
    could no longer pass the age check anyway (its timestamp plus the max age
    plus clock skew), so it stays as small as the approvals of the last few
    minutes. Thread-safe: two concurrent requests with one approval cannot
    both consume it.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._until: dict[str, int] = {}

    def consume(self, keys: tuple[str, ...], *, now_ms: int, until_ms: int) -> bool:
        """Mark ``keys`` spent until ``until_ms``. False if any already is."""
        with self._lock:
            for k in [k for k, t in self._until.items() if t < now_ms]:
                del self._until[k]
            if any(k in self._until for k in keys):
                return False
            for k in keys:
                self._until[k] = until_ms
            return True

    def __len__(self) -> int:
        return len(self._until)


@dataclass(frozen=True)
class AuthorizeResult:
    accepted: bool
    reason: str
    principal_id: str | None = None
    message_id: str | None = None
    thought_id: str | None = None
    #: When this approval stops passing the age check (ms since the epoch).
    valid_until_ms: int | None = None


def _deny(reason: str) -> AuthorizeResult:
    return AuthorizeResult(accepted=False, reason=reason)


def verify_authorize(
    message: object,
    *,
    envelope: dict,
    approvers: tuple[Approver, ...],
    now_ms: int,
    max_age_s: float = DEFAULT_MAX_AGE_S,
) -> AuthorizeResult:
    """Check an AUTHORIZE against the INVOKE it rides on. Never raises."""
    try:
        return _verify(message, envelope=envelope, approvers=approvers,
                       now_ms=now_ms, max_age_s=max_age_s)
    except Exception as exc:  # malformed input is a deny, never a 500
        return _deny(f"AUTHORIZE could not be checked ({type(exc).__name__})")


def _verify(message, *, envelope, approvers, now_ms, max_age_s) -> AuthorizeResult:
    from rcan.message_signing import verify_message_v1

    if not isinstance(message, dict):
        return _deny("authorization must be an RCAN AUTHORIZE object")
    mt = message.get("message_type")
    if isinstance(mt, bool) or mt != AUTHORIZE_MESSAGE_TYPE:
        return _deny(f"authorization is not an AUTHORIZE (message_type {mt!r}, want 45)")
    decision = message.get("decision")
    if decision == "REJECT":
        return _deny("the operator's AUTHORIZE says REJECT")
    if decision != "APPROVE":
        return _deny(f"AUTHORIZE decision {decision!r} is not APPROVE")
    if message.get("ruri") != envelope.get("ruri"):
        return _deny("AUTHORIZE ruri does not match the INVOKE")
    want = invoke_thought_id(envelope)
    if message.get("thought_id") != want:
        return _deny("AUTHORIZE thought_id does not name this INVOKE "
                     "(msg_id, ruri, scope, tool_name and tool_args must match)")
    ts = message.get("timestamp_ms")
    if isinstance(ts, bool) or not isinstance(ts, int):
        return _deny("AUTHORIZE timestamp_ms is not an integer")
    if not (isinstance(max_age_s, (int, float)) and math.isfinite(max_age_s)):
        max_age_s = DEFAULT_MAX_AGE_S
    if ts > now_ms + CLOCK_SKEW_S * 1000:
        return _deny("AUTHORIZE timestamp_ms is in the future")
    if now_ms - ts > max_age_s * 1000:
        return _deny(f"AUTHORIZE is older than {max_age_s:g} s")
    message_id = message.get("message_id")
    if not isinstance(message_id, str) or not message_id:
        return _deny("AUTHORIZE message_id is missing")
    if not approvers:
        return _deny("the manifest declares no safety.hitl_approvers")
    sig = message.get("sig")
    pq_b64 = message.get("pq_signing_pub")
    if not isinstance(sig, dict) or not isinstance(pq_b64, str):
        return _deny("AUTHORIZE is not signed under RCAN message-signing v1 "
                     "with pq_signing_pub")
    pq_pub = base64.b64decode(pq_b64, validate=True)
    ed_b64 = sig.get("ed25519_pub")
    ed_pub = base64.b64decode(ed_b64, validate=True) if isinstance(ed_b64, str) else b""
    pq_hash = hashlib.sha256(pq_pub).hexdigest()
    approver = next((a for a in approvers
                     if a.ed25519_pub == ed_pub and a.pq_pub_sha256 == pq_hash), None)
    if approver is None:
        return _deny("AUTHORIZE signer is not one of the manifest's safety.hitl_approvers")
    if message.get("principal_id") != approver.principal_id:
        return _deny("AUTHORIZE principal_id is not the approver's declared principal_id")
    if not verify_message_v1(message, pq_pub, expected_ed25519_public=approver.ed25519_pub):
        return _deny("AUTHORIZE signature did not verify")
    return AuthorizeResult(accepted=True, reason="ok", principal_id=approver.principal_id,
                           message_id=message_id, thought_id=want,
                           valid_until_ms=int(ts + max_age_s * 1000 + CLOCK_SKEW_S * 1000))
