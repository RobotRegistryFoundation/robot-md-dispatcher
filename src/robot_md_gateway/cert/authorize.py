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

The implementation lives in ``rcan.hitl`` (rcan 3.11.0 and later), so the
gateway, robot-gate and the phone all verify an approval with the same code
and the same test vectors. This module re-exports it so that
``robot_md_gateway.cert.authorize`` keeps working for existing callers.
"""

from __future__ import annotations

from rcan.hitl import (
    AUTHORIZE_MESSAGE_TYPE,
    CLOCK_SKEW_S,
    DEFAULT_MAX_AGE_S,
    THOUGHT_ID_PREFIX,
    Approver,
    AuthorizeResult,
    SpentApprovals,
    approvers_from_manifest,
    invoke_thought_id,
    verify_authorize,
)

__all__ = [
    "AUTHORIZE_MESSAGE_TYPE",
    "CLOCK_SKEW_S",
    "DEFAULT_MAX_AGE_S",
    "THOUGHT_ID_PREFIX",
    "Approver",
    "AuthorizeResult",
    "SpentApprovals",
    "approvers_from_manifest",
    "invoke_thought_id",
    "verify_authorize",
]
