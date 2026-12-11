"""cert/authorize.py re-exports rcan.hitl, and the gateway still agrees with
the rcan-py HiTL vectors.

``tests/fixtures/rcan_hitl/hitl-v1.json`` is a copy of rcan-py's
``tests/vectors/hitl/hitl-v1.json`` (format ``rcan-hitl-vectors/1``). Its keys
are throwaway test keys derived from published labels; never trust them
outside these vectors.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest
import rcan.hitl

from robot_md_gateway.canonical import canonical_json
from robot_md_gateway.cert import authorize

VECTORS = json.loads(
    (Path(__file__).parent.parent / "fixtures" / "rcan_hitl" / "hitl-v1.json").read_text("utf-8"))
MESSAGES = {c["name"]: c["message"] for c in VECTORS["signed_messages"]}


def test_vector_format():
    assert VECTORS["format"] == "rcan-hitl-vectors/1"


@pytest.mark.parametrize("name", authorize.__all__)
def test_old_import_path_is_the_rcan_hitl_object(name):
    assert getattr(authorize, name) is getattr(rcan.hitl, name)


def test_constants_unchanged():
    assert authorize.AUTHORIZE_MESSAGE_TYPE == 45
    assert authorize.THOUGHT_ID_PREFIX == "invoke-sha256:"
    assert authorize.DEFAULT_MAX_AGE_S == 300.0
    assert authorize.CLOCK_SKEW_S == 30.0


@pytest.mark.parametrize("case", VECTORS["thought_id_cases"], ids=lambda c: c["name"])
def test_thought_id_vectors_with_the_gateway_canonicalizer(case):
    """The gateway's own RFC 8785 encoder (graft-core where available) gives
    the same preimage bytes as rcan's, so the thought_id is the vector's."""
    bound = {k: case["envelope"].get(k)
             for k in ("msg_id", "ruri", "scope", "tool_name", "tool_args")}
    if bound["tool_args"] is None:
        bound["tool_args"] = {}
    raw = canonical_json(bound)
    assert raw == base64.b64decode(case["canonical_preimage_base64"])
    assert hashlib.sha256(raw).hexdigest() == case["sha256"]
    assert authorize.invoke_thought_id(case["envelope"]) == case["thought_id"]


def _approvers():
    return authorize.approvers_from_manifest(VECTORS["manifest_safety"])


def _pending_for(message: dict) -> dict:
    (pending,) = [m for m in MESSAGES.values()
                  if m["message_type"] == 10 and m["thought_id"] == message["thought_id"]]
    return pending


@pytest.mark.parametrize("name", [n for n, m in MESSAGES.items() if m["message_type"] == 45])
def test_signed_authorize_vectors_through_the_gateway_path(name):
    msg = MESSAGES[name]
    envelope = rcan.hitl.envelope_from_pending(_pending_for(msg))
    now = msg["timestamp_ms"] + 1000
    r = authorize.verify_authorize(msg, envelope=envelope, approvers=_approvers(), now_ms=now)
    want = msg["decision"] == "APPROVE" and name != "stranger_authorize"
    assert r.accepted is want, r.reason
    if want:
        assert r.thought_id == msg["thought_id"]
        assert r.principal_id == _approvers()[0].principal_id
        spent = authorize.SpentApprovals()
        keys = (f"authorize:{r.message_id}", f"thought:{r.thought_id}")
        assert spent.consume(keys, now_ms=now, until_ms=r.valid_until_ms)
        assert not spent.consume(keys, now_ms=now, until_ms=r.valid_until_ms)
    elif name == "stranger_authorize":
        assert "hitl_approvers" in r.reason
    else:
        assert "REJECT" in r.reason


def test_a_move_approval_older_than_30_s_is_refused():
    (case,) = [v for v in VECTORS["verdicts"] if v["name"] == "move_older_than_30s"]
    msg = MESSAGES[case["authorization"]]
    envelope = rcan.hitl.envelope_from_pending(MESSAGES[case["pending"]])
    r = authorize.verify_authorize(msg, envelope=envelope, approvers=_approvers(),
                                   now_ms=case["now_ms"], max_age_s=30.0)
    assert not r.accepted
    assert case["expect_reason_contains"] in r.reason


def test_a_changed_argument_voids_the_approval():
    msg = MESSAGES["plan_execute_authorize"]
    envelope = rcan.hitl.envelope_from_pending(_pending_for(msg))
    envelope["tool_args"] = {**envelope["tool_args"], "trust_tier": "L0_OBSERVE"}
    r = authorize.verify_authorize(msg, envelope=envelope, approvers=_approvers(),
                                   now_ms=msg["timestamp_ms"] + 1000)
    assert not r.accepted
    assert "thought_id" in r.reason


@pytest.mark.parametrize("bad", [-1, float("nan"), float("inf"), True])
def test_an_invalid_max_age_denies_and_never_widens(bad):
    msg = MESSAGES["plan_execute_authorize"]
    envelope = rcan.hitl.envelope_from_pending(_pending_for(msg))
    r = authorize.verify_authorize(msg, envelope=envelope, approvers=_approvers(),
                                   now_ms=msg["timestamp_ms"] + 1000, max_age_s=bad)
    assert not r.accepted and "max_age_s is invalid" in r.reason


def test_an_approver_with_another_purpose_is_refused():
    (case,) = VECTORS["manifest_safety_refused"]
    with pytest.raises(ValueError, match="purpose"):
        authorize.approvers_from_manifest(case["manifest_safety"])
