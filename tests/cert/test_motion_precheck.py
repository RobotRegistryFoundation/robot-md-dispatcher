"""Motion precheck (precheck.py): an operator-chosen command that must say yes
before anything moves.

What must hold:
- a request that moves is refused with a signed 403 (`motion_precheck`) when
  the command says no, and the actuator never hears it;
- a declared stop is never held up, and never even asks;
- a request that does not move never asks;
- a precheck that raises, times out or cannot start refuses (fail closed);
- the answer is reused for its TTL, then asked again.
"""

from __future__ import annotations

import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

from robot_md_gateway.__main__ import _motion_precheck_from_env
from robot_md_gateway.actuator import ActuatorOutcome
from robot_md_gateway.cert.audit import AuditChain
from robot_md_gateway.cert.policy import ToolAllowlist
from robot_md_gateway.precheck import CommandPrecheck

from .test_safe_stop_holds_the_machine import FakeClock, _app, _invoke, _reasons

TOOLS = ToolAllowlist(allowed_tools=("base.go", "base.stop", "base.state"))


class _Base:
    name, description, config_schema = "base", "a base", {}
    motion_capabilities = frozenset({"base.go"})
    stop_capabilities = frozenset({"base.stop"})

    def __init__(self):
        self.heard: list[str] = []

    def execute(self, *, envelope, manifest_path, tier, config):
        self.heard.append(envelope["tool_name"])
        return ActuatorOutcome(success=True, outcome_kind="executed", telemetry={})


class _Answer:
    """A precheck that answers as told and counts how often it is asked."""

    def __init__(self, ok=True, reason="ok", raises=None):
        self.ok, self.reason, self.raises, self.calls = ok, reason, raises, 0

    def __call__(self):
        self.calls += 1
        if self.raises:
            raise self.raises
        return self.ok, self.reason


def _built(precheck):
    base, chain = _Base(), AuditChain()
    app, _m, _c = _app(base, chain, tool_allowlist=TOOLS, motion_precheck=precheck)
    return app, base, chain


def test_a_no_refuses_the_motion_with_a_signed_deny():
    pre = _Answer(ok=False, reason="record #4 is waiting for a person")
    app, base, chain = _built(pre)
    with TestClient(app) as client:
        r = _invoke(client, "base.go")
    assert r.status_code == 403
    assert r.json()["detail"]["deny"] == "motion_precheck"
    assert r.json()["detail"]["reason"] == "record #4 is waiting for a person"
    assert base.heard == []
    assert _reasons(chain, "motion_precheck:") == ["motion_precheck: record #4 is waiting for a person"]


def test_a_yes_lets_the_motion_through():
    pre = _Answer(ok=True)
    app, base, _chain = _built(pre)
    with TestClient(app) as client:
        r = _invoke(client, "base.go")
    assert r.status_code == 200, r.text
    assert base.heard == ["base.go"] and pre.calls == 1


def test_a_stop_is_never_held_and_never_asks():
    pre = _Answer(ok=False, reason="no")
    app, base, _chain = _built(pre)
    with TestClient(app) as client:
        r = _invoke(client, "base.stop", scope="SAFETY")
    assert r.status_code == 200, r.text
    assert base.heard == ["base.stop"]
    assert pre.calls == 0


def test_a_request_that_does_not_move_never_asks():
    pre = _Answer(ok=False, reason="no")
    app, base, _chain = _built(pre)
    with TestClient(app) as client:
        r = _invoke(client, "base.state", scope="DISCOVER", token="read-token")
    assert pre.calls == 0
    assert r.status_code != 403 or r.json()["detail"].get("deny") != "motion_precheck"


def test_a_precheck_that_raises_refuses():
    app, base, _chain = _built(_Answer(raises=RuntimeError("boom")))
    with TestClient(app) as client:
        r = _invoke(client, "base.go")
    assert r.status_code == 403
    assert r.json()["detail"] == {**r.json()["detail"], "deny": "motion_precheck",
                                  "reason": "precheck failed: RuntimeError"}
    assert base.heard == []


def test_no_precheck_configured_changes_nothing():
    app, base, _chain = _built(None)
    with TestClient(app) as client:
        assert _invoke(client, "base.go").status_code == 200
    assert base.heard == ["base.go"]


# --------------------------------------------------------------------------- #
# CommandPrecheck
# --------------------------------------------------------------------------- #


def _py(code: str) -> list[str]:
    return [sys.executable, "-c", code]


def test_exit_zero_is_yes_anything_else_is_no_with_a_reason():
    assert CommandPrecheck(_py("pass"))() == (True, "ok")
    ok, why = CommandPrecheck(_py("import sys; print('{\"ok_to_run\": false, \"reason\": \"record #4 is waiting\"}'); sys.exit(1)"))()
    assert (ok, why) == (False, "record #4 is waiting")
    ok, why = CommandPrecheck(_py("import sys; sys.stderr.write('bad cell\\nmore'); sys.exit(3)"))()
    assert (ok, why) == (False, "bad cell")
    assert CommandPrecheck(_py("import sys; sys.exit(2)"))() == (False, "precheck exited 2")


def test_a_command_that_cannot_start_or_hangs_refuses():
    ok, why = CommandPrecheck(["/nonexistent/robot-gate", "change", "status"])()
    assert not ok and why.startswith("precheck could not run")
    ok, why = CommandPrecheck(_py("import time; time.sleep(5)"), timeout_s=0.2)()
    assert (ok, why) == (False, "precheck timed out after 0.2 s")


def test_the_answer_is_reused_for_its_ttl():
    calls = []

    def run(*a, **k):
        calls.append(1)
        return subprocess.CompletedProcess(a, 0, "", "")

    clock = FakeClock()
    pre = CommandPrecheck(["x"], ttl_s=2.0, clock=clock, run=run)
    pre(); pre()
    assert len(calls) == 1
    clock.advance(2.5)
    pre()
    assert len(calls) == 2


def test_an_empty_command_is_refused():
    with pytest.raises(ValueError):
        CommandPrecheck([])


# --------------------------------------------------------------------------- #
# The environment
# --------------------------------------------------------------------------- #


@pytest.fixture
def env(monkeypatch):
    monkeypatch.delenv("ROBOT_MD_MOTION_PRECHECK", raising=False)
    monkeypatch.delenv("ROBOT_MD_MOTION_PRECHECK_TTL_S", raising=False)
    return monkeypatch


def test_unset_or_blank_is_no_precheck(env):
    assert _motion_precheck_from_env() is None
    env.setenv("ROBOT_MD_MOTION_PRECHECK", "   ")
    assert _motion_precheck_from_env() is None


def test_a_command_is_split_like_a_shell(env):
    env.setenv("ROBOT_MD_MOTION_PRECHECK", "robot-gate change status --dir '/opt/robot gate/cell' --json")
    pre = _motion_precheck_from_env()
    assert pre.argv == ["robot-gate", "change", "status", "--dir", "/opt/robot gate/cell", "--json"]
    assert pre.ttl_s == 2.0


@pytest.mark.parametrize(("value", "ttl"), [("0.5", 0.5), ("0", 0.0), ("-1", 2.0), ("soon", 2.0), ("nan", 2.0)])
def test_ttl(env, value, ttl):
    env.setenv("ROBOT_MD_MOTION_PRECHECK", "true")
    env.setenv("ROBOT_MD_MOTION_PRECHECK_TTL_S", value)
    assert _motion_precheck_from_env().ttl_s == ttl


def test_an_unreadable_command_refuses_to_boot(env):
    env.setenv("ROBOT_MD_MOTION_PRECHECK", "robot-gate change status --dir '/opt/cell")
    with pytest.raises(SystemExit):
        _motion_precheck_from_env()
