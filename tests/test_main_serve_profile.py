"""`serve` profiles: hardened by default, compat as the opt-out, and a single
flag set to 0 turns just that check off."""

from __future__ import annotations

import logging

import pytest

from robot_md_gateway.__main__ import (
    HARDENED_FLAGS,
    _flag_from_env,
    _hitl_authorize_from_env,
    _hitl_from_manifest_from_env,
    _log_profile,
    _profile_from_env,
    _require_envelope_signature_from_env,
    _require_rrn_binding_from_env,
)

_ALL = (*HARDENED_FLAGS, "ROBOT_MD_REQUIRE_RRN_BINDING", "ROBOT_MD_GATEWAY_PROFILE")


@pytest.fixture(autouse=True)
def _clear(monkeypatch):
    for v in _ALL:
        monkeypatch.delenv(v, raising=False)


def _state():
    return (_require_envelope_signature_from_env(), _hitl_from_manifest_from_env(),
            _hitl_authorize_from_env()[0], _require_rrn_binding_from_env())


def test_the_default_is_hardened():
    assert _profile_from_env() == "hardened"
    assert _state() == (True, True, True, False)  # RRN binding needs an RRN ruri


def test_compat_keeps_the_old_defaults(monkeypatch):
    monkeypatch.setenv("ROBOT_MD_GATEWAY_PROFILE", "compat")
    assert _state() == (False, False, False, False)


def test_compat_still_takes_a_flag_turned_on(monkeypatch):
    monkeypatch.setenv("ROBOT_MD_GATEWAY_PROFILE", "compat")
    monkeypatch.setenv("ROBOT_MD_HITL_FROM_MANIFEST", "1")
    assert _state() == (False, True, False, False)


@pytest.mark.parametrize("off", ["0", "false", "no", "OFF", " off "])
def test_one_flag_can_be_turned_off_under_hardened(monkeypatch, off):
    monkeypatch.setenv("ROBOT_MD_REQUIRE_ENVELOPE_SIGNATURE", off)
    assert _state() == (False, True, True, False)


@pytest.mark.parametrize("junk", ["", "  ", "disabled", "maybe"])
def test_an_unreadable_value_keeps_the_hardened_default(monkeypatch, junk):
    monkeypatch.setenv("ROBOT_MD_REQUIRE_ENVELOPE_SIGNATURE", junk)
    assert _flag_from_env("ROBOT_MD_REQUIRE_ENVELOPE_SIGNATURE") is True


def test_an_unknown_profile_refuses_to_boot(monkeypatch):
    monkeypatch.setenv("ROBOT_MD_GATEWAY_PROFILE", "strict")
    with pytest.raises(SystemExit, match="hardened, compat"):
        _profile_from_env()


def test_boot_log_names_what_is_off(caplog):
    with caplog.at_level(logging.INFO, logger="robot_md_gateway.profile"):
        _log_profile("hardened", {"ROBOT_MD_REQUIRE_ENVELOPE_SIGNATURE": False,
                                  "ROBOT_MD_HITL_FROM_MANIFEST": True,
                                  "ROBOT_MD_HITL_REQUIRE_AUTHORIZE": True})
    warn = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert warn and "ROBOT_MD_REQUIRE_ENVELOPE_SIGNATURE" in warn[0].getMessage()
    assert "turned off by env" in warn[0].getMessage()


def test_serve_profile_flag_sets_the_env(monkeypatch):
    import robot_md_gateway.__main__ as m

    captured = {}

    def fake_run(*a, **k):
        captured["profile"] = m.os.environ.get("ROBOT_MD_GATEWAY_PROFILE")
        raise SystemExit(0)

    monkeypatch.setattr(m, "_profile_from_env", lambda: fake_run())
    monkeypatch.setattr("sys.argv", ["robot-md-gateway", "serve", "--profile", "compat"])
    with pytest.raises(SystemExit):
        m.main()
    assert captured["profile"] == "compat"
