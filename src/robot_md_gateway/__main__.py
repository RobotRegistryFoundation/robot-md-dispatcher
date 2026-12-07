from __future__ import annotations

import argparse
import logging
import os
import re
import sys
from pathlib import Path

from .cert.policy import ToolAllowlist

_TRUTHY = {"1", "true", "yes", "on"}


def _validate_actuator_config(*, actuator_instance: object, config: dict) -> None:
    """Validate the actuator's config dict against its config_schema.

    Raises jsonschema.ValidationError on mismatch. No-op when config_schema
    is empty.
    """
    import jsonschema

    schema = getattr(actuator_instance, "config_schema", None) or {}
    if not schema:
        return
    jsonschema.validate(instance=config, schema=schema)


#: `serve` profiles. ``hardened`` (the default since 0.5.0a15) turns on the
#: checks a deployed robot should have; ``compat`` keeps the pre-a15 defaults
#: (every one of them off) for a gateway that cannot meet them yet.
PROFILES = ("hardened", "compat")
#: What ``hardened`` turns on. RRN binding is not here: it needs an
#: ``rcan://RRN-.../...`` ruri, and robot-md's invoke sends a registry ruri.
HARDENED_FLAGS = (
    "ROBOT_MD_REQUIRE_ENVELOPE_SIGNATURE",
    "ROBOT_MD_HITL_FROM_MANIFEST",
    "ROBOT_MD_HITL_REQUIRE_AUTHORIZE",
)
_FALSY = frozenset({"0", "false", "no", "off"})


def _profile_from_env() -> str:
    """ROBOT_MD_GATEWAY_PROFILE: hardened (default) or compat.

    An unknown value refuses to boot rather than guess which one was meant."""
    raw = os.environ.get("ROBOT_MD_GATEWAY_PROFILE", "").strip().lower()
    if not raw:
        return "hardened"
    if raw not in PROFILES:
        raise SystemExit(
            f"ROBOT_MD_GATEWAY_PROFILE={raw!r}: use one of {', '.join(PROFILES)}")
    return raw


def _flag_from_env(name: str) -> bool:
    """A boolean env flag whose default is the profile's.

    Set to 1/true/yes/on: on. Set to 0/false/no/off: off, whatever the profile
    (that is the per-flag opt-out). Unset, blank or anything else: on under
    ``hardened`` for the flags it names, off otherwise.
    """
    raw = os.environ.get(name, "").strip().lower()
    if raw in _TRUTHY:
        return True
    if raw in _FALSY:
        return False
    return name in HARDENED_FLAGS and _profile_from_env() == "hardened"


def _require_envelope_signature_from_env() -> bool:
    """ROBOT_MD_REQUIRE_ENVELOPE_SIGNATURE; on by default under the hardened
    profile. Off: the gateway records a caller's signature but does not
    require one."""
    return _flag_from_env("ROBOT_MD_REQUIRE_ENVELOPE_SIGNATURE")


def _hitl_from_manifest_from_env() -> bool:
    """ROBOT_MD_HITL_FROM_MANIFEST; on by default under the hardened profile.

    When on, make_app builds the HiTL policy from the manifest's declared
    `safety.hitl_gates` (B3) instead of the hardcoded set.
    """
    return _flag_from_env("ROBOT_MD_HITL_FROM_MANIFEST")


def _hitl_authorize_from_env() -> tuple[bool, float | None]:
    """Read ROBOT_MD_HITL_REQUIRE_AUTHORIZE (default off) and
    ROBOT_MD_HITL_AUTHORIZE_MAX_AGE_S (default 300).

    Off: a HiTL-gated INVOKE passes with a signed RCAN AUTHORIZE or the older
    unsigned delegation_chain. On (the hardened profile's default): only a
    signed AUTHORIZE from one of the manifest's safety.hitl_approvers. A max
    age that is not a positive number falls back to the default.
    """
    require = _flag_from_env("ROBOT_MD_HITL_REQUIRE_AUTHORIZE")
    raw = os.environ.get("ROBOT_MD_HITL_AUTHORIZE_MAX_AGE_S", "").strip()
    max_age: float | None = None
    if raw:
        try:
            parsed = float(raw)
        except ValueError:
            parsed = -1.0
        if 0 < parsed < float("inf"):
            max_age = parsed
        else:
            logging.getLogger(__name__).warning(
                "ROBOT_MD_HITL_AUTHORIZE_MAX_AGE_S=%r is not a positive number; using 300", raw)
    return require, max_age


def _motion_precheck_from_env():
    """Read ROBOT_MD_MOTION_PRECHECK (a command line) and ROBOT_MD_MOTION_PRECHECK_TTL_S.

    Unset or blank: no precheck (None). Set: every request that moves runs the
    command first and is refused unless it exits 0 (precheck.py). The TTL is
    how long an answer is reused; unparseable or negative falls back to 2 s.
    A command that cannot be split (an unclosed quote) refuses to boot: an
    operator who asked for a precheck must not get a gateway without one.
    """
    from .precheck import CommandPrecheck

    command = os.environ.get("ROBOT_MD_MOTION_PRECHECK", "").strip()
    if not command:
        return None
    try:
        ttl = float(os.environ.get("ROBOT_MD_MOTION_PRECHECK_TTL_S", "2"))
        if ttl < 0 or ttl != ttl:
            ttl = 2.0
    except ValueError:
        ttl = 2.0
    try:
        return CommandPrecheck.from_string(command, ttl_s=ttl)
    except ValueError as exc:
        raise SystemExit(f"ROBOT_MD_MOTION_PRECHECK could not be read: {exc}") from None


def _log_profile(profile: str, flags: dict[str, bool]) -> None:
    """Say at boot which checks are on, and which hardened ones were turned off."""
    log = logging.getLogger("robot_md_gateway.profile")
    on = [k for k, v in flags.items() if v]
    off = [k for k in HARDENED_FLAGS if not flags.get(k)]
    log.info("profile %s: on: %s", profile, ", ".join(on) or "none")
    if off:
        log.warning("profile %s: OFF: %s. Callers are trusted further than a hardened "
                    "gateway trusts them%s", profile, ", ".join(off),
                    "" if profile == "compat" else " (turned off by env)")


def _require_rrn_binding_from_env() -> bool:
    """Read ROBOT_MD_REQUIRE_RRN_BINDING from env. Defaults to False.

    When on, the gate chain requires the envelope ruri's RRN to match the
    manifest's `metadata.rrn` (B4, fail-closed 403). Off preserves the receiver's
    development-mode default.
    """
    return os.environ.get("ROBOT_MD_REQUIRE_RRN_BINDING", "").strip().lower() in _TRUTHY


def _require_pq_from_env() -> bool:
    """Read ROBOT_MD_REQUIRE_PQ from env. Defaults to False.

    When on, the gateway refuses every classical (Ed25519-only) signature it
    checks: a v=2 manifest footer, and an envelope whose ``alg`` is not
    ``pqc-hybrid-v1``. With it off those still verify, reported as "classical
    signature only", unless the signer's key on record has an ML-DSA-65 half,
    which is refused either way (no downgrade). Not part of the hardened
    profile: turn it on once every manifest and client on this robot signs
    pqc-hybrid-v1.
    """
    return os.environ.get("ROBOT_MD_REQUIRE_PQ", "").strip().lower() in _TRUTHY


def _pinned_manifest_from_env() -> Path | None:
    """Read ROBOT_MD_PATH as the manifest the receiver PINS (#29).

    Set (the deployed gateway.env sets it, and `serve --robot-md` does too) ->
    the receiver denies, 403 and audited, any envelope whose manifest_path
    resolves anywhere else. Unset -> no pin, the old trust-the-envelope
    behavior, which is only safe on a bench.
    """
    raw = os.environ.get("ROBOT_MD_PATH", "").strip()
    return Path(raw) if raw else None


def _freshness_policy_from_env():
    """Build the envelope freshness policy from env. Generous by default.

    ROBOT_MD_ENVELOPE_MAX_SKEW_S  - half-width of the acceptance window in
                                    seconds (default 300, both directions).
    ROBOT_MD_REQUIRE_ENVELOPE_TIMESTAMP - when true, an envelope with no
                                    `timestamp_ms` is denied instead of being
                                    let through unchecked. OFF by default: the
                                    iOS client signs the field, the bring-up
                                    harness and older CLI signers do not send
                                    it at all, and refusing them all would be a
                                    silent break for a check they never had.

    An unparseable skew value falls back to the default rather than refusing to
    boot; a gateway that will not start is a gateway an operator starts without
    the check.

    So does a skew of zero or less, and that one is the sharper foot-gun: the
    window is a half-width compared with ``abs(skew)``, so 0 denies every
    envelope that carries a timestamp at all, and a negative value denies all
    of them unconditionally. An operator typing 0 means "turn the window off",
    which is the opposite of what it would do, and the failure would look like
    a robot that stopped answering the phone. Fall back and say so.
    """
    from .cert.envelope import FreshnessPolicy

    log = logging.getLogger(__name__)
    raw = os.environ.get("ROBOT_MD_ENVELOPE_MAX_SKEW_S", "").strip()
    try:
        max_skew_s = float(raw) if raw else 300.0
    except ValueError:
        log.warning(
            "ROBOT_MD_ENVELOPE_MAX_SKEW_S=%r is not a number; using 300s", raw,
        )
        max_skew_s = 300.0
    if max_skew_s <= 0:
        log.warning(
            "ROBOT_MD_ENVELOPE_MAX_SKEW_S=%r is not positive; that would deny "
            "every envelope carrying a timestamp_ms. Using 300s. To accept an "
            "envelope of any age, leave ROBOT_MD_REQUIRE_ENVELOPE_TIMESTAMP "
            "off and do not send timestamp_ms.",
            raw,
        )
        max_skew_s = 300.0
    require = os.environ.get(
        "ROBOT_MD_REQUIRE_ENVELOPE_TIMESTAMP", "",
    ).strip().lower() in _TRUTHY
    return FreshnessPolicy(max_skew_s=max_skew_s, require_timestamp=require)


def _build_tool_allowlist_from_env() -> ToolAllowlist | None:
    """Read ROBOT_MD_TOOL_ALLOWLIST (comma-separated) into a ToolAllowlist.

    Returns None when the env var is unset, empty, or contains only whitespace.
    Operators wire this via /etc/robot-md-gateway/gateway.env (or equivalent),
    e.g.: ROBOT_MD_TOOL_ALLOWLIST=mcp__robot__execute_capability,mcp__robot__render
    Empty/whitespace entries between commas are dropped silently.
    """
    raw = os.environ.get("ROBOT_MD_TOOL_ALLOWLIST")
    if not raw:
        return None
    tools = tuple(t.strip() for t in raw.split(",") if t.strip())
    if not tools:
        return None
    return ToolAllowlist(allowed_tools=tools)


def _build_tool_tier_requirements_from_env() -> dict[str, frozenset[str]]:
    """Read ROBOT_MD_TOOL_MIN_TIER into a {tool: {allowed tiers}} mapping.

    Format: comma-separated ``tool:tier|tier`` pairs, e.g.
        ROBOT_MD_TOOL_MIN_TIER=arm.home:actuate|commission,status.report:read|actuate

    This binds a tier to the TOOL rather than to the envelope's self-declared
    ``scope``. Without it, a caller naming an actuating tool under
    ``scope: "OBSERVE"`` passes both the tier gate (which sees only the scope)
    and the allowlist gate (which sees only the tool name). Unset means no
    tool/tier bindings — existing deployments are unchanged.
    """
    raw = os.environ.get("ROBOT_MD_TOOL_MIN_TIER")
    if not raw:
        return {}
    out: dict[str, frozenset[str]] = {}
    for pair in raw.split(","):
        pair = pair.strip()
        if not pair or ":" not in pair:
            continue
        tool, _, tiers = pair.partition(":")
        allowed = frozenset(t.strip() for t in tiers.split("|") if t.strip())
        if tool.strip() and allowed:
            out[tool.strip()] = allowed
    return out


class _LegacyByokAction(argparse.Action):
    """Print a deprecation banner to stderr the moment --legacy-byok-launcher is parsed.

    Done as a custom action so the warning fires even when --help is also passed
    (argparse's --help short-circuits parsing, so a post-parse_args() print would
    never run in that path).
    """

    def __call__(self, parser, namespace, values, option_string=None):
        print(
            "warning: --legacy-byok-launcher is deprecated and removed in v0.4.0. "
            "Migrate callers to send signed RCAN INVOKE envelopes instead.",
            file=sys.stderr,
        )
        setattr(namespace, self.dest, True)


def _claim_devices(pairs) -> None:
    """Let each actuator claim its device now, before the gateway serves.

    ``pairs`` is ``[(actuator, config), ...]``.

    The gateway is only an enforcement layer if nothing else can reach the
    actuator. An actuator that can take its device exclusively (so-arm101's
    ``claim()`` opens the servo bus with flock + TIOCEXCL) does it here, at
    startup, so the device is held from the moment the service runs rather than
    from the first request: an exclusive open cannot evict a process that got
    there first. A failure is logged, not fatal: the gateway still serves its
    read endpoints, and the actuator refuses motion while it cannot hold the
    device.
    """
    log = logging.getLogger("robot_md_gateway.claim")
    for actuator, config in pairs:
        claim = getattr(actuator, "claim", None)
        if not callable(claim):
            continue
        name = getattr(actuator, "name", type(actuator).__name__)
        try:
            claim(dict(config or {}))
        except Exception as exc:  # a bad port or baud is not a reason not to serve
            log.error(
                "device_claim_failed actuator=%s error=%s: another process may hold the "
                "device, or it is not connected. Motion through this actuator will fail "
                "until it can be claimed.", name, exc,
            )
        else:
            log.info("device_claimed actuator=%s", name)


class _NoTokenOnTheCommandLine(argparse.Action):
    """`--token` is refused without echoing its value: a token on the command
    line stays in the process list and the shell history."""

    def __call__(self, parser, namespace, values, option_string=None):
        parser.error("no --token: give it in --token-file, or in ROBOT_MD_GATEWAY_TOKEN")


def _without_values(operator_parser: argparse.ArgumentParser) -> None:
    """The operator's two commands never repeat a value in an error. A
    near-miss such as `--tok X` or `--token-fil X` is followed by the token
    itself, and argparse quotes a value it cannot use ("invalid float value:
    'X'"). Their `error()` blanks every quoted value; unrecognized arguments
    are reported by `_unrecognized`, since argparse reports those from the
    top-level parser, not from the subcommand's (the fourth review's N2)."""
    original = operator_parser.error

    def error(message: str):
        original(re.sub(r"'[^']*'", "'(not shown)'", message))

    operator_parser.error = error


def _unrecognized(parser: argparse.ArgumentParser) -> None:
    """Report unrecognized arguments without repeating any of them, not even
    one that looks like a flag: argparse files a value that starts with "-"
    among them, so `--tok -SECRET` repeated the token (the fifth review's N1;
    `secrets.token_urlsafe` starts one token in 64 with "-"). The usage line
    that `error()` prints first names the flags the command takes."""
    parser.error("unrecognized arguments, not shown since one may be a token; "
                 "the usage line above lists what this command takes")


def _operator(args: argparse.Namespace) -> int:
    """`heartbeat` and `clear`: see operator.py."""
    from .operator import OperatorError, build_clear, clear, heartbeat, load_signing_key, read_token

    try:
        token = read_token(args.token_file)
        if args.cmd == "heartbeat":
            try:
                return heartbeat(args.gateway, token, interval=args.interval,
                                 i_am_on_the_robot=args.i_am_on_the_robot)
            except KeyboardInterrupt:
                print("stopped: the gateway trips 3 s after the last heartbeat it accepted")
                return 0
        envelope = None
        if args.key:
            signer, kid = load_signing_key(args.key, args.kid)
            envelope = build_clear(signer, kid, ruri=args.ruri)
        return clear(args.gateway, token, envelope=envelope)
    except (OperatorError, OSError) as exc:
        print(f"robot-md-gateway {args.cmd}: {exc}", file=sys.stderr)
        return 2


def _keygen(out: str) -> int:
    """`keygen`: a new hybrid key file, and the public halves to register."""
    import base64
    import json

    from .pq import generate_key_file

    try:
        signer = generate_key_file(out)
    except FileExistsError:
        print(f"robot-md-gateway keygen: {out} exists; not overwritten", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"robot-md-gateway keygen: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({
        "key_file": out,
        "alg": signer.alg,
        "pq_kid": signer.pq_kid,
        "ed25519_pub_b64": base64.b64encode(signer.ed25519_public).decode(),
        "ml_dsa_pub_b64": base64.b64encode(signer.ml_dsa_public or b"").decode(),
    }, indent=2))
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(prog="robot-md-gateway")
    parser.add_argument(
        "--legacy-byok-launcher",
        action=_LegacyByokAction,
        nargs=0,
        default=False,
        help=(
            "DEPRECATED. Run in v0.2.x BYOK Claude Agent SDK launcher mode. "
            "The gateway will spawn a planner per request rather than receive "
            "signed RCAN envelopes. Removed in v0.4.0."
        ),
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    serve = sub.add_parser("serve", help="Run the gateway HTTP server")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    serve.add_argument("--robot-md", default=None, help="Path to ROBOT.md (sets ROBOT_MD_PATH)")
    serve.add_argument(
        "--profile",
        choices=PROFILES,
        default=None,
        help="hardened (default): require envelope signatures, enforce the manifest's "
        "HiTL gates, accept only signed approvals. compat: the pre-0.5.0a15 defaults. "
        "Sets ROBOT_MD_GATEWAY_PROFILE; a single ROBOT_MD_* flag set to 0 still wins.",
    )
    serve.add_argument(
        "--bearers",
        default=None,
        help="Path to bearers YAML (sets ROBOT_MD_BEARERS_FILE)",
    )
    serve.add_argument(
        "--require-pq",
        action="store_true",
        help="Refuse classical (Ed25519-only) signatures: v=2 manifest footers and "
        "envelopes not signed pqc-hybrid-v1 (ML-DSA-65 and Ed25519). Sets "
        "ROBOT_MD_REQUIRE_PQ=1.",
    )
    serve.add_argument(
        "--mcp-command",
        default=None,
        help="Stdio MCP command to spawn (default: robot-md-mcp)",
    )

    keygen = sub.add_parser(
        "keygen",
        help="Write a new hybrid (ML-DSA-65 + Ed25519) key file, for "
        "ROBOT_MD_ATTESTATION_KEY_FILE; prints its public keys",
    )
    keygen.add_argument("--out", required=True, help="Path to write (never overwritten)")

    init = sub.add_parser(
        "init",
        help="Generate bearers.yaml and .env for a ROBOT.md robot",
    )
    init.add_argument(
        "--yes",
        action="store_true",
        help="Non-interactive: take all defaults, no prompts",
    )
    init.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing bearers.yaml and .env (invalidates old tokens)",
    )
    init.add_argument(
        "--no-token-stdout",
        action="store_true",
        help="Do not echo the generated token to stdout "
        "(used by the Claude Code plugin slash command)",
    )

    list_p = sub.add_parser(
        "list-actuators",
        help="List actuators discovered via the robot_md_gateway.actuators entry-point group.",
    )
    list_p.add_argument(
        "--bearers",
        help="Path to bearers.yaml (used to mark the currently-active actuator).",
        default=None,
    )

    # The operator's two acts on a served gateway (operator.py). The token is
    # read from a file or ROBOT_MD_GATEWAY_TOKEN, never from the command line.
    beat = sub.add_parser(
        "heartbeat",
        help="Send a supervisor's heartbeats to a gateway, every second until Ctrl-C. "
        "Run it on the supervising person's device, never on the robot.",
        allow_abbrev=False,
    )
    beat.add_argument(
        "--gateway", required=True,
        help="The gateway's URL as this device reaches it, e.g. https://bob.<tailnet>.ts.net",
    )
    beat.add_argument(
        "--token-file", default=None,
        help="File holding the supervisor token (default: $ROBOT_MD_GATEWAY_TOKEN)",
    )
    beat.add_argument(
        "--interval", type=float, default=1.0,
        help="Seconds between heartbeats (default 1; the gateway trips after 3 s without one)",
    )
    beat.add_argument(
        "--i-am-on-the-robot", action="store_true",
        help="Send heartbeats even though the gateway's address is this machine's",
    )

    clear_p = sub.add_parser(
        "clear",
        help="Clear (arm) a held or tripped gateway: POST /v1/safety/clear with the "
        "commission credential, signed with --key where the gateway requires it.",
        allow_abbrev=False,
    )
    clear_p.add_argument(
        "--gateway", required=True,
        help="The gateway's URL as this device reaches it, e.g. https://bob.<tailnet>.ts.net",
    )
    clear_p.add_argument(
        "--token-file", default=None,
        help="File holding the commission token (default: $ROBOT_MD_GATEWAY_TOKEN)",
    )
    clear_p.add_argument(
        "--key", default=None,
        help="Sign an ESTOP_CLEAR envelope with this key: robot-md's keystore file "
        "(~/.robot-md/keys/<rrn>.signing.json, signs pqc-hybrid-v1), a hybrid key "
        "file from `keygen`, or an Ed25519 PKCS8 PEM (classical signature only)",
    )
    clear_p.add_argument(
        "--kid", default=None,
        help="Key id the gateway's resolver knows (default: the keystore's pq_kid, "
        "the one robot-md invoke sends)",
    )
    clear_p.add_argument("--ruri", default=None, help="The robot's RURI, for the envelope")
    for operator_parser in (beat, clear_p):
        operator_parser.add_argument("--token", nargs="?", action=_NoTokenOnTheCommandLine,
                                     help=argparse.SUPPRESS)
        _without_values(operator_parser)

    args, extras = parser.parse_known_args()
    if extras:
        if args.cmd in ("heartbeat", "clear"):
            _unrecognized(beat if args.cmd == "heartbeat" else clear_p)
        parser.error("unrecognized arguments: " + " ".join(extras))

    if args.cmd == "serve":
        # BEFORE ANYTHING ELSE: did the previous process shut down cleanly?
        # The marker is read and removed here, so this process leaves one
        # only if it reaches the end of the normal exit path below. Without
        # one, every declared stop is sent at start (clean_shutdown.py).
        from . import clean_shutdown

        unclean = clean_shutdown.consume()
        if args.profile:
            os.environ["ROBOT_MD_GATEWAY_PROFILE"] = args.profile
        if args.robot_md:
            os.environ["ROBOT_MD_PATH"] = args.robot_md
        if args.bearers:
            os.environ["ROBOT_MD_BEARERS_FILE"] = args.bearers
        if args.mcp_command:
            os.environ["ROBOT_MD_MCP_COMMAND"] = args.mcp_command
        if args.require_pq:
            os.environ["ROBOT_MD_REQUIRE_PQ"] = "1"

        logging.basicConfig(
            level=os.environ.get("ROBOT_MD_LOG_LEVEL", "INFO"),
            format="%(asctime)s %(levelname)s %(name)s %(message)s",
        )
        shutdown_log = logging.getLogger("robot_md_gateway.clean_shutdown")

        def _at_shutdown(not_clean: str | None) -> None:
            # The end of the app's shutdown, on the normal exit path. Leave
            # the marker only when the gateway says nothing it moved can still
            # be moving (`make_app`: held, its watchdog ticking, every stop it
            # sent answered). A kill or a crash never gets here, and the next
            # start sends every declared stop.
            if not_clean is None and clean_shutdown.write():
                shutdown_log.info("clean_shutdown: marker left; the next start sends no stop")
            elif not_clean is not None:
                shutdown_log.warning("clean_shutdown: no marker left: %s; the next start "
                                     "sends every declared stop", not_clean)

        import uvicorn

        if args.legacy_byok_launcher:
            from .app import create_app_from_env

            fastapi_app = create_app_from_env()
        else:
            from pathlib import Path as _P

            from .actuator import resolve_actuator
            from .auth import (
                BearerStore,
                RRFResolverFromEnv,
                RRFRevocationResolverFromEnv,
                load_actuator_section,
                load_actuators_section,
            )
            from .cert.audit import AuditChain
            from .cert.safety import GatewayState, SafetyMonitor
            from .receiver import make_app

            if unclean is None:
                shutdown_log.info(
                    "clean_shutdown: the previous process shut down cleanly, held, with "
                    "every stop it sent answered; no stop is sent at start")
            else:
                shutdown_log.warning(
                    "clean_shutdown: %s, so every declared stop is sent at start", unclean)
            tool_allowlist = _build_tool_allowlist_from_env()
            tool_tier_requirements = _build_tool_tier_requirements_from_env()
            profile = _profile_from_env()
            require_envelope_signature = _require_envelope_signature_from_env()
            freshness_policy = _freshness_policy_from_env()
            hitl_from_manifest = _hitl_from_manifest_from_env()
            hitl_require_authorize, hitl_authorize_max_age_s = _hitl_authorize_from_env()
            require_rrn_binding = _require_rrn_binding_from_env()
            pinned_manifest_path = _pinned_manifest_from_env()
            require_pq = _require_pq_from_env()
            logging.getLogger("robot_md_gateway.pq").info(
                "require pq: %s (ROBOT_MD_REQUIRE_PQ); %s", "on" if require_pq else "off",
                "classical (Ed25519-only) signatures are refused" if require_pq else
                "classical signatures verify as 'classical signature only' unless the "
                "signer's key on record has an ML-DSA-65 half")
            _log_profile(profile, {
                "ROBOT_MD_REQUIRE_ENVELOPE_SIGNATURE": require_envelope_signature,
                "ROBOT_MD_HITL_FROM_MANIFEST": hitl_from_manifest,
                "ROBOT_MD_HITL_REQUIRE_AUTHORIZE": hitl_require_authorize,
                "ROBOT_MD_REQUIRE_RRN_BINDING": require_rrn_binding,
            })
            revocation_resolver = RRFRevocationResolverFromEnv.from_env()
            if revocation_resolver is not None:
                logging.getLogger("robot_md_gateway.revocation").info(
                    "revocation check on: every signed request's kid is checked at %s "
                    "(answer reused 60 s); revoked, unknown or unreachable is refused",
                    revocation_resolver.base_url)
            motion_precheck = _motion_precheck_from_env()
            if motion_precheck is not None:
                logging.getLogger("robot_md_gateway.precheck").info(
                    "motion precheck on: %s (answer reused for %g s); a request that "
                    "moves is refused unless it exits 0", " ".join(motion_precheck.argv),
                    motion_precheck.ttl_s)
            # In-memory audit chain so executed invokes are recorded (and /v1/audit/last
            # works). Restart-wiped by design; persistence is out of scope here.
            audit_chain = AuditChain()
            # SF-002 IN EVERY SERVED GATEWAY, with no switch to turn it off.
            #
            # IT BOOTS HELD (decision G2 in #35). The monitor starts in
            # SAFE_STOP, so a gateway that starts, or restarts, refuses
            # everything but a declared stop until an operator clears it: POST
            # /v1/safety/clear at commission tier, with fresh heartbeats from
            # the supervisor credential. It used to start READY, so a restart
            # (systemd's Restart=on-failure, a crash, a reboot) resumed a robot
            # that had tripped, with no one deciding to: the trip lived only in
            # memory. It also starts with no heartbeat at all (the last one is
            # infinitely old), so that clear needs a heartbeat that actually
            # arrived, not the moment the process started. Once cleared, a
            # silence of heartbeat_staleness_s (3 s) puts the gateway back in
            # SAFE_STOP and stops every actuator that declares a stop.
            # make_app logs `no_safety_monitor` for any app built without one.
            safety_monitor = SafetyMonitor(
                state=GatewayState.SAFE_STOP, last_heartbeat_at=float("-inf"),
            )
            logging.getLogger("robot_md_gateway.safety").info(
                "safety monitor on, held: the gateway refuses all but declared stops "
                "until POST /v1/safety/clear (commission tier, with fresh heartbeats); "
                "after that, POST /v1/safety/heartbeat (supervisor credential) at "
                "least every %g s or it enters safe_stop and stops its actuators",
                safety_monitor.heartbeat_staleness_s,
            )

            from .attestation import load_signing_identity_from_env

            signing_identity = load_signing_identity_from_env()
            _export = os.environ.get("ROBOT_MD_ATTESTATION_EXPORT_FILE")
            attestation_export_file = _P(_export) if _export else None

            # Load the WHOLE bearer entries from bearers.yaml if provided.
            #
            # This used to collapse the store to `{token: entry.tier}` and throw
            # the caller away one step before the receipt gets signed, so every
            # record said "an actuate-tier principal did this" and none said
            # which of the robot's credentials it was. The receiver now takes
            # the entries and carries `caller` into the audit entry and into the
            # signed receipt payload. `caller` names a CREDENTIAL, never a
            # person.
            bearers: dict[str, object] = {}
            if args.bearers:
                store = BearerStore.from_yaml(_P(args.bearers))
                bearers = dict(store._by_token)

            # Prefer the list-shape `actuators:` section if present — that
            # turns on multi-actuator routing in the receiver. Fall back to the
            # singular `actuator:` section for backward compat.
            actuators_list = load_actuators_section(_P(args.bearers)) if args.bearers else []
            if actuators_list:
                actuators: dict = {}
                actuator_configs: dict[str, dict] = {}
                for entry in actuators_list:
                    cls = resolve_actuator(entry["name"])
                    instance = cls()
                    _validate_actuator_config(
                        actuator_instance=instance,
                        config=entry["config"],
                    )
                    actuators[instance.name] = instance
                    actuator_configs[instance.name] = entry["config"]
                _claim_devices(
                    [(actuators[n], actuator_configs[n]) for n in actuators]
                )
                fastapi_app = make_app(
                    resolver=RRFResolverFromEnv.from_env(),
                    tool_allowlist=tool_allowlist,
                    tool_tier_requirements=tool_tier_requirements,
                    require_envelope_signature=require_envelope_signature,
                    freshness_policy=freshness_policy,
                    hitl_from_manifest=hitl_from_manifest,
                    hitl_require_authorize=hitl_require_authorize,
                    hitl_authorize_max_age_s=hitl_authorize_max_age_s,
                    require_rrn_binding=require_rrn_binding,
                    revocation_resolver=revocation_resolver,
                    pinned_manifest_path=pinned_manifest_path,
                    audit_chain=audit_chain,
                    safety_monitor=safety_monitor,
                    actuators=actuators,
                    actuator_configs=actuator_configs,
                    bearers=bearers,
                    signing_identity=signing_identity,
                    require_pq=require_pq,
                    attestation_export_file=attestation_export_file,
                    stops_at_start=unclean,
                    on_shutdown=_at_shutdown,
                    motion_precheck=motion_precheck,
                )
            else:
                actuator_section = (
                    load_actuator_section(_P(args.bearers))
                    if args.bearers
                    else {"name": "noop", "config": {}}
                )
                actuator_cls = resolve_actuator(actuator_section["name"])
                actuator_instance = actuator_cls()
                _validate_actuator_config(
                    actuator_instance=actuator_instance,
                    config=actuator_section["config"],
                )
                _claim_devices([(actuator_instance, actuator_section["config"])])
                fastapi_app = make_app(
                    resolver=RRFResolverFromEnv.from_env(),
                    tool_allowlist=tool_allowlist,
                    tool_tier_requirements=tool_tier_requirements,
                    require_envelope_signature=require_envelope_signature,
                    freshness_policy=freshness_policy,
                    hitl_from_manifest=hitl_from_manifest,
                    hitl_require_authorize=hitl_require_authorize,
                    hitl_authorize_max_age_s=hitl_authorize_max_age_s,
                    require_rrn_binding=require_rrn_binding,
                    revocation_resolver=revocation_resolver,
                    pinned_manifest_path=pinned_manifest_path,
                    audit_chain=audit_chain,
                    safety_monitor=safety_monitor,
                    actuator=actuator_instance,
                    actuator_config=actuator_section["config"],
                    bearers=bearers,
                    signing_identity=signing_identity,
                    require_pq=require_pq,
                    attestation_export_file=attestation_export_file,
                    stops_at_start=unclean,
                    on_shutdown=_at_shutdown,
                    motion_precheck=motion_precheck,
                )

        uvicorn.run(fastapi_app, host=args.host, port=args.port)
        return

    if args.cmd == "init":
        from .init_wizard import run as wizard_run

        rc = wizard_run(
            interactive=not args.yes,
            cwd=Path.cwd(),
            force=args.force,
            no_token_stdout=args.no_token_stdout,
        )
        sys.exit(rc)

    if args.cmd in ("heartbeat", "clear"):
        sys.exit(_operator(args))

    if args.cmd == "keygen":
        sys.exit(_keygen(args.out))

    if args.cmd == "list-actuators":
        from .actuator import discover_actuators
        from .auth import load_actuator_section

        discovered = discover_actuators()
        active_name: str | None = None
        if args.bearers:
            section = load_actuator_section(Path(args.bearers))
            active_name = section["name"]

        for name in sorted(discovered):
            cls = discovered[name]
            # Instantiate to read instance metadata. Built-ins should not
            # take args; if a user-defined actuator's __init__ requires
            # args, we just print its name without metadata.
            try:
                inst = cls()
                desc = getattr(inst, "description", "")
                schema = getattr(inst, "config_schema", {})
            except Exception as exc:
                desc = f"<could not instantiate: {exc}>"
                schema = {}
            marker = " *" if active_name and active_name == name else ""
            print(f"{name}{marker}\t{desc}\t{schema}")
        return


if __name__ == "__main__":
    main()
