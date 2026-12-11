# Changelog

## [Unreleased]

## [0.5.0a17] - 2026-12-10

### Added

- **pqc-hybrid-v1 signatures (ML-DSA-65, FIPS 204, and Ed25519 over the same
  bytes; both must verify).** Profile `pqc-hybrid-v1` from rcan-spec
  `docs/crypto/pqc-profile.md`, via pyca `cryptography>=50`. Every existing
  signature slot keeps its signing input; `alg` becomes `pqc-hybrid-v1`, `sig`
  becomes `pqc-hybrid-v1.<ed25519 b64url>.<ml-dsa b64url>`, and `pq_kid` sits
  next to `kid`.
  - Receipts, intents and export lines are hybrid when
    `ROBOT_MD_ATTESTATION_KEY_FILE` is a hybrid JSON key file (new
    `robot-md-gateway keygen --out PATH`). An Ed25519 PEM there still works and
    signs classical-only, with a warning at boot.
  - Audit bundle export, the signed clear (`clear --key`, robot-md keystores
    now sign with both halves) and the release report signer take the same key
    files.
  - Manifest footer **v=3**: `<!-- ROBOT-MD-SIG v=3 kid=.. pq_kid=.. sig=pqc-hybrid-v1.. -->`,
    same prefix and body as v=2.
  - Verification has no downgrade: a v=2 footer or an `alg: Ed25519` envelope
    still verifies, reported as "classical signature only", unless the
    signer's key on record has an ML-DSA-65 half (RRF `/v2/keys` returns
    `pq_public_key_b64`), in which case it is refused. `--require-pq` /
    `ROBOT_MD_REQUIRE_PQ=1` refuses every classical signature. A malformed
    `pq_public_key_b64` makes the kid unresolvable instead of turning the rule
    off.
  - `scripts/verify_receipt.py` gains `--pq-pubkey` and `--require-pq`.

- **Key revocation check in `serve`** (`ROBOT_MD_CHECK_REVOCATION=1`, base
  `ROBOT_MD_REVOCATION_URL`). The receiver has enforced revocation since Plan 6
  when given a resolver; `serve` now builds one from the registry's
  `/v2/keys/<kid>`: only `status: active` passes, 410 is revoked, and 404, 5xx
  or no answer are refused as "could not check". Off by default, including
  under `hardened`, because a robot without the registry would refuse every
  signed command. The last open piece of the closed #40.

### Changed

- **The AUTHORIZE verifier now comes from `rcan.hitl` (rcan 3.11.0).**
  `robot_md_gateway.cert.authorize` re-exports `invoke_thought_id`,
  `approvers_from_manifest`, `verify_authorize`, `Approver`, `AuthorizeResult`,
  `SpentApprovals` and the constants from there, so the old import path keeps
  working and the gateway, robot-gate and the phone share one verifier and one
  set of test vectors. Deny reasons and thought ids are unchanged. Requires
  `rcan>=3.11.0`. Small differences that callers can see: `AuthorizeResult`
  gains `timestamp_ms`, `Approver` gains optional `key_storage` and `purpose`
  (a non-string value there is now a `ValueError`), an approver entry whose
  `purpose` is set to anything but `hitl_approver` is now a `ValueError` and
  such a signer is denied, and a `max_age_s` passed in code that is not a
  finite non-negative number (NaN, infinity, negative, a bool) now denies the
  approval ("max_age_s is invalid"). Before, NaN and infinity fell back to
  300 s. Every change here is stricter; none widens what is accepted. The
  `ROBOT_MD_HITL_AUTHORIZE_MAX_AGE_S` parser is unchanged.

## [0.5.0a15] - 2026-12-02

### Changed (breaking for gateways that set none of the flags)

- **`serve` is hardened by default.** New `--profile hardened|compat`
  (`ROBOT_MD_GATEWAY_PROFILE`), default `hardened`: envelope signatures,
  manifest HiTL gates and signed AUTHORIZE approvals are on unless set to `0`.
  `compat` is the 0.5.0a14 behaviour. An unknown profile refuses to boot; an
  unreadable flag value keeps the profile's default. The gateway logs the
  profile at boot and warns for each hardened check that is off. RRN binding
  stays opt-in. Migration: README "Profiles". This is the fail-closed half of
  the closed #40, with the opt-out it lacked.

## [0.5.0a14] - 2026-12-02

### Added

- **Signed HiTL approvals (RCAN AUTHORIZE, §16.4).** A gated INVOKE passes with
  an `authorization` member holding an AUTHORIZE signed under RCAN
  message-signing v1 by one of the manifest's `safety.hitl_approvers`, whose
  `thought_id` names that exact INVOKE (`invoke-sha256:` over msg_id, ruri,
  scope, tool_name, tool_args). A `hitl_required` deny now returns the
  `thought_id` to approve. `ROBOT_MD_HITL_REQUIRE_AUTHORIZE=1` makes it the only
  way through (off by default for now; the unsigned `delegation_chain` still
  passes when off). `ROBOT_MD_HITL_AUTHORIZE_MAX_AGE_S` (default 300) bounds an
  approval's age. A present-but-invalid AUTHORIZE never falls back to the chain.
  Each approval is good for one dispatch (`SpentApprovals`), including on a
  gateway that does not require envelope signatures, where the INVOKE replay
  cache does not run.

## [0.5.0a13] - 2026-12-02

### Changed (breaking for signed manifests)

- **Manifest signatures are domain-separated (footer v2).** The provenance
  footer is now `<!-- ROBOT-MD-SIG v=2 kid=<kid> sig=<b64> -->` and its
  signature covers `robot-md/manifest-signature/v2\n` followed by the body.
  Before, it covered the bare body, so a key that also signs INVOKE envelopes
  (canonical JSON) could have an envelope signature replayed as a manifest
  signature. The old unversioned footer is refused with
  `manifest_provenance: legacy ROBOT-MD-SIG footer ...; re-sign with
  robot-md sign-manifest`. Re-sign every manifest with the robot-md release
  that writes v2 footers before upgrading. `scripts/rrf_preflight.py` checks
  v2 the same way and reports `manifest-signature-legacy`.

### Fixed (input hardening, from #40)

- Malformed envelopes get a signed, audited 403 instead of a 500: a
  non-mapping envelope or `envelope_signature`, a missing kid or sig, invalid
  base64, `timestamp_ms` that is a boolean or overflows, a null payload, a
  non-numeric/NaN/Inf `inference_confidence`, a `delegation_chain` that is not
  a list of mappings, a non-mapping `hitl_gates` entry, and a revocation
  resolver that raises.
- `RRFResolverFromEnv` validates the kid before putting it in the URL
  (rejects `/`, `..`, `?`, `#`, whitespace) and URL-quotes it. Its key cache
  is bounded (1024 kids). Keys are still cached for the process's lifetime;
  `ROBOT_MD_KEY_CACHE_TTL_S` makes it re-fetch after that many seconds.
- The in-memory cert report keeps at most 10,000 records; when it drops older
  ones the serialized report carries `dropped_records`.
- The FastAPI app reports the package version instead of `0.4.0a1`.

Not changed: `serve`'s defaults and HiTL approval rules. The fail-closed
defaults and signed HiTL approvals from #40 wait for a client that signs
approvals.

## [0.5.0a12] - 2026-11-30

### Changed

- **Canonical JSON in Rust where graft-core is installed.** Everything the
  gateway hashes or signs (audit chain, envelopes, attestations, the manifest
  hash) now goes through `robot_md_gateway.canonical`, which uses graft-core's
  RFC 8785 implementation and falls back to `rcan.encoding.canonical_json`
  for anything Rust does not reproduce exactly: a dict key that is not a
  `str` (rcan refuses it; `json.dumps` would accept it), or a value Rust
  refuses, such as an integer beyond 2**53. rcan stays the reference: same
  bytes, same errors. About 2x faster per call; on a Raspberry Pi 5 a move
  through the gateway goes from about 2.36 to 2.30 ms in-process.
  `ROBOT_MD_RUST_CANONICAL=0` turns it off.
- graft-core is a dependency on Linux (x86_64, aarch64) and macOS (x86_64,
  arm64) with Python 3.11 or later; elsewhere rcan's encoder does the work.
- Tests: `tests/test_canonical_rust.py` checks byte equality with rcan on
  3,000 random records and the same bytes or error on edge cases.

## [0.5.0a11] - 2026-11-30

0.5.0a10 was merged but never published to PyPI, so this is the first
release on PyPI that carries its systemd watchdog and restart changes (see
0.5.0a10 below) as well as the motion precheck.

### Fixed

- **The two systemd watchdog tests that check a full notify queue now fill
  it.** The test helper filled the queue from one socket, which runs out of
  its own send buffer (about 270 small datagrams) before a queue sized by
  `net.unix.max_dgram_qlen` 512 is full, so a fresh socket could still send
  and the tests failed on such machines. It now keeps filling from fresh
  sockets until a fresh one is refused. The gateway's code did not change;
  the test still fails against a blocking send.

### Added

- **Motion precheck.** `ROBOT_MD_MOTION_PRECHECK` names a command the gateway
  runs before any request that moves (its tool is in the target actuator's
  `motion_capabilities`). Exit 0 lets the request go on to dispatch; anything
  else refuses it with a signed 403, `deny: motion_precheck`, carrying the
  command's reason (a JSON `reason` field, or its first line of output). A
  command that cannot start, times out (5 s) or crashes refuses: it fails
  closed. A declared stop never runs it and is never held up by it; a request
  that does not move never runs it either. The answer is reused for
  `ROBOT_MD_MOTION_PRECHECK_TTL_S` seconds (default 2). An unreadable command
  (an unclosed quote) refuses to boot. Example:
  `ROBOT_MD_MOTION_PRECHECK="robot-gate change status --dir /opt/robot-gate/cell --json"`
  holds motion while a cell has an unrecorded change, a change waiting for a
  person, or a blocked one.

## [0.5.0a10] - 2026-11-14

### Security

- **systemd restarts a gateway whose safety watchdog stops ticking.** A dead
  watchdog was noticed only when a request, a heartbeat or a clear arrived,
  so with the supervisor gone as well nothing tripped. The watchdog now sends
  systemd `READY=1` after its first tick and `WATCHDOG=1` while its ticks run
  (`sd_notify`, no new dependency), and `systemd/robot-md-dispatcher.service`
  is `Type=notify` with `NotifyAccess=main` and `WatchdogSec=5s`: when the
  pings stop, systemd stops the gateway and `Restart=on-failure` starts it
  again, held. A notification never waits, so a systemd that stops reading
  cannot stall the safety tick. The unit now needs a gateway from this
  version, since an older one never sends `READY=1`. Outside systemd nothing
  is sent.
- **A start after any end but a clean one sends every declared stop.** A
  killed process can leave hardware that keeps its last goal moving, and
  booting held sends nothing. `serve` now reads and removes a clean-shutdown
  marker in `$STATE_DIRECTORY` before anything else (the unit adds
  `StateDirectory=robot-md-dispatcher`), and without one it sends each
  declared stop as the app is built. The marker is left only at the end of a
  graceful shutdown while held, with every stop answered. A stop at start
  that fails or does not answer refuses motion through its actuator
  (`stop_unconfirmed`) until a stop to it succeeds; the first commission
  clear after it sends it again and answers 409, and a clear once it has
  answered arms the gateway. Without `StateDirectory=`, every start sends the
  stops.
- **`serve` runs a safety monitor, always, and starts held.** `make_app` has
  taken a `SafetyMonitor` since Plan 6 Phase 4, but the `serve` path never
  passed one, so a deployed gateway had no heartbeat staleness rule (SF-002) at
  all. Now `serve` always passes one (3 s staleness, from the pendant
  integration spec), with no switch to turn it off, and it starts in
  `safe_stop` with no heartbeat: a gateway that starts or restarts refuses
  everything but a declared stop until a supervisor's heartbeats and a
  commission clear arm it. A restart used to resume a tripped robot. `make_app`
  without a monitor still works, for tests and embedders, and logs
  `no_safety_monitor` as a warning.
- **A tripped gateway stops the machine, and nothing on that path can cancel
  the stop.** Where a monitor was wired, only an incoming request ever ticked
  it, and entering `safe_stop` only refused new requests: a paced move already
  dispatched ran to its end. Now a watchdog thread ticks it every 0.1 s, and
  every move into `safe_stop` or `estop_active` (including from one to the
  other) sends every actuator that declares `stop_capabilities` its stop, as
  the gateway: no bearer, no gate, tier `read`, the pinned manifest or none.
  What to stop and the robot's RRN are resolved at startup, so a damaged
  ROBOT.md cannot cancel a stop. Each stop runs on its own thread with a 10 s
  timeout, so a hung bus delays no other stop and does not stop the watchdog,
  and a stop whose thread could not start is retried. The trip, each stop and
  each timeout are recorded (`safety_trip:`, `safety_stop:`,
  `safety_stop_timeout:`), with the caller of the last heartbeat. A watchdog
  that dies or stops ticking for 1 s puts the gateway in `safe_stop`, and the
  heartbeat and the clear answer 503 rather than 200.
- **The heartbeat is accepted only from a supervisor credential.** Any bearer
  could send it, the agent's own included, so the thing being supervised could
  keep its supervision alive. A `bearers.yaml` entry with `role: supervisor`
  (read tier, nothing more) is now the only credential the heartbeat takes. The
  gateway refuses to start if a supervisor entry has another tier, or if one
  token is listed twice.
- **A clear is held to more.** `POST /v1/safety/clear` first sends any stop not
  yet sent, and answers 409 while a stop of the last trip has neither answered
  nor timed out, 503 while the watchdog is not ticking, 403 while the heartbeat
  is stale or before any has arrived, and 403 below the commission tier. Where
  `ROBOT_MD_REQUIRE_ENVELOPE_SIGNATURE` is on, its body must be a signed
  `ESTOP_CLEAR` envelope with a fresh `timestamp_ms`, an unseen `msg_id` and a
  key that is not revoked. Allowed or refused, it is recorded like any decision:
  the audit chain, a signed receipt, and an export line. A heartbeat alone still
  never resumes, and the actuator keeps its own latch (so-arm101:
  `arm.estop.clear`, commission).
- **An allowlisted, declared stop from a known credential always passes.** A
  tool that the receiving actuator declares in `stop_capabilities` takes a path
  of its own: it passes in every state, is judged as `SAFETY` whatever scope the
  envelope carries (a read bearer's `arm.estop` with scope `actuate` was a 403),
  and is not refused for its signature, freshness, revocation or replay. A
  replayed stop is processed and recorded as `REPLAY_DETECTED`, and the key
  registry is never consulted for a stop. The actuator gets the pinned manifest
  or none. A stop still needs a bearer the gateway knows, the operator's
  allowlist and per-tool tiers. Not refusing a stale stop departs from rcan-spec's
  replay-prevention page and follows its safety and offline pages; the spec
  contradicts itself there (RobotRegistryFoundation/rcan-spec#240).
- **A stop is sent before it is recorded, and records hold no stop lane.** With
  the attestation export on, a declared stop wrote its intent (a process-wide
  lock and an fsync) before it reached the actuator, so storage that stopped
  answering held it back. It is now sent first, and its intent and outcome are
  written after it, linked as before; the intent says so. It gives up its stop
  lane before those records, which go to lanes of their own, so eight stops
  waiting on storage no longer hold back a ninth. With the watchdog stuck, the
  heartbeat's own trip, which records, runs on a stop lane instead of the event
  loop.
- **Only a declared stop from a known bearer gets a stop lane.** Lanes were
  chosen by tool name, so requests that only named a stop tool (for an actuator
  that does not declare it, or for none) took them, from anyone. With
  signatures required, each such request first resolved a made-up key id (up
  to 5 s), and a few anonymous ones could hold every lane in front of a real
  stop. Everything else now shares the default pool.
- **A request is checked against the safety state again just before dispatch,
  and a trip during the dispatch is answered with a second stop.** The gates
  can take seconds (a key fetched on a cold cache), and a request admitted in
  READY was dispatched after a trip in that time. The state is now also checked
  after the intent record, as the last step before the actuator is called (a
  refusal there carries the intent's hash). A trip that begins while the
  actuator runs could still deliver the trip's stop before the dispatch, and an
  actuator whose stop does not latch (castor-hal transports) kept the dispatched
  goal. After a motion that a trip overlapped, the gateway now waits for the
  trip's own stop to that actuator to answer and then sends that stop again,
  on a thread of its own; it says so in the response (`stopped_again`) and the
  record, and a clear waits for that stop. The motion's request waits for the
  two at most 10 s in all. Which of the two landed first
  cannot be told from the order they return in: a stop that lands and then
  waits for an acknowledgement returns after a goal that landed after it. The
  wait keeps the two stops off one bus at once: sent while the first still
  waited for the bus, the second queued behind it, so-arm101-actuator refused
  it as busy, and the failure left the arm refusing motion until a restart. A
  read gets no second stop. A second stop that is refused or fails is recorded
  and not held against the actuator; one that does not answer within 10 s is.
- **What actuators declare is checked at startup.** A tool declared both as a
  stop and as a motion refuses to start the gateway. An actuator whose own
  declared tiers would refuse its stop at tier `read` gets a `stop_unreachable`
  error and every motion through it is refused; so does one that refuses,
  fails or does not answer within 10 s the gateway's stop when a trip sends it
  (`denied`, `error`, an exception, a timeout), from then until a restart. An
  actuator that declares no stop is logged as `no_declared_stop`: at ERROR if
  it may move, at INFO if it declares no motion (a camera).
- **The clear refuses to arm motion that no trip could stop.** While any
  configured actuator may move and declares no stop, `POST /v1/safety/clear`
  answers 409, so a served gateway, which starts held, never arms with it.
  "May move" includes an actuator that says nothing about motion, as
  so-arm101-actuator 0.2.2 does. One that declares an empty
  `motion_capabilities` is exempt; the built-in `noop` now declares one.
- **A damaged ROBOT.md is a signed deny, never a 500.** A non-UTF-8 byte, a
  frontmatter or `metadata:` that is not a mapping, a signature footer that is
  not base64, and a `safety.hitl_gates` of the wrong shape each escaped as an
  exception.
- **A driver's refusal is recorded as a deny.** An actuator answering
  `outcome_kind="denied"` reached the caller as a signed 403 (`actuator_policy`)
  but was recorded as `decision="allow"`, `reason="ok"`, and signed with
  `status: "failure"`. It is now `decision="deny"`, reason
  `actuator_policy: <the driver's message>`, and `status: "denied"` with
  `error.kind: "actuator_policy"`, on the wire and in the export. A crash is
  still not a refusal: allow, with an error outcome, and a 500.
- **The systemd unit runs the gateway with bearer auth.**
  `systemd/robot-md-dispatcher.service` ran `serve` without `--bearers`, and
  `serve` does not read `ROBOT_MD_BEARERS_FILE` (only the legacy launcher
  does), so a gateway installed this way loaded no bearers: every request was
  `anon`, and the actuator section of `bearers.yaml` was never read either. The
  unit now passes `--bearers /etc/robot-md-dispatcher/bearers.yaml` and refuses
  to start without the file (`AssertPathExists=`). A missing or empty file stops
  the gateway at startup. `install.sh` creates the file if there is none,
  through the new `systemd/create-bearers.sh`: a generated actuate token and a
  generated supervisor token, no commission token, `root:robot` 0640, never
  printed, never overwriting an existing file (the name is taken with link(2)).
  It used to write a comment-only file, mode 0640. `bearers.yaml` and
  `dispatch-test.sh` are now in `.gitignore`.
- **A placeholder token no longer loads as a credential.** robot-md's installer
  wrote `REPLACE-WITH-MINTED-TOKEN`, and this repository's `install.sh`
  template held `REPLACE_ME` from the first scaffold; with an entry kept or
  uncommented, the gateway accepted the public string at that entry's tier.
  `BearerStore.from_yaml` now refuses an empty token and every placeholder a
  template has shipped: anything containing `REPLACE`, anything starting with
  `<`, and `...`. It refuses a supervisor or commission token shorter than 32
  characters, and warns (`weak_bearer_token`) on any other.

### Added

- `robot-md-gateway heartbeat` and `robot-md-gateway clear`, the operator's two
  acts on a served gateway. `heartbeat` posts `/v1/safety/heartbeat` every
  second until Ctrl-C, and refuses a gateway whose address is the machine it
  runs on unless `--i-am-on-the-robot` is given. `clear` posts
  `/v1/safety/clear` once, with `--key` a signed `ESTOP_CLEAR` envelope (a new
  `msg_id` each run) from robot-md's keystore file or an Ed25519 PEM. Both read
  the token from `--token-file` or `ROBOT_MD_GATEWAY_TOKEN`, and refuse
  `--token`. Neither follows a redirect (a 3xx is a refusal) or uses a proxy
  (`HTTP_PROXY` and `HTTPS_PROXY` are ignored), so the token is sent nowhere
  else, and neither repeats anything typed in an error, so a near-miss such as
  `--tok X` or `--tok -X` does not print the token.
- `POST /v1/safety/heartbeat` (supervisor credential only) and
  `POST /v1/safety/clear` (commission tier, fresh heartbeat, and a signed
  `ESTOP_CLEAR` body where signatures are required). Both answer 404 on a
  gateway built without a monitor. The ESTOP wire stays off HTTP.
- `role: supervisor` in `bearers.yaml`.
- `make_app(clock=...)`, the clock heartbeat staleness and stop timeouts are
  judged on, and `app.state.safety_tick()`, one synchronous tick, for tests and
  in-process integrations.

### Fixed

- **The unit's service can read its own config directory.** The unit runs as
  `User=robot` with `Group=dialout`, and `Group=` replaces the user's primary
  group, while `install.sh` makes `/etc/robot-md-dispatcher` `root:robot 0750`.
  The service could therefore open nothing in it, `ROBOT.md` included. The unit
  now adds `SupplementaryGroups=robot`. Found while adding `--bearers`, which
  would otherwise have stopped the gateway at startup on every install.
- A recorded allow with no actuator outcome (a clear) is now signed; signing
  one used to raise, so it went out unattested.

### Operators will notice

- **A served gateway starts held, every time.** After each start: heartbeats
  from the supervisor credential, then `POST /v1/safety/clear` at the commission
  tier. `bearers.yaml` needs a supervisor entry and a commission entry for that;
  a fresh `install.sh` creates the supervisor entry, and the commission one is
  added by hand. A file made by `robot-md-gateway init` has neither.
- **Then it needs a heartbeat**, at least every 3 s, from the supervising
  person's device: not the agent's host and not the robot. Without one it trips
  and stops every actuator that declares a stop (so-arm101 latches). After a
  trip: heartbeats, then the clear, then the actuator's own clear
  (`arm.estop.clear`, commission, allowlisted). The HIL PHASE-5 harness and any
  other client that drives a served gateway needs a supervisor heartbeat
  running alongside it.
- **A stop needs a bearer the gateway knows.** One with no bearer, or an
  unknown one, is now refused, signed and recorded.
- **so-arm101-actuator 0.2.2 can no longer be armed, and neither can a gateway
  with oak-d-actuator up to 0.2.1.** Neither declares a stop or an empty
  `motion_capabilities`, so the clear answers 409. Run so-arm101-actuator
  0.3.0 or later and oak-d-actuator 0.2.2 or later (README, "The arm's driver,
  and every other actuator").
- **A supervisor or commission token needs at least 32 characters**, or the
  gateway refuses to start.
- **The systemd unit needs its bearer file.** A fresh `install.sh` creates
  one; read the generated tokens with `sudo cat` (README, "Bearer tokens").
  An install from before this release kept its comment-only `bearers.yaml`.
  The installer leaves an existing file alone, so the gateway refuses to start
  until that file has at least one entry.

## [0.5.0a9] - 2026-10-09

### Security

- **A motion tool must be invoked under a scope that says so.** The receiver
  now refuses (signed 403, `deny: "tool_scope"`, audited) an envelope that names
  one of the actuator's `motion_capabilities` under a non-actuation scope such
  as `OBSERVE`. The tier gate and the HiTL gates key off the caller-written
  `scope`, so an actuate-tier caller could relabel a motion and step past a HiTL
  gate required for `MANIPULATE`; EV-03's software-in-the-loop run (October
  2026) found `arm.move_to` executing under `scope: "OBSERVE"`. The stop tools
  are not motion and are unaffected, as is any actuator that declares no
  `motion_capabilities`.
- **Scope names are compared case-insensitively** in every gate that keys off
  them: the tier gate (`check_tier`), the scope gate, the confidence thresholds
  and the HiTL gates (including the delegation chain's final scope).
  `"manipulate"` or `"commission"` in lower case used to pass GW-003 untouched,
  including the commission-tier requirement, and to skip a HiTL gate on
  MANIPULATE.
- **A motion is held to the strictest motion scope.** For a tool any actuator
  declares as motion, HiTL on any of MANIPULATE, NAVIGATE, ACTUATE or EXECUTE
  means HiTL on all of them, and the confidence threshold is the highest of
  theirs. Relabelling a manipulation NAVIGATE used to skip bob's HiTL gates and
  lower the confidence bar from 0.90 to 0.85. (COMMISSION is not in that set: a
  gate on bring-up does not spread to every move.) A motion scope the
  thresholds do not list counts at the default-strict 0.95 it would get as a
  label, so with the default thresholds (where ACTUATE and EXECUTE are unlisted)
  every motion needs 0.95, whatever it is labelled.
- An actuator's `motion_capabilities` given as a bare string is one tool name,
  not a set of characters (which silently disabled the scope gate). The startup
  `allowlist_has_no_stop` audit reads both declarations the same way.
- **`serve` lets each actuator claim its device at startup** (`claim(config)`,
  when the actuator has one; so-arm101-actuator's opens the servo bus with an
  flock and TIOCEXCL). An exclusive open cannot evict a process that got there
  first, so the device is now held from the moment the service runs rather than
  from the first request. A failed claim, for any reason (a busy port, a bad
  baud in the config), is logged (`device_claim_failed`) and is not fatal.
- **A stop no longer queues behind other requests for a thread.** `/v1/invoke`
  is synchronous work on FastAPI's shared pool of 40 threads, first come first
  served, so a burst of polls each waiting on the robot left an `arm.estop`
  waiting for a thread (5.9 s late under 120 looping clients, in EV-03's
  review). Tools an actuator declares in `stop_capabilities` now run on
  `STOP_LANES` (8) threads of their own; everything else shares the pool as
  before. The stop's checks are unchanged. This does not make the stop immune
  to a flood: CPU and the GIL are shared by every thread. With the clients in
  other processes (two cores, a simulated bus, a paced move running), the stop
  latched 0.05 s after it was sent with no other traffic, 0.9 s under 120
  looping clients (2.75 s before), and 4.7 s under 200; the actuator's hold
  went out about 0.9 s after the latch under load. Under 45 clients it was no
  faster than before (0.87 s against 0.73 s): the threads had not run out.
  Rate-limiting the read tier, or a stop path outside HTTP, is the fix for a
  flood. The lane is chosen from the envelope's `tool_name` before any check,
  so any caller can occupy it with stop-tool requests, and a real stop then
  waits behind them; each such request is refused in milliseconds unless it is
  a valid stop. The per-loop limiter assumes asyncio (uvicorn).

### Added

- **`systemd/install.sh` adds the person who ran it to `dialout`** (`$SUDO_USER`,
  the same group the `robot` service user already gets), so they can open
  `/dev/ttyACM0` from their own shell. Before this, `robot-md-mcp` run as that
  person fell through to "no backend" mode without saying why and advertised
  actuator tools that failed at dispatch
  ([#21](https://github.com/RobotRegistryFoundation/robot-md-gateway/issues/21),
  [#22](https://github.com/RobotRegistryFoundation/robot-md-gateway/pull/22)).
  When there is no `$SUDO_USER`, or it names no account, the script says so
  and skips the step. `--no-interactive-user` skips it for a service-only
  install. The script ends with a verification command and a reminder that the
  new group applies only after logging out and back in.
- **README "Onboarding checklist for the operator"**: the group requirement,
  the re-login step, the verification command, and what to do when a udev rule
  gives the device to a group other than `dialout`.

### Fixed

- **The README's production install steps now match what `install.sh`
  creates.** They copied config to `/etc/robot-md-gateway/` and enabled
  `robot-md-gateway.service`, neither of which the installer makes, so
  following them exactly failed at the copy. The on-disk names are still
  `/opt/robot-md-dispatcher`, `/etc/robot-md-dispatcher` and
  `robot-md-dispatcher.service`, and the README now says so.
- **`init` and the README no longer copy `.env` to `/etc`.** Its paths are
  relative to the directory `init` ran in, and the unit reads the installer's
  `dispatcher.env`, so the copy did nothing.
- **The systemd unit runs `robot-md-gateway serve`** instead of the deprecated
  `robot-md-dispatcher` alias, so removing the alias cannot break an install.

## [0.5.0a8] - 2026-09-27

This is the first PyPI release since 0.5.0a6. 0.5.0a7 was never published;
its changes, listed in the section below this one, ship in this release.

### Added

- **The gateway records before it dispatches (OC-M-04).** The allow path now
  writes two entries per invoke instead of one: an **intent** entry after every
  gate has passed and before `target_actuator.execute()` is called, and the
  **outcome** entry after the actuator answered. `AuditEntry` grew
  `entry_kind` (`"intent"` | `"outcome"`, defaulting to `"outcome"` so every
  entry written before this release keeps exactly the meaning it already had),
  plus `tool_name`, `envelope_id`, `nonce` and `intent_chain_hash`. The outcome
  entry's `intent_chain_hash` is the intent entry's chain hash, so the pair is
  one hop apart.

  **The pointer is the linkage; adjacency is not.** With one invoke in flight
  the two entries do sit next to each other, but two invokes are two Starlette
  worker threads and A-intent, B-intent, A-outcome, B-outcome is an ordinary
  interleaving. Read the pair through `intent_chain_hash` and `corr_id`, never
  off the chain by position. There is a test that forces the interleaving rather
  than hoping for it.

  **Nothing that already exists stops verifying.** `verify_audit_bundle`
  recomputes each entry's hash from the dict in the bundle rather than from an
  `AuditEntry` rebuilt out of it, so a bundle signed before these fields existed
  is hashed over exactly the bytes it was signed over. `GET /v1/audit/last`
  returns the entry's `__dict__` and the iOS client decodes it into a
  schema-free `CanonicalValue`, so the five new keys ride along with nothing to
  fall out of date. Both are pinned by tests now, because the obvious
  alternative implementation of either would have silently invalidated every
  bundle ever exported.

  The late record stayed, because the reason it existed is still true: only a
  record written after the dispatch can say what happened. What it could never
  cover is the case where nothing comes back at all, and that case is now on the
  record.

  **An intent is not an action that happened.** The signed intent payload's
  status is `"dispatching"` and is never anything else; the intent NDJSON line
  carries no `outcome` key at all. `scripts/verify_receipt.py --walk` reports an
  intent with no outcome as `dispatch never reported`, which is a named finding
  and not a gap, and `--receipt` refuses an intent record by name rather than
  printing a PASS beside `status=dispatching`.

  **Best effort, unchanged.** Every write in the new path is wrapped the way the
  outcome path already was: a signing failure, a full disk or an unwritable
  export is logged and swallowed. It never crashes the request and never alters
  actuation. A record is evidence, not enforcement.

  Volume note for busy robots: this roughly doubles the durable trace. Bob's
  export was already growing without a shipper; see the shipper unit below.

- **The durable trace is ordered, and a removed line leaves a hole (OC-10).**
  Every `rcan-action-trace/1` line now carries `seq` (monotonic within one export
  file) and `chain_prev` (sha256 of the previous line's bytes, as written, with
  no trailing newline), plus `record_kind`. The head is persisted in a sibling
  `<export>.head` file written **before** the line it describes, so the only
  crash window leaves the head one AHEAD of the file (a line that never landed,
  which a walk reports) and never one behind (a reused seq, which would be a
  silent restart inside the sequence).

  **Lines written before this release bind nothing**, and nothing here pretends
  otherwise. They carry no `seq` and no links, and this release cannot
  retroactively give them any. The first numbered line after such history starts
  at `seq: 1`, sets `chain_prev` to the sha256 of the last unnumbered line's
  bytes, and is marked `chain_note: "unnumbered_history"`.

  **A missing head file beside a numbered export is reported, not silently
  restarted.** The gateway appends, continues from what the file itself still
  proves (last line's `seq` + 1, `chain_prev` over its bytes), and marks that one
  line `chain_note: "head_recovered_from_file"`. Refusing to append was
  considered and rejected: the record path is best effort by contract, and
  refusing would destroy evidence to protect the appearance of an unbroken
  chain. If the head and the tail were removed together, the rebuilt number is
  the truncated file's, and only an off-box copy shows it. The marker is what
  tells a reader to go and compare.

- **`scripts/verify_receipt.py --walk <file>`.** Walks a whole NDJSON export and
  reports the first gap by seq and any chain break. No key, no network, no
  import of this package, so a third party handed the file can run it and check
  the operator's arithmetic. Exit 0 clean, 1 for a gap or a chain break, 3 for
  named findings a person has to read. A clean walk is consistency, not
  completeness, and the output says so.

- **`scripts/rrf_preflight.py`.** Run before a bench run or a live RCAN test,
  it says per robot whether the manifest (and, live, the gateway's receipts)
  can be checked against keys the public registry serves
  (`registry-resolves`), only against the local copies on this host
  (`local-keys-only`), or whether something is inconsistent enough that the run
  must not go ahead (`STOP:<reason>`). It only looks: one GET call site, no
  body, never `/v1/invoke`, never a private key. Standard library plus
  `cryptography`, like `verify_receipt.py`.

- **`scripts/rcan_conformance.py`.** Sends a fixed set of hand-written RCAN
  INVOKE envelopes to one gateway (read tools only, no model, no motion) and
  checks that each is decided the way the gateway's own gates say, that every
  answer is a receipt signed by the gateway key, and that no refusal left an
  intent record in the export. `--enforced` adds the unresolvable-key and
  replay cases for a gateway with `ROBOT_MD_REQUIRE_ENVELOPE_SIGNATURE` on.

  Both scripts ship in the repository and the sdist, not in the wheel.

### Changed

- **The shipper reports tampering instead of re-delivering from zero (OC-10).**
  A persisted offset past the end of the export file means bytes this shipper
  already delivered are gone from the local copy. That now logs
  `TAMPER/TRUNCATED` with the offset, the path and the size, raises
  `ShipperTamperStop`, and exits 3 (which the generated unit lists in
  `RestartPreventExitStatus`, so the journal keeps the line). The offset file is
  left untouched and nothing is re-sent.

  The old behaviour reset to 0 and re-delivered, and it had the failure exactly
  backwards: truncation is the one event the off-box copy exists to survive, and
  quietly starting over turned it into a silent re-upload that made the local
  file authoritative again. This is a report, not a defence. Nothing here
  prevents tampering and nothing here can.

### Fixed

- **Two invokes at once no longer fork the chain or lose a line.** `/v1/invoke`
  is a sync FastAPI path operation, so Starlette runs it in a worker thread and
  two invokes with different msg_ids are genuinely concurrent. Three things were
  not safe under that, and record-before-dispatch made all three twice as likely
  by writing twice per invoke:

  - `AuditChain.append` read `entries[-1].chain_hash`, hashed, then appended.
    Two threads read the same predecessor and both linked to it. Measured on a
    Pi 5 with 8 threads appending 25 entries each and the interpreter switch
    interval turned down: 257 to 302 of 400 entries ended up with a `chain_prev`
    that was not the previous entry's `chain_hash`. The entries were all still
    there; their ORDER stopped being provable, which is what a hash chain is
    for. `append` now holds a `threading.Lock` and RETURNS the stored entry.
  - the intent path read the hash back off `audit_chain.entries[-1]`, which
    under two invokes can be the other request's intent. It reads the returned
    entry now. An evidence link that points at the wrong dispatch is worse than
    one that is absent.
  - `append_trace_line` read the head, wrote the head and appended the line as
    three separate steps, and `write_trace_head` staged through one shared
    `<export>.head.tmp`. Two threads both got seq N, and the second's
    `os.replace` raised `FileNotFoundError` because the first had already
    renamed the temp file away, which the best-effort wrapper swallows: the
    request succeeded and THE TRACE LINE WAS SILENTLY GONE. 8 threads writing 6
    lines each left 6 of 48 lines in the file. Appends are now serialised by a
    per-export-file lock and each writer stages through its own temp name.

- **Three fsyncs before every dispatch was too many; there is now one.** The
  intent line is written before `target_actuator.execute()`, so every fsync on
  that path is time a `drive.stop` or an `arm.estop` spends waiting on an SD
  card before the robot is told anything. Measured on a Pi 5, ext4 on the card,
  per trace line: head `fsync` + directory `fsync` + export-line `fsync` was
  16.3 ms mean / 21.8 ms p95; the head `fsync` alone is 8.3 ms mean / 12.2 ms
  p95. An invoke writes two lines, so the added blocking IO per invoke went from
  32.7 ms to 16.6 ms, of which 8.3 ms is before the dispatch.

  The directory `fsync` and the export-line `fsync` were the two that bought the
  least. Losing the head's rename loses the head, and a missing head is already a
  handled and REPORTED condition (`head_recovered_from_file` on the next line).
  Losing the line lands in the crash window the head file already names and
  `--walk` already reports, and durability of that line is a promise this export
  never made before v0.5.0a8 anyway: it was a plain buffered write.

  **This does not make the record less true, only less likely to survive a power
  cut**, and every way it can be lost is named on the next line written or
  reported by `--walk`. The honest remaining limit: an `fsync` on a stalling SD
  card has no timeout, so a failing card can still make an invoke slow. It
  cannot make it wrong, and unsetting `ROBOT_MD_ATTESTATION_EXPORT_FILE` takes
  the export off the path entirely.

- **A partial last line no longer restarts the sequence or eats the next
  record.** A crash between the first byte of a trace line and its newline
  leaves a torn tail, and dropping the per-line `fsync` above makes that shape
  likelier. Two things went wrong on such a file and both are fixed:

  - `next_trace_link` could not read a seq off the torn line, concluded the file
    had never been numbered, and returned `seq: 1` with
    `chain_note: "unnumbered_history"`. A numbered file restarted at 1 AND said
    on the record that it had never been numbered, which is precisely the silent
    restart this format exists to end. It now looks further back for the last
    line whose number can be read, continues from there, and marks the line
    `chain_note: "previous_line_partial"`. The torn line's own number is
    unreadable and is not guessed.
  - `append_trace_line` wrote straight onto a file that did not end in a
    newline, welding the torn record and the whole new record into one
    unparseable line, so a crash cost two records instead of one. It writes a
    separating newline and leaves the torn line exactly as it is, broken and
    reportable.

  `--walk` names a partial last line as `PARTIAL LINE` and exits 3 rather than
  1: nothing the file claims is missing. The message says that cutting the tail
  off a file looks the same from here and that only an off-box copy separates
  the two.

### The state of the off-box copy, as of this release

**There is no off-box copy yet, and this release does not create one.** No
`platatlas-shipper` process has ever run on the operator's machines: Bob's
export holds 4437 signed records and not one of them has left the box it was
written on, which is the whole finding OC-10 opened with. Everything shipped
here is the half that had to exist first: the trace is ordered, a removed line
leaves a hole, a third party can walk the file, and the shipper reports a
truncation instead of re-delivering over it.

Turning the copy on is a separate, deliberate act. It needs
`PLATATLAS_INGEST_KEY` and `PLATATLAS_ORG_SLUG` in the environment of a
`castor up` run, which renders the unit; merging this release and restarting the
gateway does not start a shipper and does not send anything anywhere.

Until that act, the only durable record of what these robots did is a file on
the machine whose agent did it, and `--walk` reporting a clean file is a
statement about that file's internal arithmetic and nothing more. A clean walk
of a file nobody else holds a copy of is consistency, not completeness. That is
the sentence the essay makes, and it is still true today.

### Deliberately not in this release

- **`ROBOT_MD_REQUIRE_ENVELOPE_SIGNATURE` is still off, and the flip is
  deliberately last.** The Python client has to sign first. `castor`'s
  `bench/sacpaint/gateway.py` `build_envelope` attaches no `envelope_signature`,
  so turning the gate on today returns 403 to `castor bench`, the console and
  the paint rail while the iOS app keeps working. The order is: generate a
  caller identity in `castor up` and publish its kid to the RRF stub, make the
  Python client sign the invoke, and only then render
  `ROBOT_MD_REQUIRE_ENVELOPE_SIGNATURE=1` into the generated policy. Nobody flip
  the flag early.

- **The shipper sends outcomes, not intents, and says so.** PlatAtlas's rcan
  ingest reads `rec.outcome ?? {}` and verifies it. An intent line has no
  `outcome` key on purpose, so an intent would land over there with
  `exec_verdict: "verify_failed"` and `binding_ok: false`. Confirmed by reading
  the rail: the ingest never 4xxs, never throws, never fails the batch, and both
  actor population and action-context indexing are gated on
  `binding_ok && authz_verdict === 'verified'`, so an intent could never be
  counted as an execution. Shipping them would be safe.

  It would not be honest yet, which is the reason it is not done.
  Record-before-dispatch writes one intent per invoke, so shipping them would
  fill the remote store with records marked as failed signature verification
  when not one signature failed: the intent IS signed, correctly, and the field
  says `verify_failed` only because the thing it verifies is not in the record.
  Any recompute over the pack would then report a large and growing population
  of failed signatures that are not failures, which ruins the first number an
  outside party looks at.

  So `ship_once` skips `record_kind: "intent"` lines, counts them, and logs the
  count with the reason. The offset still advances past them, so nothing is
  re-read. Lines with no `record_kind` at all (everything written before
  v0.5.0a8) mean outcome and are shipped. Lines that do not parse are shipped:
  deciding that a malformed line is not evidence is not the shipper's call.

  **The honest cost, stated rather than buried:** the local export stays
  complete and is the copy `--walk` reads, but until this changes the off-box
  copy does NOT hold the record that a dispatch was attempted. A dispatch that
  never reported is visible only in the file the operator controls. Teaching the
  ingest to read `record_kind` is a rail follow-up; when it lands, set
  `PLATATLAS_SHIP_INTENTS=1` and the remote copy becomes complete too.

## [0.5.0a7] - never published, shipped in 0.5.0a8

### Changed

- **Receipts are version 2 and carry the caller.** The signed outcome now
  includes `receipt_version: 2`, `caller` and `tier`, all three inside the
  signed bytes. Until now the serve path collapsed the bearer store to
  `{token: tier}` one step before the only record in this ecosystem that gets
  signed outside the agent's process, so every receipt said an actuate-tier
  principal acted and none said which of the robot's credentials did.

  **`caller` names a CREDENTIAL, never a person.** It is the `caller` field of
  the bearer entry in `bearers.yaml` that authorised the request, the name the
  operator wrote beside a token (`craig-iphone`, `host-config`,
  `readonly-probe`). It says which token was presented. It does not say who was
  holding the device, and no field in the receipt does. A bearer entry with no
  `caller` yields `"caller": null`.

  **Wire change, both versions accepted.** The iOS app, the PlatAtlas console
  and the shipper all read receipts, and receipts already on disk are version 1
  forever. Version 1 is a receipt with no `receipt_version` key; it carries no
  caller and no tier. `scripts/verify_receipt.py` accepts both, says which it
  read, and on a version 2 receipt flips `caller` for its tamper check, so a
  hand-edited caller exits non-zero. `AuditEntry` and `GET /v1/audit/last` grew
  the same two fields; entries exported before this release verify unchanged.

- **A refusal is recorded as a fail, not a pass.** Five cert modules called
  `record_property_pass` on the branch where they REFUSED something, so the
  gateway's own report could not tell a refusal from a success: a gateway that
  denied everything produced the same evidence as one that allowed everything
  correctly, and a tripped ESTOP filed SF-001 evidence in the gateway's favour.
  Every deny branch in `cert/gates.py`, `cert/policy.py`, `cert/rrn_binding.py`,
  `cert/safety.py` and `cert/envelope.py` now records a fail, through a single
  `cert/report.py::record_property` entry point that takes the outcome as an
  argument so a branch cannot inherit a pass from the function name.
  `cert/revocation.py` and `receiver.py` already did this correctly and are
  unchanged. Genuine allow branches still record passes.

  This changes what a released `gateway-authority-*.json` looks like: reports
  that drive deny paths (the emitter does) now show fails against RC-002,
  RC-003, RC-004, GW-002, GW-003, MF-003, SF-001 and SF-002 where they showed
  passes before. Nothing about the gate behaviour changed; only the outcome
  written down did.

- **The replay cache evicts the oldest id, not an arbitrary one.** It was a
  `set` whose overflow branch called `set.pop()`, which removes an arbitrary
  member, so the id it dropped could be the one seen a millisecond earlier and
  dropping an id is exactly what re-enables its replay. It is an
  insertion-ordered queue now: oldest out, everything inside the window stays
  rejected, and re-recording an id does not refresh its place in the queue.

### Added

- **Envelope freshness, the check README has claimed since Plan 6.** An
  envelope's `timestamp_ms` must fall inside a configurable window, by default
  300 seconds either side of the gateway's clock; outside it the envelope is
  denied with `deny: envelope_freshness`, reason `stale_timestamp`, recorded as
  an RC-002 fail and signed like any other decision. The check runs BEFORE the
  replay cache, so a flood of stale envelopes cannot push live ids out of the
  window.

  The honest limit: an envelope that carries no `timestamp_ms` is not
  freshness-checked unless `ROBOT_MD_REQUIRE_ENVELOPE_TIMESTAMP` is on. The iOS
  client signs the field into its pre-image; the bring-up harness and older CLI
  signers do not send it at all, and refusing them all would be a silent break
  for a check they never had. `ROBOT_MD_ENVELOPE_MAX_SKEW_S` sets the width.

- **A `bearers.yaml` with no `caller` field loads.** It used to read
  `row["caller"]` and take the whole gateway down at boot on a file that was
  valid the day it was written. `castor up` generates the field, so this
  affects only hand-written and pre-0.5 files.

- **A driver's structured refusal now reaches the client.** An actuator that
  declines on policy (`outcome_kind="denied"`) already returned a signed 403
  with `deny: actuator_policy` and a `reason` sentence. When the driver also
  produced telemetry — a machine-readable account of *why* — that account is now
  returned under `detail.telemetry`.

  `reason` is prose for a person, and prose gets reworded. A client deciding
  what to do next needs a code it can branch on; without one, every client ends
  up regexing the sentence and the message becomes an accidental API that can
  never change. This is not new information on the wire: telemetry is already
  hashed into the signed outcome (`telemetry_sha256`), so the structure returned
  here is bound to the same signature the sentence is, and the ALLOW path has
  always returned it verbatim.

  The key is **absent**, not empty, when the driver had nothing structured to
  say — `telemetry: {}` would read as a claim that the driver considered the
  question and said nothing about it.

  The first consumer is `so-arm101-actuator` ≥ 0.3.0, whose `arm.move_to`
  refuses an unholdable Cartesian target with codes such as `unreachable`,
  `joint_limits` and `unsafe_pose`:

  ```json
  {
    "detail": {
      "deny": "actuator_policy",
      "reason": "out_of_workspace: x=500mm is outside the declared workspace (-200 to 340mm)",
      "actuator_name": "so-arm101",
      "telemetry": {
        "deny": "out_of_workspace",
        "reason": "x=500mm is outside the declared workspace (-200 to 340mm)"
      },
      "attestation": "attested",
      "envelope_signature": {"kid": "...", "alg": "Ed25519", "sig": "..."}
    }
  }
  ```

  An actuator that CRASHES still returns 500 — unchanged, and still the line
  that keeps a fault from being dressed up as a decision.

## [0.5.0a6] — 2026-07-16

### Security
- **Tools are now bound to caller tiers** (`ROBOT_MD_TOOL_MIN_TIER`). The tier
  gate keys off the envelope's self-declared `scope`, which the caller controls,
  while the allowlist gate never sees the tier — so an envelope naming an
  actuating tool under `scope: "OBSERVE"` cleared both. Binding tiers to the
  TOOL closes that. Unset preserves prior behaviour.
- **An unreadable `manifest_path` now fails closed** as a signed, audited
  `manifest_provenance` denial. Previously a missing file, a directory, or an
  empty string raised through as a bare HTTP 500 with no receipt and no audit
  entry — and clients that accept only 200/403 could not consume it at all.
- Adds the `commission` tier and includes `COMMISSION` in the actuation scopes.
- **An actuator's own policy refusal is now a signed 403**, not a bare 500.
  A driver that declines on policy (`outcome_kind="denied"` — e.g. an RC car
  asked to move with no drive approval open) was falling into the generic
  actuator-failure path: unsigned, and unreadable to clients that accept only
  200/403. It now returns `deny: actuator_policy` with the signed outcome
  attached, like every other gate. An actuator that CRASHES still returns 500 —
  a fault must never be dressed up as a decision.

### Added

- **Signed receipts on the wire.** `/v1/invoke` now embeds the Ed25519-signed
  outcome in the HTTP response so a client can verify the receipt without the
  NDJSON attestation file. ALLOW (200) responses carry a top-level
  `envelope_signature: {kid, alg, sig}`, the full signed `outcome`, and
  `attestation: "attested"`; 403 DENY responses carry the same signed record
  inside `detail`. The signature reuses the exact `build_outcome` +
  `sign_envelope` recipe as the file trace — the wire receipt is byte-identical
  to the file's `outcome` (no new crypto).
- **Explicit unattested marker.** When `ROBOT_MD_ATTESTATION_KEY_FILE`/`KID`
  are unset the gateway still returns 200/403 (never crashes) with
  `attestation: "unattested"` and `envelope_signature: null`, so a client can
  render honestly.
- **`scripts/verify_receipt.py`.** Standalone third-party verifier (stdlib +
  `cryptography` only, no gateway import) that verifies a receipt's signature
  against the kid's public key and proves a one-byte flip fails. Exits 0 only
  when authentic AND tamper-evident.
- **Tests.** `test_receiver_signed_wire.py` (signed-allow / signed-deny /
  unattested-fallback / tamper / wrong-key) and `test_verify_receipt_script.py`
  (subprocess end-to-end).

## [0.5.0a3] — 2026-05-11

### Added

- **Multi-actuator dispatch.** `make_app(actuators={name: Actuator},
  actuator_configs={name: dict})` registers multiple actuators behind one
  gateway. The receiver routes `/v1/invoke` by `envelope.actuator_name`;
  missing name → 422, unknown name → 404. Single-actuator mode
  (`make_app(actuator=...)`) is unchanged and remains the default. Closes
  the robot-md trial → gateway invoke gap for rigs with both a perception
  actuator and a motion actuator (Spec B Phase E).
- **`actuators:` list section in bearers.yaml.** New `load_actuators_section()`
  reads `actuators: [{name, config}, ...]`. The serve path uses the list
  shape when present and falls back to the singular `actuator:` section
  otherwise.
- **`InvokeEnvelope.actuator_name`.** Now a real optional field rather than
  silently dropped via Pydantic's `extra='ignore'`. Required when the
  gateway is configured for multiple actuators; ignored otherwise.

## [0.5.0a2] — 2026-05-10

### Added

- **`telemetry` in `/v1/invoke` 200 response.** Receiver now returns the
  full `outcome.telemetry` dict alongside `outcome_kind`, so callers can
  verify actuator-level success (e.g., `move().reached`) without a second
  round-trip. Required for `bob.local/MOTION-FIDELITY-100` cert-intake
  evidence (Phase 2 of the foundation rebuild roadmap).

## [0.5.0a1] — 2026-05-08

### Added

- **Actuator extension surface.** New `Actuator` Protocol in
  `robot_md_gateway.actuator` discovered via Python entry-points
  (`robot_md_gateway.actuators` group). Built-in `NoOpActuator`. Operators
  publish their own actuator package; gateway picks it up at serve time.
- **Audit-chain outcome fields.** `AuditEntry` gains `actuator_name`,
  `actuator_outcome_kind`, `actuator_telemetry_sha256`, `actuator_telemetry_path`,
  `actuator_error_kind` (all optional, default `None`). Audit entries from v0.4.x
  verify cleanly under the v0.5.0a1 verifier.
- **Per-actuator config.** `bearers.yaml` accepts a new top-level dict shape
  (`bearers:` + `actuator:` keys); the legacy top-level list shape continues to
  work. Actuator config is validated against the actuator's `config_schema`
  using `jsonschema` at serve startup; mismatch fails serve loudly.
- **`list-actuators` subcommand.** Walks the entry-point group; prints each
  discovered actuator's name, description, and config schema. With `--bearers`,
  marks the currently-configured choice with an asterisk.
- **`/v1/audit/last` endpoint.** Read-only; returns the last audit entry as JSON
  for downstream tooling (used by `robot-md invoke --print-bundle-entry` in Plan 2).
- **Telemetry persistence.** Actuators that set `ActuatorOutcome.telemetry_path`
  to a file get the file's bytes hashed into the audit entry alongside the path —
  so the bundle's cryptographic receipt covers what the actuator did, not just
  the gate decision.

### Changed

- `make_app(...)` gains `actuator: Actuator | None = None` and
  `actuator_config: dict | None = None` keyword-only parameters. Existing call
  sites work unchanged (defaults route to `NoOpActuator()` + `{}`).
- `/v1/invoke` response shape gains `actuator_name` and `outcome_kind` fields
  on success. Clients ignoring them are unaffected.
- `BearerStore.from_yaml` accepts both legacy list and new dict shape; legacy
  files require no change.

### Compatibility

- v0.4.x audit chains verify cleanly under v0.5.0a1's verifier (forward-compat
  test in suite). Cross-version verification in the OTHER direction
  (v0.5.0a1 chains under v0.4.x verifier) is NOT supported — chain hash includes
  the new fields.
- Legacy `--legacy-byok-launcher` mode is unchanged.

### Dependencies

- New runtime dep: `jsonschema>=4.0` (used to validate per-actuator config).

## v0.3.0a1 — 2026-05-03

### Renamed

- **Package + GitHub repo: `robot-md-dispatcher` → `robot-md-gateway`.** Old PyPI name republished as a tombstone (v0.2.1) that depends on this package. Old GitHub URL redirects.
- **Module: `robot_md_dispatcher` → `robot_md_gateway`.** Backward-compat shim ships at the old import path with a `DeprecationWarning`. Shim removed in v0.5.0.
- **CLI: `robot-md-gateway`** is the new command. The old `robot-md-dispatcher` command keeps working with a deprecation banner; removed in v0.5.0.

### Scope-shifted

- **Default mode is now receive-only RCAN envelope enforcement.** The gateway accepts signed INVOKE envelopes, verifies them, and dispatches to drivers. The previous v0.2.x planner-launcher mode is preserved behind `--legacy-byok-launcher` for backward compat — deprecation-warned, removed in v0.4.0.
- **Manifest provenance verification added.** Every action's target ROBOT.md is checked for a valid signature against an RRF-registered key (cert property MF-001 / MF-002).
- **Direct device-node bypass denial added.** udev policy generator + service-account isolation enforce the gateway as the exclusive `/dev/tty*` owner (cert property GW-001).

### Forbidden-phrase lint

- The previous v0.2.x framing is now blocked by the ecosystem-wide forbidden-phrase lint (Plan 2). The new README ships into already-honest copy.

## 0.2.0 — 2026-04-24

### Added
- New `robot-md-dispatcher init` subcommand that scaffolds `bearers.yaml`, `.env`, and a `dispatch-test.sh` smoke-test script for a robot whose `ROBOT.md` is already in place. Has a guided mode (explains each knob) and a `--yes` one-shot mode (all defaults).
- `--force` flag to regenerate files (invalidates old tokens).
- `--no-token-stdout` flag that suppresses the "print token once" step — used by the `/enable-dispatch` Claude Code slash command in `robot-md-mcp` so fresh secrets never enter agent context.
- Hard-fail preconditions: `ROBOT.md` must exist and pass `robot_md.validate`; `robot-md-mcp` must be on PATH.

### Changed
- `robot-md>=1.1` is now a runtime dependency (used for ROBOT.md parse + validate via Python API instead of subprocessing the CLI). This pulls in `robot-md`'s transitive deps (numpy, jinja2, jsonschema, mcp, rich, ruamel-yaml, typer, websockets, rcan[pq,crypto]) — install footprint grows accordingly; users on minimal images should be aware.

## 0.1.0 — 2026-04-24

Initial scaffold. FastAPI `/dispatch` endpoint, tier-based gating, bearer auth, systemd install script, BYOK billing pattern.
