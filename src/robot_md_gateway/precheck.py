"""Motion precheck: an operator-chosen command that must say yes before any motion.

The gateway runs the command before dispatching a request that MOVES (its tool
is in the target actuator's `motion_capabilities`). Exit status 0 lets the
request continue to dispatch; anything else refuses it with a signed 403
(`deny: motion_precheck`). A declared stop never comes here: stops take their
own path and are never held up by this check.

It exists so that a cell's own change records can hold motion: for example
`robot-gate change status --dir /opt/robot-gate/cell --json` exits non-zero
while a change is unrecorded, waiting for a person's review, or blocked. The
gateway does not know what the command checks; it only honours the answer.

FAIL CLOSED. A command that cannot be started, times out, or crashes refuses
the motion. A precheck that is configured but broken must never read as yes.

The answer is cached for `ttl_s` seconds (default 2) so a stream of motion
requests does not start one process each. A change made on disk is therefore
honoured within `ttl_s`.
"""

from __future__ import annotations

import json
import shlex
import subprocess
import threading
import time
from collections.abc import Callable, Sequence

_MAX_REASON = 300


class CommandPrecheck:
    """Callable `() -> (ok, reason)` backed by an external command."""

    def __init__(
        self,
        argv: Sequence[str],
        *,
        ttl_s: float = 2.0,
        timeout_s: float = 5.0,
        clock: Callable[[], float] = time.monotonic,
        run: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    ) -> None:
        if not argv:
            raise ValueError("motion precheck command is empty")
        self.argv = list(argv)
        self.ttl_s = max(0.0, float(ttl_s))
        self.timeout_s = float(timeout_s)
        self._clock = clock
        self._run = run
        self._lock = threading.Lock()
        self._cached: tuple[float, bool, str] | None = None

    @classmethod
    def from_string(cls, command: str, **kw) -> "CommandPrecheck":
        return cls(shlex.split(command), **kw)

    def _ask(self) -> tuple[bool, str]:
        try:
            proc = self._run(
                self.argv, capture_output=True, text=True, timeout=self.timeout_s, check=False,
            )
        except subprocess.TimeoutExpired:
            return False, f"precheck timed out after {self.timeout_s:g} s"
        except (OSError, ValueError) as exc:
            return False, f"precheck could not run: {exc}"
        if proc.returncode == 0:
            return True, "ok"
        return False, _reason(proc.stdout, proc.stderr, proc.returncode)

    def __call__(self) -> tuple[bool, str]:
        with self._lock:
            now = self._clock()
            if self._cached is not None and now - self._cached[0] < self.ttl_s:
                return self._cached[1], self._cached[2]
            try:
                ok, reason = self._ask()
            except Exception as exc:  # noqa: BLE001 - nothing escapes; fail closed
                ok, reason = False, f"precheck failed: {type(exc).__name__}"
            self._cached = (now, ok, reason)
            return ok, reason


def _reason(stdout: str | None, stderr: str | None, code: int) -> str:
    """A short reason: a JSON `reason` field if the command printed one, else its first line."""
    out = (stdout or "").strip()
    if out.startswith("{"):
        try:
            doc = json.loads(out)
            if isinstance(doc, dict) and isinstance(doc.get("reason"), str) and doc["reason"]:
                return doc["reason"][:_MAX_REASON]
        except ValueError:
            pass
    for text in (out, (stderr or "").strip()):
        if text:
            return text.splitlines()[0][:_MAX_REASON]
    return f"precheck exited {code}"
