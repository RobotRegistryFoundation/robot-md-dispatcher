"""Gateway Authority cert-property report assembler.

Accumulates property pass/fail records in process memory and serializes
them on demand to the JSON shape asserted by spec §5 —
`gateway-authority-<repo>-<sha>.json`.

Covers all 14 gateway-authority cert properties as of Plan 6 Phase 2:
MF-001/002, GW-001/002/003, RC-001/002/003/004, SF-001/002, EV-001,
RR-001/002. Signed at release time by `scripts/emit_gateway_authority_report.py`
using the gateway's release Ed25519 key (`schema_version` 1.0); unsigned
runs continue to write `schema_version` 0.1 for local/dev use.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

#: Upper bound on in-memory PropertyRecords retained in `_GLOBAL_REPORT`.
#: Prevents unbounded memory growth in long-running `serve` processes (under
#: systemd `MemoryMax=1G`) while preserving plenty of history for CI/HIL cert
#: report assembly.
DEFAULT_MAX_REPORT_RECORDS = 10_000


@dataclass
class PropertyRecord:
    property_id: str
    outcome: str
    evidence: dict
    recorded_at: str


@dataclass
class CertReport:
    repo: str
    sha: str
    schema_version: str = "0.1"
    properties: list[PropertyRecord] = field(default_factory=list)
    max_records: int = DEFAULT_MAX_REPORT_RECORDS
    #: Records dropped to stay under ``max_records``, so a report says it is partial.
    dropped_records: int = 0


_GLOBAL_REPORT: CertReport = CertReport(repo="robot-md-gateway", sha="HEAD")


def record_property_pass(*, property_id: str, evidence: dict) -> None:
    _record(property_id=property_id, outcome="pass", evidence=evidence)


def record_property_fail(*, property_id: str, evidence: dict) -> None:
    _record(property_id=property_id, outcome="fail", evidence=evidence)


def record_property(*, property_id: str, outcome: str, evidence: dict) -> None:
    """Record one cert-property observation whose outcome the CALLER computes.

    The gate modules (policy, gates, rrn_binding, safety, envelope) go through
    this single entry point rather than the two fixed-outcome helpers, because
    the bug it exists to stop was a deny branch calling the pass helper: every
    refusal in those files was filed as a pass, so a tripped ESTOP appeared in
    the report as SF-001 evidence in favour of the gateway. One recorder with
    an explicit ``outcome`` at each call site means the branch and the outcome
    are read together, and a pass cannot be inherited from the function name.

    ``record_property_pass`` / ``record_property_fail`` stay for the call sites
    that are unambiguous (receiver.py, revocation.py, audit.py).
    """
    if outcome not in ("pass", "fail"):
        raise ValueError(f"outcome must be 'pass' or 'fail', got {outcome!r}")
    _record(property_id=property_id, outcome=outcome, evidence=evidence)


def _record(*, property_id: str, outcome: str, evidence: dict) -> None:
    cap = _GLOBAL_REPORT.max_records
    if cap > 0 and len(_GLOBAL_REPORT.properties) >= cap:
        overflow = len(_GLOBAL_REPORT.properties) - cap + 1
        del _GLOBAL_REPORT.properties[:overflow]
        _GLOBAL_REPORT.dropped_records += overflow
    _GLOBAL_REPORT.properties.append(PropertyRecord(
        property_id=property_id,
        outcome=outcome,
        evidence=evidence,
        recorded_at=datetime.now(tz=timezone.utc).isoformat(),
    ))


def serialize(*, repo: str, sha: str) -> dict:
    out = _serialize(repo=repo, sha=sha)
    if _GLOBAL_REPORT.dropped_records:
        # Only when records were dropped, so a full report's shape is unchanged.
        out["dropped_records"] = _GLOBAL_REPORT.dropped_records
    return out


def _serialize(*, repo: str, sha: str) -> dict:
    return {
        "schema_version": _GLOBAL_REPORT.schema_version,
        "repo": repo,
        "sha": sha,
        "track": "gateway-authority",
        "properties": [
            {
                "property_id": r.property_id,
                "outcome": r.outcome,
                "evidence": r.evidence,
                "recorded_at": r.recorded_at,
            }
            for r in _GLOBAL_REPORT.properties
        ],
    }


def write(path: Path, *, repo: str, sha: str) -> None:
    path.write_text(json.dumps(serialize(repo=repo, sha=sha), indent=2))


def reset() -> None:
    """Test helper — clears the in-memory report."""
    _GLOBAL_REPORT.properties.clear()
    _GLOBAL_REPORT.dropped_records = 0
