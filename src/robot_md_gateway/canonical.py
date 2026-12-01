"""Canonical JSON (RFC 8785) for everything the gateway hashes or signs.

Same function, same bytes, same errors as ``rcan.encoding.canonical_json``,
which stays the reference. When graft-core (the Rust kernel) is installed,
the bytes come from its RFC 8785 implementation, about twice as fast on the
records the gateway writes per move. Rust is used only where it is known to
give rcan's exact bytes:

- every dict key at every depth is a ``str`` (``json.dumps`` would quietly
  turn an int or bool key into a string, which rcan refuses);
- Rust accepts the value (it refuses, for example, integers beyond 2**53,
  which rcan writes as the binary64 value a JavaScript reader sees).

Anything else goes to rcan, so rcan decides the bytes or raises its own error.
``ROBOT_MD_RUST_CANONICAL=0`` turns the Rust path off.
"""

from __future__ import annotations

import json
import os
from typing import Any

from rcan.encoding import canonical_json as _rcan_canonical_json

try:  # Optional: the Rust kernel. Absent on platforms without a prebuilt wheel.
    import graft_core as _graft_core
except ImportError:  # pragma: no cover - depends on the platform
    _graft_core = None

_CANONICALIZE_OP = 2  # graft-verify's dispatcher: {"value": v} -> {"ok": true, "canonical": "..."}
_use_rust = _graft_core is not None and os.environ.get("ROBOT_MD_RUST_CANONICAL", "1") != "0"

__all__ = ["canonical_json", "rust_active"]


def rust_active() -> bool:
    """True when canonical JSON is computed by graft-core."""
    return _use_rust


def _str_keys_only(value: Any) -> bool:
    kind = type(value)
    if kind is dict:
        for key, item in value.items():
            if type(key) is not str or not _str_keys_only(item):
                return False
        return True
    if kind is list or kind is tuple:
        return all(_str_keys_only(item) for item in value)
    return True


def canonical_json(body: dict[str, Any], *, exclude: str | None = None) -> bytes:
    """Return the canonical UTF-8 bytes of ``body`` (see rcan.encoding.canonical_json)."""
    if _use_rust and type(body) is dict:
        data = {k: v for k, v in body.items() if k != exclude} if exclude is not None else body
        if _str_keys_only(data):
            try:
                out = json.loads(_graft_core.verify_json(_CANONICALIZE_OP, json.dumps({"value": data}, allow_nan=False)))
            except (TypeError, ValueError):
                out = None
            if out and out.get("ok") is True and isinstance(out.get("canonical"), str):
                return out["canonical"].encode("utf-8")
    return _rcan_canonical_json(body, exclude=exclude)
