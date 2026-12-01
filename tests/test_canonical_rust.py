"""robot_md_gateway.canonical: the Rust path must give rcan's exact bytes and errors.

These bytes are hashed into the audit chain and signed, so any difference
would break every signature check. rcan.encoding.canonical_json is the
reference; the Rust path (graft-core) is only an accelerator.
"""

from __future__ import annotations

import math
import random

import pytest
from rcan.encoding import canonical_json as reference

from robot_md_gateway import canonical


def _outcome(fn, value, **kw):
    try:
        return ("bytes", fn(value, **kw))
    except Exception as exc:  # noqa: BLE001 - comparing which error, not handling it
        return ("error", type(exc).__name__)


def _random_value(rng: random.Random, depth: int = 0):
    kinds = ["int", "float", "str", "bool", "none"] + (["list", "dict"] if depth < 3 else [])
    kind = rng.choice(kinds)
    if kind == "int":
        return rng.choice([0, -1, 7, 2**31, -(2**53), 2**53, rng.randint(-10**6, 10**6)])
    if kind == "float":
        return rng.choice([0.1 + 0.2, -0.0, 1e21, 1e-7, 5e-324, 123456789012345680000.0, rng.uniform(-1e9, 1e9), 50.0])
    if kind == "str":
        return "".join(chr(rng.choice([0x1F, 0x22, 0x5C, 0x7F, 0xE9, 0x2028, 0x1F600, 0x41, 0x7A])) for _ in range(rng.randint(0, 8)))
    if kind == "bool":
        return rng.choice([True, False])
    if kind == "none":
        return None
    if kind == "list":
        return [_random_value(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    return {_random_key(rng): _random_value(rng, depth + 1) for _ in range(rng.randint(0, 5))}


def _random_key(rng: random.Random) -> str:
    return "".join(rng.choice("abcXYZ_é😀 ") for _ in range(rng.randint(1, 5)))


def test_the_rust_path_is_on_where_graft_core_is_installed():
    pytest.importorskip("graft_core")
    assert canonical.rust_active()


def test_same_bytes_as_rcan_on_3000_random_records():
    rng = random.Random(20261130)
    for _ in range(3000):
        record = {_random_key(rng): _random_value(rng) for _ in range(rng.randint(1, 8))}
        assert canonical.canonical_json(record) == reference(record), record


@pytest.mark.parametrize(
    "value",
    [
        {1: 2},                      # int key: rcan refuses; json.dumps would accept it
        {True: 1},                   # bool key
        {"a": {2: 3}},               # nested int key
        {"a": [{3: 4}]},             # int key inside a list
        {"x": float("nan")},
        {"x": math.inf},
        {"x": b"a"},
        {"x": {1}},
        {"x": (1, 2)},
        {"x": 2**60},                # beyond 2**53: Rust refuses, rcan writes binary64
        {"x": -(2**70)},
        {"x": -0.0},
        {"x": "\ud800"},             # lone surrogate
        {"x": 50.0},
        {"x": 1e21},
        {},
    ],
)
def test_same_bytes_or_same_error_as_rcan_on_edge_cases(value):
    assert _outcome(canonical.canonical_json, value) == _outcome(reference, value)


def test_exclude_drops_only_the_top_level_key():
    body = {"a": 1, "sig": "x", "nested": {"sig": "kept"}}
    assert canonical.canonical_json(body, exclude="sig") == reference(body, exclude="sig")
    assert b"kept" in canonical.canonical_json(body, exclude="sig")


def test_it_can_be_turned_off(monkeypatch):
    monkeypatch.setattr(canonical, "_use_rust", False)
    assert not canonical.rust_active()
    assert canonical.canonical_json({"b": 1, "a": [1.5, "x"]}) == reference({"b": 1, "a": [1.5, "x"]})
