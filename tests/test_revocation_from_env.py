"""RRFRevocationResolverFromEnv: the registry's /v2/keys answers mapped to
revoked / not revoked / could-not-check, and serve's opt-in."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from robot_md_gateway.auth import RRFRevocationResolverFromEnv

ANSWERS: dict[str, tuple[int, object]] = {
    "k-active": (200, {"kid": "k-active", "status": "active"}),
    "k-stub": (200, {"kid": "k-stub", "public_key_pem": "x"}),
    "k-revoked": (410, {"error": "kid revoked"}),
    "k-revoked-200": (200, {"status": "revoked"}),
    "k-unknown": (404, {"error": "kid not registered"}),
    "k-broken": (502, {"error": "registry temporarily unavailable"}),
    "k-odd": (200, {"status": "suspended"}),
    "k-list": (200, ["not", "an", "object"]),
}


class _Registry(BaseHTTPRequestHandler):
    seen: list[str] = []

    def do_GET(self):  # noqa: N802
        kid = self.path.rsplit("/", 1)[-1]
        _Registry.seen.append(self.headers.get("User-Agent", ""))
        code, body = ANSWERS.get(kid, (404, {}))
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


@pytest.fixture(scope="module")
def registry():
    httpd = HTTPServer(("127.0.0.1", 0), _Registry)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


@pytest.mark.parametrize("kid,want", [
    ("k-active", False), ("k-stub", False),
    ("k-revoked", True), ("k-revoked-200", True),
    ("k-unknown", None), ("k-broken", None), ("k-odd", None), ("k-list", None),
    ("../etc/passwd", None),
])
def test_registry_answers(registry, kid, want):
    assert RRFRevocationResolverFromEnv(registry).is_revoked(kid) is want


def test_unreachable_is_could_not_check():
    r = RRFRevocationResolverFromEnv("http://127.0.0.1:9", timeout_s=0.5)
    assert r.is_revoked("k-active") is None


def test_sends_an_identifying_user_agent(registry):
    RRFRevocationResolverFromEnv(registry).is_revoked("k-active")
    assert "revocation" in _Registry.seen[-1]


@pytest.fixture
def _env(monkeypatch):
    for v in ("ROBOT_MD_CHECK_REVOCATION", "ROBOT_MD_REVOCATION_URL", "OPENCASTOR_OPS_RRF_URL"):
        monkeypatch.delenv(v, raising=False)
    return monkeypatch


def test_off_unless_asked(_env):
    assert RRFRevocationResolverFromEnv.from_env() is None


def test_url_order(_env):
    _env.setenv("ROBOT_MD_CHECK_REVOCATION", "1")
    assert RRFRevocationResolverFromEnv.from_env().base_url == "https://robotregistryfoundation.org"
    _env.setenv("OPENCASTOR_OPS_RRF_URL", "http://127.0.0.1:8090/")
    assert RRFRevocationResolverFromEnv.from_env().base_url == "http://127.0.0.1:8090"
    _env.setenv("ROBOT_MD_REVOCATION_URL", "https://reg.example")
    assert RRFRevocationResolverFromEnv.from_env().base_url == "https://reg.example"


def test_a_revoked_signer_is_refused_end_to_end(registry):
    """A signed envelope from a revoked kid gets a signed 403 revoked_key;
    one the registry cannot answer for is refused too."""
    import base64
    import time
    import uuid

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from fastapi.testclient import TestClient

    from robot_md_gateway.actuator import NoOpActuator
    from robot_md_gateway.cert.envelope import canonical_json
    from robot_md_gateway.cert.policy import ToolAllowlist
    from robot_md_gateway.receiver import make_app

    priv = Ed25519PrivateKey.generate()
    pem = priv.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)

    class _Keys:
        def resolve_public_key_pem(self, kid):
            return pem

    app = make_app(resolver=_Keys(), actuator=NoOpActuator(), actuator_config={},
                   tool_allowlist=ToolAllowlist(allowed_tools=("status.report",)),
                   bearer_tiers={"tok": "actuate"}, require_envelope_signature=True,
                   revocation_resolver=RRFRevocationResolverFromEnv(registry))
    client = TestClient(app)

    def send(kid):
        env = {"type": "rcan/v1/invoke", "msg_id": str(uuid.uuid4()), "ruri": "rcan://x/y/z",
               "scope": "READ", "tool_name": "status.report", "tool_args": {},
               "manifest_path": "/nonexistent", "nonce": uuid.uuid4().hex,
               "timestamp_ms": int(time.time() * 1000)}
        sig = priv.sign(canonical_json(env))
        env["envelope_signature"] = {"alg": "Ed25519", "kid": kid,
                                     "sig": base64.b64encode(sig).decode()}
        return client.post("/v1/invoke", json=env, headers={"Authorization": "Bearer tok"})

    for kid in ("k-revoked", "k-unknown"):
        r = send(kid)
        assert r.status_code == 403, (kid, r.text)
        assert r.json()["detail"]["deny"] == "revoked_key"
    assert send("k-active").json().get("detail", {}).get("deny") != "revoked_key"
