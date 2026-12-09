import asyncio
import io
import json
import runpy
import ssl
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from uuid import uuid4

import httpx
import pytest

from responseforge.__main__ import load_settings
from responseforge.integrations.wazuh.marker import MarkerConfig, MarkerProvider
from responseforge.integrations.wazuh.worker import principal
from tests.rf04.helpers import KEY, WF, fingerprint, workflow
from tests.rf07a.helpers import ENDPOINT, TOKENS
from tests.rf07b.helpers import make_material
from tests.rf08.test_marker import RECEIVER
from tests.rf08.test_workflow import POLICY, lab


@pytest.mark.parametrize(
    "bad", ["add-command", "path", "extra", "symlink", "duplicate", "writable", "oversize"]
)
def test_receiver_refuses_without_changing_existing_files(tmp_path, bad):
    record = runpy.run_path(str(RECEIVER))["record"]
    root = tmp_path / "marker"
    root.mkdir()
    sentinel = tmp_path / "sentinel"
    sentinel.write_bytes(b"original")
    identity = str(uuid4())
    msg = {"version": 1, "command": "add", "parameters": {"extra_args": [identity]}}
    if bad == "add-command":
        msg["command"] = "delete"
    if bad == "path":
        msg["parameters"]["extra_args"] = ["../sentinel"]
    if bad == "extra":
        msg["parameters"]["extra_args"].append("arbitrary")
    if bad == "symlink":
        (root / identity).symlink_to(sentinel)
    if bad == "duplicate":
        (root / identity).write_bytes(b"original")
    if bad == "writable":
        root.chmod(0o777)
    if bad == "oversize":
        msg["padding"] = "x" * 16385
    before = {p.name: p.read_bytes() for p in root.iterdir()}
    with pytest.raises((OSError, ValueError)):
        record(io.BytesIO(json.dumps(msg).encode() + b"\n"), root)
    assert {p.name: p.read_bytes() for p in root.iterdir()} == before
    assert sentinel.read_bytes() == b"original"


def test_file_loader_and_worker_require_bound_private_inputs(tmp_path):
    root = tmp_path.resolve()
    ca, _, _ = make_material(root / "private")
    db = root / "core.sqlite"
    native = lab(db)
    actors = {
        token: {
            "actor_id": actor.actor_id,
            "roles": list(actor.roles),
            "endpoint_ids": list(actor.endpoint_ids),
            "actions": list(actor.actions),
            "resources": list(actor.resources),
            "sources": list(actor.sources),
            "human": actor.human,
        }
        for token, actor in native.credentials.items()
    }
    body = {
        "database_path": str(db),
        "mode": "live",
        "endpoints": [e.model_dump() for e in native.endpoints],
        "credentials": actors,
        "resource_allowlist": {},
        "shuffle": {
            "base_url": "https://shuffle.invalid",
            "api_key": KEY,
            "workflow_bindings": {WF: {"version": "v1", "sha256": fingerprint(workflow())}},
        },
        "wazuh": native.wazuh.model_dump(),
        "wazuh_workflow": POLICY,
        "wazuh_marker": {
            "manager_origin": "https://manager.invalid",
            "manager_ca": str(ca),
            "observer_origin": "https://" + ENDPOINT.hostname,
            "observer_ca": str(ca),
            "token_file": str(root / "jwt"),
        },
    }
    path = root / "config.json"
    path.write_text(json.dumps(body))
    state = load_settings(path)
    assert not state.live_dispatch_enabled
    assert state.providers["wazuh-marker"].endpoint == ENDPOINT
    secret = root / "secret"
    secret.write_text(TOKENS["analyst"])
    secret.chmod(0o600)
    assert principal(state, secret, "analyst") == native.credentials[TOKENS["analyst"]]
    with pytest.raises(ValueError):
        principal(state, secret, "executor")
    secret.write_text(TOKENS["approver"])
    with pytest.raises(ValueError):
        principal(state, secret, "approver")
    analyst, executor = root / "analyst-token", root / "executor-token"
    for target, role in ((analyst, "analyst"), (executor, "executor")):
        target.write_text(TOKENS[role])
        target.chmod(0o600)
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "responseforge.integrations.wazuh.worker",
            "--config",
            str(path),
            "--analyst-token-file",
            str(analyst),
            "--executor-token-file",
            str(executor),
            "--window-seconds",
            "1",
        ],
        timeout=15,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0 and json.loads(result.stdout) == {}
    assert not (root / "jwt").exists()
    body["wazuh_marker"]["observer_origin"] = "https://another.invalid"
    path.write_text(json.dumps(body))
    with pytest.raises(ValueError):
        load_settings(path)


def test_actual_observer_https_checks_ca_san_no_redirect_and_no_proxy(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    cert, key = root / "cert.pem", root / "key.pem"
    cfg = root / "server.cnf"
    cfg.write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n"
        "[ext]\nsubjectAltName=DNS:localhost\nbasicConstraints=critical,CA:TRUE\n"
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-config",
            str(cfg),
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ],
        check=True,
        capture_output=True,
    )
    other, _, _ = make_material(root / "other")
    identity = str(uuid4())
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.path, self.headers.get("Authorization")))
            self.send_response(200 if len(seen) == 1 else 302)
            self.send_header("Location", "https://other.invalid")
            self.end_headers()
            self.wfile.write((identity + "\n").encode())

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
            monkeypatch.setenv("NO_PROXY", "")

            def provider(host, ca):
                settings = MarkerConfig(
                    manager_origin="https://manager.invalid",
                    observer_origin=f"https://{host}:{server.server_port}",
                    manager_ca=str(cert),
                    observer_ca=str(ca),
                    token_file=str(root / "unused"),
                )
                return MarkerProvider(
                    settings, ENDPOINT.model_copy(update={"hostname": host}), root / "lab.sqlite"
                )

            assert asyncio.run(provider("localhost", cert).observe(identity)) == "present"
            with pytest.raises(ValueError):
                asyncio.run(provider("localhost", cert).observe(identity))
            for host, ca in [("127.0.0.1", cert), ("localhost", other)]:
                with pytest.raises(httpx.ConnectError):
                    asyncio.run(provider(host, ca).observe(identity))
            assert len(seen) == 2 and all(auth is None for _, auth in seen)
        finally:
            server.shutdown()
            thread.join()
