"""Offline replay of one pinned, externally captured benign Wazuh delivery."""

import argparse
import hashlib
import json
import os
import secrets
from pathlib import Path

from fastapi.testclient import TestClient

from responseforge.api import create_app
from responseforge.contracts import EndpointRef
from responseforge.integrations.wazuh.models import WazuhAgentBinding, WazuhConfig
from responseforge.integrations.wazuh.security import (
    atomic_directory,
    decode_json,
    read_file,
    write_private,
)
from responseforge.runtime import Principal, Settings

SOURCE = "c304f93ea2d56b4bd8d7b01647b20adf2674c7c9fe6dfdafa5db90070181bfa5"
LINE = "27e51dff4cca0686758dabb026a28fa08d93b5df2d51d5bf9d0d340f499e9107"
BINDING = "522f3b85ba547c2914c7989b38a4086997286f80f6f451fcf4d8fa47e16c1764"
ROUTE = "/v1/integrations/wazuh/alerts"


def require(ok: bool, stage: str) -> None:
    if not ok:
        raise ValueError(stage)


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def qualify(capture: Path, binding: Path, output: Path) -> None:
    data = read_file(capture, 90858, private=True)
    require(len(data) == 90858 and digest(data) == SOURCE, "source identity")
    raw = data.split(b"\n")[19]
    require(len(raw) == 974 and digest(raw) == LINE, "record identity")
    cfg = decode_json(read_file(binding, 1024, private=True))
    require(isinstance(cfg, dict) and set(cfg) == {"hostname", "agent_id"}, "binding fields")
    agent, host = cfg["agent_id"], cfg["hostname"]
    require(digest((agent + "\0" + host).encode()) == BINDING, "independent binding")
    token = secrets.token_hex(32)
    endpoint_id = "capture-contract-endpoint"
    principal = Principal(
        "capture-source",
        frozenset({"source"}),
        frozenset({endpoint_id}),
        frozenset(),
        frozenset(),
        frozenset({"wazuh"}),
    )

    def app_at(path: Path, name: str):
        endpoint = EndpointRef(endpoint_id=endpoint_id, hostname=name, agent_id=agent)
        return create_app(
            Settings(
                database_path=path,
                mode="live",
                endpoints=(endpoint,),
                credentials={token: principal},
                wazuh=WazuhConfig(
                    manager_id="release-qa",
                    source_actor_id=principal.actor_id,
                    agents=(WazuhAgentBinding(agent_id=agent, endpoint=endpoint),),
                ),
            )
        )

    auth = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
    with atomic_directory(output) as stage:
        db = stage / "capture.sqlite3"
        with TestClient(app_at(db, "unbound.invalid")) as client:
            require(client.post(ROUTE, content=raw).status_code == 401, "authentication")
            require(client.post(ROUTE, content=raw, headers=auth).status_code == 403, "allowlist")
        with TestClient(app_at(db, host)) as client:
            first = client.post(ROUTE, content=raw, headers=auth)
            require(
                first.status_code == 201 and first.json()["duplicate"] is False, "first acceptance"
            )
            incident = first.json()["incident_id"]
        restored = app_at(db, host)
        with TestClient(restored) as client:
            duplicate = client.post(ROUTE, content=raw, headers=auth)
            require(
                duplicate.status_code == 200
                and duplicate.json()["duplicate"] is True
                and duplicate.json()["incident_id"] == incident,
                "durable duplicate",
            )
            require(
                client.post(ROUTE, content=raw + b"\n", headers=auth).status_code == 409,
                "byte conflict",
            )
            with restored.state.store.transaction() as tx:
                require(
                    len(tx.list("incidents"))
                    == len(tx.list("alerts"))
                    == len(tx.list("callbacks"))
                    == 1,
                    "one case",
                )
                stored = tx.list("alerts")[0]
                receipt = tx.get("callbacks", "wazuh-source:" + incident)
                require(
                    receipt is not None and receipt["raw_json"].encode() == raw, "original receipt"
                )
                require(
                    stored["source"] == "wazuh"
                    and stored["mode"] == "live"
                    and stored["endpoint"]["endpoint_id"] == endpoint_id
                    and stored["event_time"] == "2026-10-23T10:13:50.349000Z"
                    and stored["severity"] == "medium"
                    and stored["rule_id"] == "wazuh:60602",
                    "canonical mapping",
                )
        write_private(
            stage / "result.json",
            (
                json.dumps(
                    {
                        "source_sha256": SOURCE,
                        "record_sha256": LINE,
                        "record_bytes": len(raw),
                        "source_release": "4.14.10-rc1",
                        "contract_passed": True,
                        "http_statuses": [401, 403, 201, 200, 409],
                        "verified_endpoint_effect": False,
                    },
                    indent=2,
                )
                + "\n"
            ).encode(),
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("capture", "binding", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)  # Keep SQLite and its journal private as standalone files.
    try:
        qualify(args.capture, args.binding, args.output)
    except (ValueError, TypeError, KeyError, OSError):
        parser.exit(1, "Capture contract verification failed.\n")
    print("Captured release-QA contract passed.")
