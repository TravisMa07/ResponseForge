import asyncio
import io
import json
import runpy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from responseforge.api import create_app
from responseforge.core import CaseService
from responseforge.integrations.shuffle.client import ShuffleTransport
from responseforge.integrations.shuffle.coordinator import ShuffleCoordinator
from responseforge.integrations.wazuh.marker import RESOURCE, MarkerConfig, MarkerProvider
from responseforge.integrations.wazuh.worker import advance
from responseforge.storage import Store
from tests.rf04.helpers import EXECUTION_SECRET, WF, native_result, workflow
from tests.rf04.test_client import wire_response
from tests.rf07a.helpers import ENDPOINT, TOKENS, auth, encoded
from tests.rf07b.helpers import make_material
from tests.rf08.test_workflow import ROUTE, lab

RECEIVER = Path(__file__).resolve().parents[2] / "tools/wazuh-marker/responseforge-marker"


@pytest.fixture(scope="module")
def ca(tmp_path_factory):
    return make_material(tmp_path_factory.mktemp("marker-ca").resolve() / "private")[0]


@pytest.mark.parametrize(
    "fault",
    [
        "success",
        "lost-ack",
        "denied",
        "expired",
        "preexisting",
        "different-agent",
        "missing-effect",
        "observer-error",
        "wrong-value",
        "dry-run",
    ],
)
def test_native_workflow_approval_marker_and_recovery(tmp_path, ca, fault):
    db = tmp_path / "lab.sqlite"
    token = tmp_path.resolve() / "token"
    token.write_text("x" * 64)
    token.chmod(0o600)
    cfg = MarkerConfig(
        manager_origin="https://manager.invalid",
        manager_ca=str(ca),
        observer_origin="https://" + ENDPOINT.hostname,
        observer_ca=str(ca),
        token_file=str(token),
        dispatch_enabled=fault != "dry-run",
    )
    sends, starts, reads = [], [], []
    endpoint = tmp_path / "endpoint"
    endpoint.mkdir()
    receiver = runpy.run_path(str(RECEIVER))["record"]

    def transport(request):
        if request.url.host == "manager.invalid":
            assert request.method == "PUT"
            assert request.url.path == "/active-response"
            assert list(request.url.params.multi_items()) == [("agents_list", "001")]
            assert request.headers["authorization"] == "Bearer " + "x" * 64
            body = json.loads(request.content)
            assert body == {"command": "responseforge-marker0", "arguments": [run]}
            sends.append(run)
            if fault != "missing-effect":
                msg = {"version": 1, "command": "add", "parameters": {"extra_args": [run]}}
                receiver(io.BytesIO(json.dumps(msg).encode() + b"\n"), endpoint)
            if fault == "lost-ack":
                raise httpx.ReadTimeout("lost reply")
            return wire_response(
                200,
                json={
                    "data": {
                        "affected_items": ["010" if fault == "different-agent" else "001"],
                        "total_affected_items": 1,
                        "total_failed_items": 0,
                        "failed_items": [],
                    },
                    "error": 0,
                },
            )
        assert request.method == "GET" and request.url.host == ENDPOINT.hostname
        assert "authorization" not in request.headers
        assert request.url.path == "/rf08/" + run
        reads.append(request.url.params["read"])
        if sends and fault == "observer-error":
            return wire_response(302, content=b"", headers={"Location": "https://other.invalid"})
        if sends and fault == "wrong-value":
            return wire_response(200, content=b"another marker\n")
        path = endpoint / run
        return (
            wire_response(200, content=path.read_bytes()) if path.exists() else wire_response(404)
        )

    def shuffle(request):
        if request.method == "GET":
            return wire_response(200, json=workflow())
        if request.url.path.endswith("/execute"):
            args = json.loads(json.loads(request.content)["execution_argument"])
            starts.append(args)
            return wire_response(
                200,
                json={
                    "success": True,
                    "execution_id": args["run_id"],
                    "authorization": EXECUTION_SECRET,
                },
            )
        result = native_result()
        run = starts[0]["run_id"]
        result[0]["execution_id"] = run
        return wire_response(
            200,
            json={
                "execution_id": run,
                "workflow_id": WF,
                "workflow": workflow(),
                "results": result,
                "execution_argument": json.dumps(starts[0]),
                "status": "FINISHED",
                "authorization": EXECUTION_SECRET,
            },
        )

    marker = MarkerProvider(cfg, ENDPOINT, db, transport=httpx.MockTransport(transport))
    base = lab(db)
    credentials = {
        key: replace(actor, resources=frozenset({RESOURCE})) if actor.actions else actor
        for key, actor in base.credentials.items()
    }
    state = replace(
        base,
        credentials=credentials,
        resource_allowlist={ENDPOINT.endpoint_id: {RESOURCE}},
        providers={marker.name: marker},
        provider_versions={marker.name: marker.version},
        live_dispatch_enabled=cfg.dispatch_enabled,
    )
    now = [datetime.now(UTC)]

    def client():
        return TestClient(
            create_app(
                state,
                shuffle_transport=httpx.MockTransport(shuffle),
                clock=lambda: max(now[0], datetime.now(UTC)),
            )
        )

    def pass_once(case):
        core = CaseService(Store(db), state, clock=lambda: max(now[0], datetime.now(UTC)))
        coordinator = ShuffleCoordinator(
            core,
            ShuffleTransport(state.shuffle_config, transport=httpx.MockTransport(shuffle)),
            state.shuffle_bindings,
        )
        return asyncio.run(
            advance(
                core,
                coordinator,
                case,
                credentials[TOKENS["analyst"]],
                credentials[TOKENS["executor"]],
            )
        )

    with client() as first:
        event = first.post(ROUTE, headers=auth(), content=encoded())
        assert event.status_code == 201
        case = event.json()["incident_id"]
        incident = "/v1/incidents/" + case
        assert pass_once(case) == "workflow_uncertain"
        assert not sends
        start = first.post(incident + "/wazuh/workflow", headers=auth("analyst"))
        run = start.json()["argument"]["run_id"]
        callback = starts[0] | {"workflow_id": WF, "status": "succeeded"}
        del callback["mode"]
        observed = first.post(
            "/v1/integrations/shuffle/callback",
            json=callback,
            headers=auth(
                "workflow",
                **{
                    "X-Request-Timestamp": datetime.now(UTC).isoformat(),
                    "X-Request-Nonce": "rf08-fresh-callback",
                },
            ),
        )
        assert observed.status_code == 200
        assert pass_once(case) == "awaiting_approval"
        finished = first.post(
            incident + "/shuffle/reconcile", headers=auth("analyst"), json={"run_id": run}
        )
        assert finished.status_code == 200 and finished.json()["state"] == "finished"
        read_url = incident + "/wazuh/readback"
        baseline = first.post(read_url, headers=auth("analyst"))
        assert baseline.status_code == 200
        assert baseline.json()["stage"] == "baseline" and baseline.json()["observation"] == "absent"
        action = "/v1/actions/" + run
        expiry = {"expires_at": (datetime.now(UTC) + timedelta(minutes=5)).isoformat()}
        assert (
            first.post(action + "/approve", headers=auth("workflow"), json=expiry).status_code
            == 403
        )
        decision = first.post(
            action + ("/reject" if fault == "denied" else "/approve"),
            headers=auth("approver"),
            json=expiry,
        )
        assert decision.status_code == 200
        if fault == "expired":
            now[0] = datetime.fromisoformat(expiry["expires_at"])
        if fault == "preexisting":
            (endpoint / run).write_text(run + "\n")
        body = {"provider": marker.name}
        driver_state = pass_once(case)
        expected = {
            "expired": "expired",
            "denied": "rejected",
            "dry-run": "dry_run",
            "success": "effect_verified",
        }.get(fault, "effect_unverified")
        assert driver_state == expected
        sent = first.post(action + "/execute", headers=auth("executor"), json=body)
        if fault in {"expired", "denied", "dry-run"}:
            assert sent.status_code in {403, 409} and not sends and len(reads) == 1
            if fault == "denied":
                denied = first.post(read_url, headers=auth("analyst"))
                assert (
                    denied.json()["stage"] == "denied" and denied.json()["observation"] == "absent"
                )
            return
        assert sent.status_code == 200
    with client() as restarted:
        recovered = pass_once(case)
        assert recovered == (
            "effect_verified"
            if fault in {"success", "lost-ack", "different-agent"}
            else "effect_unverified"
        )
        found = restarted.post(action + "/reconcile", headers=auth("executor"), json=body)
        assert found.status_code == 200
        expected_state = (
            "uncertain"
            if fault in {"lost-ack", "different-agent", "preexisting"}
            else "acknowledged"
        )
        assert found.json()["dispatch_state"] == expected_state
        assert found.json()["verification"]["verified_live"] == (
            fault in {"success", "lost-ack", "different-agent"}
        )
        repeated = restarted.post(action + "/execute", headers=auth("executor"), json=body)
        assert repeated.json() == found.json()
        assert len(starts) == 1 and len(sends) == int(fault != "preexisting")
        if fault == "success":
            before = restarted.post(read_url, headers=auth("analyst"))
            assert before.json()["observation"] == "present"
            (endpoint / run).unlink()
            after = restarted.post(read_url, headers=auth("analyst"))
            assert (
                after.json()["stage"] == "restoration" and after.json()["observation"] == "absent"
            )
        report = restarted.get(incident + "/report", headers=auth("analyst")).json()
        proof = report["marker_observations"][0]
        assert bool(proof["attempt_at"]) == bool(sends)
        assert bool(proof["acknowledged_at"]) == (expected_state == "acknowledged")
        assert "manager.invalid" not in str(report) and "x" * 64 not in str(report)
        assert len(reads) == len(set(reads))
        if fault == "success":
            with Store(db).transaction() as tx:
                ack = tx.get("callbacks", "rf08-marker-ack:" + run)
                ack["acknowledged_at"] = "sensitive-corrupt-proof"
                tx.replace("callbacks", "rf08-marker-ack:" + run, ack)
            damaged = restarted.get(incident + "/report", headers=auth("analyst"))
            assert "sensitive-corrupt-proof" not in damaged.text
            assert damaged.json()["marker_observations"][0]["acknowledged_at"] is None
