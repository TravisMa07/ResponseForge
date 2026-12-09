import json

import httpx
import pytest
from fastapi.testclient import TestClient

from responseforge.api import create_app
from responseforge.integrations.shuffle.models import WorkflowBinding
from tests.rf04.helpers import EXECUTION_SECRET, OTHER_RUN, WF, config, fingerprint, workflow
from tests.rf04.test_client import wire_response
from tests.rf07a.helpers import ENDPOINT, auth, encoded, payload, settings

ROUTE = "/v1/integrations/wazuh/alerts"
POLICY = {"endpoint_id": ENDPOINT.endpoint_id, "rule_id": "550", "workflow_id": WF}


def lab(path):
    from responseforge.integrations.wazuh.models import WazuhWorkflow

    return settings(path, wazuh_workflow=WazuhWorkflow(**POLICY), shuffle_config=config(),
                    shuffle_bindings={WF: WorkflowBinding(version="v1", sha256=fingerprint(workflow()))})


@pytest.mark.parametrize("lose_reply", [False, True])
def test_source_commit_then_restart_and_duplicate_make_one_workflow(tmp_path, lose_reply):
    sends = []

    def manager(request):
        if request.method == "GET":
            return wire_response(200, json=workflow())
        argument = json.loads(json.loads(request.content)["execution_argument"])
        sends.append(argument)
        if lose_reply:
            raise httpx.ReadTimeout("after accept")
        return wire_response(200, json={"success": True, "execution_id": argument["run_id"],
                                        "authorization": EXECUTION_SECRET})

    state = lab(tmp_path / "cases.sqlite")
    def client():
        return TestClient(create_app(state, shuffle_transport=httpx.MockTransport(manager)))

    with client() as first:
        event = first.post(ROUTE, headers=auth(), content=encoded())
        assert event.status_code == 201
    case = event.json()["incident_id"]
    route = f"/v1/incidents/{case}/wazuh/workflow"
    with client() as restarted:
        assert restarted.post(ROUTE, headers=auth(), content=encoded()).status_code == 200
        assert restarted.post(route, headers=auth()).status_code == 403
        forged = restarted.post(f"/v1/incidents/{case}/shuffle/start", headers=auth("analyst"),
                                json={"workflow_id": WF, "run_id": OTHER_RUN})
        assert forged.status_code == 409
        first = restarted.post(route, headers=auth("analyst"))
        assert first.status_code == 200
        assert first.json()["state"] == ("uncertain" if lose_reply else "accepted")
        assert restarted.post(route, headers=auth("analyst")).json() == first.json()
    assert sends == [first.json()["argument"]]
    assert sends[0]["incident_id"] == case and sends[0]["mode"] == "live"


def test_nonmatching_rule_stores_case_without_work(tmp_path):
    state = lab(tmp_path / "cases.sqlite")
    with TestClient(create_app(state)) as client:
        event = client.post(ROUTE, headers=auth(), content=encoded(payload(rule={"id":"551","level":7})))
        assert event.status_code == 201
        case = event.json()["incident_id"]
        assert client.post(f"/v1/incidents/{case}/wazuh/workflow", headers=auth("analyst")).status_code == 409
