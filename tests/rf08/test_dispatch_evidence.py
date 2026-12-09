from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from responseforge.api import create_app
from responseforge.contracts import Mode
from tests.rf02.helpers import prepared, world
from tests.rf02.test_api import auth


@pytest.mark.parametrize(
    ("behavior", "expected_state", "effect"),
    [
        ("effect_then_error", "uncertain", True),
        ("error_before_effect", "uncertain", False),
        ("success", "acknowledged", True),
    ],
)
def test_live_acknowledgement_survives_read_only_reconciliation(
    tmp_path: Path, behavior: str, expected_state: str, effect: bool
) -> None:
    lab = world(tmp_path / "case.sqlite", mode=Mode.LIVE).reopened(live_dispatch_enabled=True)
    proposal = prepared(lab, action="test_marker")
    base = f"/v1/actions/{proposal.proposal_id}"
    transport = {"provider": lab.provider.name}
    lab.provider.execute_behavior = behavior
    with TestClient(create_app(lab.settings, clock=lab.clock)) as client:
        decision = client.post(
            base + "/approve",
            headers=auth("approver"),
            json={"expires_at": (lab.clock() + timedelta(minutes=1)).isoformat()},
        )
        assert decision.status_code == 200
        sent = client.post(base + "/execute", headers=auth("executor"), json=transport)
        assert sent.status_code == 200
        assert sent.json()["dispatch_state"] == expected_state
    with TestClient(create_app(lab.settings, clock=lab.clock)) as reopened:
        recovered = reopened.post(base + "/reconcile", headers=auth("executor"), json=transport)
        assert recovered.status_code == 200
        assert recovered.json()["verification"]["verified_live"] is effect
        assert recovered.json()["dispatch_state"] == expected_state
        retry = reopened.post(base + "/execute", headers=auth("executor"), json=transport)
        assert retry.json() == recovered.json()
    assert lab.provider.execute_calls == 1
    assert lab.provider.effect_count == int(effect)
