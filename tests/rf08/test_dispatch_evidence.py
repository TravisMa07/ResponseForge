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


@pytest.mark.parametrize("lose_reply", [False, True])
def test_live_reconciliation_racing_manager_reply_preserves_both_facts(tmp_path, lose_reply):
    import asyncio

    from tests.rf02.helpers import approved

    lab = world(tmp_path / "case.sqlite", mode=Mode.LIVE, timeout=5).reopened(
        live_dispatch_enabled=True
    )
    proposal = approved(lab)

    async def scenario():
        effected, release = asyncio.Event(), asyncio.Event()
        send = lab.provider.execute

        async def waiting(action):
            reply = await send(action)
            effected.set()
            await release.wait()
            if lose_reply:
                raise TimeoutError
            return reply

        lab.provider.execute = waiting
        args = (proposal.proposal_id, lab.provider.name, lab.actors["executor"])
        call = asyncio.create_task(lab.service.execute(*args))
        await asyncio.wait_for(effected.wait(), 1)
        try:
            seen = await lab.reopened().service.reconcile(*args)
            assert seen.verification.verified_live and seen.dispatch_state == "pending"
        finally:
            release.set()
        final = await call
        assert final.dispatch_state == ("uncertain" if lose_reply else "acknowledged")
        assert final.verification.verified_live
        assert lab.provider.execute_calls == 1

    asyncio.run(scenario())
