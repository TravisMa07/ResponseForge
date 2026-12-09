import asyncio

import httpx

from responseforge.integrations.shuffle.pilot import execute_app
from tests.rf04.helpers import WF, argument, fingerprint, workflow
from tests.rf04_runtime.test_pilot_app import (
    action,
    core_echo,
    environment,
    execution,
    private_config,
)


def test_opt_in_live_callback_requires_pinned_original_graph(tmp_path):
    calls = []
    graph = workflow(actions=[action()], start=action()["id"])

    def handler(request):
        calls.append(request.url.path)
        if calls[-1].endswith("/streams/results"):
            return httpx.Response(
                200,
                json=execution(
                    workflow=graph, execution_argument=argument(mode="live").model_dump_json()
                ),
            )
        if calls[-1].endswith("/callback"):
            return httpx.Response(200, json=core_echo())
        return httpx.Response(200, json={"success": True})

    for mode, digest, accepted in (
        ("replay", fingerprint(graph), False),
        ("live", "1" * 64, False),
        ("live", fingerprint(graph), True),
    ):
        calls.clear()
        cfg = private_config(tmp_path, mode=mode, workflow_graphs={WF: digest})
        result = asyncio.run(
            execute_app(environment(), cfg, transport=httpx.MockTransport(handler))
        )
        assert (result["delivery"] == "accepted") is accepted
        assert ("/v1/integrations/shuffle/callback" in calls) is accepted
