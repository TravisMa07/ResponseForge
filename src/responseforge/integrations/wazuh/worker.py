"""Advance committed native lab work during one explicitly bounded operator window."""

import argparse
import asyncio
import json
import sys
from collections import Counter
from pathlib import Path
from time import monotonic

from responseforge.__main__ import load_settings
from responseforge.core import CaseService, ServiceError
from responseforge.integrations.shuffle.client import ShuffleTransport
from responseforge.integrations.shuffle.coordinator import ShuffleCoordinator
from responseforge.integrations.wazuh.marker import MarkerProvider
from responseforge.integrations.wazuh.security import read_file
from responseforge.integrations.wazuh.service import WazuhService, workflow_item
from responseforge.runtime import Principal, Settings
from responseforge.storage import StorageError, Store


def principal(settings: Settings, token_path: Path, role: str) -> Principal:
    token = read_file(token_path, 8192, private=True).decode("ascii").rstrip("\r\n")
    actor = settings.credentials.get(token)
    if actor is None or actor.roles != {role} or actor.human:
        raise ValueError("Dedicated nonhuman lab credential required")
    return actor


async def advance(
    core: CaseService,
    coordinator: ShuffleCoordinator,
    case: str,
    analyst: Principal,
    executor: Principal,
) -> str:
    core._principal(analyst, {"analyst"})
    core._principal(executor, {"executor"})
    if (
        analyst.roles != {"analyst"}
        or executor.roles != {"executor"}
        or analyst.human
        or executor.human
    ):
        raise ServiceError(403, "Dedicated nonhuman lab principals required")
    with core.store.transaction() as tx:
        core._incident(tx, case, analyst)
        if tx.get("callbacks", "wazuh-work:" + case) is None:
            return "unmatched"
        work = workflow_item(core, tx, case)
    delivery = await coordinator.start(case, work.selection.workflow_id, work.run_id, analyst)
    if delivery.state not in {"finished", "failed", "rejected"}:
        delivery = await coordinator.reconcile(case, work.run_id, analyst)
    if delivery.state != "finished":
        return "workflow_" + delivery.state
    proposal = WazuhService(core).prepare_marker(case, analyst)
    view = core.action(proposal.proposal_id, analyst)
    if view.approval is None:
        return "awaiting_approval" if core._now() < proposal.expires_at else "expired"
    if view.approval.decision != "approved":
        return view.approval.decision
    if view.execution and view.execution.verification.verified_live:
        return "effect_verified"
    if not core.settings.live_dispatch_enabled:
        return "dry_run"
    if view.execution is None:
        if core._now() >= view.approval.expires_at:
            return "expired"
        result = await core.execute(proposal.proposal_id, MarkerProvider.name, executor)
    else:
        result = await core.reconcile(proposal.proposal_id, MarkerProvider.name, executor)
    return "effect_verified" if result.verification.verified_live else "effect_unverified"


async def run(settings: Settings, analyst: Principal, executor: Principal, seconds: int) -> int:
    if settings.shuffle_config is None or MarkerProvider.name not in settings.providers:
        raise ValueError("Explicit live marker and native Shuffle configuration required")
    core = CaseService(Store(settings.database_path), settings)
    coordinator = ShuffleCoordinator(
        core, ShuffleTransport(settings.shuffle_config), settings.shuffle_bindings
    )
    deadline = monotonic() + seconds
    while True:
        totals: Counter[str] = Counter()
        for incident in core.list_incidents(analyst):
            left = deadline - monotonic()
            if left <= 0:
                return 2
            try:
                async with asyncio.timeout(left):
                    state = await advance(
                        core, coordinator, incident.incident_id, analyst, executor
                    )
            except ServiceError:
                state = "refused"
            totals[state] += 1
        print(json.dumps(dict(totals), sort_keys=True), flush=True)
        if any(totals[key] for key in ("refused", "workflow_failed", "workflow_rejected")):
            return 2
        left = deadline - monotonic()
        await asyncio.sleep(min(5, max(left, 0)))
        if monotonic() >= deadline:
            return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--analyst-token-file", type=Path, required=True)
    parser.add_argument("--executor-token-file", type=Path, required=True)
    parser.add_argument("--window-seconds", type=int, required=True)
    options = parser.parse_args()
    if not 1 <= options.window_seconds <= 3600:
        parser.error("window must be between 1 and 3600 seconds")
    try:
        settings = load_settings(options.config)
        return asyncio.run(
            run(
                settings,
                principal(settings, options.analyst_token_file, "analyst"),
                principal(settings, options.executor_token_file, "executor"),
                options.window_seconds,
            )
        )
    except (TimeoutError, ValueError, OSError, ServiceError, StorageError):
        print(
            "Lab window ended or configuration/operation failed; inspect private case evidence.",
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    sys.exit(main())
