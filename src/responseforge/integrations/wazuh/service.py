"""Atomic source intake reusing the common core's authorized case transaction."""

import asyncio
import json
from datetime import timedelta
from uuid import uuid4

from pydantic import ValidationError

from responseforge.contracts import (
    ActionProposal,
    ActionTarget,
    ActionType,
    Alert,
    Evidence,
    Incident,
    MetricEvent,
    Mode,
    Risk,
)
from responseforge.core import CaseService, ServiceError
from responseforge.integrations.wazuh.mapping import WazuhError, WazuhScopeError, project_alert
from responseforge.integrations.wazuh.models import MarkerReadback, WazuhReceipt, WazuhWorkItem
from responseforge.runtime import IntakeResult, Principal
from responseforge.storage import Transaction


def _key(alert: Alert) -> str:
    return json.dumps(alert.dedup_identity, separators=(",", ":"))


def verify_receipt(core: CaseService, tx: Transaction, incident_id: str) -> WazuhReceipt:
    """Reobserve original bytes and immutable typed proof; never repair it."""
    try:
        config = core.settings.wazuh
        if config is None or core.settings.mode != "live":
            raise ValueError
        receipt = WazuhReceipt.model_validate(tx.get("callbacks", "wazuh-source:" + incident_id))
        observation = project_alert(receipt.raw_json.encode("utf-8"), config)
        expected = observation.to_alert(receipt.alert.ingested_at)
        evidence = observation.evidence(incident_id, expected.ingested_at)
        original = Alert.model_validate(tx.get("alerts", incident_id))
        incident = Incident.model_validate(tx.get("incidents", incident_id))
        if (
            receipt.manager_id != config.manager_id
            or receipt.incident_id != incident_id
            or receipt.alert != expected
            or original != expected
            or receipt.evidence != evidence
            or tx.get_key("intake", _key(expected)) != incident_id
            or incident.incident_id != incident_id
            or incident.alert_id != expected.alert_id
            or incident.mode != expected.mode
            or incident.scenario_id != expected.scenario_id
            or incident.endpoint != expected.endpoint
        ):
            raise ValueError
        accepted = [
            MetricEvent.model_validate(item)
            for item in tx.list("metrics")
            if item.get("incident_id") == incident_id and item.get("kind") == "alert_accepted"
        ]
        if len(accepted) != 1:
            raise ValueError
        metric = accepted[0]
        expected_meta = dict(
            incident_id=incident_id,
            alert_id=expected.alert_id,
            correlation_id=metric.correlation_id,
            scenario_id=expected.scenario_id,
            mode=expected.mode.value,
        )
        if (
            tx.get("case_meta", incident_id) != expected_meta
            or any(getattr(metric, key) != value for key, value in expected_meta.items())
            or metric.occurred_at != incident.created_at
            or expected.ingested_at > incident.created_at
        ):
            raise ValueError
        for item in evidence:
            if Evidence.model_validate(tx.get("evidence", item.evidence_id)) != item:
                raise ValueError
        return receipt
    except (ValueError, TypeError, AttributeError, OverflowError, UnicodeError):
        raise ServiceError(409, "Original native source proof unavailable or conflicting") from None


def workflow_item(core: CaseService, tx: Transaction, case: str) -> WazuhWorkItem:
    receipt = verify_receipt(core, tx, case)
    choice = core.settings.wazuh_workflow
    transport = core.settings.shuffle_config
    try:
        item = WazuhWorkItem.model_validate(tx.get("callbacks", "wazuh-work:" + case))
    except ValidationError:
        raise ServiceError(409, "No valid workflow reservation for this native case") from None
    if (item.marker_version != core.settings.provider_versions.get("wazuh-marker")
            or choice is None or transport is None or item.selection != choice
            or item.incident_id != case or item.origin != transport.base_url
            or item.binding != core.settings.shuffle_bindings.get(choice.workflow_id)
            or item.source_hash != receipt.alert.provenance.sha256
            or receipt.alert.endpoint.endpoint_id != choice.endpoint_id
            or receipt.alert.rule_id != "wazuh:" + choice.rule_id):
        raise ServiceError(409, "Original native workflow scope changed")
    return item


def authorize_marker(core: CaseService, tx: Transaction, proposal: ActionProposal) -> None:
    from responseforge.integrations.shuffle.models import DeliveryRecord
    from responseforge.integrations.wazuh.marker import RESOURCE

    work = workflow_item(core, tx, proposal.incident_id)
    try:
        delivery = DeliveryRecord.model_validate(tx.get("callbacks", "shuffle:" + work.run_id))
    except ValidationError:
        raise ServiceError(409, "Finished native workflow required") from None
    if (work.marker_version is None or work.run_id != proposal.proposal_id
            or proposal.idempotency_key != work.run_id or proposal.action != "test_marker"
            or proposal.target.resource != RESOURCE or proposal.risk != "non_disruptive"
            or proposal.target.endpoint.endpoint_id != work.selection.endpoint_id
            or delivery.state != "finished" or delivery.argument.run_id != work.run_id
            or delivery.argument.incident_id != proposal.incident_id
            or delivery.argument.mode != "live" or delivery.workflow_id != work.selection.workflow_id
            or delivery.workflow_sha256 != work.binding.sha256
            or delivery.workflow_version != work.binding.version or delivery.origin != work.origin):
        raise ServiceError(409, "Marker scope or finished native workflow differs")


class WazuhService:
    def __init__(self, core: CaseService) -> None:
        self.core = core

    async def readback(self, case: str, actor: Principal) -> MarkerReadback:
        from responseforge.integrations.wazuh.marker import MarkerProvider

        core = self.core
        core._principal(actor, {"analyst"})
        adapter = core.settings.providers.get(MarkerProvider.name)
        if not isinstance(adapter, MarkerProvider):
            raise ServiceError(409, "Bound marker observer required")
        with core.store.transaction() as tx:
            core._incident(tx, case, actor)
            work = workflow_item(core, tx, case)
        view = core.action(work.run_id, actor)
        if view.approval is None:
            stage = "baseline"
        elif view.approval.decision == "rejected" and view.execution is None:
            stage = "denied"
        elif view.execution and view.execution.verification.verified_live:
            stage = "restoration"
        else:
            raise ServiceError(409, "Marker observation stage is unresolved")
        try:
            observation = await asyncio.wait_for(adapter.observe(work.run_id), core.settings.provider_timeout)
        except Exception:
            observation = "unavailable"
        result = MarkerReadback.model_validate(dict(
            incident_id=case, run_id=work.run_id, stage=stage,
            observation=observation, checked_at=core._now(),
        ))
        with core.store.transaction() as tx:
            if (workflow_item(core, tx, case) != work
                    or tx.get("approvals", work.run_id) != (view.approval.model_dump(mode="json") if view.approval else None)
                    or tx.get("executions", work.run_id) != (view.execution.model_dump(mode="json") if view.execution else None)):
                raise ServiceError(409, "Marker observation scope changed during read")
            key = "rf08-readback:" + work.run_id + ":" + stage
            if tx.get("callbacks", key) is None:
                tx.insert("callbacks", key, result.model_dump(mode="json"))
            else:
                tx.replace("callbacks", key, result.model_dump(mode="json"))
            core._audit(tx, case, actor, "rf08_" + stage + "_" + observation,
                        "Independent marker read completed")
        return result

    def prepare_marker(self, case: str, actor: Principal) -> ActionProposal:
        from responseforge.integrations.shuffle.models import DeliveryRecord
        from responseforge.integrations.wazuh.marker import RESOURCE

        core = self.core
        core._principal(actor, {"analyst"})
        with core.store.transaction() as tx:
            incident = core._incident(tx, case, actor)
            work = workflow_item(core, tx, case)
            try:
                delivery = DeliveryRecord.model_validate(tx.get("callbacks", "shuffle:" + work.run_id))
            except ValidationError:
                raise ServiceError(409, "Finished native workflow required") from None
            proposal = ActionProposal(
                proposal_id=work.run_id, incident_id=case, mode=Mode.LIVE,
                target=ActionTarget(endpoint=incident.endpoint, resource=RESOURCE),
                action=ActionType.TEST_MARKER, rationale="Verify the approved lab marker",
                risk=Risk.NON_DISRUPTIVE, created_at=delivery.updated_at,
                expires_at=delivery.updated_at + timedelta(hours=1), idempotency_key=work.run_id,
            )
            authorize_marker(core, tx, proposal)
        return core.propose(case, proposal, actor)

    def intake(self, raw: bytes, actor: Principal) -> IntakeResult:
        core = self.core
        with core._operation(None, actor):
            config = core.settings.wazuh
            if config is None:
                raise ServiceError(404, "Native integration is disabled")
            core._principal(actor, {"source"})
            if (
                core.settings.mode != "live"
                or (core.settings.providers and core.settings.wazuh_workflow is None)
                or actor.actor_id != config.source_actor_id
                or actor.roles != {"source"}
                or actor.human
            ):
                raise ServiceError(403, "Native source actor or mode is not authorized")
            try:
                observation = project_alert(raw, config)
            except WazuhScopeError:
                raise ServiceError(403, "Native agent scope is not authorized") from None
            except (WazuhError, ValidationError):
                raise ServiceError(422, "Invalid native alert") from None
            core._endpoint(observation.endpoint, actor)
            with core.store.transaction() as tx:
                alert = observation.to_alert(core._now())
                existing = tx.get_key("intake", _key(alert))
                if existing is not None:
                    receipt = verify_receipt(core, tx, existing)
                    if receipt.raw_json.encode("utf-8") != raw:
                        raise ServiceError(409, "Native alert identity has conflicting bytes")
                    return core._intake_tx(tx, receipt.alert, actor)
                result = core._intake_tx(tx, alert, actor)
                if result.duplicate:
                    raise ServiceError(409, "Native identity conflict")
                evidence = observation.evidence(result.incident_id, alert.ingested_at)
                for item in evidence:
                    tx.insert("evidence", item.evidence_id, item.model_dump(mode="json"))
                receipt = WazuhReceipt(
                    manager_id=config.manager_id,
                    incident_id=result.incident_id,
                    alert=alert,
                    raw_json=observation.raw_json,
                    evidence=evidence,
                )
                tx.insert(
                    "callbacks",
                    "wazuh-source:" + result.incident_id,
                    receipt.model_dump(mode="json"),
                )
                choice = core.settings.wazuh_workflow
                transport = core.settings.shuffle_config
                if (choice is not None and transport is not None
                        and observation.rule_id == choice.rule_id
                        and observation.endpoint.endpoint_id == choice.endpoint_id):
                    work = WazuhWorkItem(
                        marker_version=core.settings.provider_versions.get("wazuh-marker"),
                        selection=choice, run_id=str(uuid4()), incident_id=result.incident_id,
                        binding=core.settings.shuffle_bindings[choice.workflow_id],
                        origin=transport.base_url, source_hash=observation.sha256,
                    )
                    tx.insert("callbacks", "wazuh-work:" + result.incident_id,
                              work.model_dump(mode="json"))
                core._audit(
                    tx,
                    result.incident_id,
                    actor,
                    "wazuh_source_received",
                    "Received integration delivery and explicit evidence gap stored",
                )
                return result


def source_scope(core: CaseService, alert: Alert) -> tuple[str, str]:
    try:
        with core.store.transaction() as tx:
            incident_id = tx.get_key("intake", _key(alert))
            if incident_id is None or verify_receipt(core, tx, incident_id).alert != alert:
                raise ValueError
        return "complete_received_alert", "wazuh-alert-json-v1"
    except (ValueError, TypeError, ServiceError):
        return "unavailable", "unavailable"
