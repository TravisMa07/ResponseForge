"""Trusted server settings and internal HTTP envelopes, separate from vendor schemas."""

import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from pydantic import StrictBool

from responseforge.contracts import (
    ActionExecution,
    ActionProposal,
    ActionType,
    Alert,
    Approval,
    AuditEvent,
    Contract,
    EndpointRef,
    Evidence,
    Id,
    Incident,
    IncidentStatus,
    MetricEvent,
    Mode,
    PlaybookRun,
    UtcDateTime,
)
from responseforge.integrations.shuffle.models import ShuffleConfig, WorkflowBinding
from responseforge.integrations.wazuh.models import WazuhConfig, WazuhWorkflow
from responseforge.providers import EvidenceProvider, ResponseProvider
from responseforge.replay_contracts import ReplayBatch


@dataclass(frozen=True)
class Principal:
    actor_id: str
    roles: frozenset[str]
    endpoint_ids: frozenset[str]
    actions: frozenset[ActionType]
    resources: frozenset[str]
    sources: frozenset[str] = frozenset()
    human: bool = False

    def __post_init__(self) -> None:
        if not self.actor_id or self.actor_id != self.actor_id.strip():
            raise ValueError("actor_id must be a nonempty canonical identity")
        if not self.roles <= {"source", "analyst", "approver", "executor", "workflow"}:
            raise ValueError("unknown role")
        if type(self.human) is not bool:
            raise ValueError("human must be boolean")
        for name in ("roles", "endpoint_ids", "actions", "resources", "sources"):
            object.__setattr__(self, name, frozenset(getattr(self, name)))
        object.__setattr__(self, "actions", frozenset(ActionType(x) for x in self.actions))


@dataclass(frozen=True)
class Settings:
    database_path: str | Path
    mode: Mode = Mode.REPLAY
    endpoints: tuple[EndpointRef, ...] = ()
    credentials: dict[str, Principal] = field(default_factory=dict, repr=False)
    resource_allowlist: dict[str, frozenset[str]] = field(default_factory=dict)
    providers: dict[str, ResponseProvider] = field(default_factory=dict, repr=False)
    provider_versions: dict[str, str] = field(default_factory=dict)
    evidence_provider: EvidenceProvider | None = field(default=None, repr=False)
    replay_batch: ReplayBatch | None = field(default=None, repr=False)
    replay_sources: tuple[ReplayBatch, ...] = field(default=(), repr=False)
    recorded_playbook_provider: str | None = None
    shuffle_config: ShuffleConfig | None = field(default=None, repr=False)
    shuffle_bindings: dict[str, WorkflowBinding] = field(default_factory=dict)
    playbook_bindings: dict[str, str] = field(default_factory=dict)
    playbook_actors: dict[str, str] = field(default_factory=dict)
    playbook_provider: str | None = None
    wazuh_workflow: WazuhWorkflow | None = None
    wazuh: WazuhConfig | None = field(default=None, repr=False)
    live_dispatch_enabled: bool = False
    provider_timeout: float = 5.0
    revision: str = "development"
    environment: str = "local"

    def __post_init__(self) -> None:
        object.__setattr__(self, "mode", Mode(self.mode))
        bindings = {
            key: WorkflowBinding.model_validate(value.model_dump(mode="json", warnings=False))
            for key, value in self.shuffle_bindings.items()
        }
        if (bindings and self.shuffle_config is None) or (
            self.shuffle_config is not None
            and set(bindings) != set(self.shuffle_config.workflow_ids)
        ):
            raise ValueError("Every Shuffle workflow must have exactly one reviewed binding")
        object.__setattr__(self, "shuffle_bindings", bindings)
        if self.replay_batch is not None:
            object.__setattr__(
                self,
                "replay_batch",
                ReplayBatch.model_validate(
                    self.replay_batch.model_dump(mode="json", warnings=False)
                ),
            )
        sources = tuple(ReplayBatch.model_validate(
            source.model_dump(mode="json", warnings=False)
        ) for source in self.replay_sources)
        if sources:
            if (
                self.mode != Mode.REPLAY or len(sources) > 32
                or any(source.origin is None or source.origin.transformation != "windows-events-v1"
                       for source in sources)
                or self.recorded_playbook_provider not in self.providers
            ):
                raise ValueError("Complete replay-only recorded source/provider configuration required")
            from responseforge.replay.registry import ReplayRegistry
            ReplayRegistry(((self.replay_batch,) if self.replay_batch is not None else ()) + sources)
        elif self.recorded_playbook_provider is not None:
            raise ValueError("Recorded provider requires registered sources")
        object.__setattr__(self, "replay_sources", sources)
        endpoints = tuple(
            EndpointRef.model_validate(x.model_dump(mode="json")) for x in self.endpoints
        )
        if len({x.endpoint_id for x in endpoints}) != len(endpoints):
            raise ValueError("duplicate configured endpoint identity")
        object.__setattr__(self, "endpoints", endpoints)
        if any(not isinstance(token, str) or len(token) < 32 for token in self.credentials):
            raise ValueError("credentials must be at least 32 characters")
        actors = [x.actor_id for x in self.credentials.values()]
        if len(set(actors)) != len(actors):
            raise ValueError("duplicate configured actor identity")
        if not math.isfinite(self.provider_timeout) or self.provider_timeout <= 0:
            raise ValueError("provider_timeout must be positive and finite")
        if type(self.live_dispatch_enabled) is not bool:
            raise ValueError("live_dispatch_enabled must be boolean")
        if not self.revision.strip() or not self.environment.strip():
            raise ValueError("revision and environment required")
        if set(self.providers) != set(self.provider_versions):
            raise ValueError("every configured provider must have exactly one pinned version")
        if any(not x or x != x.strip() for x in self.provider_versions.values()):
            raise ValueError("provider version must be a nonempty identity")
        playbooks, playbook_actors = dict(self.playbook_bindings), dict(self.playbook_actors)
        if playbooks or playbook_actors or self.playbook_provider is not None:
            if (
                not playbooks
                or not set(playbooks) <= set(bindings)
                or any(
                    not isinstance(kind, str)
                    or kind not in {"process", "persistence", "containment"}
                    for kind in playbooks.values()
                )
                or set(playbook_actors) != {"analyst", "executor"}
                or (self.playbook_provider or self.recorded_playbook_provider) not in self.providers
            ):
                raise ValueError("Complete reviewed playbook configuration required")
            for role, identity in playbook_actors.items():
                principals = [
                    value for value in self.credentials.values() if value.actor_id == identity
                ]
                if len(principals) != 1 or principals[0].roles != {role} or principals[0].human:
                    raise ValueError("Playbook technical actors require exact nonhuman roles")
        object.__setattr__(self, "playbook_bindings", playbooks)
        object.__setattr__(self, "playbook_actors", playbook_actors)
        object.__setattr__(self, "credentials", dict(self.credentials))
        object.__setattr__(self, "providers", dict(self.providers))
        object.__setattr__(self, "provider_versions", dict(self.provider_versions))
        object.__setattr__(
            self,
            "resource_allowlist",
            {key: frozenset(value) for key, value in self.resource_allowlist.items()},
        )

        if self.wazuh_workflow is not None:
            choice = self.wazuh_workflow
            if (self.wazuh is None or self.shuffle_config is None
                    or choice.workflow_id not in bindings
                    or choice.endpoint_id not in {a.endpoint.endpoint_id for a in self.wazuh.agents}):
                raise ValueError("A bound native endpoint and reviewed workflow are required")

        if self.wazuh is not None:
            native = WazuhConfig.model_validate(self.wazuh.model_dump(mode="json"))
            from responseforge.integrations.wazuh.marker import MarkerProvider

            marker = self.providers.get(MarkerProvider.name)
            has_marker = (isinstance(marker, MarkerProvider) and self.wazuh_workflow is not None
                          and set(self.providers) == {MarkerProvider.name}
                          and self.provider_versions.get(marker.name) == marker.version
                          and marker.endpoint in endpoints
                          and marker.endpoint.endpoint_id == self.wazuh_workflow.endpoint_id
                          and Path(marker.database_path).absolute() == Path(self.database_path).absolute()
                          and marker.config.dispatch_enabled == self.live_dispatch_enabled)
            if (self.mode != Mode.LIVE or ((self.live_dispatch_enabled or self.providers) and not has_marker)
                    or self.replay_batch is not None or self.replay_sources
                    or self.evidence_provider is not None or self.playbook_bindings):
                raise ValueError("Wazuh intake requires isolated live no-dispatch configuration")
            canonical = {endpoint.endpoint_id: endpoint for endpoint in self.endpoints}
            if any(canonical.get(a.endpoint.endpoint_id) != a.endpoint for a in native.agents):
                raise ValueError("Wazuh endpoint must match the configured full endpoint")
            native_actors = [actor for actor in self.credentials.values()
                      if actor.actor_id == native.source_actor_id]
            allowed = {a.endpoint.endpoint_id for a in native.agents}
            if (len(native_actors) != 1 or native_actors[0].roles != {"source"} or native_actors[0].human
                    or native_actors[0].actions or native_actors[0].resources or native_actors[0].sources != {"wazuh"}
                    or native_actors[0].endpoint_ids != allowed):
                raise ValueError("Wazuh requires an exact nonhuman source-only principal")
            object.__setattr__(self, "wazuh", native)


    def source_for_alert(self, alert: Alert) -> ReplayBatch:
        from responseforge.replay import ReplayError, make_alerts
        batches = ((self.replay_batch,) if self.replay_batch is not None else ()) + self.replay_sources
        if not batches:
            raise ReplayError("No registered source")
        if len(batches) == 1 and not self.replay_sources:
            batch = ReplayBatch.model_validate(batches[0].model_dump(mode="json", warnings=False))
            if sum(value == alert for value in make_alerts(batch, ingested_at=alert.ingested_at)) != 1:
                raise ReplayError("Original alert source unavailable")
            return batch
        from responseforge.replay.registry import ReplayRegistry
        return ReplayRegistry(batches).resolve(alert)

    def provider_for_source(self, batch: ReplayBatch) -> str | None:
        if any(source == batch for source in self.replay_sources):
            return self.recorded_playbook_provider
        if batch == self.replay_batch:
            return self.playbook_provider
        raise ValueError("Original source provider unavailable")


class IntakeResult(Contract):
    incident_id: Id
    duplicate: StrictBool
    correlation_id: Id


class ActionView(Contract):
    proposal: ActionProposal
    approval: Approval | None = None
    execution: ActionExecution | None = None


class TransitionRequest(Contract):
    status: IncidentStatus
    reviewed: StrictBool = False


class DecisionRequest(Contract):
    expires_at: UtcDateTime


class ExecuteRequest(Contract):
    provider: Id


class WorkflowRegistration(Contract):
    run_id: Id
    workflow_id: Id
    workflow_version: Id


class WorkflowCallback(Contract):
    run_id: Id
    incident_id: Id
    workflow_id: Id
    correlation_id: Id
    status: Literal["succeeded", "failed", "timeout"]


class CallbackAcknowledgement(WorkflowCallback):
    accepted: Literal[True] = True
    received_at: UtcDateTime
    vendor_verified: Literal[False] = False


class NodeObservation(Contract):
    record_type: Literal["shuffle_node"] = "shuffle_node"
    callback: WorkflowCallback
    received_at: UtcDateTime
    actor_id: Id
    mode: Mode


class CaseSnapshot(Contract):
    incident: Incident
    alert: Alert
    evidence: tuple[Evidence, ...]
    actions: tuple[ActionView, ...]
    audit: tuple[AuditEvent, ...]
    metrics: tuple[MetricEvent, ...]
    workflows: tuple[PlaybookRun, ...]
