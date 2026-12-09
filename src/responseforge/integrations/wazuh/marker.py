"""Fixed single-agent Wazuh marker and separate endpoint observation."""

import hashlib
import json
import re
import ssl
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
from pydantic import StrictBool

from responseforge.contracts import (
    ActionCapability,
    ActionExecution,
    ActionType,
    ApprovedAction,
    Contract,
    EndpointRef,
    Id,
    Mode,
    VerificationResult,
)
from responseforge.integrations.shuffle.models import canonical_uuid
from responseforge.integrations.wazuh.security import decode_json, read_file
from responseforge.storage import Store

RESOURCE = "marker:rf08"
COMMAND = "responseforge-marker0"


class MarkerConfig(Contract):
    manager_origin: Id
    observer_origin: Id
    manager_ca: Id
    observer_ca: Id
    token_file: Id
    dispatch_enabled: StrictBool = False


class MarkerProvider:
    name = "wazuh-marker"

    def __init__(
        self,
        config: MarkerConfig,
        endpoint: EndpointRef,
        database_path: str | Path,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.database_path = database_path
        self.endpoint = endpoint
        self.config = config
        self.transport = transport
        hosts = []
        for origin in (config.manager_origin, config.observer_origin):
            url = urlsplit(origin)
            if (
                url.scheme != "https"
                or not url.hostname
                or origin != "https://" + url.netloc
                or not re.fullmatch(r"[a-zA-Z0-9.-]+(:[0-9]+)?", url.netloc)
                or url.port == 0
            ):
                raise ValueError("Canonical HTTPS origin required")
            hosts.append(url.hostname)
        if (
            hosts[0] == hosts[1]
            or hosts[1] != endpoint.hostname.lower()
            or not endpoint.agent_id
            or not re.fullmatch(r"[0-9]{3,8}", endpoint.agent_id)
            or int(endpoint.agent_id) == 0
        ):
            raise ValueError("Independent endpoint hostname and exact agent required")
        manager_ca = read_file(Path(config.manager_ca), 1048576)
        observer_ca = read_file(Path(config.observer_ca), 1048576)
        self.manager_tls = ssl.create_default_context(cadata=manager_ca.decode("ascii"))
        self.observer_tls = ssl.create_default_context(cadata=observer_ca.decode("ascii"))
        self.version = (
            "rf08-v1-"
            + hashlib.sha256(
                json.dumps(
                    [
                        config.manager_origin,
                        config.observer_origin,
                        endpoint.model_dump(mode="json"),
                        hashlib.sha256(manager_ca).hexdigest(),
                        hashlib.sha256(observer_ca).hexdigest(),
                    ],
                    sort_keys=True,
                ).encode()
            ).hexdigest()
        )

    async def capabilities(self, endpoint: EndpointRef) -> tuple[ActionCapability, ...]:
        if endpoint != self.endpoint:
            return ()
        return (
            ActionCapability(
                provider=self.name,
                provider_version=self.version,
                mode=Mode.LIVE,
                action=ActionType.TEST_MARKER,
            ),
        )

    async def _request(
        self,
        method: str,
        url: str,
        tls: ssl.SSLContext,
        *,
        headers: dict[str, str],
        body: dict[str, object] | None = None,
    ) -> tuple[int, bytes]:
        async with httpx.AsyncClient(
            verify=tls, transport=self.transport, trust_env=False, follow_redirects=False, timeout=5
        ) as client:
            async with client.stream(method, url, headers=headers, json=body) as response:
                data = bytearray()
                if response.headers.get("content-encoding", "identity") != "identity":
                    raise ValueError("Encoded response refused")
                async for chunk in response.aiter_raw():
                    if len(data) + len(chunk) > 16384:
                        raise ValueError("Response too large")
                    data.extend(chunk)
                return response.status_code, bytes(data)

    async def observe(self, run_id: str) -> str:
        run = canonical_uuid(run_id)
        url = f"{self.config.observer_origin}/rf08/{run}?read={uuid4()}"
        status, body = await self._request(
            "GET",
            url,
            self.observer_tls,
            headers={"Cache-Control": "no-store", "Accept-Encoding": "identity"},
        )
        if status == 404:
            return "absent"
        if status == 200 and body == (run + "\n").encode("ascii"):
            return "present"
        raise ValueError("Endpoint observation unavailable or conflicting")

    async def execute(self, action: ApprovedAction) -> ActionExecution:
        proposal = action.proposal
        run = canonical_uuid(proposal.proposal_id)
        if (
            not self.config.dispatch_enabled
            or proposal.mode != Mode.LIVE
            or proposal.action != ActionType.TEST_MARKER
            or proposal.target.endpoint != self.endpoint
            or proposal.target.resource != RESOURCE
            or proposal.idempotency_key != run
            or action.approval.proposal != proposal
            or action.approval.decision != "approved"
        ):
            raise ValueError("Marker scope refused")
        if await self.observe(run) != "absent":
            raise ValueError("Marker baseline must be absent")
        token = (
            read_file(Path(self.config.token_file), 8192, private=True).decode("ascii").rstrip("\n")
        )
        if not re.fullmatch(r"[A-Za-z0-9_.-]{32,8192}", token):
            raise ValueError("Invalid manager token")
        now = datetime.now(UTC)
        if (
            not action.approval.decided_at
            <= now
            < min(action.approval.expires_at, proposal.expires_at)
        ):
            raise ValueError("Marker approval expired")
        with Store(self.database_path).transaction() as tx:
            if (
                tx.get("approvals", run) != action.approval.model_dump(mode="json")
                or tx.get("proposals", run) != proposal.model_dump(mode="json")
                or tx.get_key("execution_provider_version", run) != self.version
                or not tx.claim_key("rf08-marker-send", run, self.version)
            ):
                raise ValueError("Original authorized marker reservation required")
            tx.insert(
                "callbacks",
                "rf08-marker-send:" + run,
                {
                    "execution_id": "exec-" + run,
                    "incident_id": proposal.incident_id,
                    "baseline": "absent",
                    "attempt_at": now.isoformat(),
                    "version": self.version,
                },
            )
        status, raw = await self._request(
            "PUT",
            f"{self.config.manager_origin}/active-response?agents_list={self.endpoint.agent_id}",
            self.manager_tls,
            headers={"Authorization": "Bearer " + token, "Accept-Encoding": "identity"},
            body={"command": COMMAND, "arguments": [run]},
        )
        if status != 200:
            raise ValueError("Manager acknowledgement unavailable")
        result = decode_json(raw, 16384)
        data = result["data"]
        if (
            type(result["error"]) is not int
            or result["error"] != 0
            or data["affected_items"] != [self.endpoint.agent_id]
            or data["failed_items"] != []
            or type(data["total_affected_items"]) is not int
            or data["total_affected_items"] != 1
            or type(data["total_failed_items"]) is not int
            or data["total_failed_items"] != 0
        ):
            raise ValueError("Manager acknowledgement scope mismatch")
        acknowledged = datetime.now(UTC)
        with Store(self.database_path).transaction() as tx:
            tx.insert(
                "callbacks",
                "rf08-marker-ack:" + run,
                {
                    "execution_id": "exec-" + run,
                    "incident_id": proposal.incident_id,
                    "version": self.version,
                    "acknowledged_at": acknowledged.isoformat(),
                },
            )
        return ActionExecution(
            execution_id="exec-" + run,
            proposal_id=run,
            incident_id=proposal.incident_id,
            provider=self.name,
            mode=Mode.LIVE,
            dispatch_state="acknowledged",
            requested_at=now,
            updated_at=acknowledged,
            verification=VerificationResult(
                status="pending",
                simulated=False,
                verified_live=False,
                detail="Endpoint read pending",
            ),
        )

    async def verify(self, execution: ActionExecution) -> VerificationResult:
        if (
            execution.execution_id != "exec-" + execution.proposal_id
            or execution.mode != Mode.LIVE
            or execution.provider != self.name
        ):
            raise ValueError("Original live marker execution required")
        with Store(self.database_path).transaction() as tx:
            if tx.get_key("rf08-marker-send", execution.proposal_id) != self.version:
                raise ValueError("Marker send and absent baseline unconfirmed")
        observed = await self.observe(execution.proposal_id)
        return VerificationResult(
            status="verified" if observed == "present" else "pending",
            simulated=False,
            verified_live=observed == "present",
            checked_at=datetime.now(UTC),
            detail="Independent endpoint read",
        )
