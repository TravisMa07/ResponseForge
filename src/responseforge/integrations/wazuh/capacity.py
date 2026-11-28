"""Assess Wazuh single-node prerequisites visible through a local Docker engine."""

import re

from .image_qualification import EngineTarget, Runner, validate_engine_target
from .process_runner import BoundedProcessRunner, ProcessFailure
from .security import PreparationError, decode_json


def _observe(runner: Runner, arguments: list[str]) -> object:
    try:
        result = runner.run(["docker", *arguments], timeout=10, max_output=65536)
    except (ProcessFailure, OSError):
        raise PreparationError("Docker observation unavailable") from None
    if result.returncode != 0:
        raise PreparationError("Docker observation failed")
    return decode_json(result.stdout)


def inspect_capacity(target: EngineTarget, *, runner: Runner | None = None) -> dict[str, object]:
    """Return selected engine measurements and explicit gaps for the standalone stack."""
    if not all(isinstance(v, str) for v in (target.context, target.endpoint, target.engine_id)):
        raise PreparationError("Invalid engine target")
    validate_engine_target(target)
    observer = BoundedProcessRunner() if runner is None else runner
    endpoint = _observe(
        observer,
        [
            "--context",
            target.context,
            "context",
            "inspect",
            target.context,
            "--format",
            "{{json .Endpoints.docker.Host}}",
        ],
    )
    if endpoint != target.endpoint:
        raise PreparationError("Docker context endpoint mismatch")
    info = _observe(observer, ["--host", target.endpoint, "info", "--format", "{{json .}}"])
    if (
        not isinstance(info, dict)
        or info.get("ID") != target.engine_id
        or info.get("ServerErrors") not in (None, [])
    ):
        raise PreparationError("Docker engine identity or health mismatch")
    os_type, arch = info.get("OSType"), info.get("Architecture")
    if not all(
        isinstance(v, str) and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", v) for v in (os_type, arch)
    ):
        raise PreparationError("Invalid Docker platform observation")
    cores, memory = info.get("NCPU"), info.get("MemTotal")
    if type(cores) is not int or type(memory) is not int or min(cores, memory) < 1:
        raise PreparationError("Invalid Docker resource observation")
    return {
        "engine_os": os_type,
        "architecture": arch,
        "cpu_cores": cores,
        "memory_bytes": memory,
        "checks": {
            "cpu": "pass" if cores >= 4 else "below-minimum",
            "memory": "pass" if memory >= 8_000_000_000 else "below-minimum",
            "architecture": "pass"
            if arch in {"amd64", "x86_64", "arm64", "aarch64"}
            else "unsupported",
            "engine_os": "pass" if os_type == "linux" else "unsupported",
            "disk": "unknown",
            "max_map_count": "unknown",
        },
        "ready": False,
        "combined_capacity_qualified": False,
    }
