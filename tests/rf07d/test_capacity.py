"""Single-node Wazuh screening, using authored observations and no Docker daemon."""

import json
from dataclasses import replace
from pathlib import Path

import pytest

from responseforge.integrations.wazuh.capacity import inspect_capacity
from responseforge.integrations.wazuh.image_qualification import EngineTarget
from responseforge.integrations.wazuh.process_runner import ProcessResult
from responseforge.integrations.wazuh.security import PreparationError

TARGET = EngineTarget("test-engine", "unix:///tmp/rf07-test.sock", "observed-engine")
CONTEXT = [
    "--context",
    TARGET.context,
    "context",
    "inspect",
    TARGET.context,
    "--format",
    "{{json .Endpoints.docker.Host}}",
]
INFO = ["--host", TARGET.endpoint, "info", "--format", "{{json .}}"]


def result(value, status=0):
    return ProcessResult(status, json.dumps(value).encode(), b"private-diagnostic")


def info(**override):
    return {
        "ID": TARGET.engine_id,
        "OSType": "linux",
        "Architecture": "aarch64",
        "NCPU": 4,
        "MemTotal": 8_000_000_000,
        "ServerErrors": [],
        "Name": "private-host",
        **override,
    }


class Observations:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def run(self, argv, input_data=b"", timeout=120, max_output=1048576):
        assert input_data == b""
        assert Path(argv[0]).name == "docker"
        self.calls.append(list(argv[1:]))
        assert self.calls == [CONTEXT, INFO][: len(self.calls)]
        return self.responses.pop(0)


def inspect(**override):
    runner = Observations([result(TARGET.endpoint), result(info(**override))])
    report = inspect_capacity(TARGET, runner=runner)
    assert runner.calls == [CONTEXT, INFO]
    return report


@pytest.mark.parametrize("alias", ["arm64", "aarch64", "amd64", "x86_64"])
def test_single_node_equality_and_unknown_engine_host_evidence(alias):
    report = inspect(Architecture=alias, DiskSpace=2**50, MaxMapCount=262144)
    assert report["engine_os"] == "linux" and report["architecture"] == alias
    assert report["cpu_cores"] == 4 and report["memory_bytes"] == 8_000_000_000
    assert report["checks"] == {
        "cpu": "pass",
        "memory": "pass",
        "architecture": "pass",
        "engine_os": "pass",
        "disk": "unknown",
        "max_map_count": "unknown",
    }
    assert report["ready"] is False and report["combined_capacity_qualified"] is False
    public = json.dumps(report)
    assert all(
        secret not in public for secret in ["private-host", TARGET.endpoint, TARGET.engine_id]
    )


@pytest.mark.parametrize(
    ("change", "field", "status"),
    [
        ({"NCPU": 3}, "cpu", "below-minimum"),
        ({"MemTotal": 7_999_999_999}, "memory", "below-minimum"),
        ({"Architecture": "s390x"}, "architecture", "unsupported"),
        ({"OSType": "windows"}, "engine_os", "unsupported"),
    ],
)
def test_failed_threshold_is_visible_not_a_ready_claim(change, field, status):
    report = inspect(**change)
    checks = report["checks"]
    assert checks[field] == status
    assert all(
        checks[key] == "pass" for key in {"architecture", "engine_os", "memory", "cpu"} - {field}
    )
    assert report["ready"] is False and report["combined_capacity_qualified"] is False


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("context", "--help"),
        ("context", "example/context"),
        ("engine_id", ""),
        ("endpoint", "tcp://example.test:2375"),
        ("endpoint", "unix://other/var/run/docker.sock"),
        ("endpoint", "unix://["),
        ("endpoint", "unix:///tmp/../docker.sock"),
        ("endpoint", "unix:///socket?override=yes"),
    ],
)
def test_invalid_target_refuses_before_inspection(field, value):
    runner = Observations([])
    with pytest.raises(PreparationError):
        inspect_capacity(replace(TARGET, **{field: value}), runner=runner)
    assert not runner.calls


@pytest.mark.parametrize(
    "initial",
    [
        result("unix:///tmp/switched.sock"),
        result(TARGET.endpoint, 1),
        ProcessResult(0, b"{broken", b""),
    ],
)
def test_context_failure_never_queries_daemon(initial):
    runner = Observations([initial])
    with pytest.raises(PreparationError) as err:
        inspect_capacity(TARGET, runner=runner)
    assert runner.calls == [CONTEXT]
    assert "private-diagnostic" not in str(err.value)


@pytest.mark.parametrize(
    "observation",
    [
        result(info(ID="other-engine")),
        result(info(), 1),
        result(info(ServerErrors=["private-diagnostic"])),
        result(info(NCPU=True)),
        result(info(NCPU=0)),
        result(info(NCPU="4")),
        result(info(NCPU=3.5)),
        result(info(MemTotal=0)),
        result(info(MemTotal=-1)),
        result(info(MemTotal=True)),
        result(info(MemTotal="8000000000")),
        result(info(OSType="")),
        result(info(Architecture=None)),
        result({}),
        result([]),
        ProcessResult(0, b"{broken", b""),
    ],
)
def test_malformed_or_untrusted_observations_cannot_produce_a_pass(observation):
    runner = Observations([result(TARGET.endpoint), observation])
    with pytest.raises(PreparationError) as err:
        inspect_capacity(TARGET, runner=runner)
    assert runner.calls == [CONTEXT, INFO]
    assert "private-diagnostic" not in str(err.value)


def test_retry_after_socket_mismatch_rechecks_both_identities():
    stale = Observations([result("unix:///tmp/old.sock")])
    with pytest.raises(PreparationError):
        inspect_capacity(TARGET, runner=stale)
    current = Observations([result(TARGET.endpoint), result(info())])
    report = inspect_capacity(TARGET, runner=current)
    assert stale.calls == [CONTEXT]
    assert current.calls == [CONTEXT, INFO]
    assert report["checks"]["cpu"] == "pass" and report["ready"] is False
