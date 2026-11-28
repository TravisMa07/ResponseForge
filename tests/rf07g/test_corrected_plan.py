"""Corrected local image, source API TLS paths and inert operation."""

import json
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from responseforge.integrations.wazuh import deployment
from responseforge.integrations.wazuh.preparation_models import DeploymentTarget
from responseforge.integrations.wazuh.security import PreparationError

IMAGE = "sha256:040136f4e123bd6396b4987e5b1160ed6e393b79733ee2e7e4417f28bb0adcfe"
MANAGER = "sha256:471628c2e47cf56d227c170516e7ba89e5aee55bd9fef831384146af0c3ab2e4"
INDEXER = "sha256:407d511477f65cf4d57cc9a0928232c52096baa254dd24032dde3bb92d4149ba"
STOCK = "sha256:83560991be21e1cc50f396bd2c8281f903b9a6a33918632057294b2300cfea65"


def lock():
    return json.loads(Path("deploy/wazuh/images.lock.json").read_text())


def target(architecture="arm64", **kwargs):
    return DeploymentTarget(
        architecture=architecture, manager_id="test-manager", kind="docker-desktop", **kwargs
    )


def test_matches_observed_image_identity_without_pull_fallback():
    plan = deployment.build_corrected_plan(target(), lock())
    services = plan.compose["services"]
    dashboard = services["wazuh.dashboard"]
    assert dashboard["image"] == IMAGE
    assert dashboard["pull_policy"] == "never"
    assert "build" not in dashboard
    assert services["wazuh.manager"]["image"] == "wazuh/wazuh-manager@" + MANAGER
    assert services["wazuh.indexer"]["image"] == "wazuh/wazuh-indexer@" + INDEXER
    assert all(s["platform"] == "linux/arm64" for s in services.values())
    stock = deployment.build_plan(target(), lock())
    assert stock.compose["services"]["wazuh.dashboard"]["image"].endswith(STOCK)
    assert stock.compose["services"]["wazuh.manager"]["ports"]


def test_api_identity_and_node_trust_use_distinct_checked_inputs():
    plan = deployment.build_corrected_plan(target(), lock())
    services = plan.compose["services"]
    dashboard = services["wazuh.dashboard"]
    ca = dashboard["environment"]["NODE_EXTRA_CA_CERTS"]
    assert ca.startswith("/")
    expected = {
        "manager-api-ca.pem": ("wazuh.dashboard", ca),
        "manager-api.pem": ("wazuh.manager", "/var/ossec/api/configuration/ssl/server.crt"),
        "manager-api-key.pem": ("wazuh.manager", "/var/ossec/api/configuration/ssl/server.key"),
    }
    assert set(expected).issubset(plan.source_requirements)
    found = {}
    for name, service in services.items():
        for mount in service["volumes"]:
            source = mount["source"].rsplit("/", 1)[-1]
            if source not in expected:
                continue
            assert source not in found
            assert mount["type"] == "bind"
            assert mount["read_only"] is True
            assert mount["bind"]["create_host_path"] is False
            assert mount["source"].startswith("${RF_WAZUH_PRIVATE_DIR:?")
            found[source] = (name, mount["target"])
    assert found == expected


@pytest.mark.parametrize(
    "scope",
    [
        {},
        {
            "endpoint_bind_ip": "192.168.77.11",
            "lab_subnet": "192.168.77.0/24",
            "endpoint_publish_authorized": True,
        },
    ],
)
def test_all_services_inert_and_unpublished_for_every_allowed_target(scope):
    plan = deployment.build_corrected_plan(target(**scope), lock())
    assert plan.ready is False and plan.runtime_qualified is False
    assert plan.compose["networks"] == {"wazuh-private": {"internal": True}}
    assert set(plan.compose["services"]) == {"wazuh.manager", "wazuh.indexer", "wazuh.dashboard"}
    for service in plan.compose["services"].values():
        assert not service.get("ports")
        assert service["profiles"] == ["rf07-runtime-unqualified"]
        assert service["networks"] == ["wazuh-private"]
        assert service["restart"] == "no"
    blockers = " ".join(plan.blockers).lower()
    assert "bootstrap" in blockers and "runtime" in blockers


def test_unqualified_architecture_is_refused():
    with pytest.raises(PreparationError):
        deployment.build_corrected_plan(target("amd64"), lock())


@pytest.mark.parametrize("component", ["manager", "indexer", "dashboard"])
def test_substituted_platform_manifest_refused_with_clean_input_recovery(component):
    pins = lock()
    pins["images"][component]["platforms"]["arm64"] = "sha256:" + "a" * 64
    with pytest.raises(PreparationError):
        deployment.build_corrected_plan(target(), pins)
    assert deployment.build_corrected_plan(target(), lock()).ready is False


def test_cli_private_artifact_refusal_then_recovery(tmp_path):
    descriptor = tmp_path / "target.json"
    output = tmp_path / "plan.json"
    descriptor.write_text(target("amd64").model_dump_json())
    descriptor.chmod(0o600)
    cmd = [
        sys.executable,
        "scripts/wazuh_prepare.py",
        "corrected-plan",
        "--target",
        str(descriptor),
        "--output",
        str(output),
    ]
    assert subprocess.run(cmd, capture_output=True, check=False).returncode != 0
    assert not output.exists()
    descriptor.write_text(target().model_dump_json())
    ran = subprocess.run(cmd, capture_output=True, check=False)
    assert ran.returncode == 0, ran.stderr
    assert json.loads(ran.stdout)["ready"] is False
    artifact = output.read_bytes()
    assert json.loads(artifact)["compose"]["services"]["wazuh.dashboard"]["image"] == IMAGE
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert subprocess.run(cmd, capture_output=True, check=False).returncode != 0
    assert output.read_bytes() == artifact
