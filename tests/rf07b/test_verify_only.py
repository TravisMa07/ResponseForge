"""Offline generated-script checks. Native candidate trust requires the Windows run."""

import json
import os
import re
import shutil
import subprocess

import pytest

from responseforge.integrations.wazuh.windows import prepare_windows
from tests.rf07b.helpers import windows_config


@pytest.fixture
def bundle(tmp_path, material):
    output = tmp_path.resolve() / "bundle"
    prepare_windows(windows_config(material), output)
    return output


def test_generated_entry_point_exposes_opt_in_signature_verification(bundle):
    script = (bundle / "Install.ps1").read_text()
    assert re.search(r"\[switch\]\s*\$VerifyOnly\b", script, re.IGNORECASE)


@pytest.mark.skipif(os.name == "nt", reason="POSIX preparation and platform refusal contract")
@pytest.mark.parametrize("case", ["dry-run", "verify", "conflict", "damaged-material"])
def test_generated_entry_point_preserves_bundle_on_posix(bundle, case):
    pwsh = shutil.which("pwsh")
    if pwsh is None:
        pytest.skip("PowerShell Core is unavailable")
    arguments = {
        "dry-run": [],
        "verify": ["-VerifyOnly"],
        "conflict": ["-Install", "-VerifyOnly"],
        "damaged-material": ["-VerifyOnly"],
    }[case]
    if case == "damaged-material":
        (bundle / "agent-cert.pem").write_bytes(b"modified local fixture")
    if case == "verify":
        (bundle / "install-receipt.json").write_bytes(b"preexisting sentinel")
    before = {p.name: (p.read_bytes(), p.stat().st_mode) for p in bundle.iterdir()}
    result = subprocess.run(
        [
            pwsh,
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            bundle / "Install.ps1",
            *arguments,
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert before == {p.name: (p.read_bytes(), p.stat().st_mode) for p in bundle.iterdir()}
    if case == "dry-run":
        assert result.returncode == 0
        receipt = json.loads(result.stdout)
        assert receipt["status"] == "dry_run"
        assert all(
            receipt[k] is False for k in ("installed", "downloaded", "enrolled", "verified_live")
        )
    else:
        assert result.returncode != 0
        assert "signature_verified" not in result.stdout
        assert "matches parameter name 'VerifyOnly'" not in result.stderr
