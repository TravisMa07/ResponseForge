"""The scoped diagnostic records twelve corrected-client observations, never full qualification."""

import json

import pytest
from test_image_qualification import EXPECTED_CASES, executable_packet, fixture_value

from responseforge.integrations.wazuh.image_qualification import execute_run
from responseforge.integrations.wazuh.security import PreparationError


def diagnostic(proof):
    proof["scope"] = "corrected-only"
    del proof["scenarios"]["original_insecure_baseline"]


def execute(output, policy, runner, **scope):
    return execute_run(
        output,
        runner=runner,
        policy=policy,
        allow_image_build=True,
        allow_isolated_fixture=True,
        **scope,
    )


def test_twelve_cases_are_bound_to_diagnostic_scope_and_never_qualify(tmp_path):
    policy, output, plan, runner = executable_packet(tmp_path, mutate_proof=diagnostic)
    result = execute(output, policy, runner, corrected_only=True)

    assert json.loads(runner.stdin)["session"] == {
        "scope": "corrected-only",
        "nonce": plan["nonce"],
        "run_id": plan["run_id"],
        "image_id": runner.image,
    }
    proof = fixture_value(output / "proof.json")
    assert proof["scope"] == "corrected-only"
    assert set(proof["scenarios"]) == EXPECTED_CASES - {"original_insecure_baseline"}
    assert result["phase"] == "COMPLETE" and result["cleanup_verified"] and runner.removed
    assert result["corrected_only"] is True and result["qualified"] is False
    assert result["native_adapter"] is False
    assert result["image_built"] is False and result["image_executed"] is False


@pytest.mark.parametrize(
    "change",
    [
        "full",
        "full-with-diagnostic-label",
        "wrong-scope",
        "original-in-diagnostic",
        "missing-scope",
        "missing-case",
        "wrong-identity",
        "unexpected-case",
        "wrong-observation",
    ],
)
def test_full_and_diagnostic_proofs_are_not_interchangeable(tmp_path, change):
    def alter(proof):
        if change in {"full-with-diagnostic-label", "original-in-diagnostic"}:
            proof["scope"] = "corrected-only"
            return
        diagnostic(proof)
        if change == "wrong-scope":
            proof["scope"] = "full"
        elif change == "missing-scope":
            del proof["scope"]
        elif change == "missing-case":
            del proof["scenarios"]["wrong_SAN"]
        elif change == "wrong-identity":
            proof["fixture_input_sha256"] = "e" * 64
        elif change == "unexpected-case":
            proof["scenarios"]["unreviewed"] = {"skipped": True}
        elif change == "wrong-observation":
            proof["scenarios"]["missing_CA"]["result"]["request"]["code"] = "MODULE_NOT_FOUND"

    policy, output, _, runner = executable_packet(tmp_path, mutate_proof=alter)
    with pytest.raises(PreparationError):
        execute(
            output,
            policy,
            runner,
            **({} if change.startswith("full") else {"corrected_only": True}),
        )

    assert runner.started and runner.removed
    failure = fixture_value(output / "failure.json")
    assert failure["qualified"] is False and failure["cleanup_verified"] is True
    assert not (output / "result.json").exists()
    before = list(runner.mutations)
    with pytest.raises(PreparationError):
        execute(output, policy, runner, corrected_only=True)
    assert runner.mutations == before
