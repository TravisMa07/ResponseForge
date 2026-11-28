"""RF-07 image-store expectations frozen against merge-trial inspection on af43de4.

Classic engines identify the parent by pinned config digest. A manifest-store engine
may instead identify it by the exact pinned parent manifest only when an OCI image
manifest descriptor agrees in digest, reviewed byte length (2750), and media type,
and the exact repository@digest occurs in RepoDigests. Neither representation can
waive runtime-config or layer checks. A fresh cached-parent trial inspects that
same pinned reference before build, consumes no pull, and reserves execution once.
An absent or wrong cached image must stop the operation before build or fallback.
"""

import pytest
from test_image_qualification import executable_packet

from responseforge.integrations.wazuh.image_qualification import _image, execute_run
from responseforge.integrations.wazuh.process_runner import ProcessResult
from responseforge.integrations.wazuh.security import PreparationError


def manifest_inspection(info, ref):
    digest = ref.split("@", 1)[1]
    info.update(
        Id=digest,
        Descriptor={
            "digest": digest,
            "size": 2750,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
        },
        RepoDigests=[ref],
    )


def run_cached(output, runner, policy):
    return execute_run(
        output,
        allow_image_build=True,
        allow_isolated_fixture=True,
        cached_parent=True,
        runner=runner,
        policy=policy,
    )


def test_parent_accepts_classic_config_or_reviewed_repository_manifest(tmp_path):
    policy, _, plan, runner = executable_packet(tmp_path)
    info = runner.image_info(False)
    assert _image(info, policy, plan, derived=False) == policy.parent_id
    manifest_inspection(info, policy.parent_ref)
    assert _image(info, policy, plan, derived=False) == info["Id"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("Id", "sha256:" + "0" * 64),
        ("digest", "sha256:" + "0" * 64),
        ("size", 2751),
        ("size", 2750.0),
        ("size", "2750"),
        ("mediaType", "application/vnd.oci.image.index.v1+json"),
        ("RepoDigests", []),
        ("RepoDigests", None),
        ("RepoDigests", "string"),
        ("foreign_registry", None),
        ("layer", None),
        ("config", None),
    ],
)
def test_manifest_identity_and_original_config_must_agree(tmp_path, field, value):
    policy, _, plan, runner = executable_packet(tmp_path)
    info = runner.image_info(False)
    manifest_inspection(info, policy.parent_ref)
    if field in ("size", "digest", "mediaType"):
        info["Descriptor"][field] = value
    elif field == "layer":
        info["RootFS"]["Layers"][0] = "sha256:" + "0" * 64
    elif field == "config":
        info["Config"]["User"] = "root"
    elif field == "foreign_registry":
        info["RepoDigests"] = ["foreign.test/dashboard@" + info["Id"]]
    else:
        info[field] = value
    with pytest.raises(PreparationError):
        _image(info, policy, plan, derived=False)


@pytest.mark.parametrize("state", ["valid", "absent", "changed"])
def test_cached_parent_trial_is_reserved_and_never_pulls(tmp_path, state):
    policy, output, _, runner = executable_packet(tmp_path)
    observed = []
    original = runner.run

    def capture(argv, **kwargs):
        args = argv[argv.index("--context") + 2 :]
        if args[:1] == ["pull"]:
            pytest.fail("cached-parent trial attempted a pull")
        if args[:3] == ["image", "inspect", policy.parent_ref]:
            assert (output / "execution.json").is_file()
            observed.append("inspect pinned parent")
            if state == "absent":
                return ProcessResult(1, b"", b"missing local image")
        if args[:1] == ["build"]:
            observed.append("build")
        return original(argv, **kwargs)

    runner.run = capture
    if state == "changed":
        runner.mutate_parent = lambda info: info["Config"].update(OnBuild=["unreviewed"])
    if state == "valid":
        report = run_cached(output, runner, policy)
        assert report["qualified"] is False and report["phase"] == "COMPLETE"
        assert observed == ["inspect pinned parent", "build"]
    else:
        with pytest.raises(PreparationError):
            run_cached(output, runner, policy)
        assert observed == ["inspect pinned parent"]
    before = list(observed)
    with pytest.raises(PreparationError):
        run_cached(output, runner, policy)
    assert observed == before
