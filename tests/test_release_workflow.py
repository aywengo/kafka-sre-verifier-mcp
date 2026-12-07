"""Static checks of the release-image workflow and behavioural checks of its two scripts.

No container runtime and no network are used. The workflow itself is not run here.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "release-image.yml"
CI = ROOT / ".github" / "workflows" / "ci.yml"
TAGS_SCRIPT = ROOT / "scripts" / "release_image_tags.sh"
PROOF_SCRIPT = ROOT / "scripts" / "container_proof.sh"
RESOLVE_SCRIPT = ROOT / "scripts" / "resolve_platform_digest.py"
_resolve_spec = importlib.util.spec_from_file_location("resolve_platform_digest", RESOLVE_SCRIPT)
assert _resolve_spec is not None and _resolve_spec.loader is not None
resolve_platform_digest = importlib.util.module_from_spec(_resolve_spec)
sys.modules["resolve_platform_digest"] = resolve_platform_digest
_resolve_spec.loader.exec_module(resolve_platform_digest)

SHA = "b5cd8006fa8742453ff49546a9702413c8c4851a"
SHORT = "sha-b5cd800"

ARCH_JOBS = ("image-amd64", "image-arm64")
RELEASE_REF = "${{ github.event_name == 'release' && format('refs/tags/{0}', github.event.release.tag_name) || '' }}"
DIGEST_RE = r"^ghcr\.io/aywengo/kafka-sre-verifier-mcp@sha256:[0-9a-f]{64}$"
IMAGE = "ghcr.io/aywengo/kafka-sre-verifier-mcp"


def _workflow() -> dict:
    return yaml.safe_load(WORKFLOW.read_text())


def _triggers() -> dict:
    data = _workflow()
    return data["on"] if "on" in data else data[True]  # PyYAML reads the key `on` as True


def _jobs() -> dict:
    return _workflow()["jobs"]


def _steps(job: str) -> list[dict]:
    return _jobs()[job]["steps"]


def _step(job: str, name_part: str) -> dict:
    found = [step for step in _steps(job) if name_part in step.get("name", "")]
    assert len(found) == 1, (job, name_part, [step.get("name") for step in _steps(job)])
    return found[0]


def _index(job: str, step: dict) -> int:
    return _steps(job).index(step)


def _all_steps() -> list[tuple[str, dict]]:
    return [(name, step) for name, job in _jobs().items() for step in job["steps"]]


def _code_lines() -> list[str]:
    return [line for line in WORKFLOW.read_text().splitlines() if not line.lstrip().startswith("#")]


# ---------------------------------------------------------------- workflow


def test_triggers_are_release_published_and_manual_only() -> None:
    triggers = _triggers()
    assert set(triggers) == {"release", "workflow_dispatch"}
    assert triggers["release"] == {"types": ["published"]}
    assert "pull_request" not in WORKFLOW.read_text()


def test_permissions_are_the_two_needed_and_no_job_widens_them() -> None:
    data = _workflow()
    assert data["permissions"] == {"contents": "read", "packages": "write"}
    assert all("permissions" not in job for job in data["jobs"].values())


def test_every_action_is_pinned_and_checkout_matches_ci() -> None:
    lines = [line for line in _code_lines() if re.search(r"\buses:", line)]
    assert len(lines) == 3
    for line in lines:
        assert re.search(r"uses: [\w.-]+/[\w.-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$", line.strip().lstrip("- ")), line
    ci_checkout = re.search(r"uses: (actions/checkout@[0-9a-f]{40}) # (v\d+\.\d+\.\d+)", CI.read_text())
    assert ci_checkout
    pin = f"uses: {ci_checkout.group(1)} # {ci_checkout.group(2)}"
    assert all(pin in line for line in lines)
    for job in _jobs().values():
        checkout = job["steps"][0]
        assert checkout["uses"] == ci_checkout.group(1)
        assert checkout["with"]["persist-credentials"] is False
        assert "uses" not in yaml.safe_dump(job["steps"][1:])


def test_three_jobs_prove_natively_and_the_manifest_is_release_only() -> None:
    jobs = _jobs()
    assert list(jobs) == ["image-amd64", "image-arm64", "manifest"]
    assert jobs["image-amd64"]["runs-on"] == "ubuntu-latest"
    assert jobs["image-amd64"]["env"] == {"EXPECTED_ARCH": "amd64"}
    assert jobs["image-arm64"]["runs-on"] == "ubuntu-24.04-arm"
    assert jobs["image-arm64"]["env"] == {"EXPECTED_ARCH": "arm64"}
    for name in ARCH_JOBS:
        assert "if" not in jobs[name]
        assert jobs[name]["outputs"] == {
            "digest": "${{ steps.publish.outputs.digest }}",
            "revision": "${{ steps.commit.outputs.revision }}",
        }
    manifest = jobs["manifest"]
    assert manifest["runs-on"] == "ubuntu-latest"
    assert manifest["needs"] == ["image-amd64", "image-arm64"]
    assert manifest["if"] == "github.event_name == 'release'"
    assert "outputs" not in manifest
    assert "container_proof" not in yaml.safe_dump(manifest)
    assert "needs.image-amd64" not in WORKFLOW.read_text()
    assert "needs.image-arm64" not in WORKFLOW.read_text()


def test_each_arch_job_proves_once_and_checks_revision_and_architecture() -> None:
    text = WORKFLOW.read_text()
    assert "docker build" not in text and "buildx" not in text
    assert sum(step.get("run", "").count("scripts/container_proof.sh") for _, step in _all_steps()) == 2
    for name in ARCH_JOBS:
        proof = _step(name, "container proof")
        check = _step(name, "Check the proved image")
        assert proof["run"] == 'bash scripts/container_proof.sh "$LOCAL_TAG"'
        assert proof["env"]["REVISION"] == "${{ steps.commit.outputs.revision }}"
        assert "git rev-parse HEAD" in _step(name, "Resolve the commit")["run"]
        assert _step(name, "Resolve the commit")["id"] == "commit"
        assert check["id"] == "proved"
        assert "org.opencontainers.image.revision" in check["run"]
        assert "docker image inspect --format '{{.Architecture}}' \"$IMAGE_ID\"" in check["run"]
        assert "$EXPECTED_ARCH" in check["run"]
        assert _index(name, _step(name, "Resolve the commit")) < _index(name, proof) < _index(name, check)
        assert "docker manifest" not in yaml.safe_dump(_jobs()[name])


def test_publishing_steps_run_only_on_release_and_the_proof_runs_on_both() -> None:
    for name in ARCH_JOBS:
        for step_name in ("Resolve the commit", "container proof", "Check the proved image"):
            assert "if" not in _step(name, step_name)
        assert "if" not in _steps(name)[0]
        for step_name in ("Check the release tag", "Log in", "Publish the proved image"):
            assert _step(name, step_name)["if"] == "github.event_name == 'release'"
        publish = _step(name, "Publish the proved image")
        assert _index(name, _step(name, "Check the proved image")) < _index(name, _step(name, "Check the release tag"))
        assert _index(name, _step(name, "Check the release tag")) < _index(name, _step(name, "Log in")) < _index(name, publish)
    for job_name, step in _all_steps():
        run = step.get("run", "")
        if re.search(r"docker (login|push|tag|manifest)", run):
            assert step["if"] == "github.event_name == 'release'", (job_name, step.get("name"))
    manifest = _jobs()["manifest"]
    assert manifest["if"] == "github.event_name == 'release'"
    for step_name in ("Log in", "Publish the multi-arch manifest"):
        assert _step("manifest", step_name)["if"] == "github.event_name == 'release'"


def test_event_text_reaches_scripts_only_through_env() -> None:
    for job_name, step in _all_steps():
        assert "${{" not in step.get("run", ""), (job_name, step.get("name"))
    text = WORKFLOW.read_text()
    for match in re.finditer(r"github\.event\.release\.tag_name", text):
        line = text[text.rfind("\n", 0, match.start()) + 1 : text.find("\n", match.end())]
        assert re.match(r"\s*(RELEASE_TAG|ref):", line), line


def test_no_latest_tag_no_secrets_no_continue_on_error() -> None:
    text = WORKFLOW.read_text()
    assert "continue-on-error" not in text
    assert "secrets." not in text
    for line in _code_lines():
        assert "latest" not in line.replace("ubuntu-latest", ""), line
    assert IMAGE in text
    for name in ARCH_JOBS:
        publish = _step(name, "Publish the proved image")
        assert f'docker tag "$IMAGE_ID" "$IMAGE:sha-${{REVISION:0:7}}-${{EXPECTED_ARCH}}"' in publish["run"]
        assert f'docker push "$IMAGE:sha-${{REVISION:0:7}}-${{EXPECTED_ARCH}}"' in publish["run"]
        assert "$IMAGE:$tag" not in publish["run"]
        assert publish["env"]["IMAGE"] == IMAGE
        assert publish["env"]["IMAGE_ID"] == "${{ steps.proved.outputs.image_id }}"


def test_the_token_reaches_only_the_login_steps() -> None:
    holders = [step for _, step in _all_steps() if "github.token" in yaml.safe_dump(step.get("env", {}))]
    logins = [_step(name, "Log in") for name in (*ARCH_JOBS, "manifest")]
    assert holders == logins
    assert WORKFLOW.read_text().count("github.token") == 3


def test_arch_publish_pushes_the_proved_image_by_digest() -> None:
    for name, arch in (("image-amd64", "amd64"), ("image-arm64", "arm64")):
        assert _jobs()[name]["env"]["EXPECTED_ARCH"] == arch
        publish = _step(name, "Publish the proved image")
        assert publish["id"] == "publish"
        assert publish["env"]["REVISION"] == "${{ steps.commit.outputs.revision }}"
        assert publish["env"]["IMAGE_ID"] == "${{ steps.proved.outputs.image_id }}"
        assert "docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' \"$IMAGE_ID\"" in publish["run"]
        assert 'grep "^${IMAGE}@sha256:" | head -n 1' in publish["run"]
        assert DIGEST_RE in publish["run"]
        assert 'echo "digest=$digest" >> "$GITHUB_OUTPUT"' in publish["run"]
        assert _step(name, "Check the proved image")["id"] == "proved"
        assert [step for step in _steps(name) if step.get("id") == "publish"] == [publish]


def test_checkout_ref_is_the_release_tag_on_release_events() -> None:
    for job_name, job in _jobs().items():
        checkout = job["steps"][0]
        assert checkout["with"]["ref"] == RELEASE_REF, job_name
        assert checkout["with"]["persist-credentials"] is False


def test_proof_and_check_share_the_local_tag_and_the_proof_passes_it() -> None:
    for name in ARCH_JOBS:
        proof, check = _step(name, "container proof"), _step(name, "Check the proved image")
        assert proof["env"]["LOCAL_TAG"] == check["env"]["LOCAL_TAG"] == "ksre-verifier:proof"
        assert 'scripts/container_proof.sh "$LOCAL_TAG"' in proof["run"]
        assert _jobs()[name]["runs-on"] in {"ubuntu-latest", "ubuntu-24.04-arm"}


def test_invalid_release_tags_are_refused_before_any_registry_call() -> None:
    for name in ARCH_JOBS:
        check = _step(name, "Check the release tag")
        assert 'bash scripts/release_image_tags.sh "$RELEASE_TAG" "$REVISION" >/dev/null' in check["run"]
        assert check["env"]["RELEASE_TAG"] == "${{ github.event.release.tag_name }}"
        assert check["env"]["REVISION"] == "${{ steps.commit.outputs.revision }}"
        assert "docker" not in check["run"]
        assert _index(name, check) < _index(name, _step(name, "Log in"))
    derive = _step("manifest", "Derive")
    assert 'bash scripts/release_image_tags.sh "$RELEASE_TAG" "$REVISION"' in derive["run"]
    assert derive["env"]["RELEASE_TAG"] == "${{ github.event.release.tag_name }}"
    assert derive["env"]["REVISION"] == "${{ needs['image-amd64'].outputs.revision }}"
    assert _index("manifest", derive) < _index("manifest", _step("manifest", "Log in"))


def test_manifest_job_publishes_one_index_per_derived_tag() -> None:
    check = _step("manifest", "Check the architecture revisions")
    publish = _step("manifest", "Publish the multi-arch manifest")
    assert check["env"]["REVISION_AMD64"] == "${{ needs['image-amd64'].outputs.revision }}"
    assert check["env"]["REVISION_ARM64"] == "${{ needs['image-arm64'].outputs.revision }}"
    assert "git rev-parse HEAD" in check["run"]
    assert "$REVISION_AMD64" in check["run"] and "$REVISION_ARM64" in check["run"]
    assert publish["env"]["IMAGE"] == IMAGE
    assert publish["env"]["DIGEST_AMD64"] == "${{ needs['image-amd64'].outputs.digest }}"
    assert publish["env"]["DIGEST_ARM64"] == "${{ needs['image-arm64'].outputs.digest }}"
    run = publish["run"]
    assert 'docker manifest inspect "$DIGEST_AMD64"' in run
    assert 'docker manifest inspect "$DIGEST_ARM64"' in run
    assert 'python3 scripts/resolve_platform_digest.py --image "$IMAGE" --architecture amd64 --digest "$DIGEST_AMD64"' in run
    assert 'python3 scripts/resolve_platform_digest.py --image "$IMAGE" --architecture arm64 --digest "$DIGEST_ARM64"' in run
    assert 'docker manifest create "$IMAGE:$tag" "$RESOLVED_AMD64" "$RESOLVED_ARM64"' in run
    assert 'docker manifest create "$IMAGE:$tag" "$DIGEST_AMD64" "$DIGEST_ARM64"' not in run
    assert 'docker manifest push --purge "$IMAGE:$tag"' in run
    assert 'docker manifest push "$IMAGE:$tag"' not in run
    assert 'docker manifest inspect "$IMAGE:$tag"' in run
    assert run.index("scripts/resolve_platform_digest.py") < run.index('docker manifest create "$IMAGE:$tag"')
    assert run.index('docker manifest push --purge "$IMAGE:$tag"') < run.index('docker manifest inspect "$IMAGE:$tag"')
    assert '[ "$RESOLVED_AMD64" != "$RESOLVED_ARM64" ]' in run
    assert '\'"amd64"\'' in run and '\'"arm64"\'' in run
    assert DIGEST_RE in run
    assert _index("manifest", check) < _index("manifest", _step("manifest", "Derive")) < _index("manifest", publish)
    assert "container_proof" not in publish["run"]
    assert "docker tag" not in publish["run"] and "docker push" not in publish["run"]


def test_only_the_known_release_scripts_are_invoked() -> None:
    allowed = {"scripts/container_proof.sh", "scripts/release_image_tags.sh", "scripts/resolve_platform_digest.py"}
    for _, step in _all_steps():
        for script in re.findall(r"scripts/[\w./-]+", step.get("run", "")):
            assert script in allowed, script
    assert WORKFLOW.read_text().count("scripts/release_image_tags.sh") == 3
    assert sum(step.get("run", "").count("scripts/resolve_platform_digest.py") for _, step in _all_steps()) == 2


def test_tags_script_never_mentions_docker() -> None:
    assert "docker" not in TAGS_SCRIPT.read_text().lower()


# ---------------------------------------------------------------- resolve_platform_digest.py


def _sha(byte: str) -> str:
    assert len(byte) == 2
    return "sha256:" + byte * 32


PUSHED = f"{IMAGE}@{_sha('ab')}"
CHILD_AMD64 = _sha("11")
CHILD_ARM64 = _sha("22")
CHILD_AMD64_DUP = _sha("33")
ATTESTATION = _sha("44")


def _image_index(media_type: str, platforms: list[tuple[str, str]]) -> dict:
    manifests = [
        {
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": digest,
            "size": 100,
            "platform": {"architecture": arch, "os": "linux"},
        }
        for arch, digest in platforms
    ]
    manifests.append(
        {
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": ATTESTATION,
            "size": 50,
            "platform": {"architecture": "unknown", "os": "unknown"},
        }
    )
    return {"schemaVersion": 2, "mediaType": media_type, "manifests": manifests}


def _resolve(document: dict, architecture: str, digest: str = PUSHED) -> str:
    return resolve_platform_digest.resolve_platform_digest(
        document, image=IMAGE, architecture=architecture, digest=digest
    )


@pytest.mark.parametrize(
    "media_type",
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
    ],
)
def test_an_index_resolves_the_linux_platform_and_ignores_the_unknown_attestation(media_type: str) -> None:
    document = _image_index(media_type, [("amd64", CHILD_AMD64), ("arm64", CHILD_ARM64)])
    assert _resolve(document, "amd64") == f"{IMAGE}@{CHILD_AMD64}"
    assert _resolve(document, "arm64") == f"{IMAGE}@{CHILD_ARM64}"
    assert ATTESTATION not in _resolve(document, "amd64")


@pytest.mark.parametrize("platforms", [[], [("arm64", CHILD_ARM64)]])
def test_an_index_with_no_linux_platform_match_is_refused(platforms: list[tuple[str, str]]) -> None:
    document = _image_index("application/vnd.oci.image.index.v1+json", platforms)
    with pytest.raises(resolve_platform_digest.ResolveError, match=r"expected one linux/amd64 manifest, found 0$"):
        _resolve(document, "amd64")


def test_an_index_with_two_linux_platform_matches_is_refused() -> None:
    document = _image_index(
        "application/vnd.oci.image.index.v1+json",
        [("amd64", CHILD_AMD64), ("amd64", CHILD_AMD64_DUP)],
    )
    with pytest.raises(resolve_platform_digest.ResolveError, match=r"expected one linux/amd64 manifest, found 2$"):
        _resolve(document, "amd64")


@pytest.mark.parametrize(
    "media_type",
    [
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ],
)
def test_a_single_platform_manifest_is_passed_through(media_type: str) -> None:
    document = {"schemaVersion": 2, "mediaType": media_type, "config": {"digest": CHILD_AMD64}, "layers": []}
    assert _resolve(document, "amd64") == PUSHED
    assert _resolve(document, "arm64") == PUSHED


def test_cli_prints_the_resolved_reference_and_refuses_a_mismatch() -> None:
    document = _image_index("application/vnd.oci.image.index.v1+json", [("amd64", CHILD_AMD64)])
    resolved = subprocess.run(
        [sys.executable, str(RESOLVE_SCRIPT), "--image", IMAGE, "--architecture", "amd64", "--digest", PUSHED],
        input=json.dumps(document), capture_output=True, text=True, check=False,
    )
    assert resolved.returncode == 0, resolved.stderr
    assert resolved.stdout == f"{IMAGE}@{CHILD_AMD64}\n"
    assert resolved.stderr == ""
    refused = subprocess.run(
        [sys.executable, str(RESOLVE_SCRIPT), "--image", IMAGE, "--architecture", "amd64", "--digest", PUSHED],
        input=json.dumps(_image_index("application/vnd.oci.image.index.v1+json", [])),
        capture_output=True, text=True, check=False,
    )
    assert refused.returncode == 1
    assert refused.stdout == ""
    assert refused.stderr.strip() == "expected one linux/amd64 manifest, found 0"


# ---------------------------------------------------------------- release_image_tags.sh


def _tags(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", str(TAGS_SCRIPT), *args], capture_output=True, text=True, check=False)


@pytest.mark.parametrize(
    "tag,expected",
    [
        ("v0.1.0", ["v0.1.0", "0.1.0", SHORT]),
        ("0.1.0", ["0.1.0", SHORT]),
        ("v1.0.0-rc.1", ["v1.0.0-rc.1", "1.0.0-rc.1", SHORT]),
        ("v10.20.30", ["v10.20.30", "10.20.30", SHORT]),
    ],
)
def test_tags_are_the_release_tag_the_bare_tag_and_the_short_sha(tag: str, expected: list[str]) -> None:
    result = _tags(tag, SHA)
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == expected


@pytest.mark.parametrize(
    "tag",
    ["latest", "vlatest", "LATEST", "vLatest", "v", "", "v1.0.0/x", "a:b", "v1 0", "v1.0.0\nlatest", "v1.0.0\n", "$(id)", "-x", "v-x", ".x", "v.x", "a" * 129,
     "vv1.0.0", "sha-b5cd800", "vsha-0000000", "main", "vmain", "v1.0", "v1.0.0+build", "release-1.0.0", "v1.0.0-", "1.0.0."],
)
def test_bad_release_tags_are_refused_with_no_output(tag: str) -> None:
    result = _tags(tag, SHA)
    assert result.returncode != 0
    assert result.stdout == ""
    assert result.stderr.strip() and len(result.stderr.strip().splitlines()) == 1


@pytest.mark.parametrize("tag", ["v0.1.0", "0.1.0", "v1.0.0-rc.1", "v10.20.30"])
def test_output_lines_are_unique(tag: str) -> None:
    lines = _tags(tag, SHA).stdout.splitlines()
    assert lines and len(lines) == len(set(lines))


@pytest.mark.parametrize("sha", [SHA[:39], SHA.upper(), SHA + "0", "", "g" * 40])
def test_bad_commits_are_refused_with_no_output(sha: str) -> None:
    result = _tags("v0.1.0", sha)
    assert result.returncode != 0
    assert result.stdout == ""


@pytest.mark.parametrize("args", [(), ("v0.1.0",), ("v0.1.0", SHA, "extra")])
def test_wrong_argument_count_is_refused(args: tuple[str, ...]) -> None:
    result = _tags(*args)
    assert result.returncode != 0
    assert result.stdout == ""


# ---------------------------------------------------------------- container_proof.sh


def test_proof_script_forwards_revision_only_in_a_branch_that_tests_it() -> None:
    text = PROOF_SCRIPT.read_text()
    assert '"$RT" build --tag "$TAG" .' in text
    match = re.search(r'if \[ -n "\$\{REVISION:-\}" \]; then\n(.*?)\nelse\n(.*?)\nfi\n', text, flags=re.S)
    assert match
    assert '--build-arg "REVISION=$REVISION"' in match.group(1)
    assert '"$RT" build --tag "$TAG" .' in match.group(2)
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert code.count("--build-arg") == 1


FAKE_RUNTIME = """#!/usr/bin/env bash
echo "$*" >> "$FAKE_LOG"
case "$1" in
  build)
    prev=""
    for a in "$@"; do
      if [ "$prev" = "--build-arg" ]; then echo "${a#REVISION=}" > "$FAKE_STATE"; fi
      prev="$a"
    done
    ;;
  image) cat "$FAKE_STATE" ;;
  run) exit 1 ;;
esac
"""


def _run_proof(tmp_path: Path, revision: str | None) -> tuple[subprocess.CompletedProcess, list[str]]:
    fake = tmp_path / "fake-runtime"
    fake.write_text(FAKE_RUNTIME)
    fake.chmod(0o755)
    log = tmp_path / "log.txt"
    env = {k: v for k, v in os.environ.items() if k != "REVISION"}
    env.update({"CONTAINER_RUNTIME": str(fake), "FAKE_LOG": str(log), "FAKE_STATE": str(tmp_path / "state.txt")})
    if revision is not None:
        env["REVISION"] = revision
    result = subprocess.run(["bash", str(PROOF_SCRIPT)], capture_output=True, text=True, env=env, check=False)
    return result, log.read_text().splitlines()


def test_proof_without_revision_builds_exactly_as_before(tmp_path: Path) -> None:
    result, calls = _run_proof(tmp_path, None)
    assert result.returncode != 0  # the fake run fails on purpose
    assert calls[0] == "build --tag ksre-verifier:proof ."
    assert not any(c.startswith("image") for c in calls)


def test_proof_with_revision_passes_the_build_arg_and_checks_the_label(tmp_path: Path) -> None:
    result, calls = _run_proof(tmp_path, SHA)
    assert result.returncode != 0
    assert calls[0] == f"build --build-arg REVISION={SHA} --tag ksre-verifier:proof ."
    assert calls[1].startswith("image inspect") and calls[1].endswith("ksre-verifier:proof")
    assert f"revision label: {SHA}" in result.stdout


def test_proof_fails_when_the_label_differs_from_revision(tmp_path: Path) -> None:
    fake = tmp_path / "fake-runtime"
    fake.write_text('#!/usr/bin/env bash\ncase "$1" in image) echo wrong ;; esac\n')
    fake.chmod(0o755)
    env = {**os.environ, "CONTAINER_RUNTIME": str(fake), "REVISION": SHA}
    result = subprocess.run(["bash", str(PROOF_SCRIPT)], capture_output=True, text=True, env=env, check=False)
    assert result.returncode == 1
    assert "revision label" in result.stderr
