"""Static checks of the release-image workflow and behavioural checks of its two scripts.

No container runtime and no network are used. The workflow itself is not run here.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "release-image.yml"
CI = ROOT / ".github" / "workflows" / "ci.yml"
TAGS_SCRIPT = ROOT / "scripts" / "release_image_tags.sh"
PROOF_SCRIPT = ROOT / "scripts" / "container_proof.sh"

SHA = "b5cd8006fa8742453ff49546a9702413c8c4851a"
SHORT = "sha-b5cd800"


def _workflow() -> dict:
    return yaml.safe_load(WORKFLOW.read_text())


def _triggers() -> dict:
    data = _workflow()
    return data["on"] if "on" in data else data[True]  # PyYAML reads the key `on` as True


def _steps() -> list[dict]:
    jobs = _workflow()["jobs"]
    assert len(jobs) == 1
    return next(iter(jobs.values()))["steps"]


def _step(name_part: str) -> dict:
    found = [s for s in _steps() if name_part in s.get("name", "")]
    assert len(found) == 1, name_part
    return found[0]


def _index(step: dict) -> int:
    return _steps().index(step)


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
    assert lines
    for line in lines:
        assert re.search(r"uses: [\w.-]+/[\w.-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$", line.strip().lstrip("- ")), line
    ci_checkout = re.search(r"uses: (actions/checkout@[0-9a-f]{40}) # (v\d+\.\d+\.\d+)", CI.read_text())
    assert ci_checkout
    assert all(f"uses: {ci_checkout.group(1)} # {ci_checkout.group(2)}" in line for line in lines)
    checkout = _steps()[0]
    assert checkout["uses"] == ci_checkout.group(1)
    assert checkout["with"]["persist-credentials"] is False


def test_one_job_builds_once_through_the_proof_and_runs_the_steps_in_order() -> None:
    text = WORKFLOW.read_text()
    assert "docker build" not in text and "buildx" not in text
    proof = _step("container proof")
    assert "bash scripts/container_proof.sh" in proof["run"]
    assert proof["env"]["REVISION"] == "${{ steps.commit.outputs.revision }}"
    assert "git rev-parse HEAD" in _step("Resolve the commit")["run"]
    login, publish = _step("Log in"), _step("Publish")
    assert _index(_step("Resolve the commit")) < _index(proof) < _index(_step("Check the proved image"))
    assert _index(_step("Check the proved image")) < _index(login) < _index(publish)
    assert _index(_step("Derive")) < _index(login)


def test_publishing_steps_run_only_on_release_and_the_others_run_on_both() -> None:
    for step in _steps():
        run = step.get("run", "")
        if re.search(r"docker (login|push|tag)", run):
            assert step["if"] == "github.event_name == 'release'", step["name"]
    for name in ("Resolve the commit", "container proof", "Check the proved image"):
        assert "if" not in _step(name)
    assert "if" not in _steps()[0]
    assert _step("Derive")["if"] == "github.event_name == 'release'"


def test_event_text_reaches_scripts_only_through_env() -> None:
    for step in _steps():
        assert "${{" not in step.get("run", ""), step.get("name")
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
    assert "ghcr.io/aywengo/kafka-sre-verifier-mcp" in text
    publish = _step("Publish")
    assert "$IMAGE:$tag" in publish["run"] and "$IMAGE_ID" in publish["run"]


def test_the_token_reaches_only_the_login_step() -> None:
    holders = [s for s in _steps() if "github.token" in yaml.safe_dump(s.get("env", {}))]
    assert holders == [_step("Log in")]
    assert WORKFLOW.read_text().count("github.token") == 1


def test_step_links_are_pinned() -> None:
    publish = _step("Publish")
    assert publish["env"]["IMAGE_ID"] == "${{ steps.proved.outputs.image_id }}"
    assert publish["env"]["REVISION"] == "${{ steps.commit.outputs.revision }}"
    assert publish["env"]["IMAGE"] == "ghcr.io/aywengo/kafka-sre-verifier-mcp"
    assert _step("Check the proved image")["id"] == "proved"
    assert _step("Resolve the commit")["id"] == "commit"
    assert [s for s in _steps() if s.get("id") == "proved"] == [_step("Check the proved image")]
    assert [s for s in _steps() if s.get("id") == "commit"] == [_step("Resolve the commit")]


def test_checkout_ref_is_the_release_tag_on_release_events() -> None:
    expected = "${{ github.event_name == 'release' && format('refs/tags/{0}', github.event.release.tag_name) || '' }}"
    assert _steps()[0]["with"]["ref"] == expected


def test_proof_and_check_share_the_local_tag_and_the_proof_passes_it() -> None:
    proof, check = _step("container proof"), _step("Check the proved image")
    assert proof["env"]["LOCAL_TAG"] == check["env"]["LOCAL_TAG"]
    assert 'scripts/container_proof.sh "$LOCAL_TAG"' in proof["run"]


def test_derive_step_calls_the_tags_script_with_the_release_tag_and_revision() -> None:
    derive = _step("Derive")
    assert 'bash scripts/release_image_tags.sh "$RELEASE_TAG" "$REVISION"' in derive["run"]
    assert derive["env"]["RELEASE_TAG"] == "${{ github.event.release.tag_name }}"


def test_only_the_two_known_scripts_are_invoked() -> None:
    for step in _steps():
        for script in re.findall(r"scripts/[\w./-]+", step.get("run", "")):
            assert script in {"scripts/container_proof.sh", "scripts/release_image_tags.sh"}, script


def test_tags_script_never_mentions_docker() -> None:
    assert "docker" not in TAGS_SCRIPT.read_text().lower()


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
