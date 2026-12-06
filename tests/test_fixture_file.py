"""Structural promises of the shared fixture file."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
import zipfile
from importlib import resources
from pathlib import Path

import pytest

from fixture_support import CASES_PATH, MARKERS, TOKEN, base_args, case_by_id, load_suite
from ksre_verifier.pin import load_pin

ID_PATTERN = re.compile(r"^KSV1-(CA|FC|SEC|PD|CC|MF|CM|FF|KB)-[0-9]{3}$")
SUITE = load_suite()
IDS = [c["id"] for c in SUITE["cases"]]


def test_header():
    assert SUITE["suite"] == "ksre-verifier-fixtures"
    assert set(SUITE) == {"suite", "api_version", "ontology_version", "bundle_digest", "time_tokens", "cases"}
    assert SUITE["api_version"] == "1"
    assert SUITE["ontology_version"] == load_pin()["version"]
    assert SUITE["bundle_digest"] == load_pin()["bundle_digest"]
    assert "@now" in SUITE["time_tokens"]


def test_ids_are_unique_stable_and_well_formed():
    assert len(IDS) == len(set(IDS))
    assert all(ID_PATTERN.match(i) for i in IDS)
    assert "KSV1-FC-021" not in IDS


def test_group_sizes():
    groups = {g: sum(1 for i in IDS if f"-{g}-" in i) for g in ("CA", "FC", "SEC", "PD", "CC", "MF", "CM", "FF", "KB")}
    assert groups == {"CA": 103, "FC": 26, "SEC": 31, "PD": 12, "CC": 13, "MF": 16, "CM": 21, "FF": 13, "KB": 13}


def test_every_expectation_carries_the_required_keys_and_only_known_ones():
    from fixture_support import KNOWN_EXPECT_KEYS, REQUIRED_EXPECT_KEYS

    for case in SUITE["cases"]:
        keys = set(case["expect"])
        assert REQUIRED_EXPECT_KEYS <= keys <= KNOWN_EXPECT_KEYS, case["id"]
        if case["tool"] == "check_action":
            assert "redirect_target" in keys, case["id"]
        assert len(case["expect"]["rules"]) == len(case["expect"]["violation_codes"]), case["id"]
        assert "claim_evidence_status" not in keys and "quarantine" not in keys and "redirect" not in keys
        text = json.dumps(case["arguments"])
        assert '"contract_version"' not in text and '"gate"' not in text, case["id"]
        assert case["expect"]["verdict"] in ("pass", "repair", "block", "escalate")
        if case["expect"]["verdict"] == "escalate":
            assert case["expect"]["claim_status"] == "cited" and case["tool"] == "check_config"


def test_the_realignment_cases_exist():
    for case_id in ("KSV1-FC-023", "KSV1-FC-024", "KSV1-FC-025"):
        assert case_id in IDS


def test_cases_are_fully_expanded_plain_json():
    for case in SUITE["cases"]:
        assert set(case) == {"id", "title", "tool", "arguments", "expect"}
        assert isinstance(case["title"], str) and case["title"]
        text = json.dumps(case)
        assert "$ref" not in text


def test_time_tokens_follow_the_rule():
    def walk(value):
        if isinstance(value, str):
            if value.startswith("@now"):
                assert TOKEN.match(value), value
        elif isinstance(value, list):
            for v in value:
                walk(v)
        elif isinstance(value, dict):
            for v in value.values():
                walk(v)

    walk(SUITE["cases"])


def test_markers_are_literal_and_sec_002_stores_base64():
    text = CASES_PATH.read_text(encoding="utf-8")
    for marker in MARKERS[:9]:
        assert marker in text or marker == MARKERS[1]  # M2 is stored only as base64 in SEC-002
    sec002 = json.dumps(case_by_id("KSV1-SEC-002")["arguments"])
    assert MARKERS[1] not in sec002
    assert "S1NSRS1TWU5USEVUSUMtU0VDUkVULU1BUktFUi0wMg==" in sec002
    assert "KSRE SYNTHETIC SECRET MARKER 10" in text


PACKAGED = "ksre_verifier/fixtures/v1/cases.json"
FORCE_INCLUDE = '"fixtures/v1/cases.json" = "ksre_verifier/fixtures/v1/cases.json"'
REPOSITORY = CASES_PATH.parent.parent.parent


def _copy_project(destination: Path, drop_force_include: bool = False) -> Path:
    """The files a wheel build reads, copied outside the repository so that nothing is ever written in the tree."""
    destination.mkdir(parents=True)
    for name in ("pyproject.toml", "README.md", "LICENSE"):
        shutil.copy2(REPOSITORY / name, destination / name)
    shutil.copytree(REPOSITORY / "src", destination / "src", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    (destination / "fixtures" / "v1").mkdir(parents=True)
    shutil.copy2(CASES_PATH, destination / "fixtures" / "v1" / "cases.json")
    if drop_force_include:
        text = (destination / "pyproject.toml").read_text(encoding="utf-8")
        assert FORCE_INCLUDE in text
        (destination / "pyproject.toml").write_text(text.replace(FORCE_INCLUDE, ""), encoding="utf-8")
    return destination


def _build_wheel(project: Path, out: Path) -> Path:
    """Build offline with the development environment's own hatchling (no build isolation, nothing downloaded)."""
    result = subprocess.run(
        [sys.executable, "-m", "hatchling", "build", "-t", "wheel", "-d", str(out)],
        cwd=project, capture_output=True, text=True, timeout=300,
    )
    assert result.returncode == 0, result.stderr[-2000:]
    wheels = list(out.glob("*.whl"))
    assert len(wheels) == 1
    return wheels[0]


@pytest.fixture(scope="session")
def built_wheel(tmp_path_factory):
    root = tmp_path_factory.mktemp("wheel")
    return _build_wheel(_copy_project(root / "project"), root / "dist")


READ_PACKAGED = """
import hashlib, importlib.resources, sys
root = sys.argv[1]
sys.path[:] = [root] + [p for p in sys.path if "site-packages" not in p and "dist-packages" not in p]
import ksre_verifier
assert ksre_verifier.__file__.startswith(root), "the package was not read from the unpacked wheel"
package = importlib.resources.files("ksre_verifier")
for name in ("ontology_pin.json", "data/catalogue_pin.json", "schemas/check_action.input.json",
             "schemas/check_action.output.json", "schemas/plan_diagnostics.input.json",
             "schemas/plan_diagnostics.output.json"):
    node = package
    for part in name.split("/"):
        node = node / part
    assert node.is_file() and node.read_bytes(), name
cases = package / "fixtures" / "v1" / "cases.json"
print(hashlib.sha256(cases.read_bytes()).hexdigest())
"""


def test_the_wheel_carries_a_byte_identical_copy_of_the_fixture_file(built_wheel):
    with zipfile.ZipFile(built_wheel) as archive:
        assert archive.read(PACKAGED) == CASES_PATH.read_bytes()


def test_the_unpacked_wheel_serves_the_fixture_file_and_the_resources_on_its_own(built_wheel, tmp_path):
    with zipfile.ZipFile(built_wheel) as archive:
        archive.extractall(tmp_path)
    result = subprocess.run([sys.executable, "-I", "-c", READ_PACKAGED, str(tmp_path)], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr[-2000:]
    assert result.stdout.strip() == hashlib.sha256(CASES_PATH.read_bytes()).hexdigest()


def test_a_wheel_built_without_the_force_include_lacks_the_fixture_file(tmp_path):
    """Negative control: the checks above would fail for a project that loses its force-include."""
    wheel = _build_wheel(_copy_project(tmp_path / "project", drop_force_include=True), tmp_path / "dist")
    with zipfile.ZipFile(wheel) as archive:
        assert PACKAGED not in archive.namelist()


def test_schema_and_pin_resources_are_packaged():
    package = resources.files("ksre_verifier")
    assert (package / "ontology_pin.json").is_file()
    assert (package / "data" / "catalogue_pin.json").is_file()
    for name in ("check_action", "plan_diagnostics", "check_config", "check_manifest", "check_command",
                 "lookup_fact_frames", "lookup_kb", "evaluate_risk"):
        for kind in ("input", "output"):
            assert (package / "schemas" / f"{name}.{kind}.json").is_file()
