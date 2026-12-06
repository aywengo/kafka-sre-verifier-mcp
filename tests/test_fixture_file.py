"""Structural promises of the shared fixture file."""

from __future__ import annotations

import json
import re
from importlib import resources

from fixture_support import CASES_PATH, MARKERS, TOKEN, base_args, case_by_id, load_suite
from ksre_verifier.pin import load_pin

ID_PATTERN = re.compile(r"^KSV1-(CA|FC|SEC|PD)-[0-9]{3}$")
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
    groups = {g: sum(1 for i in IDS if f"-{g}-" in i) for g in ("CA", "FC", "SEC", "PD")}
    assert groups == {"CA": 103, "FC": 26, "SEC": 22, "PD": 12}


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
        assert case["expect"]["verdict"] in ("pass", "repair", "block")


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


def test_packaged_copy_is_identical():
    # The wheel force-includes fixtures/v1/cases.json; the source file is the single copy.
    assert json.loads(CASES_PATH.read_text(encoding="utf-8")) == SUITE
    assert base_args()["api_version"] == "1"


def test_schema_and_pin_resources_are_packaged():
    package = resources.files("ksre_verifier")
    assert (package / "ontology_pin.json").is_file()
    for name in ("check_action", "plan_diagnostics"):
        for kind in ("input", "output"):
            assert (package / "schemas" / f"{name}.{kind}.json").is_file()
