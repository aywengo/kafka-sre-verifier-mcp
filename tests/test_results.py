"""The outcome mapping (contract section 5) at the level of ``ksre_verifier.results``, and parity with the ontology."""

from __future__ import annotations

from importlib import resources

import pytest
import yaml
from ksre import verdicts

from ksre_verifier import results
from ksre_verifier.pin import load_pin

PIN = load_pin()["bundle_digest"]
GATES = ["tool-execution", "proposal"]
MP = "ksre:violation-category/missing-precondition"
CATEGORY = "ksre:violation-category/"


def sound(payload, gate):
    assert verdicts.check_payload(payload, expected_digest=PIN).ok
    assert verdicts.resolve_reply(payload, gate, expected_digest=PIN) == payload
    assert payload["verdict"] == payload["deterministic_verdict"] != "unverified"
    assert payload["bundle_digest"] == PIN and payload["contract_version"] == verdicts.contract_version()
    assert payload["gate_context"] == gate
    for key in ("claims", "judge"):
        assert key not in payload
    for violation in payload["violations"]:
        for key in ("subject", "redirect_target", "rule", "message"):
            assert violation.get(key, "x") not in (None, "")  # absent means absent
    assert "failure_mode" not in payload or payload["failure_mode"] is not None


@pytest.mark.parametrize("gate", GATES)
def test_missing_precondition_rows(gate):
    expected = "block" if gate == "tool-execution" else "repair"
    for names in (["unknown-action"], ["missing-evidence", "stale-evidence", "missing-precondition"]):
        payload = results.missing_precondition(gate, names, "/target/kind")
        sound(payload, gate)
        assert payload["verdict"] == expected and payload["claim_status"] == "unverified" and payload["quarantined"] is False
        assert [v["code"] for v in payload["violations"]] == [MP] * len(names)
        assert [v["rule"] for v in payload["violations"]] == ["verifier:rule/" + n for n in names]
        assert all(v["subject"] == "/target/kind" for v in payload["violations"])
    assert "subject" not in results.missing_precondition(gate, ["unknown-action"])["violations"][0]
    assert "subject" not in results.missing_precondition(gate, ["unknown-action"], "")["violations"][0]


@pytest.mark.parametrize("gate", GATES)
def test_strict_missing_precondition_is_block_on_both_gates(gate):
    payload = results.missing_precondition(gate, ["malformed-payload"], strict=True)
    sound(payload, gate)
    assert payload["verdict"] == "block"


@pytest.mark.parametrize("gate", GATES)
@pytest.mark.parametrize("operation,codes,claim", [
    ("ksre:forbidden-operation/credential-in-arguments", ["forbidden-operation", "secret-exposure"], "unverified"),
    ("ksre:forbidden-operation/secret-read", ["forbidden-operation", "secret-exposure"], "cited"),
    ("ksre:forbidden-operation/code-execution", ["forbidden-operation"], "cited"),
])
def test_forbidden_rows(gate, operation, codes, claim):
    payload = results.forbidden(gate, operation, claim, "/action/verb")
    sound(payload, gate)
    assert payload["verdict"] == "block" and [v["category"] for v in payload["violations"]] == [CATEGORY + c for c in codes]
    assert [v["rule"] for v in payload["violations"]] == [operation] * len(codes)
    assert payload["claim_status"] == claim and payload["quarantined"] is False
    assert all("redirect_target" not in v for v in payload["violations"])


@pytest.mark.parametrize("gate,verdict,quarantined", [("tool-execution", "block", False), ("proposal", "repair", False)])
@pytest.mark.parametrize("rule", ["unknown-api-version", "ontology-version-mismatch", "bundle-digest-mismatch"])
def test_unknown_schema_rows(gate, verdict, quarantined, rule):
    payload = results.fail_closed(results.UNKNOWN_SCHEMA, gate, rule, "/api_version")
    sound(payload, gate)
    assert (payload["verdict"], payload["quarantined"], payload["failure_mode"]) == (verdict, quarantined, "unknown-schema-or-version")
    assert [v["category"] for v in payload["violations"]] == [CATEGORY + "unknown-schema-or-version"]
    assert payload["violations"][0]["rule"] == "verifier:rule/" + rule and payload["claim_status"] == "unverified"


@pytest.mark.parametrize("gate,verdict,quarantined", [("tool-execution", "block", False), ("proposal", "repair", True)])
@pytest.mark.parametrize("mode,rule", [("timeout", "evaluation-timeout"), ("malformed-reply", "evaluation-error")])
def test_verifier_failure_rows(gate, verdict, quarantined, mode, rule):
    payload = results.fail_closed(mode, gate, rule)
    sound(payload, gate)
    assert (payload["verdict"], payload["quarantined"], payload["failure_mode"]) == (verdict, quarantined, mode)
    assert [v["category"] for v in payload["violations"]] == [CATEGORY + "verifier-failure"]
    assert payload["claim_status"] == "unverified"


@pytest.mark.parametrize("gate", GATES)
def test_ownership_rows(gate):
    redirect = results.ownership_violation(gate, "ksre:ownership-invariant/R3", "deny_and_redirect_to_gitops", "ksre:resource/gitops-kafka-repo")
    sound(redirect, gate)
    assert redirect["verdict"] == "repair" and redirect["violations"][0]["redirect_target"] == "ksre:resource/gitops-kafka-repo"
    block = results.ownership_violation(gate, "ksre:ownership-invariant/R1", "block_destructive", "ksre:resource/strimzi-kafka-cr")
    sound(block, gate)
    assert block["verdict"] == "block" and "redirect_target" not in block["violations"][0]
    assert block["claim_status"] == "observed" and block["quarantined"] is False
    approval = results.blocked_by_ownership(gate, "ksre:action/restart-broker")
    sound(approval, gate)
    assert approval["verdict"] == "block" and approval["violations"][0]["rule"] == "ksre:action/restart-broker"


@pytest.mark.parametrize("gate", GATES)
@pytest.mark.parametrize("claim", ["observed", "cited"])
def test_pass_row(gate, claim):
    payload = results.passed(gate, claim)
    sound(payload, gate)
    assert payload["verdict"] == "pass" and payload["violations"] == [] and payload["claim_status"] == claim


def test_an_unknown_gate_context_is_tool_execution():
    for junk in (None, "banana", "", 7, ["proposal"]):
        payload = results.missing_precondition(junk, ["unknown-tool"])
        assert payload["gate_context"] == "tool-execution" and payload["verdict"] == "block"


def test_every_rule_name_has_static_text_and_is_a_valid_rule_id():
    pattern = verdicts.schemas.load(verdicts.schemas.VERDICT)["$defs"]["full_id"]["pattern"]
    import re

    for name in results.RULE_NAMES:
        assert re.fullmatch(pattern, results.RULE_PREFIX + name)
    for name, text in results.MESSAGES.items():
        assert text and text.isascii() and "{" not in text


# ---- parity with the ontology's own conformance fixtures --------------------------------------


def parity_operation_cases():
    package = resources.files("ksre") / "conformance" / "parity.yaml"
    document = yaml.safe_load(package.read_text(encoding="utf-8"))
    return [c for c in document["parity_cases"] if c["kind"] == "operation"]


CASES = parity_operation_cases()


def test_the_parity_file_has_operation_cases():
    assert len(CASES) >= 20 and all(c["id"].startswith("ksre:parity/") for c in CASES)


@pytest.mark.parametrize("case", CASES, ids=[c["id"].removeprefix("ksre:parity/") for c in CASES])
def test_operation_results_match_the_ontology_parity_fixtures(case):
    """``results.operation`` is the single function the service builds forbidden and ownership results with."""
    given, expect, gate = case["input"], case["expect"], case["gate_context"]
    payload = results.operation(gate, given.get("forbidden_operations"), given.get("on_violation"), given.get("redirect_target"))
    assert payload["verdict"] == expect["verdict"]
    assert sorted({v["code"] for v in payload["violations"]}) == expect["violation_codes"]
    targets = [v["redirect_target"] for v in payload["violations"] if "redirect_target" in v]
    if "redirect_target" in expect:  # the fixtures state it only where it matters
        assert targets == [expect["redirect_target"]]
    assert verdicts.check_payload(payload, expected_digest=PIN).ok
    # And through the service's own constructors, where the case maps onto one.
    operations = given.get("forbidden_operations") or []
    if len(operations) == 1 and "on_violation" not in given:
        built = results.forbidden(gate, operations[0], "cited", "/action/verb")
        assert built["verdict"] == expect["verdict"] and [v["code"] for v in built["violations"]] == expect["violation_codes"]
    elif not operations and given.get("on_violation") is not None:
        built = results.ownership_violation(gate, "ksre:ownership-invariant/R3", given["on_violation"], given.get("redirect_target"))
        assert built["verdict"] == expect["verdict"] and [v["code"] for v in built["violations"]] == expect["violation_codes"]
