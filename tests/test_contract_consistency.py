"""The written contract, the schemas, the fixtures and the code say the same thing about ontology 0.4.0.

``docs/contract-v1.md`` and the READMEs are prose; nothing else stops them from drifting away from the pin, the
schemas and the outcome mapping. These tests read the documents and compare them with the code.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from ksre import verdicts

from fixture_support import assert_envelope_sane, load_suite
from ksre_verifier import __version__, preconditions_stage, results, workload_ownership
from ksre_verifier.ontology import get_ontology
from ksre_verifier.pin import MINIMUM_ONTOLOGY_RELEASE, load_pin
from ksre_verifier.schemas import load_schema
from ksre_verifier.tools import DESCRIPTIONS
from support_verifier import OWN, RESTART, action_result, args_for, pvc_result, resolved_ok, verifier_with, with_gate

ROOT = Path(__file__).resolve().parent.parent
CONTRACT = (ROOT / "docs" / "contract-v1.md").read_text(encoding="utf-8")
README = (ROOT / "README.md").read_text(encoding="utf-8")
FIXTURES_README = (ROOT / "fixtures" / "README.md").read_text(encoding="utf-8")
PIN = load_pin()
CATEGORY = "ksre:violation-category/"
PREVIOUS = {
    "version": "0.3.0",
    "git_commit": "a0c74966ec2e931f410a045b2c2f9f63d95a94c8",
    "bundle_digest": "sha256:5fb38c3104aa19e13382ae2af10bc25f3cc06dfbc8562e3ac277d0a18829242a",
}


def section(title: str) -> str:
    """The text of one ``###``/``##`` section of the contract, up to the next heading of the same or a higher level."""
    match = re.search(rf"^(#+) {re.escape(title)}\n", CONTRACT, re.M)
    assert match, title
    level = len(match.group(1))
    rest = CONTRACT[match.end():]
    end = re.search(rf"^#{{1,{level}}} ", rest, re.M)
    return rest[: end.start()] if end else rest


# --- the pin --------------------------------------------------------------------------------------------------------


def test_the_pin_is_the_one_the_documents_state():
    assert PIN["version"] == MINIMUM_ONTOLOGY_RELEASE == verdicts.contract_version() == "0.4.0"
    assert (PIN["pin_status"], PIN["release_tag"]) == ("unreleased-commit", None)
    for text in (CONTRACT, README):
        assert PIN["git_commit"] in text and PIN["bundle_digest"] in text
        assert '`pin_status: "unreleased-commit"`' in text and "`release_tag: null`" in text
    assert PIN["bundle_digest"] in FIXTURES_README
    assert f'`MINIMUM_ONTOLOGY_RELEASE = "{MINIMUM_ONTOLOGY_RELEASE}"`' in section("9. Ontology pin")
    assert "is a 0.4.x version" in section("9. Ontology pin")


@pytest.mark.parametrize("name,text", [("contract", CONTRACT), ("readme", README), ("fixtures-readme", FIXTURES_README)])
def test_no_document_still_states_the_previous_pin(name, text):
    for value in PREVIOUS.values():
        assert value not in text, (name, value)
    assert "v0.3.0" not in text and "0.3.x" not in text


def test_the_fixture_suite_is_baselined_against_the_pin_and_counted_in_the_documents():
    suite = load_suite()
    assert (suite["ontology_version"], suite["bundle_digest"]) == (PIN["version"], PIN["bundle_digest"])
    count = len(suite["cases"])
    assert f"holds {count} executable cases" in README
    assert f"The shared suite has {count} cases" in FIXTURES_README


def test_the_package_version_is_the_0_2_0_line_and_is_the_one_in_the_readme():
    assert __version__ == "0.2.0"
    assert '"version": "0.2.0"' in README


# --- violation categories and rules ---------------------------------------------------------------------------------


def test_the_0_4_0_categories_are_the_ontology_constants_and_are_documented():
    assert results.PRECONDITION_FAILED == verdicts.PRECONDITION_FAILED_CATEGORY == CATEGORY + "precondition-failed"
    assert results.APPROVAL_REQUIRED == verdicts.APPROVAL_REQUIRED_CATEGORY == CATEGORY + "approval-required"
    for category in (results.PRECONDITION_FAILED, results.APPROVAL_REQUIRED):
        assert f"`{category}`" in section("5.2 Preconditions stage (check_action)")
    table = section("Outcome table")
    assert "| precondition-failed | `precondition-failed` | observed |" in table
    assert "| escalate / escalate | approval-required | `human-approval-required` | observed |" in table


ACTION_RULES = (
    "precondition-failed", "human-approval-required", "missing-precondition", "missing-evidence", "stale-evidence",
    "ownership-unresolved", "unregistered-resource", "unknown-action", "malformed-payload", "evaluation-error",
)


def test_every_rule_of_the_action_and_ownership_outcomes_is_named_in_the_contract():
    for name in ACTION_RULES:
        assert name in results.RULE_NAMES and f"`{name}`" in CONTRACT, name
    assert "evaluated from the supplied evidence" in results.MESSAGES["precondition-failed"]
    assert "requires human approval" in results.MESSAGES["human-approval-required"]


def test_every_evaluator_status_the_stage_understands_is_in_the_status_table():
    table = section("5.2 Preconditions stage (check_action)")
    for status in preconditions_stage._KNOWN_STATUSES:
        assert f"`{status}`" in table, status
    assert set(preconditions_stage._APPROVAL_STATUSES) < set(preconditions_stage._HOLDING_STATUSES)


def test_the_documents_no_longer_say_check_action_never_escalates():
    for text in (CONTRACT, README):
        assert not re.search(r"`check_action`[^.\n]{0,80}never emits? `escalate`", text)
        assert not re.search(r"`check_action`,\s+`plan_diagnostics`[^.]{0,80}never emit `escalate`", text)
    assert "never returns escalate" not in DESCRIPTIONS["check_action"] and "escalate" in DESCRIPTIONS["check_action"]
    assert "`approval-required`" in README


# --- what the documents promise, run -------------------------------------------------------------------------------


@pytest.mark.parametrize("gate,verdict", [("tool-execution", "block"), ("proposal", "repair")])
def test_the_three_documented_precondition_outcomes(gate, verdict):
    """Contracts 2 and 3 in one place: the exact category, claim status and verdict the documents state."""
    def run(case_id, result):
        env = verifier_with(resolve=lambda *a, **k: resolved_ok(), evaluate=lambda *a, **k: result).evaluate(
            "check_action", with_gate(args_for(case_id), gate))
        assert_envelope_sane(env, "check_action")
        answer = env["result"]
        return (answer["verdict"], [v["code"] for v in answer["violations"]], answer["claim_status"],
                env["details"]["requires_human_approval"])

    required = list(get_ontology().actions[RESTART].required_collectors)
    assert OWN in required
    failed = action_result("blocked_precondition", evidence_present=required, failed_preconditions=["f"],
                           failure_basis="observed-evidence")
    assert run("KSV1-CA-001", failed) == (verdict, [CATEGORY + "precondition-failed"], "observed", False)
    missing = action_result("preconditions_unmet", evidence_present=required, missing_preconditions=["m"])
    assert run("KSV1-CA-001", missing) == (verdict, [CATEGORY + "missing-precondition"], "unverified", False)
    mixed = action_result("blocked_precondition", evidence_present=required, failed_preconditions=["f"],
                          unverified_checks=["u"], failure_basis="observed-evidence")
    assert run("KSV1-CA-001", mixed) == (
        verdict, [CATEGORY + "missing-precondition", CATEGORY + "precondition-failed"], "unverified", False)
    approval = pvc_result("requires_approval", verified_preconditions=["p"])
    assert run("KSV1-CA-030", approval) == ("escalate", [CATEGORY + "approval-required"], "observed", True)
    unclean = pvc_result("requires_approval", unverified_checks=["u"])
    assert run("KSV1-CA-030", unclean) == (verdict, [CATEGORY + "missing-precondition"], "unverified", False)


# --- schemas ---------------------------------------------------------------------------------------------------------


def test_the_documented_request_members_are_the_schema_members():
    schema = load_schema("check_action", "input")
    fact = schema["$defs"]["fact"]["properties"]
    documented = re.search(r"KUBERNETES-NAME = a DNS-1123 subdomain of at most 253 characters\n\(`([^`]+)`\)", CONTRACT)
    assert documented, "the contract states the form of a Kafka cluster identity"
    for member in (fact["kafka_cluster"], fact["target"]["properties"]["kafka_cluster"],
                   fact["ownership_observation"]["properties"]["kafka_cluster"]):
        assert member["type"] == "string" and member["maxLength"] == 253
        assert member["pattern"] == documented.group(1) + "(?!\\n)"
    verbs = schema["properties"]["action"]["properties"]["verb"]["enum"]
    stated = re.search(r"`verb` \(closed enum: ([^)]+)\)", section("2.1 check_action"))
    assert stated and re.findall(r"`([a-z]+)`", stated.group(1)) == verbs
    assert {"scale", "set", "rollout", "update", "deletecollection"} <= set(verbs)


@pytest.mark.parametrize("tool", ["check_command", "check_manifest"])
def test_the_documented_ownership_observation_is_the_schema_member(tool):
    member = load_schema(tool, "input")["properties"]["context"]["properties"]["ownership_observation"]
    assert member["additionalProperties"] is False
    assert tuple(member["properties"]) == workload_ownership.OBSERVATION_KEYS
    text = section("5.1.1 Workload ownership in check_command and check_manifest")
    for key in workload_ownership.OBSERVATION_KEYS:
        assert f"`{key}`" in text and member["properties"][key]["maxLength"] == 253
    for names in workload_ownership.WORKLOAD_SPELLINGS.values():
        assert all(f"`{name}`" in text for name in names)
    for verb in workload_ownership.KUBECTL_MUTATIONS:
        assert f"`{verb}`" in text, verb


def test_the_documented_workload_model_is_the_pinned_model():
    ont = get_ontology()
    text = section("5.1 Ownership stage (check_action)")
    for resource_id in workload_ownership.WORKLOAD_SPELLINGS:
        resource = ont.resources[resource_id]
        assert f"`{resource_id}`" in text and resource.kind in text
    document = ont.document("ownership")
    by_id = {i["id"]: i for i in document["invariants"]}
    for invariant in ("ksre:ownership-invariant/R4", "ksre:ownership-invariant/R5"):
        assert by_id[invariant]["on_violation"] == "deny_and_redirect_to_cr"
    assert "`deny_and_redirect_to_cr`" in text and "`missing_reconciler_evidence`" in text


def test_the_output_schemas_do_not_close_the_violation_categories():
    """A violation category is an ontology id checked by ``ksre.verdicts.check_payload``. The output schemas hold a
    pattern for it, not a list of names, so the two new categories need no schema change."""
    seen = 0
    for path in sorted((ROOT / "src" / "ksre_verifier" / "schemas").glob("*.output.json")):
        text = path.read_text(encoding="utf-8")
        for name in ("missing-precondition", "precondition-failed", "approval-required", "ownership-violation"):
            assert CATEGORY + name not in text, (path.name, name)
        for pattern in set(re.findall(r'"pattern": "([^"]*violation-category[^"]*)"', text)):
            compiled = re.compile(json.loads(f'"{pattern}"'))
            assert compiled.match(results.PRECONDITION_FAILED) and compiled.match(results.APPROVAL_REQUIRED)
            seen += 1
    assert seen >= 3
    assert json.loads((ROOT / "src" / "ksre_verifier" / "ontology_pin.json").read_text(encoding="utf-8")) == PIN
