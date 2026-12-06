"""Section 5.2: every row of the evaluator mapping table, with synthetic evaluator results."""

from __future__ import annotations

import pytest

from ksre.actions import ActionTarget, OwnershipClearance

from fixture_support import assert_envelope_sane, categories, rule_names
from support_verifier import BROKER, ISR, RESTART, action_result, args_for, verifier_with, with_gate

REQUIRED = [BROKER, ISR]


def run(result, gate="tool-execution", args=None):
    env = verifier_with(evaluate=lambda *a, **k: result).evaluate("check_action", with_gate(args or args_for("KSV1-CA-001"), gate))
    assert_envelope_sane(env, "check_action")
    return env


def codes(env):
    return rule_names(env)


def te_or_pr(gate):
    """Missing-precondition verdict (ontology violation-category R4): block on tool-execution, repair on proposal."""
    return "block" if gate == "tool-execution" else "repair"


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_ready_for_execution(gate):
    env = run(action_result("ready_for_execution", evidence_present=REQUIRED), gate)
    result, details = env["result"], env["details"]
    assert result["verdict"] == "pass" and result["violations"] == [] and result["gate_context"] == gate
    assert result["claim_status"] == "observed" and result["quarantined"] is False
    assert details["requires_human_approval"] is False
    assert details["action_id"] == RESTART and details["required_collectors"] == REQUIRED
    assert details["missing_collectors"] == [] and details["stale_collectors"] == []
    assert details["action_preconditions"] and all(isinstance(t, str) for t in details["action_preconditions"])


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_requires_approval_fails_closed_as_a_missing_precondition_and_never_escalates(gate):
    env = run(action_result("requires_approval", evidence_present=REQUIRED), gate)
    result = env["result"]
    assert result["verdict"] == te_or_pr(gate) != "escalate"
    assert categories(env) == ["missing-precondition"] and codes(env) == ["human-approval-required"]
    assert result["violations"][0]["rule"] == "verifier:rule/human-approval-required"
    assert result["claim_status"] == "unverified" and result["quarantined"] is False
    assert env["details"]["requires_human_approval"] is True


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_blocked_precondition(gate):
    env = run(action_result("blocked_precondition", evidence_present=REQUIRED, failed_preconditions=["a", "b"],
                            unverified_checks=["c"]), gate)
    result = env["result"]
    assert result["verdict"] == te_or_pr(gate) and codes(env) == ["precondition-failed"]
    assert categories(env) == ["missing-precondition"]
    assert result["claim_status"] == "unverified" and result["quarantined"] is False
    assert "subject" not in result["violations"][0]
    assert (env["details"]["failed_precondition_count"], env["details"]["unverified_precondition_count"]) == (2, 1)


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_blocked_by_ownership(gate):
    env = run(action_result("blocked_by_ownership", failed_preconditions=["x"]), gate)
    result = env["result"]
    assert result["verdict"] == "block" and categories(env) == ["ownership-violation"]
    assert all("redirect_target" not in v for v in result["violations"]) and result["claim_status"] == "observed"
    assert result["violations"][0]["rule"] == RESTART


CASES_UNMET = [
    # (evidence_present, stale, missing_preconditions, expected codes, missing, stale)
    ([], [], 2, ["missing-evidence"], REQUIRED, []),
    ([BROKER], [], 1, ["missing-evidence"], [ISR], []),
    ([], [BROKER, ISR], 2, ["stale-evidence"], [], [BROKER, ISR]),
    ([BROKER], [ISR], 1, ["stale-evidence"], [], [ISR]),
    ([], [BROKER], 2, ["missing-evidence", "stale-evidence"], [ISR], [BROKER]),
    ([], [], 3, ["missing-evidence", "missing-precondition"], REQUIRED, []),
    ([], [BROKER], 3, ["missing-evidence", "stale-evidence", "missing-precondition"], [ISR], [BROKER]),
    (REQUIRED, [], 1, ["missing-precondition"], [], []),
    (REQUIRED, [], 0, ["missing-precondition"], [], []),
]


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
@pytest.mark.parametrize("present,stale,n_missing,expected,missing,stale_out", CASES_UNMET)
def test_preconditions_unmet(gate, present, stale, n_missing, expected, missing, stale_out):
    result = action_result("preconditions_unmet", evidence_present=present, stale_collectors=stale,
                           missing_preconditions=["p"] * n_missing)
    env = run(result, gate)
    assert env["result"]["verdict"] == te_or_pr(gate) and codes(env) == expected
    assert categories(env) == ["missing-precondition"] * len(expected)
    assert env["result"]["claim_status"] == "unverified"
    assert env["result"]["quarantined"] is False
    assert (env["details"]["missing_collectors"], env["details"]["stale_collectors"]) == (missing, stale_out)
    assert len(set(codes(env))) == len(codes(env))  # one violation per distinct rule


def test_stale_collectors_are_intersected_with_the_catalogue():
    result = action_result("preconditions_unmet", stale_collectors=["ksre:collector/not-in-the-catalogue", ISR],
                           missing_preconditions=["p", "q"])
    env = run(result)
    assert env["details"]["stale_collectors"] == [ISR]
    assert env["details"]["missing_collectors"] == [BROKER]


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_pending_gateway_verification(gate):
    env = run(action_result("pending_gateway_verification", evidence_present=REQUIRED, unverified_checks=["u1", "u2"]), gate)
    assert env["result"]["verdict"] == te_or_pr(gate) and codes(env) == ["missing-precondition"]
    assert env["result"]["claim_status"] == "unverified" and env["result"]["quarantined"] is False
    assert env["details"]["unverified_precondition_count"] == 2


@pytest.mark.parametrize("status", ["approval_mismatch", "approval_expired", "pending_verification", "mystery", "", None, 3])
@pytest.mark.parametrize("gate,verdict,quarantine", [("tool-execution", "block", False), ("proposal", "repair", True)])
def test_every_other_status_is_an_evaluation_error(status, gate, verdict, quarantine):
    env = run(action_result(status), gate)
    assert (env["result"]["verdict"], env["result"]["quarantined"]) == (verdict, quarantine)
    assert codes(env) == ["evaluation-error"] and env["result"]["claim_status"] == "unverified"
    assert env["result"]["failure_mode"] == "malformed-reply" and categories(env) == ["verifier-failure"]


def test_the_evaluator_receives_a_clearance_all_facts_and_the_plan_revision():
    seen = {}

    def evaluator(actions_doc, action_id, facts, now, **kw):
        seen.update(doc=actions_doc, action_id=action_id, facts=facts, now=now, **kw)
        return action_result("ready_for_execution", evidence_present=REQUIRED)

    args = args_for("KSV1-CA-001")
    verifier_with(evaluate=evaluator).evaluate("check_action", args)
    clearance = seen["ownership"]
    assert isinstance(clearance, OwnershipClearance)
    assert (clearance.verdict, clearance.verified_by_gateway, clearance.plan_revision) == ("cleared", True, "verifier-v1")
    assert clearance.action_id == RESTART and seen["action_id"] == RESTART
    assert seen["plan_revision"] == "verifier-v1"
    assert isinstance(seen["target"], ActionTarget) and seen["target"].kafka_cluster == "example-cluster"
    assert len(seen["facts"]) == len(args["evidence"]) == 4
    assert {f["max_age_seconds"] for f in seen["facts"]} == {300, 3600} or all(
        f["max_age_seconds"] <= 3600 for f in seen["facts"])
    assert "approval" not in seen and seen["now"].tzinfo is not None


def test_ceiling_is_applied_before_facts_reach_the_evaluator():
    seen = {}

    def evaluator(actions_doc, action_id, facts, now, **kw):
        seen["facts"] = facts
        return action_result("ready_for_execution", evidence_present=REQUIRED)

    args = args_for("KSV1-CA-017")  # max_age_seconds 600 on telemetry facts
    verifier_with(evaluate=evaluator).evaluate("check_action", args)
    by_collector = {f["evidence_ref"]["collector_id"]: f["max_age_seconds"] for f in seen["facts"]}
    assert by_collector[BROKER] == 300 and by_collector[ISR] == 300
    assert by_collector["ksre:collector/inspect-resource-ownership"] == 3600
    assert args["evidence"][2]["max_age_seconds"] == 600
