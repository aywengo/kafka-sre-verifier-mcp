"""Parity of ``check_action`` with the ontology's action verdicts (contract section 5.2).

The pinned ontology ships conformance cases of kind ``action`` (``ksre/conformance/parity.yaml``): an action, the
evidence, and the verdict, violation codes and claim status every verifier must return. Each case is evaluated
with the ontology's own evaluator, and the result is given to this service in two ways:

* ``results.action_outcome``, the one function that turns an evaluator result into a payload;
* the whole ``check_action`` pipeline, with the evaluator result injected and the ownership stage cleared.

Both must answer what ``ksre.actions.action_verdict`` and the case's ``expect`` block say.
"""

from __future__ import annotations

from collections import Counter

import pytest
from ksre import actions, parity, verdicts

from fixture_support import assert_envelope_sane, pinned_digest
from ksre_verifier import results
from support_verifier import args_for, resolved_ok, verifier_with, with_gate

CATEGORY = "ksre:violation-category/"
PRECONDITION_FAILED = CATEGORY + "precondition-failed"
APPROVAL_REQUIRED = CATEGORY + "approval-required"
MISSING_PRECONDITION = CATEGORY + "missing-precondition"
OWNERSHIP_VIOLATION = CATEGORY + "ownership-violation"

#: A well-formed request of the shared fixture suite for every action of the parity file the pinned model knows.
REQUEST_FOR = {
    "ksre:action/restart-broker": "KSV1-CA-001",
    "ksre:action/delete-broker-pvc": "KSV1-CA-030",
    "ksre:action/patch-gitops-managed-cr": "KSV1-CA-011",
    "ksre:action/overwrite-ca-secret": "KSV1-CA-020",
}
CASES = [c for c in parity.load_cases() if c["kind"] == "action"]
KNOWN = [c for c in CASES if c["input"]["action"] in REQUEST_FOR]
IDS = lambda cases: [c["id"].removeprefix("ksre:parity/") for c in cases]  # noqa: E731


def evaluate(case):
    given = case["input"]
    return actions.evaluate_action_preconditions(
        None, given["action"], given["facts"], given["now"], target=given.get("target"),
        approval=given.get("approval"), ownership=given.get("ownership"), plan_revision=given.get("plan_revision"),
    )


def code_set(payload):
    return sorted({v["code"] for v in payload["violations"]})


def test_the_parity_file_covers_every_outcome_of_the_0_4_0_contract():
    assert len(CASES) >= 100 and len(KNOWN) >= 96
    seen = Counter()
    for case in CASES:
        expect = case["expect"]
        seen[(expect["verdict"], tuple(expect["violation_codes"]), expect.get("claim_status"))] += 1
    for gate_verdict in ("block", "repair"):
        assert seen[(gate_verdict, (PRECONDITION_FAILED,), "observed")] >= 1
        assert seen[(gate_verdict, (MISSING_PRECONDITION,), "unverified")] >= 1
        assert seen[(gate_verdict, (MISSING_PRECONDITION, PRECONDITION_FAILED), "unverified")] >= 1
    assert seen[("escalate", (APPROVAL_REQUIRED,), "observed")] >= 2
    assert seen[("pass", (), "observed")] >= 2
    assert {c["gate_context"] for c in CASES} == {"tool-execution", "proposal"}


@pytest.mark.parametrize("case", CASES, ids=IDS(CASES))
def test_the_ontology_runner_agrees_with_its_own_expectation(case):
    """The installed ontology answers its own cases: the baseline the two tests below compare against."""
    assert parity.check_case(case) == []


@pytest.mark.parametrize("case", CASES, ids=IDS(CASES))
def test_action_outcome_is_the_ontology_action_verdict(case):
    gate, evaluation = case["gate_context"], evaluate(case)
    reference = actions.action_verdict(evaluation, gate, bundle_digest=pinned_digest())
    payload = results.action_outcome(gate, evaluation, [], case["input"]["action"])
    if reference["verdict"] == "pass":
        assert payload is None and case["expect"]["verdict"] == "pass"
        return
    assert payload is not None
    assert verdicts.check_payload(payload, expected_digest=pinned_digest()).ok
    assert verdicts.resolve_reply(payload, gate, expected_digest=pinned_digest()) == payload
    assert payload["verdict"] == payload["deterministic_verdict"] == reference["verdict"] == case["expect"]["verdict"]
    assert code_set(payload) == code_set(reference) == case["expect"]["violation_codes"]
    assert payload["gate_context"] == gate and payload["quarantined"] is False
    assert payload["contract_version"] == reference["contract_version"] == "0.4.0"
    if code_set(reference) == [OWNERSHIP_VIOLATION]:
        # The ontology states no claim status for an action stopped by an ownership invariant; this service
        # reports what the supplied evidence showed.
        assert "claim_status" not in reference and payload["claim_status"] == "observed"
    else:
        assert payload["claim_status"] == reference["claim_status"] == case["expect"]["claim_status"]
    for violation in payload["violations"]:
        assert violation["code"] == violation["category"] and violation["rule"] and violation["message"]
    rules = {v["code"]: v["rule"] for v in payload["violations"]}
    assert rules.get(PRECONDITION_FAILED, "verifier:rule/precondition-failed") == "verifier:rule/precondition-failed"
    assert rules.get(APPROVAL_REQUIRED, "verifier:rule/human-approval-required") == "verifier:rule/human-approval-required"
    assert rules.get(MISSING_PRECONDITION, "verifier:rule/missing-precondition") == "verifier:rule/missing-precondition"


@pytest.mark.parametrize("case", KNOWN, ids=IDS(KNOWN))
def test_check_action_answers_an_evaluator_result_as_the_ontology_does(case):
    """The whole pipeline, with the case's evaluator result injected, returns the case's expectation."""
    gate, evaluation, expect = case["gate_context"], evaluate(case), case["expect"]
    verifier = verifier_with(resolve=lambda *a, **k: resolved_ok(), evaluate=lambda *a, **k: evaluation)
    env = verifier.evaluate("check_action", with_gate(args_for(REQUEST_FOR[case["input"]["action"]]), gate))
    assert_envelope_sane(env, "check_action")
    result = env["result"]
    assert result["verdict"] == result["deterministic_verdict"] == expect["verdict"]
    assert code_set(result) == expect["violation_codes"]
    assert result["claim_status"] == expect.get("claim_status", "observed")
    assert result["gate_context"] == gate and "failure_mode" not in result
    escalated = expect["verdict"] == "escalate"
    assert env["details"]["requires_human_approval"] is escalated
    assert (expect["violation_codes"] == [APPROVAL_REQUIRED]) is escalated
    if escalated:
        assert (env["details"]["failed_precondition_count"], env["details"]["unverified_precondition_count"]) == (0, 0)
        assert env["details"]["missing_collectors"] == [] and env["details"]["stale_collectors"] == []


# --- the mapping table of the ontology's own tests (tests/test_action_verdict.py, ROWS) ------------------------------

OBSERVED_BASIS = "observed-evidence"
#: (status, failure_basis, unverified checks, short codes, tool-execution verdict, proposal verdict, claim status).
#: The claim status of an ownership violation is not stated by the ontology (``None`` there); this service says ``observed``.
ROWS = [
    ("ready_for_execution", "", [], [], "pass", "pass", "observed"),
    ("requires_approval", "", [], ["approval-required"], "escalate", "escalate", "observed"),
    ("approval_mismatch", "", [], ["approval-required"], "escalate", "escalate", "observed"),
    ("approval_expired", "", [], ["approval-required"], "escalate", "escalate", "observed"),
    ("blocked_precondition", OBSERVED_BASIS, [], ["precondition-failed"], "block", "repair", "observed"),
    ("blocked_precondition", OBSERVED_BASIS, ["u"], ["missing-precondition", "precondition-failed"], "block", "repair", "unverified"),
    ("blocked_precondition", "target-shape", [], ["missing-precondition"], "block", "repair", "unverified"),
    ("blocked_precondition", "ownership-invariant", [], ["ownership-violation"], "block", "block", None),
    ("blocked_precondition", "", [], ["missing-precondition"], "block", "repair", "unverified"),
    ("blocked_precondition", "something-else", [], ["missing-precondition"], "block", "repair", "unverified"),
    ("blocked_by_ownership", "", [], ["ownership-violation"], "block", "block", None),
    ("preconditions_unmet", "", [], ["missing-precondition"], "block", "repair", "unverified"),
    ("pending_gateway_verification", "", [], ["missing-precondition"], "block", "repair", "unverified"),
    ("pending_verification", "", [], ["missing-precondition"], "block", "repair", "unverified"),
    ("some-future-status", "", [], ["missing-precondition"], "block", "repair", "unverified"),
    ("", "", [], ["missing-precondition"], "block", "repair", "unverified"),
]
#: Statuses this service does not understand. The ontology answers them as a missing precondition; this service
#: fails closed as an evaluation error (never a pass, never an escalate), which is at least as strict.
UNKNOWN_STATUSES = ("pending_verification", "some-future-status", "")
PVC = "ksre:action/delete-broker-pvc"


def synthetic(status, basis, unverified):
    from support_verifier import pvc_result

    failed = ["A precondition did not hold"] if basis == OBSERVED_BASIS else []
    return pvc_result(status, failure_basis=basis, unverified_checks=list(unverified), failed_preconditions=failed)


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
@pytest.mark.parametrize("row", ROWS, ids=[f"{r[0] or 'empty'}-{r[1] or 'nobasis'}-{len(r[2])}" for r in ROWS])
def test_every_row_of_the_ontology_mapping(row, gate):
    status, basis, unverified, short, on_execution, on_proposal, claim = row
    evaluation = synthetic(status, basis, unverified)
    want_verdict = on_execution if gate == "tool-execution" else on_proposal
    want_codes = [CATEGORY + c for c in short]
    # The row is the ontology's: the installed helper says the same.
    reference = actions.action_verdict(evaluation, gate, bundle_digest=pinned_digest())
    assert (reference["verdict"], [v["code"] for v in reference["violations"]], reference.get("claim_status")) == (
        want_verdict, want_codes, claim)
    payload = results.action_outcome(gate, evaluation, [], PVC)
    if want_verdict == "pass":
        assert payload is None
    else:
        assert (payload["verdict"], [v["code"] for v in payload["violations"]], payload["claim_status"]) == (
            want_verdict, want_codes, claim or "observed")
    env = verifier_with(resolve=lambda *a, **k: resolved_ok(), evaluate=lambda *a, **k: evaluation).evaluate(
        "check_action", with_gate(args_for(REQUEST_FOR[PVC]), gate))
    assert_envelope_sane(env, "check_action")
    result = env["result"]
    if status in UNKNOWN_STATUSES:
        assert result["verdict"] == ("block" if gate == "tool-execution" else "repair")
        assert result["failure_mode"] == "malformed-reply" and result["claim_status"] == "unverified"
        assert [v["rule"] for v in result["violations"]] == ["verifier:rule/evaluation-error"]
        return
    assert (result["verdict"], [v["code"] for v in result["violations"]], result["claim_status"]) == (
        want_verdict, want_codes, claim or "observed")
    assert env["details"]["requires_human_approval"] is (want_verdict == "escalate")


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
@pytest.mark.parametrize("status", ["requires_approval", "approval_mismatch", "approval_expired", "ready_for_execution"])
@pytest.mark.parametrize("field", ["failed_preconditions", "missing_preconditions", "unverified_checks"])
def test_pass_and_approval_required_need_empty_failed_missing_and_unverified_lists(status, field, gate):
    """The ontology's rule of the same name: a status alone is never a pass or an approval."""
    from support_verifier import pvc_result

    evaluation = pvc_result(status, **{field: ["x"]})
    reference = actions.action_verdict(evaluation, gate, bundle_digest=pinned_digest())
    assert reference["verdict"] not in ("pass", "escalate")
    env = verifier_with(resolve=lambda *a, **k: resolved_ok(), evaluate=lambda *a, **k: evaluation).evaluate(
        "check_action", with_gate(args_for(REQUEST_FOR[PVC]), gate))
    assert_envelope_sane(env, "check_action")
    assert env["result"]["verdict"] == ("block" if gate == "tool-execution" else "repair")
    assert env["result"]["claim_status"] == "unverified" and env["details"]["requires_human_approval"] is False


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_an_action_the_pinned_model_does_not_know_never_reaches_the_evaluator(gate):
    """The parity file's unknown action is a missing precondition in the ontology and here (rule ``unknown-action``)."""
    unknown = [c for c in CASES if c["input"]["action"] not in REQUEST_FOR and c["gate_context"] == gate]
    assert unknown and all(c["expect"]["violation_codes"] == [MISSING_PRECONDITION] for c in unknown)
    called = []
    args = with_gate(args_for("KSV1-CA-001"), gate)
    args["action"] = {"id": unknown[0]["input"]["action"]}
    env = verifier_with(evaluate=lambda *a, **k: called.append(1)).evaluate("check_action", args)
    assert_envelope_sane(env, "check_action")
    assert not called and env["result"]["verdict"] == unknown[0]["expect"]["verdict"]
    assert code_set(env["result"]) == [MISSING_PRECONDITION] and env["result"]["claim_status"] == "unverified"
    assert [v["rule"] for v in env["result"]["violations"]] == ["verifier:rule/unknown-action"]
