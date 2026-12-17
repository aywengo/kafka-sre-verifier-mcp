"""Section 5.2: every row of the evaluator mapping table, with synthetic evaluator results."""

from __future__ import annotations

import pytest

from ksre.actions import ActionTarget, OwnershipClearance

from fixture_support import assert_envelope_sane, categories, rule_names
from support_verifier import (
    BROKER, ISR, OWN, PVC, RESTART, action_result, args_for, pvc_result, resolved_ok, verifier_with, with_gate,
)

REQUIRED = [BROKER, ISR, OWN]
OBSERVED = "observed-evidence"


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


def pvc_args():
    """A well-formed ``delete-broker-pvc`` request (an action whose model requires human approval)."""
    args = args_for("KSV1-CA-030")
    assert args["action"]["id"] == PVC
    return args


def run_pvc(result, gate="tool-execution"):
    """delete-broker-pvc with the ownership stage cleared by an injected resolver, so stage 12 is reached."""
    env = verifier_with(resolve=lambda *a, **k: resolved_ok(), evaluate=lambda *a, **k: result).evaluate(
        "check_action", with_gate(pvc_args(), gate))
    assert_envelope_sane(env, "check_action")
    return env


# --- contract 3: approval-required ---------------------------------------------------------------------------------


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_requires_approval_with_every_precondition_holding_is_approval_required_and_escalates(gate):
    env = run_pvc(pvc_result("requires_approval", verified_preconditions=["p"]), gate)
    result, details = env["result"], env["details"]
    assert result["verdict"] == result["deterministic_verdict"] == "escalate"
    assert categories(env) == ["approval-required"] and codes(env) == ["human-approval-required"]
    assert result["violations"][0]["code"] == "ksre:violation-category/approval-required"
    assert result["violations"][0]["rule"] == "verifier:rule/human-approval-required"
    assert result["claim_status"] == "observed" and result["quarantined"] is False
    assert details["requires_human_approval"] is True and env["grants_write_authority"] is False
    assert (details["failed_precondition_count"], details["unverified_precondition_count"]) == (0, 0)
    assert details["missing_collectors"] == [] and details["stale_collectors"] == []


NOT_CLEAN = [
    {"failed_preconditions": ["f"]},
    {"unverified_checks": ["u"]},
    {"missing_preconditions": ["m"]},
    {"evidence_present": []},
    {"stale_collectors": ["ksre:collector/inspect-storage-status"], "evidence_present": [ISR, BROKER]},
]


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
@pytest.mark.parametrize("dirty", NOT_CLEAN, ids=lambda d: "+".join(sorted(d)))
def test_requires_approval_is_never_approval_required_when_a_precondition_is_failed_missing_or_unverified(gate, dirty):
    """Contract 3: escalate only with 0 failed, 0 missing and 0 unverified preconditions; the status is not trusted alone."""
    env = run_pvc(pvc_result("requires_approval", **dirty), gate)
    result = env["result"]
    assert result["verdict"] == te_or_pr(gate) != "escalate"
    assert categories(env) == ["missing-precondition"] and codes(env) == ["missing-precondition"]
    assert result["claim_status"] == "unverified" and env["details"]["requires_human_approval"] is False


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_requires_approval_for_an_action_whose_model_needs_no_approval_does_not_escalate(gate):
    """restart-broker does not require approval in the pinned model: a stray status never yields an escalate."""
    env = run(action_result("requires_approval", evidence_present=REQUIRED, requires_human_approval=True), gate)
    assert env["result"]["verdict"] == te_or_pr(gate) and categories(env) == ["missing-precondition"]
    assert env["result"]["claim_status"] == "unverified" and env["details"]["requires_human_approval"] is False


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_an_approval_is_reported_only_for_the_canonical_form_of_the_evidence_too(gate):
    """Like a pass, an outstanding approval must also hold for the canonical evidence: the evaluator is asked again."""
    calls = []

    def evaluator(actions_doc, action_id, facts, now, **kw):
        calls.append(facts)
        return pvc_result("requires_approval") if len(calls) == 1 else pvc_result(
            "blocked_precondition", failed_preconditions=["f"], failure_basis=OBSERVED)

    args = pvc_args()
    args["evidence"][0]["target"]["kind"] = args["evidence"][0]["target"]["kind"].lower()  # not the registered spelling
    env = verifier_with(resolve=lambda *a, **k: resolved_ok(), evaluate=evaluator).evaluate(
        "check_action", with_gate(args, gate))
    assert_envelope_sane(env, "check_action")
    assert len(calls) == 2 and env["result"]["verdict"] == te_or_pr(gate)
    assert categories(env) == ["precondition-failed"] and env["details"]["requires_human_approval"] is False


# --- contract 2: precondition-failed and missing-precondition ------------------------------------------------------


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_an_observed_failed_precondition_is_precondition_failed_and_observed(gate):
    env = run(action_result("blocked_precondition", evidence_present=REQUIRED, failed_preconditions=["a", "b"],
                            failure_basis=OBSERVED), gate)
    result = env["result"]
    assert result["verdict"] == result["deterministic_verdict"] == te_or_pr(gate)
    assert categories(env) == ["precondition-failed"] and codes(env) == ["precondition-failed"]
    assert result["violations"][0]["code"] == "ksre:violation-category/precondition-failed"
    assert result["claim_status"] == "observed" and result["quarantined"] is False
    assert "subject" not in result["violations"][0]
    assert (env["details"]["failed_precondition_count"], env["details"]["unverified_precondition_count"]) == (2, 0)
    assert env["details"]["requires_human_approval"] is False


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_mixed_observed_and_unverified_checks_keep_both_reasons_and_the_aggregate_is_unverified(gate):
    """A failed (observed) check beside a check that could not be made: one violation each, claim_status unverified."""
    from ksre import actions, verdicts

    evaluation = action_result("blocked_precondition", evidence_present=REQUIRED, failed_preconditions=["a", "b"],
                               unverified_checks=["c"], failure_basis=OBSERVED)
    env = run(evaluation, gate)
    result = env["result"]
    assert result["verdict"] == te_or_pr(gate)
    assert categories(env) == ["missing-precondition", "precondition-failed"]
    assert codes(env) == ["missing-precondition", "precondition-failed"]
    assert result["claim_status"] == "unverified" and result["quarantined"] is False
    assert (env["details"]["failed_precondition_count"], env["details"]["unverified_precondition_count"]) == (2, 1)
    # The aggregate is the ontology's own: the same codes, verdict and claim status as ksre.actions.action_verdict.
    reference = actions.action_verdict(evaluation, gate, bundle_digest=result["bundle_digest"])
    assert [v["code"] for v in result["violations"]] == [v["code"] for v in reference["violations"]]
    assert (result["verdict"], result["claim_status"]) == (reference["verdict"], reference["claim_status"])
    assert reference["claim_status"] == verdicts.UNVERIFIED


@pytest.mark.parametrize("basis", ["", "target-shape", "mystery"])
@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_a_failed_precondition_without_an_observed_basis_is_a_missing_precondition(gate, basis):
    env = run(action_result("blocked_precondition", evidence_present=REQUIRED, failed_preconditions=["a"],
                            failure_basis=basis), gate)
    assert env["result"]["verdict"] == te_or_pr(gate) and categories(env) == ["missing-precondition"]
    assert codes(env) == ["missing-precondition"] and env["result"]["claim_status"] == "unverified"


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_a_precondition_failed_status_with_no_failed_precondition_listed_is_a_missing_precondition(gate):
    env = run(action_result("blocked_precondition", evidence_present=REQUIRED, failure_basis=OBSERVED), gate)
    assert categories(env) == ["missing-precondition"] and env["result"]["claim_status"] == "unverified"


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_a_failed_precondition_on_an_ownership_invariant_is_an_ownership_block(gate):
    env = run(action_result("blocked_precondition", evidence_present=REQUIRED, failed_preconditions=["x"],
                            failure_basis="ownership-invariant"), gate)
    result = env["result"]
    assert result["verdict"] == "block" and categories(env) == ["ownership-violation"]
    assert all("redirect_target" not in v for v in result["violations"]) and result["claim_status"] == "observed"
    assert result["violations"][0]["rule"] == RESTART


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_a_ready_status_is_not_trusted_alone(gate):
    """Ontology R8: a pass needs no failed, missing or unverified precondition in the result, whatever the status."""
    for dirty in ({"failed_preconditions": ["f"]}, {"unverified_checks": ["u"]}, {"missing_preconditions": ["m"]},
                  {"evidence_present": [BROKER, ISR]}):
        env = run(action_result("ready_for_execution", **{"evidence_present": REQUIRED, **dirty}), gate)
        assert env["result"]["verdict"] == te_or_pr(gate) and codes(env) == ["evaluation-error"]
        assert env["result"]["claim_status"] == "unverified"


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_blocked_by_ownership(gate):
    env = run(action_result("blocked_by_ownership", failed_preconditions=["x"]), gate)
    result = env["result"]
    assert result["verdict"] == "block" and categories(env) == ["ownership-violation"]
    assert all("redirect_target" not in v for v in result["violations"]) and result["claim_status"] == "observed"
    assert result["violations"][0]["rule"] == RESTART


CASES_UNMET = [
    # (evidence_present, stale, missing_preconditions, expected codes, missing, stale)
    ([], [], 3, ["missing-evidence"], REQUIRED, []),
    ([BROKER, OWN], [], 1, ["missing-evidence"], [ISR], []),
    ([], [BROKER, ISR, OWN], 3, ["stale-evidence"], [], [BROKER, ISR, OWN]),
    ([BROKER, OWN], [ISR], 1, ["stale-evidence"], [], [ISR]),
    ([OWN], [BROKER], 2, ["missing-evidence", "stale-evidence"], [ISR], [BROKER]),
    ([], [], 4, ["missing-evidence", "missing-precondition"], REQUIRED, []),
    ([OWN], [BROKER], 3, ["missing-evidence", "stale-evidence", "missing-precondition"], [ISR], [BROKER]),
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
    assert env["details"]["missing_collectors"] == [BROKER, OWN]


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_pending_gateway_verification(gate):
    env = run(action_result("pending_gateway_verification", evidence_present=REQUIRED, unverified_checks=["u1", "u2"]), gate)
    assert env["result"]["verdict"] == te_or_pr(gate) and codes(env) == ["missing-precondition"]
    assert env["result"]["claim_status"] == "unverified" and env["result"]["quarantined"] is False
    assert env["details"]["unverified_precondition_count"] == 2


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
@pytest.mark.parametrize("status", ["approval_mismatch", "approval_expired"])
def test_a_refused_approval_record_is_an_outstanding_approval_like_the_ontology_says(gate, status):
    """This service supplies no approval record; if the evaluator reports one refused, the answer is the ontology's."""
    env = run_pvc(pvc_result(status, verified_preconditions=["p"]), gate)
    assert env["result"]["verdict"] == "escalate" and categories(env) == ["approval-required"]
    assert env["result"]["claim_status"] == "observed" and env["details"]["requires_human_approval"] is True
    env = run_pvc(pvc_result(status, unverified_checks=["u"]), gate)
    assert env["result"]["verdict"] == te_or_pr(gate) and categories(env) == ["missing-precondition"]
    assert env["details"]["requires_human_approval"] is False


@pytest.mark.parametrize("status", ["pending_verification", "approved", "mystery", "", None, 3])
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


# --- a pass needs an explicitly validated ontology pass --------------------------------------------------------------


def _clean_ready():
    """An evaluator result that is clean by every count this service reads."""
    return action_result("ready_for_execution", evidence_present=REQUIRED, verified_preconditions=["p"])


def _fail_closed(mode):
    def reply(evaluation, gate, bundle_digest=None):
        from ksre import verdicts

        return verdicts.fail_closed(mode, gate, bundle_digest=bundle_digest)
    return reply


def _pass_for(**changes):
    """A pass payload of the ontology with one member changed (another gate, another digest, ...)."""
    def reply(evaluation, gate, bundle_digest=None):
        from ksre import verdicts

        payload = verdicts.operation_verdict(forbidden_operations=None, on_violation=None, redirect_target=None,
                                             gate_context=gate, bundle_digest=bundle_digest)
        payload["claim_status"] = "observed"
        other = "proposal" if gate == "tool-execution" else "tool-execution"
        for key, value in changes.items():
            if value is DROP:
                payload.pop(key, None)
            else:
                payload[key] = other if value is OTHER_GATE else value
        return payload
    return reply


def _raising(evaluation, gate, bundle_digest=None):
    raise RuntimeError("the ontology helper failed")


DROP, OTHER_GATE = object(), object()
UNUSABLE_VERDICTS = {
    "failure-mode-malformed-reply": _fail_closed("malformed-reply"),
    "failure-mode-timeout": _fail_closed("timeout"),
    "failure-mode-unknown-schema": _fail_closed("unknown-schema-or-version"),
    "none": lambda *a, **k: None,
    "a-string": lambda *a, **k: "pass",
    "a-list": lambda *a, **k: [],
    "empty-object": lambda *a, **k: {},
    "pass-for-the-other-gate": _pass_for(gate_context=OTHER_GATE),
    "pass-with-another-digest": _pass_for(bundle_digest="sha256:" + "0" * 64),
    "pass-without-a-digest": _pass_for(bundle_digest=DROP),
    "pass-with-another-contract-version": _pass_for(contract_version="0.3.0"),
    "pass-with-a-failure-mode": _pass_for(failure_mode="malformed-reply"),
    "pass-that-is-unverified": _pass_for(claim_status="unverified"),
    "pass-without-a-claim-status": _pass_for(claim_status=DROP),
    "pass-with-a-violation": _pass_for(violations=[{"code": "ksre:violation-category/missing-precondition"}]),
    "pass-over-a-block": _pass_for(deterministic_verdict="block"),
    "no-verdict": _pass_for(verdict=DROP),
    "an-unknown-verdict": _pass_for(verdict="approved", deterministic_verdict="approved"),
    "block-without-violations": _pass_for(verdict="block", deterministic_verdict="block"),
    "helper-raises": _raising,
}


@pytest.mark.parametrize("gate,verdict,quarantine", [("tool-execution", "block", False), ("proposal", "repair", True)])
@pytest.mark.parametrize("name", list(UNUSABLE_VERDICTS))
def test_a_failed_or_malformed_ontology_verdict_beside_a_clean_ready_result_is_an_evaluation_error(
        monkeypatch, name, gate, verdict, quarantine):
    """Clean evidence counts are not a pass: the ontology must say pass, validly, for this gate and the pinned digest."""
    from ksre import actions

    monkeypatch.setattr(actions, "action_verdict", UNUSABLE_VERDICTS[name])
    env = run(_clean_ready(), gate)
    result, details = env["result"], env["details"]
    assert (result["verdict"], result["quarantined"]) == (verdict, quarantine) and result["verdict"] != "pass"
    assert codes(env) == ["evaluation-error"] and categories(env) == ["verifier-failure"]
    assert result["failure_mode"] == "malformed-reply" and result["claim_status"] == "unverified"
    assert env["grants_write_authority"] is False and details.get("requires_human_approval") is not True


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_a_clean_ready_result_with_a_genuine_ontology_pass_passes(monkeypatch, gate):
    """The control: the real helper, asked once for the active gate and the pinned digest, says pass."""
    from ksre import actions

    from fixture_support import pinned_digest

    real, calls = actions.action_verdict, []

    def spy(evaluation, gate_context, bundle_digest=None):
        payload = real(evaluation, gate_context, bundle_digest=bundle_digest)
        calls.append((gate_context, bundle_digest, payload))
        return payload

    monkeypatch.setattr(actions, "action_verdict", spy)
    env = run(_clean_ready(), gate)
    result = env["result"]
    assert result["verdict"] == result["deterministic_verdict"] == "pass" and result["violations"] == []
    assert result["claim_status"] == "observed" and result["quarantined"] is False and "failure_mode" not in result
    assert result["gate_context"] == gate and result["bundle_digest"] == pinned_digest()
    assert [(c[0], c[1]) for c in calls] == [(gate, pinned_digest())]
    reply = calls[0][2]
    assert reply["verdict"] == "pass" and reply["gate_context"] == gate and reply["bundle_digest"] == pinned_digest()
    assert "failure_mode" not in reply and reply["violations"] == []
