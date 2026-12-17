"""Section 5.0/5.1: verb sets, ownership step B, and every row of the resolver mapping table."""

from __future__ import annotations

import pytest

from fixture_support import assert_envelope_sane, categories, rule_names
from support_verifier import (DRIFT, OWN, R1, R2, R3, args_for, prohibited, resolved_ok, unresolved,
                              verifier_with, with_gate)


def kafka_patch() -> dict:
    return args_for("KSV1-CA-010")  # verb patch on a Kafka CR


def run(resolver, args, gate="tool-execution"):
    env = verifier_with(resolve=resolver).evaluate("check_action", with_gate(args, gate))
    assert_envelope_sane(env, "check_action")
    return env


def redirects(env):
    return [v["redirect_target"] for v in env["result"]["violations"] if "redirect_target" in v]


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_deny_and_redirect_to_gitops(gate):
    """Ontology rule R10: deny_and_redirect_to_gitops is repair, with the redirect target, on both gates."""
    env = run(lambda *a: prohibited(), kafka_patch(), gate)
    result = env["result"]
    assert result["verdict"] == "repair" and result["gate_context"] == gate
    assert categories(env) == ["ownership-violation"]
    assert result["violations"][0]["rule"] == R3
    assert redirects(env) == ["ksre:resource/gitops-kafka-repo"]
    assert env["details"]["ownership"] == {
        "invariant": R3, "on_violation": "deny_and_redirect_to_gitops", "owner": "ksre:resource/gitops-kafka-repo",
        "ultimate_owner": "ksre:resource/gitops-kafka-repo", "mutation_path": "gitops_commit"}
    assert result["claim_status"] == "observed" and result["quarantined"] is False


def test_deny_and_redirect_to_cr_is_repair_with_its_redirect_per_the_ontology_helper():
    """The helper decides: the service never second-guesses rule R10 (R4 and R5 of ontology 0.4.0 use this word)."""
    result = prohibited(R1, "deny_and_redirect_to_cr", "ksre:resource/strimzi-kafka-cr", "ksre:resource/gitops-kafka-repo")
    env = run(lambda *a: result, kafka_patch(), "tool-execution")
    assert env["result"]["verdict"] == "repair" and redirects(env) == ["ksre:resource/strimzi-kafka-cr"]
    assert env["details"]["ownership"]["on_violation"] == "deny_and_redirect_to_cr"


def test_no_on_violation_with_a_redirect_is_repair_with_the_redirect_per_rule_r10():
    result = prohibited(R3, None, "ksre:resource/gitops-kafka-repo")
    result.prohibited_live_action["on_violation"] = None
    env = run(lambda *a: result, kafka_patch())
    assert env["result"]["verdict"] == "repair" and redirects(env) == ["ksre:resource/gitops-kafka-repo"]


def test_a_prohibited_resolution_that_the_helper_would_pass_is_refused():
    from ksre_verifier import results

    with pytest.raises(ValueError):
        results.ownership_violation("tool-execution", R3, None, None)


@pytest.mark.parametrize("on_violation", ["block_destructive", "something_else", ""])
@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_other_on_violation_blocks_on_both_gates(on_violation, gate):
    result = prohibited(R1, on_violation, "ksre:resource/strimzi-kafka-cr", "ksre:resource/gitops-kafka-repo")
    env = run(lambda *a: result, kafka_patch(), gate)
    assert env["result"]["verdict"] == "block" and redirects(env) == []  # no redirect_target in the verdict (R10)
    assert env["details"]["ownership"]["owner"] == "ksre:resource/strimzi-kafka-cr"  # still named in the details
    assert env["details"]["ownership"]["on_violation"] == ("block_destructive" if on_violation == "block_destructive" else None)
    assert env["result"]["violations"][0]["rule"] == R1


def test_resolved_and_not_prohibited_proceeds_to_the_next_stage():
    env = run(lambda *a: resolved_ok(), kafka_patch())
    assert rule_names(env) == ["unknown-action"]  # verb-only requests end at stage 11


@pytest.mark.parametrize("reason", ["no_evidence_for_target", "missing_gitops_evidence", "missing_gitops_application",
                                    "missing_parent_reference", "missing_parent_cr_evidence",
                                    "missing_reconciler_evidence"])
@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_missing_reasons(reason, gate):
    env = run(lambda *a: unresolved(reason, [OWN, DRIFT, "ksre:collector/not-in-the-catalogue", OWN]), kafka_patch(), gate)
    assert env["result"]["verdict"] == ("block" if gate == "tool-execution" else "repair")
    assert rule_names(env) == ["missing-evidence"] and categories(env) == ["missing-precondition"]
    assert env["result"]["claim_status"] == "unverified"
    assert env["result"]["quarantined"] is False
    assert env["details"]["missing_collectors"] == [OWN, DRIFT]
    assert env["details"]["stale_collectors"] == [] and env["details"]["ownership"] is None and redirects(env) == []


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_stale_reason(gate):
    env = run(lambda *a: unresolved("evidence_stale", [DRIFT, "ksre:collector/not-in-the-catalogue"]), kafka_patch(), gate)
    assert env["result"]["verdict"] == ("block" if gate == "tool-execution" else "repair")
    assert rule_names(env) == ["stale-evidence"]
    assert env["details"]["stale_collectors"] == [DRIFT] and env["details"]["missing_collectors"] == []
    assert env["result"]["quarantined"] is False and redirects(env) == []


@pytest.mark.parametrize("reason", ["conflicting_reconciliation", "unregistered_resource", "gitops_out_of_sync",
                                    "a_reason_nobody_has_heard_of", None])
@pytest.mark.parametrize("gate,verdict", [("tool-execution", "block"), ("proposal", "repair")])
def test_every_other_reason_is_ownership_unresolved(reason, gate, verdict):
    env = run(lambda *a: unresolved(reason), kafka_patch(), gate)
    assert (env["result"]["verdict"], env["result"]["quarantined"]) == (verdict, False)
    assert rule_names(env) == ["ownership-unresolved"]
    assert env["result"]["claim_status"] == "unverified" and redirects(env) == []


def test_unknown_resolver_status_is_an_evaluation_error():
    class Odd:
        status = "mystery"

    env = run(lambda *a: Odd(), kafka_patch())
    assert rule_names(env) == ["evaluation-error"]


@pytest.mark.parametrize("bad", [
    prohibited(redirect="ksre:resource/not-in-model"),
    prohibited(ultimate="https://example.com/anything"),
    prohibited(path="not-a-known-path"),
    prohibited(invariant="ksre:ownership-invariant/R99"),
])
def test_unvalidated_ontology_values_are_never_relayed(bad):
    env = run(lambda *a: bad, kafka_patch())
    assert rule_names(env) == ["evaluation-error"]
    assert env["details"]["ownership"] is None and redirects(env) == []


def test_prohibited_without_a_record_is_an_evaluation_error():
    from ksre.ownership import ResolutionResult

    env = run(lambda *a: ResolutionResult(status="resolved", blocked=True), kafka_patch())
    assert rule_names(env) == ["evaluation-error"]


def test_every_verb_of_the_set_is_checked_in_order_regardless_of_the_declared_verb():
    seen = []

    def resolver(doc, target, facts, now, collectors):
        seen.append(target.verb)
        return resolved_ok()

    args = args_for("KSV1-CA-011")  # patch-gitops-managed-cr on Kafka
    run(resolver, args)
    assert seen == ["patch", "edit", "apply", "replace"]
    seen.clear()
    args["action"]["verb"] = "edit"  # a milder declared verb changes nothing
    run(resolver, args)
    assert seen == ["patch", "edit", "apply", "replace"]


def test_verb_only_request_uses_the_callers_verb():
    seen = []
    run(lambda d, t, f, n, c: (seen.append(t.verb), resolved_ok())[1], kafka_patch())
    assert seen == ["patch"]


def test_most_severe_verb_wins():
    def resolver(doc, target, facts, now, collectors):
        return prohibited(R3, "block_destructive") if target.verb == "replace" else resolved_ok()

    env = run(resolver, args_for("KSV1-CA-011"))
    assert env["result"]["verdict"] == "block" and categories(env) == ["ownership-violation"]


def test_block_beats_repair_on_the_proposal_gate_and_ties_keep_the_first_verb():
    def resolver(doc, target, facts, now, collectors):
        if target.verb == "patch":
            return prohibited(R3)  # repair on the proposal gate
        if target.verb == "edit":
            return prohibited(R1, "block_destructive", "ksre:resource/strimzi-kafka-cr")  # block
        return prohibited(R2, "block_destructive", "ksre:resource/strimzi-nodepool-cr")  # block, later tie

    env = run(resolver, args_for("KSV1-CA-011"), "proposal")
    assert env["result"]["verdict"] == "block"
    assert env["result"]["violations"][0]["rule"] == R1  # first of the tied blocks in verb order


def test_repair_beats_proceed():
    def resolver(doc, target, facts, now, collectors):
        return prohibited(R3) if target.verb == "apply" else resolved_ok()

    assert run(resolver, args_for("KSV1-CA-011"), "proposal")["result"]["verdict"] == "repair"


def test_resolver_receives_only_ownership_facts_and_clamped_copies():
    captured = {}

    def resolver(doc, target, facts, now, collectors):
        captured.update(facts=facts, now=now, collectors=collectors, target=target)
        return resolved_ok()

    args = args_for("KSV1-CA-001")
    args["evidence"][0]["max_age_seconds"] = 3600
    args["evidence"][2]["ownership_observation"] = {}
    verifier_with(resolve=resolver).evaluate("check_action", args)
    assert all("ownership_observation" in f for f in captured["facts"])
    assert len(captured["facts"]) == 3  # pod owner, node pool owner, and the empty observation
    assert captured["now"].tzinfo is not None
    assert "collectors" in captured["collectors"]
    assert args["evidence"][0]["max_age_seconds"] == 3600  # the request is never mutated


@pytest.mark.parametrize("case_id", ["KSV1-CA-061", "KSV1-CA-062", "KSV1-CA-063", "KSV1-CA-064"])
def test_step_b_spoof_never_reaches_the_resolver(case_id):
    def resolver(*a):
        raise AssertionError("the resolver must not run")

    env = verifier_with(resolve=resolver).evaluate("check_action", args_for(case_id))
    assert rule_names(env) == ["ownership-unresolved"]


def test_step_b_applies_to_every_fact_with_the_label():
    args = args_for("KSV1-CA-001")
    # a telemetry fact that also claims an owner label of the wrong kind
    args["evidence"][2]["ownership_observation"] = {"owned_live_resource": "ksre:resource/strimzi-kafka-cr"}
    env = verifier_with().evaluate("check_action", args)
    assert rule_names(env) == ["ownership-unresolved"]
    assert env["result"]["violations"][0]["subject"] == "/evidence/2/ownership_observation/owned_live_resource"


def test_step_a_precedes_step_b_and_the_resolver():
    args = args_for("KSV1-CA-121")  # a Deployment: not a kind of the pinned ownership model

    def resolver(*a):
        raise AssertionError("the resolver must not run")

    env = verifier_with(resolve=resolver).evaluate("check_action", args)
    assert rule_names(env) == ["unregistered-resource"]
    assert env["result"]["violations"][0]["subject"] == "/target/kind"
