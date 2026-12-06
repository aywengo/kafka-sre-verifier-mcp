"""plan_diagnostics: read-only cross-checks of the plan before it is relayed."""

from __future__ import annotations

import copy
from dataclasses import replace

import pytest

from ksre.causal import DiagnosticPlan, plan_diagnostic_investigation

from fixture_support import assert_envelope_sane, rule_names
from ksre_verifier.core import Verifier
from ksre_verifier.ontology import Ontology, get_ontology, load_documents
from ksre_verifier.pin import load_pin
from support_verifier import verifier_with

REQ = {"api_version": "1", "symptom": "ksre:symptom/urp-spike"}


def real_plan():
    return plan_diagnostic_investigation(get_ontology().document("causal"), "ksre:symptom/urp-spike")


def run(plan):
    env = verifier_with(plan=lambda doc, symptom: plan).evaluate("plan_diagnostics", REQ)
    assert_envelope_sane(env, "plan_diagnostics")
    return env


def codes(env):
    return rule_names(env)


def test_the_real_plan_passes_and_is_complete():
    env = Verifier().evaluate("plan_diagnostics", REQ)
    assert env["result"]["verdict"] == "pass" and env["details"]["known_symptoms"] == []
    assert env["result"]["gate_context"] == "proposal" and env["result"]["claim_status"] == "cited"
    plan = env["details"]["plan"]
    assert plan["symptom_id"] == "ksre:symptom/urp-spike"
    assert [s["collector"] for s in plan["steps"]][0] == "ksre:collector/inspect-cfs-cpu-throttling"
    assert plan["candidate_root_causes"] == ["ksre:root-cause/cfs-quota-too-low", "ksre:root-cause/disk-iops-exhausted"]
    assert set(plan["steps"][0]) == {"from", "to", "condition", "collector", "premature_actions_to_avoid"}


def test_unknown_symptom_lists_the_sorted_known_symptoms():
    env = Verifier().evaluate("plan_diagnostics", REQ | {"symptom": "ksre:symptom/nope"})
    assert codes(env) == ["unknown-symptom"] and env["details"]["plan"] is None
    known = env["details"]["known_symptoms"]
    assert known == sorted(known) and len(known) == 5
    assert env["result"]["verdict"] == "repair" and env["result"]["violations"][0]["subject"] == "/symptom"


def test_a_plan_with_an_unknown_collector_is_an_evaluation_error():
    real = real_plan()
    plan = replace(real, verification_collectors=real.verification_collectors + ["ksre:collector/invented"])
    env = run(plan)
    assert codes(env) == ["evaluation-error"] and env["result"]["verdict"] == "repair" and env["result"]["quarantined"] is True
    assert env["result"]["failure_mode"] == "malformed-reply"


def test_a_plan_step_with_an_unknown_collector_is_an_evaluation_error():
    real = real_plan()
    steps = copy.deepcopy(real.ordered_investigation_steps)
    steps[0]["verification_collector"] = "ksre:collector/invented"
    assert codes(run(replace(real, ordered_investigation_steps=steps))) == ["evaluation-error"]


def test_a_collector_that_is_not_read_only_is_an_evaluation_error():
    docs = load_documents()
    docs["collectors"] = copy.deepcopy(docs["collectors"])
    for collector in docs["collectors"]["collectors"]:
        if collector["id"] == "ksre:collector/inspect-isr-status":
            collector["action_class"] = "ksre:action-class/write"
    ontology = Ontology(docs, load_pin())
    env = Verifier(ontology=ontology).evaluate("plan_diagnostics", REQ)
    assert codes(env) == ["evaluation-error"]


@pytest.mark.parametrize("mutate", [
    lambda p: replace(p, ordered_investigation_steps=[]),
    lambda p: replace(p, verification_collectors=[]),
    lambda p: replace(p, symptom_id="ksre:symptom/consumer-lag-spike"),
    lambda p: replace(p, prohibited_premature_actions=["ksre:action/invented"]),
    lambda p: replace(p, upstream_states=["ksre:state/invented"]),
    lambda p: replace(p, candidate_root_causes=["not-an-id"]),
    lambda p: replace(p, ordered_investigation_steps=[{"from": "a", "to": "b", "condition": "c",
                                                       "verification_collector": None, "prohibited_premature_actions": []}]),
    lambda p: replace(p, ordered_investigation_steps=["x"]),
    lambda p: None,
])
def test_other_implausible_plans_are_evaluation_errors(mutate):
    assert codes(run(mutate(real_plan()))) == ["evaluation-error"]
