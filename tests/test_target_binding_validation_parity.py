"""Cluster binding of evidence (contract section 5.2, ontology violation-category R8) and parity with the ontology.

``restart-broker`` binds its ISR, broker-health and ownership facts to one Kafka cluster: the identity the
ownership evidence shows for the target (the ``strimzi.io/cluster`` label, ``ownership_observation.kafka_cluster``,
or the owner chain). Evidence of another Kafka cluster in the same namespace is not evidence for the target, and
evidence whose cluster cannot be told is not either. Both fail closed: a missing precondition, ``unverified``.

The first half changes one member of a passing fixture request. The second half runs the ontology's own
conformance cases (kind ``action``) through the whole ``check_action`` pipeline with the real evaluator.
"""

from __future__ import annotations

import copy
from datetime import datetime

import pytest
from ksre import parity

from fixture_support import assert_envelope_sane, categories, fixed_clock, rule_names
from ksre_verifier.schemas import input_validator
from support_verifier import BROKER, ISR, OWN, RESTART, args_for, resolved_ok, verifier_with, with_gate

GATES = ["tool-execution", "proposal"]
CATEGORY = "ksre:violation-category/"
MISSING = [CATEGORY + "missing-precondition"]
OWNER, HEALTH, ISR_FACT = 0, 2, 3  # positions of the facts of KSV1-CA-001
OTHER = "other-cluster"


def base():
    args = args_for("KSV1-CA-001")
    assert args["action"]["id"] == RESTART and args["target"]["kafka_cluster"] == "example-cluster"
    collectors = [f["evidence_ref"]["collector_id"] for f in args["evidence"]]
    assert (collectors[OWNER], collectors[HEALTH], collectors[ISR_FACT]) == (OWN, BROKER, ISR)
    assert args["evidence"][OWNER]["ownership_observation"]["kafka_cluster"] == "example-cluster"
    return args


def check(args, gate):
    env = verifier_with().evaluate("check_action", with_gate(args, gate))
    assert_envelope_sane(env, "check_action")
    return env


def te_or_pr(gate):
    return "block" if gate == "tool-execution" else "repair"


def assert_fails_closed(env, gate):
    result = env["result"]
    assert result["verdict"] == te_or_pr(gate) and categories(env) == ["missing-precondition"] * len(result["violations"])
    assert result["claim_status"] == "unverified" and env["details"]["requires_human_approval"] is False


@pytest.mark.parametrize("gate", GATES)
def test_the_unchanged_request_passes(gate):
    env = check(base(), gate)
    assert env["result"]["verdict"] == "pass" and env["result"]["claim_status"] == "observed"


def _isr_of_another_cluster(args):
    args["evidence"][ISR_FACT]["kafka_cluster"] = OTHER


def _isr_object_of_another_cluster(args):
    args["evidence"][ISR_FACT]["target"]["name"] = OTHER


def _health_of_another_cluster(args):
    args["evidence"][HEALTH]["kafka_cluster"] = OTHER


def _pod_labelled_for_another_cluster(args):
    args["evidence"][OWNER]["ownership_observation"]["kafka_cluster"] = OTHER


def _request_names_another_cluster(args):
    args["target"]["kafka_cluster"] = OTHER


def _pod_without_an_identity(args):
    del args["evidence"][OWNER]["ownership_observation"]["kafka_cluster"]


CROSS_CLUSTER = [
    (_isr_of_another_cluster, [ISR]),
    (_isr_object_of_another_cluster, [ISR]),
    (_health_of_another_cluster, [BROKER]),
    (_pod_labelled_for_another_cluster, None),
    (_request_names_another_cluster, None),
    (_pod_without_an_identity, None),
]


@pytest.mark.parametrize("gate", GATES)
@pytest.mark.parametrize("change,missing", CROSS_CLUSTER, ids=[c[0].__name__.lstrip("_") for c in CROSS_CLUSTER])
def test_cross_cluster_or_unidentified_evidence_fails_closed(gate, change, missing):
    """Contract 4: evidence that is not positively of the target's Kafka cluster never supports a pass."""
    args = base()
    change(args)
    env = check(args, gate)
    assert_fails_closed(env, gate)
    if missing is not None:
        # The fact of the other cluster is ignored, so its collector has no evidence for the target.
        assert env["details"]["missing_collectors"] == missing and "missing-evidence" in rule_names(env)


@pytest.mark.parametrize("gate", GATES)
def test_a_healthy_fact_of_another_cluster_does_not_hide_a_failed_precondition(gate):
    """The target cluster's own ISR fact is under-replicated; a clean ISR fact of another cluster changes nothing."""
    args = base()
    args["evidence"][ISR_FACT]["urp_count"] = 3
    foreign = copy.deepcopy(args["evidence"][ISR_FACT])
    foreign.update(id="ksre:fact/isr-other", urp_count=0, kafka_cluster=OTHER)
    foreign["target"]["name"] = OTHER
    args["evidence"].append(foreign)
    env = check(args, gate)
    assert env["result"]["verdict"] == te_or_pr(gate) and categories(env) == ["precondition-failed"]
    assert env["result"]["claim_status"] == "observed" and env["details"]["failed_precondition_count"] >= 1


@pytest.mark.parametrize("gate", GATES)
def test_an_unhealthy_fact_of_another_cluster_does_not_block_the_target(gate):
    """Positively ignored: an under-replicated ISR fact that names another Kafka cluster is not about the target."""
    args = base()
    foreign = copy.deepcopy(args["evidence"][ISR_FACT])
    foreign.update(id="ksre:fact/isr-other", urp_count=9, kafka_cluster=OTHER)
    foreign["target"]["name"] = OTHER
    args["evidence"].append(foreign)
    env = check(args, gate)
    assert env["result"]["verdict"] == "pass" and env["result"]["claim_status"] == "observed"


@pytest.mark.parametrize("gate", GATES)
def test_the_request_cluster_is_never_copied_into_the_evidence(gate):
    """``target.kafka_cluster`` is a claim of the caller. The evaluator gets the facts as supplied, never a fact
    completed from the request."""
    from ksre import actions

    seen = []

    def evaluator(document, action_id, facts, now, **kw):
        seen.append((copy.deepcopy(facts), kw["target"]))
        return actions.evaluate_action_preconditions(document, action_id, facts, now, **kw)

    args = base()
    _pod_without_an_identity(args)
    env = verifier_with(evaluate=evaluator).evaluate("check_action", with_gate(args, gate))
    assert_envelope_sane(env, "check_action")
    assert_fails_closed(env, gate)
    assert seen and seen[0][1].kafka_cluster == "example-cluster"
    for facts, _ in seen:
        assert all("kafka_cluster" not in fact and "kafka_cluster" not in fact.get("target", {}) for fact in facts)
        assert all("kafka_cluster" not in (fact.get("ownership_observation") or {}) for fact in facts)


@pytest.mark.parametrize("gate", GATES)
def test_a_request_without_the_cluster_of_a_bound_action_is_refused_before_any_evidence_is_read(gate):
    args = base()
    del args["target"]["kafka_cluster"]
    env = check(args, gate)
    assert_fails_closed(env, gate)
    assert rule_names(env) == ["malformed-payload"] and env["result"]["violations"][0]["subject"] == "/target/kafka_cluster"


# --- the request schema ---------------------------------------------------------------------------------------------


def _set(path, value):
    def change(args):
        node = args
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value
    return change


BINDING_MEMBERS = [
    ("evidence", ISR_FACT, "kafka_cluster"),
    ("evidence", ISR_FACT, "target", "kafka_cluster"),
    ("evidence", OWNER, "ownership_observation", "kafka_cluster"),
]


@pytest.mark.parametrize("path", BINDING_MEMBERS, ids=lambda p: "/".join(map(str, p)))
def test_the_schema_types_every_cluster_binding_member(path):
    validator = input_validator("check_action")
    for good in ("example-cluster", "a", "kafka-1.prod", "x" * 63):
        args = base()
        _set(path, good)(args)
        assert not list(validator.iter_errors(args)), good
    for bad in ("", "Example", "-a", "a-", "a_b", "a b", "a\n", "a..b", "x" * 254, 7, None, ["a"], {"name": "a"}):
        args = base()
        _set(path, bad)(args)
        assert list(validator.iter_errors(args)), repr(bad)


@pytest.mark.parametrize("gate", GATES)
def test_a_request_cluster_that_is_not_a_kubernetes_name_never_passes(gate):
    """The request member keeps its wider v1 pattern; the ontology refuses an identity that is not a DNS-1123 name."""
    for name in ("Example-Cluster", "example_cluster"):
        args = base()
        args["target"]["kafka_cluster"] = name
        assert_fails_closed(check(args, gate), gate)
    args = base()
    args["target"]["kafka_cluster"] = 7
    env = check(args, gate)
    assert_fails_closed(env, gate)
    assert rule_names(env) == ["malformed-payload"]


@pytest.mark.parametrize("gate", GATES)
@pytest.mark.parametrize("path", BINDING_MEMBERS, ids=lambda p: "/".join(map(str, p)))
def test_a_malformed_cluster_binding_is_a_malformed_payload(gate, path):
    args = base()
    _set(path, "Not A Name")(args)
    env = check(args, gate)
    assert_fails_closed(env, gate)
    assert rule_names(env) == ["malformed-payload"]


# --- the declaration the binding comes from (the ontology's tests/test_target_binding_validation.py) ---------------


def test_the_pinned_declaration_of_the_cluster_binding():
    """The shipped ``target_binding.cluster_identity`` and identity telemetry, as the ontology's own test states them."""
    from ksre_verifier.core import ISR_COLLECTOR
    from ksre_verifier.ontology import get_ontology

    ont = get_ontology()
    by_id = {a["id"]: a for a in ont.document("actions")["actions"]}
    assert by_id[RESTART]["target_binding"]["cluster_identity"] == {
        "label": "strimzi.io/cluster",
        "fallback": "owner-chain",
        "identity_collector": OWN,
        "bound_collectors": [ISR, BROKER, OWN],
    }
    bound = [i for i, a in by_id.items() if "target_binding" in a]
    assert bound == [RESTART] and OWN in by_id[RESTART]["required_collectors"]
    assert OWN in ont.actions[RESTART].required_collectors
    # Stage 9c (the request must name the cluster) covers every action that declares a binding.
    assert ISR_COLLECTOR == ISR and all(ISR in by_id[i]["required_collectors"] for i in bound)
    collectors = {c["id"]: c for c in ont.document("collectors")["collectors"]}
    emitting = [i for i, c in collectors.items() if "ksre:telemetry/kafka-cluster-identity" in c["emits_telemetry_types"]]
    assert sorted(emitting) == sorted([BROKER, OWN, ISR])


# --- parity with the ontology's conformance cases ------------------------------------------------------------------


def _verifier_can_state(case):
    """Cases whose inputs this service has: no approval record (it never takes one) and a gateway-verified
    clearance (the one it attests itself once ownership is resolved)."""
    given = case["input"]
    clearance = given.get("ownership") or {}
    return (
        case["kind"] == "action"
        and given["action"] in (RESTART, "ksre:action/delete-broker-pvc")
        and "approval" not in given
        and clearance.get("verdict") == "cleared"
        and clearance.get("verified_by_gateway") is True
    )


CASES = [c for c in parity.load_cases() if _verifier_can_state(c)]
BOUND = [c for c in CASES if c["input"]["action"] == RESTART]


def _undeclared_parent(case):
    """The evidence states a Pod owned by a StrimziPodSet. The pinned ownership model declares the node pool as
    the parent of a broker Pod, so this service (and the ontology's own resolver) does not resolve that chain."""
    return any(
        fact["target"]["kind"] == "Pod"
        and fact["target"]["name"] == case["input"]["target"]["name"]
        and ((fact.get("ownership_observation") or {}).get("parent_reference") or {}).get("kind") == "StrimziPodSet"
        for fact in case["input"]["facts"]
    )


def _run(case, default_cluster="example-a"):
    given = case["input"]
    target = dict(given["target"])
    if default_cluster is not None:
        # The ontology can take the cluster from the evidence alone; this service also wants the request to name it.
        target.setdefault("kafka_cluster", default_cluster)
    args = {
        "api_version": "1", "gate_context": case["gate_context"], "action": {"id": given["action"]},
        "target": target, "evidence": copy.deepcopy(given["facts"]),
    }
    now = datetime.fromisoformat(given["now"].replace("Z", "+00:00"))
    # Ownership resolution needs the whole chain up to the GitOps tier, which these cases do not carry (the
    # ontology runner is handed a clearance instead). The resolver is cleared; the evaluator is the real one.
    env = verifier_with(resolve=lambda *a, **k: resolved_ok(), clock=fixed_clock(now)).evaluate("check_action", args)
    assert_envelope_sane(env, "check_action")
    return env


def test_the_parity_file_has_cluster_binding_cases():
    assert len(BOUND) >= 60
    verdicts_seen = {c["expect"]["verdict"] for c in BOUND}
    assert verdicts_seen == {"pass", "block", "repair"}
    assert sum(1 for c in BOUND if c["expect"]["verdict"] == "pass") >= 10
    assert sum(1 for c in BOUND if not _undeclared_parent(c) and c["expect"]["verdict"] == "pass") >= 8
    stricter = [c for c in BOUND if _undeclared_parent(c) and c["expect"]["verdict"] == "pass"]
    assert len(stricter) == 4  # two cases, both gate contexts


@pytest.mark.parametrize("case", CASES, ids=[c["id"].removeprefix("ksre:parity/") for c in CASES])
def test_check_action_with_the_real_evaluator_returns_the_ontology_expectation(case):
    env, expect = _run(case), case["expect"]
    result = env["result"]
    if _undeclared_parent(case):
        # The only cases this service can answer more strictly than the ontology: never a pass.
        assert expect["verdict"] == "pass" or expect["violation_codes"] == MISSING
        assert result["verdict"] == te_or_pr(case["gate_context"]) and rule_names(env) == ["ownership-unresolved"]
        assert sorted({v["code"] for v in result["violations"]}) == MISSING and result["claim_status"] == "unverified"
        return
    assert result["verdict"] == expect["verdict"]
    assert sorted({v["code"] for v in result["violations"]}) == expect["violation_codes"]
    assert result["claim_status"] == expect["claim_status"]
    assert "failure_mode" not in result


@pytest.mark.parametrize("case", [c for c in BOUND if "kafka_cluster" not in c["input"]["target"]],
                         ids=lambda c: c["id"].removeprefix("ksre:parity/"))
def test_a_bound_case_without_the_request_cluster_never_passes(case):
    env = _run(case, default_cluster=None)
    assert_fails_closed(env, case["gate_context"])
    assert rule_names(env) == ["malformed-payload"]
