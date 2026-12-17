"""Representations of one observation must agree before the evaluator is called (contract section 5.2)."""

from __future__ import annotations

import copy
import inspect
from datetime import datetime, timedelta, timezone

import pytest

from fixture_support import assert_envelope_sane, base_args, categories, rule_names
from ksre import actions as ksre_actions
from ksre_verifier import telemetry
from ksre_verifier.core import Verifier
from ksre_verifier.ontology import get_ontology
from ksre_verifier.schemas import input_validator, load_schema

FACT = load_schema("check_action", "input")["$defs"]["fact"]["properties"]
NOW = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
STAMP = (NOW - timedelta(seconds=60)).isoformat()
TARGET = {"cluster": "c", "namespace": "ns", "kind": "Pod", "name": "k-broker-0", "kafka_cluster": "k"}
POD = {"cluster": "c", "namespace": "ns", "kind": "Pod", "name": "k-broker-0"}
OTHER_POD = {"cluster": "c", "namespace": "ns", "kind": "Pod", "name": "k-broker-1"}
KAFKA = {"cluster": "c", "namespace": "ns", "kind": "Kafka", "name": "k"}
HEALTH = "ksre:collector/inspect-broker-health"
ISR = "ksre:collector/inspect-isr-status"
STORAGE = "ksre:collector/inspect-storage-status"
RESTART = "ksre:action/restart-broker"


@pytest.fixture(scope="module")
def verifier():
    return Verifier()


def fact(collector, target=None, **fields):
    target = target or (KAFKA if collector == ISR else POD)
    return {"target": dict(target), "observed_at": STAMP, "max_age_seconds": 300, "evidence_ref": {"collector_id": collector}, **fields}


def find(*facts):
    return telemetry.find_disagreement(list(facts), TARGET["name"], NOW, get_ontology().collectors)


# ----------------------------------------------------------------------------- the table

def test_every_alias_field_is_typed_in_the_input_schema():
    for group in telemetry.ALIAS_GROUPS:
        for name in group.fields:
            assert name in FACT, (group.name, name)


def test_every_typed_telemetry_field_is_in_a_group_or_listed_as_single_representation():
    typed = set(FACT) - telemetry.NON_TELEMETRY_FIELDS
    grouped = {name for group in telemetry.ALIAS_GROUPS for name in group.fields}
    assert grouped.isdisjoint(telemetry.SINGLE_REPRESENTATION_FIELDS)
    assert typed == grouped | telemetry.SINGLE_REPRESENTATION_FIELDS


def test_binding_keys_are_the_untyped_ones():
    """Only ``kafka_cluster`` is typed (a Kubernetes name, ontology 0.4.0 cluster binding); it is not telemetry."""
    for group in telemetry.BINDING_GROUPS:
        assert set(group.keys) & set(FACT) <= {"kafka_cluster"}
    assert "kafka_cluster" in FACT and "kafka_cluster" in telemetry.NON_TELEMETRY_FIELDS


def test_every_name_of_the_table_is_read_by_the_pinned_evaluator():
    source = inspect.getsource(ksre_actions)
    names = {n for g in telemetry.ALIAS_GROUPS for n in g.fields} | {n for g in telemetry.BINDING_GROUPS for n in g.keys}
    for name in names | telemetry.SINGLE_REPRESENTATION_FIELDS:
        assert f'"{name}"' in source, name


def test_group_names_and_fields_are_unique_within_the_table():
    names = [g.name for g in telemetry.ALIAS_GROUPS] + [g.name for g in telemetry.BINDING_GROUPS]
    assert len(names) == len(set(names))
    fields = [n for g in telemetry.ALIAS_GROUPS for n in g.fields]
    assert len(fields) == len(set(fields))


# ----------------------------------------------------------------------------- each rule, directly

DISAGREE = [
    # (collector, fields, expected path)
    (HEALTH, {"phase": "Running", "pod_phase": "Pending"}, ("pod_phase",)),
    (HEALTH, {"containers_ready": True, "ready": False}, ("ready",)),
    (HEALTH, {"containers_ready": True, "pod_ready": False}, ("pod_ready",)),
    (HEALTH, {"ready": True, "pod_ready": False}, ("pod_ready",)),
    (HEALTH, {"containers_ready": True, "ready_containers": 0, "total_containers": 1}, ("ready_containers",)),
    (HEALTH, {"containers_ready": True, "ready_containers": 0, "total_containers": 0}, ("ready_containers",)),
    (HEALTH, {"containers_ready": False, "ready_containers": 2, "total_containers": 2}, ("ready_containers",)),
    (HEALTH, {"ready_containers": 3, "total_containers": 2}, ("ready_containers",)),
    (HEALTH, {"other_brokers_restarting": False, "other_broker_restarting": True}, ("other_broker_restarting",)),
    (HEALTH, {"other_brokers_restarting": False, "restarting_brokers": ["k-broker-1"]}, ("restarting_brokers",)),
    (HEALTH, {"other_brokers_restarting": True, "restarting_brokers": []}, ("restarting_brokers",)),
    (HEALTH, {"other_broker_restarting": True, "restarting_brokers": ["k-broker-0"]}, ("restarting_brokers",)),
    (HEALTH, {"cluster_brokers_healthy": True, "cluster_healthy": False}, ("cluster_healthy",)),
    (HEALTH, {"cluster_brokers_healthy": True, "all_brokers_healthy": False}, ("all_brokers_healthy",)),
    (HEALTH, {"cluster_healthy": True, "healthy_peers": False}, ("healthy_peers",)),
    (ISR, {"urp_count": 0, "under_replicated_partitions": 3}, ("under_replicated_partitions",)),
    (ISR, {"urp_count": 1, "under_replicated_partitions": 0}, ("under_replicated_partitions",)),
    (ISR, {"hosted_partition_count": 2, "partitions": [{"topic": "t", "partition": 0}]}, ("partitions",)),
    (ISR, {"hosted_partition_count": 0, "partitions": [{}]}, ("partitions",)),
    (HEALTH, {"git_staged": True, "git_commit_staged": False}, ("git_commit_staged",)),
    (ISR, {"lossless_rollback_verified": True, "patch_scope": "structural"}, ("patch_scope",)),
    (ISR, {"lossless_rollback_verified": False, "patch_scope": "lossless_operational_annotation"}, ("patch_scope",)),
    (STORAGE, {"broker_id": 0, "target_broker_id": 1}, ("target_broker_id",)),
    (STORAGE, {"broker_id": 0, "facts": {"broker_id": "1"}}, ("facts", "broker_id")),
    (STORAGE, {"kafka_cluster": "k", "payload": {"cluster_name": "other"}}, ("payload", "cluster_name")),
    (HEALTH, {"broker_id": 0, "target_broker_id": 2}, ("target_broker_id",)),
]
AGREE = [
    (HEALTH, {"phase": "Running", "pod_phase": "Running"}),
    (HEALTH, {"containers_ready": True, "ready": True, "pod_ready": True, "ready_containers": 2, "total_containers": 2}),
    (HEALTH, {"containers_ready": False, "ready": False, "ready_containers": 1, "total_containers": 2}),
    (HEALTH, {"ready": False, "ready_containers": 0, "total_containers": 0}),
    (HEALTH, {"ready_containers": 5}),  # a count without its total is not a representation of readiness
    (HEALTH, {"other_brokers_restarting": False, "other_broker_restarting": False, "restarting_brokers": ["k-broker-0"]}),
    (HEALTH, {"other_brokers_restarting": True, "restarting_brokers": ["k-broker-1", "k-broker-0"]}),
    (HEALTH, {"cluster_brokers_healthy": True, "cluster_healthy": True, "all_brokers_healthy": True, "healthy_peers": True}),
    (ISR, {"urp_count": 0, "under_replicated_partitions": 0}),
    (ISR, {"hosted_partition_count": 1, "partitions": [{"topic": "t", "partition": 0}]}),
    (HEALTH, {"git_staged": True, "git_commit_staged": True}),
    (ISR, {"lossless_rollback_verified": True, "patch_scope": "lossless_operational_annotation"}),
    (ISR, {"lossless_rollback_verified": False, "patch_scope": "structural"}),
    (STORAGE, {"broker_id": 0, "target_broker_id": "0", "facts": {"broker_id": 0}, "payload": {"target_broker_id": " 0 "}}),
    (STORAGE, {"kafka_cluster": "k", "cluster_name": "k", "facts": {"kafka_cluster": "k"}}),
]


@pytest.mark.parametrize("collector,fields,path", DISAGREE, ids=[f"{i}" for i in range(len(DISAGREE))])
def test_a_disagreement_is_found_and_names_the_first_disagreeing_field(collector, fields, path):
    found = find(fact(collector, **fields))
    assert found is not None and found.index == 0 and found.path == path


@pytest.mark.parametrize("collector,fields", AGREE, ids=[f"{i}" for i in range(len(AGREE))])
def test_agreeing_representations_are_not_a_disagreement(collector, fields):
    assert find(fact(collector, **fields)) is None


def test_the_first_disagreeing_fact_is_reported_by_its_request_position():
    ok = fact(ISR, KAFKA, urp_count=0)
    bad = fact(ISR, KAFKA, urp_count=0, under_replicated_partitions=1)
    assert find(ok, bad).index == 1


# ----------------------------------------------------------------------------- across facts

def test_only_the_resource_state_groups_are_compared_across_facts():
    assert {g.name for g in telemetry.ALIAS_GROUPS if g.across_facts} == {
        "pod-phase", "pod-readiness", "urp-count", "other-brokers-restarting", "cluster-health"}
    assert find(fact(ISR, KAFKA, urp_count=0), fact(ISR, KAFKA, under_replicated_partitions=2)).index == 1
    assert find(fact(HEALTH, OTHER_POD, cluster_healthy=True), fact(HEALTH, OTHER_POD, healthy_peers=False)).index == 1
    assert find(fact(HEALTH, OTHER_POD, other_brokers_restarting=False), fact(HEALTH, OTHER_POD, restarting_brokers=["k-broker-1"])).index == 1
    assert find(fact(ISR, KAFKA, git_staged=True), fact(ISR, KAFKA, git_commit_staged=False)) is None


def test_per_broker_facts_on_a_shared_target_with_identical_health_values_agree():
    pool = {**POD, "kind": "KafkaNodePool", "name": "pool"}
    same = dict(phase="Running", cluster_healthy=True, urp_count=0)
    assert find(fact(HEALTH, pool, broker_id=0, **same), fact(HEALTH, pool, broker_id=1, **same)) is None


def test_per_broker_facts_on_a_shared_target_with_different_urp_are_a_disagreement(verifier):
    pool = {**POD, "kind": "KafkaNodePool", "name": "pool"}
    assert find(fact(HEALTH, pool, broker_id=0, urp_count=0), fact(HEALTH, pool, broker_id=1, urp_count=2)).index == 1
    isr = [{"id": f"ksre:fact/isr-{i}", "evidence_ref": {"collector_id": ISR}, "target": {"kind": "Kafka", "name": "example-cluster"},
            "target_broker_id": i, "urp_count": 2 * i} for i in (0, 1)]
    assert verifier.evaluate("check_action", _with(*isr))["result"]["verdict"] == "block"


def test_binding_groups_are_not_compared_across_facts():
    node_pool = {**POD, "kind": "KafkaNodePool", "name": "pool"}
    assert find(fact(HEALTH, node_pool, broker_id=0), fact(HEALTH, node_pool, broker_id=1)) is None
    assert find(fact(ISR, KAFKA, target_broker_id=0, hosted_partition_count=3),
                fact(ISR, KAFKA, target_broker_id=1, hosted_partition_count=5)) is None


def test_phase_and_readiness_of_one_pod_must_agree_across_facts():
    assert find(fact(HEALTH, phase="Running"), fact(HEALTH, pod_phase="Pending")).index == 1
    assert find(fact(HEALTH, containers_ready=True), fact(HEALTH, ready_containers=0, total_containers=1)).index == 1
    assert find(fact(HEALTH, ready=True), fact(HEALTH, pod_ready=False)).index == 1


def test_facts_about_different_targets_are_not_compared():
    assert find(fact(HEALTH, POD, phase="Running"), fact(HEALTH, OTHER_POD, phase="Pending")) is None


def second_fact_disagrees(first_target, second_target, collector="same"):
    a = fact(HEALTH, first_target, phase="Running")
    b = fact(HEALTH if collector == "same" else ISR, second_target, pod_phase="Pending")
    return find(a, b) is not None


IDENTITY_SAME = [
    {"kind": "pod"}, {"kind": " Pod "}, {"api_group": ""}, {"api_group": "core"}, {"api_group": "g"},
    {"namespace": " ns "}, {"name": " k-broker-0 "}, {"kafka_cluster": "other-cluster"},
]
IDENTITY_OTHER = [{"cluster": "x"}, {"namespace": "x"}, {"name": "k-broker-1"}, {"kind": "Deployment"}]


@pytest.mark.parametrize("collector", ["same", "other"])
@pytest.mark.parametrize("change", IDENTITY_SAME, ids=[str(i) for i in range(len(IDENTITY_SAME))])
def test_the_same_resource_is_compared_whatever_the_api_group_collector_or_spelling(change, collector):
    assert second_fact_disagrees(POD, {**POD, **change}, collector)


@pytest.mark.parametrize("empty", ["", None, "  "])
def test_a_missing_api_group_equals_an_empty_one(empty):
    sent = dict(POD)
    assert second_fact_disagrees(sent, {**POD, "api_group": empty})
    assert second_fact_disagrees({**POD, "api_group": empty}, sent)


@pytest.mark.parametrize("component", ["cluster", "namespace"])
@pytest.mark.parametrize("empty", ["", None, "  "])
def test_a_missing_namespace_or_cluster_equals_an_empty_one(component, empty):
    absent = {k: v for k, v in POD.items() if k != component}
    emptied = {**POD, component: empty}
    assert second_fact_disagrees(absent, emptied)
    assert second_fact_disagrees(emptied, absent)


def test_a_missing_cluster_equals_an_empty_one_and_differs_from_a_set_one():
    absent = {k: v for k, v in POD.items() if k != "cluster"}
    assert find(fact(HEALTH, absent, phase="Running"), fact(HEALTH, {**POD, "cluster": ""}, pod_phase="Pending")) is not None
    assert find(fact(HEALTH, absent, phase="Running"), fact(HEALTH, POD, pod_phase="Pending")) is None


@pytest.mark.parametrize("change", IDENTITY_OTHER, ids=[str(i) for i in range(len(IDENTITY_OTHER))])
def test_facts_about_another_resource_are_not_compared(change):
    assert not second_fact_disagrees(POD, {**POD, **change})


def test_the_rejection_is_independent_of_target_and_scope():
    elsewhere = {"cluster": "elsewhere", "namespace": "other", "kind": "Deployment", "name": "anything"}
    assert find(fact(ISR, elsewhere, urp_count=0, under_replicated_partitions=4)) is not None
    assert find(fact("ksre:collector/not-in-the-catalogue", elsewhere, phase="a", pod_phase="b")) is not None


def test_only_stale_collectors_of_the_catalogue_are_listed():
    stale_only = fact("ksre:collector/inspect-argocd-sync-drift", KAFKA)
    stale_only["observed_at"] = (NOW - timedelta(seconds=4000)).isoformat()
    stale_unknown = fact("ksre:collector/not-in-the-catalogue", KAFKA)
    stale_unknown["observed_at"] = (NOW - timedelta(seconds=4000)).isoformat()
    stale_dup = fact(HEALTH, phase="Running")
    stale_dup["observed_at"] = (NOW - timedelta(seconds=4000)).isoformat()
    found = find(fact(HEALTH, phase="Running", pod_phase="Pending"), stale_only, stale_unknown, stale_dup)
    assert found is not None and found.stale_collectors == ("ksre:collector/inspect-argocd-sync-drift",)


def test_a_stale_duplicate_next_to_a_fresh_fact_is_ignored():
    stale = fact(ISR, KAFKA, urp_count=9, under_replicated_partitions=1)
    stale["observed_at"] = (NOW - timedelta(seconds=4000)).isoformat()
    assert find(fact(ISR, KAFKA, urp_count=0), stale) is None
    assert find(stale, fact(ISR, KAFKA, urp_count=0)) is None


# ----------------------------------------------------------------------------- end to end, both gates

def evidence_with(health=None, isr=None):
    args = base_args(datetime.now(timezone.utc))
    h = next(f for f in args["evidence"] if f["evidence_ref"]["collector_id"] == HEALTH)
    i = next(f for f in args["evidence"] if f["evidence_ref"]["collector_id"] == ISR)
    h.update(health or {})
    i.update(isr or {})
    return args


END_TO_END = [
    ({"pod_phase": "Pending"}, None, "/evidence/2/pod_phase"),
    ({"ready": False}, None, "/evidence/2/ready"),
    ({"pod_ready": False}, None, "/evidence/2/pod_ready"),
    ({"ready_containers": 0, "total_containers": 1}, None, "/evidence/2/ready_containers"),
    ({"ready_containers": 3, "total_containers": 2, "containers_ready": True}, None, "/evidence/2/ready_containers"),
    ({"other_broker_restarting": True}, None, "/evidence/2/other_broker_restarting"),
    ({"restarting_brokers": ["example-cluster-broker-1"]}, None, "/evidence/2/restarting_brokers"),
    ({"cluster_healthy": False}, None, "/evidence/2/cluster_healthy"),
    ({"all_brokers_healthy": False}, None, "/evidence/2/all_brokers_healthy"),
    ({"healthy_peers": False}, None, "/evidence/2/healthy_peers"),
    (None, {"under_replicated_partitions": 3}, "/evidence/3/under_replicated_partitions"),
]


@pytest.mark.parametrize("gate,verdict", [("tool-execution", "block"), ("proposal", "repair")])
@pytest.mark.parametrize("health,isr,subject", END_TO_END, ids=[s.rsplit("/", 1)[1] + str(i) for i, (_, _, s) in enumerate(END_TO_END)])
def test_a_contradiction_is_a_missing_precondition_on_both_gates(verifier, gate, verdict, health, isr, subject):
    args = evidence_with(health, isr)
    args["gate_context"] = gate
    env = verifier.evaluate("check_action", args)
    assert_envelope_sane(env, "check_action")
    result, details = env["result"], env["details"]
    assert result["verdict"] == verdict and result["claim_status"] == "unverified" and result["quarantined"] is False
    assert rule_names(env) == ["missing-precondition"] and categories(env) == ["missing-precondition"]
    assert result["violations"][0]["subject"] == subject
    assert details["missing_collectors"] == [] and details["stale_collectors"] == []
    assert (details["failed_precondition_count"], details["unverified_precondition_count"]) == (0, 1)
    assert details["requires_human_approval"] is False and details["action_id"] == RESTART
    assert details["required_collectors"] and details["action_preconditions"]


def test_a_second_fresh_isr_fact_that_disagrees_is_a_missing_precondition(verifier):
    args = evidence_with()
    second = copy.deepcopy(args["evidence"][3])
    second["urp_count"] = 2
    args["evidence"].append(second)
    env = verifier.evaluate("check_action", args)
    assert env["result"]["verdict"] == "block" and rule_names(env) == ["missing-precondition"]
    assert env["result"]["violations"][0]["subject"] == "/evidence/4/urp_count"


def test_agreeing_representations_still_pass(verifier):
    health = {"pod_phase": "Running", "ready": True, "pod_ready": True, "ready_containers": 1, "total_containers": 1,
              "other_broker_restarting": False, "restarting_brokers": [], "cluster_healthy": True}
    env = verifier.evaluate("check_action", evidence_with(health, {"under_replicated_partitions": 0}))
    assert env["result"]["verdict"] == "pass" and env["result"]["violations"] == []


def test_a_failed_precondition_that_is_consistent_keeps_its_rule(verifier):
    env = verifier.evaluate("check_action", evidence_with({"other_brokers_restarting": True, "other_broker_restarting": True}))
    assert rule_names(env) == ["precondition-failed"]
    assert env["details"]["failed_precondition_count"] == 1


def test_a_contradiction_is_rejected_even_while_a_required_collector_is_missing(verifier):
    args = evidence_with({"pod_phase": "Pending"})
    del args["evidence"][3]  # no ISR fact
    env = verifier.evaluate("check_action", args)
    assert rule_names(env) == ["missing-precondition"] and env["result"]["verdict"] == "block"
    assert env["result"]["violations"][0]["subject"] == "/evidence/2/pod_phase"


def test_missing_evidence_without_a_contradiction_is_still_missing_evidence(verifier):
    args = evidence_with()
    del args["evidence"][3]
    env = verifier.evaluate("check_action", args)
    assert rule_names(env) == ["missing-evidence"] and env["details"]["missing_collectors"] == [ISR]


def test_a_contradiction_in_a_fact_about_another_pod_is_rejected(verifier):
    args = evidence_with()
    other = copy.deepcopy(args["evidence"][2])
    other["id"] = "ksre:fact/peer-health"
    other["target"]["name"] = "example-cluster-broker-1"
    other.update(phase="Running", pod_phase="Pending")
    args["evidence"].append(other)
    env = verifier.evaluate("check_action", args)
    assert rule_names(env) == ["missing-precondition"] and env["result"]["verdict"] == "block"
    assert env["result"]["violations"][0]["subject"] == "/evidence/4/pod_phase"


def test_a_contradiction_in_a_group_the_action_does_not_read_is_rejected(verifier):
    args = evidence_with({"git_staged": True, "git_commit_staged": False})  # restart-broker never reads git staging
    env = verifier.evaluate("check_action", args)
    assert rule_names(env) == ["missing-precondition"]
    assert env["result"]["violations"][0]["subject"] == "/evidence/2/git_commit_staged"


def test_a_contradiction_in_an_unrelated_collectors_fact_is_rejected(verifier):
    args = evidence_with()
    args["evidence"][0]["urp_count"] = 0
    args["evidence"][0]["under_replicated_partitions"] = 1
    env = verifier.evaluate("check_action", args)
    assert rule_names(env) == ["missing-precondition"]
    assert env["result"]["violations"][0]["subject"] == "/evidence/0/under_replicated_partitions"


def test_the_subject_never_carries_request_text(verifier):
    args = evidence_with({"pod_phase": "Pending"})
    args["evidence"][2]["facts"] = {"broker_id": "secret-looking-value"}
    env = verifier.evaluate("check_action", args)
    assert "secret-looking-value" not in str(env)


# ----------------------------------------------------------------------------- the canonical form

REGISTERED = {r.kind for r in get_ontology().resources.values()}


def canon(*facts):
    return telemetry.canonical_facts(list(facts), REGISTERED, TARGET["name"])


def test_canonical_facts_are_deep_copies_and_leave_agreeing_facts_unchanged():
    original = fact(HEALTH, phase="Running", pod_phase="Running", ready=True, containers_ready=True, pod_ready=True)
    out = canon(original)
    assert out == [original] and out[0] is not original and out[0]["target"] is not original["target"]


@pytest.mark.parametrize("sent,filled", [
    ({"pod_phase": "CrashLoopBackOff"}, {"phase": "CrashLoopBackOff", "pod_phase": "CrashLoopBackOff"}),
    ({"pod_ready": False}, {"containers_ready": False, "ready": False, "pod_ready": False}),
    ({"ready_containers": 0, "total_containers": 2}, {"containers_ready": False, "ready": False, "pod_ready": False}),
    ({"ready_containers": 2, "total_containers": 2}, {"containers_ready": True, "ready": True, "pod_ready": True}),
    ({"restarting_brokers": ["k-broker-1"]}, {"other_brokers_restarting": True, "other_broker_restarting": True}),
    ({"restarting_brokers": []}, {"other_brokers_restarting": False, "other_broker_restarting": False}),
    ({"restarting_brokers": ["k-broker-0"]}, {"other_brokers_restarting": False, "other_broker_restarting": False}),
    ({"healthy_peers": True}, {"cluster_brokers_healthy": True, "cluster_healthy": True, "all_brokers_healthy": True}),
    ({"under_replicated_partitions": 0}, {"urp_count": 0}),
    ({"partitions": [{}, {}]}, {"hosted_partition_count": 2}),
    ({"git_commit_staged": True}, {"git_staged": True}),
    ({"lossless_rollback_verified": True}, {"patch_scope": "lossless_operational_annotation"}),
    ({"patch_scope": "lossless_operational_annotation"}, {"lossless_rollback_verified": True}),
])
def test_every_scalar_spelling_of_an_agreed_group_is_filled(sent, filled):
    out = canon(fact(HEALTH, **sent))[0]
    for name, value in filled.items():
        assert out[name] == value and type(out[name]) is type(value)
    for name, value in sent.items():
        assert out[name] == value  # nothing that was sent changes


def test_lists_and_counts_are_never_synthesised_from_scalars():
    out = canon(fact(HEALTH, other_brokers_restarting=True, ready=True, hosted_partition_count=3, containers_ready=True))[0]
    for name in ("restarting_brokers", "partitions", "ready_containers", "total_containers"):
        assert name not in out


def test_a_group_that_disagrees_inside_a_fact_is_left_as_sent():
    sent = fact(HEALTH, phase="Running", pod_phase="Pending")
    assert canon(sent) == [sent]


def test_a_registered_kind_spelled_with_other_case_is_rewritten_and_nothing_else():
    assert canon(fact(HEALTH, {**POD, "kind": "pod"}))[0]["target"]["kind"] == "Pod"
    assert canon(fact(HEALTH, {**POD, "kind": "KAFKA"}))[0]["target"]["kind"] == "Kafka"
    assert canon(fact(HEALTH, {**POD, "kind": " Pod "}))[0]["target"]["kind"] == " Pod "
    assert canon(fact(HEALTH, {**POD, "kind": "NotRegistered"}))[0]["target"]["kind"] == "NotRegistered"


# ----------------------------------------------------------------------------- the three repairs, end to end

F1_SECOND = [{"api_group": ""}, {"api_group": "core"}, {}]


@pytest.mark.parametrize("group", F1_SECOND, ids=["empty", "core", "absent"])
@pytest.mark.parametrize("collector", [HEALTH, ISR])
def test_a_second_fact_about_the_target_pod_cannot_hide_behind_another_api_group_or_collector(verifier, group, collector):
    second = {"id": "ksre:fact/second", "evidence_ref": {"collector_id": collector}, "phase": "Pending",
              "containers_ready": False, "kafka_cluster": "other-cluster", "target": dict(group)}
    env = verifier.evaluate("check_action", _with(second))
    assert env["result"]["verdict"] == "block"


def _with(*extra):
    args = base_args(datetime.now(timezone.utc))
    ref = args["evidence"][2]
    for item in extra:
        item = copy.deepcopy(item)
        item["target"] = {**ref["target"], **item.get("target", {})}
        # Evidence is bound to one Kafka cluster (ontology 0.4.0): an extra fact says which cluster it is about.
        item.setdefault("kafka_cluster", args["target"]["kafka_cluster"])
        item["observed_at"] = ref["observed_at"]
        item.setdefault("max_age_seconds", 300)
        args["evidence"].append(item)
    return args


PEER_VARIANTS = [
    {"pod_phase": "CrashLoopBackOff"},
    {"pod_ready": False},
    {"ready_containers": 0, "total_containers": 2},
    {"target": {"kind": "pod"}, "phase": "CrashLoopBackOff"},
    {"target": {"kind": "pod"}, "degraded": True},
    {"target": {"kind": "pod"}, "restarting": True},
]


@pytest.mark.parametrize("gate,verdict", [("tool-execution", "block"), ("proposal", "repair")])
@pytest.mark.parametrize("variant", PEER_VARIANTS, ids=[str(i) for i in range(len(PEER_VARIANTS))])
def test_a_peer_pod_in_a_bad_state_blocks_whatever_spelling_carries_it(verifier, variant, gate, verdict):
    second = {"id": "ksre:fact/peer", "evidence_ref": {"collector_id": HEALTH}, **copy.deepcopy(variant)}
    second["target"] = {"name": "example-cluster-broker-1", **second.get("target", {})}
    args = _with(second)
    args["gate_context"] = gate
    env = verifier.evaluate("check_action", args)
    assert env["result"]["verdict"] == verdict and env["result"]["verdict"] != "pass"


def test_a_healthy_peer_in_any_spelling_still_passes(verifier):
    for fields in ({"pod_phase": "Running", "pod_ready": True}, {"phase": "Running", "ready_containers": 2, "total_containers": 2}):
        second = {"id": "ksre:fact/peer", "evidence_ref": {"collector_id": HEALTH}, "target": {"name": "example-cluster-broker-1"}, **fields}
        assert verifier.evaluate("check_action", _with(second))["result"]["verdict"] == "pass"


def test_per_broker_facts_about_one_shared_target_pass(verifier):
    pool = {"kind": "KafkaNodePool", "name": "pool"}
    facts = [{"id": f"ksre:fact/pool-{i}", "evidence_ref": {"collector_id": HEALTH}, "target": dict(pool), "broker_id": i}
             for i in (0, 1)]
    assert verifier.evaluate("check_action", _with(*facts))["result"]["verdict"] == "pass"
    isr = [{"id": f"ksre:fact/isr-{i}", "evidence_ref": {"collector_id": ISR}, "target": {"kind": "Kafka", "name": "example-cluster"},
            "target_broker_id": i, "hosted_partition_count": 3 + i} for i in (0, 1)]
    assert verifier.evaluate("check_action", _with(*isr))["result"]["verdict"] == "pass"


# ----------------------------------------------------------------------------- the canonical step never turns a block into a pass

def test_the_canonical_step_never_passes_what_the_evidence_as_sent_does_not_pass():
    import random

    verifier = Verifier()
    rng = random.Random(20260101)
    spellings = [("phase", ["Running", "Pending", "CrashLoopBackOff"]), ("pod_phase", ["Running", "Pending"]),
                 ("ready", [True, False]), ("pod_ready", [True, False]), ("containers_ready", [True, False]),
                 ("restarting", [True, False]), ("degraded", [True, False]),
                 ("ready_containers", [0, 1, 2]), ("total_containers", [1, 2]),
                 ("other_brokers_restarting", [True, False]), ("restarting_brokers", [[], ["example-cluster-broker-1"]]),
                 ("cluster_healthy", [True, False]), ("healthy_peers", [True, False])]
    now = datetime.now(timezone.utc)
    passes = 0
    for _ in range(1500):
        args = base_args(now)
        ref = args["evidence"][2]
        for _ in range(rng.randint(0, 3)):
            extra = copy.deepcopy(ref)
            extra["id"] = f"ksre:fact/extra-{rng.randint(0, 9)}"
            extra["evidence_ref"] = {"collector_id": rng.choice([HEALTH, HEALTH, ISR])}
            extra["target"] = {**ref["target"], "name": rng.choice([ref["target"]["name"], "example-cluster-broker-1"]),
                               "kind": rng.choice(["Pod", "pod", "Pod"])}
            if rng.random() < 0.5:
                extra["target"]["api_group"] = rng.choice(["", "core", "x"])
            if rng.random() < 0.3:
                extra["kafka_cluster"] = "other-cluster"
            for name, values in rng.sample(spellings, rng.randint(0, 3)):
                extra[name] = rng.choice(values)
            args["evidence"].append(extra)
        for name, values in rng.sample(spellings, rng.randint(0, 3)):
            ref[name] = rng.choice(values)
        # evidence as sent, evaluated on its own (no canonical step): the evaluator called directly
        sent_status = _sent_status(args)
        outcome = verifier.evaluate("check_action", args)["result"]["verdict"]
        if sent_status != "ready_for_execution":
            assert outcome != "pass"
        passes += outcome == "pass"
    assert passes > 0


def _sent_status(args):
    from ksre_verifier.freshness import prepare_fact
    from ksre.actions import ActionTarget, OwnershipClearance

    t = args["target"]
    target = ActionTarget(cluster=t["cluster"], namespace=t["namespace"], kind=t["kind"], name=t["name"],
                          broker_id=t.get("broker_id"), kafka_cluster=t.get("kafka_cluster"))
    clearance = OwnershipClearance(action_id=args["action"]["id"], target=target, plan_revision="verifier-v1",
                                   verdict="cleared", verified_by_gateway=True)
    ont = get_ontology()
    facts = [prepare_fact(f) for f in args["evidence"]]
    result = ksre_actions.evaluate_action_preconditions(ont.document("actions"), args["action"]["id"], facts, datetime.now(timezone.utc),
                                                        target=target, ownership=clearance, plan_revision="verifier-v1")
    return result.status


def test_a_large_request_with_many_facts_is_evaluated_twice_well_inside_a_second():
    import json
    import time

    args = base_args(datetime.now(timezone.utc))
    ref = args["evidence"][2]
    for i in range(60):  # 64 facts in all, the schema maximum
        extra = copy.deepcopy(ref)
        extra["id"] = f"ksre:fact/bulk-{i}"
        extra["target"]["name"] = f"example-cluster-broker-{i + 1}"
        extra["kafka_cluster"] = args["target"]["kafka_cluster"]
        extra.pop("phase")
        extra["pod_phase"] = "Running"  # a spelling only the canonical form makes explicit: forces the second evaluation
        extra["evidence_ref"] = {"collector_id": HEALTH, "ref": "r" * 3850}
        args["evidence"].append(extra)
    size = len(json.dumps(args))
    assert 200_000 < size < 262_144
    verifier = Verifier()
    started = time.perf_counter()
    env = verifier.evaluate("check_action", args)
    elapsed = time.perf_counter() - started
    assert env["result"]["verdict"] == "pass"
    assert elapsed < 1.0, elapsed


HIDDEN = [
    ({"id": "ksre:fact/hidden-0", "evidence_ref": {"collector_id": HEALTH}, "other_brokers_restarting": True,
      "kafka_cluster": "other-cluster", "target": {}}),
    ({"id": "ksre:fact/hidden-1", "evidence_ref": {"collector_id": HEALTH}, "cluster_brokers_healthy": False,
      "kafka_cluster": "other-cluster", "target": {}}),
    ({"id": "ksre:fact/hidden-2", "evidence_ref": {"collector_id": ISR}, "urp_count": 5,
      "kafka_cluster": "other-cluster", "target": {"kind": "Kafka", "name": "example-cluster"}}),
]


@pytest.mark.parametrize("hidden", HIDDEN, ids=["restarting", "cluster-health", "urp"])
def test_a_fact_the_evaluator_scope_filter_drops_cannot_hide_a_contradiction(verifier, hidden):
    env = verifier.evaluate("check_action", _with(hidden))
    assert env["result"]["verdict"] == "block" and rule_names(env) == ["missing-precondition"]


# ----------------------------------------------------------------------------- explicit api groups on telemetry facts

def _with_group(index, group, kind=None, gate="tool-execution", stale=False):
    args = base_args(datetime.now(timezone.utc))
    target = args["evidence"][index]["target"]
    target["api_group"] = group
    if kind is not None:
        target["kind"] = kind
    if stale:
        args["evidence"][index]["observed_at"] = (datetime.now(timezone.utc) - timedelta(seconds=4000)).strftime("%Y-%m-%dT%H:%M:%SZ")
    args["gate_context"] = gate
    return args


def _rejected_here(env, index):
    violations = env["result"]["violations"]
    return (env["result"]["verdict"] != "pass" and rule_names(env) == ["missing-precondition"]
            and violations[0].get("subject") == f"/evidence/{index}/target/api_group")


@pytest.mark.parametrize("index", [2, 3], ids=["broker-health", "isr"])
@pytest.mark.parametrize("gate,verdict", [("tool-execution", "block"), ("proposal", "repair")])
def test_a_foreign_api_group_on_a_telemetry_fact_is_a_missing_precondition(verifier, index, gate, verdict):
    env = verifier.evaluate("check_action", _with_group(index, "evil.example.org", gate=gate))
    assert_envelope_sane(env, "check_action")
    assert env["result"]["verdict"] == verdict and _rejected_here(env, index)
    assert env["details"]["missing_collectors"] == [] and env["details"]["stale_collectors"] == []
    assert (env["details"]["failed_precondition_count"], env["details"]["unverified_precondition_count"]) == (0, 1)
    assert "evil.example.org" not in str(env)


def test_a_lower_case_kind_does_not_dodge_the_api_group_check(verifier):
    assert _rejected_here(verifier.evaluate("check_action", _with_group(2, "evil.example.org", kind="pod")), 2)
    assert _rejected_here(verifier.evaluate("check_action", _with_group(3, "evil.example.org", kind="KAFKA")), 3)


def test_a_stale_fact_with_a_foreign_api_group_is_rejected(verifier):
    assert _rejected_here(verifier.evaluate("check_action", _with_group(2, "evil.example.org", stale=True)), 2)


def test_an_absent_or_registered_api_group_is_accepted(verifier):
    assert verifier.evaluate("check_action", base_args(datetime.now(timezone.utc)))["result"]["verdict"] == "pass"
    args = base_args(datetime.now(timezone.utc))
    args["evidence"][2]["target"]["api_group"] = "core"
    args["evidence"][3]["target"]["api_group"] = "kafka.strimzi.io"
    assert verifier.evaluate("check_action", args)["result"]["verdict"] == "pass"


def test_a_fact_of_an_unregistered_kind_is_not_checked(verifier):
    args = base_args(datetime.now(timezone.utc))
    extra = copy.deepcopy(args["evidence"][2])
    extra["id"] = "ksre:fact/other-kind"
    extra["target"].update(kind="Deployment", api_group="apps", name="example-cluster-exporter")
    extra["kafka_cluster"] = args["target"]["kafka_cluster"]
    args["evidence"].append(extra)
    assert verifier.evaluate("check_action", args)["result"]["verdict"] == "pass"


@pytest.mark.parametrize("group", ["", "core", "CORE", "Core", "v1", "apps", "kafka.strimzi.io", "evil.example.org", "cores"])
def test_the_core_group_spellings_accepted_by_the_ownership_stage_are_accepted_here(verifier, group):
    request = base_args(datetime.now(timezone.utc))
    request["target"]["api_group"] = group
    ownership_accepts = rule_names(verifier.evaluate("check_action", request)) != ["unregistered-resource"]
    fact_accepts = not _rejected_here(verifier.evaluate("check_action", _with_group(2, group)), 2)
    assert fact_accepts == ownership_accepts == (group.lower() in ("", "core"))
