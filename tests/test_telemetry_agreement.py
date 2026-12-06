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
    for group in telemetry.BINDING_GROUPS:
        assert not set(group.keys) & set(FACT)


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

def test_two_fresh_facts_of_one_collector_about_one_target_must_agree():
    first = fact(ISR, KAFKA, urp_count=0)
    second = fact(ISR, KAFKA, under_replicated_partitions=2)
    found = find(first, second)
    assert found is not None and (found.index, found.path) == (1, ("under_replicated_partitions",))
    assert find(first, fact(ISR, KAFKA, under_replicated_partitions=0)) is None


def test_phase_and_readiness_of_one_pod_must_agree_across_facts():
    assert find(fact(HEALTH, phase="Running"), fact(HEALTH, pod_phase="Pending")).index == 1
    assert find(fact(HEALTH, containers_ready=True), fact(HEALTH, ready_containers=0, total_containers=1)).index == 1
    assert find(fact(HEALTH, other_brokers_restarting=False), fact(HEALTH, restarting_brokers=["k-broker-1"])).index == 1


def test_facts_about_different_targets_are_not_compared():
    assert find(fact(HEALTH, POD, phase="Running"), fact(HEALTH, OTHER_POD, phase="Pending")) is None


def test_the_target_identity_compares_kind_case_insensitively_and_api_group_when_present():
    a = fact(HEALTH, {**POD, "kind": "Pod"}, phase="Running")
    assert find(a, fact(HEALTH, {**POD, "kind": "pod"}, pod_phase="Pending")).index == 1
    assert find(a, fact(HEALTH, {**POD, "api_group": ""}, pod_phase="Pending")) is None
    assert find(fact(HEALTH, {**POD, "api_group": "g"}, phase="Running"), fact(HEALTH, {**POD, "api_group": "h"}, pod_phase="Pending")) is None
    assert find(fact(HEALTH, {**POD, "api_group": "g"}, phase="Running"), fact(HEALTH, {**POD, "api_group": "g"}, pod_phase="Pending")).index == 1
    assert find(fact(HEALTH, {**POD, "cluster": "x"}, phase="Running"), fact(HEALTH, {**POD, "namespace": "x"}, pod_phase="Pending")) is None
    assert find(a, fact(ISR, POD, pod_phase="Pending")) is None  # another collector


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
