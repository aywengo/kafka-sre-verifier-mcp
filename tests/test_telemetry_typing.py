"""Typed telemetry fields (contract 2.1) and the stale-collector listing of a passing request."""

from __future__ import annotations

import copy
import inspect
from datetime import datetime, timezone

import pytest

from fixture_support import assert_envelope_sane, base_args, rule_names
from ksre import actions as ksre_actions
from ksre_verifier.core import Verifier
from ksre_verifier.schemas import load_schema

FACT = load_schema("check_action", "input")["$defs"]["fact"]["properties"]
COUNTS = ["urp_count", "under_replicated_partitions", "hosted_partition_count", "ready_containers", "total_containers"]
FLAGS = ["other_brokers_restarting", "other_broker_restarting", "cluster_brokers_healthy", "cluster_healthy", "all_brokers_healthy",
         "healthy_peers", "restarting", "degraded", "ready", "containers_ready", "pod_ready", "complete_partition_inventory",
         "decommissioned", "gitops_managed", "argo_synced", "lossless_rollback_verified", "git_staged", "git_commit_staged"]
TEXTS = ["phase", "pod_phase", "consumer_group_state", "patch_scope"]
LISTS = ["restarting_brokers", "healthy_surviving_brokers", "partitions"]


@pytest.fixture(scope="module")
def verifier():
    return Verifier()


def args_with(**fields):
    args = base_args(datetime.now(timezone.utc))
    health = next(f for f in args["evidence"] if f["evidence_ref"]["collector_id"].endswith("broker-health"))
    isr = next(f for f in args["evidence"] if f["evidence_ref"]["collector_id"].endswith("isr-status"))
    for name, value in fields.items():
        (isr if name in ("urp_count", "under_replicated_partitions") else health)[name] = value
    return args


def test_every_typed_field_is_one_the_pinned_evaluator_reads():
    source = inspect.getsource(ksre_actions)
    for name in [*COUNTS, *FLAGS, *TEXTS, *LISTS]:
        assert f'"{name}"' in source, name


def test_the_schema_types_exactly_these_fields():
    typed = set(FACT) - {"target", "observed_at", "max_age_seconds", "evidence_ref", "ownership_observation", "kafka_cluster"}
    assert FACT["kafka_cluster"]["type"] == "string" and FACT["kafka_cluster"]["maxLength"] == 253  # a binding, not telemetry
    assert typed == {*COUNTS, *FLAGS, *TEXTS, *LISTS}
    assert all(FACT[n] == {"type": "integer", "minimum": 0} for n in COUNTS)
    assert all(FACT[n] == {"type": "boolean"} for n in FLAGS)
    assert all(FACT[n] == {"type": "string"} for n in TEXTS)


@pytest.mark.parametrize("gate,verdict", [("tool-execution", "block"), ("proposal", "repair")])
@pytest.mark.parametrize("value", [0.99, 1.5, True, False, "0", None, -1, [0], {"v": 0}, 2.5])
def test_a_wrong_urp_count_is_malformed_and_never_pass(verifier, gate, verdict, value):
    args = args_with(urp_count=value)
    args["gate_context"] = gate
    env = verifier.evaluate("check_action", args)
    assert_envelope_sane(env, "check_action")
    assert rule_names(env) == ["malformed-payload"] and env["result"]["verdict"] == verdict
    assert env["result"]["violations"][0]["subject"] == "/evidence/3/urp_count"


@pytest.mark.parametrize("name", COUNTS)
@pytest.mark.parametrize("value", [0.5, True, "1", -1, None])
def test_every_count_field_rejects_the_wrong_type(verifier, name, value):
    env = verifier.evaluate("check_action", args_with(**{name: value}))
    assert rule_names(env) == ["malformed-payload"] and env["result"]["verdict"] == "block"


@pytest.mark.parametrize("name", FLAGS)
@pytest.mark.parametrize("value", [0, 1, "true", "false", None, [], {}])
def test_every_flag_field_rejects_the_wrong_type(verifier, name, value):
    env = verifier.evaluate("check_action", args_with(**{name: value}))
    assert rule_names(env) == ["malformed-payload"] and env["result"]["verdict"] == "block"


@pytest.mark.parametrize("name", TEXTS)
@pytest.mark.parametrize("value", [0, True, None, [], {}])
def test_every_text_field_rejects_the_wrong_type(verifier, name, value):
    env = verifier.evaluate("check_action", args_with(**{name: value}))
    assert rule_names(env) == ["malformed-payload"]


@pytest.mark.parametrize("name", LISTS)
@pytest.mark.parametrize("value", ["x", 1, True, None, {}])
def test_every_list_field_rejects_the_wrong_type(verifier, name, value):
    env = verifier.evaluate("check_action", args_with(**{name: value}))
    assert rule_names(env) == ["malformed-payload"]


@pytest.mark.parametrize("fields", [{"urp_count": 0}, {"urp_count": 0.0}, {"under_replicated_partitions": 0}, {"phase": "Running"},
                                    {"containers_ready": True}, {"restarting_brokers": []}, {"other_brokers_restarting": False}])
def test_well_typed_telemetry_still_passes(verifier, fields):
    env = verifier.evaluate("check_action", args_with(**fields))
    assert env["result"]["verdict"] == "pass", fields


def test_unknown_telemetry_fields_stay_free_form(verifier):
    env = verifier.evaluate("check_action", args_with(collector_note={"anything": [1, "two"]}, urp_note=0.5))
    assert env["result"]["verdict"] == "pass"


# --------------------------------------------------------------------------- stale duplicates

def test_a_stale_duplicate_next_to_a_fresh_fact_is_not_listed(verifier):
    args = base_args(datetime.now(timezone.utc))
    isr = next(f for f in args["evidence"] if f["evidence_ref"]["collector_id"].endswith("isr-status"))
    stale = copy.deepcopy(isr)
    stale["id"] = "ksre:fact/isr-status-old"
    stale["observed_at"] = "2020-01-01T00:00:00Z"
    args["evidence"].append(stale)
    env = verifier.evaluate("check_action", args)
    assert env["result"]["verdict"] == "pass"
    assert env["details"]["stale_collectors"] == [] and env["details"]["missing_collectors"] == []


def test_a_collector_with_only_a_stale_fact_is_still_listed(verifier):
    args = base_args(datetime.now(timezone.utc))
    isr = next(f for f in args["evidence"] if f["evidence_ref"]["collector_id"].endswith("isr-status"))
    isr["observed_at"] = "2020-01-01T00:00:00Z"
    env = verifier.evaluate("check_action", args)
    assert env["result"]["verdict"] == "block" and rule_names(env) == ["stale-evidence"]
    assert env["details"]["stale_collectors"] == ["ksre:collector/inspect-isr-status"] and env["details"]["missing_collectors"] == []


def test_a_collector_the_evaluator_accepted_is_never_listed_as_stale_or_missing():
    from support_verifier import BROKER, ISR, OWN, action_result, args_for, verifier_with

    flagged = action_result("ready_for_execution", evidence_present=[BROKER, ISR, OWN], stale_collectors=[ISR])
    env = verifier_with(evaluate=lambda *a, **k: flagged).evaluate("check_action", args_for("KSV1-CA-001"))
    assert env["result"]["verdict"] == "pass"
    assert env["details"]["stale_collectors"] == [] and env["details"]["missing_collectors"] == []
