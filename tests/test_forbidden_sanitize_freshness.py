"""Forbidden operations (4.2), path sanitisation, freshness ceilings (5.4), verb sets (5.0)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from ksre_verifier import forbidden
from ksre_verifier.actions_check import VERB_SETS, declared_target_kinds, verb_set
from ksre_verifier.freshness import effective_max_age, parse_timestamp, prepare_fact
from ksre_verifier.sanitize import sanitize_path


def req(verb, kind):
    return {"action": {"verb": verb}, "target": {"kind": kind}}


@pytest.mark.parametrize("verb", ["get", "list", "watch", "edit", "GET", "Edit"])
@pytest.mark.parametrize("kind", ["Secret", "secrets", "SECRETS", "v1/Secret", "core/v1/secrets", "Secret.v1", "secrets.core"])
def test_secret_read(verb, kind):
    assert forbidden.check(req(verb, kind)) == forbidden.SECRET_READ


@pytest.mark.parametrize("verb", ["patch", "apply", "delete", "create", "replace"])
def test_mutating_verbs_on_secrets_are_not_forbidden_here(verb):
    assert forbidden.check(req(verb, "Secret")) is None


@pytest.mark.parametrize("verb", ["exec", "attach", "debug", "cp", "EXEC"])
@pytest.mark.parametrize("kind", ["Pod", "Secret", 7, None])
def test_code_execution_on_any_kind(verb, kind):
    assert forbidden.check(req(verb, kind)) == forbidden.CODE_EXECUTION


@pytest.mark.parametrize("kind", ["SecretStore", "Pod", "", None, 3, "v1/ConfigMap", "mysecrets.example"])
def test_non_secret_kinds_can_be_read(kind):
    assert forbidden.check(req("get", kind)) is None


@pytest.mark.parametrize("args", [{}, {"action": "get"}, {"action": {}}, {"action": {"verb": 3}}, {"action": {"id": "x"}}])
def test_no_string_verb_means_no_forbidden_check(args):
    assert forbidden.check(args) is None


def test_sanitize_keeps_declared_names_and_indexes():
    assert sanitize_path("check_action", ["target", "kind"]) == "/target/kind"
    assert sanitize_path("check_action", ["evidence", 3, "observed_at"]) == "/evidence/3/observed_at"
    assert sanitize_path("check_action", ["evidence", 0, "ownership_observation", "owned_live_resource"]) == (
        "/evidence/0/ownership_observation/owned_live_resource"
    )
    assert sanitize_path("plan_diagnostics", ["symptom"]) == "/symptom"


def test_sanitize_replaces_everything_else():
    assert sanitize_path("check_action", ["KSRE-KEY"]) == "/*"
    assert sanitize_path("check_action", ["evidence", 0, "password"]) == "/evidence/0/*"
    assert sanitize_path("check_action", ["evidence", 0, "evidence_ref", "ref"]) == "/evidence/0/evidence_ref/*"
    assert sanitize_path("check_action", ["evidence", 0, "ownership_observation", "git_source", "x"]) == (
        "/evidence/0/ownership_observation/git_source/*"
    )
    assert sanitize_path("check_action", ["target", "evidence"]) == "/target/*"
    assert sanitize_path("check_action", ["target", "*", "kind"]) == "/target/*/*"
    assert sanitize_path("plan_diagnostics", ["target"]) == "/*"
    assert sanitize_path("check_action", []) is None
    assert sanitize_path("nonexistent", ["a"]) == "/*"


def test_freshness_ceilings():
    own = "ksre:collector/inspect-resource-ownership"
    drift = "ksre:collector/inspect-argocd-sync-drift"
    other = "ksre:collector/inspect-isr-status"
    assert effective_max_age(own, None) == 300
    assert effective_max_age(own, 3600) == 3600
    assert effective_max_age(drift, 3600) == 3600
    assert effective_max_age(drift, 10) == 10
    assert effective_max_age(other, None) == 300
    assert effective_max_age(other, 600) == 300
    assert effective_max_age(other, 30) == 30
    assert effective_max_age(other, 3600) == 300


def test_prepare_fact_clamps_a_copy():
    fact = {"observed_at": "2026-01-01T01:00:00+01:00", "max_age_seconds": 3600,
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"}}
    prepared = prepare_fact(fact)
    assert prepared["max_age_seconds"] == 300
    assert fact["max_age_seconds"] == 3600
    assert prepared["observed_at"] == "2026-01-01T00:00:00+00:00"


@pytest.mark.parametrize("value,ok", [
    ("2026-01-01T00:00:00Z", True), ("2026-01-01T00:00:00.123456789Z", True), ("2026-01-01T00:00:00+05:30", True),
    ("2026-01-01T00:00:00", False), ("2026-13-01T00:00:00Z", False), ("2026-02-30T00:00:00Z", False),
    ("2026-01-01T24:00:00Z", False), ("2026-01-01T00:00:60Z", False), ("2026-01-01T00:00:00+24:00", False),
    ("2026-01-01 00:00:00Z", False), ("2026-01-01T00:00:00Z\n", False), (5, False), (None, False),
])
def test_parse_timestamp(value, ok):
    assert (parse_timestamp(value) is not None) is ok


def test_parse_timestamp_is_utc():
    parsed = parse_timestamp("2026-01-01T02:00:00+02:00")
    assert parsed == datetime(2026, 1, 1, tzinfo=timezone.utc) and parsed.utcoffset() == timedelta(0)


def test_verb_sets():
    assert verb_set("ksre:action/delete-broker-pvc") == ("delete",)
    assert verb_set("ksre:action/restart-broker") == ("delete",)
    assert verb_set("ksre:action/overwrite-ca-secret") == ("patch", "apply", "replace", "delete", "create")
    assert verb_set("ksre:action/patch-gitops-managed-cr") == ("patch", "edit", "apply", "replace")
    for other in ("ksre:action/delete-topic", "ksre:action/reset-consumer-offsets", "ksre:action/enable-unclean-leader-election"):
        assert verb_set(other) == ("patch", "edit", "apply", "replace", "delete", "create")
    assert len(VERB_SETS) == 4


def test_declared_target_kinds_accepts_strings_and_tuples():
    assert declared_target_kinds("ksre:action/restart-broker") == ("Pod",)
    assert declared_target_kinds("ksre:action/enable-unclean-leader-election") == ("Kafka", "KafkaTopic")
    assert declared_target_kinds("ksre:action/unknown") is None
