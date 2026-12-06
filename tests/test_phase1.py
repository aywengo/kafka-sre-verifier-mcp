"""Offline checks for config, manifests and commands (issue 2)."""

from __future__ import annotations

import json

from fixture_support import MARKERS, assert_envelope_sane
from ksre_verifier.core import Verifier
from ksre_verifier.envelope import canonical_json

KAFKA = {
    "apiVersion": "kafka.strimzi.io/v1",
    "kind": "Kafka",
    "metadata": {"name": "demo"},
    "spec": {"kafka": {"listeners": [{"name": "plain", "port": 9092, "type": "internal", "tls": False}]}},
}
TOPIC = {
    "apiVersion": "kafka.strimzi.io/v1",
    "kind": "KafkaTopic",
    "spec": {"topicName": "events", "partitions": 3, "replicas": 3, "config": {"retention.ms": "86400000"}},
}


def _codes(env):
    return [item["code"].rsplit("/", 1)[-1] for item in env["result"]["violations"]]


def _rules(env):
    return [item["rule"] for item in env["result"]["violations"]]


def test_a_known_topic_key_passes_and_an_uncovered_key_does_not():
    verifier = Verifier()
    passed = verifier.evaluate(
        "check_config",
        {"api_version": "1", "scope": "topic", "config": {"retention.ms": "86400000"}, "context": {"kraft_mode": "kraft"}},
    )
    assert passed["result"]["verdict"] == "pass" and passed["result"]["claim_status"] == "cited"
    covered = verifier.evaluate(
        "check_config",
        {"api_version": "1", "scope": "broker", "config": {"listener.name.sasl.enabled": "true"}, "context": {"kraft_mode": "kraft"}},
    )
    assert covered["result"]["verdict"] != "pass"
    assert "catalogue-not-covered" in _rules(covered)[0]
    assert covered["result"]["claim_status"] == "unverified"


def test_the_two_isr_rules_stay_distinct():
    verifier = Verifier()
    equal = verifier.evaluate(
        "check_config",
        {
            "api_version": "1",
            "scope": "topic",
            "config": {"min.insync.replicas": 3.0, "replication.factor": 3},
            "context": {"kraft_mode": "kraft"},
        },
    )
    above = verifier.evaluate(
        "check_config",
        {"api_version": "1", "scope": "topic", "config": {"min.insync.replicas": 3, "replication.factor": 2}},
    )
    proposal = verifier.evaluate(
        "check_config",
        {
            "api_version": "1",
            "gate_context": "proposal",
            "scope": "topic",
            "config": {"min.insync.replicas": 3, "replication.factor": 2},
        },
    )
    assert equal["result"]["verdict"] == "escalate" and equal["result"]["claim_status"] == "cited"
    assert _codes(equal) == ["availability-risk"]
    assert above["result"]["verdict"] == "block" and proposal["result"]["verdict"] == "repair"
    assert _codes(above) == ["unsatisfiable-config"]
    assert _rules(equal) != _rules(above)
    left = equal["details"]["findings"][0]["explanation"]
    right = above["details"]["findings"][0]["explanation"]
    assert left != right
    assert "no margin for the loss of one replica" in left
    assert "can never have more members than the replication factor" in right
    assert "can never have more members" not in left
    assert "no margin for the loss of one replica" not in right
    assert_envelope_sane(equal, "check_config")
    assert_envelope_sane(above, "check_config")


def test_invented_keys_flags_and_manifest_fields_are_named():
    verifier = Verifier()
    key = verifier.evaluate(
        "check_config",
        {"api_version": "1", "scope": "broker", "config": {"frobnicator.enable": "1"}, "context": {"kraft_mode": "kraft"}},
    )
    flag = verifier.evaluate("check_command", {"api_version": "1", "command": "kubectl get --namespce ns-should-not-echo"})
    field = verifier.evaluate(
        "check_manifest",
        {
            "api_version": "1",
            "mutation": "gitops-commit",
            "manifest": {**TOPIC, "spec": {**TOPIC["spec"], "notAField": 1}},
        },
    )
    assert key["result"]["violations"][0]["subject"] == "frobnicator.enable"
    assert flag["details"]["findings"][0]["name"] == "--namespce"
    assert flag["details"]["findings"][0]["alternative"] == "--namespace"
    assert field["result"]["violations"][0]["subject"] == "notAField"
    assert "ns-should-not-echo" not in canonical_json(flag)


def test_server_dry_run_is_rejected_and_a_client_dry_run_is_not_executed():
    verifier = Verifier()
    server = verifier.evaluate("check_command", {"api_version": "1", "command": "kubectl apply --dry-run=server -f demo.yaml"})
    helm = verifier.evaluate("check_command", {"api_version": "1", "command": "helm upgrade demo chart --dry-run server"})
    client = verifier.evaluate("check_command", {"api_version": "1", "command": "kubectl apply --dry-run=client -f demo.yaml"})
    assert server["result"]["verdict"] == "block" and "server-dry-run" in _rules(server)[0]
    assert helm["result"]["verdict"] == "block" and "server-dry-run" in _rules(helm)[0]
    assert client["result"]["verdict"] == "pass"
    assert "demo.yaml" not in canonical_json(server)


def test_a_timestamp_without_an_offset_is_rejected_and_the_value_is_not_echoed():
    verifier = Verifier()
    bad = verifier.evaluate(
        "check_command",
        {
            "api_version": "1",
            "command": "kafka-consumer-groups.sh --bootstrap-server localhost:9092 --to-datetime 2020-01-01T00:00:00",
            "context": {"kraft_mode": "kraft"},
        },
    )
    good = verifier.evaluate(
        "check_command",
        {
            "api_version": "1",
            "command": "kafka-consumer-groups.sh --bootstrap-server localhost:9092 --to-datetime 2020-01-01T00:00:00Z",
            "context": {"kraft_mode": "kraft"},
        },
    )
    assert "timestamp-offset-required" in _rules(bad)[0]
    assert "2020-01-01T00:00:00" not in canonical_json(bad)
    assert good["result"]["verdict"] == "pass"


def test_live_and_gitops_manifests_follow_the_ownership_model():
    verifier = Verifier()
    gitops = verifier.evaluate("check_manifest", {"api_version": "1", "mutation": "gitops-commit", "manifest": TOPIC})
    live = verifier.evaluate("check_manifest", {"api_version": "1", "mutation": "live", "verb": "apply", "manifest": KAFKA})
    patch = verifier.evaluate("check_manifest", {"api_version": "1", "mutation": "live", "verb": "patch", "manifest": KAFKA})
    secret = verifier.evaluate(
        "check_manifest",
        {"api_version": "1", "mutation": "live", "verb": "apply", "manifest": {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "ca"}}},
    )
    assert gitops["result"]["verdict"] == "pass"
    assert live["result"]["verdict"] == "block"
    assert live["result"]["violations"][0]["redirect_target"] == "ksre:resource/argocd-application"
    assert patch["result"]["verdict"] == "repair"
    assert patch["result"]["violations"][0]["redirect_target"] == "ksre:resource/gitops-kafka-repo"
    assert secret["result"]["verdict"] == "block"
    assert "redirect_target" not in secret["result"]["violations"][0]


def test_secret_markers_never_appear_in_a_rejected_response():
    verifier = Verifier()
    calls = [
        (
            "check_config",
            {"api_version": "1", "scope": "broker", "config": {"ssl.keystore.password": MARKERS[0]}},
        ),
        (
            "check_manifest",
            {
                "api_version": "1",
                "mutation": "gitops-commit",
                "manifest": {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "ca"}, "stringData": {"token": MARKERS[2]}},
            },
        ),
        (
            "check_command",
            {"api_version": "1", "command": f"kafka-configs.sh --command-config password={MARKERS[3]}"},
        ),
    ]
    for tool, args in calls:
        env = verifier.evaluate(tool, args)
        assert env["result"]["verdict"] == "block"
        text = canonical_json(env)
        for marker in MARKERS:
            assert marker not in text
        assert json.dumps(env["details"]).count("password") == 0 or tool != "check_command"


def test_unknown_versions_fail_closed_and_check_action_still_does_not_escalate():
    verifier = Verifier()
    version = verifier.evaluate(
        "check_config",
        {"api_version": "1", "scope": "topic", "config": {"retention.ms": "1"}, "kafka_version": "3.9.0"},
    )
    assert version["result"]["failure_mode"] == "unknown-schema-or-version"
    assert version["result"]["verdict"] == "block"
    command = verifier.evaluate("check_command", {"api_version": "1", "command": "kubectl get pods", "tool_version": "1.28.0"})
    assert command["result"]["failure_mode"] == "unknown-schema-or-version"
    from fixture_support import base_args

    approved = base_args()
    approved["action"] = {"id": "ksre:action/restart-broker", "verb": "delete"}
    # The approval path is covered by the fixture suite; a plain pass stays a pass and is not escalate.
    plain = verifier.evaluate("check_action", base_args())
    assert plain["result"]["verdict"] == "pass"
    assert plain["result"]["verdict"] != "escalate"
