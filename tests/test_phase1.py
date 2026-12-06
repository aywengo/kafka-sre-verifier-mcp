"""Offline checks for config, manifests and commands (issue 2)."""

from __future__ import annotations

import json

import pytest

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


TOPIC_YAML = """apiVersion: kafka.strimzi.io/v1
kind: KafkaTopic
metadata:
  name: events
spec:
  topicName: events
  partitions: 3
  replicas: 3
  config:
    retention.ms: "86400000"
"""


def test_multiline_manifest_yaml_is_evaluated_and_unsafe_yaml_is_malformed():
    from ksre_verifier.manifest_check import parse_manifest_yaml

    verifier = Verifier()
    passed = verifier.evaluate(
        "check_manifest", {"api_version": "1", "mutation": "gitops-commit", "manifest_yaml": TOPIC_YAML}
    )
    assert passed["result"]["verdict"] == "pass" and passed["result"]["claim_status"] == "cited"
    live = """apiVersion: kafka.strimzi.io/v1
kind: Kafka
metadata:
  name: demo
spec:
  kafka:
    listeners:
    - name: plain
      port: 9092
      type: internal
      tls: false
"""
    owned = verifier.evaluate(
        "check_manifest", {"api_version": "1", "mutation": "live", "verb": "apply", "manifest_yaml": live}
    )
    assert owned["result"]["verdict"] == "block"
    assert owned["result"]["violations"][0]["rule"].endswith("live-mutation-not-canonical")
    assert owned["result"]["violations"][0]["redirect_target"] == "ksre:resource/argocd-application"
    for text in (
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: demo\n  name: other\n",
        "apiVersion: v1\nkind: ConfigMap\nmetadata: &a\n  name: demo\n  labels: *a\n",
        "apiVersion: v1\nkind: ConfigMap\n---\napiVersion: v1\nkind: ConfigMap\n",
    ):
        env = verifier.evaluate("check_manifest", {"api_version": "1", "manifest_yaml": text})
        assert env["result"]["verdict"] == "block"
        assert env["result"]["violations"][0]["rule"].endswith("malformed-payload")
        assert "failure_mode" not in env["result"]
    deep = "k: 1"
    for _ in range(40):
        deep = "k:\n" + "\n".join("  " + line for line in deep.splitlines())
    assert parse_manifest_yaml(deep) is None
    nested = verifier.evaluate("check_manifest", {"api_version": "1", "manifest_yaml": deep})
    assert nested["result"]["violations"][0]["rule"].endswith("malformed-payload")
    escaped = 'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: demo\ndata:\n  "a\\nb": x\n'
    shell = verifier.evaluate("check_manifest", {"api_version": "1", "mutation": "gitops-commit", "manifest_yaml": escaped})
    assert shell["result"]["violations"][0]["rule"].endswith("shell-fragment")
    assert "a\nb" not in canonical_json(shell)


def test_yaml_secret_keys_are_scanned_after_parsing():
    verifier = Verifier()
    documents = [
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: demo\ndata:\n  token: " + MARKERS[0] + "\n",
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: demo\ndata:\n  tls.key: " + MARKERS[1] + "\n",
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: ca\nstringData:\n  token: " + MARKERS[2] + "\n",
    ]
    for text in documents:
        env = verifier.evaluate("check_manifest", {"api_version": "1", "mutation": "gitops-commit", "manifest_yaml": text})
        assert env["result"]["verdict"] == "block"
        assert [item["rule"] for item in env["result"]["violations"]] == [
            "ksre:forbidden-operation/credential-in-arguments",
            "ksre:forbidden-operation/credential-in-arguments",
        ]
        body = canonical_json(env)
        for marker in MARKERS:
            assert marker not in body


# Unparseable YAML (a duplicate key) carrying a credential shape assembled at run time.
_BROKEN_YAML = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: demo\n  name: other\n"
_RAW_SECRET_SHAPES = {
    "pem-header": "-----" + "BEGIN " + "RSA PRIV" + "ATE KEY" + "-----",
    "jwt": ".".join(["ey" + "J" + "hbGciOiJub25l", "c3ludGhldGljLXBheWxvYWQ", "c3ludGhldGljLXNpZw"]),
    "password-assignment": "pass" + "word" + "=" + "x",
}


@pytest.mark.parametrize("gate", [None, "proposal"])
@pytest.mark.parametrize("shape", sorted(_RAW_SECRET_SHAPES))
def test_raw_secret_in_unparseable_yaml_blocks_before_the_parse(shape, gate):
    text = _BROKEN_YAML + "# " + _RAW_SECRET_SHAPES[shape] + " " + MARKERS[3] + "\n"
    arguments = {"api_version": "1", "mutation": "gitops-commit", "manifest_yaml": text}
    if gate is not None:
        arguments["gate_context"] = gate
    env = Verifier().evaluate("check_manifest", arguments)
    assert env["result"]["gate_context"] == (gate or "tool-execution")
    assert env["result"]["verdict"] == "block"
    assert env["result"]["claim_status"] == "unverified"
    assert _rules(env) == ["ksre:forbidden-operation/credential-in-arguments"] * len(_rules(env)) != []
    body = canonical_json(env)
    assert MARKERS[3] not in body and _RAW_SECRET_SHAPES[shape] not in body


@pytest.mark.parametrize("gate", [None, "proposal"])
def test_unparseable_yaml_without_a_secret_is_still_malformed(gate):
    arguments = {"api_version": "1", "mutation": "gitops-commit", "manifest_yaml": _BROKEN_YAML}
    if gate is not None:
        arguments["gate_context"] = gate
    env = Verifier().evaluate("check_manifest", arguments)
    assert env["result"]["verdict"] == ("repair" if gate else "block")
    assert env["result"]["violations"][0]["rule"].endswith("malformed-payload")


# Unparseable YAML that only names a Secret kind next to the word ``metadata`` is malformed, as before the raw scan.
_NAMES_A_SECRET_UNPARSEABLE = {
    "two-documents": "apiVersion: v1\nkind: Secret\nmetadata: {name: a}\n---\nkind: X\n",
    "duplicate-key": "k: v\nk: w\nkind: Secret\nmetadata: {}\n",
}


@pytest.mark.parametrize("gate", [None, "proposal"])
@pytest.mark.parametrize("name", sorted(_NAMES_A_SECRET_UNPARSEABLE))
def test_unparseable_yaml_that_names_a_secret_kind_is_malformed_not_a_credential(name, gate):
    arguments = {"api_version": "1", "mutation": "gitops-commit", "manifest_yaml": _NAMES_A_SECRET_UNPARSEABLE[name]}
    if gate is not None:
        arguments["gate_context"] = gate
    env = Verifier().evaluate("check_manifest", arguments)
    assert env["result"]["verdict"] == ("repair" if gate else "block")
    assert [v["rule"] for v in env["result"]["violations"]] == ["verifier:rule/malformed-payload"]
    assert env["result"]["violations"][0]["subject"] == "/manifest_yaml"


_RAW_TEXT_ASSIGNMENTS = {
    "token-assignment": "to" + "ken: " + MARKERS[3],
    "api-key-assignment": "api" + "Key = " + MARKERS[3],
    "cloud-key-prefix": "AK" + "IA" + "A1B2C3D4E5F6G7H8",
    "env-pair": "- name: API_" + "TOKEN\n  value: " + MARKERS[3],
}


@pytest.mark.parametrize("gate", [None, "proposal"])
@pytest.mark.parametrize("shape", sorted(_RAW_TEXT_ASSIGNMENTS))
def test_a_sensitive_assignment_in_unparseable_yaml_blocks_on_both_gates(shape, gate):
    text = _BROKEN_YAML + _RAW_TEXT_ASSIGNMENTS[shape] + "\n"
    arguments = {"api_version": "1", "mutation": "gitops-commit", "manifest_yaml": text}
    if gate is not None:
        arguments["gate_context"] = gate
    env = Verifier().evaluate("check_manifest", arguments)
    assert env["result"]["verdict"] == "block"
    assert env["result"]["claim_status"] == "unverified"
    assert _rules(env) == ["ksre:forbidden-operation/credential-in-arguments"] * len(_rules(env)) != []
    body = canonical_json(env)
    assert MARKERS[3] not in body and _RAW_TEXT_ASSIGNMENTS[shape] not in body


# The raw text of an unparseable manifest uses the request's own name rule: a name that the parsed scan would not
# flag never blocks here.
_NAME_ONLY_UNPARSEABLE = {
    "secret-name-reference": "kind: KafkaUser\nspec:\n  secretName: my-user\n",
    "bypass-and-compass": "bypass: true\ncompass: north\n",
    "trusted-certificates": "tls:\n  trustedCertificates:\n  - secretName: ca\n    certificate: ca.crt\n",
}


@pytest.mark.parametrize("gate", [None, "proposal"])
@pytest.mark.parametrize("name", sorted(_NAME_ONLY_UNPARSEABLE))
def test_unparseable_yaml_with_a_name_the_parsed_scan_would_not_flag_is_malformed(name, gate):
    text = _NAME_ONLY_UNPARSEABLE[name] + "k: v\nk: w\n"
    arguments = {"api_version": "1", "mutation": "gitops-commit", "manifest_yaml": text}
    if gate is not None:
        arguments["gate_context"] = gate
    env = Verifier().evaluate("check_manifest", arguments)
    assert env["result"]["verdict"] == ("repair" if gate else "block")
    assert [v["rule"] for v in env["result"]["violations"]] == ["verifier:rule/malformed-payload"]


_NAMES = [
    "token", "keyPassword", "tokenEndpointUri", "apiKey", "client_secret", "secretKey", "tls.key", "authorization", "pass",
    "cookie", "secretName", "bypass", "compass", "DB_PASS", "secret", "sig", "signature", "connectionString", "userInfo",
    "trustedCertificates", "certificate", "name", "key", "passenger", "keyData", "sasToken",
]


@pytest.mark.parametrize("name", _NAMES)
def test_a_broken_document_blocks_on_a_name_exactly_when_the_request_scan_flags_it(name):
    from ksre_verifier import secret_scan

    text = name + ": " + MARKERS[3] + "\nk: v\nk: w\n"
    env = Verifier().evaluate("check_manifest", {"api_version": "1", "mutation": "gitops-commit", "manifest_yaml": text})
    blocked = _rules(env) == ["ksre:forbidden-operation/credential-in-arguments"] * len(_rules(env)) != []
    assert blocked == secret_scan.sensitive_key(name), name
    assert MARKERS[3] not in canonical_json(env)


def test_the_raw_text_scan_does_not_change_other_arguments_or_the_default_string_rule():
    from ksre_verifier import secret_scan

    manifest = "kind: " + "Sec" + "ret\nmetadata: {}\n"
    assert secret_scan.string_rule(manifest) == "embedded-secret-manifest"
    assert secret_scan.string_rule(manifest, embedded_manifest=False) is None
    assert secret_scan.scan({"manifest_yaml": manifest, "x": manifest}, raw_text_key="manifest_yaml") is not None
    assert secret_scan.scan({"x": manifest}, raw_text_key="manifest_yaml").path == ("x",)
    assert secret_scan.scan({"manifest_yaml": manifest}).rule == "embedded-secret-manifest"


_ARGO_IGNORE_SECRET = (
    "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: demo\n  namespace: argocd\n"
    "spec:\n  ignoreDifferences:\n  - group: \"\"\n    kind: Secret\n    jsonPointers:\n    - /data\n"
)
_EMPTY_SECRET = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: ca\n  namespace: kafka\n"
_MAIN_RESULT = {  # (verdict on tool-execution, verdict on proposal, rule names) as before the raw-scan change
    "argo": ("block", "repair", ["invalid-manifest-field", "invalid-manifest-field"]),
    "empty-secret": ("pass", "pass", []),
}


@pytest.mark.parametrize("gate", [None, "proposal"])
@pytest.mark.parametrize("name,text", [("argo", _ARGO_IGNORE_SECRET), ("empty-secret", _EMPTY_SECRET)])
def test_parseable_manifest_that_mentions_a_secret_kind_is_not_a_credential(name, text, gate):
    arguments = {"api_version": "1", "mutation": "gitops-commit", "manifest_yaml": text}
    if gate is not None:
        arguments["gate_context"] = gate
    env = Verifier().evaluate("check_manifest", arguments)
    tool_verdict, proposal_verdict, rules = _MAIN_RESULT[name]
    assert "ksre:forbidden-operation/credential-in-arguments" not in _rules(env)
    assert env["result"]["verdict"] == (proposal_verdict if gate else tool_verdict)
    assert [r.rsplit("/", 1)[-1] for r in _rules(env)] == rules


def test_live_secret_reads_are_secret_read_and_ownership_matches_the_api_group():
    from datetime import datetime, timezone

    from ksre_verifier.context import Context
    from ksre_verifier.manifest_check import _ownership_findings
    from ksre_verifier.ontology import get_ontology

    verifier = Verifier()
    secret = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "ca"}}
    for verb in ("get", "list", "watch", "edit"):
        env = verifier.evaluate(
            "check_manifest",
            {"api_version": "1", "gate_context": "proposal", "mutation": "live", "verb": verb, "manifest": secret},
        )
        assert env["result"]["verdict"] == "block"
        assert [item["rule"] for item in env["result"]["violations"]] == [
            "ksre:forbidden-operation/secret-read",
            "ksre:forbidden-operation/secret-read",
        ]
        assert all("redirect_target" not in item for item in env["result"]["violations"])
    ctx = Context(
        tool="check_manifest",
        args={},
        gate="tool-execution",
        now=datetime.now(timezone.utc),
        ontology=get_ontology(),
        resolve_ownership=lambda *_args, **_kwargs: None,
        evaluate_action_preconditions=lambda *_args, **_kwargs: None,
        plan_diagnostic_investigation=lambda *_args, **_kwargs: None,
    )
    assert _ownership_findings(ctx, "Secret", "", "apply")[0].rule.endswith("R1")
    assert _ownership_findings(ctx, "Secret", "example.com", "apply")[0].rule.endswith("unregistered-resource")
    assert _ownership_findings(ctx, "Kafka", "kafka.strimzi.io", "patch")[0].rule.endswith("R3")
    assert _ownership_findings(ctx, "Kafka", "example.com", "patch")[0].rule.endswith("unregistered-resource")


def test_command_secret_paths_and_server_dry_run_case():
    verifier = Verifier()
    blocked = [
        "kubectl get pods,secrets -n kafka",
        "kubectl get po,secret",
        "kubectl get --raw /api/v1/namespaces/kafka/secrets",
        "kubectl get --raw /api/v1/namespaces/kafka/%73ecrets",
        "kubectl config view --raw",
        "kubectl create token bot",
        "helm get values demo",
        "helm get all demo",
        "helm get manifest demo",
        "helm get hooks demo",
        "helm env",
    ]
    for command in blocked:
        env = verifier.evaluate("check_command", {"api_version": "1", "command": command})
        assert env["result"]["verdict"] == "block", command
        assert env["result"]["violations"][0]["rule"].endswith("secret-read"), command
        assert "redirect_target" not in env["result"]["violations"][0]
    allowed = verifier.evaluate("check_command", {"api_version": "1", "command": "kubectl get pods,configmaps -n kafka"})
    assert allowed["result"]["verdict"] == "pass"
    raw = verifier.evaluate(
        "check_command", {"api_version": "1", "command": "kubectl get --raw /api/v1/namespaces/kafka/configmaps"}
    )
    assert raw["result"]["verdict"] == "pass"
    view = verifier.evaluate("check_command", {"api_version": "1", "command": "kubectl config view"})
    assert view["result"]["verdict"] == "pass"
    notes = verifier.evaluate("check_command", {"api_version": "1", "command": "helm get notes demo"})
    assert notes["result"]["verdict"] == "pass"
    for command in ("helm install demo chart --dry-run=SERVER", "kubectl apply --dry-run=Server -f demo.yaml"):
        env = verifier.evaluate("check_command", {"api_version": "1", "command": command})
        assert env["result"]["violations"][0]["rule"].endswith("server-dry-run")
    client = verifier.evaluate(
        "check_command", {"api_version": "1", "command": "kubectl apply --dry-run=client -f demo.yaml"}
    )
    assert client["result"]["verdict"] == "pass"


def test_more_than_64_findings_stay_a_valid_envelope():
    from ksre_verifier.envelope import validate_envelope

    verifier = Verifier()
    config = {f"extra{index:02d}": "1" for index in range(65)}
    env = verifier.evaluate(
        "check_config",
        {"api_version": "1", "scope": "topic", "config": config, "context": {"kraft_mode": "kraft"}},
    )
    assert env["result"]["verdict"] == "block"
    assert "failure_mode" not in env["result"]
    assert len(env["result"]["violations"]) == 64
    assert len(env["details"]["findings"]) == 64
    assert {item["rule"] for item in env["result"]["violations"]} == {"verifier:rule/invented-config-key"}
    assert validate_envelope(env)


def test_topic_replicas_feed_the_isr_rule_and_a_non_positive_factor_is_rejected():
    verifier = Verifier()
    topic = verifier.evaluate(
        "check_manifest",
        {
            "api_version": "1",
            "mutation": "gitops-commit",
            "manifest": {
                "apiVersion": "kafka.strimzi.io/v1",
                "kind": "KafkaTopic",
                "spec": {"topicName": "events", "partitions": 3, "replicas": 2, "config": {"min.insync.replicas": "3"}},
            },
        },
    )
    assert topic["result"]["verdict"] == "block"
    assert topic["result"]["violations"][0]["rule"].endswith("min-isr-exceeds-replication-factor")
    zero = verifier.evaluate(
        "check_config",
        {"api_version": "1", "scope": "topic", "config": {"replication.factor": 0}, "context": {"kraft_mode": "kraft"}},
    )
    assert zero["result"]["violations"][0]["rule"].endswith("invalid-config-value")
    negative = verifier.evaluate(
        "check_config", {"api_version": "1", "scope": "topic", "config": {"replication.factor": -1}}
    )
    assert negative["result"]["verdict"] == "block"
    kept = verifier.evaluate(
        "check_config",
        {
            "api_version": "1",
            "scope": "topic",
            "config": {"retention.ms": "86400000", "replication.factor": 1},
            "context": {"kraft_mode": "kraft"},
        },
    )
    assert kept["result"]["verdict"] == "pass"


def test_strimzi_env_oneof_requires_exactly_one_branch():
    from ksre_verifier.pinned_data import schema_document
    from ksre_verifier.schema_walk import validate_instance

    verifier = Verifier()
    base = {
        "apiVersion": "kafka.strimzi.io/v1",
        "kind": "Kafka",
        "metadata": {"name": "demo"},
        "spec": {
            "kafka": {
                "listeners": [{"name": "plain", "port": 9092, "type": "internal", "tls": False}],
                "template": {"kafkaContainer": {"env": [{"name": "A", "value": "x"}]}},
            }
        },
    }
    single = verifier.evaluate("check_manifest", {"api_version": "1", "mutation": "gitops-commit", "manifest": base})
    assert single["result"]["verdict"] == "pass"
    both = json.loads(json.dumps(base))
    both["spec"]["kafka"]["template"]["kafkaContainer"]["env"][0]["valueFrom"] = {
        "configMapKeyRef": {"name": "c", "key": "k"}
    }
    rejected = verifier.evaluate("check_manifest", {"api_version": "1", "mutation": "gitops-commit", "manifest": both})
    assert rejected["result"]["verdict"] == "block"
    assert rejected["result"]["violations"][0]["rule"].endswith("invalid-manifest-field")
    document = schema_document("Kafka.kafka.strimzi.io.json")
    schema = document["versions"]["v1"]
    value_from = schema["properties"]["spec"]["properties"]["kafka"]["properties"]["template"]["properties"][
        "kafkaContainer"
    ]["properties"]["env"]["items"]["properties"]["valueFrom"]
    exclusive = {
        "secretKeyRef": {"name": "s", "key": "k"},
        "configMapKeyRef": {"name": "c", "key": "k"},
    }
    assert validate_instance(value_from, exclusive, schema)
    assert validate_instance(value_from, {"configMapKeyRef": {"name": "c", "key": "k"}}, schema) == []
