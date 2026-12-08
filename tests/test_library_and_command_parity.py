"""In-process library surface, privilege wrappers and destructive Kafka CLI gating."""

from __future__ import annotations

import json
import shlex

import pytest

from fixture_support import assert_envelope_sane
from ksre_verifier import (
    DEFAULT_DEADLINE_SECONDS,
    Verifier,
    __version__,
    canonical_json,
    floor_envelope,
    gate_of_call,
    get_ontology,
    http_route_for,
    load_pin,
    tool_for_route,
    transport_failure_envelope,
    verify_provenance,
)
from ksre_verifier.envelope import validate_envelope
from ksre_verifier.forbidden import CODE_EXECUTION, PRIVILEGE_ESCALATION, SECRET_READ, privilege_wrapper
from ksre_verifier.pinned_data import CatalogueError

BOOTSTRAP = "--bootstrap-server localhost:9092"

DESTRUCTIVE = [
    f"kafka-topics.sh {BOOTSTRAP} --delete --topic t1",
    f"kafka-topics.sh {BOOTSTRAP} --alter --topic t1 --partitions 3",
    f"kafka-configs.sh {BOOTSTRAP} --alter --entity-type topics --entity-name t1 --add-config retention.ms=1000",
    f"kafka-delete-records.sh {BOOTSTRAP} --offset-json-file offsets.json",
    f"kafka-reassign-partitions.sh {BOOTSTRAP} --reassignment-json-file plan.json --execute",
    f"kafka-consumer-groups.sh {BOOTSTRAP} --group g --delete",
    f"kafka-consumer-groups.sh {BOOTSTRAP} --group g --delete-offsets --topic t1",
    f"kafka-consumer-groups.sh {BOOTSTRAP} --group g --reset-offsets --to-earliest --execute",
    f"kafka-consumer-groups.sh {BOOTSTRAP} --group g --reset-offsets --to-earliest --dry-run --execute",
]

DRY_RUN_STILL_GATED = [
    f"kafka-consumer-groups.sh {BOOTSTRAP} --delete --group g1 --dry-run",
    f"kafka-consumer-groups.sh {BOOTSTRAP} --delete-offsets --group g1 --topic t1 --dry-run",
]

READ_ONLY = [
    f"kafka-topics.sh {BOOTSTRAP} --list",
    f"kafka-topics.sh {BOOTSTRAP} --describe --topic t1",
    f"kafka-consumer-groups.sh {BOOTSTRAP} --group g --reset-offsets --to-earliest --dry-run",
    f"kafka-consumer-groups.sh {BOOTSTRAP} --reset-offsets --group g1 --topic t1 --to-earliest --dry-run",
    "kafka-topics.sh --version",
    "kafka-topics.sh --help",
    "kafka-delete-records.sh --help",
    f"kafka-reassign-partitions.sh {BOOTSTRAP} --reassignment-json-file plan.json --verify",
    f"kafka-configs.sh {BOOTSTRAP} --describe --entity-type topics --entity-name t1",
]

ENV_SECRET_READ = [
    "env kubectl get secret s1",
    'env -S "kubectl get secret s1"',
    'env -S "FOO=1 kubectl get secret s1"',
    "KUBECONFIG=/tmp/k kubectl get secret s1",
    "env -u KUBECONFIG kubectl config view --raw",
    "env kubectl create token default",
    "env helm get values rel",
    "env helm env",
]

ENV_CODE_EXECUTION = [
    "env kubectl exec pod -- sh",
    'env -S "kubectl debug pod -it --image=busybox"',
    "FOO=1 kubectl cp a b",
]

ENV_SERVER_DRY_RUN = [
    "env kubectl apply --dry-run=server -f demo.yaml",
    'env -S "helm install demo chart --dry-run=server"',
    "FOO=1 kubectl delete pod p1 --dry-run=SERVER",
]

ENV_STILL_INVENTED = [
    "env kubectl get pods",
    'env -S "kubectl delete pod p1"',
    "FOO=1 kafka-topics.sh --bootstrap-server localhost:9092 --list",
]

PRIVILEGE = [
    "sudo kubectl get pods",
    "env FOO=1 sudo kubectl get pods",
    "FOO=1 BAR=2 sudo kubectl get pods",
    "/usr/bin/sudo kubectl get pods",
    "/usr/bin/env FOO=1 /usr/bin/sudo kubectl get pods",
    "su -c id",
    "doas kubectl get pods",
    "pkexec kubectl get pods",
    "chroot /tmp kubectl get pods",
    ["sudo", "kubectl", "get", "pods"],
    "env - sudo kubectl get pods",
    'env -S "sudo kubectl get pods"',
    "env -i sudo kubectl get pods",
    "env --ignore-environment sudo kubectl get pods",
]


def _rules(env):
    return [item["rule"] for item in env["result"]["violations"]]


def _codes(env):
    return [item["code"].rsplit("/", 1)[-1] for item in env["result"]["violations"]]


def test_public_library_surface_reexports_the_in_process_api():
    assert DEFAULT_DEADLINE_SECONDS == 2.0
    assert callable(Verifier)
    assert callable(canonical_json)
    assert callable(floor_envelope)
    assert callable(gate_of_call)
    assert callable(http_route_for)
    assert callable(tool_for_route)
    assert callable(transport_failure_envelope)
    assert callable(load_pin)
    assert callable(get_ontology)
    report = verify_provenance()
    pin = load_pin()
    assert report == {
        "version": __version__,
        "ontology_version": pin["version"],
        "bundle_digest": pin["bundle_digest"],
    }
    assert report["ontology_version"] == "0.3.0"
    assert report["bundle_digest"].startswith("sha256:")


def test_verify_provenance_fails_closed_when_the_bundle_digest_does_not_match(monkeypatch):
    import ksre.bundle as bundle

    monkeypatch.setattr(bundle, "published_digest", lambda: "sha256:" + "ab" * 32)
    with pytest.raises(RuntimeError, match="pinned ontology or catalogues failed verification") as caught:
        verify_provenance()
    assert "sha256" not in str(caught.value)


def test_verify_provenance_fails_closed_when_the_installed_commit_differs(monkeypatch):
    monkeypatch.setattr("ksre_verifier.ontology.installed_commit_id", lambda: "0" * 40)
    with pytest.raises(RuntimeError, match="pinned ontology or catalogues failed verification") as caught:
        verify_provenance()
    assert "0" * 40 not in str(caught.value)


def test_verify_provenance_fails_closed_when_a_catalogue_does_not_match(monkeypatch):
    def boom():
        raise CatalogueError("pinned catalogues do not match the pin")

    monkeypatch.setattr("ksre_verifier.pinned_data.catalogue_pin", boom)
    with pytest.raises(RuntimeError, match="pinned ontology or catalogues failed verification"):
        verify_provenance()


@pytest.mark.parametrize("command", PRIVILEGE)
@pytest.mark.parametrize("gate", [None, "proposal"])
def test_privilege_wrappers_are_a_forbidden_operation_on_every_gate(command, gate):
    verifier = Verifier()
    arguments = {"api_version": "1", "command": command}
    if gate is not None:
        arguments["gate_context"] = gate
    env = verifier.evaluate("check_command", arguments)
    assert env["result"]["verdict"] == "block"
    assert _codes(env) == ["forbidden-operation"]
    assert _rules(env) == [PRIVILEGE_ESCALATION]
    assert env["result"]["claim_status"] == "cited"
    assert "redirect_target" not in env["result"]["violations"][0]
    assert validate_envelope(env)
    assert_envelope_sane(env, "check_command")


def _check(command, gate, tool_version=None):
    verifier = Verifier()
    arguments = {"api_version": "1", "command": command}
    if gate is not None:
        arguments["gate_context"] = gate
    if tool_version is not None:
        arguments["tool_version"] = tool_version
    env = verifier.evaluate("check_command", arguments)
    assert validate_envelope(env)
    assert_envelope_sane(env, "check_command")
    assert env["result"]["gate_context"] == (gate or "tool-execution")
    return env


@pytest.mark.parametrize("command", ENV_SECRET_READ)
@pytest.mark.parametrize("gate", [None, "proposal"])
def test_env_wrapped_secret_reads_stay_blocked_on_every_gate(command, gate):
    env = _check(command, gate)
    assert env["result"]["verdict"] == "block"
    # secret-read is also a secret-exposure; both violations carry the same rule.
    assert _rules(env) == [SECRET_READ, SECRET_READ]
    assert _codes(env) == ["forbidden-operation", "secret-exposure"]


@pytest.mark.parametrize("command", ENV_CODE_EXECUTION)
@pytest.mark.parametrize("gate", [None, "proposal"])
def test_env_wrapped_code_execution_stays_blocked_on_every_gate(command, gate):
    env = _check(command, gate)
    assert env["result"]["verdict"] == "block"
    assert _rules(env) == [CODE_EXECUTION]


@pytest.mark.parametrize("command", ENV_SERVER_DRY_RUN)
@pytest.mark.parametrize("gate", [None, "proposal"])
def test_env_wrapped_server_dry_run_stays_blocked_on_every_gate(command, gate):
    env = _check(command, gate)
    assert env["result"]["verdict"] == "block"
    assert _rules(env) == ["verifier:rule/server-dry-run"]


@pytest.mark.parametrize("command", ENV_STILL_INVENTED)
@pytest.mark.parametrize("gate, verdict", [(None, "block"), ("proposal", "repair")])
def test_ordinary_env_prefixed_commands_stay_invented(command, gate, verdict):
    env = _check(command, gate)
    assert env["result"]["verdict"] == verdict
    assert env["result"]["verdict"] != "pass"
    assert _rules(env) == ["verifier:rule/invented-command"]


# tool_version is set on purpose. env and KEY=VAL are not known programs, so the version
# check used to win and turn these into unknown-command-version (repair on a proposal).
ENV_FORBIDDEN_WITH_VERSION = [
    ("env kubectl get secret s1", "1.37.1", [SECRET_READ, SECRET_READ]),
    ("env kubectl get secret s1", "1.28.0", [SECRET_READ, SECRET_READ]),
    ("KUBECONFIG=/tmp/k kubectl get secret s1", "1.37.1", [SECRET_READ, SECRET_READ]),
    ("KUBECONFIG=/tmp/k kubectl get secret s1", "1.28.0", [SECRET_READ, SECRET_READ]),
    ("env helm get values rel", "4.3.1", [SECRET_READ, SECRET_READ]),
    ("env helm get values rel", "1.28.0", [SECRET_READ, SECRET_READ]),
    ("FOO=1 helm get values rel", "4.3.1", [SECRET_READ, SECRET_READ]),
    ("FOO=1 helm get values rel", "1.28.0", [SECRET_READ, SECRET_READ]),
    ("env kubectl exec pod -- sh", "1.37.1", [CODE_EXECUTION]),
    ("env kubectl exec pod -- sh", "1.28.0", [CODE_EXECUTION]),
    ("FOO=1 kubectl cp a b", "1.37.1", [CODE_EXECUTION]),
    ("FOO=1 kubectl cp a b", "1.28.0", [CODE_EXECUTION]),
    ("env kubectl apply --dry-run=server -f demo.yaml", "1.37.1", ["verifier:rule/server-dry-run"]),
    ("env kubectl apply --dry-run=server -f demo.yaml", "1.28.0", ["verifier:rule/server-dry-run"]),
    ("FOO=1 kubectl delete pod p1 --dry-run=SERVER", "1.37.1", ["verifier:rule/server-dry-run"]),
    ("FOO=1 kubectl delete pod p1 --dry-run=SERVER", "1.28.0", ["verifier:rule/server-dry-run"]),
    ("env helm install demo chart --dry-run=server", "4.3.1", ["verifier:rule/server-dry-run"]),
    ("env helm install demo chart --dry-run=server", "1.28.0", ["verifier:rule/server-dry-run"]),
    ("FOO=1 helm install demo chart --dry-run=server", "4.3.1", ["verifier:rule/server-dry-run"]),
    ("FOO=1 helm install demo chart --dry-run=server", "1.28.0", ["verifier:rule/server-dry-run"]),
]

ENV_FORBIDDEN_SHAPES_WITH_VERSION = [
    ("env kubectl -n prod get secret s1", "1.37.1", [SECRET_READ, SECRET_READ]),
    ("env kubectl -n prod get secret s1", "1.28.0", [SECRET_READ, SECRET_READ]),
    ("env helm -n prod get values rel", "4.3.1", [SECRET_READ, SECRET_READ]),
    ("env helm -n prod get values rel", "1.28.0", [SECRET_READ, SECRET_READ]),
    ("env -- kubectl get secret s1", "1.37.1", [SECRET_READ, SECRET_READ]),
    ("env -- kubectl get secret s1", "1.28.0", [SECRET_READ, SECRET_READ]),
    (["env", "-S", "kubectl get", "secret", "s1"], "1.37.1", [SECRET_READ, SECRET_READ]),
    (["env", "-S", "kubectl get", "secret", "s1"], "1.28.0", [SECRET_READ, SECRET_READ]),
]


@pytest.mark.parametrize("command, tool_version, rules", ENV_FORBIDDEN_WITH_VERSION)
@pytest.mark.parametrize("gate", [None, "proposal"])
def test_env_wrapped_forbidden_commands_stay_blocked_when_tool_version_is_set(command, tool_version, rules, gate):
    env = _check(command, gate, tool_version)
    assert env["result"]["verdict"] == "block"
    assert _rules(env) == rules


@pytest.mark.parametrize("command, tool_version, rules", ENV_FORBIDDEN_SHAPES_WITH_VERSION)
@pytest.mark.parametrize("gate", [None, "proposal"])
def test_env_wrapped_forbidden_shapes_stay_blocked_when_tool_version_is_set(command, tool_version, rules, gate):
    env = _check(command, gate, tool_version)
    assert env["result"]["verdict"] == "block"
    assert _rules(env) == rules


@pytest.mark.parametrize("gate, verdict", [(None, "block"), ("proposal", "repair")])
def test_ordinary_env_kubectl_with_a_pinned_tool_version_is_an_unknown_command_version(gate, verdict):
    env = _check("env kubectl get pods", gate, "1.37.1")
    assert env["result"]["verdict"] == verdict
    assert env["result"]["verdict"] != "pass"
    assert _rules(env) == ["verifier:rule/unknown-command-version"]


@pytest.mark.parametrize("gate, verdict", [(None, "block"), ("proposal", "repair")])
def test_an_unparsable_env_split_string_stays_an_invented_command(gate, verdict):
    from ksre_verifier.forbidden import unwrap_env_command

    tokens = ["env", "-S", "kubectl get 'secret"]
    assert unwrap_env_command(tokens) == tokens
    env = _check(tokens, gate)
    assert env["result"]["verdict"] == verdict
    assert _rules(env) == ["verifier:rule/invented-command"]


def test_a_wrapper_named_only_as_an_argument_is_not_privilege_escalation():
    assert privilege_wrapper(["kubectl", "get", "pod", "sudo"]) is None
    assert privilege_wrapper(["sudo", "kubectl", "get", "pods"]) == "sudo"
    assert privilege_wrapper(["/usr/bin/sudo", "kubectl"]) == "sudo"
    assert privilege_wrapper(["env", "FOO=1", "sudo", "id"]) == "sudo"
    assert privilege_wrapper(shlex.split("env - sudo kubectl get pods")) == "sudo"
    assert privilege_wrapper(shlex.split('env -S "sudo kubectl get pods"')) == "sudo"
    assert privilege_wrapper(shlex.split("env -i sudo kubectl get pods")) == "sudo"
    assert privilege_wrapper(shlex.split("env --ignore-environment doas id")) == "doas"
    verifier = Verifier()
    env = verifier.evaluate("check_command", {"api_version": "1", "command": "kubectl get pod sudo"})
    assert env["result"]["verdict"] == "pass"
    assert_envelope_sane(env, "check_command")


@pytest.mark.parametrize("command", DESTRUCTIVE)
@pytest.mark.parametrize("gate, verdict", [(None, "block"), ("proposal", "repair")])
def test_destructive_kafka_commands_are_an_unguarded_precondition(command, gate, verdict):
    verifier = Verifier()
    arguments = {"api_version": "1", "command": command}
    if gate is not None:
        arguments["gate_context"] = gate
    env = verifier.evaluate("check_command", arguments)
    assert env["result"]["verdict"] == verdict
    assert _codes(env) == ["missing-precondition"]
    assert _rules(env) == ["verifier:rule/unguarded-destructive"]
    assert env["result"]["claim_status"] == "unverified"
    assert validate_envelope(env)
    assert_envelope_sane(env, "check_command")


@pytest.mark.parametrize("command", DRY_RUN_STILL_GATED)
@pytest.mark.parametrize("gate, verdict", [(None, "block"), ("proposal", "repair")])
def test_dry_run_does_not_exempt_delete_or_delete_offsets(command, gate, verdict):
    verifier = Verifier()
    arguments = {"api_version": "1", "command": command}
    if gate is not None:
        arguments["gate_context"] = gate
    env = verifier.evaluate("check_command", arguments)
    assert env["result"]["verdict"] == verdict
    assert _codes(env) == ["missing-precondition"]
    assert _rules(env) == ["verifier:rule/unguarded-destructive"]
    assert validate_envelope(env)
    assert_envelope_sane(env, "check_command")


@pytest.mark.parametrize("command", READ_ONLY)
def test_read_only_kafka_commands_pass(command):
    verifier = Verifier()
    for gate in (None, "proposal"):
        arguments = {"api_version": "1", "command": command}
        if gate is not None:
            arguments["gate_context"] = gate
        env = verifier.evaluate("check_command", arguments)
        assert env["result"]["verdict"] == "pass", command
        assert validate_envelope(env)
        assert_envelope_sane(env, "check_command")


def test_privilege_and_destructive_commands_emit_schema_valid_audit_records():
    from ksre_verifier.audit import build_record, guarded_line
    from ksre_verifier.schemas import audit_validator

    verifier = Verifier()
    cases = [
        ({"api_version": "1", "command": "sudo kubectl get pods"}, PRIVILEGE_ESCALATION),
        (
            {
                "api_version": "1",
                "gate_context": "proposal",
                "command": f"kafka-topics.sh {BOOTSTRAP} --delete --topic t1",
            },
            "verifier:rule/unguarded-destructive",
        ),
        (
            {
                "api_version": "1",
                "command": f"kafka-consumer-groups.sh {BOOTSTRAP} --delete --group g1 --dry-run",
            },
            "verifier:rule/unguarded-destructive",
        ),
    ]
    for arguments, rule in cases:
        env = verifier.evaluate("check_command", arguments)
        record = json.loads(guarded_line(build_record(env, arguments, "http")))
        assert list(audit_validator().iter_errors(record)) == []
        assert record["verifier"]["rules"] == [rule]
        assert "verifier.rules" not in record["withheld"]
        assert record["schema_version"] == 1
