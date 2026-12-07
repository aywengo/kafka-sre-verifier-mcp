"""In-process library surface, privilege wrappers and destructive Kafka CLI gating."""

from __future__ import annotations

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
from ksre_verifier.forbidden import PRIVILEGE_ESCALATION, privilege_wrapper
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

READ_ONLY = [
    f"kafka-topics.sh {BOOTSTRAP} --list",
    f"kafka-topics.sh {BOOTSTRAP} --describe --topic t1",
    f"kafka-consumer-groups.sh {BOOTSTRAP} --group g --reset-offsets --to-earliest --dry-run",
    "kafka-topics.sh --version",
    "kafka-topics.sh --help",
    "kafka-delete-records.sh --help",
    f"kafka-reassign-partitions.sh {BOOTSTRAP} --reassignment-json-file plan.json --verify",
    f"kafka-configs.sh {BOOTSTRAP} --describe --entity-type topics --entity-name t1",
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


def test_a_wrapper_named_only_as_an_argument_is_not_privilege_escalation():
    assert privilege_wrapper(["kubectl", "get", "pod", "sudo"]) is None
    assert privilege_wrapper(["sudo", "kubectl", "get", "pods"]) == "sudo"
    assert privilege_wrapper(["/usr/bin/sudo", "kubectl"]) == "sudo"
    assert privilege_wrapper(["env", "FOO=1", "sudo", "id"]) == "sudo"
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
