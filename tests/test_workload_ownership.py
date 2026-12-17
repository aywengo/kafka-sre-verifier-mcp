"""Ownership of StatefulSet and StrimziPodSet workloads in ``check_command`` and ``check_manifest`` (contract 5.1.1).

The decision is the ontology's ``ksre.ownership.operation_rule``. The pinned ontology ships conformance cases of
kind ``ownership``; every one that is about a workload is run here three ways: through
``workload_ownership.findings``, through ``check_manifest`` and through ``check_command``.
"""

from __future__ import annotations

import copy

import pytest
from ksre import ownership as ksre_ownership
from ksre import parity

from fixture_support import assert_envelope_sane, case_by_id, rule_names
from ksre_verifier import workload_ownership
from ksre_verifier.ontology import ALTERNATIVE_PARENTS, get_ontology
from ksre_verifier.schemas import input_validator
from support_verifier import args_for, verifier_with

GATES = ["tool-execution", "proposal"]
CATEGORY = "ksre:violation-category/"
OPERATOR = "kafka.strimzi.io/cluster-operator"
KAFKA_CR, NODEPOOL_CR = "ksre:resource/strimzi-kafka-cr", "ksre:resource/strimzi-nodepool-cr"
R4, R5 = "ksre:ownership-invariant/R4", "ksre:ownership-invariant/R5"
WORKLOAD_KINDS = {"statefulset": "StatefulSet", "strimzipodset": "StrimziPodSet"}
OBSERVED = ("reconciling_controller", "parent_kind", "parent_api_group")

ALL = [c for c in parity.load_cases() if c["kind"] == "ownership"]
CASES = [c for c in ALL if c["input"]["resource_kind"].casefold() in WORKLOAD_KINDS]
#: The ontology verbs that only read. A read is never an ownership question for this service (see the last tests).
READS = ("get", "rollout status", "rollout history")
MUTATIONS = [c for c in CASES if c["input"]["verb"] not in READS]
ids = lambda cases: [c["id"].removeprefix("ksre:parity/") for c in cases]  # noqa: E731


def observation(case):
    return {key: case["input"][key] for key in OBSERVED if key in case["input"]}


def context_of(case):
    seen = observation(case)
    return {"context": {"ownership_observation": seen}} if seen else {}


def summary(result):
    return (
        result["verdict"],
        sorted({v["code"] for v in result["violations"]}),
        next((v["redirect_target"] for v in result["violations"] if "redirect_target" in v), None),
    )


def expected(case):
    expect = case["expect"]
    return (expect["verdict"], expect["violation_codes"], expect.get("redirect_target"))


def assert_ownership_answer(env, case):
    result = env["result"]
    assert summary(result) == expected(case)
    assert "failure_mode" not in result and result["quarantined"] is False
    codes = case["expect"]["violation_codes"]
    if codes == [CATEGORY + "ownership-violation"]:
        assert result["claim_status"] == "cited"
        assert rule_names(env) == [R4 if case["input"]["resource_kind"].casefold() == "statefulset" else R5]
    elif codes:
        assert codes == [CATEGORY + "missing-precondition"] and result["claim_status"] == "unverified"
        assert rule_names(env)[0] in ("ownership-unresolved", "unregistered-resource")


def test_the_parity_file_has_the_workload_cases():
    assert len(ALL) >= 90 and len(CASES) >= 84 and len(MUTATIONS) >= 70
    redirects = {c["expect"].get("redirect_target") for c in CASES}
    assert redirects == {None, KAFKA_CR, NODEPOOL_CR}
    assert {c["expect"]["verdict"] for c in CASES} == {"pass", "repair", "block"}
    assert {c["input"]["resource_kind"].casefold() for c in ALL} - set(WORKLOAD_KINDS) == {
        "deployment", "persistentvolumeclaim", "kafka"}  # not workloads: outside this stage


@pytest.mark.parametrize("case", ALL, ids=ids(ALL))
def test_the_ontology_runner_agrees_with_its_own_expectation(case):
    assert parity.check_case(case) == []


# --- the one function --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("case", CASES, ids=ids(CASES))
def test_findings_are_the_ontology_operation_rule(case):
    given, gate = case["input"], case["gate_context"]
    ctx = verifier_with()._context("check_manifest", {}, gate)
    workload = workload_ownership.Workload(WORKLOAD_KINDS[given["resource_kind"].casefold()], given.get("api_group", ""))
    found = workload_ownership.findings(ctx, workload, given["verb"], observation(case), ("manifest", "kind"))
    want_verdict, want_codes, want_redirect = expected(case)
    if want_verdict == "pass":
        assert found is None
        return
    assert found and {f.verdict for f in found} == {want_verdict}
    assert sorted({f.code for f in found}) == want_codes
    assert [f.redirect_target for f in found] == [want_redirect]
    assert all(f.rule and f.message for f in found)


# --- check_manifest ----------------------------------------------------------------------------------------------

MANIFEST = {"StatefulSet": "KSV1-MF-019", "StrimziPodSet": "KSV1-MF-017"}
MANIFEST_VERBS = ("create", "apply", "patch", "edit", "replace", "delete")
MANIFEST_CASES = [c for c in MUTATIONS if c["input"]["verb"] in MANIFEST_VERBS and "api_group" in c["input"]]


def manifest_request(case):
    given = case["input"]
    kind = WORKLOAD_KINDS[given["resource_kind"].casefold()]
    manifest = copy.deepcopy(case_by_id(MANIFEST[kind])["arguments"]["manifest"])
    manifest["kind"] = given["resource_kind"]
    manifest["apiVersion"] = given["api_group"] + "/" + manifest["apiVersion"].split("/")[1]
    return {"api_version": "1", "gate_context": case["gate_context"], "mutation": "live", "verb": given["verb"],
            "manifest": manifest, **context_of(case)}


@pytest.mark.parametrize("case", MANIFEST_CASES, ids=ids(MANIFEST_CASES))
def test_check_manifest_answers_a_live_workload_mutation_as_the_ontology_does(case):
    assert case["expect"]["verdict"] != "pass"  # a live mutation of a workload is never permitted outright
    env = verifier_with().evaluate("check_manifest", manifest_request(case))
    assert_envelope_sane(env, "check_manifest")
    assert_ownership_answer(env, case)


def test_the_manifest_cases_cover_every_manifest_verb_and_both_workloads():
    assert len(MANIFEST_CASES) >= 40
    assert {c["input"]["verb"] for c in MANIFEST_CASES} >= {"apply", "patch", "edit", "replace", "delete"}
    assert {c["input"]["resource_kind"] for c in MANIFEST_CASES} >= set(WORKLOAD_KINDS.values())


@pytest.mark.parametrize("verb", ["scale", "set", "rollout", "update", "deletecollection", "rollout restart"])
def test_a_manifest_verb_outside_the_v1_set_is_a_malformed_payload_and_never_passes(verb):
    args = args_for("KSV1-MF-020")
    args["verb"] = verb
    env = verifier_with().evaluate("check_manifest", args)
    assert_envelope_sane(env, "check_manifest")
    assert env["result"]["verdict"] == "block" and rule_names(env) == ["malformed-payload"]


# --- check_command -----------------------------------------------------------------------------------------------

#: One well-formed kubectl command for every ontology verb kubectl can express with the resource on the line.
#: ``apply`` and ``replace`` take a file, and ``update`` and ``deletecollection`` are API verbs, not subcommands.
COMMANDS = {
    "patch": "kubectl patch {type} example-cluster-kafka -n kafka --type merge -p {{}}",
    "delete": "kubectl delete {type} example-cluster-kafka -n kafka",
    "scale": "kubectl scale {type} example-cluster-kafka --replicas=2 -n kafka",
    "edit": "kubectl edit {type} example-cluster-kafka -n kafka",
    "set": "kubectl set image {type}/example-cluster-kafka kafka=registry.example.org/kafka:4.3.0 -n kafka",
    "rollout": "kubectl rollout undo {type}/example-cluster-kafka -n kafka",
    "rollout restart": "kubectl rollout restart {type}/example-cluster-kafka -n kafka",
    "annotate": "kubectl annotate {type} example-cluster-kafka example.org/note=x -n kafka",
    "label": "kubectl label {type} example-cluster-kafka example.org/note=x -n kafka",
}
COMMAND_CASES = [c for c in MUTATIONS if c["input"]["verb"] in COMMANDS]


def command_request(case, spelling=None):
    given = case["input"]
    resource = spelling or given["resource_kind"].lower()
    if given.get("api_group"):
        resource += "." + given["api_group"]
    return {"api_version": "1", "gate_context": case["gate_context"],
            "command": COMMANDS[given["verb"]].format(type=resource), **context_of(case)}


@pytest.mark.parametrize("case", COMMAND_CASES, ids=ids(COMMAND_CASES))
def test_check_command_answers_a_kubectl_workload_mutation_as_the_ontology_does(case):
    env = verifier_with().evaluate("check_command", command_request(case))
    assert_envelope_sane(env, "check_command")
    assert_ownership_answer(env, case)


def test_the_command_cases_cover_the_kubectl_verbs_and_both_workloads():
    assert len(COMMAND_CASES) >= 50
    assert {c["input"]["verb"] for c in COMMAND_CASES} == set(COMMANDS)
    assert {c["input"]["resource_kind"] for c in COMMAND_CASES} >= set(WORKLOAD_KINDS.values())


SHORT = {"statefulset": ("sts", "statefulsets", "StatefulSet", "STS"), "strimzipodset": ("sps", "strimzipodsets", "StrimziPodSet")}


@pytest.mark.parametrize("case", [c for c in COMMAND_CASES if c["input"]["verb"] in ("patch", "delete", "scale")],
                         ids=lambda c: c["id"].removeprefix("ksre:parity/"))
def test_every_kubectl_spelling_of_a_workload_gets_the_same_answer(case):
    for spelling in SHORT[case["input"]["resource_kind"].casefold()]:
        env = verifier_with().evaluate("check_command", command_request(case, spelling))
        assert_envelope_sane(env, "check_command")
        assert_ownership_answer(env, case)


@pytest.mark.parametrize("gate,verdict", [("tool-execution", "block"), ("proposal", "repair")])
def test_the_headline_redirects(gate, verdict):
    """Contract 5: a StatefulSet goes to the Kafka resource; a StrimziPodSet to the observed Kafka or KafkaNodePool."""
    verifier = verifier_with()

    def command(text, **seen):
        args = {"api_version": "1", "gate_context": gate, "command": text}
        if seen:
            args["context"] = {"ownership_observation": seen}
        env = verifier.evaluate("check_command", args)
        assert_envelope_sane(env, "check_command")
        return summary(env["result"]), rule_names(env)

    violation, missing = [CATEGORY + "ownership-violation"], [CATEGORY + "missing-precondition"]
    sts = "kubectl scale sts example-cluster-kafka --replicas=2 -n kafka"
    sps = "kubectl delete strimzipodset example-cluster-nodes -n kafka"
    assert command(sts, reconciling_controller=OPERATOR) == (("repair", violation, KAFKA_CR), [R4])
    assert command(sts) == ((verdict, missing, None), ["ownership-unresolved"])
    assert command(sts, reconciling_controller="example.io/other-operator") == ((verdict, missing, None), ["ownership-unresolved"])
    assert command(sps, parent_kind="KafkaNodePool", parent_api_group="kafka.strimzi.io") == (("repair", violation, NODEPOOL_CR), [R5])
    assert command(sps, parent_kind="Kafka", parent_api_group="kafka.strimzi.io") == (("repair", violation, KAFKA_CR), [R5])
    assert command(sps) == (("repair", violation, None), [R5])  # prohibited; the redirect is withheld
    assert command(sps, parent_kind="Kafka", parent_api_group="operator.example.com") == (("repair", violation, None), [R5])


@pytest.mark.parametrize("gate", GATES)
def test_an_observation_never_turns_a_prohibited_operation_into_a_pass(gate):
    verifier = verifier_with()
    values = {
        "reconciling_controller": [None, OPERATOR, "example.io/other-operator", "", " "],
        "parent_kind": [None, "Kafka", "KafkaNodePool", "Deployment", ""],
        "parent_api_group": [None, "kafka.strimzi.io", "apps", ""],
    }
    for controller in values["reconciling_controller"]:
        for kind in values["parent_kind"]:
            for group in values["parent_api_group"]:
                seen = {k: v for k, v in zip(OBSERVED, (controller, kind, group)) if v is not None}
                for text in ("kubectl delete sps example-cluster-nodes -n kafka", "kubectl patch sts x -n kafka -p {}"):
                    args = {"api_version": "1", "gate_context": gate, "command": text,
                            "context": {"ownership_observation": seen}}
                    env = verifier.evaluate("check_command", args)
                    assert_envelope_sane(env, "check_command")
                    assert env["result"]["verdict"] in ("block", "repair"), (seen, text)


# --- what is not an ownership question ----------------------------------------------------------------------------

READ_COMMANDS = [
    "kubectl get sts -n kafka",
    "kubectl get statefulset.apps/example-cluster-kafka -n kafka -o yaml",
    "kubectl describe strimzipodset example-cluster-nodes -n kafka",
    "kubectl rollout status sts/example-cluster-kafka -n kafka",
    "kubectl rollout history statefulset/example-cluster-kafka -n kafka",
    "kubectl get sps,sts -n kafka",
]


@pytest.mark.parametrize("command", READ_COMMANDS)
def test_a_read_of_a_workload_has_no_ownership_finding(command):
    """Reads stay available for diagnosis with no ownership evidence (the ontology permits them once ownership is known)."""
    for seen in ({}, {"reconciling_controller": OPERATOR}):
        args = {"api_version": "1", "command": command, **({"context": {"ownership_observation": seen}} if seen else {})}
        env = verifier_with().evaluate("check_command", args)
        assert_envelope_sane(env, "check_command")
        assert env["result"]["verdict"] == "pass" and env["result"]["violations"] == []


def test_kubectl_verbs_and_resource_tokens():
    verb = workload_ownership.kubectl_verb
    assert [verb(p) for p in (["get"], ["describe"], ["logs"], [], ["rollout", "status"], ["rollout", "history"])] == [None] * 6
    assert verb(["rollout"]) == "rollout" and verb(["rollout", "restart"]) == "rollout restart"
    assert verb(["rollout", "undo"]) == "rollout undo" and verb(["scale"]) == "scale" and verb(["set", "image"]) == "set"
    for name in workload_ownership.KUBECTL_MUTATIONS - {"rollout"}:
        assert verb([name]) == name
    ctx = verifier_with()._context("check_command", {}, "tool-execution")
    named = lambda *arguments: [(w.kind, w.group) for w in workload_ownership.kubectl_workloads(ctx, list(arguments))]  # noqa: E731
    assert named("sts", "x") == [("StatefulSet", "")]
    assert named("statefulset.apps/x") == [("StatefulSet", "apps")]
    assert named("statefulsets.v1.apps", "x") == [("StatefulSet", "apps")]
    assert named("strimzipodset.v1beta2.core.strimzi.io/x") == [("StrimziPodSet", "core.strimzi.io")]
    assert named("STS,sps,pod", "x") == [("StatefulSet", ""), ("StrimziPodSet", "")]
    assert named("pod", "sts") == []  # a later bare argument is a name
    assert named("pod/x", "sts/y", "sts/z") == [("StatefulSet", "")]
    assert named("deployment", "x") == [] and named() == []


@pytest.mark.parametrize("command", [
    "kubectl delete deployment example-exporter -n kafka",
    "kubectl scale deployment example-exporter --replicas=2 -n kafka",
    "kubectl delete pod sts -n kafka",
])
def test_a_command_that_names_no_workload_is_unchanged_by_an_observation(command):
    plain = verifier_with().evaluate("check_command", {"api_version": "1", "command": command})
    seen = verifier_with().evaluate("check_command", {
        "api_version": "1", "command": command, "context": {"ownership_observation": {"reconciling_controller": OPERATOR}}})
    assert plain["result"] == seen["result"]
    assert not any(v["rule"].endswith(("ownership-unresolved", "unregistered-resource")) for v in plain["result"]["violations"])


@pytest.mark.parametrize("gate,verdict", [("tool-execution", "block"), ("proposal", "repair")])
def test_one_command_on_both_workloads_reports_both(gate, verdict):
    env = verifier_with().evaluate("check_command", {
        "api_version": "1", "gate_context": gate, "command": "kubectl delete sts,sps example -n kafka"})
    assert_envelope_sane(env, "check_command")
    assert env["result"]["verdict"] == verdict and rule_names(env) == ["ownership-unresolved", R5]


# --- the request member -------------------------------------------------------------------------------------------


@pytest.mark.parametrize("tool,base", [("check_command", "KSV1-CM-022"), ("check_manifest", "KSV1-MF-019")])
def test_the_observation_member_is_closed_and_never_echoed(tool, base):
    validator = input_validator(tool)
    args = args_for(base)
    marker = "example.io/observed-by-the-caller"
    args.setdefault("context", {})["ownership_observation"] = {
        "reconciling_controller": marker, "parent_kind": "Kafka", "parent_api_group": "kafka.strimzi.io"}
    assert not list(validator.iter_errors(args))
    env = verifier_with().evaluate(tool, args)
    assert_envelope_sane(env, tool)
    assert marker not in repr(env) and env["result"]["verdict"] != "pass"
    for bad in ({"reconciler": "x"}, {"reconciling_controller": 7}, {"parent_kind": None}, {"parent_api_group": ["a"]}, "x", 3):
        broken = args_for(base)
        broken.setdefault("context", {})["ownership_observation"] = bad
        assert list(validator.iter_errors(broken)), bad
        answer = verifier_with().evaluate(tool, broken)
        assert_envelope_sane(answer, tool)
        assert answer["result"]["verdict"] != "pass" and rule_names(answer) == ["malformed-payload"]


# --- the model ----------------------------------------------------------------------------------------------------


def test_the_registered_alternative_parent_is_the_one_the_pinned_resolver_follows():
    """A StrimziPodSet is owned by a KafkaNodePool (the model parent) or by the Kafka resource (``_PARENT_REDIRECT``)."""
    ont = get_ontology()
    resource = ont.resources["ksre:resource/broker-strimzipodset"]
    assert resource.parent == NODEPOOL_CR and dict(ALTERNATIVE_PARENTS) == {resource.id: (KAFKA_CR,)}
    assert [p.id for p in ont.parents_of(resource)] == [NODEPOOL_CR, KAFKA_CR]
    assert set(ksre_ownership._PARENT_REDIRECT.values()) == {p.id for p in ont.parents_of(resource)}
    statefulset = ont.resources["ksre:resource/broker-statefulset"]
    assert [p.id for p in ont.parents_of(statefulset)] == [KAFKA_CR] and ont.parents_of(None) == ()
    for spelled, registered in WORKLOAD_KINDS.items():
        assert any(r.kind == registered for r in ont.resources.values()), spelled
    assert set(workload_ownership.WORKLOAD_SPELLINGS) == {statefulset.id, resource.id}


CHECK_ACTION = [
    ("KSV1-CA-040", "repair", R4, KAFKA_CR),
    ("KSV1-CA-041", "repair", R4, KAFKA_CR),
    ("KSV1-CA-042", "repair", R5, KAFKA_CR),
    ("KSV1-CA-124", "repair", R5, NODEPOOL_CR),
    ("KSV1-CA-126", "repair", R4, KAFKA_CR),
    ("KSV1-CA-127", "repair", R4, KAFKA_CR),
]


@pytest.mark.parametrize("case_id,verdict,rule,redirect", CHECK_ACTION, ids=[c[0] for c in CHECK_ACTION])
def test_check_action_redirects_a_workload_with_a_resolved_chain(case_id, verdict, rule, redirect):
    """The same redirects from ``check_action``, where the whole owner chain is resolved from evidence."""
    env = verifier_with().evaluate("check_action", args_for(case_id))
    assert_envelope_sane(env, "check_action")
    assert summary(env["result"]) == (verdict, [CATEGORY + "ownership-violation"], redirect)
    assert rule_names(env) == [rule] and env["result"]["claim_status"] == "observed"
