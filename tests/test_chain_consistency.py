"""Ownership step B2 (contract 5.1): the parent chain in the evidence must be the one the ownership model declares."""

from __future__ import annotations

import copy

import pytest

from fixture_support import assert_envelope_sane, categories, rule_names
from ksre_verifier.ontology import get_ontology
from ksre_verifier.ontology import group_key as _group
from support_verifier import args_for, resolved_ok, verifier_with, with_gate

POD, NODEPOOL, KAFKA = 0, 1, None


def pod_chain():
    """KSV1-CA-001: a broker pod, its KafkaNodePool parent and the GitOps evidence of the parent; it passes."""
    return args_for("KSV1-CA-001")


def parent_reference(args):
    return args["evidence"][POD]["ownership_observation"]["parent_reference"]


def run(args, gate="tool-execution", resolver=None):
    env = verifier_with(resolve=resolver).evaluate("check_action", with_gate(args, gate))
    assert_envelope_sane(env, "check_action")
    return env


def never_resolved(*args, **kwargs):
    raise AssertionError("the resolver must not be reached for an inconsistent chain")


def subject_of(env):
    return env["result"]["violations"][0].get("subject")


def attack_configmap(args):
    reference = parent_reference(args)
    reference.update(kind="ConfigMap", name="example-config", api_group="")
    parent = args["evidence"][NODEPOOL]
    parent["target"].update(kind="ConfigMap", name="example-config")
    del parent["ownership_observation"]["owned_live_resource"]
    return "/evidence/0/ownership_observation/parent_reference/kind"


def attack_other_cluster(args):
    parent_reference(args)["cluster"] = "other-cluster"
    args["evidence"][NODEPOOL]["target"]["cluster"] = "other-cluster"
    return "/evidence/0/ownership_observation/parent_reference/cluster"


def attack_other_namespace(args):
    parent_reference(args)["namespace"] = "other-namespace"
    args["evidence"][NODEPOOL]["target"]["namespace"] = "other-namespace"
    return "/evidence/0/ownership_observation/parent_reference/namespace"


def attack_other_group(args):
    parent_reference(args)["api_group"] = "other.example.org"
    return "/evidence/0/ownership_observation/parent_reference/api_group"


def attack_wrong_model_kind(args):
    parent_reference(args)["kind"] = "Kafka"  # a real model kind, but not the parent of a pod
    return "/evidence/0/ownership_observation/parent_reference/kind"


def attack_relabelled_parent(args):
    args["evidence"][NODEPOOL]["ownership_observation"]["owned_live_resource"] = "ksre:resource/strimzi-kafka-cr"
    return "/evidence/1/ownership_observation/owned_live_resource"


def attack_unnamed_pod_resource(args):
    del args["evidence"][POD]["ownership_observation"]["owned_live_resource"]  # the model resource is then the pod of its kind
    parent_reference(args)["kind"] = "ConfigMap"
    return "/evidence/0/ownership_observation/parent_reference/kind"


ATTACKS = [attack_configmap, attack_other_cluster, attack_other_namespace, attack_other_group,
           attack_wrong_model_kind, attack_relabelled_parent, attack_unnamed_pod_resource]


def test_the_consistent_chain_passes():
    assert run(pod_chain())["result"]["verdict"] == "pass"


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda f: f.__name__)
@pytest.mark.parametrize("gate,verdict", [("tool-execution", "block"), ("proposal", "repair")])
def test_an_inconsistent_chain_is_ownership_unresolved_before_the_resolver(attack, gate, verdict):
    args = pod_chain()
    path = attack(args)
    env = run(args, gate, resolver=never_resolved)
    assert env["result"]["verdict"] == verdict and env["result"]["claim_status"] == "unverified"
    assert rule_names(env) == ["ownership-unresolved"] and categories(env) == ["missing-precondition"]
    assert subject_of(env) == path
    assert env["details"]["ownership"] is None and not any("redirect_target" in v for v in env["result"]["violations"])


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda f: f.__name__)
def test_the_real_resolver_is_not_trusted_either(attack):
    """Same outcome with the real ontology resolver: the chain check is the verifier's, not the resolver's."""
    args = pod_chain()
    attack(args)
    env = verifier_with().evaluate("check_action", args)
    assert env["result"]["verdict"] == "block" and rule_names(env) == ["ownership-unresolved"]


def test_an_inconsistent_chain_cannot_mint_a_clearance():
    args = pod_chain()
    attack_configmap(args)
    seen = []

    def evaluator(*a, **k):
        seen.append(k)
        raise AssertionError("no clearance may be minted")

    env = verifier_with(resolve=lambda *a: resolved_ok(), evaluate=evaluator).evaluate("check_action", args)
    assert rule_names(env) == ["ownership-unresolved"] and seen == []


def test_an_inconsistent_chain_beats_a_redirect():
    """A Kafka CR fact whose parent is not the Argo CD application: unresolved, never the R3 redirect."""
    args = args_for("KSV1-CA-010")
    args["evidence"][0]["ownership_observation"]["parent_reference"] = {"kind": "ConfigMap", "name": "x", "api_group": ""}
    env = run(args)
    assert env["result"]["verdict"] == "block" and rule_names(env) == ["ownership-unresolved"]
    assert not any("redirect_target" in v for v in env["result"]["violations"])


def test_a_consistent_chain_keeps_the_redirect():
    args = args_for("KSV1-CA-010")
    args["evidence"][0]["ownership_observation"]["parent_reference"] = {
        "kind": "Application", "name": "kafka-cluster-apps", "api_group": "argoproj.io", "namespace": "argocd", "cluster": "other-cluster"}
    env = run(args)  # the model puts the Argo CD application in a GitOps tier: not tied to the workload cluster or namespace
    assert env["result"]["verdict"] == "repair" and rule_names(env) == ["ksre:ownership-invariant/R3"]


def test_the_ca_secret_chain_is_checked_too():
    args = args_for("KSV1-CA-020")
    args["evidence"][0]["ownership_observation"]["parent_reference"]["kind"] = "KafkaNodePool"
    env = run(args)
    assert rule_names(env) == ["ownership-unresolved"] and subject_of(env) == "/evidence/0/ownership_observation/parent_reference/kind"


@pytest.mark.parametrize("change", ["case", "implicit-scope", "absent-group"])
def test_harmless_variants_still_pass(change):
    args = pod_chain()
    reference = parent_reference(args)
    if change == "case":
        reference["kind"] = reference["kind"].lower()
        reference["api_group"] = reference["api_group"].upper()
    elif change == "absent-group":
        del reference["api_group"]  # absent is a wildcard, as in the ontology resolver; kind stays mandatory and must match
    else:
        del reference["cluster"], reference["namespace"]  # absent means the request target's
    assert run(args)["result"]["verdict"] == "pass"


def test_facts_about_other_targets_are_not_part_of_the_chain():
    args = pod_chain()
    stray = copy.deepcopy(args["evidence"][POD])
    stray["target"]["name"] = "example-cluster-broker-9"
    stray["ownership_observation"]["parent_reference"]["kind"] = "ConfigMap"
    args["evidence"].append(stray)
    assert run(args)["result"]["verdict"] == "pass"


@pytest.mark.parametrize("value,expected", [("", "core"), ("core", "core"), (" CORE ", "core"), (None, "core"), (7, "core"),
                                            ("kafka.strimzi.io", "kafka.strimzi.io"), ("Kafka.Strimzi.IO", "kafka.strimzi.io")])
def test_group_normalisation(value, expected):
    assert _group(value) == expected


def test_parent_kinds_and_groups_come_from_the_ontology_model():
    ont = get_ontology()
    assert ont.resources["ksre:resource/broker-pod"].parent == "ksre:resource/strimzi-nodepool-cr"
    assert ont.resources["ksre:resource/operator-ca-secret"].parent == "ksre:resource/strimzi-kafka-cr"
    assert ont.resources["ksre:resource/strimzi-kafka-cr"].parent == "ksre:resource/argocd-application"
    assert ont.resources["ksre:resource/gitops-kafka-repo"].parent is None
    assert ont.resources["ksre:resource/argocd-application"].group == "argoproj.io"
    assert ont.resources["ksre:resource/broker-pod"].group == "core"


def test_an_absent_group_is_accepted_with_the_real_resolver_but_a_present_wrong_one_is_not():
    args = pod_chain()
    del parent_reference(args)["api_group"]
    assert verifier_with().evaluate("check_action", args)["result"]["verdict"] == "pass"
    parent_reference(args)["api_group"] = ""  # present: the core group is not the model parent's
    assert rule_names(verifier_with().evaluate("check_action", args)) == ["ownership-unresolved"]


def test_the_kind_stays_mandatory_when_the_group_is_absent():
    args = pod_chain()
    del parent_reference(args)["api_group"]
    parent_reference(args)["kind"] = "ConfigMap"
    assert rule_names(run(args)) == ["ownership-unresolved"]


def test_a_fact_about_the_parent_may_not_name_a_sibling_resource_of_the_same_kind():
    """Not reachable with the pinned model (each kind names one resource); a synthetic model in which two share a kind."""
    from ksre_verifier.ontology import ResourceInfo

    real = get_ontology()
    nodepool = real.resources["ksre:resource/strimzi-nodepool-cr"]
    sibling = ResourceInfo("ksre:resource/synthetic-nodepool-sibling", nodepool.kind, nodepool.tier,
                           nodepool.canonical_mutation_path, nodepool.group, nodepool.parent)

    class Synthetic:
        def __getattr__(self, name):
            return getattr(real, name)

        resources = {**real.resources, sibling.id: sibling}

    verifier = verifier_with(ontology=Synthetic())
    args = pod_chain()
    args["evidence"][NODEPOOL]["ownership_observation"]["owned_live_resource"] = sibling.id
    env = verifier.evaluate("check_action", args)
    assert rule_names(env) == ["ownership-unresolved"]
    assert subject_of(env) == "/evidence/1/ownership_observation/owned_live_resource"
    args["evidence"][NODEPOOL]["ownership_observation"]["owned_live_resource"] = "ksre:resource/strimzi-nodepool-cr"
    assert verifier.evaluate("check_action", args)["result"]["verdict"] == "pass"


def attack_absent_reference_group_foreign_parent_fact(args):
    """The reference omits its group (accepted) and the GitOps fact about the parent states another group."""
    del parent_reference(args)["api_group"]
    args["evidence"][NODEPOOL]["target"]["api_group"] = "evil.example.org"
    return "/evidence/1/target/api_group"


def test_a_parent_fact_of_another_group_is_not_matched_through_an_absent_reference_group():
    for gate, verdict in (("tool-execution", "block"), ("proposal", "repair")):
        args = pod_chain()
        path = attack_absent_reference_group_foreign_parent_fact(args)
        env = run(args, gate, resolver=never_resolved)
        assert env["result"]["verdict"] == verdict and rule_names(env) == ["ownership-unresolved"]
        assert subject_of(env) == path
    args = pod_chain()
    attack_absent_reference_group_foreign_parent_fact(args)
    assert verifier_with().evaluate("check_action", args)["result"]["verdict"] == "block"  # the real resolver too


def test_the_right_group_on_the_parent_fact_still_passes_with_an_absent_reference_group():
    args = pod_chain()
    del parent_reference(args)["api_group"]
    args["evidence"][NODEPOOL]["target"]["api_group"] = "Kafka.Strimzi.IO"
    assert run(args)["result"]["verdict"] == "pass"


def test_a_parent_fact_without_ownership_observation_cannot_carry_another_group():
    args = pod_chain()
    parent = copy.deepcopy(args["evidence"][NODEPOOL])
    del parent["ownership_observation"]
    parent["target"]["api_group"] = "evil.example.org"
    args["evidence"].append(parent)
    env = run(args, resolver=never_resolved)
    assert rule_names(env) == ["ownership-unresolved"] and subject_of(env) == "/evidence/4/target/api_group"


def test_the_resolver_receives_the_model_group_on_a_copy_and_the_request_is_not_mutated():
    args = pod_chain()
    del parent_reference(args)["api_group"]
    before = copy.deepcopy(args)
    seen = []

    def resolver(doc, target, facts, now, collectors):
        seen.append([f["ownership_observation"].get("parent_reference") for f in facts])
        return resolved_ok()

    verifier_with(resolve=resolver).evaluate("check_action", args)
    assert args == before
    assert seen and seen[0][0]["api_group"] == "kafka.strimzi.io"


@pytest.mark.parametrize("group", ["evil.example.org", "kafka.strimzi.io.evil", "apps"])
def test_a_foreign_group_on_a_fact_target_never_reaches_the_resolver(group):
    """Fact about the request target (i), the parent (ii) and the Kafka CR of the R3 redirect (iii)."""
    for case, index in (("KSV1-CA-001", 0), ("KSV1-CA-001", 1), ("KSV1-CA-010", 0)):
        args = args_for(case)
        args["evidence"][index]["target"]["api_group"] = group
        env = run(args, resolver=never_resolved)
        assert env["result"]["verdict"] == "block" and rule_names(env) == ["ownership-unresolved"]
        assert subject_of(env) == f"/evidence/{index}/target/api_group"
        assert not any("redirect_target" in v for v in env["result"]["violations"])


def test_the_group_of_the_model_resource_on_a_fact_target_is_accepted():
    args = args_for("KSV1-CA-010")
    args["evidence"][0]["target"]["api_group"] = "kafka.strimzi.io"
    env = run(args)
    assert env["result"]["verdict"] == "repair" and rule_names(env) == ["ksre:ownership-invariant/R3"]
    args = pod_chain()
    args["evidence"][POD]["target"]["api_group"] = "core"
    assert run(args)["result"]["verdict"] == "pass"


# ------------------------------------------------------------------ step A: kind and api group

@pytest.mark.parametrize("gate,verdict", [("tool-execution", "block"), ("proposal", "repair")])
@pytest.mark.parametrize("case,group", [("KSV1-CA-010", "evil.example.org"), ("KSV1-CA-001", "kafka.strimzi.io"), ("KSV1-CA-001", "apps"),
                                        ("KSV1-CA-010", "core"), ("KSV1-CA-010", "")])
def test_a_group_that_is_not_the_modelled_one_is_an_unregistered_resource(case, group, gate, verdict):
    args = args_for(case)
    args["target"]["api_group"] = group
    env = run(args, gate, resolver=never_resolved)
    assert env["result"]["verdict"] == verdict and rule_names(env) == ["unregistered-resource"]
    assert categories(env) == ["missing-precondition"] and subject_of(env) == "/target/api_group"
    assert env["details"]["ownership"] is None and not any("redirect_target" in v for v in env["result"]["violations"])


@pytest.mark.parametrize("group", ["kafka.strimzi.io", "Kafka.Strimzi.IO"])
def test_the_modelled_group_on_the_kafka_cr_target_keeps_the_redirect(group):
    args = args_for("KSV1-CA-010")
    args["target"]["api_group"] = group
    env = run(args)
    assert env["result"]["verdict"] == "repair" and rule_names(env) == ["ksre:ownership-invariant/R3"]


@pytest.mark.parametrize("group", ["", "core", "CORE"])
def test_the_core_group_on_a_pod_target_keeps_the_pass(group):
    args = pod_chain()
    args["target"]["api_group"] = group
    assert run(args)["result"]["verdict"] == "pass"


def test_a_target_without_a_group_is_checked_by_kind_only():
    args = args_for("KSV1-CA-010")
    assert "api_group" not in args["target"] and run(args)["result"]["verdict"] == "repair"


# ----------------------------------------------------------------------------- the reconciler of the model resources

FOREIGN_CONTROLLER = "other.example/controller"


def parent_observation(args):
    return args["evidence"][NODEPOOL]["ownership_observation"]


@pytest.mark.parametrize("gate,verdict", [("tool-execution", "block"), ("proposal", "repair")])
def test_a_parent_fact_with_a_reconciler_other_than_the_models_is_an_unresolved_chain(gate, verdict):
    args = pod_chain()
    parent_observation(args)["reconciling_controller"] = FOREIGN_CONTROLLER
    env = run(args, gate, resolver=never_resolved)
    assert env["result"]["verdict"] == verdict and rule_names(env) == ["ownership-unresolved"]
    assert subject_of(env) == "/evidence/1/ownership_observation/reconciling_controller"
    assert FOREIGN_CONTROLLER not in str(env)


def test_the_models_reconciler_and_an_absent_one_are_accepted_on_a_parent_fact():
    args = pod_chain()
    assert parent_observation(args)["reconciling_controller"] == "argoproj.io/application"
    assert run(args)["result"]["verdict"] == "pass"
    del parent_observation(args)["reconciling_controller"]  # absent: not compared, as for the request target
    assert run(args)["result"]["verdict"] == "pass"


def test_a_foreign_reconciler_on_the_target_fact_is_refused_here_as_well():
    args = pod_chain()
    args["evidence"][POD]["ownership_observation"]["reconciling_controller"] = FOREIGN_CONTROLLER
    env = run(args, resolver=never_resolved)
    assert rule_names(env) == ["ownership-unresolved"]
    assert subject_of(env) == "/evidence/0/ownership_observation/reconciling_controller"


def test_a_resource_without_a_model_reconciler_accepts_any_stated_one():
    ont = get_ontology()
    assert ont.resources["ksre:resource/argocd-application"].reconciled_by is None
    assert ont.resources["ksre:resource/strimzi-nodepool-cr"].reconciled_by == "argoproj.io/application"
    from ksre_verifier.ontology import reconciler_accepted

    assert reconciler_accepted(ont.resources["ksre:resource/argocd-application"], FOREIGN_CONTROLLER)


SPELLINGS = ["argoproj.io/application", "ARGOPROJ.IO/APPLICATION", " argoproj.io/application", "argoproj.io/application ", "",
             FOREIGN_CONTROLLER, "kafka.strimzi.io/cluster-operator"]


@pytest.mark.parametrize("spelling", SPELLINGS, ids=[str(i) for i in range(len(SPELLINGS))])
def test_the_resolver_and_the_parent_comparison_accept_and_reject_the_same_spellings(spelling):
    from datetime import datetime, timezone

    from ksre.ownership import Target, resolve_ownership

    from ksre_verifier.freshness import prepare_fact
    from ksre_verifier.ontology import reconciler_accepted

    ont = get_ontology()
    args = pod_chain()
    fact = prepare_fact(args["evidence"][NODEPOOL])
    fact["ownership_observation"]["reconciling_controller"] = spelling
    target = Target(cluster=fact["target"]["cluster"], namespace=fact["target"]["namespace"], kind="KafkaNodePool",
                    name=fact["target"]["name"], api_group="kafka.strimzi.io", verb="patch")
    result = resolve_ownership(ont.document("ownership"), target, [fact], datetime.now(timezone.utc), ont.document("collectors"))
    resolver_rejects = getattr(result, "reason", None) == "conflicting_reconciliation"
    ours_rejects = not reconciler_accepted(ont.resources["ksre:resource/strimzi-nodepool-cr"], spelling)
    # The verifier compares exactly. The 0.4.0 resolver strips surrounding whitespace first, so it accepts the two
    # padded spellings; the verifier still refuses them (stricter, never weaker).
    assert ours_rejects == (spelling != "argoproj.io/application")
    assert resolver_rejects == (spelling.strip() != "argoproj.io/application")
    assert ours_rejects or not resolver_rejects
    # and the verifier's own stage refuses the same spelling on a parent fact
    parent = pod_chain()
    parent_observation(parent)["reconciling_controller"] = spelling
    refused = rule_names(run(parent, resolver=resolved_ok_resolver)) == ["ownership-unresolved"]
    assert refused == ours_rejects


def resolved_ok_resolver(*args, **kwargs):
    return resolved_ok()


def test_the_chain_is_walked_past_the_first_parent():
    """pod -> node pool -> GitOps application -> repository: a fact about the node pool that states its own parent is checked."""
    args = pod_chain()
    parent_observation(args)["parent_reference"] = {"kind": "Application", "name": "kafka-cluster-apps", "api_group": "argoproj.io"}
    assert run(args)["result"]["verdict"] == "pass"
    parent_observation(args)["parent_reference"]["kind"] = "ConfigMap"
    env = run(args, resolver=never_resolved)
    assert rule_names(env) == ["ownership-unresolved"]
    assert subject_of(env) == "/evidence/1/ownership_observation/parent_reference/kind"
    parent_observation(args)["parent_reference"] = {"kind": "Application", "name": "kafka-cluster-apps", "api_group": "evil.example.org"}
    assert subject_of(run(args, resolver=never_resolved)) == "/evidence/1/ownership_observation/parent_reference/api_group"


def test_the_application_fact_of_the_chain_is_held_to_the_model_too():
    args = pod_chain()
    parent_observation(args)["parent_reference"] = {"kind": "Application", "name": "kafka-cluster-apps", "api_group": "argoproj.io"}
    app = copy.deepcopy(args["evidence"][NODEPOOL])
    app["id"] = "ksre:fact/app"
    app["target"] = {**app["target"], "kind": "Application", "name": "kafka-cluster-apps"}
    app["ownership_observation"] = {"owned_live_resource": "ksre:resource/argocd-application",
                                    "parent_reference": {"kind": "ConfigMap", "name": "x"}}
    args["evidence"].append(app)
    env = run(args, resolver=never_resolved)
    assert subject_of(env) == "/evidence/4/ownership_observation/parent_reference/kind"
