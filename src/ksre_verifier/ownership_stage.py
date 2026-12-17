"""Stage 10: ownership (contract section 5.1)."""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any

from ksre.ownership import Target

from . import envelope as env
from . import results
from .context import Context, EvaluationError
from .freshness import prepare_fact
from .ontology import group_key, reconciler_accepted

MISSING_REASONS = frozenset(
    {
        "no_evidence_for_target",
        "missing_gitops_evidence",
        "missing_gitops_application",
        "missing_parent_reference",
        "missing_parent_cr_evidence",
        "missing_reconciler_evidence",
    }
)
STALE_REASON = "evidence_stale"

_RANK = {"proceed": 0, "repair": 1, "block": 2}


@dataclass(frozen=True)
class _Outcome:
    verdict: str  # proceed | repair | block
    envelope: dict[str, Any] | None


def _catalogue_subset(ctx: Context, ids: Any) -> list[str]:
    if not isinstance(ids, (list, tuple)):
        return []
    out: list[str] = []
    for item in ids:
        if isinstance(item, str) and item in ctx.ontology.collectors and item not in out:
            out.append(item)
    return out


def _mp(ctx: Context, rule_name: str, subject: str | None, base: dict[str, Any], **extra: Any) -> _Outcome:
    envelope = env.missing_precondition(ctx.tool, ctx.gate, rule_name, subject, **{**base, **extra})
    return _Outcome(envelope["result"]["verdict"], envelope)


def _ownership_details(ctx: Context, result: Any, invariant: str, on_violation: Any) -> dict[str, Any]:
    """Ontology ids of the resolver's answer; every one is checked against the pinned catalogue."""
    owner = getattr(result, "immediate_redirect", None)
    ultimate = getattr(result, "safe_change_target", None)
    path = getattr(result, "canonical_mutation_path", None)
    ont = ctx.ontology
    if owner not in ont.resources or ultimate not in ont.resources or path not in ont.mutation_paths:
        raise EvaluationError
    return {
        "invariant": invariant,
        "on_violation": on_violation if isinstance(on_violation, str) and on_violation in ont.on_violations else None,
        "owner": owner,
        "ultimate_owner": ultimate,
        "mutation_path": path,
    }


def _classify(ctx: Context, result: Any, base: dict[str, Any]) -> _Outcome:
    status = getattr(result, "status", None)
    if status == "resolved":
        prohibited_live = getattr(result, "prohibited_live_action", None)
        prohibited = (
            getattr(result, "blocked", False) is True
            or getattr(result, "action_verdict", "") == "prohibited"
            or bool(prohibited_live)
        )
        if not prohibited:
            return _Outcome("proceed", None)
        if not isinstance(prohibited_live, dict):
            raise EvaluationError
        invariant = prohibited_live.get("invariant_id")
        if invariant not in ctx.ontology.invariants:
            raise EvaluationError
        on_violation = prohibited_live.get("on_violation")
        ownership = _ownership_details(ctx, result, invariant, on_violation)
        # ksre.verdicts.operation_verdict decides (ontology rule R10): deny_and_redirect_to_* is
        # repair with the redirect target; block_destructive and anything else is block without one.
        try:
            payload = results.ownership_violation(ctx.gate, invariant, on_violation, ownership["owner"])
        except ValueError:
            raise EvaluationError from None
        envelope = env.build(ctx.tool, payload, **{**base, "ownership": ownership})
        return _Outcome(payload["verdict"], envelope)
    if status != "ownership_unresolved":
        raise EvaluationError
    reason = getattr(result, "reason", None)
    missing = getattr(result, "missing_evidence", [])
    if isinstance(reason, str) and reason in MISSING_REASONS:
        return _mp(ctx, "missing-evidence", None, base, missing_collectors=_catalogue_subset(ctx, missing))
    if reason == STALE_REASON:
        return _mp(ctx, "stale-evidence", None, base, stale_collectors=_catalogue_subset(ctx, missing))
    return _mp(ctx, "ownership-unresolved", None, base)


def _model_resource(ctx: Context, fact: dict[str, Any], observation: dict[str, Any]) -> Any:
    """The ownership-model resource a fact describes: the named one, else the only one of its kind."""
    ont = ctx.ontology
    named = observation.get("owned_live_resource")
    if isinstance(named, str):
        return ont.resources.get(named)
    kind = fact["target"]["kind"].casefold()
    candidates = [r for r in ont.resources.values() if r.kind.casefold() == kind]
    return candidates[0] if len(candidates) == 1 else None


def _chain_mismatch(ctx: Context, evidence: list[dict[str, Any]]) -> str | None:
    """Step B2: the parent chain in the evidence must be the one the ownership model declares.

    Returns the sanitised path of the first inconsistent value, or ``None``. The chain is walked from the
    facts about the request target that name a ``parent_reference`` through every fact matched as a parent,
    and onwards while those state a ``parent_reference`` of their own (facts of no chain are not looked at).
    At each level the parent kind must be that of the model parent, or of a registered alternative parent
    (``Ontology.parents_of``: a StrimziPodSet is owned by a KafkaNodePool or by the Kafka custom resource), and
    its api group, when present, must be that parent's (an absent group is accepted); for the request target its cluster and namespace
    must be absent or the request target's (a parent the model puts in a GitOps tier is not tied to the
    workload namespace); and a fact about the parent that names ``owned_live_resource`` must name exactly
    the model parent. A fact about the target must have a model parent; a parent fact about a resource
    the model does not know is not decided here.
    """
    ont = ctx.ontology
    target = ctx.args["target"]
    pending: list[int] = []
    for index, fact in enumerate(evidence):
        ft = fact["target"]
        if ((ft["cluster"], ft["namespace"], ft["name"]) == (target["cluster"], target["namespace"], target["name"])
                and ft["kind"].casefold() == target["kind"].casefold()):
            pending.append(index)
    about_target = set(pending)
    seen: set[int] = set()
    while pending:
        index = pending.pop(0)
        if index in seen:
            continue
        seen.add(index)
        fact = evidence[index]
        observation = fact.get("ownership_observation")
        if not isinstance(observation, dict) or not isinstance(observation.get("parent_reference"), dict):
            continue
        ft = fact["target"]
        base = f"/evidence/{index}/ownership_observation"
        reference = observation["parent_reference"]
        resource = _model_resource(ctx, fact, observation)
        if resource is None and index not in about_target:
            continue
        # The model parent, or a registered alternative (a StrimziPodSet is owned by a KafkaNodePool or by the
        # Kafka custom resource): the first accepted parent of the referenced kind.
        accepted = ont.parents_of(resource)
        if not accepted:
            return f"{base}/parent_reference"
        parent = next((p for p in accepted if p.kind.casefold() == reference["kind"].casefold()), None)
        if parent is None:
            return f"{base}/parent_reference/kind"
        # An absent group is a wildcard (the ontology resolver treats it so, and a collector may omit it);
        # a present one must be the model parent's.
        if "api_group" in reference and group_key(reference["api_group"]) != group_key(parent.group):
            return f"{base}/parent_reference/api_group"
        if index in about_target and not ont.is_gitops_resource(parent.id):
            if reference.get("cluster", target["cluster"]) != target["cluster"]:
                return f"{base}/parent_reference/cluster"
            if reference.get("namespace", target["namespace"]) != target["namespace"]:
                return f"{base}/parent_reference/namespace"
        for other_index, other in enumerate(evidence):
            ot = other["target"]
            if (ot["name"] != reference["name"] or ot["kind"].casefold() != parent.kind.casefold()
                    or ot["cluster"] != reference.get("cluster", ft["cluster"])
                    or ot["namespace"] != reference.get("namespace", ft["namespace"])):
                continue
            # A fact about the parent that states an api group must state the model parent's: otherwise a
            # GitOps fact about a same-named resource of another group would be matched as the parent.
            if "api_group" in ot and group_key(ot["api_group"]) != group_key(parent.group):
                return f"/evidence/{other_index}/target/api_group"
            # Step B already rejects a named resource of another kind, so with a model in which each kind
            # names one resource this cannot fail; it is kept for a model in which two resources share a kind,
            # where a fact about the parent could otherwise name the sibling.
            named = (other.get("ownership_observation") or {}).get("owned_live_resource")
            if named is not None and named != parent.id:
                return f"/evidence/{other_index}/ownership_observation/owned_live_resource"
            pending.append(other_index)
    return None


def _target_group_mismatch(ctx: Context, evidence: list[dict[str, Any]]) -> str | None:
    """A fact that reaches the resolver and states ``target.api_group`` must state its model resource's group.

    The resolver treats an absent group as a wildcard, so a present but foreign group on a fact must not
    be matched to the model resource (Kafka CR of the R3 redirect, node pool parent, pod).
    """
    for index, fact in enumerate(evidence):
        observation = fact.get("ownership_observation")
        if not isinstance(observation, dict) or "api_group" not in fact["target"]:
            continue
        resource = _model_resource(ctx, fact, observation)
        if resource is not None and group_key(fact["target"]["api_group"]) != group_key(resource.group):
            return f"/evidence/{index}/target/api_group"
    return None


def _reconciler_mismatch(ctx: Context, evidence: list[dict[str, Any]]) -> str | None:
    """A fact that reaches the resolver and states ``reconciling_controller`` must state its model resource's reconciler.

    The pinned resolver compares only the request target's reconciler; a parent (or any other) fact
    would otherwise rest the chain on a controller the model does not describe. An absent value stays
    accepted, as it is for the target.
    """
    for index, fact in enumerate(evidence):
        observation = fact.get("ownership_observation")
        if not isinstance(observation, dict) or "reconciling_controller" not in observation:
            continue
        resource = _model_resource(ctx, fact, observation)
        if resource is not None and not reconciler_accepted(resource, observation["reconciling_controller"]):
            return f"/evidence/{index}/ownership_observation/reconciling_controller"
    return None


def _fill_parent_groups(ctx: Context, facts: list[dict[str, Any]]) -> None:
    """On the copies handed to the resolver, give every ``parent_reference`` without a group the model parent's."""
    ont = ctx.ontology
    for fact in facts:
        observation = fact.get("ownership_observation")
        reference = observation.get("parent_reference") if isinstance(observation, dict) else None
        if not isinstance(reference, dict) or "api_group" in reference:
            continue
        resource = _model_resource(ctx, fact, observation)
        kind = reference.get("kind")
        parent = next(
            (p for p in ont.parents_of(resource) if isinstance(kind, str) and p.kind.casefold() == kind.casefold()),
            None,
        )
        if parent is not None:
            reference["api_group"] = parent.group


def check_ownership(ctx: Context, verbs: tuple[str, ...], base: dict[str, Any]) -> dict[str, Any] | None:
    """Return a final envelope, or ``None`` to proceed to the next stage."""
    args, ont = ctx.args, ctx.ontology
    target = args["target"]
    kind = target["kind"]
    # Step A: registry.
    if kind.casefold() not in ont.resource_kinds:
        return _mp(ctx, "unregistered-resource", "/target/kind", base).envelope
    # A stated api group must be the group of a model resource of that kind (``""`` and ``core`` are equal).
    if "api_group" in target and not ont.registers_group(kind, target["api_group"]):
        return _mp(ctx, "unregistered-resource", "/target/api_group", base).envelope
    # Step B: a caller cannot re-label a resource to escape its invariants.
    evidence = args.get("evidence", [])
    for index, fact in enumerate(evidence):
        obs = fact.get("ownership_observation")
        if isinstance(obs, dict) and "owned_live_resource" in obs:
            info = ont.resources.get(obs["owned_live_resource"]) if isinstance(obs["owned_live_resource"], str) else None
            if info is None or info.kind.casefold() != fact["target"]["kind"].casefold():
                return _mp(
                    ctx, "ownership-unresolved", f"/evidence/{index}/ownership_observation/owned_live_resource", base
                ).envelope
    # Step B2: the parent chain must be the one the ownership model declares, before anything is
    # resolved, so no clearance and no redirect can rest on a chain the model does not contain.
    mismatch = _chain_mismatch(ctx, evidence) or _target_group_mismatch(ctx, evidence) or _reconciler_mismatch(ctx, evidence)
    if mismatch is not None:
        return _mp(ctx, "ownership-unresolved", mismatch, base).envelope
    # Step C: resolve once per verb; the most severe outcome decides, first verb wins ties.
    facts = [prepare_fact(f) for f in evidence if isinstance(f.get("ownership_observation"), dict)]
    _fill_parent_groups(ctx, facts)
    best: _Outcome | None = None
    for verb in verbs:
        resolver_target = Target(
            cluster=target["cluster"], namespace=target["namespace"], kind=kind, name=target["name"],
            api_group=target.get("api_group", ""), verb=verb,
        )
        result = ctx.resolve_ownership(
            ctx.ontology.document("ownership"), resolver_target, copy.deepcopy(facts), ctx.now,
            ctx.ontology.document("collectors"),
        )
        outcome = _classify(ctx, result, base)
        if best is None or _RANK[outcome.verdict] > _RANK[best.verdict]:
            best = outcome
    if best is None:
        raise EvaluationError
    return best.envelope
