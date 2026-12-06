"""Stage 12: action preconditions (contract section 5.2)."""

from __future__ import annotations

from typing import Any

from ksre.actions import ActionTarget, OwnershipClearance

from . import envelope as env
from . import results
from . import telemetry
from .context import Context, EvaluationError
from .freshness import prepare_fact
from .sanitize import sanitize_path

PLAN_REVISION = "verifier-v1"


def _list(value: Any) -> list[Any]:
    return list(value) if isinstance(value, (list, tuple)) else []


def _foreign_api_group(ctx: Context) -> int | None:
    """Index of the first evidence fact (stale or not) whose explicit ``target.api_group`` is not registered for its kind.

    Only registered kinds can be checked; a fact of another kind, or without an ``api_group``, is not
    affected. The comparison is the ownership stage's (``Ontology.registers_group``).
    """
    for index, fact in enumerate(ctx.args.get("evidence", [])):
        target = fact.get("target") if isinstance(fact, dict) else None
        if not isinstance(target, dict) or "api_group" not in target:
            continue
        kind = target.get("kind")
        if isinstance(kind, str) and kind.casefold() in ctx.ontology.resource_kinds \
                and not ctx.ontology.registers_group(kind, target["api_group"]):
            return index
    return None


def check_preconditions(ctx: Context, action_id: str, base: dict[str, Any]) -> dict[str, Any]:
    args, ont = ctx.args, ctx.ontology
    target = args["target"]
    action_target = ActionTarget(
        cluster=target["cluster"],
        namespace=target["namespace"],
        kind=target["kind"],
        name=target["name"],
        broker_id=target.get("broker_id"),
        kafka_cluster=target.get("kafka_cluster"),
    )
    # The verifier is the deterministic gate: only here, with ownership resolved from fresh
    # evidence for every verb and no violated invariant, it attests clearance. The clearance
    # never leaves the process and no approval record is ever constructed or accepted.
    clearance = OwnershipClearance(
        action_id=action_id,
        target=action_target,
        plan_revision=PLAN_REVISION,
        verdict="cleared",
        verified_by_gateway=True,
    )
    foreign = _foreign_api_group(ctx)
    if foreign is not None:
        return env.missing_precondition(
            ctx.tool,
            ctx.gate,
            "missing-precondition",
            sanitize_path(ctx.tool, ["evidence", foreign, "target", "api_group"]),
            **{
                **base,
                "missing_collectors": [],
                "stale_collectors": [],
                "failed_precondition_count": 0,
                "unverified_precondition_count": 1,
            },
        )
    facts = [prepare_fact(f) for f in args.get("evidence", [])]
    # Before delegating: representations of one observation must agree in every non-stale fact, whatever the
    # action, collector or target (``telemetry``). A fact that says two different things is not evidence the
    # precondition holds; the evaluator takes the first one.
    disagreement = telemetry.find_disagreement(facts, str(target["name"]).strip(), ctx.now, ont.collectors)
    if disagreement is not None:
        return env.missing_precondition(
            ctx.tool,
            ctx.gate,
            "missing-precondition",
            sanitize_path(ctx.tool, ["evidence", disagreement.index, *disagreement.path]),
            **{
                **base,
                "missing_collectors": [],
                "stale_collectors": list(disagreement.stale_collectors),
                "failed_precondition_count": 0,
                "unverified_precondition_count": 1,
            },
        )
    def evaluate(evidence: list[dict[str, Any]]) -> Any:
        return ctx.evaluate_action_preconditions(
            ctx.ontology.document("actions"),
            action_id,
            evidence,
            ctx.now,
            target=action_target,
            ownership=clearance,
            plan_revision=PLAN_REVISION,
        )

    result = evaluate(facts)
    if getattr(result, "status", None) == "ready_for_execution":
        # A pass on the evidence as sent must also hold for its canonical form (``telemetry.canonical_facts``):
        # the evaluator reads one spelling of each observation, so every spelling is made explicit and the
        # evaluator is asked again. Only a pass is ever re-evaluated; any other outcome of the first call stands.
        registered = {r.kind for r in ont.resources.values()}
        canonical = telemetry.canonical_facts(facts, registered, str(target["name"]).strip())
        if canonical != facts:
            result = evaluate(canonical)
    status = getattr(result, "status", None)
    required = list(ont.actions[action_id].required_collectors)
    present = _list(getattr(result, "evidence_present", []))
    stale_raw = _list(getattr(result, "stale_collectors", []))
    flagged = [c for c in dict.fromkeys(stale_raw) if isinstance(c, str) and c in ont.collectors]
    missing = [c for c in required if c not in present and c not in flagged]
    # A collector with a fresh, accepted fact is neither stale nor missing, even when a stale duplicate
    # of its fact sits next to the fresh one (the evaluator flags every stale fact it sees).
    stale = [c for c in flagged if c not in present]
    failed = len(_list(getattr(result, "failed_preconditions", [])))
    unverified = len(_list(getattr(result, "unverified_checks", [])))
    fields = {
        **base,
        "missing_collectors": missing,
        "stale_collectors": stale,
        "failed_precondition_count": failed,
        "unverified_precondition_count": unverified,
    }
    if status == "ready_for_execution":
        return env.build(ctx.tool, results.passed(ctx.gate, "observed"), **fields)
    if status == "requires_approval":
        # No violation category means "checks hold, a person must approve", so this service never
        # emits escalate: it fails closed as a missing precondition (the approval cannot be verified).
        return env.missing_precondition(ctx.tool, ctx.gate, "human-approval-required", **fields, requires_human_approval=True)
    if status == "blocked_precondition":
        return env.missing_precondition(ctx.tool, ctx.gate, "precondition-failed", **fields)
    if status == "blocked_by_ownership":
        return env.build(ctx.tool, results.blocked_by_ownership(ctx.gate, action_id), **fields)
    if status == "preconditions_unmet":
        names: list[str] = []
        if missing:
            names.append("missing-evidence")
        if stale:
            names.append("stale-evidence")
        if len(_list(getattr(result, "missing_preconditions", []))) > len(missing) + len(stale) or not names:
            names.append("missing-precondition")
        return env.build(ctx.tool, results.missing_precondition(ctx.gate, names), **fields)
    if status == "pending_gateway_verification":
        return env.missing_precondition(ctx.tool, ctx.gate, "missing-precondition", **fields)
    raise EvaluationError
