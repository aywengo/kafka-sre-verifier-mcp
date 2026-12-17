"""Stage 12: action preconditions (contract section 5.2).

The evaluator's result becomes a payload through ``ksre.actions.action_verdict`` (``results.action_outcome``),
so the codes, the verdict and the claim status are the ontology's: a precondition observed to fail is
``precondition-failed`` and ``observed``, a check that could not be made is ``missing-precondition`` and
``unverified``, a result with both keeps both violations and is ``unverified``, and an outstanding approval
after every deterministic precondition held is ``approval-required`` (``escalate``, ``observed``).
"""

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

#: Evaluator statuses that say every deterministic precondition holds and only a valid approval is outstanding.
#: This service supplies no approval record, so ``approval_mismatch`` and ``approval_expired`` are not expected;
#: the ontology answers them exactly as ``requires_approval`` and so does this stage.
_APPROVAL_STATUSES = ("requires_approval", "approval_mismatch", "approval_expired")
#: Evaluator statuses that say every deterministic precondition holds.
_HOLDING_STATUSES = ("ready_for_execution", *_APPROVAL_STATUSES)
#: Every evaluator status this stage understands. Any other status is an evaluation error.
_KNOWN_STATUSES = (
    *_HOLDING_STATUSES,
    "blocked_precondition",
    "blocked_by_ownership",
    "preconditions_unmet",
    "pending_gateway_verification",
)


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
    if getattr(result, "status", None) in _HOLDING_STATUSES:
        # A result that says every precondition holds (a pass, or an outstanding approval) must also hold for
        # the canonical form of the evidence (``telemetry.canonical_facts``): the evaluator reads one spelling of
        # each observation, so every spelling is made explicit and the evaluator is asked again. Only such a
        # result is ever re-evaluated; any other outcome of the first call stands.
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
    unmet = len(_list(getattr(result, "missing_preconditions", [])))
    fields = {
        **base,
        "missing_collectors": missing,
        "stale_collectors": stale,
        "failed_precondition_count": failed,
        "unverified_precondition_count": unverified,
    }
    if status not in _KNOWN_STATUSES:
        raise EvaluationError
    # The verifier's own reading of the result: nothing failed, nothing missing, nothing unverified, nothing stale.
    clean = not (failed or unverified or unmet or missing or stale)
    if status == "ready_for_execution":
        # ``action_outcome`` returns None only for a pass the ontology states explicitly and that validates for
        # this gate and the pinned digest; its fail-closed or malformed answers raise ``EvaluationError``.
        if not clean or results.action_outcome(ctx.gate, result, [], action_id) is not None:
            raise EvaluationError
        return env.build(ctx.tool, results.passed(ctx.gate, "observed"), **fields)
    if status == "preconditions_unmet":
        names: list[str] = []
        if missing:
            names.append("missing-evidence")
        if stale:
            names.append("stale-evidence")
        if unmet > len(missing) + len(stale) or not names:
            names.append("missing-precondition")
    else:
        names = ["missing-precondition"]
    payload = results.action_outcome(ctx.gate, result, names, action_id)
    if payload is None:
        raise EvaluationError
    approval = any(v["category"] == results.APPROVAL_REQUIRED for v in payload["violations"])
    if approval and not (
        status in _APPROVAL_STATUSES and clean and ont.actions[action_id].requires_human_approval
    ):
        # Approval is reported only when every deterministic precondition holds for the verifier as well
        # (ontology violation-category R7 and R8). Anything else is a missing precondition.
        return env.missing_precondition(ctx.tool, ctx.gate, "missing-precondition", **fields)
    if approval:
        fields["requires_human_approval"] = True
    return env.build(ctx.tool, payload, **fields)
