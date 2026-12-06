"""plan_diagnostics evaluation after the common stages (contract section 5.3)."""

from __future__ import annotations

from typing import Any

from . import envelope as env
from . import results
from .context import Context, EvaluationError
from .ontology import READ_ACTION_CLASS


def _ids(value: Any, allowed: Any) -> list[str]:
    if not isinstance(value, (list, tuple)) or not all(isinstance(v, str) and v in allowed for v in value):
        raise EvaluationError
    return list(value)


def plan_diagnostics(ctx: Context) -> dict[str, Any]:
    ont = ctx.ontology
    symptom = ctx.args["symptom"]
    if symptom not in ont.symptoms:
        return env.missing_precondition(
            ctx.tool, "proposal", "unknown-symptom", "/symptom", known_symptoms=sorted(ont.symptoms)
        )
    plan = ctx.plan_diagnostic_investigation(ont.document("causal"), symptom)
    if getattr(plan, "symptom_id", None) != symptom:
        raise EvaluationError
    steps_raw = getattr(plan, "ordered_investigation_steps", None)
    if not isinstance(steps_raw, (list, tuple)) or not steps_raw:
        raise EvaluationError
    collector_ids = getattr(plan, "verification_collectors", None)
    if not isinstance(collector_ids, (list, tuple)) or not collector_ids:
        raise EvaluationError
    for cid in collector_ids:
        if not isinstance(cid, str) or ont.collectors.get(cid) != READ_ACTION_CLASS:
            raise EvaluationError
    steps = []
    for step in steps_raw:
        if not isinstance(step, dict):
            raise EvaluationError
        key = (step.get("from"), step.get("to"), step.get("condition"), step.get("verification_collector"))
        if key not in ont.edges:
            raise EvaluationError
        collector = step.get("verification_collector")
        if collector is not None and ont.collectors.get(collector) != READ_ACTION_CLASS:
            raise EvaluationError
        steps.append(
            {
                "from": key[0],
                "to": key[1],
                "condition": key[2],
                "collector": collector,
                "premature_actions_to_avoid": _ids(step.get("prohibited_premature_actions"), ont.actions),
            }
        )
    payload = {
        "symptom_id": symptom,
        "collectors": [{"id": cid, "read_only": True} for cid in collector_ids],
        "premature_actions_to_avoid": _ids(getattr(plan, "prohibited_premature_actions", None), ont.actions),
        "steps": steps,
        "upstream_states": _ids(getattr(plan, "upstream_states", None), ont.causal_nodes),
        "candidate_root_causes": _ids(getattr(plan, "candidate_root_causes", None), ont.causal_nodes),
    }
    return env.build(ctx.tool, results.passed("proposal", "cited"), plan=payload)
