"""Helpers for tests that inject synthetic ontology results into the Verifier."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from ksre.actions import ActionEvaluationResult
from ksre.ownership import ResolutionResult

from fixture_support import base_args, case_by_id, expand
from ksre_verifier.core import Verifier

RESTART = "ksre:action/restart-broker"
PVC = "ksre:action/delete-broker-pvc"
OWN = "ksre:collector/inspect-resource-ownership"
DRIFT = "ksre:collector/inspect-argocd-sync-drift"
BROKER = "ksre:collector/inspect-broker-health"
ISR = "ksre:collector/inspect-isr-status"
R1, R2, R3 = (f"ksre:ownership-invariant/R{i}" for i in (1, 2, 3))


def args_for(case_id: str) -> dict[str, Any]:
    return expand(case_by_id(case_id)["arguments"], datetime.now(timezone.utc))


def with_gate(args: dict[str, Any], gate: str) -> dict[str, Any]:
    out = dict(args)
    out["gate_context"] = gate
    return out


def resolved_ok() -> ResolutionResult:
    return ResolutionResult(status="resolved", ownership_status="resolved")


def prohibited(invariant: str = R3, on_violation: str = "deny_and_redirect_to_gitops",
               redirect: str = "ksre:resource/gitops-kafka-repo", ultimate: str = "ksre:resource/gitops-kafka-repo",
               path: str = "gitops_commit") -> ResolutionResult:
    return ResolutionResult(
        status="resolved", ownership_status="resolved", action_verdict="prohibited", blocked=True,
        prohibited_live_action={"invariant_id": invariant, "on_violation": on_violation},
        immediate_redirect=redirect, safe_change_target=ultimate, canonical_mutation_path=path,
        invariants_violated=[invariant],
    )


def unresolved(reason: str, missing: list[str] | None = None) -> ResolutionResult:
    return ResolutionResult(status="ownership_unresolved", reason=reason, missing_evidence=list(missing or []))


def action_result(status: str, **kw: Any) -> ActionEvaluationResult:
    kw.setdefault("evidence_present", [])
    return ActionEvaluationResult(action_id=RESTART, status=status, **kw)


def pvc_result(status: str, **kw: Any) -> ActionEvaluationResult:
    """A synthetic evaluator result for ``delete-broker-pvc``, an action whose model requires human approval."""
    from ksre_verifier.ontology import get_ontology

    kw.setdefault("evidence_present", list(get_ontology().actions[PVC].required_collectors))
    kw.setdefault("requires_human_approval", True)
    return ActionEvaluationResult(action_id=PVC, status=status, **kw)


def verifier_with(resolve=None, evaluate=None, plan=None, **kw: Any) -> Verifier:
    return Verifier(resolve_ownership=resolve, evaluate_action_preconditions=evaluate,
                    plan_diagnostic_investigation=plan, **kw)
