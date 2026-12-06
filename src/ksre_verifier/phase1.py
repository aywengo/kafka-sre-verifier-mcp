"""Shared findings and envelope assembly for the offline validation tools.

``unverified`` is only ever a claim status. An ``escalate`` result is emitted only when every
finding is a cited ontology rule whose own verdict for the gate is ``escalate``.
"""

from __future__ import annotations

from dataclasses import dataclass

from ksre import verdicts

from . import envelope as env
from . import results
from .context import EvaluationError
from .names import pointer, public_alternative, public_id, public_name
from .pinned_data import KAFKA_VERSION, catalogue_pin

CAT = verdicts.CATEGORY_PREFIX
INVENTED = CAT + "invented-config-key"
VERSION_MISMATCH = CAT + "version-mismatch"
DANGEROUS = CAT + "dangerous-default"
UNSATISFIABLE = CAT + "unsatisfiable-config"
MISSING = verdicts.MISSING_PRECONDITION_CATEGORY
FORBIDDEN = verdicts.FORBIDDEN_CATEGORY
UNKNOWN_SCHEMA = verdicts.UNKNOWN_SCHEMA_CATEGORY
_MAX_FINDINGS = 64


@dataclass(frozen=True)
class Finding:
    code: str
    rule: str
    verdict: str
    message: str
    claim: str
    name: str | None
    path: tuple[object, ...]
    alternative: str | None = None
    redirect_target: str | None = None
    explanation: str = ""


def block_or_repair(gate: str) -> str:
    return "repair" if gate == env.PROPOSAL else "block"


def cited(code: str, rule: str, message: str, name: str | None, path: tuple[object, ...], gate: str, **extra: object) -> Finding:
    return Finding(
        code=code,
        rule=rule,
        verdict=block_or_repair(gate),
        message=message,
        claim="cited",
        name=public_name(name) if name is not None else None,
        path=path,
        alternative=public_alternative(extra.get("alternative")),
        redirect_target=public_id(extra.get("redirect_target")),
        explanation=extra.get("explanation") if isinstance(extra.get("explanation"), str) else "",
    )


def finish(tool: str, gate: str, findings: list[Finding], pinned_version: str | None = None) -> dict:
    """One envelope. An empty finding list is a cited pass."""
    version = pinned_version or KAFKA_VERSION
    commit = str(catalogue_pin()["git_commit"])
    if not findings:
        return env.build(
            tool,
            results.passed(gate, "cited"),
            pinned_version=version,
            catalogue_commit=commit,
            findings=[],
        )
    ordered = sorted(findings, key=lambda item: (item.code, item.rule, pointer(item.path), item.name or ""))
    claim = "unverified" if any(item.claim == "unverified" for item in ordered) else "cited"
    verdict = verdicts.strictest(item.verdict for item in ordered)
    if claim == "unverified":
        floor = verdicts.required_verdict(MISSING, gate)
        verdict = verdicts.strictest((verdict, floor))
    forbidden_present = any(item.code in (FORBIDDEN, CAT + "secret-exposure") for item in ordered)
    violations = []
    details = []
    for item in ordered:
        subject = item.name or pointer(item.path)
        violation: dict = {
            "code": item.code,
            "category": item.code,
            "message": item.message,
            "rule": item.rule,
        }
        if subject:
            violation["subject"] = subject
        redirect = None if forbidden_present else public_id(item.redirect_target)
        if redirect:
            violation["redirect_target"] = redirect
        violations.append(violation)
        details.append(
            {
                "subject": pointer(item.path),
                "name": item.name,
                "code": item.code,
                "rule": item.rule,
                "pinned_version": version,
                "alternative": public_alternative(item.alternative),
                "redirect_target": redirect,
                "explanation": item.explanation,
            }
        )
    if len(violations) > _MAX_FINDINGS:
        violations = violations[:_MAX_FINDINGS]
        details = details[:_MAX_FINDINGS]
    payload = {
        "contract_version": verdicts.contract_version(),
        "bundle_digest": results.pinned_digest(),
        "gate_context": results.gate_of(gate),
        "deterministic_verdict": verdict,
        "verdict": verdict,
        "violations": violations,
        "claim_status": claim,
        "quarantined": False,
    }
    if not results.self_check(payload):
        raise EvaluationError
    return env.build(
        tool,
        payload,
        pinned_version=version,
        catalogue_commit=commit,
        findings=details,
    )
