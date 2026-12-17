"""Construction of every ontology verdict payload (``result``) the service returns.

This is the only module that builds results, so the outcome mapping (contract section 5) can be
read in one place. Wherever the ontology has a helper (``ksre.verdicts.operation_verdict``,
``ksre.verdicts.fail_closed``) the payload comes from that helper; this module then adds only the
fields the helpers do not set: ``rule`` and ``subject`` on each violation, ``claim_status`` and
``quarantined``. The missing precondition (violation category R4) has no helper for more than one
rule, so its verdict is read from ``ksre.verdicts.required_verdict`` and never hard-coded. The result
of the action evaluator is turned into a payload by ``ksre.actions.action_verdict`` (violation
categories R6, R7 and R8): a failed precondition, an outstanding approval and a mixed result take their
codes, verdict and claim status from that helper.

Absent means absent: ``subject``, ``redirect_target`` and ``failure_mode`` are omitted, never
``None``. Nothing here takes text from a request, with one exception: ``judged`` and ``raised_to_block`` copy the
``deterministic_result`` of an ``evaluate_risk`` call, which is caller text that has passed the secret and shell-fragment
checks. Everywhere else ``subject`` is a sanitised schema path passed in by the caller, every ``message`` is static, and
rules are ontology ids or ``verifier:rule/<name>``.

| outcome | built by | codes |
|---|---|---|
| unknown tool, decode failure, schema/evidence/precondition gaps | ``missing_precondition`` | missing-precondition |
| a precondition observed to fail (alone, or beside checks that could not be made) | ``action_outcome`` | precondition-failed (+ missing-precondition) |
| every deterministic precondition holds and a person must approve | ``action_outcome`` | approval-required |
| secret in arguments, forbidden operation | ``forbidden`` | forbidden-operation (+ secret-exposure) |
| unknown api version, ontology version or digest mismatch | ``fail_closed`` (``unknown-schema-or-version``) | unknown-schema-or-version |
| timeout, evaluation error | ``fail_closed`` (``timeout`` / ``malformed-reply``) | verifier-failure |
| ownership violation from the resolver | ``ownership_violation`` | ownership-violation |
| ``blocked_by_ownership`` from the evaluator | ``blocked_by_ownership`` | ownership-violation |
| pass | ``passed`` | none |
| ``evaluate_risk``: the optional judge is not enabled | ``judge_not_enabled`` (``missing_precondition``, joined with a valid input) | missing-precondition |
| ``evaluate_risk``: the input result is not valid for the gate | ``fail_closed`` (``deterministic-result-invalid``) | verifier-failure |
| ``evaluate_risk``: a judge outcome on a passing input result | ``judged`` (the input plus one ``judge`` member) | none |
| ``evaluate_risk``: the caller's ``deterministic_result`` says ``block`` and the answer was ``repair`` | ``raised_to_block`` (only the two verdict words change) | unchanged |
"""

from __future__ import annotations

import copy
from typing import Any

from ksre import verdicts

from .context import EvaluationError
from .pin import load_pin

CATEGORY_PREFIX = verdicts.CATEGORY_PREFIX
MISSING_PRECONDITION = verdicts.MISSING_PRECONDITION_CATEGORY
PRECONDITION_FAILED = verdicts.PRECONDITION_FAILED_CATEGORY
APPROVAL_REQUIRED = verdicts.APPROVAL_REQUIRED_CATEGORY
OWNERSHIP_VIOLATION = verdicts.OWNERSHIP_CATEGORY
RULE_PREFIX = "verifier:rule/"

#: Static text per verifier rule name (``verifier:rule/<name>``). Every name is the rule of a missing-precondition
#: violation, except ``precondition-failed`` (category precondition-failed) and ``human-approval-required``
#: (category approval-required).
MESSAGES: dict[str, str] = {
    "unknown-tool": "The requested tool is not provided by this service.",
    "malformed-payload": "The request is malformed or does not match the tool input schema.",
    "payload-too-large": "The request exceeds the size limit.",
    "unknown-action": "The action is not an action of the pinned ontology.",
    "target-kind-mismatch": "The target kind is not one the action declares.",
    "action-verb-mismatch": "The verb is not one the action uses.",
    "missing-evidence": "Required collector evidence is missing.",
    "stale-evidence": "Required collector evidence is stale or not yet valid.",
    "unregistered-resource": "The target kind is not registered in the pinned ownership model.",
    "ownership-unresolved": "Ownership of the target could not be resolved from the supplied evidence.",
    "precondition-failed": "An action precondition was evaluated from the supplied evidence and did not hold.",
    "missing-precondition": "An action precondition cannot be verified from the supplied evidence.",
    "unknown-symptom": "The symptom is not a symptom of the pinned causal model.",
    "human-approval-required": "Every deterministic precondition holds; the action still requires human approval, which this service cannot verify.",
    "invented-config-key": "The configuration key is not in the pinned catalogue for this scope.",
    "invented-flag": "The flag is not in the pinned command grammar.",
    "invented-command": "The command is not in the pinned command grammar.",
    "invalid-config-value": "The configuration value is not valid for the pinned catalogue.",
    "catalogue-not-covered": "The key is outside the pinned catalogue for this scope.",
    "config-version-mismatch": "The configuration key is not defined for the requested Kafka version.",
    "strimzi-forbidden-key": "The key is forbidden in this Strimzi resource.",
    "invalid-manifest-field": "The manifest field is not valid for the pinned schema.",
    "timestamp-offset-required": "The timestamp flag requires an explicit RFC 3339 offset.",
    "server-dry-run": "Server dry-run is not available to this offline verifier.",
    "live-mutation-not-canonical": "A live mutation is not the canonical change path for this resource.",
    "config-indeterminate": "The pinned configuration rule cannot be evaluated from the supplied inputs.",
    "missing-subcommand": "The command does not name a subcommand.",
    "unguarded-destructive": "A mutating Kafka command is not a read-only invocation, so its preconditions are not established.",
    "missing-flag-value": "A flag that takes a value was given none.",
    "kb-not-loaded": "No knowledge base is loaded in this service.",
    "unsupported-kb-version": "The version is not one the loaded knowledge base serves for this component.",
    "kb-no-match": "No record of the loaded knowledge base matches the request.",
    "judge-not-enabled": "The optional risk judge is not enabled in this service.",
}

#: Verifier rule names of the fail-closed outcomes (these use the helper's own message).
FAIL_CLOSED_RULES = (
    "unknown-api-version",
    "ontology-version-mismatch",
    "bundle-digest-mismatch",
    "evaluation-timeout",
    "evaluation-error",
    "unknown-kafka-version",
    "unknown-command-version",
    "unknown-manifest-schema",
    "kb-bundle-mismatch",
    "deterministic-result-invalid",
)

RULE_NAMES = frozenset(MESSAGES) | frozenset(FAIL_CLOSED_RULES)

UNKNOWN_SCHEMA = "unknown-schema-or-version"
TIMEOUT = "timeout"
MALFORMED_REPLY = "malformed-reply"

#: The ontology judge actions (``verdicts.apply_judge``) and the static ``note`` each outcome of the risk judge carries.
JUDGE_ANNOTATE = verdicts.JUDGE_ANNOTATE
JUDGE_ESCALATE = verdicts.JUDGE_ESCALATE
NOTE_ADVISORY = "advisory"
NOTE_ESCALATION = "judge-escalation"
NOTE_UNAVAILABLE = "judge-unavailable"
NOTE_UNVERIFIED = "unverified-judge"


def pinned_digest() -> str:
    return str(load_pin()["bundle_digest"])


def gate_of(value: Any) -> str:
    """Ontology rule R8: a missing, invalid or unknown gate context is ``tool-execution``."""
    return verdicts.resolve_gate_context(value)


def _violation_extras(violation: dict[str, Any], rule: str, subject: str | None) -> dict[str, Any]:
    out = dict(violation)
    out["rule"] = rule
    if isinstance(subject, str) and subject:
        out["subject"] = subject
    return out


def _complete(payload: dict[str, Any], rules: list[str], claim: str, subject: str | None) -> dict[str, Any]:
    """Add ``rule``/``subject`` to every violation (``rules`` is one id or one per violation)."""
    violations = payload["violations"]
    if len(rules) == 1:
        rules = rules * len(violations)
    if len(rules) != len(violations):
        raise ValueError("one rule per violation is required")
    payload["violations"] = [_violation_extras(v, r, subject) for v, r in zip(violations, rules)]
    payload["claim_status"] = claim
    payload.setdefault("quarantined", False)
    return payload


def missing_precondition(
    gate: Any, names: list[str], subject: str | None = None, *, strict: bool = False
) -> dict[str, Any]:
    """A result that could not establish a precondition: block on tool-execution, repair on proposal.

    ``strict`` forces ``block`` in every gate context (the request could not be decoded, so nothing
    about it is trusted; a stricter verdict than the ontology requires is valid).

    ``names`` are verifier rule names (keys of ``MESSAGES``), one violation each, in the order given.
    """
    context = gate_of(gate)
    violations = [
        {
            "code": MISSING_PRECONDITION,
            "category": MISSING_PRECONDITION,
            "message": MESSAGES[name],
            "rule": RULE_PREFIX + name,
            **({"subject": subject} if isinstance(subject, str) and subject else {}),
        }
        for name in names
    ]
    verdict = "block" if strict else verdicts.required_verdict(MISSING_PRECONDITION, context)
    return {
        "contract_version": verdicts.contract_version(),
        "bundle_digest": pinned_digest(),
        "gate_context": context,
        "deterministic_verdict": verdict,
        "verdict": verdict,
        "violations": violations,
        "claim_status": "unverified",
        "quarantined": False,
    }


def _is_validated_pass(payload: dict[str, Any], context: str) -> bool:
    """An explicit pass of ``action_verdict`` for exactly this gate context and the pinned bundle digest."""
    digest = pinned_digest()
    try:
        checked = verdicts.check_payload(payload, expected_digest=digest).ok
    except Exception:  # a payload the ontology check cannot read is not a pass
        return False
    return (
        checked is True
        and payload.get("deterministic_verdict") == "pass"
        and payload.get("violations") == []
        and payload.get("gate_context") == context
        and payload.get("bundle_digest") == digest
        and payload.get("contract_version") == verdicts.contract_version()
        and payload.get("claim_status") == "observed"
        and "failure_mode" not in payload
    )


def action_outcome(
    gate: Any, evaluation: Any, missing_names: list[str], action_id: str
) -> dict[str, Any] | None:
    """The result of the action evaluator as a payload, from ``ksre.actions.action_verdict`` (R6, R7, R8).

    The helper decides the codes, the verdict and the claim status; this function adds only ``rule``,
    ``message`` and ``quarantined``. A precondition-failed violation gets the rule ``precondition-failed``
    and an approval-required violation the rule ``human-approval-required``. The one missing-precondition
    violation of the helper becomes one violation per name of ``missing_names`` (``missing-precondition``
    when the list is empty), in the order given. An ownership violation (an action blocked by an ownership
    invariant with no verified redirect) gets ``action_id`` as its rule and is ``observed``.

    Returns ``None`` only for a pass the helper states explicitly and that is valid for this gate and the pinned
    digest (``_is_validated_pass``). Anything else the table above does not name raises ``EvaluationError``: the
    helper's own fail-closed payload (``failure_mode``), a reply that is not a payload, a pass that does not
    validate, an unsupported violation or claim status. A missing or broken answer is never read as a pass.
    """
    from ksre import actions

    context = gate_of(gate)
    payload = actions.action_verdict(evaluation, context, bundle_digest=pinned_digest())
    if not isinstance(payload, dict) or "failure_mode" in payload:
        raise EvaluationError
    if payload.get("verdict") == "pass":
        if not _is_validated_pass(payload, context):
            raise EvaluationError
        return None
    if not isinstance(payload.get("violations"), list) or not payload["violations"]:
        raise EvaluationError
    violations: list[dict[str, Any]] = []
    for violation in payload["violations"]:
        category = violation.get("category") if isinstance(violation, dict) else None
        if category == PRECONDITION_FAILED:
            names = ["precondition-failed"]
        elif category == APPROVAL_REQUIRED:
            names = ["human-approval-required"]
        elif category == MISSING_PRECONDITION:
            names = list(missing_names) or ["missing-precondition"]
        elif category == OWNERSHIP_VIOLATION and len(payload["violations"]) == 1:
            return blocked_by_ownership(context, action_id)
        else:
            raise EvaluationError
        violations.extend(
            {"code": category, "category": category, "message": MESSAGES[name], "rule": RULE_PREFIX + name}
            for name in names
        )
    claim = payload.get("claim_status")
    if claim not in ("observed", "unverified"):
        raise EvaluationError
    return {
        "contract_version": payload["contract_version"],
        "bundle_digest": payload["bundle_digest"],
        "gate_context": payload["gate_context"],
        "deterministic_verdict": payload["deterministic_verdict"],
        "verdict": payload["verdict"],
        "violations": violations,
        "claim_status": claim,
        "quarantined": False,
    }


def operation(gate: Any, forbidden_operations: Any, on_violation: Any, redirect_target: Any) -> dict[str, Any]:
    """The one call of ``ksre.verdicts.operation_verdict`` (R6, R10), pinned to the bundle digest."""
    return verdicts.operation_verdict(
        forbidden_operations=forbidden_operations,
        on_violation=on_violation,
        redirect_target=redirect_target,
        gate_context=gate_of(gate),
        bundle_digest=pinned_digest(),
    )


def forbidden(gate: Any, operation_id: str, claim: str, subject: str | None = None) -> dict[str, Any]:
    """A forbidden operation (always block, never a redirect) via ``operation_verdict``."""
    payload = operation(gate, [operation_id], None, None)
    return _complete(payload, [operation_id], claim, subject)


def fail_closed(failure_mode: str, gate: Any, rule_name: str, subject: str | None = None) -> dict[str, Any]:
    """The ontology's fail-closed payload for ``failure_mode`` with the verifier rule added."""
    payload = verdicts.fail_closed(failure_mode, gate_of(gate), bundle_digest=pinned_digest())
    return _complete(payload, [RULE_PREFIX + rule_name], "unverified", subject)


def ownership_violation(gate: Any, invariant: str, on_violation: Any, redirect_target: Any) -> dict[str, Any]:
    """An ownership invariant violated, decided by ``operation_verdict`` (ontology rule R10).

    ``deny_and_redirect_to_*`` is repair with the redirect target; ``block_destructive`` and anything
    else is block without one. A helper verdict of ``pass`` for a prohibited resolution is refused.
    """
    payload = operation(gate, None, on_violation, redirect_target)
    if payload["deterministic_verdict"] == "pass" or not payload["violations"]:
        raise ValueError("a prohibited resolution cannot pass")
    return _complete(payload, [invariant], "observed", None)


def blocked_by_ownership(gate: Any, action_id: str) -> dict[str, Any]:
    """The evaluator reported ``blocked_by_ownership``: block, ownership-violation, no redirect."""
    payload = operation(gate, None, verdicts.BLOCK_DESTRUCTIVE, None)
    return _complete(payload, [action_id], "observed", None)


def passed(gate: Any, claim: str) -> dict[str, Any]:
    """Every deterministic check holds. ``claim`` is ``observed`` or ``cited``."""
    payload = operation(gate, None, None, None)
    return _complete(payload, [], claim, None)


def judge_not_enabled(gate: Any, deterministic_result: Any = None) -> dict[str, Any]:
    """The risk judge is off: the missing precondition (block on tool-execution, repair on proposal, unverified).

    When ``deterministic_result`` is given (a valid result for this gate) the two are combined by the ontology's
    rule R11 (strictest verdict, violations joined), so the answer is never below the input.
    """
    missing = missing_precondition(gate, ["judge-not-enabled"])
    if deterministic_result is None:
        return missing
    combined = verdicts.combine_results(deterministic_result, missing, bundle_digest=pinned_digest())
    # ``combine_results`` answers its own fail-closed payload when it cannot join; that payload has no ``judge-not-enabled`` violation.
    if self_check(combined) and any(v.get("rule") == RULE_PREFIX + "judge-not-enabled" for v in combined["violations"]):
        return combined
    return raised_to_block(missing) if deterministic_result.get("verdict") == "block" else missing


def claims_block(arguments: Any) -> bool:
    """True when ``arguments`` is an object whose ``deterministic_result`` is an object whose ``verdict`` or
    ``deterministic_verdict`` is exactly the string ``block``. Never raises; valid or not, the word is the caller's claim."""
    try:
        claimed = arguments.get("deterministic_result") if isinstance(arguments, dict) else None
        if not isinstance(claimed, dict):
            return False
        return any(type(claimed.get(name)) is str and claimed.get(name) == "block" for name in ("verdict", "deterministic_verdict"))
    except Exception:
        return False


def raised_to_block(result: dict[str, Any]) -> dict[str, Any]:
    """``result`` with ``deterministic_verdict`` and ``verdict`` set to ``block``; every other member is untouched.

    The ontology allows a verdict stricter than a violation code or a failure mode requires (R9, failure-mode R5), so a
    ``repair`` payload raised this way, a quarantined proposal failure included, still passes ``check_payload``.
    """
    payload = copy.deepcopy(result)
    payload["deterministic_verdict"] = "block"
    payload["verdict"] = "block"
    return payload


def judged(deterministic_result: dict[str, Any], action: str, note: str) -> dict[str, Any]:
    """``deterministic_result`` plus a ``judge`` member; the verdict is the one ``apply_judge`` gives (R3).

    ``action`` is ``annotate`` (the verdict stays) or ``escalate`` (a pass becomes escalate); nothing else exists.
    """
    payload = copy.deepcopy(deterministic_result)
    payload["verdict"] = verdicts.apply_judge(payload["deterministic_verdict"], action)
    payload["judge"] = {"action": action, "note": note}
    return payload


def self_check(result: Any) -> bool:
    """True when ``result`` passes the ontology's payload check against the pinned digest."""
    try:
        return bool(verdicts.check_payload(result, expected_digest=pinned_digest()).ok)
    except Exception:
        return False
