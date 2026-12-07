"""Envelope construction, canonical JSON and envelope validation.

An envelope wraps exactly one ontology verdict payload (``result``, built in ``results``) because
that payload is a closed object that cannot carry tool-specific fields; those live in ``details``.
"""

from __future__ import annotations

import copy
import json
from typing import Any

from ksre import verdicts

from . import results
from .pin import envelope_block, load_pin
from .pinned_data import catalogue_pin
from .schemas import output_validator

API_VERSION = "1"
TOOL_CHECK_ACTION = "check_action"
TOOL_PLAN_DIAGNOSTICS = "plan_diagnostics"
TOOL_CHECK_CONFIG = "check_config"
TOOL_CHECK_MANIFEST = "check_manifest"
TOOL_CHECK_COMMAND = "check_command"
TOOL_LOOKUP_FACT_FRAMES = "lookup_fact_frames"
TOOL_LOOKUP_KB = "lookup_kb"
TOOL_EVALUATE_RISK = "evaluate_risk"
PHASE1_TOOLS = (TOOL_CHECK_CONFIG, TOOL_CHECK_MANIFEST, TOOL_CHECK_COMMAND)
KB_TOOLS = (TOOL_LOOKUP_FACT_FRAMES, TOOL_LOOKUP_KB)
TOOLS = (TOOL_CHECK_ACTION, TOOL_PLAN_DIAGNOSTICS, *PHASE1_TOOLS, *KB_TOOLS, TOOL_EVALUATE_RISK)
#: Tools that are always evaluated in the ``proposal`` gate context: they read knowledge and decide nothing
#: about an action, and they take no ``gate_context``.
PROPOSAL_TOOLS = frozenset({TOOL_PLAN_DIAGNOSTICS, *KB_TOOLS})
TOOL_UNKNOWN = "unknown"

VERDICTS = ("pass", "repair", "block", "escalate")

TOOL_EXECUTION = "tool-execution"
PROPOSAL = "proposal"

_CHECK_ACTION_DETAILS: dict[str, Any] = {
    "action_id": None,
    "ownership": None,
    "required_collectors": [],
    "missing_collectors": [],
    "stale_collectors": [],
    "action_preconditions": [],
    "failed_precondition_count": 0,
    "unverified_precondition_count": 0,
    "requires_human_approval": False,
}
_PLAN_DETAILS: dict[str, Any] = {"plan": None, "known_symptoms": []}
_KB_DETAILS: dict[str, Any] = {
    "kb": None,
    "records": [],
    "total_matches": 0,
    "matches_by_provenance": {"org-overlay": 0, "public-pinned": 0},
    "truncated": False,
}
#: Details of ``evaluate_risk`` before the handler has decided anything (static, transport and internal-error envelopes).
_RISK_DETAILS: dict[str, Any] = {
    "judge": {
        "enabled": False,
        "status": "not-evaluated",
        "called": False,
        "impact": None,
        "verdict": None,
        "failure": None,
        "fail_safe": None,
        "requires_human_confirmation": False,
        "advisory": None,
    }
}


def _phase1_details() -> dict[str, Any]:
    pin = catalogue_pin()
    return {"pinned_version": pin["kafka"], "catalogue_commit": pin["git_commit"], "findings": []}


def canonical_json(obj: Any) -> str:
    """Sorted keys, compact separators, ``ensure_ascii=False``."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def build(tool: str, result: dict[str, Any], *, judge_enabled: bool = False, **details: Any) -> dict[str, Any]:
    """Assemble an envelope for ``tool`` around ``result``; every details member is present.

    ``judge_enabled`` is the pre-handler flag of ``evaluate_risk``: true only when the service has a judge
    configured and this envelope was built before the handler decided anything. A ``judge`` object passed in
    ``details`` (the handler) replaces that default entirely.
    """
    if tool == TOOL_UNKNOWN:
        body: dict[str, Any] = {}
    else:
        # Fresh containers on every call: no list or dict is shared between envelopes or with module state.
        if tool == TOOL_PLAN_DIAGNOSTICS:
            body = copy.deepcopy(_PLAN_DETAILS)
        elif tool in PHASE1_TOOLS:
            body = _phase1_details()
        elif tool in KB_TOOLS:
            body = copy.deepcopy(_KB_DETAILS)
        elif tool == TOOL_CHECK_ACTION:
            body = copy.deepcopy(_CHECK_ACTION_DETAILS)
        elif tool == TOOL_EVALUATE_RISK:
            body = copy.deepcopy(_RISK_DETAILS)
            if judge_enabled:
                body["judge"]["enabled"] = True
        else:
            raise ValueError("unknown tool")
        body.update(copy.deepcopy(details))
    return {
        "api_version": API_VERSION,
        "tool": tool,
        "result": copy.deepcopy(result),
        "details": body,
        "ontology": envelope_block(load_pin()),
        "grants_write_authority": False,
    }


def fail_closed(
    tool: str,
    gate: str,
    mode: str,
    rule_name: str,
    subject: str | None = None,
    *,
    judge_enabled: bool = False,
    **details: Any,
) -> dict[str, Any]:
    """Fail-closed envelope from ``ksre.verdicts.fail_closed`` (via ``results.fail_closed``)."""
    return build(tool, results.fail_closed(mode, gate, rule_name, subject), judge_enabled=judge_enabled, **details)


def missing_precondition(
    tool: str,
    gate: str,
    rule_name: str,
    subject: str | None = None,
    *,
    judge_enabled: bool = False,
    **details: Any,
) -> dict[str, Any]:
    return build(
        tool, results.missing_precondition(gate, [rule_name], subject), judge_enabled=judge_enabled, **details
    )


def gate_of_tool(tool: str, gate: str | None = None) -> str:
    """The gate context of a call: ``proposal`` for a proposal-only tool, else the given one (R8 default)."""
    if tool in PROPOSAL_TOOLS:
        return PROPOSAL
    return results.gate_of(gate)


_TRANSPORT_RULES = ("malformed-payload", "payload-too-large", "unknown-tool")


def transport_failure_envelope(
    code: str, tool: str | None = None, gate: str | None = None, *, judge_enabled: bool = False
) -> dict[str, Any]:
    """Static envelope for failures before evaluation (decoding limits, routing): always ``block``.

    ``code`` is ``malformed-payload``, ``payload-too-large`` or ``unknown-tool``. The envelope
    ``tool`` is ``unknown`` for ``unknown-tool``; otherwise ``tool`` (default ``check_action``).
    The gate context is the one the tool defines or the one given; an unknowable gate is
    ``tool-execution``. The verdict is ``block`` in every gate context.
    ``judge_enabled`` is reported on an ``evaluate_risk`` envelope and ignored for every other tool.
    """
    if code not in _TRANSPORT_RULES:
        raise ValueError("unsupported transport failure code")
    if code == "unknown-tool":
        tool = TOOL_UNKNOWN
        context = TOOL_EXECUTION
    else:
        if tool is None:
            tool = TOOL_CHECK_ACTION
        elif tool not in TOOLS:
            raise ValueError("unknown tool")
        context = gate_of_tool(tool, gate)
    return build(
        tool, results.missing_precondition(context, [code], strict=True), judge_enabled=judge_enabled
    )


def internal_error_envelope(
    tool: str, gate: str, code: str = "evaluation-error", *, judge_enabled: bool = False
) -> dict[str, Any]:
    """Fail-closed envelope for an evaluation timeout or an internal error (a proposal-only tool always has the proposal gate).

    ``judge_enabled`` is reported on an ``evaluate_risk`` envelope and ignored for every other tool.
    """
    if tool not in TOOLS:
        tool, gate = TOOL_UNKNOWN, TOOL_EXECUTION
    else:
        gate = gate_of_tool(tool, gate)
    mode = results.TIMEOUT if code == "evaluation-timeout" else results.MALFORMED_REPLY
    return fail_closed(
        tool, gate, mode, "evaluation-timeout" if mode == results.TIMEOUT else "evaluation-error",
        judge_enabled=judge_enabled,
    )


def output_schema_tool(tool: str) -> str:
    """The tool whose output schema describes ``tool``'s envelope (``unknown`` uses the ``check_action`` one)."""
    if tool in TOOLS:
        return tool
    if tool == TOOL_UNKNOWN:
        return TOOL_CHECK_ACTION
    raise ValueError("unknown tool")


def _valid_risk_result(env: dict[str, Any], result: dict[str, Any]) -> bool:
    """The ``evaluate_risk`` rules: the final verdict is what the judge action gives (ontology R3), a pass is clean,
    an escalate is never unverified, and the details say a person must confirm exactly when the verdict is escalate."""
    judge = result.get("judge")
    action = judge["action"] if judge is not None else None
    if result["verdict"] != verdicts.apply_judge(result["deterministic_verdict"], action):
        return False
    claim_status = result.get("claim_status")
    if result["verdict"] == "pass" and (claim_status == "unverified" or result["violations"]):
        return False
    if result["verdict"] == "escalate" and claim_status == "unverified":
        return False
    if env["details"]["judge"]["requires_human_confirmation"] is not (result["verdict"] == "escalate"):
        return False
    return env["grants_write_authority"] is False and result["verdict"] in VERDICTS


def validate_envelope(env: Any) -> bool:
    """True when ``env`` validates against its output schema and the ontology's payload rules.

    Checks: the output schema; ``check_payload(result, expected_digest=pin)``;
    ``resolve_reply(result, result.gate_context, expected_digest=pin) == result``; the final
    verdict equals the deterministic one; a ``pass`` has no violations and is not unverified.
    A deterministic tool's result carries no ``judge`` and no ``claims``. For ``evaluate_risk`` the final verdict
    instead follows from the judge action (``apply_judge``), and ``claim_status`` may be absent.
    """
    try:
        if not isinstance(env, dict):
            return False
        tool = env.get("tool")
        if tool not in (*TOOLS, TOOL_UNKNOWN):
            return False
        if next(iter(output_validator(output_schema_tool(tool)).iter_errors(env)), None) is not None:
            return False
        result = env["result"]
        digest = load_pin()["bundle_digest"]
        if not verdicts.check_payload(result, expected_digest=digest).ok:
            return False
        if verdicts.resolve_reply(result, result["gate_context"], expected_digest=digest) != result:
            return False
        if result["bundle_digest"] != digest or result["contract_version"] != verdicts.contract_version():
            return False
        if tool == TOOL_EVALUATE_RISK:
            return _valid_risk_result(env, result)
        if "judge" in result or "claims" in result or result["verdict"] != result["deterministic_verdict"]:
            return False
        if result["verdict"] == "pass" and (result["claim_status"] == "unverified" or result["violations"]):
            return False
        if result["verdict"] == "escalate" and result["claim_status"] == "unverified":
            return False
        return env["grants_write_authority"] is False and result["verdict"] in VERDICTS
    except Exception:
        return False
