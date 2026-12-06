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
PHASE1_TOOLS = (TOOL_CHECK_CONFIG, TOOL_CHECK_MANIFEST, TOOL_CHECK_COMMAND)
TOOLS = (TOOL_CHECK_ACTION, TOOL_PLAN_DIAGNOSTICS, *PHASE1_TOOLS)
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


def _phase1_details() -> dict[str, Any]:
    pin = catalogue_pin()
    return {"pinned_version": pin["kafka"], "catalogue_commit": pin["git_commit"], "findings": []}


def canonical_json(obj: Any) -> str:
    """Sorted keys, compact separators, ``ensure_ascii=False``."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def build(tool: str, result: dict[str, Any], **details: Any) -> dict[str, Any]:
    """Assemble an envelope for ``tool`` around ``result``; every details member is present."""
    if tool == TOOL_UNKNOWN:
        body: dict[str, Any] = {}
    else:
        # Fresh containers on every call: no list or dict is shared between envelopes or with module state.
        if tool == TOOL_PLAN_DIAGNOSTICS:
            body = copy.deepcopy(_PLAN_DETAILS)
        elif tool in PHASE1_TOOLS:
            body = _phase1_details()
        else:
            body = copy.deepcopy(_CHECK_ACTION_DETAILS)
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
    **details: Any,
) -> dict[str, Any]:
    """Fail-closed envelope from ``ksre.verdicts.fail_closed`` (via ``results.fail_closed``)."""
    return build(tool, results.fail_closed(mode, gate, rule_name, subject), **details)


def missing_precondition(
    tool: str, gate: str, rule_name: str, subject: str | None = None, **details: Any
) -> dict[str, Any]:
    return build(tool, results.missing_precondition(gate, [rule_name], subject), **details)


def gate_of_tool(tool: str, gate: str | None = None) -> str:
    """The gate context of a call: ``proposal`` for plan_diagnostics, else the given one (R8 default)."""
    if tool == TOOL_PLAN_DIAGNOSTICS:
        return PROPOSAL
    return results.gate_of(gate)


_TRANSPORT_RULES = ("malformed-payload", "payload-too-large", "unknown-tool")


def transport_failure_envelope(code: str, tool: str | None = None, gate: str | None = None) -> dict[str, Any]:
    """Static envelope for failures before evaluation (decoding limits, routing): always ``block``.

    ``code`` is ``malformed-payload``, ``payload-too-large`` or ``unknown-tool``. The envelope
    ``tool`` is ``unknown`` for ``unknown-tool``; otherwise ``tool`` (default ``check_action``).
    The gate context is the one the tool defines or the one given; an unknowable gate is
    ``tool-execution``. The verdict is ``block`` in every gate context.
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
    return build(tool, results.missing_precondition(context, [code], strict=True))


def internal_error_envelope(tool: str, gate: str, code: str = "evaluation-error") -> dict[str, Any]:
    """Fail-closed envelope for an evaluation timeout or an internal error."""
    if tool not in TOOLS:
        tool, gate = TOOL_UNKNOWN, TOOL_EXECUTION
    mode = results.TIMEOUT if code == "evaluation-timeout" else results.MALFORMED_REPLY
    return fail_closed(tool, gate, mode, "evaluation-timeout" if mode == results.TIMEOUT else "evaluation-error")


def output_schema_tool(tool: str) -> str:
    if tool == TOOL_PLAN_DIAGNOSTICS or tool in PHASE1_TOOLS:
        return tool
    return TOOL_CHECK_ACTION


def validate_envelope(env: Any) -> bool:
    """True when ``env`` validates against its output schema and the ontology's payload rules.

    Checks: the output schema; ``check_payload(result, expected_digest=pin)``;
    ``resolve_reply(result, result.gate_context, expected_digest=pin) == result``; the final
    verdict equals the deterministic one; a ``pass`` has no violations and is not unverified.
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
        if result["verdict"] != result["deterministic_verdict"] or result["bundle_digest"] != digest:
            return False
        if result["contract_version"] != verdicts.contract_version():
            return False
        if result["verdict"] == "pass" and (result["claim_status"] == "unverified" or result["violations"]):
            return False
        if result["verdict"] == "escalate" and result["claim_status"] == "unverified":
            return False
        return env["grants_write_authority"] is False and result["verdict"] in VERDICTS
    except Exception:
        return False
