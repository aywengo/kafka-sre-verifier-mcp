"""Packaged JSON Schemas (draft 2020-12, self-contained) for every tool.

The input schemas and the envelope parts of the output schemas are packaged files. The ``result``
member of every output schema is the ontology's own ``verdict.schema.json`` of the pinned package,
read when the schema is loaded (so it cannot drift from the ontology) and inlined under
``$defs/verdict_payload`` as an embedded schema resource (its ``$defs`` stay at its own root, with
its ``$id`` set, so every ``#/$defs/...`` reference in it resolves unchanged). For the seven deterministic
tools only two things differ from the ontology schema: ``claims`` and ``judge`` are removed (those tools have no
judge and make no claims), and ``bundle_digest``, ``claim_status`` and ``quarantined`` are required.

``evaluate_risk`` differs: the ``result`` of its output keeps ``claims`` and ``judge`` and requires only
``bundle_digest`` in addition to the ontology's own required members (a result passed through from another
evaluator may lack ``claim_status``), and its input embeds the same schema, with only ``judge`` removed, as
``deterministic_result`` (a result that a secondary evaluator has already acted on is not an input).
"""

from __future__ import annotations

import copy
import json
from functools import cache
from importlib import resources
from typing import Any

from jsonschema import Draft202012Validator
from ksre import schemas as ksre_schemas

TOOL_NAMES = (
    "check_action", "plan_diagnostics", "check_config", "check_manifest", "check_command", "lookup_fact_frames", "lookup_kb",
    "evaluate_risk",
)
SCHEMA_FILES = tuple(f"{tool}.{kind}.json" for tool in TOOL_NAMES for kind in ("input", "output"))


@cache
def _raw(tool: str, kind: str) -> str:
    return (resources.files("ksre_verifier.schemas") / f"{tool}.{kind}.json").read_text(encoding="utf-8")


VERDICT_SCHEMA_ID = "urn:ksre-verifier:verdict-payload"
NARROWED_PROPERTIES = ("claims", "judge")
REQUIRED_RESULT_MEMBERS = ["bundle_digest", "claim_status", "quarantined"]


RISK_TOOL = "evaluate_risk"
RISK_RESULT_REQUIRED = ["bundle_digest"]
DETERMINISTIC_RESULT_SCHEMA_ID = "urn:ksre-verifier:deterministic-result"


def _ontology_verdict_schema() -> dict[str, Any]:
    schema = copy.deepcopy(ksre_schemas.load(ksre_schemas.VERDICT))
    schema.pop("$schema", None)
    return schema


def verdict_payload_schema(tool: str | None = None) -> dict[str, Any]:
    """The pinned ontology's verdict schema as an embedded resource: narrowed for the deterministic tools,
    complete (``claims`` and ``judge`` kept) for ``evaluate_risk``."""
    schema = _ontology_verdict_schema()
    if tool == RISK_TOOL:
        return {"allOf": [{"$id": VERDICT_SCHEMA_ID, **schema}], "required": list(RISK_RESULT_REQUIRED)}
    for name in NARROWED_PROPERTIES:
        del schema["properties"][name]
    return {
        "allOf": [{"$id": VERDICT_SCHEMA_ID, **schema}],
        "required": list(REQUIRED_RESULT_MEMBERS),
    }


def deterministic_result_schema() -> dict[str, Any]:
    """The pinned ontology's verdict schema with only ``judge`` removed, as an embedded resource."""
    schema = _ontology_verdict_schema()
    del schema["properties"]["judge"]
    return {"allOf": [{"$id": DETERMINISTIC_RESULT_SCHEMA_ID, **schema}]}


def load_schema(tool: str, kind: str) -> dict[str, Any]:
    """Return a fresh copy of the ``input`` or ``output`` schema of ``tool``."""
    if tool not in TOOL_NAMES or kind not in ("input", "output"):
        raise KeyError("unknown schema")
    schema = json.loads(_raw(tool, kind))
    if kind == "output":
        schema["$defs"]["verdict_payload"] = verdict_payload_schema(tool)
    elif tool == RISK_TOOL:
        schema["properties"]["deterministic_result"] = deterministic_result_schema()
    return schema


@cache
def _validator(tool: str, kind: str) -> Draft202012Validator:
    schema = load_schema(tool, kind)
    Draft202012Validator.check_schema(schema)
    # No FormatChecker: formats are never enforced; the schemas use explicit patterns.
    return Draft202012Validator(schema)


def input_validator(tool: str) -> Draft202012Validator:
    return _validator(tool, "input")


def output_validator(tool: str) -> Draft202012Validator:
    return _validator(tool, "output")


def schema_copy(tool: str, kind: str) -> dict[str, Any]:
    return copy.deepcopy(load_schema(tool, kind))


AUDIT_RECORD_SCHEMA_FILE = "audit_record.v1.schema.json"


def load_audit_schema() -> dict[str, Any]:
    """A fresh copy of the packaged JSON Schema (draft 2020-12) of the audit record, schema version 1 (``docs/audit-v1.md``)."""
    return json.loads((resources.files("ksre_verifier.schemas") / AUDIT_RECORD_SCHEMA_FILE).read_text(encoding="utf-8"))


@cache
def _audit_validator() -> Draft202012Validator:
    schema = load_audit_schema()
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def audit_validator() -> Draft202012Validator:
    return _audit_validator()
