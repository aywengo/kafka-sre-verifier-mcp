"""Regression: api_version on every input schema is the one-character string ``1``.

An explicit string type, plus ``maxLength`` 1 on the two knowledge-base lookup schemas, keeps
that JSON accepted set. A bare XML 1 survives as the string ``1``. The three-character quoted
literal does not.
"""

from __future__ import annotations

import pytest
from jsonschema import Draft202012Validator

from fixture_support import base_args
from ksre_verifier.core import Verifier
from ksre_verifier.schemas import TOOL_NAMES, input_validator, load_schema
from ksre_verifier.tools import tool_descriptors
from risk_support import det_result, request as risk_request

# Quotation mark, digit one, quotation mark. A quoted XML value survives as this literal.
QUOTED_LITERAL = '"1"'
UNKNOWN = "verifier:rule/unknown-api-version"
LOOKUP_TOOLS = frozenset({"lookup_kb", "lookup_fact_frames"})


def _accepted(tool: str) -> dict:
    if tool == "check_action":
        return base_args()
    if tool == "plan_diagnostics":
        return {"api_version": "1", "symptom": "ksre:symptom/urp-spike"}
    if tool == "check_config":
        return {
            "api_version": "1",
            "scope": "topic",
            "config": {"retention.ms": "86400000"},
            "context": {"kraft_mode": "kraft"},
        }
    if tool == "check_manifest":
        return {
            "api_version": "1",
            "mutation": "gitops-commit",
            "manifest": {
                "apiVersion": "kafka.strimzi.io/v1",
                "kind": "KafkaTopic",
                "spec": {"topicName": "events", "partitions": 3, "replicas": 3},
            },
        }
    if tool == "check_command":
        return {"api_version": "1", "command": "kubectl get pods"}
    if tool == "lookup_fact_frames":
        return {"api_version": "1", "component": "kafka"}
    if tool == "lookup_kb":
        return {"api_version": "1", "query": "min.insync.replicas"}
    if tool == "evaluate_risk":
        return risk_request(det_result("pass", "proposal"), gate="proposal")
    raise AssertionError(tool)


def _rules(envelope: dict) -> list[str]:
    return [item["rule"] for item in envelope["result"]["violations"]]


def test_the_quoted_xml_literal_is_three_characters():
    assert len(QUOTED_LITERAL) == 3
    assert list(QUOTED_LITERAL) == ['"', "1", '"']


@pytest.mark.parametrize("tool", TOOL_NAMES)
def test_every_input_schema_declares_the_string_const(tool):
    """All eight input schemas declare type string and const ``1``, with maxLength 1 on the lookups."""
    prop = load_schema(tool, "input")["properties"]["api_version"]
    assert prop["type"] == "string"
    assert prop["const"] == "1"
    if tool in LOOKUP_TOOLS:
        assert prop["maxLength"] == 1
    else:
        assert "maxLength" not in prop
    # Output schemas stay a bare const. This change does not type them.
    assert load_schema(tool, "output")["properties"]["api_version"] == {"const": "1"}
    field = Draft202012Validator(prop)
    assert field.is_valid("1")
    for rejected in (1, QUOTED_LITERAL, " 1 ", None):
        assert field.is_valid(rejected) is False


def test_tool_descriptors_match_load_schema_input():
    described = {tool["name"]: tool for tool in tool_descriptors()}
    assert list(described) == list(TOOL_NAMES)
    for tool in TOOL_NAMES:
        assert described[tool]["inputSchema"] == load_schema(tool, "input")


@pytest.mark.parametrize("tool", TOOL_NAMES)
def test_json_string_one_stays_accepted(tool):
    request = _accepted(tool)
    assert request["api_version"] == "1"
    assert input_validator(tool).is_valid(request)
    envelope = Verifier().evaluate(tool, request)
    assert UNKNOWN not in _rules(envelope)


@pytest.mark.parametrize("tool", TOOL_NAMES)
@pytest.mark.parametrize(
    "value",
    [1, QUOTED_LITERAL, " 1 ", None, "missing"],
    ids=["number", "quoted-literal", "padded", "null", "missing"],
)
def test_bad_api_version_is_unknown_api_version(tool, value):
    request = _accepted(tool)
    if value == "missing":
        del request["api_version"]
    else:
        request["api_version"] = value
    envelope = Verifier().evaluate(tool, request)
    assert _rules(envelope) == [UNKNOWN]
