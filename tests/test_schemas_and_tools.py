"""Schema files and tool descriptors."""

from __future__ import annotations

import json
from typing import Any, Iterator

import pytest
from jsonschema import Draft202012Validator

from ksre_verifier.core import Verifier, canonical_json
from ksre_verifier.schemas import SCHEMA_FILES, load_schema



def walk(node: Any) -> Iterator[dict[str, Any]]:
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from walk(value)
    elif isinstance(node, list):
        for value in node:
            yield from walk(value)


@pytest.mark.parametrize("tool", ["check_action", "plan_diagnostics", "check_config", "check_manifest", "check_command", "lookup_fact_frames", "lookup_kb", "evaluate_risk"])
@pytest.mark.parametrize("kind", ["input", "output"])
def test_schemas_are_self_contained_draft_2020_12(tool, kind):
    schema = load_schema(tool, kind)
    Draft202012Validator.check_schema(schema)
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    for node in walk(schema):
        if "$ref" in node:
            assert node["$ref"].startswith("#/"), "no external references"
    assert len(SCHEMA_FILES) == 16


@pytest.mark.parametrize("tool", ["check_action", "plan_diagnostics", "check_config", "check_manifest", "check_command", "lookup_fact_frames", "lookup_kb", "evaluate_risk"])
def test_output_schemas_are_closed(tool):
    schema = load_schema(tool, "output")
    objects = [n for n in walk(schema) if n.get("type") == "object" and "properties" in n]
    assert objects
    for node in objects:
        assert node.get("additionalProperties") is False
    assert schema["properties"]["grants_write_authority"] == {"const": False}
    assert schema["properties"]["api_version"] == {"const": "1"}
    assert set(schema["required"]) == {"api_version", "tool", "result", "details", "ontology", "grants_write_authority"}
    # Old top-level fields are gone: the verdict lives only in the ontology payload under ``result``.
    assert not {"verdict", "violations", "redirect", "quarantine", "claim_evidence_status", "explanation"} & set(schema["properties"])


@pytest.mark.parametrize("tool", ["check_action", "plan_diagnostics", "check_config", "check_manifest", "check_command", "lookup_fact_frames", "lookup_kb"])
def test_result_schema_is_the_installed_ontology_schema_narrowed(tool):
    """The inlined result schema cannot drift: its definitions equal the installed ontology schema's."""
    from ksre import schemas as ksre_schemas

    installed = ksre_schemas.load(ksre_schemas.VERDICT)
    wrapper = load_schema(tool, "output")["$defs"]["verdict_payload"]
    (inlined,) = wrapper["allOf"]
    assert wrapper["required"] == ["bundle_digest", "claim_status", "quarantined"]
    assert inlined["$defs"] == installed["$defs"]
    assert inlined["required"] == installed["required"] and inlined["type"] == installed["type"]
    assert inlined["additionalProperties"] is False
    assert set(installed["properties"]) - set(inlined["properties"]) == {"claims", "judge"}
    for name, definition in inlined["properties"].items():
        assert definition == installed["properties"][name]
    # The ontology's own words, not a copy of them.
    assert installed["$defs"]["verdict"]["enum"] == ["pass", "escalate", "repair", "block"]


def test_evaluate_risk_result_schema_keeps_claims_and_judge_and_requires_only_the_digest():
    """The risk tool's result is the installed ontology schema complete: its input is already a verdict payload."""
    from ksre import schemas as ksre_schemas

    installed = ksre_schemas.load(ksre_schemas.VERDICT)
    wrapper = load_schema("evaluate_risk", "output")["$defs"]["verdict_payload"]
    (inlined,) = wrapper["allOf"]
    assert wrapper["required"] == ["bundle_digest"]
    assert inlined["$defs"] == installed["$defs"] and inlined["required"] == installed["required"]
    assert inlined["properties"] == installed["properties"] and inlined["additionalProperties"] is False
    deterministic = load_schema("evaluate_risk", "input")["properties"]["deterministic_result"]
    (embedded,) = deterministic["allOf"]
    assert "required" not in deterministic and embedded["$defs"] == installed["$defs"]
    assert set(installed["properties"]) - set(embedded["properties"]) == {"judge"}
    for name, definition in embedded["properties"].items():
        assert definition == installed["properties"][name]


def test_unverified_is_never_a_verdict():
    for tool in ("check_action", "plan_diagnostics", "check_config", "check_manifest", "check_command", "lookup_fact_frames", "lookup_kb", "evaluate_risk"):
        verdict = load_schema(tool, "output")["$defs"]["verdict_payload"]["allOf"][0]["$defs"]["verdict"]["enum"]
        assert "unverified" not in verdict


@pytest.mark.parametrize("tool", ["check_action", "plan_diagnostics", "check_config", "check_manifest", "check_command", "lookup_fact_frames", "lookup_kb"])
def test_result_schema_rejects_claims_judge_and_unknown_members(tool):
    from fixture_support import base_args
    from ksre_verifier.schemas import output_validator

    if tool == "check_action":
        request = base_args()
    elif tool == "plan_diagnostics":
        request = {"api_version": "1", "symptom": "ksre:symptom/urp-spike"}
    elif tool == "check_config":
        request = {"api_version": "1", "scope": "topic", "config": {"retention.ms": "86400000"}, "context": {"kraft_mode": "kraft"}}
    elif tool == "lookup_fact_frames":
        request = {"api_version": "1", "component": "kafka"}
    elif tool == "lookup_kb":
        request = {"api_version": "1", "query": "min.insync.replicas"}
    elif tool == "check_manifest":
        request = {"api_version": "1", "mutation": "gitops-commit", "manifest": {
            "apiVersion": "kafka.strimzi.io/v1", "kind": "KafkaTopic",
            "spec": {"topicName": "events", "partitions": 3, "replicas": 3},
        }}
    else:
        request = {"api_version": "1", "command": "kubectl get pods"}
    env = Verifier().evaluate(tool, request)
    validator = output_validator(tool)
    assert validator.is_valid(env)
    for key, value in (("claims", []), ("judge", {"action": "annotate"}), ("extra", 1)):
        assert not validator.is_valid({**env, "result": {**env["result"], key: value}})
    for key in ("bundle_digest", "claim_status", "quarantined"):
        assert not validator.is_valid({**env, "result": {k: v for k, v in env["result"].items() if k != key}})


def test_input_schemas_are_closed_where_the_contract_says_so():
    ca = load_schema("check_action", "input")
    assert ca["additionalProperties"] is False and ca["required"] == ["api_version", "action", "target"]
    assert ca["properties"]["gate_context"] == {"enum": ["tool-execution", "proposal"], "default": "tool-execution"}
    assert ca["properties"]["expected_bundle_digest"]["pattern"].startswith("^sha256:")
    assert "gate" not in ca["properties"] and "contract_version" not in ca["properties"]
    assert ca["properties"]["evidence"]["maxItems"] == 64
    assert ca["properties"]["action"]["additionalProperties"] is False
    assert ca["properties"]["target"]["additionalProperties"] is False
    assert ca["$defs"]["fact"]["properties"]["target"]["additionalProperties"] is False
    assert "additionalProperties" not in ca["$defs"]["fact"]  # collector-specific observations are allowed
    pd = load_schema("plan_diagnostics", "input")
    assert pd["additionalProperties"] is False and set(pd["properties"]) == {"api_version", "symptom", "expected_ontology_version", "expected_bundle_digest"}


def test_no_format_keyword_is_relied_upon():
    for tool in ("check_action", "plan_diagnostics", "check_config", "check_manifest", "check_command", "lookup_fact_frames", "lookup_kb", "evaluate_risk"):
        for kind in ("input", "output"):
            assert all("format" not in n for n in walk(load_schema(tool, kind)) if "properties" not in n)


@pytest.mark.parametrize("bad", ["Pod\n", " Pod", "-Pod", "", "a" * 254, "Po d"])
def test_names_are_strict_including_trailing_newlines(bad):
    from fixture_support import base_args
    from ksre_verifier.schemas import input_validator

    args = base_args()
    args["target"]["kind"] = bad
    assert not input_validator("check_action").is_valid(args)  # the schema pattern itself refuses a trailing newline
    env = Verifier().evaluate("check_action", args)
    # A line break is a shell fragment (a forbidden operation, checked before the schema); the rest fail the schema.
    expected = "ksre:forbidden-operation/shell-fragment" if bad == "Pod\n" else "verifier:rule/malformed-payload"
    assert [v["rule"] for v in env["result"]["violations"]] == [expected]


def test_tool_descriptors():
    tools = Verifier().tools()
    assert [t["name"] for t in tools] == [
        "check_action", "plan_diagnostics", "check_config", "check_manifest", "check_command",
        "lookup_fact_frames", "lookup_kb", "evaluate_risk",
    ]
    for tool in tools:
        assert set(tool) == {"name", "description", "inputSchema", "outputSchema"}
        text = tool["description"].lower()
        assert "read-only" in text and "no write authority" in text
        assert "returns a verdict of pass, repair, block or escalate" not in text
        assert tool["inputSchema"] == load_schema(tool["name"], "input")
        assert tool["outputSchema"] == load_schema(tool["name"], "output")
    assert canonical_json(Verifier().tools()) == canonical_json(Verifier().tools())
    tools[0]["inputSchema"]["title"] = "mutated"  # descriptors are fresh copies
    assert Verifier().tools()[0]["inputSchema"]["title"] != "mutated"


def test_envelopes_contain_only_static_text():
    # The same request with different values yields identical message/explanation text.
    from fixture_support import base_args

    a, b = base_args(), base_args()
    a["target"]["name"] = "name-one"
    b["target"]["name"] = "name-two"
    a["action"]["id"] = b["action"]["id"] = "ksre:action/does-not-exist"
    ea, eb = Verifier().evaluate("check_action", a), Verifier().evaluate("check_action", b)
    assert ea == eb


def test_lookup_descriptions_state_the_overlay_precedence_exactly():
    by_name = {t["name"]: t["description"].lower() for t in Verifier().tools()}
    kb = by_name["lookup_kb"]
    assert "overlay notes before public frames" not in kb
    assert "relevance decides" in kb and "wins a tie" in kb
    assert "same exact name" in kb
