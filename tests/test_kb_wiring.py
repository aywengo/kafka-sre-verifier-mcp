"""The plumbing of the two lookup tools: envelope, schemas, descriptors, gate, logging and the command line."""

from __future__ import annotations

import json
import re
import socket
import subprocess
import sys
import threading
from importlib import resources
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from ksre_verifier import cli
from ksre_verifier import envelope as env
from ksre_verifier import kb_bundle, kb_overlay, logging_setup, results
from ksre_verifier.core import Verifier, canonical_json, gate_of_call
from ksre_verifier.http_loopback import make_server
from ksre_verifier.kb import KnowledgeBase
from ksre_verifier.kb_records import RECORD_SCHEMA
from ksre_verifier.schemas import SCHEMA_FILES, TOOL_NAMES, input_validator, load_schema, output_validator
from ksre_verifier.tools import DESCRIPTIONS

from fixture_support import assert_envelope_sane
from kb_support import FIXTURE_BUNDLE, ROOT
from transport_harness import _environment, cli_command

FIXTURE_OVERLAY = ROOT / "tests" / "fixtures" / "kb" / "overlay"
NEW_TOOLS = ("lookup_fact_frames", "lookup_kb")
DEFAULT_DETAILS = {
    "kb": None,
    "records": [],
    "total_matches": 0,
    "matches_by_provenance": {"org-overlay": 0, "public-pinned": 0},
    "truncated": False,
}


# ------------------------------------------------------------------------------------------------
# envelope and gate


def test_the_new_tools_are_appended_after_the_existing_five():
    assert env.TOOLS == (
        "check_action", "plan_diagnostics", "check_config", "check_manifest", "check_command",
        "lookup_fact_frames", "lookup_kb", "evaluate_risk",
    )
    assert env.KB_TOOLS == NEW_TOOLS
    assert env.PROPOSAL_TOOLS == frozenset({"plan_diagnostics", "lookup_fact_frames", "lookup_kb"})
    assert TOOL_NAMES == env.TOOLS


@pytest.mark.parametrize("tool", sorted(("plan_diagnostics", *NEW_TOOLS)))
@pytest.mark.parametrize("arguments", [None, {}, {"gate_context": "tool-execution"}, {"gate_context": "proposal"}, "x", [], {"gate_context": 5}])
def test_one_set_drives_the_gate_of_a_call_and_of_a_tool(tool, arguments):
    assert gate_of_call(tool, arguments) == "proposal"
    assert env.gate_of_tool(tool) == env.gate_of_tool(tool, "tool-execution") == env.gate_of_tool(tool, None) == "proposal"


@pytest.mark.parametrize("tool", ["check_action", "check_config", "check_manifest", "check_command"])
def test_the_other_tools_keep_their_gate_rule(tool):
    assert gate_of_call(tool, None) == "tool-execution"
    assert gate_of_call(tool, {"gate_context": "proposal"}) == "proposal"
    assert env.gate_of_tool(tool, "proposal") == "proposal" and env.gate_of_tool(tool, "x") == "tool-execution"


@pytest.mark.parametrize("tool", NEW_TOOLS)
def test_build_has_explicit_branches_for_the_new_tools(tool):
    built = env.build(tool, results.passed("proposal", "cited"))
    assert built["details"] == DEFAULT_DETAILS and built["tool"] == tool
    assert set(built["details"]) == {"kb", "records", "total_matches", "matches_by_provenance", "truncated"}
    again = env.build(tool, results.passed("proposal", "cited"))
    built["details"]["records"].append(1)
    built["details"]["matches_by_provenance"]["org-overlay"] = 9
    assert again["details"] == DEFAULT_DETAILS  # fresh containers every call
    assert env.build(tool, results.passed("proposal", "cited"), total_matches=3)["details"]["total_matches"] == 3
    assert env.output_schema_tool(tool) == tool


def test_output_schema_tool_has_no_silent_fallback():
    for tool in env.TOOLS:
        assert env.output_schema_tool(tool) == tool
    assert env.output_schema_tool(env.TOOL_UNKNOWN) == env.TOOL_CHECK_ACTION
    for name in ("", "nope", "lookup", "Lookup_KB", None):
        with pytest.raises(ValueError):
            env.output_schema_tool(name)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            env.build(name, results.passed("proposal", "cited"))  # type: ignore[arg-type]


def test_an_envelope_of_a_new_tool_is_validated_against_its_own_output_schema():
    good = env.build("lookup_kb", results.passed("proposal", "cited"))
    assert env.validate_envelope(good)
    wrong_tool = {**good, "tool": "lookup_fact_frames"}
    assert env.validate_envelope(wrong_tool)  # same shape, validated against its own schema
    check_action_shape = {**good, "details": {**good["details"]}}
    del check_action_shape["details"]["records"]
    assert not env.validate_envelope(check_action_shape)
    assert not env.validate_envelope({**good, "details": {"action_id": None}})
    assert not env.validate_envelope({**good, "details": {**good["details"], "extra": 1}})
    assert not env.validate_envelope({**good, "details": {**good["details"], "truncated": 0}})


def test_messages_and_rules_are_registered():
    for name in ("kb-not-loaded", "unsupported-kb-version", "kb-no-match"):
        assert name in results.MESSAGES and results.MESSAGES[name].endswith(".") and name in results.RULE_NAMES
    assert "kb-bundle-mismatch" in results.FAIL_CLOSED_RULES and "kb-bundle-mismatch" not in results.MESSAGES
    assert "kb-bundle-mismatch" in results.RULE_NAMES


def test_the_verifier_dispatches_explicitly_and_fails_closed_for_an_unlisted_tool(monkeypatch):
    from ksre_verifier.context import EvaluationError

    verifier = Verifier()
    monkeypatch.setattr(env, "TOOLS", (*env.TOOLS, "ghost"))
    monkeypatch.setattr("ksre_verifier.core.input_validator", lambda tool: Draft202012Validator({}))
    with pytest.raises(EvaluationError):
        verifier._evaluate_stages("ghost", {"api_version": "1"}, "tool-execution")


def test_the_context_carries_the_knowledge_base():
    kb = KnowledgeBase.from_paths(FIXTURE_BUNDLE, None)
    seen: list[Any] = []

    class Spy(Verifier):
        def _context(self, tool, args, gate):
            ctx = super()._context(tool, args, gate)
            seen.append(ctx.kb)
            return ctx

    Spy(kb=kb).evaluate("lookup_kb", {"api_version": "1", "query": "acks"})
    Spy().evaluate("check_config", {"api_version": "1", "scope": "topic", "config": {"retention.ms": "1"}, "context": {"kraft_mode": "kraft"}})
    assert seen == [kb, None]


def test_the_evidence_loop_does_not_break_for_the_new_tools():
    verifier = Verifier(kb=KnowledgeBase.from_paths(FIXTURE_BUNDLE, None))
    assert Verifier._schema_path("lookup_kb", {"api_version": "1", "query": "x"}) is False
    assert Verifier._schema_path("lookup_fact_frames", {"api_version": "1", "component": "kafka"}) is False
    assert Verifier._schema_path("lookup_kb", {"api_version": "1", "query": "x", "evidence": []}) == "/*"
    assert verifier.evaluate("lookup_kb", {"api_version": "1", "query": "acks"})["result"]["verdict"] == "pass"


# ------------------------------------------------------------------------------------------------
# schemas


def _raw(name: str) -> dict[str, Any]:
    return json.loads((resources.files("ksre_verifier.schemas") / name).read_text(encoding="utf-8"))


def _walk(node: Any):
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from _walk(value)
    elif isinstance(node, list):
        for value in node:
            yield from _walk(value)


def test_the_schema_files_are_registered_and_present():
    assert len(SCHEMA_FILES) == 16
    for tool in NEW_TOOLS:
        for kind in ("input", "output"):
            assert f"{tool}.{kind}.json" in SCHEMA_FILES
            Draft202012Validator.check_schema(load_schema(tool, kind))


@pytest.mark.parametrize("tool", NEW_TOOLS)
def test_the_record_definition_in_the_output_schema_is_the_record_schema(tool):
    assert _raw(f"{tool}.output.json")["$defs"]["record"] == RECORD_SCHEMA
    assert load_schema(tool, "output")["$defs"]["record"] == RECORD_SCHEMA


@pytest.mark.parametrize("tool", NEW_TOOLS)
def test_the_new_output_schemas_share_the_ontology_and_verdict_definitions_of_plan_diagnostics(tool):
    reference = load_schema("plan_diagnostics", "output")
    schema = load_schema(tool, "output")
    # The two new schemas bound the strings that the shared block leaves open; every other keyword is the same.
    bounds = {"package": 100, "repository": 200, "version": 32, "release_tag": 100}
    ontology, shared = schema["$defs"]["ontology"], reference["$defs"]["ontology"]
    assert {k: v for k, v in ontology.items() if k != "properties"} == {k: v for k, v in shared.items() if k != "properties"}
    assert set(ontology["properties"]) == set(shared["properties"])
    for name, sub in ontology["properties"].items():
        expected = {k: v for k, v in sub.items() if k != "maxLength"}
        assert expected == shared["properties"][name], name
        assert sub.get("maxLength") == bounds.get(name), name
    assert schema["$defs"]["verdict_payload"] == reference["$defs"]["verdict_payload"]
    assert schema["properties"]["ontology"] == reference["properties"]["ontology"]
    assert schema["properties"]["tool"] == {"const": tool}
    assert schema["properties"]["grants_write_authority"] == {"const": False}
    assert set(schema["required"]) == {"api_version", "tool", "result", "details", "ontology", "grants_write_authority"}


def _bounded_pattern(pattern: Any) -> bool:
    """A pattern whose every quantifier is a bound: no ``+``, ``*`` or open ``{n,}`` outside a character class."""
    if not isinstance(pattern, str):
        return False
    text = re.sub(r"\\.", "", pattern)  # escapes
    text = re.sub(r"\[[^\]]*\]", "[]", text)  # character classes
    return re.search(r"[+*]|\{\d+,\}", text) is None


def test_the_bounded_pattern_helper_detects():
    assert _bounded_pattern("^[0-9a-f]{40}$(?!\\n)") and _bounded_pattern("^sha256:[0-9a-f]{64}$(?!\\n)")
    assert not _bounded_pattern("^[0-9]+$") and not _bounded_pattern("^a*$") and not _bounded_pattern("^a{2,}$")
    assert not _bounded_pattern(None)


@pytest.mark.parametrize("tool", NEW_TOOLS)
@pytest.mark.parametrize("kind", ["input", "output"])
def test_every_object_is_closed_and_every_string_and_array_is_bounded(tool, kind):
    schema = _raw(f"{tool}.{kind}.json")
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema" and schema["additionalProperties"] is False
    # The ``ontology`` block is walked like everything else: its strings are bounded in these two schemas.
    inside_shared: set[int] = set()
    for node in _walk(schema):
        if node.get("type") == "object" and "properties" in node:
            assert node.get("additionalProperties") is False
            assert node.get("required") is not None or kind == "input"
        if node.get("type") == "array":
            assert "maxItems" in node
        if node.get("type") == "string" or "string" in (node.get("type") if isinstance(node.get("type"), list) else []):
            # Output: every string has a length bound or a pattern whose quantifiers are all bounded. Input strings
            # keep the older rule (a ``pattern`` is enough; the decoding limits bound the request itself).
            assert "maxLength" in node or (_bounded_pattern(node.get("pattern")) if kind == "output" else "pattern" in node), node
        if "pattern" in node:
            assert node["pattern"].endswith("$(?!\\n)"), node["pattern"]
        if node.get("type") == "integer":
            assert "maximum" in node or node.get("const") is not None
        assert "format" not in node
    if kind == "output":
        for obj in (n for n in _walk(schema) if n.get("type") == "object" and "properties" in n and id(n) not in inside_shared):
            assert set(obj["required"]) == set(obj["properties"]), "every member is always present"


def test_the_input_rules_of_lookup_fact_frames():
    validator = input_validator("lookup_fact_frames")
    good = [
        {"api_version": "1", "component": "kafka"},
        {"api_version": "1", "component": "argocd", "version": "v3.6.1", "limit": 50},
        {"api_version": "1", "config_key": "min.insync.replicas"},
        {"api_version": "1", "symptom": "ksre:symptom/urp-spike", "limit": 1},
        {"api_version": "1", "config_key": "a", "expected_kb_manifest_sha256": "f" * 64, "expected_ontology_version": "0.3.0"},
    ]
    bad = [
        {"api_version": "1"},
        {"api_version": "1", "limit": 3},
        {"api_version": "2", "component": "kafka"},
        {"api_version": "1", "version": "4.3.2", "config_key": "a.b"},  # version requires component
        {"api_version": "1", "version": "4.3.2", "symptom": "ksre:symptom/urp-spike"},
        {"api_version": "1", "component": "kafka", "limit": 51},
        {"api_version": "1", "component": "kafka", "limit": 0},
        {"api_version": "1", "component": "kafka", "limit": 1.5},
        {"api_version": "1", "component": "kafka", "limit": True},
        {"api_version": "1", "component": "Kafka"},
        {"api_version": "1", "component": "kafka", "version": "4.3.2\n"},
        {"api_version": "1", "component": "kafka", "version": "x" * 33},
        {"api_version": "1", "config_key": "a.b\n"},
        {"api_version": "1", "config_key": ".a"},
        {"api_version": "1", "config_key": "a" * 202},
        {"api_version": "1", "symptom": "ksre:symptom/Upper"},
        {"api_version": "1", "symptom": "ksre:symptom/x\n"},
        {"api_version": "1", "component": "kafka", "expected_kb_manifest_sha256": "F" * 64},
        {"api_version": "1", "component": "kafka", "expected_kb_manifest_sha256": "f" * 64 + "\n"},
        {"api_version": "1", "component": "kafka", "gate_context": "proposal"},
        {"api_version": "1", "component": "kafka", "evidence": []},
        {"api_version": "1", "component": "kafka", "query": "x"},
    ]
    assert all(validator.is_valid(x) for x in good)
    assert not any(validator.is_valid(x) for x in bad), [x for x in bad if validator.is_valid(x)]


def test_the_input_rules_of_lookup_kb():
    validator = input_validator("lookup_kb")
    good = [
        {"api_version": "1", "query": "x"},
        {"api_version": "1", "query": "x" * 512, "limit": 10},
        {"api_version": "1", "query": "é", "component": "kubernetes", "version": "v1.37.2"},
        {"api_version": "1", "query": "x", "expected_kb_manifest_sha256": "0" * 64},
    ]
    bad = [
        {"api_version": "1"},
        {"api_version": "1", "query": ""},
        {"api_version": "1", "query": "x" * 513},
        {"api_version": "1", "query": 1},
        {"api_version": "1", "query": "x", "limit": 11},
        {"api_version": "1", "query": "x", "version": "4.3.2"},
        {"api_version": "1", "query": "x", "component": "nothing"},
        {"api_version": "1", "query": "x", "config_key": "a.b"},
        {"api_version": "1", "query": "x", "symptom": "ksre:symptom/urp-spike"},
        {"api_version": "1", "query": "x", "gate_context": "proposal"},
    ]
    assert all(validator.is_valid(x) for x in good)
    assert not any(validator.is_valid(x) for x in bad), [x for x in bad if validator.is_valid(x)]


@pytest.mark.parametrize("tool", NEW_TOOLS)
def test_an_output_with_a_stray_member_or_a_wrong_record_is_refused(tool):
    kb = KnowledgeBase.from_paths(FIXTURE_BUNDLE, FIXTURE_OVERLAY)
    request = {"lookup_fact_frames": {"component": "kafka"}, "lookup_kb": {"query": "min.insync.replicas"}}[tool]
    good = Verifier(kb=kb).evaluate(tool, {"api_version": "1", **request})
    validator = output_validator(tool)
    assert validator.is_valid(good) and good["details"]["records"]
    record = good["details"]["records"][0]

    def with_record(**changes: Any) -> dict[str, Any]:
        return {**good, "details": {**good["details"], "records": [{**record, **changes}]}}

    for changes in (
        {"extra": 1}, {"rank": 0}, {"rank": 51}, {"provenance": "other"}, {"match": "score"}, {"text": "x" * 2001},
        {"component": "nothing"}, {"version": "x" * 33}, {"title": ""}, {"conditions": ["x"] * 17},
        {"source": {**record["source"], "path": "/abs/path"}}, {"source": {**record["source"], "path": "../up"}},
        {"source": {**record["source"], "lines": [1]}},
    ):
        assert not validator.is_valid(with_record(**changes)), changes
    assert not validator.is_valid({**good, "details": {**good["details"], "score": 1.5}})
    assert not validator.is_valid({**good, "details": {**good["details"], "records": [record] * 51}})
    assert not validator.is_valid({**good, "details": {**good["details"], "total_matches": -1}})
    assert not validator.is_valid({**good, "details": {**good["details"], "kb": {"bundle": None}}})


# ------------------------------------------------------------------------------------------------
# descriptors


def test_the_descriptors_of_the_new_tools():
    tools = {t["name"]: t for t in Verifier().tools()}
    assert list(tools) == list(env.TOOLS)
    for name in NEW_TOOLS:
        text = DESCRIPTIONS[name].lower()
        assert tools[name]["description"] == DESCRIPTIONS[name]
        assert "read-only" in text and "no write authority" in text
        assert "untrusted" in text and "cited" in text and "not a statement" in text
        assert "checksum-verified" in text and "overlay" in text
        assert tools[name]["inputSchema"] == load_schema(name, "input")
        assert tools[name]["outputSchema"] == load_schema(name, "output")
    assert "approv" in DESCRIPTIONS["lookup_kb"].lower()


# ------------------------------------------------------------------------------------------------
# the HTTP transport builds a rejection of a new route for the proposal gate


def _exchange(verifier: Verifier, raw: bytes) -> tuple[bytes, dict[str, Any]]:
    server = make_server(verifier, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        with socket.create_connection(("127.0.0.1", server.server_address[1]), timeout=10) as sock:
            sock.sendall(raw)
            data = b""
            while chunk := sock.recv(65536):
                data += chunk
    finally:
        server.shutdown()
        server.server_close()
        thread.join(10)
    head, _, body = data.partition(b"\r\n\r\n")
    return head.split(b"\r\n")[0], json.loads(body)


def _post(path: str, body: bytes, content_type: bytes = b"application/json") -> bytes:
    return (
        b"POST " + path.encode() + b" HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: " + content_type
        + b"\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
    )


@pytest.mark.parametrize("path,tool", [("/v1/lookup-fact-frames", "lookup_fact_frames"), ("/v1/lookup-kb", "lookup_kb")])
def test_a_rejected_http_request_on_a_new_route_is_built_for_the_proposal_gate(path, tool, capsys):
    verifier = Verifier()
    cases = [
        (_post(path, b"{not json"), b"HTTP/1.0 400 Bad Request"),
        (_post(path, b"{}", b"text/plain"), b"HTTP/1.0 415 Unsupported Media Type"),
        (_post(path, b'{"api_version":"1","gate_context":"tool-execution","x":' + b"[" * 100 + b"]" * 100 + b"}"), b"HTTP/1.0 400 Bad Request"),
        (b"GET " + path.encode() + b" HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", b"HTTP/1.0 405 Method Not Allowed"),
    ]
    for raw, status in cases:
        status_line, envelope = _exchange(verifier, raw)
        assert status_line == status, raw
        assert envelope["tool"] == tool and envelope["result"]["gate_context"] == "proposal", raw
        assert envelope["details"] == DEFAULT_DETAILS
        assert env.validate_envelope(envelope)
    lines = [json.loads(line) for line in capsys.readouterr().err.splitlines() if line.strip()]
    assert {line["tool"] for line in lines} == {tool} and len(lines) == len(cases)


def test_a_decoded_http_request_on_a_new_route_is_evaluated_and_logged_under_its_own_name(capsys):
    kb = KnowledgeBase.from_paths(FIXTURE_BUNDLE, FIXTURE_OVERLAY)
    body = json.dumps({"api_version": "1", "query": "min.insync.replicas"}).encode()
    status_line, envelope = _exchange(Verifier(kb=kb), _post("/v1/lookup-kb", body))
    assert status_line == b"HTTP/1.0 200 OK" and envelope["tool"] == "lookup_kb"
    assert_envelope_sane(envelope, "lookup_kb")
    assert envelope["result"]["verdict"] == "pass" and envelope["details"]["kb"] == kb.identity()
    lines = [json.loads(line) for line in capsys.readouterr().err.splitlines() if line.strip()]
    assert [(line["event"], line["tool"], line["verdict"]) for line in lines] == [("request", "lookup_kb", "pass")]
    # A request with a gate of its own is still a proposal.
    body = json.dumps({"api_version": "1", "component": "kafka", "gate_context": "tool-execution"}).encode()
    _, envelope = _exchange(Verifier(kb=kb), _post("/v1/lookup-fact-frames", body))
    assert envelope["result"]["gate_context"] == "proposal" and envelope["tool"] == "lookup_fact_frames"
    assert [v["rule"] for v in envelope["result"]["violations"]] == ["verifier:rule/malformed-payload"]


# ------------------------------------------------------------------------------------------------
# log vocabulary

COUNT_KEYS = (
    "kb_frames", "kb_frames_refused", "kb_overlay_files", "kb_overlay_records", "kb_overlay_refused_secret",
    "kb_overlay_refused_malformed", "kb_overlay_refused_entry",
)


def test_the_log_vocabulary_grew_by_exactly_the_new_names():
    assert logging_setup.EVENTS == {"request", "rejected", "listening", "startup-error", "kb-loaded"}
    assert logging_setup.LOG_KEYS == {
        "ts", "level", "event", "transport", "tool", "verdict", "codes", "request_bytes", "duration_ms",
        "ontology_version", "pin_status", "ontology_commit_verified", "host", "port", "reason", *COUNT_KEYS,
    }
    assert logging_setup.REASONS == {"kb-bundle-rejected", "kb-overlay-rejected"}


def _last(capsys) -> dict[str, Any]:
    lines = capsys.readouterr().err.splitlines()
    assert len(lines) == 1
    return json.loads(lines[0])


def test_reason_is_validated_against_a_closed_set(capsys):
    logging_setup.log_event("startup-error", level="error", transport="stdio", reason="kb-bundle-rejected")
    assert _last(capsys)["reason"] == "kb-bundle-rejected"
    logging_setup.log_event("startup-error", level="error", transport="http", reason="kb-overlay-rejected")
    assert _last(capsys)["reason"] == "kb-overlay-rejected"
    for bad in ("/some/path", "kb-bundle-rejected ", "other", "", None, 1, ["kb-bundle-rejected"]):
        logging_setup.log_event("startup-error", level="error", transport="stdio", reason=bad)  # type: ignore[arg-type]
        assert "reason" not in _last(capsys)


def test_the_integer_keys_go_through_the_non_negative_int_validation(capsys):
    logging_setup.log_event("kb-loaded", **{key: index for index, key in enumerate(COUNT_KEYS)})
    line = _last(capsys)
    assert {k: v for k, v in line.items() if k in COUNT_KEYS} == {key: index for index, key in enumerate(COUNT_KEYS)}
    assert set(line) == {"ts", "level", "event", *COUNT_KEYS}
    for bad in (-1, True, 1.5, "3", None, [1]):
        logging_setup.log_event("kb-loaded", kb_frames=bad, kb_overlay_files=2)  # type: ignore[arg-type]
        line = _last(capsys)
        assert "kb_frames" not in line and line["kb_overlay_files"] == 2


def test_unknown_events_and_values_are_still_dropped(capsys):
    logging_setup.log_event("kb-unloaded", kb_frames=1)
    assert capsys.readouterr().err == ""
    logging_setup.log_event("kb-loaded", transport="smtp", tool="/srv/x", verdict="unverified", codes=["/x"], host="example.org")
    line = _last(capsys)
    assert set(line) == {"ts", "level", "event", "tool", "codes"}
    assert line["tool"] == "unknown" and line["codes"] == []


@pytest.mark.parametrize("tool", NEW_TOOLS)
def test_log_call_logs_the_new_tools_under_their_own_names(tool, capsys):
    envelope = Verifier().evaluate(tool, {"api_version": "1", "component": "kafka", "query": "x"})
    logging_setup.log_call("request", "stdio", envelope, 10, 0.0)
    line = _last(capsys)
    assert line["tool"] == tool and line["verdict"] == "repair" and line["codes"] == ["missing-precondition"]
    assert set(line) <= logging_setup.LOG_KEYS


# ------------------------------------------------------------------------------------------------
# the command line

STARTUP_KEYS = {"ts", "level", "event", "transport"}


@pytest.fixture
def served(monkeypatch):
    """Replace both servers so that ``cli.main`` returns after loading; the verifier it would serve is recorded."""
    import logging
    import threading as _threading
    import warnings

    from ksre_verifier import http_loopback, mcp_stdio

    seen: list[Verifier] = []
    monkeypatch.setattr(mcp_stdio, "serve_stdio", lambda verifier: seen.append(verifier) or 0)
    monkeypatch.setattr(http_loopback, "serve_http", lambda verifier, host, port, commit_verified=False: seen.append(verifier) or 0)
    saved = (logging.root.manager.disable, logging.lastResort, list(logging.root.handlers), warnings.filters[:],
             warnings.showwarning, _threading.excepthook, sys.unraisablehook)
    yield seen
    logging.disable(saved[0])
    logging.lastResort = saved[1]
    logging.root.handlers[:] = saved[2]
    warnings.filters[:] = saved[3]
    warnings.showwarning = saved[4]
    _threading.excepthook = saved[5]
    sys.unraisablehook = saved[6]


def _transport_args(transport: str) -> list[str]:
    return ["--transport", transport] + (["--port", "0"] if transport == "http" else [])


@pytest.mark.parametrize("transport", ["stdio", "http"])
def test_both_flags_are_accepted_with_both_transports_and_one_kb_loaded_line_is_logged(transport, served, capsys):
    code = cli.main([*_transport_args(transport), "--bundle-dir", str(FIXTURE_BUNDLE), "--overlay-dir", str(FIXTURE_OVERLAY)])
    assert code == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    (line,) = [json.loads(x) for x in captured.err.splitlines()]
    assert line["event"] == "kb-loaded" and line["level"] == "info" and set(line) == {"ts", "level", "event", "transport", *COUNT_KEYS}
    assert line["transport"] == transport
    assert {k: line[k] for k in COUNT_KEYS} == {
        "kb_frames": 12, "kb_frames_refused": 0, "kb_overlay_files": 5, "kb_overlay_records": 12,
        "kb_overlay_refused_secret": 0, "kb_overlay_refused_malformed": 0, "kb_overlay_refused_entry": 0,
    }
    assert all(type(line[k]) is int for k in COUNT_KEYS)
    assert str(FIXTURE_BUNDLE) not in captured.err and str(FIXTURE_OVERLAY) not in captured.err
    (verifier,) = served
    answer = verifier.evaluate("lookup_kb", {"api_version": "1", "query": "min.insync.replicas"})
    assert answer["result"]["verdict"] == "pass" and answer["details"]["kb"]["overlay"]["files"] == 5


@pytest.mark.parametrize("flag,path,expected", [
    ("--bundle-dir", FIXTURE_BUNDLE, (12, 0, 0, 0)),
    ("--overlay-dir", FIXTURE_OVERLAY, (0, 0, 5, 12)),
])
def test_one_flag_alone_loads_that_part_and_logs_zeros_for_the_other(flag, path, expected, served, capsys):
    assert cli.main([*_transport_args("stdio"), flag, str(path)]) == 0
    (line,) = [json.loads(x) for x in capsys.readouterr().err.splitlines()]
    assert (line["kb_frames"], line["kb_frames_refused"], line["kb_overlay_files"], line["kb_overlay_records"]) == expected
    (verifier,) = served
    identity = verifier.evaluate("lookup_kb", {"api_version": "1", "query": "acks"})["details"]["kb"]
    assert (identity["bundle"] is None) == (flag == "--overlay-dir") and (identity["overlay"] is None) == (flag == "--bundle-dir")


@pytest.mark.parametrize("transport", ["stdio", "http"])
def test_without_a_flag_there_is_no_kb_loaded_line_and_no_knowledge_base(transport, served, capsys):
    assert cli.main(_transport_args(transport)) == 0
    assert capsys.readouterr().err == ""
    (verifier,) = served
    answer = verifier.evaluate("lookup_kb", {"api_version": "1", "query": "acks"})
    assert [v["rule"] for v in answer["result"]["violations"]] == ["verifier:rule/kb-not-loaded"]


@pytest.mark.parametrize("transport", ["stdio", "http"])
@pytest.mark.parametrize("flag,reason", [("--bundle-dir", "kb-bundle-rejected"), ("--overlay-dir", "kb-overlay-rejected")])
def test_a_directory_that_cannot_be_loaded_exits_3_with_one_static_line(transport, flag, reason, served, capsys, tmp_path):
    bad = tmp_path / "zz-private-name" / "missing"
    assert cli.main([*_transport_args(transport), flag, str(bad)]) == 3
    captured = capsys.readouterr()
    assert captured.out == "" and served == []
    (line,) = [json.loads(x) for x in captured.err.splitlines()]
    assert line["event"] == "startup-error" and line["level"] == "error" and line["reason"] == reason
    assert set(line) == STARTUP_KEYS | {"reason"} and line["transport"] == transport
    assert "zz-private-name" not in captured.err and str(tmp_path) not in captured.err and "missing" not in captured.err


def test_a_bundle_that_fails_verification_is_a_bundle_rejection_even_with_a_good_overlay(served, capsys, tmp_path):
    empty = tmp_path / "empty-bundle"
    empty.mkdir()
    assert cli.main([*_transport_args("stdio"), "--bundle-dir", str(empty), "--overlay-dir", str(FIXTURE_OVERLAY)]) == 3
    (line,) = [json.loads(x) for x in capsys.readouterr().err.splitlines()]
    assert line["reason"] == "kb-bundle-rejected" and served == []


def test_an_overlay_that_fails_is_an_overlay_rejection_even_with_a_good_bundle(served, capsys, tmp_path):
    assert cli.main([*_transport_args("stdio"), "--bundle-dir", str(FIXTURE_BUNDLE), "--overlay-dir", str(tmp_path / "nothing")]) == 3
    (line,) = [json.loads(x) for x in capsys.readouterr().err.splitlines()]
    assert line["reason"] == "kb-overlay-rejected" and served == []


@pytest.mark.parametrize("target,flag,reason", [
    (kb_bundle, "--bundle-dir", "kb-bundle-rejected"),
    (kb_overlay, "--overlay-dir", "kb-overlay-rejected"),
])
def test_an_unexpected_exception_while_loading_is_a_static_rejection(target, flag, reason, served, capsys, monkeypatch, tmp_path):
    marker = "KSRE-SYNTHETIC-SECRET-MARKER-05 /srv/leak"

    def boom(*args, **kwargs):
        raise RuntimeError(marker)

    monkeypatch.setattr(target, "load_bundle" if target is kb_bundle else "load_overlay", boom)
    assert cli.main([*_transport_args("stdio"), flag, str(tmp_path)]) == 3
    captured = capsys.readouterr()
    (line,) = [json.loads(x) for x in captured.err.splitlines()]
    assert line["reason"] == reason and marker not in captured.err and captured.out == ""


@pytest.mark.parametrize("args", [
    ["--bundle-dir", ""], ["--overlay-dir", ""], ["--bundle-dir", "", "--overlay-dir", ""],
    ["--bundle-dir", str(FIXTURE_BUNDLE), "--overlay-dir", ""],
])
@pytest.mark.parametrize("transport", ["stdio", "http"])
def test_an_empty_flag_value_is_a_usage_error(transport, args, served, capsys):
    with pytest.raises(SystemExit) as raised:
        cli.main([*_transport_args(transport), *args])
    assert raised.value.code == 2
    captured = capsys.readouterr()
    assert captured.err == "usage error: see --help\n" and captured.out == "" and served == []


def test_the_startup_error_of_a_failed_self_check_keeps_its_key_set(served, capsys):
    from ksre_verifier.ontology import StartupError

    def failing():
        raise StartupError("x")

    code = cli.main([*_transport_args("stdio"), "--bundle-dir", str(FIXTURE_BUNDLE)], self_check=failing)
    assert code == 3
    (line,) = [json.loads(x) for x in capsys.readouterr().err.splitlines()]
    assert set(line) == STARTUP_KEYS and "reason" not in line  # the knowledge base is not even looked at


def test_the_real_process_loads_both_directories_and_answers_nothing_on_eof():
    result = subprocess.run(
        cli_command("--transport", "stdio", "--bundle-dir", str(FIXTURE_BUNDLE), "--overlay-dir", str(FIXTURE_OVERLAY)),
        capture_output=True, text=True, timeout=120, env=_environment(), stdin=subprocess.DEVNULL,
    )
    assert result.returncode == 0 and result.stdout == ""
    lines = [json.loads(x) for x in result.stderr.splitlines()]
    assert [line["event"] for line in lines].count("kb-loaded") == 1
    assert all(set(line) <= logging_setup.LOG_KEYS for line in lines)
    assert str(FIXTURE_BUNDLE) not in result.stderr


def test_the_real_process_rejects_a_bad_bundle_with_one_line_and_exit_3(tmp_path):
    bad = tmp_path / "zz-private-name"
    bad.mkdir()
    result = subprocess.run(
        cli_command("--transport", "stdio", "--bundle-dir", str(bad)),
        capture_output=True, text=True, timeout=120, env=_environment(), stdin=subprocess.DEVNULL,
    )
    assert result.returncode == 3 and result.stdout == ""
    (line,) = [json.loads(x) for x in result.stderr.splitlines()]
    assert line["reason"] == "kb-bundle-rejected" and "zz-private-name" not in result.stderr
    assert canonical_json(line) == json.dumps(line, sort_keys=True, separators=(",", ":"))
