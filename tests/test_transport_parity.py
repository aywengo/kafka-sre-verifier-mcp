"""Every fixture case through real stdio MCP and real loopback HTTP; the envelopes must be identical."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from fixture_support import assert_case_expectations, expand, load_suite
from ksre_verifier.core import Verifier, canonical_json
from ksre_verifier.logging_setup import LOG_KEYS
from ksre_verifier.pin import envelope_block, load_pin
from transport_harness import HttpServer, cli_command, run_sdk_client

SUITE = load_suite()
CASES = SUITE["cases"]
IDS = [c["id"] for c in CASES]


def route_for(tool: str) -> str:
    return "/v1/" + tool.replace("_", "-")


@pytest.fixture(scope="module")
def arguments():
    """One expansion shared by both transports, made when the module's first test runs (send time)."""
    now = datetime.now(timezone.utc)
    return {c["id"]: expand(c["arguments"], now) for c in CASES}


@pytest.fixture(scope="module")
def http_server(tmp_path_factory):
    server = HttpServer(tmp_path_factory.mktemp("parity-http"))
    try:
        yield server
    finally:
        assert server.stop() == 0


@pytest.fixture(scope="module")
def http_results(http_server, arguments):
    out = {}
    for case in CASES:
        status, headers, body = http_server.post_json(route_for(case["tool"]), arguments[case["id"]])
        out[case["id"]] = (status, headers, body)
    return out


@pytest.fixture(scope="module")
def stdio_run(tmp_path_factory, arguments):
    err_path = tmp_path_factory.mktemp("parity-stdio") / "stdio.stderr"

    async def work(session):
        listed = await session.list_tools()
        results = {}
        for case in CASES:
            result = await session.call_tool(case["tool"], arguments[case["id"]])
            results[case["id"]] = result
        return listed, results

    listed, results = run_sdk_client(cli_command("--transport", "stdio"), err_path, work)
    return {"listed": listed, "results": results, "err_path": err_path}


@pytest.mark.parametrize("case_id", IDS)
def test_case_parity(case_id, http_results, stdio_run):
    case = next(c for c in CASES if c["id"] == case_id)
    status, headers, body = http_results[case_id]
    http_env = json.loads(body)
    mcp_result = stdio_run["results"][case_id]

    assert mcp_result.isError is False
    assert len(mcp_result.content) == 1 and mcp_result.content[0].type == "text"
    mcp_env = mcp_result.structuredContent
    assert mcp_result.content[0].text == canonical_json(mcp_env)

    assert_case_expectations(mcp_env, case)
    assert_case_expectations(http_env, case)
    assert canonical_json(http_env) == canonical_json(mcp_env)
    assert body.decode("utf-8") == canonical_json(http_env)
    assert headers["content-type"] == "application/json; charset=utf-8"
    assert headers["cache-control"] == "no-store"
    if case["tool"] not in ("check_action", "plan_diagnostics", "check_config", "check_manifest", "check_command", "lookup_fact_frames", "lookup_kb", "evaluate_risk"):
        assert status == 404
    else:
        assert status == 200


def test_schema_parity(http_server, stdio_run):
    status, _, body = http_server.request("GET", "/v1/tools")
    assert status == 200
    document = json.loads(body)
    assert document["api_version"] == "1" and "contract_version" not in document
    http_tools = document["tools"]
    mcp_tools = [
        {"name": t.name, "description": t.description, "inputSchema": t.inputSchema, "outputSchema": t.outputSchema}
        for t in stdio_run["listed"].tools
    ]
    expected = Verifier().tools()
    assert [t["name"] for t in http_tools] == [
        "check_action", "plan_diagnostics", "check_config", "check_manifest", "check_command",
        "lookup_fact_frames", "lookup_kb", "evaluate_risk",
    ]
    assert canonical_json(http_tools) == canonical_json(mcp_tools) == canonical_json(expected)
    for tool in http_tools:
        assert tool["description"] and tool["inputSchema"]["type"] == "object" and tool["outputSchema"]["type"] == "object"
    assert document["ontology"] == envelope_block(load_pin())
    assert set(document["ontology"]) == {"package", "repository", "version", "git_commit", "release_tag", "bundle_digest", "pin_status"}


def _expected_log(case_id: str) -> tuple[str, str, list[str]]:
    case = next(c for c in CASES if c["id"] == case_id)
    known = case["tool"] in ("check_action", "plan_diagnostics", "check_config", "check_manifest", "check_command", "lookup_fact_frames", "lookup_kb", "evaluate_risk")
    return (case["tool"] if known else "unknown", case["expect"]["verdict"],
            [code.rsplit("/", 1)[1] for code in case["expect"]["violation_codes"]])


def _request_lines(lines):
    return [line for line in lines if line["event"] == "request"]


def test_http_log_has_one_request_line_per_case(http_server, http_results):
    lines = http_server.log_lines()
    assert [line["event"] for line in lines][0] == "listening"
    for line in lines:
        assert set(line) <= LOG_KEYS
    requests = _request_lines(lines)
    assert len(requests) == len(CASES)
    for line, case_id in zip(requests, IDS):
        tool, verdict, codes = _expected_log(case_id)
        assert (line["tool"], line["verdict"], line["codes"]) == (tool, verdict, codes), case_id
        assert line["transport"] == "http" and line["pin_status"] == load_pin()["pin_status"] and line["ontology_version"] == load_pin()["version"]


def test_stdio_log_has_one_request_line_per_case(stdio_run):
    text = stdio_run["err_path"].read_text(encoding="utf-8")
    lines = [json.loads(raw) for raw in text.splitlines() if raw.strip()]
    for line in lines:
        assert set(line) <= LOG_KEYS
    requests = _request_lines(lines)
    assert len(requests) == len(CASES)
    for line, case_id in zip(requests, IDS):
        tool, verdict, codes = _expected_log(case_id)
        assert (line["tool"], line["verdict"], line["codes"]) == (tool, verdict, codes), case_id
        assert line["transport"] == "stdio"
    assert all(line["event"] == "request" for line in lines)
