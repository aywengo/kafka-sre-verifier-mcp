"""``--audit-log`` through the real CLI processes on both transports, and through the command line plumbing."""

from __future__ import annotations

import json
from typing import Any

import pytest

from audit_support import (
    RECORD_KEYS, assert_schema_valid, expected_hash, kinds, route_for, settled, split_stream, tool_requests,
)
from judge_fake import FakeJudge
from ops_support import parse_exposition, sample_value
from risk_support import answer, det_result, request
from risk_transport_support import Pair, judge_flags
from test_kb_wiring import served  # noqa: F401  (fixture: both servers replaced, global logging state restored)
from transport_harness import HttpServer, RawStdio
from ksre_verifier import __version__, cli, envelope as env
from ksre_verifier.audit import Audit
from ksre_verifier.logging_setup import LOG_KEYS
from ksre_verifier.pin import load_pin

JSON = {"Content-Type": "application/json"}
LIMIT_BODY: dict[str, Any] = {"api_version": "1", "deep": {}}
node = LIMIT_BODY["deep"]
for _ in range(40):  # nesting past the limit of 32: a decoded-body limit rejection
    node["x"] = {}
    node = node["x"]


# ------------------------------------------------------------------------------------------------ the run


@pytest.fixture(scope="module")
def fake():
    judge = FakeJudge().reply_json(answer("escalate"))
    yield judge
    judge.close()


@pytest.fixture(scope="module")
def run(fake, tmp_path_factory):
    """Both transports with ``--audit-log`` and a judge; the same calls go to both; HTTP also gets the requests that are not verifications."""
    pair = Pair(tmp_path_factory.mktemp("audit-on"), "on", judge_flags(fake.url, "judge-small", 2000, "--audit-log"))
    calls: list[tuple[str, Any]] = []
    try:
        for tool, arguments in tool_requests().items():
            status, envelope = pair.call(tool, arguments)
            assert status == 200
            calls.append((tool, arguments))
        blocked = request(det_result("block", "tool-execution"))
        assert pair.call("evaluate_risk", blocked)[0] == 200
        calls.append(("evaluate_risk", blocked))
        assert pair.call("check_action", LIMIT_BODY)[1]["result"]["verdict"] == "block"
        calls.append(("check_action", LIMIT_BODY))
        assert pair.http.post_json("/v1/nope", {"a": 1})[0] == 404
        assert pair.stdio.call("nope", {"a": 1})["result"]["isError"] is False
        calls.append(("nope", {"a": 1}))
        http = pair.http
        not_verifications = [
            http.request("GET", "/healthz")[0], http.request("GET", "/readyz")[0], http.request("GET", "/metrics")[0], http.request("GET", "/v1/tools")[0],
            http.request("GET", "/v1/check-action")[0],  # wrong method
            http.request("PUT", "/v1/check-action", b"{}", JSON)[0],
            http.request("POST", "/healthz", b"{}", JSON)[0],
            http.request("POST", "/v1/check-action", b"{}", JSON, host="elsewhere.example")[0],  # bad Host
            http.request("POST", "/v1/check-action", b"{not json", JSON)[0],  # undecodable body
            http.request("POST", "/v1/check-action", b"[1]", JSON)[0],  # not an object
            http.request("POST", "/v1/check-action", b"{}", {"Content-Type": "text/plain"})[0],  # wrong content type
            http.request("POST", "/v1/check-action", b"{}", {"Content-Type": "application/json", "Content-Length": "9999999"}, content_length=False)[0],
        ]
        assert not_verifications == [200, 200, 200, 200, 405, 405, 405, 421, 400, 400, 415, 413]
        expected = len(calls)
        http_text = settled(lambda: pair.http.stderr)
        stdio_text = settled(lambda: pair.stdio.stderr)
        metrics = http.request("GET", "/metrics")[2].decode()
        yield {"calls": calls, "expected": expected, "http": http_text, "stdio": stdio_text, "metrics": metrics, "pair": pair}
    finally:
        pair.stop()


def audits(text: str) -> list[dict[str, Any]]:
    return split_stream(text)[1]


# ------------------------------------------------------------------------------------------------ counts and order


def test_exactly_one_record_per_verification_call_on_both_transports(run):
    assert len(run["calls"]) == 11
    for name in ("http", "stdio"):
        assert len(audits(run[name])) == run["expected"], name


def test_the_http_count_equals_the_sum_of_the_verification_counter(run):
    _, samples = parse_exposition(run["metrics"])
    total = sum(value for name, _, value in samples if name == "ksre_verifier_verifications_total")
    assert total == run["expected"] == len(audits(run["http"]))
    assert sample_value(samples, "ksre_verifier_verifications_total", tool="unknown", gate="tool-execution", verdict="block") == 1
    assert sample_value(samples, "ksre_verifier_verifications_total", tool="evaluate_risk", gate="tool-execution", verdict="escalate") == 1


@pytest.mark.parametrize("name", ["http", "stdio"])
def test_a_record_follows_the_log_line_of_its_call(run, name):
    order = kinds(run[name])
    assert order.count("audit") == run["expected"]
    for index, kind in enumerate(order):
        if kind == "audit":
            assert index > 0 and order[index - 1] == "log", (name, index)
    logs, _ = split_stream(run[name])
    assert {line["event"] for line in logs} <= {"listening", "request", "rejected"}


def test_transport_rejections_and_operational_routes_write_no_record(run):
    logs, records = split_stream(run["http"])
    rejected = [line for line in logs if line["event"] == "rejected"]
    requests = [line for line in logs if line["event"] == "request"]
    # eight transport rejections (405 x3, 421, 400 x2, 415, 413) and the limit rejection are logged as rejected; only the last is audited
    assert len(rejected) == 9 and len(requests) == run["expected"] - 1
    assert len(records) == len(requests) + 1
    assert [r["verifier"]["rules"] for r in records if r["request_hash"] == expected_hash("check_action", LIMIT_BODY)] == [["verifier:rule/malformed-payload"]]


def test_a_decoded_body_limit_rejection_has_a_record_with_the_hash_of_its_body(run):
    for name in ("http", "stdio"):
        record = next(r for r in audits(run[name]) if r["request_hash"] == expected_hash("check_action", LIMIT_BODY))
        assert record["tool"] == "check_action" and record["final_verdict"] == "block" and record["verifier"]["rules"] == ["verifier:rule/malformed-payload"]
        assert record["gate"]["context"] == "tool-execution" and record["withheld"] == []


def test_an_unknown_tool_has_a_record_with_a_null_hash(run):
    for name in ("http", "stdio"):
        record = audits(run[name])[-1]
        assert record["tool"] == "unknown" and record["request_hash"] is None and record["final_verdict"] == "block"
        assert record["verifier"]["rules"] == ["verifier:rule/unknown-tool"] and record["withheld"] == []


# ------------------------------------------------------------------------------------------------ the records


@pytest.mark.parametrize("name", ["http", "stdio"])
def test_every_line_is_valid_exactly_shaped_and_checked(run, name):
    pin = load_pin()
    for record in audits(run[name]):
        assert_schema_valid(record)
        assert list(record) == RECORD_KEYS and record["transport"] == name and record["schema_version"] == 1
        assert record["timestamp"].endswith("Z") and record["verifier_version"] == __version__ and record["verifier_commit"] is None
        assert record["ontology"] == {"version": pin["version"], "bundle_digest": pin["bundle_digest"]}
        assert record["verifier"]["called"] is True and record["verifier"]["tool"] == record["tool"]
        assert record["final_verdict"] == record["verifier"]["verdict"] and record["withheld"] == []


@pytest.mark.parametrize("name", ["http", "stdio"])
def test_the_hash_of_each_call_is_the_documented_one(run, name):
    got = [r["request_hash"] for r in audits(run[name])]
    assert got == [expected_hash(tool, arguments) if tool in env.TOOLS else None for tool, arguments in run["calls"]]
    assert len({h for h in got if h}) == len([h for h in got if h])  # different calls, different hashes


def test_the_two_transports_write_the_same_record_apart_from_time_and_transport(run):
    def stable(record: dict[str, Any]) -> dict[str, Any]:
        return {key: value for key, value in record.items() if key not in ("timestamp", "transport")}

    assert [stable(r) for r in audits(run["http"])] == [stable(r) for r in audits(run["stdio"])]


def test_each_tool_has_its_record(run):
    by_tool = {r["tool"]: r for r in audits(run["stdio"]) if r["request_hash"] in {expected_hash(t, a) for t, a in run["calls"][:8]}}
    assert set(by_tool) == set(env.TOOLS)
    for tool in env.TOOLS[:-1]:
        assert by_tool[tool]["judge"] == {"enabled": False, "called": False, "status": None, "verdict": None}
    assert by_tool["lookup_kb"]["gate"]["context"] == by_tool["plan_diagnostics"]["gate"]["context"] == "proposal"
    assert by_tool["check_action"]["gate"]["context"] == "tool-execution"


@pytest.mark.parametrize("name", ["http", "stdio"])
def test_evaluate_risk_records_the_judge_and_a_deterministic_verdict_that_differs(run, name):
    escalated = audits(run[name])[7]
    assert escalated["tool"] == "evaluate_risk"
    assert escalated["judge"] == {"enabled": True, "called": True, "status": "escalate", "verdict": "escalate"}
    assert escalated["verifier"]["deterministic_verdict"] == "pass" and escalated["final_verdict"] == "escalate"
    reviewed = audits(run[name])[8]
    assert reviewed["judge"] == {"enabled": True, "called": False, "status": "not-reviewed", "verdict": None}
    assert reviewed["verifier"]["rules"] == ["ksre:forbidden-operation/shell-fragment"] and reviewed["final_verdict"] == "block"


# ------------------------------------------------------------------------------------------------ the flag off


def test_without_the_flag_the_http_stream_has_log_lines_only(tmp_path):
    server = HttpServer(tmp_path, "off-http")
    try:
        assert server.post_json("/v1/check-action", tool_requests()["check_action"])[0] == 200
        assert server.post_json("/v1/check-action", LIMIT_BODY)[0] == 400
        assert server.post_json("/v1/nope", {})[0] == 404
        text = settled(lambda: server.stderr)
    finally:
        assert server.stop() == 0
    logs, records = split_stream(text)
    assert records == [] and "schema_version" not in text and "request_hash" not in text
    assert all(set(line) <= LOG_KEYS for line in logs) and [line["event"] for line in logs] == ["listening", "request", "rejected", "request"]


def test_without_the_flag_the_stdio_stream_has_log_lines_only(tmp_path):
    driver = RawStdio(tmp_path, "off-stdio")
    try:
        driver.initialize()
        assert driver.call("check_action", tool_requests()["check_action"])["result"]["isError"] is False
        assert driver.call("check_action", LIMIT_BODY)["result"]["isError"] is False
        assert driver.call("nope", {})["result"]["isError"] is False
    finally:
        assert driver.finish() == 0
    logs, records = split_stream(driver.stderr)
    assert records == [] and "schema_version" not in driver.stderr
    assert all(set(line) <= LOG_KEYS for line in logs) and [line["event"] for line in logs] == ["request"] * 3


# ------------------------------------------------------------------------------------------------ the command line


@pytest.mark.parametrize("transport", ["stdio", "http"])
def test_without_the_flag_the_servers_are_called_exactly_as_before(transport, served, capsys):
    code = cli.main(["--transport", transport] + (["--port", "0"] if transport == "http" else []))
    assert code == 0 and len(served) == 1  # the replaced servers have the fixed signatures of before: an extra argument would raise
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("transport", ["stdio", "http"])
def test_with_the_flag_the_servers_get_an_audit_object(transport, served, monkeypatch, capsys):
    from ksre_verifier import http_loopback, mcp_stdio

    seen: list[dict[str, Any]] = []
    monkeypatch.setattr(mcp_stdio, "serve_stdio", lambda verifier, **kwargs: seen.append(kwargs) or 0)
    monkeypatch.setattr(http_loopback, "serve_http", lambda verifier, host, port, commit_verified=False, **kwargs: seen.append(kwargs) or 0)
    assert cli.main(["--transport", transport, "--audit-log"] + (["--port", "0"] if transport == "http" else [])) == 0
    assert len(seen) == 1 and list(seen[0]) == ["audit"] and isinstance(seen[0]["audit"], Audit)
    assert capsys.readouterr().err == ""


def test_the_flag_is_a_plain_boolean(served):
    with pytest.raises(SystemExit):
        cli.main(["--transport", "stdio", "--audit-log", "yes"])
    assert cli._parser().parse_args(["--transport", "stdio"]).audit_log is False
    assert cli._parser().parse_args(["--transport", "http", "--audit-log"]).audit_log is True
