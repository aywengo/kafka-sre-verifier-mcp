"""No caller text reaches the audit stream: each secret class of the brief, in every place a caller controls, on both real transports.

The guard is also reached through the real path: with the per-field checks disabled by a monkeypatch (a future mistake),
a hostile ``evaluate_risk`` pass-through still produces only the minimal record.
"""

from __future__ import annotations

import io
import json
import sys
import urllib.parse
from typing import Any

import anyio
import pytest
from mcp.shared.memory import create_connected_server_and_client_session

from audit_support import (
    MINIMAL_KEYS, RECORD_KEYS, assert_no_secret, assert_schema_valid, header_name, one_line, risk_variants, secret_classes, settled, split_stream, tool_requests,
    with_key, with_text,
)
from judge_fake import FakeJudge
from ops_support import InProcessServer
from risk_support import answer, det_result, request
from risk_transport_support import Pair, judge_flags, route_for
from ksre_verifier import audit as audit_module
from ksre_verifier import envelope as env
from ksre_verifier.audit import Audit
from ksre_verifier.core import Verifier
from ksre_verifier.mcp_stdio import build_server
from transport_harness import HttpServer

CLASSES = secret_classes()
JSON = {"Content-Type": "application/json"}
EXPECTED_WITHHELD = "verifier.rules"


@pytest.fixture(scope="module")
def fake():
    judge = FakeJudge().reply_json(answer("pass"))
    yield judge
    judge.close()


def hostile_calls(text: str, needle: str) -> list[tuple[str, str, dict[str, Any]]]:
    """``(label, tool, arguments)`` for both transports: the text as a value and as a key of every tool, and in every ``evaluate_risk`` member."""
    out: list[tuple[str, str, dict[str, Any]]] = []
    for tool, arguments in tool_requests().items():
        out.append((f"{tool}/value", tool, with_text(arguments, text)))
        out.append((f"{tool}/key", tool, with_key(arguments, text)))
    for member, arguments in risk_variants(text).items():
        out.append((f"evaluate_risk/{member}", "evaluate_risk", arguments))
    return out


@pytest.fixture(scope="module")
def run(fake, tmp_path_factory):
    """One pair of servers with ``--audit-log`` takes every hostile request of every class; both streams are read at the end."""
    pair = Pair(tmp_path_factory.mktemp("audit-redact"), "hostile", judge_flags(fake.url, "judge-small", 2000, "--audit-log"))
    sent = {"http": 0, "stdio": 0, "reached": 0}
    try:
        for name, (text, needle) in CLASSES.items():
            for label, tool, arguments in hostile_calls(text, needle):
                status, envelope = pair.call(tool, arguments)
                sent["http"] += 1
                sent["stdio"] += 1
                sent["reached"] += int(status == 200)
                assert envelope["result"]["verdict"] in ("pass", "repair", "block", "escalate"), (name, label)
            # the places only HTTP has: path, query, header names and values, Host, the content type and an undecodable body
            quoted = urllib.parse.quote(text, safe="")
            flat = one_line(text)
            good = json.dumps(tool_requests()["check_action"]).encode()
            http = pair.http
            for path, method, extra in (
                (f"/v1/check-action/{quoted}", "POST", {}),  # unknown route: a verification with an unknown tool
                (f"/{quoted}", "GET", {}),
                (f"/v1/check-action?x={quoted}", "POST", {}),  # the query is not part of the route
                ("/v1/check-action", "POST", {"X-Test": flat}),
                ("/v1/check-action", "POST", {header_name(needle): flat}),
                ("/v1/check-action", "POST", {"Authorization": flat}),
                ("/v1/check-action", "POST", {"Cookie": flat, "Content-Type": "application/json"}),
            ):
                http.request(method, path, good if method == "POST" else None, {**JSON, **extra})
                sent["http"] += 1
            http.request("POST", "/v1/check-action", good, JSON, host=flat.replace(" ", "-"))  # a Host that is not this server's
            http.request("POST", "/v1/check-action", text.encode("utf-8"), JSON)  # a body that is not JSON
            http.request("POST", "/v1/check-action", good, {"Content-Type": flat})
            pair.stdio.call(text, {"a": text})  # an unknown tool name
            pair.stdio.call("check_action", {text: text})
        http_text = settled(lambda: pair.http.stderr)
        stdio_text = settled(lambda: pair.stdio.stderr)
        yield {"http": http_text, "stdio": stdio_text, "sent": sent}
    finally:
        pair.stop()


@pytest.mark.parametrize("name", ["http", "stdio"])
def test_no_secret_class_reaches_the_stream(run, name):
    assert_no_secret(name, run[name])


@pytest.mark.parametrize("name", ["http", "stdio"])
def test_every_line_is_json_and_every_record_is_schema_valid(run, name):
    logs, records = split_stream(run[name])
    assert len(records) >= len(CLASSES) * 20 and len(logs) >= len(records)
    for record in records:
        assert_schema_valid(record)
    assert all(set(line) <= {"ts", "level", "event", "transport", "tool", "verdict", "codes", "request_bytes", "duration_ms", "ontology_version",
                              "pin_status", "ontology_commit_verified", "host", "port"} for line in logs)


def test_the_hostile_requests_were_answered(run):
    assert run["sent"]["reached"] >= len(CLASSES) * 8  # the control: they reached the verifier and were not all refused earlier


@pytest.mark.parametrize("name", ["http", "stdio"])
def test_a_pass_through_rule_that_looks_like_an_id_is_withheld_not_copied(run, name):
    _, records = split_stream(run[name])
    hits = [r for r in records if EXPECTED_WITHHELD in r["withheld"]]
    assert hits, "the prefixed-rule request never reached the pass-through"
    for record in hits:
        assert record["tool"] == "evaluate_risk" and record["verifier"]["rules"] == [] and record["judge"]["status"] == "not-reviewed"


@pytest.mark.parametrize("name", ["http", "stdio"])
def test_the_stream_holds_no_text_of_a_request_at_all(run, name):
    for record in split_stream(run[name])[1]:
        assert list(record) in (RECORD_KEYS, MINIMAL_KEYS)
        assert record["request_hash"] is None or record["request_hash"].startswith("sha256:")


# ------------------------------------------------------------------------------------------------ the guard through the real path


class Stream(io.StringIO):
    """A ``sys.stderr`` stand-in that can be read while server threads write to it."""


def disable_field_checks(monkeypatch) -> None:
    """Simulate a future mistake: every closed-vocabulary check of the record lets everything through."""
    monkeypatch.setattr(audit_module, "_checked_rules", lambda values, risk: list(values))
    monkeypatch.setattr(audit_module, "_checked_codes", lambda values: list(values))
    monkeypatch.setattr(audit_module, "_listed", lambda found, name, values, checked, odd: checked[: audit_module.MAX_LIST])


def hostile_pass_through(text: str) -> dict[str, Any]:
    det = det_result("block", "tool-execution")
    det["violations"][0]["rule"] = "ksre:forbidden-operation/" + text
    return request(det)


def with_stderr(monkeypatch) -> Stream:
    stream = Stream()
    monkeypatch.setattr(sys, "stderr", stream)
    return stream


class HostileVerifier(Verifier):
    """Hands the transport an otherwise valid finished envelope that carries ``text`` in every string a record is built from."""

    def __init__(self, text: str) -> None:
        super().__init__(judge=None)
        self.text = text

    def tools(self) -> list[dict[str, Any]]:
        """The MCP client session (not the server) validates a reply against the output schema, which a closed vocabulary would refuse: drop it so the text arrives."""
        return [{**d, "outputSchema": None} for d in super().tools()]

    def evaluate(self, tool_name: str, arguments: Any) -> dict[str, Any]:
        envelope = super().evaluate(tool_name, arguments)
        result = envelope["result"]
        result["verdict"] = "block"
        result["violations"] = [{"rule": self.text, "code": self.text, "category": self.text, "message": self.text, "subject": self.text}]
        result["claim_status"] = self.text
        result["failure_mode"] = self.text
        envelope["details"] = {**(envelope.get("details") or {}), "note": self.text}
        return envelope


def audit_lines(stream: Stream) -> list[dict[str, Any]]:
    return [json.loads(line) for line in stream.getvalue().splitlines() if "schema_version" in line]


def assert_only_the_minimal_record(name: str, stream: Stream) -> None:
    text, needle = CLASSES[name]
    records = audit_lines(stream)
    assert len(records) == 1, (name, len(records))
    assert list(records[0]) == MINIMAL_KEYS and records[0]["withheld"] == ["record"], (name, records[0])
    assert_schema_valid(records[0])
    captured = stream.getvalue()
    lowered = captured.lower()
    assert text not in captured and one_line(text) not in captured and needle.lower() not in lowered, f"{name}: the class text reached the stream"


@pytest.mark.parametrize("tool", ["check_action", "evaluate_risk"])
@pytest.mark.parametrize("name", list(CLASSES))
def test_the_guard_alone_stops_every_secret_class_in_the_finished_envelope_over_http(name, tool, monkeypatch):
    """The class text is in the finished envelope the transport hands to the audit path, with the per-field checks disabled."""
    text, _ = CLASSES[name]
    stream = with_stderr(monkeypatch)
    disable_field_checks(monkeypatch)
    with InProcessServer(HostileVerifier(text), audit=Audit()) as server:
        status, _, body = server.request("POST", route_for(tool), json.dumps(tool_requests()[tool]).encode(), JSON)
        assert status == 200 and text in json.loads(body)["result"]["violations"][0]["rule"]  # the control: the text is in the answer
        settled(stream.getvalue, quiet=0.3)
    assert_only_the_minimal_record(name, stream)


@pytest.mark.parametrize("tool", ["check_action", "evaluate_risk"])
@pytest.mark.parametrize("name", list(CLASSES))
def test_the_guard_alone_stops_every_secret_class_in_the_finished_envelope_over_stdio(name, tool, monkeypatch):
    text, _ = CLASSES[name]
    stream = with_stderr(monkeypatch)
    disable_field_checks(monkeypatch)
    server = build_server(HostileVerifier(text), Audit())
    arguments = tool_requests()[tool]

    async def call() -> None:
        async with create_connected_server_and_client_session(server) as client:
            reply = await client.call_tool(tool, arguments)
            assert reply.isError is False and reply.structuredContent["result"]["violations"][0]["rule"] == text  # the control

    anyio.run(call)
    assert_only_the_minimal_record(name, stream)


def test_the_secret_scan_refuses_these_requests_upstream_and_their_audit_records_are_clean(monkeypatch):
    """Not a guard test: a request that carries a class text is mostly refused by the secret scan, so the text never reaches the audit builder."""
    stream = with_stderr(monkeypatch)
    with InProcessServer(Verifier(), audit=Audit()) as server:
        for name, (text, needle) in CLASSES.items():
            det = det_result("block", "tool-execution")
            det["violations"][0]["rule"] = "ksre:forbidden-operation/" + needle.replace("_", "-").strip("-")[:60]
            det["violations"][0]["message"] = text
            server.request("POST", route_for("evaluate_risk"), json.dumps(request(det)).encode(), JSON)
        settled(stream.getvalue, quiet=0.3)
    logs, records = split_stream(stream.getvalue())
    assert len(records) == len(CLASSES)
    assert_no_secret("upstream", stream.getvalue())
    for record in records:
        assert_schema_valid(record)
        assert list(record) in (RECORD_KEYS, MINIMAL_KEYS)


def test_a_marker_in_a_pass_through_rule_is_withheld_and_the_record_is_the_full_one(monkeypatch):
    """The control of the guard tests: with the checks working, the id is withheld and the record is the full one."""
    text, needle = CLASSES["marker"]
    stream = with_stderr(monkeypatch)
    with InProcessServer(Verifier(judge=None), audit=Audit()) as server:
        status, _, body = server.request("POST", route_for("evaluate_risk"), json.dumps(hostile_pass_through(text)).encode(), JSON)
        assert status == 200 and json.loads(body)["result"]["violations"][0]["rule"].startswith("ksre:forbidden-operation/")
        settled(stream.getvalue, quiet=0.3)
    records = audit_lines(stream)
    assert len(records) == 1 and list(records[0]) == RECORD_KEYS and records[0]["withheld"] == [EXPECTED_WITHHELD]
    assert needle.lower() not in stream.getvalue().lower()


# ------------------------------------------------------------------------------------------------ the audit never changes the answer


def test_a_failing_audit_writer_does_not_change_the_http_response():
    def broken(line: str) -> None:
        raise OSError("closed")

    body = json.dumps(tool_requests()["check_action"]).encode()
    with InProcessServer(Verifier(), audit=Audit(write=broken)) as audited, InProcessServer(Verifier()) as plain:
        a = audited.request("POST", route_for("check_action"), body, JSON)
        b = plain.request("POST", route_for("check_action"), body, JSON)
    assert a[0] == b[0] == 200 and a[2] == b[2]


def test_a_failing_audit_writer_does_not_change_the_stdio_response():
    def broken(line: str) -> None:
        raise OSError("closed")

    arguments = tool_requests()["check_action"]
    answers = []
    for audit in (Audit(write=broken), None):
        server = build_server(Verifier(), audit)

        async def call() -> None:
            async with create_connected_server_and_client_session(server) as client:
                reply = await client.call_tool("check_action", arguments)
                answers.append(reply.structuredContent)

        anyio.run(call)
    assert answers[0] == answers[1] and answers[0]["result"]["verdict"] in env.VERDICTS
