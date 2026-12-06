"""The HTTP handler answers and logs every request exactly once, whatever the stdlib hands it.

Python 3.13.11 changed the stdlib for a request line without an HTTP version (HTTP/0.9 style): it returns
at once with ``self.headers`` an empty ``dict`` instead of reading headers. A handler that then asked for a
header answered 500 without a log line. These tests do not depend on the interpreter patch level.
"""

from __future__ import annotations

import json
import socket
import threading

import pytest

from ksre_verifier.core import Verifier, canonical_json
from ksre_verifier.http_loopback import make_handler, make_server
from ksre_verifier.envelope import internal_error_envelope, transport_failure_envelope

JSON_BODY = json.dumps({"api_version": "1", "symptom": "ksre:symptom/urp-spike"}).encode()


class RaisingVerifier(Verifier):
    def evaluate(self, tool_name, arguments):  # a hostile or broken evaluator: the handler must still answer and log once
        raise RuntimeError("KSRE-SYNTHETIC-SECRET-MARKER-05")


def _exchange(verifier, raw: bytes) -> bytes:
    server = make_server(verifier, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        with socket.create_connection(("127.0.0.1", server.server_address[1]), timeout=10) as sock:
            sock.sendall(raw)
            chunks = []
            while True:
                data = sock.recv(65536)
                if not data:
                    break
                chunks.append(data)
        return b"".join(chunks)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(10)


def _log_lines(captured: str) -> list[dict]:
    return [json.loads(line) for line in captured.splitlines() if line.strip()]


def _split(response: bytes):
    head, _, body = response.partition(b"\r\n\r\n")
    return head.split(b"\r\n")[0], json.loads(body)


@pytest.mark.parametrize("request_line", [b"GET /KSRE-SYNTHETIC-SECRET-MARKER-05", b"GET /", b"GET /v1/tools", b"GET /x?y=z"])
def test_a_request_without_an_http_version_is_a_static_400_and_one_rejected_line(capsys, request_line):
    response = _exchange(Verifier(), request_line + b"\r\n\r\n")
    status_line, envelope = _split(response)
    assert status_line == b"HTTP/1.0 400 Bad Request"  # a full status line, never a bare HTTP/0.9 body
    assert envelope == transport_failure_envelope("malformed-payload")
    assert response.partition(b"\r\n\r\n")[2].decode() == canonical_json(envelope)
    lines = _log_lines(capsys.readouterr().err)
    assert [line["event"] for line in lines] == ["rejected"]
    assert lines[0]["verdict"] == "block" and lines[0]["codes"] and "KSRE-SYNTHETIC" not in json.dumps(lines)


def test_an_explicit_http_0_9_version_is_the_same_static_400(capsys):
    status_line, envelope = _split(_exchange(Verifier(), b"GET /x HTTP/0.9\r\nHost: 127.0.0.1\r\n\r\n"))
    assert status_line == b"HTTP/1.0 400 Bad Request" and envelope == transport_failure_envelope("malformed-payload")
    assert [line["event"] for line in _log_lines(capsys.readouterr().err)] == ["rejected"]


def test_a_request_the_stdlib_leaves_without_parsed_headers_is_a_static_400_and_one_rejected_line(capsys):
    """Whatever the interpreter does, a handler whose ``headers`` is not a parsed message never reaches the routes."""
    handler_class = make_handler(Verifier(), 5.0)

    class Unparsed(handler_class):
        def parse_request(self):  # as Python 3.13.11 does for a version-less request line, for any version
            self.command, self.path, self.request_version, self.headers = "GET", "/v1/tools", "HTTP/1.1", {}
            self.close_connection = True
            return True

    server = make_server(Verifier(), "127.0.0.1", 0)
    server.RequestHandlerClass = Unparsed
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        with socket.create_connection(("127.0.0.1", server.server_address[1]), timeout=10) as sock:
            sock.sendall(b"GET /v1/tools HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            data = b""
            while chunk := sock.recv(65536):
                data += chunk
    finally:
        server.shutdown()
        server.server_close()
        thread.join(10)
    status_line, envelope = _split(data)
    assert status_line == b"HTTP/1.0 400 Bad Request" and envelope == transport_failure_envelope("malformed-payload")
    assert [line["event"] for line in _log_lines(capsys.readouterr().err)] == ["rejected"]


def _post(path: str, body: bytes = JSON_BODY) -> bytes:
    return (
        b"POST " + path.encode() + b" HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: "
        + str(len(body)).encode() + b"\r\n\r\n" + body
    )


PROPOSAL_BODY = json.dumps({"api_version": "1", "gate_context": "proposal"}).encode()
# (path, body, tool and gate of the last-resort envelope, expected verdict, expected quarantined)
DECODED = [
    ("/v1/plan-diagnostics", JSON_BODY, ("plan_diagnostics", "proposal"), "repair", True),
    ("/v1/check-action", JSON_BODY, ("check_action", "tool-execution"), "block", False),
    ("/v1/check-action", PROPOSAL_BODY, ("check_action", "proposal"), "repair", True),
    ("/v1/plan-diagnostics", PROPOSAL_BODY, ("plan_diagnostics", "proposal"), "repair", True),
]


@pytest.mark.parametrize("path,body,pair,verdict,quarantined", DECODED, ids=["pd", "ca-exec", "ca-proposal", "pd-proposal-body"])
def test_an_exception_inside_the_handler_is_a_static_500_and_exactly_one_log_line(capsys, path, body, pair, verdict, quarantined):
    verifier = RaisingVerifier()
    response = _exchange(verifier, _post(path, body))
    status_line, envelope = _split(response)
    assert status_line == b"HTTP/1.0 500 Internal Server Error"
    assert envelope == verifier._last_resort[pair] == internal_error_envelope(*pair)
    assert envelope["tool"] == pair[0] and envelope["result"]["gate_context"] == pair[1]
    assert envelope["result"]["verdict"] == verdict and envelope["result"]["quarantined"] is quarantined
    assert "KSRE-SYNTHETIC" not in response.decode("latin-1")
    captured = capsys.readouterr().err
    lines = _log_lines(captured)
    assert len(lines) == 1 and lines[0]["event"] == "rejected" and lines[0]["verdict"] == verdict
    assert "KSRE-SYNTHETIC" not in captured


def _exchange_failing_at(raw: bytes, method: str) -> bytes:
    handler_class = make_handler(Verifier(), 5.0)

    def boom(self, *args, **kwargs):
        raise RuntimeError("KSRE-SYNTHETIC-SECRET-MARKER-05")

    failing = type("Failing", (handler_class,), {method: boom})
    server = make_server(Verifier(), "127.0.0.1", 0)
    server.RequestHandlerClass = failing
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        with socket.create_connection(("127.0.0.1", server.server_address[1]), timeout=10) as sock:
            sock.sendall(raw)
            data = b""
            while chunk := sock.recv(65536):
                data += chunk
        return data
    finally:
        server.shutdown()
        server.server_close()
        thread.join(10)


@pytest.mark.parametrize("path,pair,verdict", [
    ("/v1/plan-diagnostics", ("plan_diagnostics", "proposal"), "repair"),
    ("/v1/check-action", ("check_action", "tool-execution"), "block"),
], ids=["pd", "ca"])
def test_an_exception_after_the_route_but_before_the_body_is_decoded_carries_the_tool_and_its_default_gate(capsys, path, pair, verdict):
    response = _exchange_failing_at(_post(path, PROPOSAL_BODY), "_request_read")
    status_line, envelope = _split(response)
    assert status_line == b"HTTP/1.0 500 Internal Server Error"
    assert envelope == internal_error_envelope(*pair) and envelope["result"]["gate_context"] == pair[1]
    lines = _log_lines(capsys.readouterr().err)
    assert len(lines) == 1 and lines[0]["verdict"] == verdict
    assert "KSRE-SYNTHETIC" not in response.decode("latin-1")


def test_an_exception_before_the_route_is_known_is_the_default_static_500_and_one_log_line(capsys):
    response = _exchange_failing_at(_post("/v1/plan-diagnostics"), "_host_ok")
    status_line, envelope = _split(response)
    assert status_line == b"HTTP/1.0 500 Internal Server Error"
    assert envelope == internal_error_envelope("check_action", "tool-execution")
    captured = capsys.readouterr().err
    lines = _log_lines(captured)
    assert len(lines) == 1 and lines[0]["event"] == "rejected" and lines[0]["verdict"] == "block"
    assert "KSRE-SYNTHETIC" not in captured and "KSRE-SYNTHETIC" not in response.decode("latin-1")


def test_the_last_resort_envelope_is_the_cores_internal_error_envelope_for_every_tool_and_gate():
    core = Verifier()
    for tool in ("check_action", "plan_diagnostics"):
        for gate in ("tool-execution", "proposal"):
            if tool == "plan_diagnostics" and gate == "tool-execution":
                continue  # not reachable: plan_diagnostics is always a proposal
            assert internal_error_envelope(tool, gate) == core._fallback(tool, gate) == core._last_resort[(tool, gate)]


def test_an_exception_after_a_response_was_logged_adds_neither_a_second_response_nor_a_second_line(capsys):
    handler_class = make_handler(Verifier(), 5.0)

    class Failing(handler_class):
        def _discard_unread_body(self):
            raise RuntimeError("late")

    server = make_server(Verifier(), "127.0.0.1", 0)
    server.RequestHandlerClass = Failing
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        with socket.create_connection(("127.0.0.1", server.server_address[1]), timeout=10) as sock:
            sock.sendall(b"GET /nowhere HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            data = b""
            while chunk := sock.recv(65536):
                data += chunk
    finally:
        server.shutdown()
        server.server_close()
        thread.join(10)
    assert data.count(b"HTTP/1.0 ") == 1 and data.startswith(b"HTTP/1.0 404")
    assert [line["event"] for line in _log_lines(capsys.readouterr().err)] == ["rejected"]
