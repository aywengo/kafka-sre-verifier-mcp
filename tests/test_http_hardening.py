"""HTTP transport: Host header against the bound address, whole-request read deadline, drain before close,
and the gate context of a reply to a body that decoded but failed the transport-level limits."""

from __future__ import annotations

import json
import socket
import threading
import time

import pytest

from fixture_support import gate_of_request
from ksre_verifier.core import Verifier, canonical_json, gate_of_call
from ksre_verifier.http_loopback import host_header_allowed, make_server
from transport_harness import HttpServer, RawStdio, parse_response

JSON = {"Content-Type": "application/json"}
CHECK = "/v1/check-action"
PLAN = "/v1/plan-diagnostics"


# --------------------------------------------------------------------------- Host header

@pytest.mark.parametrize("value,bound,port,expected", [
    ("127.0.0.1", "127.0.0.1", 8000, True),
    ("localhost:8000", "127.0.0.1", 8000, True),
    ("LOCALHOST", "127.0.0.1", 8000, True),
    ("[::1]:8000", "127.0.0.1", 8000, True),
    ("[::1]", "::1", 8000, True),
    ("127.0.0.2:8000", "127.0.0.2", 8000, True),  # the address the socket is bound to
    ("127.0.0.2", "127.0.0.2", 8000, True),
    ("127.0.0.2:8000", "127.0.0.1", 8000, False),  # not bound there
    ("127.0.0.1:8001", "127.0.0.1", 8000, False),  # not the bound port
    ("127.0.0.1:0", "127.0.0.1", 8000, False),
    ("127.0.0.1:65536", "127.0.0.1", 65535, False),
    ("127.0.0.1:065535", "127.0.0.1", 65535, False),  # more than five digits
    ("127.0.0.1:+80", "127.0.0.1", 80, False),
    ("127.0.0.1:８０", "127.0.0.1", 80, False),  # non-ASCII digits
    ("127.0.0.1:", "127.0.0.1", 80, False),
    ("[::1", "::1", 80, False),
    ("[::1]x", "::1", 80, False),
    ("[::1]:80:80", "::1", 80, False),
    ("localhost:80:80", "127.0.0.1", 80, False),
    ("example.org", "127.0.0.1", 80, False),
    ("192.0.2.1", "127.0.0.1", 80, False),
    ("0.0.0.0", "127.0.0.1", 80, False),
    ("", "127.0.0.1", 80, False),
])
def test_host_header_allowed(value, bound, port, expected):
    assert host_header_allowed(value, bound, port) is expected


def can_bind(address: str) -> bool:
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.bind((address, 0))
        return True
    except OSError:
        return False


def _serve(server):
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    return thread


def _get_tools(address: str, port: int, host: str) -> int:
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(10)
        sock.connect((address, port))
        sock.sendall(f"GET /v1/tools HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
        data = b""
        while chunk := sock.recv(65536):
            data += chunk
    return parse_response(data)[0]


@pytest.mark.parametrize("address", ["127.0.0.1", "127.0.0.2", "::1"])
def test_a_server_answers_its_own_bound_address_and_port_only(address):
    if not can_bind(address):
        # The platform has no such loopback address: the acceptance logic is still checked in-process.
        assert host_header_allowed(f"[{address}]:9" if ":" in address else f"{address}:9", address, 9)
        assert not host_header_allowed(f"[{address}]:10" if ":" in address else f"{address}:10", address, 9)
        return
    server = make_server(Verifier(), address, 0)
    thread = _serve(server)
    port = server.server_address[1]
    own = f"[{address}]" if ":" in address else address
    try:
        assert _get_tools(address, port, f"{own}:{port}") == 200
        assert _get_tools(address, port, own) == 200
        assert _get_tools(address, port, f"{own}:{port % 65535 + 1}") == 421
        assert _get_tools(address, port, f"{own}:0") == 421
        assert _get_tools(address, port, "example.org") == 421
    finally:
        server.shutdown()
        server.server_close()
        thread.join(10)


# --------------------------------------------------------------------------- whole-request read deadline

def test_a_client_that_trickles_bytes_is_cut_off_at_the_read_deadline():
    """The socket timeout (5 s here) is never reached: a byte every 0.1 s keeps every single read alive.
    The bounds leave a slow machine room: the request would need over a minute to complete at this pace."""
    server = make_server(Verifier(), "127.0.0.1", 0, request_timeout=5.0, read_deadline=1.0)
    thread = _serve(server)
    port = server.server_address[1]
    try:
        slow = socket.create_connection(("127.0.0.1", port), timeout=10)
        request = b"POST /v1/check-action HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n" % port
        started = time.monotonic()
        received = b"-"
        sent = 0
        try:
            while time.monotonic() - started < 12.0:
                slow.sendall(request[sent:sent + 1] if sent < len(request) else b" ")
                sent += 1
                slow.settimeout(0.1)
                try:
                    received = slow.recv(65536)
                    break  # the server closed (b"") or answered
                except socket.timeout:
                    continue
        except (BrokenPipeError, ConnectionResetError):
            received = b""
        elapsed = time.monotonic() - started
        slow.close()
        assert received == b"", "the connection must be closed without any reply"
        assert elapsed < 10.0, "the deadline, not the socket timeout, ended the connection"
        # The server is unaffected and serves the next client.
        assert _get_tools("127.0.0.1", port, f"127.0.0.1:{port}") == 200
    finally:
        server.shutdown()
        server.server_close()
        thread.join(10)


def test_a_request_delivered_in_time_is_unaffected_by_the_read_deadline():
    server = make_server(Verifier(), "127.0.0.1", 0, read_deadline=2.0)
    thread = _serve(server)
    port = server.server_address[1]
    try:
        for _ in range(3):
            assert _get_tools("127.0.0.1", port, f"127.0.0.1:{port}") == 200
        time.sleep(2.5)  # past the deadline; timers of finished requests are cancelled; a later request is not hit by them
        assert _get_tools("127.0.0.1", port, f"127.0.0.1:{port}") == 200
    finally:
        server.shutdown()
        server.server_close()
        thread.join(10)


# --------------------------------------------------------------------------- drain before close

@pytest.mark.parametrize("name,raw", [
    ("long-request-line", b"GET /" + b"a" * 70000 + b" HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n" + b"x" * 200000),
    ("too-many-headers", b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n" + b"X-A: b\r\n" * 200 + b"\r\n" + b"y" * 200000),
    ("garbage", b"GARBAGE\r\n\r\n" + b"z" * 200000),
])
def test_early_error_paths_drain_before_closing_so_the_reply_is_never_reset(name, raw):
    server = make_server(Verifier(), "127.0.0.1", 0)
    thread = _serve(server)
    port = server.server_address[1]
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
            sock.sendall(raw)  # all of it, before reading: the server must consume it before it closes
            sock.settimeout(10)
            data = b""
            while chunk := sock.recv(65536):  # a reset here would raise ConnectionResetError: not tolerated
                data += chunk
        status, headers, body = parse_response(data)
        assert status in (400, 414, 431) and len(body) == int(headers["content-length"])
        assert json.loads(body)["result"]["verdict"] == "block"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(10)


def test_stdlib_request_logging_hooks_print_nothing(capsys):
    from ksre_verifier.http_loopback import make_handler

    handler = make_handler(Verifier(), 1.0)
    for name, args in (("log_message", ("%s", "SECRET-PATH")), ("log_request", (200, 5)), ("log_error", ("%s", "SECRET-PATH"))):
        assert getattr(handler, name)(object.__new__(handler), *args) is None
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == ""


# --------------------------------------------------------------------------- gate of a post-decode transport rejection

NAN_BODY = b'{"api_version":"1","gate_context":"proposal","x":NaN}'
DEEP = {"api_version": "1", "gate_context": "proposal", "x": json.loads("[" * 40 + "]" * 40)}


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    srv = HttpServer(tmp_path_factory.mktemp("gate-http"))
    yield srv
    assert srv.stop() == 0


def _nan_object(payload: dict) -> dict:
    return {**payload, "x": float("nan")}


@pytest.mark.parametrize("name,route,body,args", [
    ("nan-proposal", CHECK, NAN_BODY, _nan_object({"api_version": "1", "gate_context": "proposal"})),
    ("depth-40-proposal", CHECK, json.dumps(DEEP).encode(), DEEP),
    ("nan-plan", PLAN, b'{"api_version":"1","symptom":"ksre:symptom/urp-spike","x":NaN}', _nan_object({"api_version": "1", "symptom": "ksre:symptom/urp-spike"})),
    ("depth-40-plan", PLAN, json.dumps({"api_version": "1", "x": json.loads("[" * 40 + "]" * 40)}).encode(), {"api_version": "1", "x": json.loads("[" * 40 + "]" * 40)}),
    ("nan-tool-execution", CHECK, b'{"api_version":"1","x":NaN}', _nan_object({"api_version": "1"})),
    ("nan-invalid-gate", CHECK, b'{"api_version":"1","gate_context":"banana","x":NaN}', _nan_object({"api_version": "1", "gate_context": "banana"})),
])
def test_a_rejected_decoded_body_carries_the_gate_of_its_request(server, name, route, body, args):
    tool = "plan_diagnostics" if route == PLAN else "check_action"
    status, _, raw = server.request("POST", route, body, JSON)
    assert status == 400
    http_envelope = json.loads(raw)
    in_process = Verifier().evaluate(tool, args)
    assert raw.decode("utf-8") == canonical_json(in_process) == canonical_json(http_envelope)
    assert http_envelope["result"]["gate_context"] == gate_of_call(tool, args) == gate_of_request(tool, args)
    assert http_envelope["result"]["verdict"] == "block"  # a transport-level rejection is block on every gate


def test_the_same_deep_body_over_mcp_gives_the_same_envelope(tmp_path):
    driver = RawStdio(tmp_path)
    try:
        driver.initialize()
        envelope = driver.call("check_action", DEEP)["result"]["structuredContent"]
        assert envelope["result"]["gate_context"] == "proposal"
        assert canonical_json(envelope) == canonical_json(Verifier().evaluate("check_action", DEEP))
        plan = driver.call("plan_diagnostics", {"api_version": "1", "x": json.loads("[" * 40 + "]" * 40)})["result"]["structuredContent"]
        assert plan["result"]["gate_context"] == "proposal"
    finally:
        driver.finish()


def test_before_decoding_the_gate_is_unknowable_and_stays_tool_execution(server):
    """Unparsable and duplicate-key bodies: the reply is built for tool-execution, whatever the caller meant."""
    for body in (b'{"gate_context":"proposal",', b'{"gate_context":"proposal","gate_context":"proposal"}'):
        status, _, raw = server.request("POST", CHECK, body, JSON)
        assert status == 400 and json.loads(raw)["result"]["gate_context"] == "tool-execution"
    status, _, raw = server.request("POST", CHECK, b'{"gate_context":"proposal"}', {"Content-Type": "text/plain"})
    assert status == 415 and json.loads(raw)["result"]["gate_context"] == "tool-execution"
    status, _, raw = server.request("POST", CHECK, b"{}", JSON, host="example.org")
    assert status == 421 and json.loads(raw)["result"]["gate_context"] == "tool-execution"


def test_the_closed_log_vocabulary():
    from ksre_verifier.logging_setup import EVENTS, LOG_KEYS

    assert EVENTS == {"request", "rejected", "listening", "startup-error", "kb-loaded"}  # nothing emits ``stopped``, so it is not a promise
    assert "ontology_commit_verified" in LOG_KEYS
