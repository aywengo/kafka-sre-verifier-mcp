"""Contract section 8, HTTP: status codes, headers, strict decoding, no stdlib error pages."""

from __future__ import annotations

import json
import socket
import threading
from datetime import datetime, timezone

import pytest

from fixture_support import base_args
from ksre_verifier.core import Verifier, canonical_json
from ksre_verifier.envelope import validate_envelope
from ksre_verifier.http_loopback import make_server
from transport_harness import HttpServer, parse_response

JSON = {"Content-Type": "application/json"}
ROUTE = "/v1/check-action"


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    srv = HttpServer(tmp_path_factory.mktemp("rules-http"))
    yield srv
    assert srv.stop() == 0


def good() -> bytes:
    return json.dumps(base_args(datetime.now(timezone.utc))).encode()


def check_envelope_response(status, headers, body, expected_status, code=None, tool="check_action"):
    assert status == expected_status
    assert headers["content-type"] == "application/json; charset=utf-8"
    assert headers["cache-control"] == "no-store"
    assert headers["content-length"] == str(len(body))
    assert headers["server"] == "kafka-sre-verifier-mcp"
    assert headers["connection"] == "close"
    envelope = json.loads(body)
    assert validate_envelope(envelope)
    assert body.decode("utf-8") == canonical_json(envelope)
    assert envelope["result"]["verdict"] in ("block", "repair", "pass")
    if code is not None:
        assert [v["rule"] for v in envelope["result"]["violations"]] == ["verifier:rule/" + code]
        assert [v["category"] for v in envelope["result"]["violations"]] == ["ksre:violation-category/missing-precondition"]
        assert envelope["result"]["verdict"] == "block"
    assert envelope["tool"] == tool
    return envelope


def test_success_headers_and_pass(server):
    status, headers, body = server.request("POST", ROUTE, good(), JSON)
    env = check_envelope_response(status, headers, body, 200)
    assert env["result"]["verdict"] == "pass"


@pytest.mark.parametrize("content_type", ["application/json; charset=utf-8", "APPLICATION/JSON", "application/json;charset=UTF-8"])
def test_content_type_variants_accepted(server, content_type):
    status, _, _ = server.request("POST", ROUTE, good(), {"Content-Type": content_type})
    assert status == 200


@pytest.mark.parametrize("host", ["127.0.0.1", "127.0.0.1:{port}", "localhost", "LocalHost:{port}", "[::1]", "[::1]:{port}"])
def test_loopback_host_headers_accepted(server, host):
    status, _, _ = server.request("POST", ROUTE, good(), JSON, host=host.format(port=server.port))
    assert status == 200


def test_plan_diagnostics_route(server):
    status, headers, body = server.post_json("/v1/plan-diagnostics", {"api_version": "1", "symptom": "ksre:symptom/urp-spike"})
    env = check_envelope_response(status, headers, body, 200, tool="plan_diagnostics")
    assert env["result"]["verdict"] == "pass" and env["details"]["plan"] is not None


@pytest.mark.parametrize("name,body", [
    ("unparsable", b"{not json"),
    ("empty", b""),
    ("array", b"[1,2]"),
    ("string", b'"x"'),
    ("number", b"7"),
    ("null", b"null"),
    ("duplicate-keys", b'{"api_version":"1","api_version":"1"}'),
    ("nan", b'{"api_version":"1","x":NaN}'),
    ("infinity", b'{"api_version":"1","x":Infinity}'),
    ("minus-infinity", b'{"x":-Infinity}'),
    ("invalid-utf8", b'{"a":"\xff\xfe"}'),
    ("deep", b"[" * 5000 + b"]" * 5000),
    ("depth-33", b'{"a":' * 33 + b"1" + b"}" * 33),
])
def test_400_malformed_bodies(server, name, body):
    status, headers, raw = server.request("POST", ROUTE, body, JSON)
    check_envelope_response(status, headers, raw, 400, "malformed-payload")


@pytest.mark.parametrize("length", ["abc", "-1", "+5", "1.5", "", "0x10"])
def test_400_bad_content_length(server, length):
    status, headers, raw = server.request("POST", ROUTE, b"{}", {**JSON, "Content-Length": length})
    check_envelope_response(status, headers, raw, 400, "malformed-payload")


def test_400_post_without_content_length(server):
    status, headers, raw = server.request("POST", ROUTE, b"{}", JSON, content_length=False)
    check_envelope_response(status, headers, raw, 400, "malformed-payload")


def test_400_chunked_post_has_no_content_length(server):
    status, headers, raw = server.request("POST", ROUTE, b"2\r\n{}\r\n0\r\n\r\n", {**JSON, "Transfer-Encoding": "chunked"}, content_length=False)
    check_envelope_response(status, headers, raw, 400, "malformed-payload")


def test_404_unknown_route_any_method(server):
    for method, body in (("POST", good()), ("GET", None)):
        status, headers, raw = server.request(method, "/v1/check-everything", body, JSON if body else None)
        check_envelope_response(status, headers, raw, 404, "unknown-tool", tool="unknown")
    for path in ("/", "/v1", "/v1/", "/v1/check-action/", "/v1/tools/x", "/health", "/metrics", "/v1/check_action"):
        status, headers, raw = server.request("GET", path)
        check_envelope_response(status, headers, raw, 404, "unknown-tool", tool="unknown")


def test_405_get_on_tool_routes_and_tools_post(server):
    for route, tool in ((ROUTE, "check_action"), ("/v1/plan-diagnostics", "plan_diagnostics")):
        status, headers, raw = server.request("GET", route)
        check_envelope_response(status, headers, raw, 405, "malformed-payload", tool=tool)
    status, headers, raw = server.request("POST", "/v1/tools", b"{}", JSON)
    check_envelope_response(status, headers, raw, 405, "malformed-payload")


@pytest.mark.parametrize("method", ["PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE", "CONNECT", "PROPFIND", "BREW"])
def test_405_other_methods(server, method):
    status, headers, raw = server.request(method, ROUTE, b"{}" if method in ("PUT", "PATCH", "DELETE") else None, JSON)
    assert status == 405
    assert headers["content-type"] == "application/json; charset=utf-8"
    assert b"<html" not in raw.lower()
    if raw:
        assert validate_envelope(json.loads(raw))


def test_413_by_content_length_before_reading(server):
    # Only the headers and a few bytes are sent; the server must answer without waiting for the declared body.
    head = f"POST {ROUTE} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 262145\r\n\r\n{{}}"
    status, headers, raw = server.exchange(head.encode(), timeout=5)
    check_envelope_response(status, headers, raw, 413, "payload-too-large")


def test_413_with_full_oversize_body(server):
    status, headers, raw = server.request("POST", ROUTE, b'{"a":"' + b"x" * 300000 + b'"}', JSON)
    check_envelope_response(status, headers, raw, 413, "payload-too-large")


def test_body_at_the_limit_is_accepted_by_the_transport(server):
    padding = 262144 - len(b'{"a":""}')
    status, headers, raw = server.request("POST", ROUTE, b'{"a":"' + b"x" * padding + b'"}', JSON)
    assert status == 200  # reaches the core, which rejects the unknown property (FC), not the transport
    assert json.loads(raw)["result"]["verdict"] == "block"


def test_schema_invalid_request_is_a_200_verdict_but_an_undecodable_one_is_a_400(server):
    """Both carry ``verifier:rule/malformed-payload``; only the transport-level rejection is a 400."""
    bad_schema = json.dumps({**json.loads(good()), "unexpected": 1}).encode()
    status, headers, raw = server.request("POST", ROUTE, bad_schema, JSON)
    env = check_envelope_response(status, headers, raw, 200, "malformed-payload")
    assert env["result"]["violations"][0]["subject"] == "/*"
    depth = b'{"a":' * 33 + b"1" + b"}" * 33
    status, headers, raw = server.request("POST", ROUTE, depth, JSON)
    env = check_envelope_response(status, headers, raw, 400, "malformed-payload")
    assert "subject" not in env["result"]["violations"][0]


def test_415_wrong_or_missing_content_type(server):
    for headers in ({"Content-Type": "text/plain"}, {"Content-Type": "application/jsonx"}, {"Content-Type": "application/x-www-form-urlencoded"}, {}):
        status, hdrs, raw = server.request("POST", ROUTE, good(), headers)
        check_envelope_response(status, hdrs, raw, 415, "malformed-payload")


def test_421_missing_or_foreign_host(server):
    wrong_port = 1 if server.port != 1 else 2
    for host in (None, "example.org", "127.0.0.1.example.org", "0.0.0.0", "192.0.2.10", "", "[::1", "localhost:abc", "127.0.0.1:123456", "localhost:80:80",
                 f"127.0.0.1:{wrong_port}", "localhost:0", "localhost:65536", "[::1]:", "localhost:", f"[::1]x:{server.port}", "127.0.0.2"):
        status, headers, raw = server.request("POST", ROUTE, good(), JSON, host=host)
        check_envelope_response(status, headers, raw, 421, "malformed-payload")
    status, headers, raw = server.request("GET", "/v1/tools", host="example.org")
    check_envelope_response(status, headers, raw, 421, "malformed-payload")


def test_421_duplicate_host_headers(server):
    raw_request = f"POST {ROUTE} HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: example.org\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
    status, headers, raw = server.exchange(raw_request.encode())
    check_envelope_response(status, headers, raw, 421, "malformed-payload")


def test_http_1_0_without_host_is_421(server):
    status, headers, raw = server.request("GET", "/v1/tools", host=None, version="HTTP/1.0")
    check_envelope_response(status, headers, raw, 421, "malformed-payload")
    status, headers, raw = server.request("POST", ROUTE, good(), JSON, host=None, version="HTTP/1.0")
    check_envelope_response(status, headers, raw, 421, "malformed-payload")


def test_http_1_0_with_host_is_served(server):
    status, _, raw = server.request("POST", ROUTE, good(), JSON, version="HTTP/1.0")
    assert status == 200 and json.loads(raw)["result"]["verdict"] == "pass"


def test_tools_document(server):
    status, headers, raw = server.request("GET", "/v1/tools")
    assert status == 200
    assert headers["content-type"] == "application/json; charset=utf-8" and headers["cache-control"] == "no-store"
    document = json.loads(raw)
    assert set(document) == {"api_version", "tools", "ontology"} and document["api_version"] == "1"
    assert raw.decode() == canonical_json(document)
    status, _, raw2 = server.request("GET", "/v1/tools?x=1")
    assert status == 200 and raw2 == raw


@pytest.mark.parametrize("raw_request", [
    b"GARBAGE\r\n\r\n",
    b"\r\n\r\n",
    b"GET / HTTP/9.9\r\n\r\n",
    b"GET / HTTP/1.1 extra words\r\n\r\n",
    b"POST / HTTP/0.9\r\n\r\n",
    b"GET /x\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n" + b"X-A: b\r\n" * 200 + b"\r\n",
    b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Long: " + b"a" * 70000 + b"\r\n\r\n",
    b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03",  # a TLS ClientHello
])
def test_malformed_requests_get_no_stdlib_error_page(server, raw_request):
    data_status, headers, raw = server.exchange(raw_request, timeout=10, half_close=True, allow_empty=True)
    if data_status:  # the server may simply close the connection; any answer it does give is a static envelope
        assert headers.get("content-type") == "application/json; charset=utf-8"
        assert b"<html" not in raw.lower() and b"error response" not in raw.lower()
        assert validate_envelope(json.loads(raw))
    # the server must still be alive
    assert server.request("POST", ROUTE, good(), JSON)[0] == 200


def test_pass_through_of_every_response_is_an_envelope(server):
    for raw in server.transcript:
        _, _, body = parse_response(raw) if raw.startswith(b"HTTP/") else (0, {}, b"")
        if body:
            document = json.loads(body)
            assert "tools" in document or validate_envelope(document)


def test_slow_partial_request_times_out_without_hanging_the_server():
    verifier = Verifier()
    srv = make_server(verifier, "127.0.0.1", 0, request_timeout=0.4)
    thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    port = srv.server_address[1]
    try:
        slow = socket.create_connection(("127.0.0.1", port), timeout=10)
        slow.sendall(b"POST /v1/check-action HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{")
        with socket.create_connection(("127.0.0.1", port), timeout=10) as other:  # served while the slow one is pending
            other.sendall(b"GET /v1/tools HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            chunks = []
            while True:
                data = other.recv(65536)
                if not data:
                    break
                chunks.append(data)
            assert parse_response(b"".join(chunks))[0] == 200
        slow.settimeout(10)
        closed = slow.recv(65536)  # b"" once the server drops the connection after its socket timeout
        assert closed == b""
        slow.close()
        with socket.create_connection(("127.0.0.1", port), timeout=10) as after:
            after.sendall(b"GET /v1/tools HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            assert after.recv(16).startswith(b"HTTP/1.0 200")
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(10)
