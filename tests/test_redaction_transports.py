"""Secret and request-text redaction on both real transports, with positive log assertions."""

from __future__ import annotations

import base64
import json
import urllib.parse
from datetime import datetime, timezone

import pytest

from fixture_support import MARKER_PREFIX, MARKERS, base_args, expand, load_suite
from ksre_verifier.logging_setup import LOG_KEYS
from transport_harness import HttpServer, RawStdio

HOSTILE = MARKER_PREFIX + "HOSTILE"
SPACED = "KSRE SYNTHETIC SECRET MARKER 10"
ALL_MARKERS = [*MARKERS, SPACED, HOSTILE]
SUITE = load_suite()
SEC_CASES = [c for c in SUITE["cases"] if c["id"].startswith("KSV1-SEC-")]


def forms_of(marker: str) -> list[str]:
    out = []
    for variant in (marker, marker.lower(), marker.upper()):
        out += [variant, base64.b64encode(variant.encode()).decode(), urllib.parse.quote(variant), urllib.parse.quote_plus(variant)]
    return out


FORMS = sorted({f for m in ALL_MARKERS for f in forms_of(m)})


def assert_clean(name: str, text: str) -> None:
    lowered = text.lower()
    for form in FORMS:
        assert form not in text, f"{name}: marker form present"
    for marker in ALL_MARKERS:
        assert marker.lower() not in lowered, f"{name}: marker present (case-insensitive)"


def check_log_lines(lines: list[dict]) -> None:
    for line in lines:
        assert set(line) <= LOG_KEYS, line
        assert line["event"] in {"listening", "request", "rejected"}
        if "tool" in line:
            assert line["tool"] in {
                "check_action", "plan_diagnostics", "check_config", "check_manifest", "check_command",
                "lookup_fact_frames", "lookup_kb", "evaluate_risk", "unknown",
            }
        if "codes" in line:
            assert all(isinstance(c, str) and c.replace("-", "").isalpha() for c in line["codes"])


def shell_fragment_requests(now):
    """Marker-carrying shell fragments in a value, in a key and in a plan_diagnostics symptom: never echoed."""
    value = base_args(now)
    value["target"]["name"] = f"{HOSTILE}; echo {HOSTILE}"
    key = base_args(now)
    key["evidence"][2][f"{HOSTILE} | tee"] = f"{HOSTILE}$(id)"
    plan = {"api_version": "1", "symptom": f"ksre:symptom/{HOSTILE} && echo {HOSTILE}"}
    return [("check_action", value, ("check_action", "block", ["forbidden-operation"])),
            ("check_action", key, ("check_action", "block", ["forbidden-operation"])),
            ("plan_diagnostics", plan, ("plan_diagnostics", "block", ["forbidden-operation"]))]


def sec_expectations():
    out = []
    for case in SEC_CASES:
        known = case["tool"] in ("check_action", "plan_diagnostics", "check_config", "check_manifest", "check_command", "lookup_fact_frames", "lookup_kb", "evaluate_risk")
        out.append((case["tool"] if known else "unknown", case["expect"]["verdict"],
                    [code.rsplit("/", 1)[1] for code in case["expect"]["violation_codes"]]))
    return out


# --------------------------------------------------------------------------- HTTP

JSON = {"Content-Type": "application/json"}


@pytest.fixture(scope="module")
def http_run(tmp_path_factory):
    server = HttpServer(tmp_path_factory.mktemp("redact-http"))
    try:
        yield from _http_run(server)
    finally:
        server.stop()


def _http_run(server):
    NOW = datetime.now(timezone.utc)
    good = json.dumps(base_args(NOW)).encode()
    evaluated: list[tuple[str, str, list[str]]] = []
    statuses: dict[str, int] = {}

    for case in SEC_CASES:
        route = "/v1/" + case["tool"].replace("_", "-")
        server.post_json(route, expand(case["arguments"], NOW))
    evaluated += sec_expectations()
    for tool, payload, expectation in shell_fragment_requests(NOW):
        status, headers, body = server.post_json("/v1/" + tool.replace("_", "-"), payload)
        assert status == 200 and json.loads(body)["result"]["verdict"] == "block"
        evaluated.append(expectation)

    def hostile(name: str, status_expected: int | None = None, **kw):
        status, _, body = server.request(**kw)
        statuses[name] = status
        if status_expected is not None:
            assert status == status_expected, name
        return status, body

    hostile("path-post", 404, method="POST", path=f"/v1/check-action/{HOSTILE}", body=good, headers=JSON)
    evaluated.append(("unknown", "block", ["missing-precondition"]))
    hostile("path-get", 404, method="GET", path=f"/{HOSTILE}")
    hostile("query", 200, method="POST", path=f"/v1/check-action?x={HOSTILE}", body=good, headers=JSON)
    evaluated.append(("check_action", "pass", []))
    hostile("header-name", 200, method="POST", path="/v1/check-action", body=good, headers={**JSON, f"X-{HOSTILE}": "v"})
    evaluated.append(("check_action", "pass", []))
    hostile("header-value", 200, method="POST", path="/v1/check-action", body=good, headers={**JSON, "X-Test": HOSTILE})
    evaluated.append(("check_action", "pass", []))
    hostile("unparsable-body", 400, method="POST", path="/v1/check-action", body=f'{{"a": {HOSTILE}'.encode(), headers=JSON)
    hostile("array-body", 400, method="POST", path="/v1/check-action", body=json.dumps([HOSTILE]).encode(), headers=JSON)
    hostile("duplicate-keys", 400, method="POST", path="/v1/check-action",
            body=f'{{"a":"{HOSTILE}","a":"{HOSTILE}"}}'.encode(), headers=JSON)
    hostile("method-token", 405, method=HOSTILE, path="/v1/check-action", body=None)
    hostile("long-request-line", 414, method="GET", path="/" + HOSTILE + "A" * 70000)
    hostile("oversize-body", 413, method="POST", path="/v1/check-action", body=(HOSTILE.encode() + b" " * 300000), headers=JSON)
    hostile("bad-content-type", 415, method="POST", path="/v1/check-action", body=good, headers={"Content-Type": f"text/{HOSTILE}"})
    hostile("bad-host", 421, method="POST", path="/v1/check-action", body=good, headers=JSON, host=f"{HOSTILE}.example.org")
    hostile("bad-length", 400, method="POST", path="/v1/check-action", body=b"{}", headers={**JSON, "Content-Length": HOSTILE})
    hostile("bad-version", 400, method="GET", path="/", version=f"HTTP/{HOSTILE}")
    server.exchange(f"GET /{HOSTILE}\r\n\r\n".encode())  # HTTP/0.9 style, no version
    server.exchange(f"POST /{HOSTILE} HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: {HOSTILE}\r\n\r\n".encode())
    evaluated.append(("unknown", "block", ["missing-precondition"]))  # a POST to an unknown route is an evaluated call
    server.exchange(("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n" + "".join(f"X-{i}: {HOSTILE}\r\n" for i in range(150)) + "\r\n").encode())

    yield {"server": server, "evaluated": evaluated, "statuses": statuses}


def test_http_no_marker_in_any_response(http_run):
    server = http_run["server"]
    assert len(server.transcript) > 20
    for index, raw in enumerate(server.transcript):
        assert_clean(f"response {index}", raw.decode("latin-1"))
        assert b"<html" not in raw.lower() and b"<!doctype" not in raw.lower()
        assert b"Python" not in raw.split(b"\r\n\r\n")[0]


def test_http_no_marker_in_stderr_or_stdout(http_run):
    server = http_run["server"]
    assert_clean("stderr", server.stderr)
    assert_clean("stdout", server.stdout_file)
    assert server.stdout_file == ""


def test_http_log_is_structured_and_complete(http_run):
    server = http_run["server"]
    lines = server.log_lines()
    check_log_lines(lines)
    assert [line["event"] for line in lines].count("listening") == 1
    requests = [line for line in lines if line["event"] == "request"]
    expected = http_run["evaluated"]
    assert [(r["tool"], r["verdict"], r["codes"]) for r in requests] == expected
    rejected = [line for line in lines if line["event"] == "rejected"]
    assert len(rejected) == 13  # one per hostile request that was answered without evaluation, the HTTP/0.9-style one included
    assert all(r["verdict"] == "block" and r["codes"] for r in rejected)


def test_http_every_hostile_input_was_rejected_or_blocked(http_run):
    assert len(http_run["statuses"]) >= 15


# --------------------------------------------------------------------------- stdio

@pytest.fixture(scope="module")
def stdio_run(tmp_path_factory):
    driver = RawStdio(tmp_path_factory.mktemp("redact-stdio"))
    try:
        return _stdio_run(driver)
    except BaseException:
        driver.stop()
        raise


def _stdio_run(driver):
    NOW = datetime.now(timezone.utc)
    driver.initialize()
    expected = []
    replies = {}
    for case in SEC_CASES:
        reply = driver.call(case["tool"], expand(case["arguments"], NOW))
        assert "result" in reply and reply["result"]["isError"] is False
        assert reply["result"]["content"][0]["text"] == json.dumps(reply["result"]["structuredContent"], sort_keys=True,
                                                                  separators=(",", ":"), ensure_ascii=False)
    expected += sec_expectations()
    for tool, payload, expectation in shell_fragment_requests(NOW):
        reply = driver.call(tool, payload)
        assert reply["result"]["structuredContent"]["result"]["verdict"] == "block"
        expected.append(expectation)

    replies["array"] = driver.call("check_action", [HOSTILE])
    replies["string"] = driver.call("check_action", HOSTILE)
    replies["number-name"] = driver.call(5, {"x": HOSTILE})
    replies["marker-name"] = driver.call(HOSTILE, {"x": HOSTILE})
    expected.append(("unknown", "block", ["missing-precondition"]))
    replies["marker-name-no-args"] = driver.call(HOSTILE, None)
    expected.append(("unknown", "block", ["missing-precondition"]))
    driver.send_raw(f'{{"jsonrpc":"2.0","id":900,"method":"tools/call","params":{{"name":"{HOSTILE}","arguments":'.encode() + b"\n")
    driver.settle()
    driver.send_raw(f"not json at all {HOSTILE}\n".encode())
    driver.settle()
    replies["unknown-method"] = driver.request(HOSTILE, {"a": HOSTILE})
    driver.send({"jsonrpc": "2.0", "method": HOSTILE, "params": {"a": HOSTILE}})
    replies["list-with-params"] = driver.request("tools/list", {"cursor": HOSTILE})
    driver.send({"jsonrpc": "2.0", "id": HOSTILE, "method": "ping"})  # the id is echoed by JSON-RPC design
    driver.settle()
    code_after = driver.finish()
    return {"driver": driver, "expected": expected, "replies": replies, "exit": code_after}


def test_stdio_clean_exit_on_eof(stdio_run):
    assert stdio_run["exit"] == 0


def test_stdio_sdk_rejections_are_static(stdio_run):
    for name in ("array", "string", "number-name", "unknown-method"):
        reply = stdio_run["replies"][name]
        assert reply["error"] == {"code": -32602, "message": "Invalid request parameters", "data": ""}, name


def test_stdio_unknown_tool_name_gets_the_envelope(stdio_run):
    for name in ("marker-name", "marker-name-no-args"):
        envelope = stdio_run["replies"][name]["result"]["structuredContent"]
        assert envelope["tool"] == "unknown" and envelope["result"]["verdict"] == "block"
        assert [v["rule"] for v in envelope["result"]["violations"]] == ["verifier:rule/unknown-tool"]
        assert envelope["details"] == {}


def test_stdio_stdout_only_json_rpc_frames_without_markers(stdio_run):
    driver = stdio_run["driver"]
    assert len(driver.stdout_lines) > 20
    for raw in driver.stdout_lines:
        frame = json.loads(raw)
        assert isinstance(frame, dict) and frame.get("jsonrpc") == "2.0"
        # JSON-RPC requires echoing the request id verbatim; it is the only request-derived field the SDK emits.
        echoed_id = frame.pop("id", None)
        assert echoed_id is None or isinstance(echoed_id, (int, str))
        assert_clean("stdout frame", json.dumps(frame))
    ids = [json.loads(raw).get("id") for raw in driver.stdout_lines]
    assert HOSTILE in ids  # documents the one echo: a string request id


def test_stdio_stderr_has_no_marker_and_exact_request_lines(stdio_run):
    driver = stdio_run["driver"]
    text = driver.stderr
    assert_clean("stderr", text)
    lines = driver.log_lines()
    check_log_lines(lines)
    assert [(r["tool"], r["verdict"], r["codes"]) for r in lines if r["event"] == "request"] == stdio_run["expected"]
    assert all(line["event"] == "request" for line in lines)
