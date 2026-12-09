"""The loopback judge client: URL gate, request shape, reply caps, hard deadline, failure mapping, no DNS."""

from __future__ import annotations

import json
import subprocess
import sys
import textwrap
import time
import types

import pytest

from judge_fake import FakeJudge, closed_port, frame_chunks
from transport_harness import _environment

from ksre_verifier import judge_loopback as jl
from ksre_verifier.judge_loopback import (
    MALFORMED_REPLY, MAX_REPLY_BYTES, TIMEOUT, UNREACHABLE, JudgeClient, JudgeEndpoint, JudgeFailure, JudgeUrlError,
    parse_judge_url,
)

PAYLOAD = {"model": "m", "messages": [{"role": "user", "content": "héllo"}], "temperature": 0}


@pytest.fixture
def fake():
    with FakeJudge() as judge:
        yield judge


def client_for(judge: FakeJudge, timeout_ms: int = 2000) -> JudgeClient:
    return JudgeClient(judge.url, "judge-test-model", timeout_ms)


def failure_of(client: JudgeClient, payload: dict | None = None) -> JudgeFailure:
    with pytest.raises(JudgeFailure) as info:
        client.post_json(PAYLOAD if payload is None else payload)
    return info.value


# -- URL gate --------------------------------------------------------------------------------------------------------

ACCEPTED = [
    ("http://127.0.0.1", "127.0.0.1", "127.0.0.1", 80, "/chat/completions"),
    ("http://127.0.0.1/", "127.0.0.1", "127.0.0.1", 80, "/chat/completions"),
    ("http://127.0.0.1:8080", "127.0.0.1", "127.0.0.1:8080", 8080, "/chat/completions"),
    ("http://127.0.0.1:8080/v1", "127.0.0.1", "127.0.0.1:8080", 8080, "/v1/chat/completions"),
    ("http://127.0.0.1:8080/v1/", "127.0.0.1", "127.0.0.1:8080", 8080, "/v1/chat/completions"),
    ("http://localhost", "127.0.0.1", "localhost", 80, "/chat/completions"),
    ("http://localhost:1/a.b_c~d-e/v1", "127.0.0.1", "localhost:1", 1, "/a.b_c~d-e/v1/chat/completions"),
    ("http://localhost:65535/v1", "127.0.0.1", "localhost:65535", 65535, "/v1/chat/completions"),
    ("http://[::1]", "::1", "[::1]", 80, "/chat/completions"),
    ("http://[::1]:11434/v1", "::1", "[::1]:11434", 11434, "/v1/chat/completions"),
    ("http://[::1]:11434/v1/", "::1", "[::1]:11434", 11434, "/v1/chat/completions"),
    ("http://localhost:8/..a/.b/c.", "127.0.0.1", "localhost:8", 8, "/..a/.b/c./chat/completions"),
]


@pytest.mark.parametrize(("url", "connect_host", "host_header", "port", "path"), ACCEPTED)
def test_accepted_urls(url, connect_host, host_header, port, path):
    assert parse_judge_url(url) == JudgeEndpoint(connect_host, host_header, port, path)


REJECTED = [
    # non-str
    None, 80, b"http://127.0.0.1", ["http://127.0.0.1"], object(),
    # userinfo
    "http://user@127.0.0.1", "http://user:pw@127.0.0.1", "http://127.0.0.1@example.org", "http://127.0.0.1:80@example.org",
    "http://localhost@192.0.2.1", "http://@127.0.0.1",
    # scheme
    "https://127.0.0.1", "HTTP://127.0.0.1", "Http://127.0.0.1", "ftp://127.0.0.1", "file:///etc/hosts", "unix:///run/x.sock",
    "//127.0.0.1", "127.0.0.1", "127.0.0.1:80", "localhost", "", "http:/127.0.0.1", "http:127.0.0.1", "http//127.0.0.1",
    # other hosts
    "http://" + "192.0.2.1", "http://" + "192.0.2.10:80", "http://example.org", "http://127.0.0.1.example.org", "http://localhost.example.org",
    "http://example.org.localhost", "http://my127.0.0.1", "http://127.0.0.1x", "http://xlocalhost", "http://127.0.0.2",
    "http://0.0.0.0", "http://127.1", "http://127.0.1", "http://2130706433", "http://0x7f000001", "http://0177.1",
    "http://0x7f.1", "http://[::]", "http://::1", "http://::1/v1", "http://[::ffff:127.0.0.1]", "http://[0:0:0:0:0:0:0:1]",
    "http://[::1%25lo0]", "http://[::1%lo0]", "http://[::1", "http://::1]", "http://[::]:80", "http://[0:0:0:0:0:0:0:0]",
    "http://LOCALHOST", "http://Localhost", "http://localhost.", "http://127.0.0.1.", "http://[::1].",
    # query and fragment
    "http://127.0.0.1?x=1", "http://127.0.0.1/v1?x=1", "http://127.0.0.1/v1?", "http://127.0.0.1#frag", "http://127.0.0.1/v1#",
    "http://127.0.0.1:80?a", "http://127.0.0.1;params",
    # whitespace and control characters
    " http://127.0.0.1", "http://127.0.0.1 ", "http://127.0.0.1\n", "\nhttp://127.0.0.1", "http://127.0.0.1\r\n", "http://127.0.0.1\t",
    "http://127.0.0.1/v 1", "http://127. 0.0.1", "http://127.0.0.1/v1\r\nHost: example.org", "http://127.0.0.1\x00", "http://127.0.0.1/\x7f",
    "http://127.0.0.1/v1\x0b", "http://127.0.0.1\x85", "http://127.0.0.1 ",
    # non-ASCII
    "http://127.0.0.1:\uff18\uff10", "http://\uff11\uff12\uff17.0.0.1", "http://127.0.0.1/é", "http://127.0.0.1/\u202e", "http://l\u043ecalhost", "http://localhost​",
    "http://127.0.0.1/．．", "http://localhost́",
    # backslash and percent encoding
    "http://127.0.0.1\\", "http:\\\\127.0.0.1", "http://127.0.0.1/v1\\x", "http://127.0.0.1\\@example.org", "http://127.0.0.1/%2e%2e", "http://127.0.0.1/v%31",
    "http://127.0.0.1/%", "http://127.0.0.1/%2F",
    # ports
    "http://127.0.0.1:0", "http://127.0.0.1:65536", "http://127.0.0.1:99999", "http://127.0.0.1:100000", "http://127.0.0.1:",
    "http://127.0.0.1:/v1", "http://127.0.0.1:080", "http://127.0.0.1:00080", "http://127.0.0.1:+80", "http://127.0.0.1:-1", "http://127.0.0.1:8 0",
    "http://127.0.0.1:0x50", "http://127.0.0.1:80:80", "http://127.0.0.1:http", "http://127.0.0.1:1e2", "http://[::1]:", "http://[::1]:0",
    # paths
    "http://127.0.0.1//", "http://127.0.0.1//v1", "http://127.0.0.1/v1//", "http://127.0.0.1/v1//x", "http://127.0.0.1/./v1", "http://127.0.0.1/v1/.",
    "http://127.0.0.1/..", "http://127.0.0.1/v1/..", "http://127.0.0.1/../v1", "http://127.0.0.1/v1/../x", "http://127.0.0.1/v1/./", "http://127.0.0.1/a b",
    "http://127.0.0.1/a;b", "http://127.0.0.1/a:b", "http://127.0.0.1/a,b", "http://127.0.0.1/a@b", "http://127.0.0.1/a*b", "http://127.0.0.1/a'b",
    "http://127.0.0.1/a+b", "http://127.0.0.1/a=b", "http://127.0.0.1/a&b", "http://127.0.0.1/[x]", "http://127.0.0.1/a|b", "http://127.0.0.1/a\"b",
    # length
    "http://127.0.0.1/" + "a" * 2048, "http://127.0.0.1/" + "a/" * 1100,
]


@pytest.mark.parametrize("url", REJECTED, ids=[repr(u)[:60] for u in REJECTED])
def test_rejected_urls(url):
    with pytest.raises(JudgeUrlError) as info:
        parse_judge_url(url)
    message = str(info.value)
    assert message == str(JudgeUrlError()) and "judge url rejected" in message
    if isinstance(url, str) and len(url) > 3:
        assert url not in message and url[7:] not in message
    with pytest.raises(JudgeUrlError):
        JudgeClient(url, "m")  # type: ignore[arg-type]


def test_the_longest_accepted_url_is_2048_characters():
    prefix = "http://127.0.0.1:1/"
    ok = prefix + "a" * (2048 - len(prefix))
    assert len(ok) == 2048 and parse_judge_url(ok).path.endswith("/chat/completions")
    with pytest.raises(JudgeUrlError):
        parse_judge_url(ok + "a")


def test_localhost_is_never_resolved():
    assert parse_judge_url("http://localhost:9/v1").connect_host == "127.0.0.1"


# -- constructor -----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("model", ["a", "judge-small", "family-2.5:7b-instruct", "org/judge@v1+x_y.z", "0" + "a" * 199])
def test_model_accepted(model):
    assert JudgeClient("http://127.0.0.1:1", model).model == model


@pytest.mark.parametrize("model", ["", " a", "a ", "a b", "-a", ".a", ":a", "/a", "a\n", "a" * 201, "é", "a\x00", "a?b", "a#b", "a\\b", "a%20b", None, 5, b"m", ["m"]])
def test_model_rejected(model):
    with pytest.raises(ValueError) as info:
        JudgeClient("http://127.0.0.1:1", model)  # type: ignore[arg-type]
    assert not isinstance(info.value, JudgeUrlError)
    assert isinstance(model, str) is False or model not in str(info.value) or model == ""


@pytest.mark.parametrize("timeout", [50, 51, 2000, 29999, 30000])
def test_timeout_accepted(timeout):
    assert JudgeClient("http://127.0.0.1:1", "m", timeout).timeout_ms == timeout
    assert JudgeClient("http://127.0.0.1:1", "m").timeout_ms == jl.DEFAULT_TIMEOUT_MS == 2000


@pytest.mark.parametrize("timeout", [49, 30001, 0, -1, True, False, 100.0, 50.5, "100", None, float("nan"), [100]])
def test_timeout_rejected(timeout):
    with pytest.raises(ValueError):
        JudgeClient("http://127.0.0.1:1", "m", timeout)  # type: ignore[arg-type]


def test_the_attributes_are_read_only_and_there_is_no_credential_parameter():
    client = JudgeClient("http://127.0.0.1:1", "m", 100)
    with pytest.raises(AttributeError):
        client.model = "x"  # type: ignore[misc]
    with pytest.raises(AttributeError):
        client.timeout_ms = 5  # type: ignore[misc]
    import inspect
    assert list(inspect.signature(JudgeClient.__init__).parameters) == ["self", "url", "model", "timeout_ms"]
    assert list(inspect.signature(JudgeClient.post_json).parameters) == ["self", "payload"]
    assert jl.TIMEOUT_RANGE_MS == (50, 30000) and jl.MAX_REPLY_BYTES == 65536 and jl.MAX_REQUEST_BYTES == 1 << 20


# -- the request and a good reply ------------------------------------------------------------------------------------

def test_happy_path_request_shape_and_parsed_reply(fake):
    fake.reply("all fine")
    reply = client_for(fake).post_json(PAYLOAD)
    assert reply["choices"][0]["message"]["content"] == "all fine"
    assert fake.request_count == 1
    request = fake.requests[0]
    assert request["method"] == "POST" and request["path"] == "/v1/chat/completions"
    names = [name for name, _ in request["headers"]]
    assert sorted(names) == sorted(["Host", "Content-Type", "Accept", "Content-Length", "Connection", "User-Agent"])
    headers = dict(request["headers"])
    assert headers["Host"] == f"127.0.0.1:{fake.port}"
    assert headers["Content-Type"] == "application/json" and headers["Accept"] == "application/json"
    assert headers["Connection"] == "close" and headers["User-Agent"] == "kafka-sre-verifier-mcp"
    assert headers["Content-Length"] == str(len(request["body"]))
    assert request["json"] == PAYLOAD
    assert request["body"] == json.dumps(PAYLOAD, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")
    assert not any(name.lower() in {"authorization", "cookie", "proxy-authorization"} for name in names)


def test_localhost_sends_the_configured_host_header(fake):
    fake.reply("x")
    JudgeClient(f"http://localhost:{fake.port}/v1/", "m").post_json({"a": 1})
    request = fake.requests[0]
    assert dict(request["headers"])["Host"] == f"localhost:{fake.port}" and request["path"] == "/v1/chat/completions"


def test_non_object_json_replies_are_returned_for_the_caller_to_validate(fake):
    for value in ([1, 2], "text", 5, None, {}):
        fake.reply_json(value)
        assert client_for(fake).post_json(PAYLOAD) == value


def test_payload_problems_raise_value_error_before_any_connection(fake):
    client = client_for(fake)
    for bad in ({"x": float("nan")}, {"x": float("inf")}, {"x": object()}, {1: "a", "b": 2}, {"x": "\ud800"}):
        with pytest.raises(ValueError):
            client.post_json(bad)
    with pytest.raises(ValueError):
        client.post_json({"x": "a" * jl.MAX_REQUEST_BYTES})
    deep: list = []
    for _ in range(100000):
        deep = [deep]
    with pytest.raises(ValueError):
        client.post_json({"x": deep})
    assert fake.request_count == 0


# -- redirects and statuses ------------------------------------------------------------------------------------------

@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
def test_a_redirect_is_never_followed(code):
    with FakeJudge() as target, FakeJudge() as origin:
        target.reply("must not be reached")
        origin.status(code, {"Location": f"{target.url}/chat/completions"})
        assert failure_of(client_for(origin)).kind == MALFORMED_REPLY
        assert origin.request_count == 1 and target.request_count == 0


@pytest.mark.parametrize("code", [100, 101, 201, 202, 203, 204, 205, 206, 300, 304, 400, 401, 403, 404, 408, 429, 500, 502, 503, 504])
def test_every_non_200_status_is_malformed(fake, code):
    fake.status(code, body=b"" if code in (101, 204, 304) else json.dumps({"ok": True}).encode())
    failure = failure_of(client_for(fake))
    assert failure.kind == MALFORMED_REPLY


GOOD = {"id": "x", "choices": [{"message": {"content": "hi"}}]}
GOOD_BYTES = json.dumps(GOOD).encode()
CHUNKED = {"Transfer-Encoding": "chunked"}


def test_a_chunked_reply_gives_the_same_value_as_the_content_length_form(fake):
    fake.reply_bytes(GOOD_BYTES)
    expected = client_for(fake).post_json(PAYLOAD)
    for sizes in (None, [1], [5, 5, 5], [1] * len(GOOD_BYTES)):
        fake.chunked_body(GOOD_BYTES, sizes)
        assert client_for(fake).post_json(PAYLOAD) == expected == GOOD
    fake.chunked("hello")
    assert client_for(fake).post_json(PAYLOAD)["choices"][0]["message"]["content"] == "hello"


def test_a_chunked_reply_delivered_one_byte_at_a_time_is_accepted(fake):
    fake.chunked_body(b'{"a": 1}', [3, 2], interval=0.005)
    assert client_for(fake, 5000).post_json(PAYLOAD) == {"a": 1}


def test_chunked_header_matching_and_hex_case(fake):
    for value in ("CHUNKED", "Chunked", " chunked ", "chunked\t"):
        fake.wire(frame_chunks(b"{}"), {"Transfer-Encoding": value})
        assert client_for(fake).post_json(PAYLOAD) == {}, value
    fake.wire(b"A\r\n" + b" " * 8 + b"{}" + b"\r\n0\r\n\r\n", CHUNKED)
    assert client_for(fake).post_json(PAYLOAD) == {}
    fake.wire(b"00000002\r\n{}\r\n0\r\n\r\n", CHUNKED)  # leading zeros within eight digits
    assert client_for(fake).post_json(PAYLOAD) == {}
    fake.wire(frame_chunks(b"{}") + b"extra after the end", CHUNKED)  # ignored: the connection then closes
    assert client_for(fake).post_json(PAYLOAD) == {}


def test_a_chunked_body_of_exactly_the_cap_is_accepted_and_one_more_is_not(fake):
    fake.chunked_body(_json_of_size(MAX_REPLY_BYTES), [1000] * 30)
    assert len(client_for(fake, 5000).post_json(PAYLOAD)["p"]) == MAX_REPLY_BYTES - 8
    fake.chunked_body(_json_of_size(MAX_REPLY_BYTES + 1), [1000] * 30)
    assert failure_of(client_for(fake, 5000)).kind == MALFORMED_REPLY
    fake.chunked_body(_json_of_size(MAX_REPLY_BYTES))  # one big chunk
    assert len(client_for(fake, 5000).post_json(PAYLOAD)["p"]) == MAX_REPLY_BYTES - 8
    fake.chunked_body(_json_of_size(MAX_REPLY_BYTES + 1))
    assert failure_of(client_for(fake, 5000)).kind == MALFORMED_REPLY


def test_an_overshooting_chunk_size_is_rejected_without_reading_it(fake):
    for size_line in (b"10001", b"ffffffff", b"7fffffff"):  # none of the chunk data is ever sent
        fake.wire(size_line + b"\r\n", CHUNKED, hold=True)
        started = time.monotonic()
        assert failure_of(client_for(fake, 5000)).kind == MALFORMED_REPLY  # not TIMEOUT
        assert time.monotonic() - started < 5000 / 1000 + 5.0
    fake.wire(b"ffff\r\n" + b" " * 0xFFFF + b"\r\n2\r\n{}\r\n0\r\n\r\n", CHUNKED)  # the second chunk crosses the cap
    assert failure_of(client_for(fake, 5000)).kind == MALFORMED_REPLY


@pytest.mark.parametrize("wire", [
    b"2;ext=1\r\n{}\r\n0\r\n\r\n",          # chunk extension
    b"2;\r\n{}\r\n0\r\n\r\n",
    b"0;x\r\n\r\n",
    b"g\r\n{}\r\n0\r\n\r\n",                # bad hex
    b"\r\n{}\r\n0\r\n\r\n",                 # empty size
    b" 2\r\n{}\r\n0\r\n\r\n", b"2 \r\n{}\r\n0\r\n\r\n", b"+2\r\n{}\r\n0\r\n\r\n", b"0x2\r\n{}\r\n0\r\n\r\n", b"-2\r\n{}\r\n0\r\n\r\n",
    b"000000002\r\n{}\r\n0\r\n\r\n",         # nine digits
    b"2\n{}\r\n0\r\n\r\n",                    # bare LF
    b"2\r\n{}0\r\n\r\n",                     # missing CRLF after data
    b"2\r\n{}\n0\r\n\r\n", b"2\r\n{}XX0\r\n\r\n",
    b"2\r\n{}\r\n0\r\nX-Trailer: 1\r\n\r\n",   # trailer field
    b"2\r\n{}\r\n0\r\nX-Trailer: 1\r\n",
    b"2\r\n{}\r\n0\r\n",                     # no final CRLF
    b"2\r\n{}\r\n0\r\n\n",
    b"2\r\n{}\r\n0",                          # truncated
    b"2\r\n{}\r\n",
    b"2\r\n{",
    b"5\r\n{}",
    b"", b"2", b"2\r",
    b"2\r\n{}\r\n0\r\n\r\n".replace(b"{}", b"{x"),   # framed fine but not JSON
])
def test_malformed_chunk_framing_is_rejected(fake, wire):
    fake.wire(wire, CHUNKED)
    assert failure_of(client_for(fake, 3000)).kind == MALFORMED_REPLY


def test_a_truncated_chunked_stream_that_stays_open_is_a_timeout_not_a_reply(fake):
    fake.wire(b"2\r\n{}\r\n", CHUNKED, hold=True)
    assert failure_of(client_for(fake, 250)).kind == TIMEOUT


@pytest.mark.parametrize("headers", [
    {"Transfer-Encoding": "gzip"}, {"Transfer-Encoding": "chunked, gzip"}, {"Transfer-Encoding": "gzip, chunked"},
    {"Transfer-Encoding": "identity"}, {"Transfer-Encoding": ""}, {"Transfer-Encoding": "chunked;x=1"}, {"Transfer-Encoding": "xchunked"},
    {"Transfer-Encoding": "chunked", "Content-Length": "12"}, {"Transfer-Encoding": "chunked", "Content-Length": "0"},
    {"Transfer-Encoding": "chunked", "Content-Encoding": "gzip"},
])
def test_other_transfer_encodings_and_te_with_length_are_malformed(fake, headers):
    fake.wire(frame_chunks(b"{}"), headers)
    assert failure_of(client_for(fake)).kind == MALFORMED_REPLY


def test_a_repeated_transfer_encoding_header_is_malformed(fake):
    fake.wire(frame_chunks(b"{}"), {"Transfer-Encoding": "chunked\r\nTransfer-Encoding: chunked"})
    assert failure_of(client_for(fake)).kind == MALFORMED_REPLY
    fake.wire(frame_chunks(b"{}"), {"Transfer-Encoding": "chunked\r\nContent-Length: 2"})
    assert failure_of(client_for(fake)).kind == MALFORMED_REPLY


def test_an_endless_stream_of_tiny_chunks_hits_the_cap(fake):
    for chunk in (b"1\r\n \r\n", b"01\r\n \r\n"):
        fake.chunk_flood(chunk)
        started = time.monotonic()
        assert failure_of(client_for(fake, 5000)).kind == MALFORMED_REPLY  # not TIMEOUT
        assert time.monotonic() - started < 5000 / 1000 + 5.0


def test_the_encoded_stream_is_bounded_even_when_no_body_is_produced(fake):
    # Valid zero-length-progress framing is impossible (a 0 chunk ends the reply), so the bound is on a size line that
    # never completes and on the total wire bytes: both stop the read well before the deadline.
    fake.wire(b"0000000" + b"\r" * 5000, CHUNKED, hold=True)
    started = time.monotonic()
    assert failure_of(client_for(fake, 5000)).kind == MALFORMED_REPLY
    assert time.monotonic() - started < 5000 / 1000 + 5.0
    assert jl.MAX_ENCODED_BODY_BYTES == 2 * MAX_REPLY_BYTES + 1024


def test_a_dripped_chunked_body_past_the_deadline_times_out(fake):
    fake.chunked_body(_json_of_size(2000), [100] * 20, interval=0.05)
    started = time.monotonic()
    assert failure_of(client_for(fake, 300)).kind == TIMEOUT
    assert time.monotonic() - started < 300 / 1000 + 5.0


def test_encoded_replies_fail_closed(fake):
    fake.set("raw", 200, b"{}", {"Content-Encoding": "gzip"}, True)
    assert failure_of(client_for(fake)).kind == MALFORMED_REPLY
    fake.set("raw", 200, b"{}", {"Transfer-Encoding": "gzip"}, False)
    assert failure_of(client_for(fake)).kind == MALFORMED_REPLY
    fake.set("raw", 200, b"{}", {"Content-Length": "3"}, True)  # a duplicate, differing length
    assert failure_of(client_for(fake)).kind == MALFORMED_REPLY
    fake.set("raw", 200, b"{}", {"Content-Encoding": "identity"}, True)
    assert client_for(fake).post_json(PAYLOAD) == {}


# -- size caps -------------------------------------------------------------------------------------------------------

def _json_of_size(size: int) -> bytes:
    body = b'{"p":"' + b"a" * (size - 8) + b'"}'
    assert len(body) == size
    return body


def test_a_body_of_exactly_the_cap_is_accepted_and_one_more_is_not(fake):
    fake.reply_bytes(_json_of_size(MAX_REPLY_BYTES))
    assert len(client_for(fake, 5000).post_json(PAYLOAD)["p"]) == MAX_REPLY_BYTES - 8
    fake.reply_bytes(_json_of_size(MAX_REPLY_BYTES + 1))
    assert failure_of(client_for(fake, 5000)).kind == MALFORMED_REPLY
    fake.reply_bytes(_json_of_size(MAX_REPLY_BYTES), with_length=False)
    assert len(client_for(fake, 5000).post_json(PAYLOAD)["p"]) == MAX_REPLY_BYTES - 8
    fake.reply_bytes(_json_of_size(MAX_REPLY_BYTES + 1), with_length=False)
    assert failure_of(client_for(fake, 5000)).kind == MALFORMED_REPLY


def test_a_huge_declared_length_fails_without_reading_the_body(fake):
    fake.declare_length(10**9)  # nothing is ever sent; reading would run into the deadline
    started = time.monotonic()
    assert failure_of(client_for(fake, 5000)).kind == MALFORMED_REPLY
    assert time.monotonic() - started < 5000 / 1000 + 5.0
    fake.declare_length(MAX_REPLY_BYTES + 1)
    assert failure_of(client_for(fake, 5000)).kind == MALFORMED_REPLY


def test_an_endless_stream_without_length_stops_at_the_cap(fake):
    fake.endless()
    started = time.monotonic()
    assert failure_of(client_for(fake, 5000)).kind == MALFORMED_REPLY  # not TIMEOUT: the cap, not the clock, ended it
    assert time.monotonic() - started < 5000 / 1000 + 5.0


def test_an_oversize_head_is_malformed(fake):
    fake.set("raw", 200, b"{}", {"X-Pad": "a" * 20000}, True)
    assert failure_of(client_for(fake)).kind == MALFORMED_REPLY
    fake.drip_head(0.0, 1_000_000)  # an endless head with no blank line
    assert failure_of(client_for(fake, 3000)).kind == MALFORMED_REPLY


# -- the hard deadline -----------------------------------------------------------------------------------------------

def test_a_hanging_server_times_out_at_the_deadline(fake):
    fake.hang()
    started = time.monotonic()
    assert failure_of(client_for(fake, 300)).kind == TIMEOUT
    assert time.monotonic() - started < 300 / 1000 + 5.0


def test_a_slow_drip_body_times_out_at_the_deadline(fake):
    fake.drip(0.05, 60000)  # every operation completes in time; only the total budget stops it
    started = time.monotonic()
    assert failure_of(client_for(fake, 300)).kind == TIMEOUT
    assert time.monotonic() - started < 300 / 1000 + 5.0


def test_a_slow_drip_head_times_out_at_the_deadline(fake):
    fake.drip_head(0.05, 100000)
    started = time.monotonic()
    assert failure_of(client_for(fake, 300)).kind == TIMEOUT
    assert time.monotonic() - started < 300 / 1000 + 5.0


def test_a_fast_reply_under_the_deadline_succeeds(fake):
    fake.reply("quick")
    assert client_for(fake, 2000).post_json(PAYLOAD)["choices"][0]["message"]["content"] == "quick"


def test_the_deadline_is_total_across_a_drip_that_finishes_just_after_it(fake):
    fake.drip(0.1, 30)  # 3 s of body against a 250 ms budget
    started = time.monotonic()
    assert failure_of(client_for(fake, 250)).kind == TIMEOUT
    assert time.monotonic() - started < 250 / 1000 + 5.0


# -- unreachable -----------------------------------------------------------------------------------------------------

def test_a_closed_port_is_unreachable_and_fast():
    port = closed_port()
    for host in ("127.0.0.1", "localhost"):
        started = time.monotonic()
        assert failure_of(JudgeClient(f"http://{host}:{port}/v1", "m", 1000)).kind == UNREACHABLE
        assert time.monotonic() - started < 1000 / 1000 + 5.0


def test_a_wrong_peer_is_unreachable(monkeypatch, fake):
    class Liar(jl.socket.socket):
        def getpeername(self):
            return ("127.0.0.2", fake.port)

    shim = types.SimpleNamespace(**{n: getattr(jl.socket, n) for n in ("AF_INET", "AF_INET6", "SOCK_STREAM", "SHUT_RDWR")}, socket=Liar)
    monkeypatch.setattr(jl, "socket", shim)
    fake.reply("x")
    assert failure_of(client_for(fake)).kind == UNREACHABLE


# -- malformed replies -----------------------------------------------------------------------------------------------

def test_garbage_bytes_are_malformed(fake):
    fake.garbage()
    assert failure_of(client_for(fake)).kind == MALFORMED_REPLY


def test_an_early_close_is_malformed(fake):
    fake.close_early()
    assert failure_of(client_for(fake)).kind == MALFORMED_REPLY


def test_a_truncated_body_is_malformed(fake):
    fake.close_mid_body()
    assert failure_of(client_for(fake)).kind == MALFORMED_REPLY


@pytest.mark.parametrize("body", [
    b"", b"not json", b"{", b'{"a":1}{"b":2}', b'{"a":1} x', b"NaN", b"Infinity", b"-Infinity", b'{"a":NaN}', b'[Infinity]', b'{"a":-Infinity}',
    b'{"a":1,"a":2}', b'{"a":{"b":1,"b":1}}', b'[{"k":1,"k":1}]', b"\xff\xfe{}", b'{"a":"\xff"}', b'\xef\xbb\xbf{"a":1}', b"{'a':1}",
    b'{"a":1,}', b"[" * 200000 + b"]" * 200000, b'{"a":' * 50000 + b"1" + b"}" * 50000, b"1" * 5000,
])
def test_bad_json_bodies_are_malformed(fake, body):
    fake.reply_bytes(body)
    assert failure_of(client_for(fake, 5000)).kind == MALFORMED_REPLY


def test_a_body_without_length_is_read_to_the_close(fake):
    fake.reply_bytes(b'{"ok": true}', with_length=False)
    assert client_for(fake).post_json(PAYLOAD) == {"ok": True}


# -- socket hygiene --------------------------------------------------------------------------------------------------

class _Tracked:
    """A stand-in for the ``socket`` module that records every socket the client creates."""

    def __init__(self) -> None:
        self.made: list = []
        tracker = self

        class TrackedSocket(jl.socket.socket):
            def __init__(self, *args, **kwargs) -> None:
                super().__init__(*args, **kwargs)
                tracker.made.append(self)

        for name in ("AF_INET", "AF_INET6", "SOCK_STREAM", "SHUT_RDWR"):
            setattr(self, name, getattr(jl.socket, name))
        self.socket = TrackedSocket

    def all_closed(self, wait_s: float = 3.0) -> bool:
        end = time.monotonic() + wait_s
        while time.monotonic() < end:
            if self.made and all(s.fileno() == -1 for s in self.made):
                return True
            time.sleep(0.01)
        return bool(self.made) and all(s.fileno() == -1 for s in self.made)


@pytest.mark.parametrize("scenario", ["success", "timeout", "refused", "malformed", "oversize", "early-close", "bad-status"])
def test_no_client_socket_outlives_the_call(monkeypatch, scenario):
    tracker = _Tracked()
    monkeypatch.setattr(jl, "socket", tracker)
    with FakeJudge() as judge:
        url, timeout = judge.url, 2000
        if scenario == "success":
            judge.reply("ok")
        elif scenario == "timeout":
            judge.hang()
            timeout = 200
        elif scenario == "refused":
            url = f"http://127.0.0.1:{closed_port()}/v1"
        elif scenario == "malformed":
            judge.garbage()
        elif scenario == "oversize":
            judge.endless()
        elif scenario == "early-close":
            judge.close_early()
        else:
            judge.status(500)
        client = JudgeClient(url, "m", timeout)
        if scenario == "success":
            client.post_json(PAYLOAD)
        else:
            failure_of(client)
        assert tracker.all_closed(), scenario
        assert len(tracker.made) == 1


def test_a_payload_error_creates_no_socket(monkeypatch):
    tracker = _Tracked()
    monkeypatch.setattr(jl, "socket", tracker)
    with pytest.raises(ValueError):
        JudgeClient("http://127.0.0.1:1", "m").post_json({"x": float("nan")})
    assert tracker.made == []


def test_the_server_sees_the_client_go_away_after_a_timeout():
    with FakeJudge() as judge:
        judge.hang()
        failure_of(client_for(judge, 200))
        with judge._lock:
            sockets = list(judge._connections)
        assert len(sockets) <= 1
        for conn in sockets:  # the peer closed: a read returns EOF (or reset) at once instead of blocking
            conn.settimeout(2)
            try:
                assert conn.recv(1) == b""
            except OSError:
                pass


# -- messages never carry the URL, model or reply --------------------------------------------------------------------

def test_failure_and_url_error_text_is_static(fake):
    secret = "SECRET-REPLY-TEXT-0xBEEF"
    fake.reply_bytes(secret.encode() + b" not json")
    client = JudgeClient(f"http://127.0.0.1:{fake.port}/v1/secret-path", "secret-model-name", 2000)
    failure = failure_of(client)
    for text in (str(failure), repr(failure), repr(failure.args)):
        for forbidden in (secret, "secret-model-name", "secret-path", str(fake.port), "127.0.0.1"):
            assert forbidden not in text
    assert failure.__cause__ is None
    for kind in (TIMEOUT, UNREACHABLE, MALFORMED_REPLY):
        assert JudgeFailure(kind).kind == kind
    with pytest.raises(JudgeUrlError) as info:
        parse_judge_url("http://secret-host.example.org:81/secret-path")
    assert "secret" not in str(info.value) and "example.org" not in str(info.value) and "81" not in str(info.value)


def test_the_module_does_not_print_log_or_read_files(fake, capsys):
    fake.reply("x")
    client_for(fake).post_json(PAYLOAD)
    failure_of(JudgeClient(f"http://127.0.0.1:{closed_port()}", "m", 500))
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == ""


# -- no DNS and no off-host connection, at runtime -------------------------------------------------------------------

AUDIT = r'''
import json, sys
sys.path.insert(0, sys.argv[1]); sys.path.insert(0, sys.argv[2])
from judge_fake import FakeJudge, closed_port, frame_chunks
from ksre_verifier.judge_loopback import JudgeClient, JudgeFailure
import socket

mode = sys.argv[3]
events = []

def hook(event, args):
    if event.startswith("socket.") and event not in ("socket.__new__", "socket.bind", "socket.listen", "socket.accept"):
        events.append([event, repr(args[1:]) if event == "socket.connect" else None])
        if event == "socket.connect":
            events[-1][1] = list(args[1][:2]) if isinstance(args[1], tuple) else repr(args[1])

fake_ok, fake_hang = FakeJudge(), FakeJudge()
fake_ok.reply("fine"); fake_hang.hang()
dead = closed_port()
hosts = ["127.0.0.1", "localhost"] if mode == "run" else []
sys.addaudithook(hook)
outcomes = []
for host in hosts:
    for label, port, judge_timeout in (("ok", fake_ok.port, 2000), ("refused", dead, 1000), ("timeout", fake_hang.port, 200)):
        try:
            JudgeClient(f"http://{host}:{port}/v1", "m", judge_timeout).post_json({"a": 1})
            outcomes.append([host, label, "ok"])
        except JudgeFailure as failure:
            outcomes.append([host, label, failure.kind])
if mode == "control":
    try:
        socket.getaddrinfo("localhost", 80)
    except OSError:
        pass
    socket.gethostbyname("localhost")
print(json.dumps({"events": events, "outcomes": outcomes}))
fake_ok.close(); fake_hang.close()
'''


def run_audit(mode: str) -> dict:
    from kb_support import ROOT

    result = subprocess.run(
        [sys.executable, "-c", AUDIT, str(ROOT / "src"), str(ROOT / "tests"), mode],
        capture_output=True, text=True, timeout=120, env=_environment(), stdin=subprocess.DEVNULL,
    )
    assert result.returncode == 0, result.stderr[-2000:]
    return json.loads(result.stdout.strip().splitlines()[-1])


def test_the_client_connects_only_to_the_loopback_literal_and_never_resolves_a_name():
    report = run_audit("run")
    assert report["outcomes"] == [
        ["127.0.0.1", "ok", "ok"], ["127.0.0.1", "refused", UNREACHABLE], ["127.0.0.1", "timeout", TIMEOUT],
        ["localhost", "ok", "ok"], ["localhost", "refused", UNREACHABLE], ["localhost", "timeout", TIMEOUT],
    ]
    connects = [e for e in report["events"] if e[0] == "socket.connect"]
    assert len(connects) == 6
    assert {e[1][0] for e in connects} == {"127.0.0.1"}
    others = {e[0] for e in report["events"]} - {"socket.connect"}
    assert not {name for name in others if "getaddrinfo" in name or "gethostbyname" in name or "gethostbyaddr" in name or "getnameinfo" in name}


def test_the_audit_hook_would_see_a_name_lookup():
    report = run_audit("control")
    names = {e[0] for e in report["events"]}
    assert "socket.getaddrinfo" in names and "socket.gethostbyname" in names
