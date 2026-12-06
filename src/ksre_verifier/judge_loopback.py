"""The only outbound network client of the service: one POST to a judge on this machine.

Guarantees:

* The endpoint is ``http://`` plus exactly ``127.0.0.1``, ``localhost`` or ``[::1]`` (see ``parse_judge_url``);
  ``localhost`` is dialled as the literal ``127.0.0.1``. Anything else is rejected before a socket exists.
* No DNS lookup is ever made, no proxy is consulted (no environment variable is read), no TLS.
* After connecting, the peer address must equal the literal that was dialled.
* The request has a fixed header set. There is no credential parameter and no ``Authorization`` or ``Cookie`` header.
* Only a ``200`` status is a reply. A redirect is never followed and its ``Location`` is never read.
* The reply body is capped at ``MAX_REPLY_BYTES`` (the head at 16 KiB) and parsed by a strict JSON parser.
  ``Transfer-Encoding: chunked`` (alone, strictly framed, no extensions or trailers, never together with a
  ``Content-Length``) is decoded under the same cap and a bound on the encoded stream; any other encoding fails closed.
* ``timeout_ms`` is a total wall-clock budget. The exchange runs in a daemon thread and the caller returns by the
  deadline whatever the peer does; the socket is shut down and closed on every path.
* Failures are ``JudgeFailure`` with a static message; no URL, model or reply text appears in any exception.
"""

from __future__ import annotations

import json
import re
import socket
import threading
import time
from dataclasses import dataclass

DEFAULT_TIMEOUT_MS = 2000
TIMEOUT_RANGE_MS = (50, 30000)
MAX_REPLY_BYTES = 65536
MAX_REQUEST_BYTES = 1 << 20
MAX_HEAD_BYTES = 16384
MAX_ENCODED_BODY_BYTES = 2 * MAX_REPLY_BYTES + 1024  # bound on the chunked wire bytes after the head
MAX_URL_LENGTH = 2048
TIMEOUT, UNREACHABLE, MALFORMED_REPLY = "timeout", "unreachable", "malformed-reply"
KINDS = (TIMEOUT, UNREACHABLE, MALFORMED_REPLY)
USER_AGENT = "kafka-sre-verifier-mcp"
COMPLETIONS_SEGMENT = "/chat/completions"

_URL = re.compile(r"http://(127\.0\.0\.1|localhost|\[::1\])(?::([1-9][0-9]{0,4}))?((?:/[A-Za-z0-9._~-]+)*/?)")
_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}")
_STATUS_LINE = re.compile(rb"HTTP/1\.[01] ([0-9]{3})(?: [^\r\n]*)?")
_HEADER_LINE = re.compile(rb"([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*([^\r\n]*?)[ \t]*")
_LENGTH = re.compile(rb"[0-9]{1,10}")
_CHUNK_SIZE = re.compile(rb"[0-9A-Fa-f]{1,8}")
_LITERALS = {"127.0.0.1": "127.0.0.1", "localhost": "127.0.0.1", "[::1]": "::1"}


class JudgeUrlError(ValueError):
    """The judge URL is not an accepted loopback URL. The message is static."""

    def __init__(self) -> None:
        super().__init__("judge url rejected: only a plain http loopback url is accepted")


_FAILURE_MESSAGES = {
    TIMEOUT: "judge call failed: deadline exceeded",
    UNREACHABLE: "judge call failed: judge unreachable",
    MALFORMED_REPLY: "judge call failed: reply is not a clean 200 json reply",
}


class JudgeFailure(Exception):
    """The judge call failed. ``kind`` is one of ``TIMEOUT``, ``UNREACHABLE``, ``MALFORMED_REPLY``."""

    def __init__(self, kind: str) -> None:
        if kind not in KINDS:
            kind = MALFORMED_REPLY
        super().__init__(_FAILURE_MESSAGES[kind])
        self.kind = kind


@dataclass(frozen=True)
class JudgeEndpoint:
    connect_host: str
    host_header: str
    port: int
    path: str


def parse_judge_url(url: object) -> JudgeEndpoint:
    """Validate the OpenAI-compatible base URL and derive the connection target and request target."""
    if not isinstance(url, str) or len(url) > MAX_URL_LENGTH:
        raise JudgeUrlError
    match = _URL.fullmatch(url)
    if match is None:
        raise JudgeUrlError
    host, port_text, path = match.groups()
    port = 80 if port_text is None else int(port_text)
    if not 1 <= port <= 65535:
        raise JudgeUrlError
    base = path[:-1] if path.endswith("/") else path
    if any(segment in (".", "..") for segment in base.split("/")):
        raise JudgeUrlError
    header = host if port_text is None else f"{host}:{port_text}"
    return JudgeEndpoint(connect_host=_LITERALS[host], host_header=header, port=port, path=base + COMPLETIONS_SEGMENT)


class _Fail(Exception):
    def __init__(self, kind: str) -> None:
        super().__init__(kind)
        self.kind = kind


def _abort(sock: socket.socket) -> None:
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


def _strict_constant(_name: str) -> object:
    raise ValueError


def _strict_object(pairs: list[tuple[str, object]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _parse_body(body: bytes) -> object:
    try:
        return json.loads(body.decode("utf-8"), parse_constant=_strict_constant, object_pairs_hook=_strict_object)
    except (ValueError, RecursionError):
        raise _Fail(MALFORMED_REPLY) from None


class _Exchange:
    """One request/response on a socket, every operation bounded by the remaining budget."""

    def __init__(self, sock: socket.socket, deadline: float) -> None:
        self.sock = sock
        self.deadline = deadline
        self.received = False

    def _arm(self) -> None:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise _Fail(TIMEOUT)
        self.sock.settimeout(remaining)

    def _recv(self) -> bytes:
        self._arm()
        try:
            data = self.sock.recv(4096)
        except TimeoutError:
            raise _Fail(TIMEOUT) from None
        except OSError:
            raise _Fail(MALFORMED_REPLY if self.received else UNREACHABLE) from None
        if data:
            self.received = True
        return data

    def connect(self, endpoint: JudgeEndpoint) -> None:
        self._arm()
        try:
            if ":" in endpoint.connect_host:
                self.sock.connect((endpoint.connect_host, endpoint.port, 0, 0))
            else:
                self.sock.connect((endpoint.connect_host, endpoint.port))
            peer = self.sock.getpeername()
        except TimeoutError:
            raise _Fail(TIMEOUT) from None
        except OSError:
            raise _Fail(UNREACHABLE) from None
        if not (isinstance(peer, tuple) and len(peer) >= 2 and peer[0] == endpoint.connect_host and peer[1] == endpoint.port):
            raise _Fail(UNREACHABLE)

    def send(self, data: bytes) -> None:
        self._arm()
        try:
            self.sock.sendall(data)
        except TimeoutError:
            raise _Fail(TIMEOUT) from None
        except OSError:
            raise _Fail(UNREACHABLE) from None

    def read_head(self) -> tuple[int, dict[bytes, bytes], bytes]:
        buffer = b""
        while True:
            end = buffer.find(b"\r\n\r\n")
            if end >= 0:
                break
            if len(buffer) > MAX_HEAD_BYTES:
                raise _Fail(MALFORMED_REPLY)
            data = self._recv()
            if not data:
                raise _Fail(MALFORMED_REPLY)
            buffer += data
        if end > MAX_HEAD_BYTES:
            raise _Fail(MALFORMED_REPLY)
        lines = buffer[:end].split(b"\r\n")
        status = _STATUS_LINE.fullmatch(lines[0])
        if status is None:
            raise _Fail(MALFORMED_REPLY)
        headers: dict[bytes, bytes] = {}
        for line in lines[1:]:
            parsed = _HEADER_LINE.fullmatch(line)
            if parsed is None:
                raise _Fail(MALFORMED_REPLY)
            name, value = parsed.group(1).lower(), parsed.group(2)
            if name == b"transfer-encoding" and name in headers:
                raise _Fail(MALFORMED_REPLY)
            if name in headers and name == b"content-length" and headers[name] != value:
                raise _Fail(MALFORMED_REPLY)
            headers.setdefault(name, value)
        return int(status.group(1)), headers, buffer[end + 4:]

    def read_chunked(self, initial: bytes) -> bytes:
        """Strict chunked decoding: 1-8 hex digits, no extensions, no trailers; caps on decoded and encoded size."""
        buffer = bytearray(initial)
        encoded = len(initial)

        def need(count: int) -> None:
            nonlocal encoded
            while len(buffer) < count:
                data = self._recv()
                encoded += len(data)
                if not data or encoded > MAX_ENCODED_BODY_BYTES:
                    raise _Fail(MALFORMED_REPLY)
                buffer.extend(data)

        body = bytearray()
        while True:
            while True:
                end = buffer.find(b"\r\n", 0, 10)
                if end >= 0:
                    break
                if len(buffer) >= 10:
                    raise _Fail(MALFORMED_REPLY)  # a size line is at most 8 digits plus CRLF
                need(len(buffer) + 1)
            line = bytes(buffer[:end])
            if _CHUNK_SIZE.fullmatch(line) is None:
                raise _Fail(MALFORMED_REPLY)
            size = int(line, 16)
            del buffer[:end + 2]
            if size == 0:
                need(2)
                if buffer[:2] != b"\r\n":
                    raise _Fail(MALFORMED_REPLY)  # a trailer field, or anything but the final CRLF
                return bytes(body)
            if len(body) + size > MAX_REPLY_BYTES:
                raise _Fail(MALFORMED_REPLY)
            need(size + 2)
            if buffer[size:size + 2] != b"\r\n":
                raise _Fail(MALFORMED_REPLY)
            body.extend(buffer[:size])
            del buffer[:size + 2]

    def read_body(self, headers: dict[bytes, bytes], initial: bytes) -> bytes:
        if b"transfer-encoding" in headers:
            if headers[b"transfer-encoding"].lower() != b"chunked" or b"content-length" in headers or b"content-encoding" in headers:
                raise _Fail(MALFORMED_REPLY)
            return self.read_chunked(initial)
        if headers.get(b"content-encoding", b"identity").lower() != b"identity":
            raise _Fail(MALFORMED_REPLY)
        declared: int | None = None
        if b"content-length" in headers:
            if _LENGTH.fullmatch(headers[b"content-length"]) is None:
                raise _Fail(MALFORMED_REPLY)
            declared = int(headers[b"content-length"])
            if declared > MAX_REPLY_BYTES:
                raise _Fail(MALFORMED_REPLY)
        body = initial
        limit = MAX_REPLY_BYTES + 1 if declared is None else declared
        while len(body) < limit:
            data = self._recv()
            if not data:
                break
            body += data
        if declared is None:
            if len(body) > MAX_REPLY_BYTES:
                raise _Fail(MALFORMED_REPLY)
            return body
        if len(body) < declared:
            raise _Fail(MALFORMED_REPLY)
        return body[:declared]


def _run(sock: socket.socket, endpoint: JudgeEndpoint, request: bytes, deadline: float, box: list, done: threading.Event) -> None:
    try:
        exchange = _Exchange(sock, deadline)
        exchange.connect(endpoint)
        exchange.send(request)
        status, headers, initial = exchange.read_head()
        if status != 200:
            raise _Fail(MALFORMED_REPLY)
        box.append(("ok", _parse_body(exchange.read_body(headers, initial))))
    except _Fail as failure:
        box.append(("fail", failure.kind))
    except BaseException:  # noqa: BLE001 - nothing the peer does may escape as anything but a failure
        box.append(("fail", MALFORMED_REPLY))
    finally:
        _abort(sock)
        done.set()


class JudgeClient:
    """POSTs a JSON payload to ``<base>/chat/completions`` on this machine and returns the parsed JSON reply."""

    def __init__(self, url: str, model: str, timeout_ms: int = DEFAULT_TIMEOUT_MS) -> None:
        self._endpoint = parse_judge_url(url)
        if not isinstance(model, str) or _MODEL.fullmatch(model) is None:
            raise ValueError("judge model name rejected")
        if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int) or not TIMEOUT_RANGE_MS[0] <= timeout_ms <= TIMEOUT_RANGE_MS[1]:
            raise ValueError("judge timeout rejected")
        self._model = model
        self._timeout_ms = timeout_ms

    @property
    def model(self) -> str:
        return self._model

    @property
    def timeout_ms(self) -> int:
        return self._timeout_ms

    def post_json(self, payload: dict) -> object:
        try:
            body = json.dumps(payload, separators=(",", ":"), sort_keys=True, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, RecursionError):
            raise ValueError("judge payload cannot be serialised") from None
        if len(body) > MAX_REQUEST_BYTES:
            raise ValueError("judge payload too large")
        endpoint = self._endpoint
        head = (
            f"POST {endpoint.path} HTTP/1.1\r\n"
            f"Host: {endpoint.host_header}\r\n"
            "Content-Type: application/json\r\n"
            "Accept: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n"
            f"User-Agent: {USER_AGENT}\r\n"
            "\r\n"
        ).encode("ascii")
        deadline = time.monotonic() + self._timeout_ms / 1000
        family = socket.AF_INET6 if ":" in endpoint.connect_host else socket.AF_INET
        try:
            sock = socket.socket(family, socket.SOCK_STREAM)
        except OSError:
            raise JudgeFailure(UNREACHABLE) from None
        box: list = []
        done = threading.Event()
        try:
            worker = threading.Thread(target=_run, args=(sock, endpoint, head + body, deadline, box, done), daemon=True)
            worker.start()
        except BaseException:
            _abort(sock)
            raise JudgeFailure(UNREACHABLE) from None
        if not done.wait(max(0.0, deadline - time.monotonic())):
            _abort(sock)  # unblocks the worker; its result, if any, is discarded
            raise JudgeFailure(TIMEOUT)
        if not box:
            raise JudgeFailure(MALFORMED_REPLY)
        tag, value = box[0]
        if tag == "ok":
            return value
        raise JudgeFailure(value)
