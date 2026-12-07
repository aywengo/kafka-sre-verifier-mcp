"""Loopback-only HTTP transport on the standard library. Contains no verdict logic.

Nothing taken from a request (request line, method, path, query, header names or values, body) is
ever written to a response body or to a log line: every response is an envelope chosen from static
text, and the stdlib hooks that would print request text are overridden.
"""

from __future__ import annotations

import ipaddress
import json
import re
import signal
import socket
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any, Sequence

from . import __version__
from .core import Verifier, canonical_json, floor_envelope, gate_of_call, tool_for_route
from .decode import MAX_BYTES, OK as LIMITS_OK, check_limits
from .envelope import API_VERSION, TOOL_EVALUATE_RISK, internal_error_envelope, transport_failure_envelope
from .logging_setup import log_call, log_event
from .metrics import CONTENT_TYPE as METRICS_CONTENT_TYPE, Metrics
from .pin import envelope_block, load_pin
from .readiness import NOT_READY_DOCUMENT, Readiness

if TYPE_CHECKING:
    from .audit import Audit

DEFAULT_REQUEST_TIMEOUT = 10.0
#: Total time allowed for a client to deliver the request line, headers and body (the socket timeout only
#: bounds the wait for each single read, so a client sending a byte every few seconds would never hit it).
DEFAULT_READ_DEADLINE = 10.0
SERVER_TOKEN = "kafka-sre-verifier-mcp"
TOOLS_ROUTE = "/v1/tools"
HEALTH_ROUTE, READY_ROUTE, METRICS_ROUTE = "/healthz", "/readyz", "/metrics"
#: GET-only operational routes: a successful GET writes no log line and is not a verification.
OPS_ROUTES = frozenset({HEALTH_ROUTE, READY_ROUTE, METRICS_ROUTE})
MAX_ALLOWED_HOSTS = 8

#: Status by the verifier rule of the first violation. ``malformed-payload`` is deliberately absent: it
#: is also the rule of a schema-invalid request, which is a 200 verdict, so an undecodable body is
#: rejected by ``_post`` itself (400) before evaluation.
_RULE_STATUS = {
    "verifier:rule/payload-too-large": HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
    "verifier:rule/unknown-tool": HTTPStatus.NOT_FOUND,
}
#: Status by ``result.failure_mode``.
_FAILURE_STATUS = {
    "timeout": HTTPStatus.GATEWAY_TIMEOUT,
    "malformed-reply": HTTPStatus.INTERNAL_SERVER_ERROR,
}
_SEND_ERROR_STATUS = {
    HTTPStatus.NOT_IMPLEMENTED: HTTPStatus.METHOD_NOT_ALLOWED,
    HTTPStatus.REQUEST_URI_TOO_LONG: HTTPStatus.REQUEST_URI_TOO_LONG,
    HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE: HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE,
}
DRAIN_LIMIT = 1 << 20
DRAIN_TIMEOUT = 2.0
_LOOPBACK_HOST_NAMES = frozenset({"127.0.0.1", "localhost", "[::1]"})
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_ALLOWED_HOST = re.compile(rf"{_LABEL}(?:\.{_LABEL})*")


class NonLoopbackHostError(ValueError):
    """The requested listen address is not a loopback address. The message is static."""

    def __init__(self) -> None:
        super().__init__("only loopback addresses are allowed")


def resolve_loopback_host(host: object) -> str:
    """The single loopback gate (used by the CLI and by ``make_server``).

    Accepts a literal IP address that is a loopback address, or the literal ``localhost`` (bound as
    ``127.0.0.1``; no DNS lookup is ever made). Anything else raises ``NonLoopbackHostError``.
    """
    if isinstance(host, str):
        if host == "localhost":
            return "127.0.0.1"
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            raise NonLoopbackHostError from None
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            raise NonLoopbackHostError  # whether ``::ffff:127.0.0.1`` counts as loopback differs between Python versions
        if address.is_loopback and "%" not in host:
            return str(address)
    raise NonLoopbackHostError


class BindHostError(ValueError):
    """The listen address of the opt-in bind is not a literal IP address. The message is static."""

    def __init__(self) -> None:
        super().__init__("the listen address must be a literal IP address")


def resolve_bind_host(host: object) -> str:
    """The gate of the opt-in non-loopback bind: ``localhost`` (bound as ``127.0.0.1``) or any literal IP address.

    No DNS name, no zone id and no IPv4-mapped IPv6 address (as in ``resolve_loopback_host``); no lookup is ever made.
    """
    if isinstance(host, str):
        if host == "localhost":
            return "127.0.0.1"
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            raise BindHostError from None
        if "%" not in host and not (isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None):
            return str(address)
    raise BindHostError


def valid_allowed_host(name: object) -> bool:
    """A lower-case DNS name without a port (labels of ``[a-z0-9]`` and inner ``-``, 1 to 63 each, at most 253 in all) whose last label is not all digits."""
    return isinstance(name, str) and len(name) <= 253 and _ALLOWED_HOST.fullmatch(name) is not None and not name.rsplit(".", 1)[-1].isdigit()


def _unspecified(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_unspecified
    except ValueError:
        return False


def host_header_allowed(value: str, bound_host: str, bound_port: int, allowed_hosts: frozenset[str] = frozenset()) -> bool:
    """Whether a ``Host`` header names this server: a loopback name, the bound address or an allowed host, on the bound port.

    The accepted names are ``localhost``, ``127.0.0.1``, ``[::1]``, the literal address the socket is
    bound to (bracketed when IPv6; a wildcard address is no name) and the ``allowed_hosts`` of the opt-in bind. A port,
    when present, must be the bound port (1..65535). Matching is textual: no DNS lookup is ever made.
    """
    text = value.strip().lower()
    if text.startswith("["):
        name, closing, rest = text[1:].partition("]")
        if not closing:
            return False
        name, port = f"[{name}]", rest
        if port and not port.startswith(":"):
            return False
        port = port[1:] if port else None
    else:
        name, colon, port = text.partition(":")
        port = port if colon else None
    allowed = _LOOPBACK_HOST_NAMES | allowed_hosts
    if not _unspecified(bound_host):
        allowed = allowed | {f"[{bound_host.lower()}]" if ":" in bound_host else bound_host.lower()}
    if name not in allowed:
        return False
    if port is None:
        return True
    return port.isascii() and port.isdigit() and len(port) <= 5 and 1 <= int(port) <= 65535 and int(port) == bound_port


class _DuplicateKey(ValueError):
    pass


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise _DuplicateKey
        out[key] = value
    return out


def strict_loads(raw: bytes) -> Any:
    """Strict JSON decoding: UTF-8 and no duplicate keys. Raises ``ValueError`` (or ``RecursionError``).

    ``NaN`` and ``Infinity`` decode to floats on purpose: the decoding limits (``decode.check_limits``)
    reject them for both transports, and by then the body is an object whose gate context is known.
    """
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)


def make_handler(
    verifier: Verifier,
    request_timeout: float,
    read_deadline: float = DEFAULT_READ_DEADLINE,
    *,
    allowed_hosts: frozenset[str] = frozenset(),
    readiness: Readiness | None = None,
    metrics: Metrics | None = None,
    audit: Audit | None = None,
) -> type[BaseHTTPRequestHandler]:
    ready_check = readiness if readiness is not None else Readiness(verifier)
    registry = metrics if metrics is not None else Metrics()

    class Handler(BaseHTTPRequestHandler):
        server_version = SERVER_TOKEN
        sys_version = ""
        protocol_version = "HTTP/1.0"  # one request per connection; the body of a rejected request is never left unread
        timeout = request_timeout
        error_content_type = "application/json; charset=utf-8"
        _written = False  # a response (or an attempt to write one) has been made for this request
        _logged = False  # the closed-key log line of this request has been written

        # ---- whole-request read deadline: a client that trickles bytes is cut off, whatever the socket timeout

        def setup(self) -> None:
            super().setup()
            self._deadline_timer: threading.Timer | None = threading.Timer(read_deadline, self._expire_read)
            self._deadline_timer.daemon = True
            self._deadline_timer.start()

        def _expire_read(self) -> None:
            """The request was not fully read in time: shut the connection down. No reply is written."""
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass

        def _request_read(self) -> None:
            timer, self._deadline_timer = self._deadline_timer, None
            if timer is not None:
                timer.cancel()

        def finish(self) -> None:
            self._request_read()
            super().finish()

        # ---- stdlib hooks that could print request text: all neutralised

        def version_string(self) -> str:
            return SERVER_TOKEN

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return None

        def log_request(self, code: Any = "-", size: Any = "-") -> None:
            return None

        def log_error(self, format: str, *args: Any) -> None:  # noqa: A002
            return None

        def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
            # Called by the stdlib for a malformed request line, bad version, over-long line or headers,
            # and an unsupported method. Static envelope only; the arguments are never used.
            self._request_read()
            self._reject(_SEND_ERROR_STATUS.get(code, HTTPStatus.BAD_REQUEST))
            self._drain(DRAIN_LIMIT)  # request bytes are still unread: closing now would reset the connection

        # ---- responses

        def _log(self, event: str, envelope: dict[str, Any], nbytes: int | None, started: float, verification: bool = False) -> None:
            self._logged = True
            log_call(event, "http", envelope, nbytes, started)
            # A verification call is a ``request`` event or a decoded-body limit rejection; any other ``rejected`` event is a transport rejection.
            if event == "request" or verification:
                registry.record_verification(envelope, time.perf_counter() - started)
            else:
                registry.record_transport_rejection(envelope)
            if audit is not None and (event == "request" or verification):
                audit.emit("http", envelope, getattr(self, "_arguments", None))  # after the log line; never raises

        def _write(self, status: int, document: dict[str, Any]) -> None:
            try:
                body = canonical_json(document).encode("utf-8")
            except Exception:
                self._written = True
                self.close_connection = True
                return
            self._send(status, body, "application/json; charset=utf-8")

        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self._written = True
            try:
                self.request_version = "HTTP/1.0"  # always send a full status line and headers
                self.send_response_only(status, HTTPStatus(status).phrase)
                self.send_header("Server", SERVER_TOKEN)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()
            except Exception:
                pass
            self.close_connection = True

        def _judge_enabled(self, tool: str | None) -> bool:
            """Pre-handler ``evaluate_risk`` reports the configured judge; every other rejection does not."""
            return tool == TOOL_EVALUATE_RISK and getattr(verifier, "_judge", None) is not None

        def _reject(self, status: int, code: str = "malformed-payload", tool: str | None = None, started: float | None = None, nbytes: int | None = None, gate: str | None = None, verification: bool = False) -> None:
            envelope = transport_failure_envelope(code, tool, gate, judge_enabled=self._judge_enabled(tool))
            if tool == TOOL_EVALUATE_RISK:
                # The block floor of ``evaluate_risk`` also covers the answers made here (stdio floors them in the core);
                # ``send_error`` can get here before ``_guard`` has set the arguments.
                arguments = getattr(self, "_arguments", None)
                if arguments is not None:
                    envelope = floor_envelope(envelope, arguments)
            self._write(status, envelope)
            self._log("rejected", envelope, nbytes, started if started is not None else time.perf_counter(), verification)

        def _respond_evaluated(self, envelope: dict[str, Any], started: float, nbytes: int | None) -> None:
            status: int = HTTPStatus.OK
            result = envelope["result"]
            failure_mode = result.get("failure_mode")
            # An ``evaluate_risk`` envelope the handler produced is a 200 verdict: a passed-through result keeps its own
            # rules and failure mode, which are not the status of this call. Only the envelopes made before or outside
            # the handler (``not-evaluated``) take the maps below.
            decided = envelope.get("tool") == TOOL_EVALUATE_RISK and envelope["details"]["judge"]["status"] != "not-evaluated"
            if decided:
                pass
            elif failure_mode in _FAILURE_STATUS:
                status = _FAILURE_STATUS[failure_mode]
            elif result["violations"]:
                status = _RULE_STATUS.get(result["violations"][0].get("rule"), HTTPStatus.OK)
            self._write(status, envelope)
            self._log("request", envelope, nbytes, started)

        # ---- request checks

        def _host_ok(self) -> bool:
            values = self.headers.get_all("Host") or []
            bound = self.server.server_address
            return len(values) == 1 and host_header_allowed(values[0], str(bound[0]), int(bound[1]), allowed_hosts)

        def _route(self) -> str:
            return self.path.split("?", 1)[0].split("#", 1)[0]

        def _has_parsed_request(self) -> bool:
            """Whether the stdlib left a request with a version and parsed headers.

            A request line without an HTTP version is an HTTP/0.9 request: from Python 3.13.11 the stdlib
            then returns without reading headers and leaves ``self.headers`` an empty ``dict``; before, it read them.
            Either way this service answers it with a static 400 (it speaks HTTP/1.0 and 1.1 only).
            """
            return self.request_version != "HTTP/0.9" and callable(getattr(self.headers, "get_all", None))

        def _guard(self, handler: Any) -> None:
            started = time.perf_counter()
            self._body_consumed = False
            # What this request has established so far, for the last-resort answer: the tool once the route
            # resolves to one, the gate once the body has decoded to an object. Defaults: check_action / tool-execution.
            self._tool = "check_action"
            self._gate = "tool-execution"
            self._arguments: Any = None  # the decoded body once there is one (the block floor of ``evaluate_risk`` reads it)
            if self.command != "POST":
                self._request_read()  # nothing more to read: the deadline has done its job
            try:
                if not self._has_parsed_request():
                    self._reject(HTTPStatus.BAD_REQUEST, started=started)
                elif not self._host_ok():
                    self._reject(HTTPStatus.MISDIRECTED_REQUEST, started=started)
                else:
                    handler(started)
            except TimeoutError:
                self.close_connection = True  # a stalled client gets no response; the connection is dropped
                return
            except Exception:
                # Whatever failed: exactly one static 500 envelope if nothing was answered yet, and exactly
                # one log line if none was written, so a 5xx without a log line is impossible.
                try:
                    envelope = internal_error_envelope(self._tool, self._gate, judge_enabled=self._judge_enabled(self._tool))
                    if self._tool == TOOL_EVALUATE_RISK:
                        envelope = floor_envelope(envelope, self._arguments)
                    if not self._written:
                        self._write(HTTPStatus.INTERNAL_SERVER_ERROR, envelope)
                    if not self._logged:
                        self._log("rejected", envelope, None, started)
                except Exception:
                    pass
            try:
                self._discard_unread_body()
            except Exception:
                pass

        def _set_tool(self, tool: str) -> None:
            """Remember the tool the route resolved to; its gate is the one an undecoded request has (as in ``_reject``)."""
            self._tool = tool
            self._gate = gate_of_call(tool, None)

        def _discard_unread_body(self) -> None:
            """Read (a bounded amount of) a body we rejected without reading, so closing does not reset the connection."""
            text = self.headers.get("Content-Length")
            if self._body_consumed or text is None or not text.isascii() or not text.isdigit():
                return
            self._drain(min(int(text[:18]), DRAIN_LIMIT))

        def _drain(self, limit: int) -> None:
            """Read and discard at most ``limit`` bytes within ``DRAIN_TIMEOUT`` seconds in total."""
            try:
                self.connection.shutdown(socket.SHUT_WR)  # the client sees the end of the response at once
                end = time.monotonic() + min(request_timeout, DRAIN_TIMEOUT)
                remaining = limit
                while remaining > 0:
                    left = end - time.monotonic()
                    if left <= 0:
                        return
                    self.connection.settimeout(left)
                    chunk = self.connection.recv(min(remaining, 65536))
                    if not chunk:
                        return
                    remaining -= len(chunk)
            except Exception:
                return

        # ---- methods

        def do_GET(self) -> None:
            self._guard(self._get)

        def do_POST(self) -> None:
            self._guard(self._post)

        def _other_method(self) -> None:
            self._guard(lambda started: self._reject(HTTPStatus.METHOD_NOT_ALLOWED, started=started))

        do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = do_TRACE = do_CONNECT = _other_method

        def _get(self, started: float) -> None:
            route = self._route()
            if route in OPS_ROUTES:
                self._ops(route)
            elif route == TOOLS_ROUTE:
                pin = load_pin()
                document = {
                    "api_version": API_VERSION,
                    "tools": verifier.tools(),
                    "ontology": envelope_block(pin),
                }
                self._write(HTTPStatus.OK, document)
            elif tool_for_route(route) is not None:
                self._set_tool(tool_for_route(route))
                self._reject(HTTPStatus.METHOD_NOT_ALLOWED, tool=tool_for_route(route), started=started)
            else:
                envelope = transport_failure_envelope("unknown-tool")
                self._write(HTTPStatus.NOT_FOUND, envelope)
                self._log("rejected", envelope, None, started)

        def _ops(self, route: str) -> None:
            """``/healthz``, ``/readyz`` and ``/metrics``: static or closed-word bodies, no log line, not a verification."""
            if route == HEALTH_ROUTE:
                self._write(HTTPStatus.OK, {"status": "ok"})
            elif route == READY_ROUTE:
                try:
                    ready, document = ready_check.check()
                except Exception:
                    ready, document = False, NOT_READY_DOCUMENT  # the readiness check never raises; this holds for an injected one too
                self._write(HTTPStatus.OK if ready else HTTPStatus.SERVICE_UNAVAILABLE, document)
            else:
                self._send(HTTPStatus.OK, registry.render().encode("utf-8"), METRICS_CONTENT_TYPE)

        def _post(self, started: float) -> None:
            route = self._route()
            tool = tool_for_route(route)
            if tool is None:
                if route == TOOLS_ROUTE or route in OPS_ROUTES:
                    self._reject(HTTPStatus.METHOD_NOT_ALLOWED, started=started)
                    return
                envelope = verifier.evaluate("unknown", None)
                self._write(HTTPStatus.NOT_FOUND, envelope)
                self._log("request", envelope, None, started)
                return
            self._set_tool(tool)
            content_type = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if content_type != "application/json":
                self._reject(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, tool=tool, started=started)
                return
            length_text = self.headers.get("Content-Length")
            if length_text is None or not length_text.isascii() or not length_text.isdigit() or len(length_text) > 18:
                self._reject(HTTPStatus.BAD_REQUEST, tool=tool, started=started)
                return
            length = int(length_text)
            if length > MAX_BYTES:
                self._reject(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "payload-too-large", tool, started)  # body not read: no size is logged
                return
            raw = self.rfile.read(length)
            self._body_consumed = True
            self._request_read()
            if len(raw) != length:
                self._reject(HTTPStatus.BAD_REQUEST, tool=tool, started=started, nbytes=len(raw))
                return
            try:
                arguments = strict_loads(raw)
            except (ValueError, RecursionError):
                self._reject(HTTPStatus.BAD_REQUEST, tool=tool, started=started, nbytes=length)
                return
            if not isinstance(arguments, dict):
                self._reject(HTTPStatus.BAD_REQUEST, tool=tool, started=started, nbytes=length)
                return
            self._arguments = arguments
            try:
                self._gate = gate_of_call(tool, arguments)  # the core's derivation, computed once, here
            except Exception:
                pass
            limit = check_limits(arguments)  # nesting, numbers, size: a transport-level rejection, as before
            if limit != LIMITS_OK:
                status = HTTPStatus.REQUEST_ENTITY_TOO_LARGE if limit == "payload-too-large" else HTTPStatus.BAD_REQUEST
                # The body decoded to an object, so its gate is knowable: the same derivation as the core's.
                self._reject(status, limit, tool, started, length, gate_of_call(tool, arguments), verification=True)
                return
            self._respond_evaluated(verifier.evaluate(tool, arguments), started, length)

    return Handler


class LoopbackServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], handler: type[BaseHTTPRequestHandler], family: int) -> None:
        self.address_family = family
        super().__init__(address, handler)

    def server_bind(self) -> None:
        # Skip HTTPServer.server_bind: it calls getfqdn, a DNS lookup.
        import socketserver

        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = "localhost", self.server_address[1]

    def handle_error(self, request: Any, client_address: Any) -> None:
        return None  # the stdlib default prints a traceback and the client address


def make_server(
    verifier: Verifier,
    host: str,
    port: int,
    *,
    request_timeout: float = DEFAULT_REQUEST_TIMEOUT,
    read_deadline: float = DEFAULT_READ_DEADLINE,
    allow_non_loopback: bool = False,
    allowed_hosts: Sequence[str] = (),
    readiness: Readiness | None = None,
    metrics: Metrics | None = None,
    audit: Audit | None = None,
) -> LoopbackServer:
    """Bind a loopback-only server. Raises ``NonLoopbackHostError`` for any other address.

    ``allow_non_loopback`` is the opt-in bind: any literal IP address (``BindHostError`` otherwise), and ``allowed_hosts``
    (at most ``MAX_ALLOWED_HOSTS`` lower-case DNS names, ``ValueError`` otherwise) are accepted ``Host`` names besides the
    loopback ones. ``allowed_hosts`` without the opt-in is a ``ValueError``.
    """
    names = frozenset(allowed_hosts)
    if len(tuple(allowed_hosts)) > MAX_ALLOWED_HOSTS or not all(valid_allowed_host(name) for name in names) or (names and not allow_non_loopback):
        raise ValueError("invalid allowed hosts")
    bind_host = resolve_bind_host(host) if allow_non_loopback else resolve_loopback_host(host)
    family = socket.AF_INET6 if ":" in bind_host else socket.AF_INET
    handler = make_handler(verifier, request_timeout, read_deadline, allowed_hosts=names, readiness=readiness, metrics=metrics, audit=audit)
    server = LoopbackServer((bind_host, port), handler, family)
    if not allow_non_loopback:
        try:
            actual = server.server_address[0]
            if not isinstance(actual, str) or not ipaddress.ip_address(actual).is_loopback:
                raise NonLoopbackHostError
        except Exception:
            server.server_close()
            raise NonLoopbackHostError from None
    return server


def serve_http(
    verifier: Verifier,
    host: str,
    port: int,
    *,
    request_timeout: float = DEFAULT_REQUEST_TIMEOUT,
    read_deadline: float = DEFAULT_READ_DEADLINE,
    commit_verified: bool | None = None,
    allow_non_loopback: bool = False,
    allowed_hosts: Sequence[str] = (),
    audit: Audit | None = None,
) -> int:
    """Serve until SIGINT/SIGTERM. Emits one ``listening`` line with the real bound address. Returns 0."""
    server = make_server(verifier, host, port, request_timeout=request_timeout, read_deadline=read_deadline,
                         allow_non_loopback=allow_non_loopback, allowed_hosts=allowed_hosts, audit=audit)

    def _stop(signum: int, frame: Any) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    bound_host, bound_port = server.server_address[0], server.server_address[1]
    pin = load_pin()
    log_event("listening", transport="http", host=bound_host, port=bound_port,
              ontology_version=pin["version"], pin_status=pin["pin_status"], ontology_commit_verified=commit_verified)
    try:
        server.serve_forever(poll_interval=0.1)
    finally:
        server.server_close()
    return 0
