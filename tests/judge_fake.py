"""A fake loopback OpenAI-compatible judge server for tests (IPv4 only, no assertions, not a test module).

``FakeJudge`` binds ``127.0.0.1`` on an ephemeral port, records every request and answers according to a behaviour
that can be switched between calls. All server threads are daemon threads and ``close()`` never waits for a handler.
"""

from __future__ import annotations

import json
import socket
import socketserver
import threading
from typing import Any

HOST = "127.0.0.1"
MODEL = "judge-test-model"


def closed_port() -> int:
    """A loopback port on which nothing listens (bound, read, closed)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


def completion(content: str) -> dict:
    return {
        "id": "chatcmpl-test", "object": "chat.completion", "model": MODEL,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": content}, "finish_reason": "stop"}],
    }


def frame_chunks(body: bytes, sizes: list[int] | None = None) -> bytes:
    """``body`` as strict chunked framing; ``sizes`` are successive chunk sizes (the rest goes in one last chunk)."""
    wire, position = b"", 0
    for size in sizes or []:
        piece = body[position:position + size]
        position += len(piece)
        if piece:
            wire += f"{len(piece):x}\r\n".encode("ascii") + piece + b"\r\n"
    rest = body[position:]
    if rest:
        wire += f"{len(rest):x}\r\n".encode("ascii") + rest + b"\r\n"
    return wire + b"0\r\n\r\n"


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 16


class FakeJudge:
    def __init__(self, behaviour: tuple | None = None) -> None:
        self._lock = threading.Lock()
        self._requests: list[dict[str, Any]] = []
        self._connections: set[socket.socket] = set()
        self._stop = threading.Event()
        self._behaviour: tuple = behaviour or ("reply", "ok")
        fake = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                fake._handle(self.request)

        self._server = _Server((HOST, 0), Handler)
        self.port: int = self._server.server_address[1]
        self.url = f"http://{HOST}:{self.port}/v1"
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()

    # -- recording -------------------------------------------------------------------------------------------------

    @property
    def requests(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._requests)

    @property
    def request_count(self) -> int:
        with self._lock:
            return len(self._requests)

    # -- behaviours (each returns self) ----------------------------------------------------------------------------

    def set(self, *behaviour: Any) -> "FakeJudge":
        self._behaviour = behaviour
        return self

    def reply(self, content: str) -> "FakeJudge":
        return self.set("raw", 200, json.dumps(completion(content)).encode("utf-8"), {"Content-Type": "application/json"}, True)

    def reply_json(self, value: Any) -> "FakeJudge":
        return self.reply_bytes(json.dumps(value).encode("utf-8"))

    def reply_bytes(self, body: bytes, with_length: bool = True) -> "FakeJudge":
        return self.set("raw", 200, body, {"Content-Type": "application/json"}, with_length)

    def status(self, code: int, headers: dict[str, str] | None = None, body: bytes = b"") -> "FakeJudge":
        return self.set("raw", code, body, dict(headers or {}), True)

    def chunked(self, content: str, sizes: list[int] | None = None, interval: float = 0.0) -> "FakeJudge":
        """A well-formed chunked reply (``sizes`` splits the body; ``interval`` > 0 drips the wire one byte at a time)."""
        return self.chunked_body(json.dumps(completion(content)).encode("utf-8"), sizes, interval)

    def chunked_body(self, body: bytes, sizes: list[int] | None = None, interval: float = 0.0) -> "FakeJudge":
        return self.wire(frame_chunks(body, sizes), {"Transfer-Encoding": "chunked"}, interval)

    def wire(self, data: bytes, headers: dict[str, str] | None = None, interval: float = 0.0, hold: bool = False) -> "FakeJudge":
        """A 200 head with ``headers`` (no Content-Length unless given), then raw ``data`` (dripped bytewise if
        ``interval`` > 0); ``hold`` keeps the connection open afterwards instead of closing it."""
        return self.set("wire", data, dict(headers or {}), interval, hold)

    def chunk_flood(self, chunk: bytes = b"1\r\n \r\n") -> "FakeJudge":
        """Chunked reply that repeats one tiny valid chunk forever."""
        return self.set("flood", chunk)

    def hang(self) -> "FakeJudge":
        return self.set("hang")

    def drip(self, byte_interval_s: float, total_bytes: int) -> "FakeJudge":
        """Valid head declaring ``total_bytes``, then the body one byte per interval."""
        return self.set("drip-body", byte_interval_s, total_bytes)

    def drip_head(self, byte_interval_s: float, total_bytes: int = 1000) -> "FakeJudge":
        """The response head one byte per interval (never finished within a test's deadline)."""
        return self.set("drip-head", byte_interval_s, total_bytes)

    def oversize(self, n_bytes: int, with_length: bool = True) -> "FakeJudge":
        return self.set("oversize", n_bytes, with_length)

    def endless(self) -> "FakeJudge":
        """A 200 reply without a length whose body never ends."""
        return self.set("endless")

    def declare_length(self, declared: int) -> "FakeJudge":
        """A 200 reply declaring ``declared`` bytes and sending none."""
        return self.set("declare", declared)

    def close_early(self) -> "FakeJudge":
        return self.set("close-early")

    def close_mid_body(self) -> "FakeJudge":
        return self.set("close-mid-body")

    def garbage(self) -> "FakeJudge":
        return self.set("garbage")

    # -- lifecycle ---------------------------------------------------------------------------------------------------

    def close(self) -> None:
        self._stop.set()
        with self._lock:
            connections = list(self._connections)
        for conn in connections:
            _drop(conn)
        try:
            self._server.shutdown()
        except Exception:  # noqa: BLE001
            pass
        self._server.server_close()

    def __enter__(self) -> "FakeJudge":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- handler -----------------------------------------------------------------------------------------------------

    def _read_request(self, conn: socket.socket) -> dict[str, Any] | None:
        conn.settimeout(5)
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                return None
            data += chunk
        head, _, rest = data.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        method, path, _version = lines[0].split(" ", 2)
        headers = [(name, value.strip()) for name, _, value in (line.partition(":") for line in lines[1:])]
        length = int(next((v for k, v in headers if k.lower() == "content-length"), "0"))
        while len(rest) < length:
            chunk = conn.recv(4096)
            if not chunk:
                break
            rest += chunk
        body = rest[:length]
        try:
            parsed = json.loads(body.decode("utf-8"))
        except ValueError:
            parsed = None
        return {"method": method, "path": path, "headers": headers, "body": body, "json": parsed}

    def _handle(self, conn: socket.socket) -> None:
        with self._lock:
            self._connections.add(conn)
        try:
            request = self._read_request(conn)
            if request is None:
                return
            with self._lock:
                self._requests.append(request)
            self._respond(conn, self._behaviour)
        except (OSError, ValueError, IndexError):
            pass
        finally:
            _drop(conn)
            with self._lock:
                self._connections.discard(conn)

    def _respond(self, conn: socket.socket, behaviour: tuple) -> None:
        kind = behaviour[0]
        if kind == "raw":
            _, code, body, headers, with_length = behaviour
            head = f"HTTP/1.1 {code} Test\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items())
            if with_length:
                head += f"Content-Length: {len(body)}\r\n"
            conn.sendall((head + "Connection: close\r\n\r\n").encode("latin-1") + body)
        elif kind == "wire":
            _, data, headers, interval, hold = behaviour
            head = "HTTP/1.1 200 OK\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "Connection: close\r\n\r\n"
            conn.sendall(head.encode("latin-1"))
            if interval > 0:
                for byte in data:
                    if self._stop.wait(interval):
                        return
                    conn.sendall(bytes([byte]))
            else:
                conn.sendall(data)
            if hold:
                self._stop.wait()
        elif kind == "flood":
            conn.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
            block = behaviour[1] * 1000
            while not self._stop.is_set():
                conn.sendall(block)
        elif kind == "hang":
            self._stop.wait()
        elif kind == "drip-body":
            _, interval, total = behaviour
            conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n".encode("ascii"))
            for _ in range(total):
                if self._stop.wait(interval):
                    return
                conn.sendall(b" ")
        elif kind == "drip-head":
            _, interval, total = behaviour
            for byte in (b"HTTP/1.1 200 OK\r\nX-Pad: " + b"a" * total):
                if self._stop.wait(interval):
                    return
                conn.sendall(bytes([byte]))
        elif kind == "oversize":
            _, n_bytes, with_length = behaviour
            head = "HTTP/1.1 200 OK\r\n" + (f"Content-Length: {n_bytes}\r\n" if with_length else "") + "Connection: close\r\n\r\n"
            conn.sendall(head.encode("ascii") + b" " * n_bytes)
        elif kind == "endless":
            conn.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
            block = b" " * 8192
            while not self._stop.is_set():
                conn.sendall(block)
        elif kind == "declare":
            conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {behaviour[1]}\r\nConnection: close\r\n\r\n".encode("ascii"))
            self._stop.wait()
        elif kind == "close-early":
            return
        elif kind == "close-mid-body":
            conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 500\r\nConnection: close\r\n\r\n{"id": "x", ')
        elif kind == "garbage":
            conn.sendall(b"\x00\x01 this is not http \xff\xfe\r\n\r\n")


def _drop(conn: socket.socket) -> None:
    try:
        conn.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    try:
        conn.close()
    except OSError:
        pass
