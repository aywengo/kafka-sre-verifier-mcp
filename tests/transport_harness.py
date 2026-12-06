"""Reusable harness: start the real CLI (or a launcher) as a subprocess and capture ALL its output."""

from __future__ import annotations

import json
import os
import queue
import socket
import subprocess
import sys
import threading
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parent.parent
LAUNCHER = ROOT / "tests" / "launchers" / "launch.py"
START_TIMEOUT = 90.0  # interpreter + imports + construction on a slow, CPU-limited machine


def _environment() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "SYSTEMROOT", "LANG", "LC_ALL", "TMPDIR", "VIRTUAL_ENV")}
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONPATH"] = os.pathsep.join([str(ROOT / "src"), str(ROOT / "tests")])
    return env


def cli_command(*args: str) -> list[str]:
    return [sys.executable, "-m", "ksre_verifier", *args]


def launcher_command(transport: str, mode: str) -> list[str]:
    return [sys.executable, str(LAUNCHER), transport, mode]


def wait_for(predicate, timeout: float = START_TIMEOUT, interval: float = 0.02) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def parse_log_lines(text: str) -> list[dict[str, Any]]:
    """Every non-empty stderr line must be a JSON object; anything else is a test failure."""
    lines = []
    for raw in text.splitlines():
        if not raw.strip():
            continue
        parsed = json.loads(raw)
        assert isinstance(parsed, dict), raw
        lines.append(parsed)
    return lines


class _Process:
    def __init__(self, command: list[str], directory: Path, name: str, stdin: Any = None, stdout_to_file: bool = True) -> None:
        self.err_path = directory / f"{name}.stderr"
        self.out_path = directory / f"{name}.stdout"
        self._err = open(self.err_path, "wb")
        self._out = open(self.out_path, "wb") if stdout_to_file else None
        self.proc = subprocess.Popen(
            command, stdin=stdin, stdout=self._out if stdout_to_file else subprocess.PIPE, stderr=self._err,
            env=_environment(), cwd=str(directory),
        )

    @property
    def stderr(self) -> str:
        if not self._err.closed:
            self._err.flush()
        return self.err_path.read_text(encoding="utf-8", errors="replace")

    @property
    def stdout_file(self) -> str:
        return self.out_path.read_text(encoding="utf-8", errors="replace") if self._out else ""

    def log_lines(self) -> list[dict[str, Any]]:
        return parse_log_lines(self.stderr)

    def stop(self, sig: int | None = None, timeout: float = 45.0) -> int:
        """Terminate (or send ``sig``), wait, kill on timeout. Returns the exit code."""
        if self.proc.poll() is None:
            try:
                if sig is None:
                    self.proc.terminate()
                else:
                    self.proc.send_signal(sig)
            except ProcessLookupError:
                pass
        try:
            code = self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            code = self.proc.wait(10)
        self.close_files()
        return code

    def close_files(self) -> None:
        for handle in (self._err, self._out):
            if handle is not None and not handle.closed:
                handle.close()


class HttpServer(_Process):
    """The HTTP transport as a subprocess; the real port is read from the ``listening`` log line."""

    def __init__(self, directory: Path, name: str = "http", command: list[str] | None = None) -> None:
        super().__init__(command or cli_command("--transport", "http", "--port", "0"), directory, name)
        self.port = 0
        self.transcript: list[bytes] = []  # every raw response, byte for byte
        self.listening: dict[str, Any] | None = None
        try:
            def ready() -> bool:
                if self.proc.poll() is not None:
                    raise RuntimeError("server exited before listening")
                for line in self.stderr.splitlines():
                    if line.strip().startswith("{") and json.loads(line).get("event") == "listening":
                        self.listening = json.loads(line)
                        return True
                return False

            if not wait_for(ready):
                raise RuntimeError("server did not report listening")
            assert self.listening is not None
            self.port = int(self.listening["port"])
            self.host = str(self.listening["host"])
        except BaseException:
            self.stop()
            raise

    def exchange(self, raw: bytes, timeout: float = 45.0, half_close: bool = False, allow_empty: bool = False) -> tuple[int, dict[str, str], bytes]:
        """Send raw bytes, read until the server closes. Returns (status, lower-cased headers, body).

        A reset after a complete response was received is tolerated (a server that closes with request
        bytes unread causes one on Linux). An empty reply is an assertion failure unless ``allow_empty``
        says the server may simply close the connection; then ``(0, {}, b"")`` is returned.
        """
        family = socket.AF_INET6 if ":" in self.host else socket.AF_INET
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((self.host, self.port))
            try:
                sock.sendall(raw)
            except (BrokenPipeError, ConnectionResetError):
                pass
            if half_close:
                try:
                    sock.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            chunks = []
            try:
                while True:
                    data = sock.recv(65536)
                    if not data:
                        break
                    chunks.append(data)
            except ConnectionResetError:
                pass
        data = b"".join(chunks)
        self.transcript.append(data)
        if not data:
            assert allow_empty, "the server closed the connection without any response"
            return 0, {}, b""
        status, headers, body = parse_response(data)
        declared = headers.get("content-length")
        if declared is not None:
            assert len(body) == int(declared), "the response was cut off before its declared length"
        return status, headers, body

    def request(self, method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None,
                host: str | None = "default", version: str = "HTTP/1.1", content_length: bool = True) -> tuple[int, dict[str, str], bytes]:
        lines = [f"{method} {path} {version}"]
        sent = dict(headers or {})
        if host == "default":
            lines.append(f"Host: 127.0.0.1:{self.port}")
        elif host is not None:
            lines.append(f"Host: {host}")
        if body is not None and content_length and not any(k.lower() == "content-length" for k in sent):
            sent["Content-Length"] = str(len(body))
        lines += [f"{k}: {v}" for k, v in sent.items()]
        raw = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + (body or b"")
        return self.exchange(raw)

    def post_json(self, route: str, payload: Any) -> tuple[int, dict[str, str], bytes]:
        return self.request("POST", route, json.dumps(payload).encode("utf-8"), {"Content-Type": "application/json"})


def parse_response(data: bytes) -> tuple[int, dict[str, str], bytes]:
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split()[1])
    headers = {}
    for line in lines[1:]:
        key, _, value = line.partition(":")
        headers[key.strip().lower()] = value.strip()
    return status, headers, body


# ------------------------------------------------------------------ stdio

class RawStdio(_Process):
    """Raw JSON-RPC driver over a pipe, for hostile frames. stdout is captured byte for byte."""

    def __init__(self, directory: Path, name: str = "stdio", command: list[str] | None = None) -> None:
        super().__init__(command or cli_command("--transport", "stdio"), directory, name, stdin=subprocess.PIPE, stdout_to_file=False)
        self.frames: "queue.Queue[str]" = queue.Queue()
        self.stdout_lines: list[str] = []
        self._next_id = 0
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()

    def _read(self) -> None:
        assert self.proc.stdout is not None
        for raw in self.proc.stdout:
            line = raw.decode("utf-8", errors="replace").rstrip("\n")
            self.stdout_lines.append(line)
            self.frames.put(line)

    def send_raw(self, data: bytes) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def send(self, message: Any) -> None:
        self.send_raw(json.dumps(message).encode("utf-8") + b"\n")

    def next_frame(self, timeout: float = 90.0) -> dict[str, Any]:
        return json.loads(self.frames.get(timeout=timeout))

    def request(self, method: str, params: Any, timeout: float = 90.0) -> dict[str, Any]:
        self._next_id += 1
        request_id = self._next_id
        self.send({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params})
        while True:
            frame = self.next_frame(timeout)
            if frame.get("id") == request_id:
                return frame

    def initialize(self) -> dict[str, Any]:
        reply = self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                            "clientInfo": {"name": "test", "version": "0"}})
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return reply

    def call(self, name: Any, arguments: Any) -> dict[str, Any]:
        return self.request("tools/call", {"name": name, "arguments": arguments})

    def settle(self) -> None:
        """A ping answered after everything sent earlier proves earlier frames were processed."""
        self.request("ping", {})

    def finish(self, timeout: float = 45.0) -> int:
        """Close stdin (EOF) and wait for a clean exit; kill on timeout."""
        try:
            if self.proc.stdin is not None:
                self.proc.stdin.close()
        except Exception:
            pass
        try:
            code = self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            code = self.proc.wait(10)
        self._reader.join(5)
        self.close_files()
        return code

    def stop(self, sig: int | None = None, timeout: float = 45.0) -> int:
        code = super().stop(sig, timeout)
        self._reader.join(5)
        return code


async def _sdk_session(command: list[str], errlog, work):
    params = StdioServerParameters(command=command[0], args=command[1:], env=_environment())
    async with stdio_client(params, errlog=errlog) as (read, write):
        async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=60)) as session:
            await session.initialize()
            return await work(session)


def run_sdk_client(command: list[str], err_path: Path, work) -> Any:
    """Run ``work(session)`` against a server started by the SDK's ``stdio_client``; stderr goes to ``err_path``."""
    with open(err_path, "wb") as errlog:
        # the SDK writes the child's stderr to this file object
        return anyio.run(_sdk_session, command, errlog, work)
