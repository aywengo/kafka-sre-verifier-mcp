"""Stdio MCP transport. Contains no verdict logic: every call goes to ``Verifier.evaluate``.

How the SDK (mcp 1.30.x) is used, from reading its source:

* ``Server.call_tool(validate_input=False)`` skips the ``inputSchema`` check; the handler returns a
  ``CallToolResult`` object, which the SDK passes through without output validation.
* Malformed frames, non-object ``arguments``, a non-string tool name and unknown JSON-RPC methods are
  answered by the SDK itself with static JSON-RPC errors (``Invalid request parameters``,
  ``Method not found``); their only request-derived field is the JSON-RPC ``id``. The SDK's own
  loggers would echo request text, so stdlib logging is disabled before the server starts.
"""

from __future__ import annotations

import asyncio
import io
import json
import os
import signal
import sys
import time
from typing import TYPE_CHECKING, Any

import anyio
import anyio.to_thread
import mcp.types as types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from . import __version__
from .core import Verifier, canonical_json
from .logging_setup import log_call

if TYPE_CHECKING:
    from .audit import Audit

SERVER_NAME = "kafka-sre-verifier-mcp"


class _Sink(io.TextIOBase):
    """Replaces ``sys.stdout`` so that a stray ``print`` can never corrupt the MCP stream."""

    def writable(self) -> bool:
        return True

    def write(self, text: str) -> int:
        return len(text)


def _request_bytes(arguments: Any) -> int | None:
    try:
        return len(json.dumps(arguments, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    except Exception:
        return None


def build_server(verifier: Verifier, audit: Audit | None = None) -> Server:
    server: Server = Server(SERVER_NAME, version=__version__)
    tools = [
        types.Tool(
            name=d["name"], description=d["description"], inputSchema=d["inputSchema"], outputSchema=d["outputSchema"]
        )
        for d in verifier.tools()
    ]

    @server.list_tools()
    async def _list_tools() -> list[types.Tool]:
        return tools

    @server.call_tool(validate_input=False)
    async def _call_tool(name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        started = time.perf_counter()
        envelope = await anyio.to_thread.run_sync(verifier.evaluate, name, arguments)
        log_call("request", "stdio", envelope, _request_bytes(arguments), started)
        if audit is not None:
            audit.emit("stdio", envelope, arguments)  # after the log line; never raises
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=canonical_json(envelope))],
            structuredContent=envelope,
            isError=False,
        )

    return server


def _exit_now() -> None:
    # The SDK reads stdin on a worker thread that cannot be cancelled; leave immediately. Every
    # frame is flushed as it is written, so nothing is lost.
    os._exit(0)


def _install_loop_signal_handlers() -> None:
    """Make shutdown independent of which thread the kernel hands a signal to.

    A handler installed with ``signal.signal`` runs only when the main thread next executes Python code.
    A process-directed signal may be taken by another thread (the stdin reader), while the main thread sits in
    the event loop's selector: the handler then never runs. ``loop.add_signal_handler`` also registers a wakeup
    descriptor, so a signal taken by any thread wakes the loop, which then exits. Where the loop cannot do this
    the ``signal.signal`` handlers installed by ``serve_stdio`` stay in force.
    """
    try:
        loop = asyncio.get_running_loop()
        for number in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(number, _exit_now)
    except (NotImplementedError, RuntimeError, ValueError, AttributeError):
        return


async def _serve(verifier: Verifier, stdin: Any, stdout: Any, audit: Audit | None = None) -> None:
    _install_loop_signal_handlers()
    server = build_server(verifier, audit)
    async with stdio_server(stdin=stdin, stdout=stdout) as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


def serve_stdio(verifier: Verifier, audit: Audit | None = None) -> int:
    """Serve MCP over stdin/stdout until EOF or SIGINT/SIGTERM. Returns the process exit code (0)."""
    real_stdout = sys.stdout.buffer
    real_stdin = sys.stdin.buffer
    sys.stdout = _Sink()  # type: ignore[assignment]

    def _terminate(signum: int, frame: Any) -> None:
        _exit_now()  # fallback until the loop's own handlers are installed (see ``_serve``)

    signal.signal(signal.SIGTERM, _terminate)
    signal.signal(signal.SIGINT, _terminate)
    stdin = anyio.wrap_file(io.TextIOWrapper(real_stdin, encoding="utf-8", errors="replace"))
    stdout = anyio.wrap_file(io.TextIOWrapper(real_stdout, encoding="utf-8"))
    anyio.run(_serve, verifier, stdin, stdout, audit)
    return 0
