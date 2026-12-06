"""Run one server configuration over BOTH real transports with the same requests and keep everything it printed.

Used by the knowledge-base transport and redaction tests. One configuration costs two process starts, so a
module starts each configuration once (module-scoped fixture) and shares the answers between its tests.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from transport_harness import HttpServer, cli_command, parse_log_lines, run_sdk_client

Request = tuple[str, dict[str, Any]]


def route_for(tool: str) -> str:
    return "/v1/" + tool.replace("_", "-")


@dataclass
class Run:
    flags: list[str]
    requests: list[Request]
    http_status: list[int] = field(default_factory=list)
    http_bodies: list[bytes] = field(default_factory=list)
    http_tools_body: bytes = b""
    http_stderr: str = ""
    http_exit: int | None = None
    stdio_results: list[Any] = field(default_factory=list)
    stdio_tools: list[dict[str, Any]] = field(default_factory=list)
    stdio_stderr: str = ""

    @property
    def http_envs(self) -> list[dict[str, Any]]:
        return [json.loads(body) for body in self.http_bodies]

    @property
    def stdio_envs(self) -> list[dict[str, Any]]:
        return [result.structuredContent for result in self.stdio_results]

    def every_text(self) -> list[str]:
        """Everything that left either process: bodies, structured results, content text and stderr."""
        texts = [body.decode("utf-8") for body in self.http_bodies] + [self.http_tools_body.decode("utf-8")]
        for result in self.stdio_results:
            texts.append(json.dumps(result.structuredContent, sort_keys=True))
            texts += [block.text for block in result.content]
        texts += [json.dumps(tool, sort_keys=True) for tool in self.stdio_tools]
        return texts + [self.http_stderr, self.stdio_stderr]

    def stderr_lines(self) -> list[tuple[str, list[dict[str, Any]]]]:
        return [("http", parse_log_lines(self.http_stderr)), ("stdio", parse_log_lines(self.stdio_stderr))]


def run_config(directory: Path, flags: list[str], requests: list[Request]) -> Run:
    """Start the real CLI on both transports with ``flags``, send ``requests`` to each, stop both cleanly."""
    run = Run(flags=flags, requests=requests)
    server = HttpServer(directory, "http", cli_command("--transport", "http", "--port", "0", *flags))
    try:
        for tool, arguments in requests:
            status, _, body = server.post_json(route_for(tool), arguments)
            run.http_status.append(status)
            run.http_bodies.append(body)
        status, _, run.http_tools_body = server.request("GET", "/v1/tools")
        assert status == 200
    finally:
        run.http_exit = server.stop()
        run.http_stderr = server.stderr

    async def work(session):
        listed = await session.list_tools()
        return listed, [await session.call_tool(tool, arguments) for tool, arguments in requests]

    err_path = directory / "stdio.stderr"
    listed, run.stdio_results = run_sdk_client(cli_command("--transport", "stdio", *flags), err_path, work)
    run.stdio_tools = [
        {"name": t.name, "description": t.description, "inputSchema": t.inputSchema, "outputSchema": t.outputSchema}
        for t in listed.tools
    ]
    run.stdio_stderr = err_path.read_text(encoding="utf-8", errors="replace")
    return run
