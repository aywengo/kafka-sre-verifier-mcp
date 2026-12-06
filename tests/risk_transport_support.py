"""Helpers of the real-process ``evaluate_risk`` tests: a server pair (HTTP + stdio) with one configuration."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fixture_support import case_by_id, expand
from ksre_verifier.core import canonical_json
from transport_harness import HttpServer, RawStdio, cli_command

TOOL = "evaluate_risk"
ROUTE = "/v1/evaluate-risk"


def route_for(tool: str) -> str:
    return "/v1/" + tool.replace("_", "-")


def judge_flags(url: str, model: str = "judge-small", timeout_ms: int = 300, *extra: str) -> list[str]:
    return ["--enable-risk-judge", "--judge-url", url, "--judge-model", model, "--judge-timeout-ms", str(timeout_ms), *extra]


class Pair:
    """The real CLI on both transports with the same flags; every call goes to both and is compared byte for byte."""

    def __init__(self, directory: Path, name: str, flags: list[str]) -> None:
        self.http = HttpServer(directory, f"{name}-http", cli_command("--transport", "http", "--port", "0", *flags))
        self.stdio: RawStdio | None = None
        try:
            self.stdio = RawStdio(directory, f"{name}-stdio", cli_command("--transport", "stdio", *flags))
            self.stdio.initialize()
        except BaseException:
            self.http.stop()
            if self.stdio is not None:
                self.stdio.stop()
            raise

    def call_http(self, tool: str, arguments: Any) -> tuple[int, dict[str, Any]]:
        status, _, body = self.http.post_json(route_for(tool), arguments)
        return status, json.loads(body)

    def call_stdio(self, tool: str, arguments: Any) -> dict[str, Any]:
        assert self.stdio is not None
        reply = self.stdio.call(tool, arguments)
        assert reply["result"]["isError"] is False, reply
        structured = reply["result"]["structuredContent"]
        assert reply["result"]["content"][0]["text"] == canonical_json(structured)
        return structured

    def call(self, tool: str, arguments: Any) -> tuple[int, dict[str, Any]]:
        """Send the same arguments over both transports; the two envelopes must be identical canonical JSON."""
        status, over_http = self.call_http(tool, arguments)
        over_stdio = self.call_stdio(tool, arguments)
        assert canonical_json(over_http) == canonical_json(over_stdio)
        return status, over_http

    def tools_over_stdio(self) -> list[dict[str, Any]]:
        assert self.stdio is not None
        return self.stdio.request("tools/list", {})["result"]["tools"]

    def stop(self) -> None:
        codes = [self.http.stop()]
        if self.stdio is not None:
            codes.append(self.stdio.finish())
        assert codes == [0, 0] or codes == [0], codes


def real_result(pair: Pair, case_id: str, **overrides: Any) -> dict[str, Any]:
    """The ``result`` a real deterministic tool of the pair returns for a fixture case (same on both transports)."""
    case = case_by_id(case_id)
    arguments = expand(case["arguments"], datetime.now(timezone.utc))
    arguments.update(overrides)
    status, envelope = pair.call(case["tool"], arguments)
    assert status == 200
    return envelope["result"]
