"""Mapping between MCP tool names and HTTP routes."""

from __future__ import annotations

from .envelope import TOOLS

ROUTE_PREFIX = "/v1/"


def http_route_for(tool_name: str) -> str:
    """``check_action`` -> ``/v1/check-action``. Raises ``KeyError`` for an unknown tool."""
    if tool_name not in TOOLS:
        raise KeyError("unknown tool")
    return ROUTE_PREFIX + tool_name.replace("_", "-")


def tool_for_route(route: str) -> str | None:
    """Reverse mapping; ``None`` when ``route`` is not a known tool route."""
    for tool in TOOLS:
        if route == http_route_for(tool):
            return tool
    return None
