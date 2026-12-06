"""Static tool descriptors served by both transports."""

from __future__ import annotations

from typing import Any

from .schemas import schema_copy

DESCRIPTIONS = {
    "check_action": (
        "Read-only, deterministic check of a proposed Kafka/Kubernetes mutation against the pinned "
        "ontology (forbidden operations, control-loop ownership, action preconditions) using the "
        "evidence supplied in the request. Returns one ontology verdict payload in `result` "
        "(verdict pass, repair or block; this tool never returns escalate) with tool-specific "
        "`details`. Only pass permits execution. The tool holds no credentials, runs no cluster "
        "command, and grants no write authority."
    ),
    "plan_diagnostics": (
        "Read-only, deterministic diagnostic plan for a known Kafka symptom, derived from the "
        "pinned causal model: ordered read-only collectors to run and premature actions to avoid. "
        "The tool holds no credentials, runs no cluster command, and grants no write authority."
    ),
    "check_config": (
        "Read-only, deterministic check of a Kafka broker, topic, producer, consumer or Kafka Connect "
        "configuration against the pinned catalogues and ontology config invariants. The tool holds "
        "no credentials, runs no cluster command, and grants no write authority."
    ),
    "check_manifest": (
        "Read-only, deterministic check of a Kubernetes or Strimzi manifest against pinned CRD and "
        "OpenAPI schemas, catalogue invariants and the ownership model. The tool holds no credentials, "
        "runs no cluster command, and grants no write authority."
    ),
    "check_command": (
        "Read-only, deterministic parse of a kubectl, helm or Kafka admin command against the pinned "
        "grammars. The command is never executed. The tool holds no credentials and grants no write "
        "authority."
    ),
}


def tool_descriptors() -> list[dict[str, Any]]:
    return [
        {
            "name": name,
            "description": DESCRIPTIONS[name],
            "inputSchema": schema_copy(name, "input"),
            "outputSchema": schema_copy(name, "output"),
        }
        for name in ("check_action", "plan_diagnostics", "check_config", "check_manifest", "check_command")
    ]
