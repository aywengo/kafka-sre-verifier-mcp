"""Helpers of the audit-record tests: requests for every tool, secret classes assembled at run time, stream splitting.

Every credential shape is built from fragments, so no credential-shaped literal is committed.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from datetime import datetime, timezone
from typing import Any

from fixture_support import case_by_id, expand
from risk_support import det_result, request
from ksre_verifier.envelope import TOOLS
from ksre_verifier.schemas import audit_validator

FIRST_CASE = {
    "check_action": "KSV1-CA-001", "plan_diagnostics": "KSV1-PD-001", "check_config": "KSV1-CC-001", "check_manifest": "KSV1-MF-001",
    "check_command": "KSV1-CM-001", "lookup_fact_frames": "KSV1-FF-001", "lookup_kb": "KSV1-KB-001",
}
RECORD_KEYS = [
    "schema_version", "timestamp", "source", "tool", "request_kind", "request_hash", "environment", "environment_matched", "collectors",
    "gate", "verifier", "judge", "ontology", "verifier_commit", "verifier_version", "transport", "final_verdict", "operator", "withheld",
]
GATE_KEYS = ["context", "action", "action_class", "trust", "ownership", "redirect_invariant"]
VERIFIER_KEYS = ["called", "tool", "verdict", "deterministic_verdict", "claim_status", "codes", "rules", "failure_mode"]
JUDGE_KEYS = ["enabled", "called", "status", "verdict"]
MINIMAL_KEYS = ["schema_version", "timestamp", "request_hash", "withheld"]


def route_for(tool: str) -> str:
    return "/v1/" + tool.replace("_", "-")


def tool_requests(now: datetime | None = None) -> dict[str, dict[str, Any]]:
    """A valid request for each of the eight tools (``evaluate_risk`` wraps a passing deterministic result)."""
    moment = now or datetime.now(timezone.utc)
    out = {tool: expand(case_by_id(case)["arguments"], moment) for tool, case in FIRST_CASE.items()}
    out["evaluate_risk"] = request(det_result("pass", "tool-execution"))
    assert set(out) == set(TOOLS)
    return out


def expected_hash(tool: str, arguments: Any) -> str:
    """The documented rule, written out independently of the service: sha256 of the canonical JSON of tool and arguments."""
    text = json.dumps({"arguments": arguments, "tool": tool}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


# ------------------------------------------------------------------------------------------------ secret classes


def secret_classes() -> dict[str, tuple[str, str]]:
    """Each secret class of the brief as ``(text, needle)``: the text a caller sends and a distinctive part that must never be seen."""
    token = "synthetic" + "0123456789abcdef"
    basic = "c3ludGhldGljLXVzZXI6" + "cHdzeW50aGV0aWM="
    return {
        "bearer": ("Bear" + "er " + token, token),
        "jwt": ("ey" + "J" + "SYNTHETICHEADER" + "." + "SYNTHETICPAYLOAD" + "." + "SYNTHETICSIGNATURE", "SYNTHETICPAYLOAD"),
        "password": ("pass" + "word=" + "synthetic-pw-1234", "synthetic-pw-1234"),
        "url-userinfo": ("https://" + "svc" + ":" + "synthetic-pw-5678" + "@h.example/x", "synthetic-pw-5678"),
        "pem": ("-----BEGIN " + "PRIVATE KEY" + "-----", "-----BEGIN "),
        "k8s-secret": ("kind: " + "Secret" + "\ndata:\n  value: " + "c3ludGhldGljLTAwMQ==", "c3ludGhldGljLTAwMQ"),
        "authorization": ("Authorization: " + "Basic " + basic, basic),
        "marker": ("SYNTHETIC" + "-SECRET-" + "MARKER-77", "synthetic-secret-marker-77"),
    }


def one_line(text: str) -> str:
    return " ".join(text.split())


def header_name(needle: str) -> str:
    return "X-" + re.sub(r"[^A-Za-z0-9-]", "-", needle)


def first_leaf(node: Any, path: tuple[Any, ...] = ()) -> tuple[Any, ...] | None:
    """The path of the first string leaf that is not the contract version or the gate word."""
    if isinstance(node, str):
        return path if path and path[-1] not in ("api_version", "gate_context") else None
    children = enumerate(node) if isinstance(node, list) else node.items() if isinstance(node, dict) else ()
    for key, child in children:
        found = first_leaf(child, path + (key,))
        if found is not None:
            return found
    return None


def with_text(arguments: dict[str, Any], text: str) -> dict[str, Any]:
    """A copy of ``arguments`` with its first free string leaf replaced by ``text``."""
    copy = json.loads(json.dumps(arguments))
    path = first_leaf(copy)
    assert path is not None
    node = copy
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = text
    return copy


def with_key(arguments: dict[str, Any], text: str) -> dict[str, Any]:
    """A copy of ``arguments`` with one more member whose key and value are ``text``."""
    return {**arguments, text: text}


def risk_variants(text: str) -> dict[str, dict[str, Any]]:
    """``evaluate_risk`` requests whose passed-through ``deterministic_result`` members carry ``text``."""
    out: dict[str, dict[str, Any]] = {}
    for member in ("rule", "code", "category", "message", "subject"):
        det = det_result("block", "tool-execution")
        det["violations"][0][member] = text
        out[member] = request(det)
    det = det_result("block", "tool-execution")
    det["failure_mode"] = text
    out["failure_mode"] = request(det)
    det = det_result("block", "tool-execution")
    det["claims"] = [{"id": text, "text": text}]
    out["claims"] = request(det)
    det = det_result("block", "tool-execution")
    det["violations"][0]["rule"] = "ksre:forbidden-operation/" + text  # an id-shaped rule: the pass-through the per-field check has to catch
    out["prefixed-rule"] = request(det)
    return out


# ------------------------------------------------------------------------------------------------ the stream


def split_stream(text: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """``(log lines, audit lines)`` of a stderr stream. Every line must be a JSON object; a log line has ``event``, an audit line ``schema_version``."""
    logs: list[dict[str, Any]] = []
    audits: list[dict[str, Any]] = []
    for raw in text.splitlines():
        if not raw.strip():
            continue
        line = json.loads(raw)
        assert isinstance(line, dict), raw
        assert ("event" in line) != ("schema_version" in line), raw
        (logs if "event" in line else audits).append(line)
    return logs, audits


def kinds(text: str) -> list[str]:
    """The order of a stream: ``log`` or ``audit`` for each line."""
    return ["log" if "event" in json.loads(raw) else "audit" for raw in text.splitlines() if raw.strip()]


def assert_schema_valid(line: dict[str, Any]) -> None:
    errors = [error.message[:120] for error in audit_validator().iter_errors(line)]
    assert errors == [], (errors, line)


def assert_no_secret(name: str, text: str) -> None:
    lowered = text.lower()
    for key, (secret, needle) in secret_classes().items():
        assert secret not in text and one_line(secret) not in text, f"{name}: {key} text present"
        assert needle.lower() not in lowered, f"{name}: {key} needle present"


def settled(read, quiet: float = 0.4, timeout: float = 30.0) -> str:
    """Poll ``read()`` until its text stops growing for ``quiet`` seconds (an HTTP audit line is written just after the response)."""
    last, since = read(), time.monotonic()
    deadline = since + timeout
    while time.monotonic() < deadline:
        time.sleep(0.05)
        current = read()
        if current != last:
            last, since = current, time.monotonic()
        elif time.monotonic() - since >= quiet:
            break
    return last
