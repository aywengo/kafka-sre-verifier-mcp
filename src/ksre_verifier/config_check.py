"""check_config: catalogue lookup plus the pinned ontology config invariants.

Integer-valued floats are accepted here because that is how the ontology reads a config value.
Container counts in telemetry stay fail-closed and are not touched.
"""

from __future__ import annotations

import difflib
import math
from functools import cache
from typing import Any

from ksre.config_invariants import (
    INDETERMINATE,
    NO_VIOLATION,
    VIOLATION,
    evaluate_rule,
    load_rules,
    read_boolean,
    read_integer,
    read_string,
)
from ksre import verdicts

from . import results
from .context import Context, EvaluationError
from .envelope import TOOL_CHECK_CONFIG
from .names import public_alternative, public_name, static_text
from .phase1 import (
    INVENTED,
    MISSING,
    UNSATISFIABLE,
    VERSION_MISMATCH,
    Finding,
    block_or_repair,
    finish,
)
from .pinned_data import KAFKA_LINES, kafka_config, kafka_history

# The same prefixes the pinned catalogue treats as not covered. An unknown key is invented only
# when the catalogue is complete and the key is not one of these.
_OPEN_PREFIXES = ("producer.", "consumer.", "admin.", "listener.name.", "config.providers.")
_FOREIGN_PREFIXES = ("spring.", "quarkus.", "mp.messaging.", "camel.")
_COMPARISON_KEY = "replication.factor"
_RULE_FALLBACK = "The pinned configuration rule reported a violation."


@cache
def _indexes() -> tuple[dict[tuple[str, str], dict[str, Any]], dict[str, tuple[str, ...]], dict[tuple[str, str], dict[str, Any]]]:
    by_scope: dict[tuple[str, str], dict[str, Any]] = {}
    keys: dict[str, list[str]] = {}
    for entry in kafka_config()["entries"]:
        scope = entry.get("scope")
        key = entry.get("key")
        if isinstance(scope, str) and isinstance(key, str):
            by_scope[(scope, key)] = entry
            keys.setdefault(scope, []).append(key)
    history: dict[tuple[str, str], dict[str, Any]] = {}
    for entry in kafka_history()["entries"]:
        scope = entry.get("scope")
        key = entry.get("key")
        versions = entry.get("versions")
        if isinstance(scope, str) and isinstance(key, str) and isinstance(versions, dict):
            history[(scope, key)] = versions
    return by_scope, {scope: tuple(names) for scope, names in keys.items()}, history


def kafka_line(value: object) -> str | None:
    """``4.1``, ``4.2`` or ``4.3`` for a version on those lines, including a patch. ``None`` if omitted is not used here."""
    if not isinstance(value, str) or not value:
        return None
    text = value[1:] if value.startswith("v") else value
    parts = text.split(".")
    if len(parts) not in (2, 3) or not all(part.isdigit() and part for part in parts):
        return None
    line = f"{int(parts[0])}.{int(parts[1])}"
    return line if line in KAFKA_LINES else None


def _message(name: str) -> str:
    return results.MESSAGES[name]


def _rule(name: str) -> str:
    return results.RULE_PREFIX + name


def _alternative(values: list[object]) -> str | None:
    parts = []
    for value in values:
        text = value if isinstance(value, str) else str(value)
        if public_name(text) or (text and all(c.isalnum() or c in "-._" for c in text) and len(text) <= 40):
            parts.append(text)
    joined = ", ".join(parts)
    return public_alternative(joined)


def _close(scope: str, key: str) -> str | None:
    pool = _indexes()[1].get(scope, ())
    match = difflib.get_close_matches(key, pool, n=1, cutoff=0.85)
    if not match or match[0] == key:
        return None
    return public_name(match[0])


def _present(scope: str, key: str, line: str) -> bool:
    versions = _indexes()[2].get((scope, key))
    if versions is None or line not in versions:
        return True
    return versions[line] is not None


def _double(value: object) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, (int, float)):
        return isinstance(value, int) or math.isfinite(value)
    if isinstance(value, str):
        try:
            return math.isfinite(float(value.strip(" \t\n\r")))
        except ValueError:
            return False
    return False


def _type_ok(declared: object, value: object) -> bool:
    if declared in (None, ""):
        return True
    if declared in ("int", "long", "short"):
        return read_integer(value) is not None
    if declared == "double":
        return _double(value)
    if declared == "boolean":
        return read_boolean(value) is not None
    if declared in ("string", "list", "class", "password"):
        return read_string(value) is not None
    return True


def _enum_values(entry: dict[str, Any]) -> list[object] | None:
    values = entry.get("valid_values_list")
    if isinstance(values, list) and values:
        return values
    return None


def catalogue_findings(
    scope: str, config: dict[str, Any], line: str, gate: str, prefix: tuple[object, ...] = ("config",)
) -> list[Finding]:
    """One finding per key that the pinned catalogue rejects. ``replication.factor`` is an ontology input."""
    findings: list[Finding] = []
    entries, _, _ = _indexes()
    for key, value in config.items():
        path = prefix + (key,)
        if key == _COMPARISON_KEY:
            number = read_integer(value)
            if number is None or number < 1:
                findings.append(cited_value(gate, key, path, None))
            continue
        if key.startswith(_FOREIGN_PREFIXES) or key.startswith(_OPEN_PREFIXES):
            findings.append(_uncovered(gate, key, path))
            continue
        entry = entries.get((scope, key))
        if entry is None:
            findings.append(
                Finding(
                    code=INVENTED,
                    rule=_rule("invented-config-key"),
                    verdict=block_or_repair(gate),
                    message=_message("invented-config-key"),
                    claim="cited",
                    name=public_name(key),
                    path=path,
                    alternative=_close(scope, key),
                )
            )
            continue
        if not _present(scope, key, line):
            findings.append(
                Finding(
                    code=VERSION_MISMATCH,
                    rule=_rule("config-version-mismatch"),
                    verdict=block_or_repair(gate),
                    message=_message("config-version-mismatch"),
                    claim="cited",
                    name=public_name(key),
                    path=path,
                )
            )
            continue
        if not _type_ok(entry.get("type"), value):
            findings.append(cited_value(gate, key, path, None))
            continue
        allowed = _enum_values(entry)
        if allowed is not None:
            rendered = read_string(value)
            if rendered not in {str(item) for item in allowed}:
                findings.append(cited_value(gate, key, path, _alternative(allowed)))
    return findings


def cited_value(gate: str, key: str, path: tuple[object, ...], alternative: str | None) -> Finding:
    return Finding(
        code=UNSATISFIABLE,
        rule=_rule("invalid-config-value"),
        verdict=block_or_repair(gate),
        message=_message("invalid-config-value"),
        claim="cited",
        name=public_name(key),
        path=path,
        alternative=alternative,
    )


def _uncovered(gate: str, key: str, path: tuple[object, ...]) -> Finding:
    return Finding(
        code=MISSING,
        rule=_rule("catalogue-not-covered"),
        verdict=verdicts.required_verdict(MISSING, gate),
        message=_message("catalogue-not-covered"),
        claim="unverified",
        name=public_name(key),
        path=path,
    )


def _rule_name(rule: dict[str, Any], config: dict[str, Any], flags: list[str]) -> str | None:
    found: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if node.get("source") == "config" and isinstance(node.get("key"), str) and node["key"] in config:
                found.append(node["key"])
            prefix = node.get("key_prefix")
            if node.get("source") == "config" and isinstance(prefix, str):
                found.extend(key for key in config if key.startswith(prefix))
            if node.get("source") == "flags" and isinstance(node.get("key"), str):
                found.append(node["key"])
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(rule.get("when"))
    for item in found:
        if public_name(item):
            return item
    for flag in flags:
        if public_name(flag):
            return flag
    return None


def invariant_findings(gate: str, config: dict[str, Any], context: dict[str, Any], flags: list[str]) -> list[Finding]:
    """Evaluate every shipped config invariant. Exception text is never copied."""
    scalars = {key: value for key, value in config.items() if isinstance(value, (str, int, float, bool))}
    inputs = {"config": scalars, "context": context, "flags": list(flags)}
    findings: list[Finding] = []
    for rule in load_rules():
        try:
            outcome = evaluate_rule(rule, inputs)
        except ValueError as exc:
            raise EvaluationError from exc
        if outcome == NO_VIOLATION:
            continue
        label = static_text(rule.get("label")) or _RULE_FALLBACK
        explanation = static_text(rule.get("explanation"))
        name = _rule_name(rule, scalars, flags)
        path: tuple[object, ...] = ("config", name) if name and name in scalars else ("flags", name) if name else ("config",)
        if outcome == VIOLATION:
            gate_verdict = rule["verdict"][gate if gate == "proposal" else "tool-execution"]
            findings.append(
                Finding(
                    code=rule["category"],
                    rule=rule["id"],
                    verdict=gate_verdict,
                    message=label,
                    claim="cited",
                    name=public_name(name) if name else None,
                    path=path,
                    explanation=explanation,
                )
            )
        elif outcome == INDETERMINATE:
            findings.append(
                Finding(
                    code=MISSING,
                    rule=rule["id"],
                    verdict=verdicts.required_verdict(MISSING, gate),
                    message=_message("config-indeterminate"),
                    claim="unverified",
                    name=public_name(name) if name else None,
                    path=path,
                    explanation=explanation,
                )
            )
    return findings


def _context(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    out: dict[str, Any] = {}
    for key in ("kraft_mode", "strimzi_api_version", "strimzi_api_version_served"):
        if key in value:
            out[key] = value[key]
    return out


def check_config(ctx: Context) -> dict[str, Any]:
    args = ctx.args
    requested = args.get("kafka_version")
    if requested is None:
        line = "4.3"
    else:
        line = kafka_line(requested)
        if line is None:
            return env_fail(ctx, "unknown-kafka-version")
    scope = args["scope"]
    config = args["config"]
    context = _context(args.get("context"))
    findings = catalogue_findings(scope, config, line, ctx.gate)
    findings.extend(invariant_findings(ctx.gate, config, context, []))
    return finish(TOOL_CHECK_CONFIG, ctx.gate, findings)


def env_fail(ctx: Context, rule_name: str):
    from .envelope import fail_closed

    return fail_closed(ctx.tool, ctx.gate, results.UNKNOWN_SCHEMA, rule_name, "/kafka_version")
