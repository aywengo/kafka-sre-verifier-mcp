"""Offline JSON Schema walk for the vendored CRD and OpenAPI documents.

Reports field paths only. It never copies an instance value into the error.
"""

from __future__ import annotations

import math
import re
from typing import Any

_MAX_DEPTH = 40
_MAX_ERRORS = 8


def _resolve(schema: dict[str, Any], root: dict[str, Any]) -> dict[str, Any] | None:
    seen = 0
    node: Any = schema
    while isinstance(node, dict) and "$ref" in node and seen < 8:
        ref = node["$ref"]
        if not isinstance(ref, str) or not ref.startswith("#/"):
            return None
        target: Any = root
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if not isinstance(target, dict) or part not in target:
                return None
            target = target[part]
        node = target
        seen += 1
    return node if isinstance(node, dict) else None


def _int_or_string(schema: dict[str, Any]) -> bool:
    if schema.get("x-kubernetes-int-or-string") is True:
        return True
    return schema.get("format") == "int-or-string"


def _type_ok(schema: dict[str, Any], instance: Any) -> bool:
    if _int_or_string(schema):
        if isinstance(instance, bool):
            return False
        return isinstance(instance, str) or isinstance(instance, int)
    declared = schema.get("type")
    if declared is None:
        return True
    kinds = declared if isinstance(declared, list) else [declared]
    return any(_one_type(kind, instance) for kind in kinds)


def _one_type(kind: object, instance: Any) -> bool:
    if kind == "object":
        return isinstance(instance, dict)
    if kind == "array":
        return isinstance(instance, list)
    if kind == "string":
        return isinstance(instance, str)
    if kind == "boolean":
        return isinstance(instance, bool)
    if kind == "integer":
        return isinstance(instance, int) and not isinstance(instance, bool)
    if kind == "number":
        return isinstance(instance, (int, float)) and not isinstance(instance, bool) and isinstance(instance, (int, float)) and (
            isinstance(instance, int) or math.isfinite(instance)
        )
    if kind == "null":
        return instance is None
    return False


def _number(instance: Any) -> float | None:
    if isinstance(instance, bool) or not isinstance(instance, (int, float)):
        return None
    if isinstance(instance, float) and not math.isfinite(instance):
        return None
    return float(instance)


def _one_of(
    schema: dict[str, Any], instance: Any, path: tuple[object, ...], root: dict[str, Any], depth: int
) -> list[tuple[object, ...]]:
    """``oneOf`` matches exactly one branch. Sibling properties declared on the parent are not extras.

    Strimzi uses ``oneOf`` to exclude ``value`` from ``valueFrom`` while the parent object still
    declares both, plus ``name``. A branch that does not close ``additionalProperties`` therefore
    ignores parent properties it does not itself declare. Every branch is evaluated.
    """
    branches = schema.get("oneOf")
    if not isinstance(branches, list) or not branches:
        return []
    parent = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
    matched = 0
    best: list[tuple[object, ...]] | None = None
    for branch in branches:
        got = _walk(branch, instance, path, root, depth + 1)
        resolved = _resolve(branch, root) if isinstance(branch, dict) else None
        declared = resolved.get("properties") if isinstance(resolved, dict) and isinstance(resolved.get("properties"), dict) else {}
        closed = isinstance(resolved, dict) and resolved.get("additionalProperties") is False
        if closed:
            filtered = got
        else:
            siblings = {key for key in parent if key not in declared}
            filtered = [err for err in got if not (len(err) > len(path) and err[: len(path)] == path and err[len(path)] in siblings)]
        if not filtered:
            matched += 1
        elif best is None or len(filtered) < len(best):
            best = filtered
    if matched == 1:
        return []
    if matched > 1:
        return [path or ("*",)]
    return best or [path or ("*",)]


def _extras_closed(schema: dict[str, Any]) -> bool:
    if schema.get("x-kubernetes-preserve-unknown-fields") is True:
        return False
    additional = schema.get("additionalProperties", None)
    if additional is None:
        return "properties" in schema
    return additional is False


def validate_instance(schema: dict[str, Any], instance: Any, root: dict[str, Any] | None = None) -> list[tuple[object, ...]]:
    """Paths of schema failures, document order, at most eight."""
    document = root if isinstance(root, dict) else schema
    found = _walk(schema, instance, (), document, 0)
    return found[:_MAX_ERRORS]


def _walk(schema: Any, instance: Any, path: tuple[object, ...], root: dict[str, Any], depth: int) -> list[tuple[object, ...]]:
    if depth > _MAX_DEPTH or not isinstance(schema, dict):
        return [path or ("*",)]
    resolved = _resolve(schema, root)
    if resolved is None:
        return [path or ("*",)]
    if resolved is not schema:
        return _walk(resolved, instance, path, root, depth + 1)
    errors: list[tuple[object, ...]] = []
    for key in ("allOf",):
        for branch in schema.get(key) or []:
            errors.extend(_walk(branch, instance, path, root, depth + 1))
    any_of = schema.get("anyOf")
    if isinstance(any_of, list) and any_of:
        best: list[tuple[object, ...]] | None = None
        for branch in any_of:
            got = _walk(branch, instance, path, root, depth + 1)
            if not got:
                best = []
                break
            if best is None or len(got) < len(best):
                best = got
        if best:
            errors.extend(best)
    errors.extend(_one_of(schema, instance, path, root, depth))
    if "enum" in schema and instance not in schema["enum"]:
        errors.append(path or ("*",))
    if "const" in schema and instance != schema["const"]:
        errors.append(path or ("*",))
    if "type" in schema or _int_or_string(schema):
        if not _type_ok(schema, instance):
            return errors + [path or ("*",)]
    if isinstance(instance, str):
        pattern = schema.get("pattern")
        if isinstance(pattern, str):
            try:
                if re.fullmatch(pattern, instance) is None:
                    errors.append(path or ("*",))
            except re.error:
                errors.append(path or ("*",))
        min_length = schema.get("minLength")
        max_length = schema.get("maxLength")
        if isinstance(min_length, int) and len(instance) < min_length:
            errors.append(path or ("*",))
        if isinstance(max_length, int) and len(instance) > max_length:
            errors.append(path or ("*",))
    number = _number(instance)
    if number is not None:
        for bound, op in (("minimum", lambda n, b: n < b), ("maximum", lambda n, b: n > b)):
            raw = schema.get(bound)
            if isinstance(raw, (int, float)) and not isinstance(raw, bool) and op(number, float(raw)):
                errors.append(path or ("*",))
        exclusive_min = schema.get("exclusiveMinimum")
        exclusive_max = schema.get("exclusiveMaximum")
        if isinstance(exclusive_min, (int, float)) and not isinstance(exclusive_min, bool) and number <= float(exclusive_min):
            errors.append(path or ("*",))
        if isinstance(exclusive_max, (int, float)) and not isinstance(exclusive_max, bool) and number >= float(exclusive_max):
            errors.append(path or ("*",))
    if isinstance(instance, list):
        min_items = schema.get("minItems")
        max_items = schema.get("maxItems")
        if isinstance(min_items, int) and len(instance) < min_items:
            errors.append(path or ("*",))
        if isinstance(max_items, int) and len(instance) > max_items:
            errors.append(path or ("*",))
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for index, item in enumerate(instance):
                errors.extend(_walk(item_schema, item, path + (index,), root, depth + 1))
    if isinstance(instance, dict):
        properties = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
        required = schema.get("required") if isinstance(schema.get("required"), list) else []
        for name in required:
            if isinstance(name, str) and name not in instance:
                errors.append(path + (name,))
        additional = schema.get("additionalProperties", None)
        for key, value in instance.items():
            if key in properties:
                errors.extend(_walk(properties[key], value, path + (key,), root, depth + 1))
            elif _extras_closed(schema):
                errors.append(path + (key,))
            elif isinstance(additional, dict):
                errors.extend(_walk(additional, value, path + (key,), root, depth + 1))
    return errors
