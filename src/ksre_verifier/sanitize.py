"""Sanitised JSON-pointer paths: only schema-declared property names and array indexes survive."""

from __future__ import annotations

from typing import Any, Iterable

from .schemas import load_schema


def _resolve(node: Any, root: dict[str, Any]) -> Any:
    seen = 0
    while isinstance(node, dict) and "$ref" in node and seen < 8:
        ref = node["$ref"]
        if not isinstance(ref, str) or not ref.startswith("#/"):
            return None
        target: Any = root
        for part in ref[2:].split("/"):
            if not isinstance(target, dict) or part not in target:
                return None
            target = target[part]
        node = target
        seen += 1
    return node


def _enter(node: Any, root: dict[str, Any]) -> tuple[Any, dict[str, Any]]:
    """Follow references and a lone ``allOf`` member; an embedded resource (one with an ``$id``) is the root of its own references."""
    for _ in range(8):
        node = _resolve(node, root)
        members = node.get("allOf") if isinstance(node, dict) and "properties" not in node else None
        if not (isinstance(members, list) and len(members) == 1 and isinstance(members[0], dict)):
            break
        node = members[0]
        if "$id" in node:
            root = node
    return node, root


def sanitize_path(tool: str, segments: Iterable[Any]) -> str | None:
    """Build a sanitised pointer for ``segments`` using the input schema of ``tool``.

    String segments are kept only when the schema declares them at that position; every other
    string segment becomes ``*``. Integer segments (array indexes) are kept. An empty path is
    ``None`` (the request as a whole).
    """
    try:
        root = load_schema(tool, "input")
    except KeyError:
        root = {}
    node: Any = _resolve(root, root)
    scope = root  # the document, or the embedded resource the walk is inside
    out: list[str] = []
    for seg in segments:
        if isinstance(seg, bool):
            out.append("*")
            node = None
        elif isinstance(seg, int):
            out.append(str(seg) if seg >= 0 else "*")
            node, scope = _enter(node.get("items"), scope) if isinstance(node, dict) else (None, scope)
        elif isinstance(seg, str):
            props = node.get("properties") if isinstance(node, dict) else None
            if isinstance(props, dict) and seg in props:
                out.append(seg)
                node, scope = _enter(props[seg], scope)
            else:
                out.append("*")
                node = None
        else:
            out.append("*")
            node = None
    return "".join("/" + s for s in out) if out else None
