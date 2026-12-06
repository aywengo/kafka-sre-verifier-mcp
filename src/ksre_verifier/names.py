"""Public identifiers that may be copied into a response. Values are never copied."""

from __future__ import annotations

import re

_KEY = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,200}$")
_FLAG = re.compile(r"^--?[A-Za-z0-9][A-Za-z0-9-]{0,64}$")
_ALT = re.compile(r"^(?:--?[A-Za-z0-9][A-Za-z0-9-]{0,64}|[A-Za-z0-9][A-Za-z0-9 ._,:+-]{0,180})$")
_FULL_ID = re.compile(r"^[a-z][a-z0-9-]*:[A-Za-z0-9][A-Za-z0-9-]*(/[A-Za-z0-9][A-Za-z0-9-]*)+$")
_POINTER = re.compile(r"^/(?:[A-Za-z0-9_-]+|\*)(?:/(?:[A-Za-z0-9_-]+|\*))*$")


def _marked(text: str) -> bool:
    folded = text.upper()
    return "KSRE-SYNTHETIC" in folded or "MARKER" in folded


def public_name(value: object) -> str | None:
    """A catalogue key or a command flag, or ``None`` when it must not be copied."""
    if not isinstance(value, str) or _marked(value):
        return None
    if _FLAG.fullmatch(value) or _KEY.fullmatch(value):
        return value
    return None


def public_alternative(value: object) -> str | None:
    """A static alternative list (enum values or one close key), or ``None``."""
    if not isinstance(value, str) or not value or _marked(value):
        return None
    return value if _ALT.fullmatch(value) else None


def public_id(value: object) -> str | None:
    """An ontology id, or ``None``."""
    if not isinstance(value, str) or _marked(value):
        return None
    return value if _FULL_ID.fullmatch(value) else None


def pointer(segments: tuple[object, ...]) -> str:
    """A sanitised pointer. Segments that are not schema-like tokens become ``*``."""
    parts: list[str] = []
    for segment in segments:
        if isinstance(segment, int) and not isinstance(segment, bool) and segment >= 0:
            parts.append(str(segment))
        elif isinstance(segment, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", segment):
            parts.append(segment)
        else:
            parts.append("*")
    text = "/" + "/".join(parts) if parts else "/*"
    return text if _POINTER.fullmatch(text) else "/*"


def static_text(value: object, limit: int = 1500) -> str:
    """Whitespace-collapsed ASCII with no braces, or ``""``."""
    if not isinstance(value, str):
        return ""
    text = " ".join(value.split())
    if not text or not text.isascii() or "{" in text or len(text) > limit:
        return ""
    return text
