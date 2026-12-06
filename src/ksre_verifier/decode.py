"""Decoding limits applied to an already decoded request (contract section 2.3)."""

from __future__ import annotations

import json
import math
from typing import Any

MAX_BYTES = 262144
MAX_DEPTH = 32

OK = "ok"
MALFORMED = "malformed-payload"
TOO_LARGE = "payload-too-large"


def check_limits(value: Any) -> str:
    """Return ``ok`` or the stage-2 code for ``value``.

    Checks, in order: JSON-compatible types only, nesting depth <= 32, finite numbers, object at
    the top level, UTF-8 length of the compact serialisation <= 262144 bytes. Iterative, so a
    hostile depth cannot exhaust the Python stack.
    """
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, dict):
            if depth > MAX_DEPTH:
                return MALFORMED
            for key, child in item.items():
                if not isinstance(key, str):
                    return MALFORMED
                stack.append((child, depth + 1))
        elif isinstance(item, list):
            if depth > MAX_DEPTH:
                return MALFORMED
            for child in item:
                stack.append((child, depth + 1))
        elif isinstance(item, bool) or item is None or isinstance(item, (str, int)):
            continue
        elif isinstance(item, float):
            if not math.isfinite(item):
                return MALFORMED
        else:
            return MALFORMED
    if not isinstance(value, dict):
        return MALFORMED
    try:
        size = len(json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8"))
    except (ValueError, TypeError, OverflowError, RecursionError, UnicodeEncodeError):
        return MALFORMED
    return TOO_LARGE if size > MAX_BYTES else OK
