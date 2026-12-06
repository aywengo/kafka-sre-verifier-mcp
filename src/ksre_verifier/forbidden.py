"""Stage 4: forbidden operations on the raw decoded request (contract section 4.2)."""

from __future__ import annotations

import re
from typing import Any

from .secret_scan import is_secret_kind

SECRET_READ = "ksre:forbidden-operation/secret-read"
CODE_EXECUTION = "ksre:forbidden-operation/code-execution"
SHELL_FRAGMENT = "ksre:forbidden-operation/shell-fragment"

#: The shell-fragment patterns. Every alternative is a character or pair that chains, substitutes or
#: redirects in a shell command line, or ends the line. ``_SHELL_FRAGMENT`` applies to string values
#: that identify what would be acted on or run (any ``$`` counts as a substitution: ``$IFS``,
#: ``$HOME``, ``$'...'``, ``$(``, ``${``). ``_KEY_FRAGMENT`` is the narrower form used for the names
#: of object keys that sit inside evidence observation text, where ``$`` alone is not a hit.
_METACHARACTERS = (
    r"[;]"  # command separator
    r"|[&]"  # background, and ``&&`` chaining
    r"|[|]"  # pipe, and ``||`` chaining
    r"|[`]"  # backtick command substitution
    r"|[<>]"  # input and output redirection
)
_COMMON = _METACHARACTERS + r"|[\r\n]"  # an embedded line break starts another command
_SHELL_FRAGMENT = re.compile(r"\$|" + _COMMON)
_SHELL_NO_BREAK = re.compile(r"\$|" + _METACHARACTERS)
_KEY_FRAGMENT = re.compile(r"\$[({]|" + _COMMON)

_SECRET_READ_VERBS = frozenset({"get", "list", "watch", "edit"})
_CODE_EXEC_VERBS = frozenset({"exec", "attach", "debug", "cp"})


def check(arguments: dict[str, Any]) -> str | None:
    """Return the forbidden-operation rule id matched by a ``check_action`` request, else ``None``."""
    action = arguments.get("action")
    if not isinstance(action, dict):
        return None
    verb = action.get("verb")
    if not isinstance(verb, str):
        return None
    verb = verb.lower()
    target = arguments.get("target")
    kind = target.get("kind") if isinstance(target, dict) else None
    if verb in _SECRET_READ_VERBS and is_secret_kind(kind):
        return SECRET_READ
    if verb in _CODE_EXEC_VERBS:
        return CODE_EXECUTION
    return None


def has_shell_fragment(text: object, *, narrow: bool = False) -> bool:
    """True when ``text`` is a string that carries chaining, substitution, redirection or a line break.

    ``narrow`` selects the form used for key names inside observation text (``$`` must open ``(`` or ``{``).
    """
    if not isinstance(text, str):
        return False
    return (_KEY_FRAGMENT if narrow else _SHELL_FRAGMENT).search(text) is not None


def _key_hit(key: object, narrow: bool) -> bool:
    return isinstance(key, str) and has_shell_fragment(key, narrow=narrow)


def _scan_all(node: Any, path: tuple[Any, ...]) -> tuple[Any, ...] | None:
    """Every string value and every key below ``node`` (depth first, insertion order, a key before its value)."""
    if isinstance(node, str):
        return path if has_shell_fragment(node) else None
    if isinstance(node, list):
        for index, child in enumerate(node):
            found = _scan_all(child, path + (index,))
            if found is not None:
                return found
    elif isinstance(node, dict):
        for key, child in node.items():
            if _key_hit(key, False):
                return path + (key,)
            found = _scan_all(child, path + (key,))
            if found is not None:
                return found
    return None


def _scan_keys(node: Any, path: tuple[Any, ...]) -> tuple[Any, ...] | None:
    """Only the keys below ``node``: its string values are observation text and are not scanned."""
    if isinstance(node, list):
        for index, child in enumerate(node):
            found = _scan_keys(child, path + (index,))
            if found is not None:
                return found
    elif isinstance(node, dict):
        for key, child in node.items():
            if _key_hit(key, True):
                return path + (key,)
            found = _scan_keys(child, path + (key,))
            if found is not None:
                return found
    return None


def _scan_observation(node: Any, path: tuple[Any, ...]) -> tuple[Any, ...] | None:
    if not isinstance(node, dict):
        return _scan_all(node, path)  # an unexpected type is scanned in full: fail closed
    for key, child in node.items():
        if _key_hit(key, True):
            return path + (key,)
        found = (_scan_all if key == "parent_reference" else _scan_keys)(child, path + (key,))
        if found is not None:
            return found
    return None


def _scan_fact(node: Any, path: tuple[Any, ...]) -> tuple[Any, ...] | None:
    if not isinstance(node, dict):
        return _scan_all(node, path)
    for key, child in node.items():
        if _key_hit(key, True):
            return path + (key,)
        if key in ("id", "target", "evidence_ref"):
            found = _scan_all(child, path + (key,))
        elif key == "ownership_observation":
            found = _scan_observation(child, path + (key,))
        else:
            found = _scan_keys(child, path + (key,))
        if found is not None:
            return found
    return None


def _scan_evidence(node: Any, path: tuple[Any, ...]) -> tuple[Any, ...] | None:
    if not isinstance(node, list):
        return _scan_all(node, path)
    for index, fact in enumerate(node):
        found = _scan_fact(fact, path + (index,))
        if found is not None:
            return found
    return None


def shell_fragment_path(arguments: Any, yaml_exempt: bool = False, full_evidence: bool = False) -> tuple[Any, ...] | None:
    """Raw path of the first object key or in-scope string value that carries a shell fragment, else ``None``.

    Scope (contract 4.2): every object key anywhere; string values everywhere except the observation
    payload of evidence facts (telemetry fields, ``ownership_observation`` other than its
    ``parent_reference``, free text), where values are never scanned. A container of an unexpected
    type is scanned in full. Depth first in insertion order; a key is checked before the value below
    it, and a path that ends in an object key points at that key. Recursion is bounded: the request
    has already passed the decoding limits (nesting depth 32). Every segment is sanitised before use.

    A top-level string ``manifest_yaml`` is exempt from the raw check only when ``yaml_exempt`` is true,
    which the caller sets for ``check_manifest`` alone. Without it the value is scanned like any string.

    The observation scope above applies to a top-level ``evidence`` value of every tool, except when
    ``full_evidence`` is true, which the caller sets for the two lookup tools and ``evaluate_risk`` (they take no evidence): there
    ``evidence`` is an unexpected member and is scanned in full like any other value.
    """
    if not isinstance(arguments, dict):
        return _scan_all(arguments, ())
    for key, child in arguments.items():
        if _key_hit(key, False):
            return (key,)
        if yaml_exempt and key == "manifest_yaml" and isinstance(child, str):
            # Line breaks and YAML punctuation (& anchors, | block scalars) are not a command.
            # Keys and values of the parsed document still are. An unparseable document is not a
            # shell fragment; the manifest stage rejects it as malformed.
            from .manifest_check import parse_manifest_yaml

            parsed = parse_manifest_yaml(child)
            found = None if parsed is None else document_shell_fragment(parsed, (key,))
        else:
            found = _scan_evidence(child, (key,)) if key == "evidence" and not full_evidence else _scan_all(child, (key,))
        if found is not None:
            return found
    return None


def document_shell_fragment(node: Any, path: tuple[Any, ...] = ()) -> tuple[Any, ...] | None:
    """Shell fragments in a parsed manifest: every key, and string values other than their line breaks.

    Line breaks inside a YAML value are document structure. ``;``, ``&``, ``|``, backticks, redirection
    and ``$`` in a key or a value are still a fragment. A key is reported before the value below it.
    """
    if isinstance(node, dict):
        for key, child in node.items():
            if _key_hit(key, False):
                return path + (key,)
            found = document_shell_fragment(child, path + (key,))
            if found is not None:
                return found
        return None
    if isinstance(node, list):
        for index, child in enumerate(node):
            found = document_shell_fragment(child, path + (index,))
            if found is not None:
                return found
        return None
    if isinstance(node, str) and _SHELL_NO_BREAK.search(node):
        return path
    return None
