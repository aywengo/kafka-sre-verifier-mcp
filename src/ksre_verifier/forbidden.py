"""Stage 4: forbidden operations on the raw decoded request (contract section 4.2)."""

from __future__ import annotations

import re
import shlex
from typing import Any

from .secret_scan import is_secret_kind

SECRET_READ = "ksre:forbidden-operation/secret-read"
CODE_EXECUTION = "ksre:forbidden-operation/code-execution"
SHELL_FRAGMENT = "ksre:forbidden-operation/shell-fragment"
PRIVILEGE_ESCALATION = "ksre:forbidden-operation/privilege-escalation"

#: Wrappers that run the rest of the line as another user or in another root. Matched on the command
#: basename, so ``/usr/bin/sudo`` is the same wrapper as ``sudo``.
_PRIVILEGE_WRAPPERS = frozenset({"sudo", "su", "doas", "pkexec", "chroot"})
_ENV_COMMAND = "env"
#: ``env`` options that take a separate argument. A following wrapper is still the command.
_ENV_VALUE_FLAGS = frozenset({
    "-u", "--unset",
    "-C", "--chdir",
    "--argv0",
    "--block-signal",
    "--ignore-signal",
    "--default-signal",
})
#: ``env -`` and ``env -i`` discard the environment and then run the next command.
_ENV_IGNORE = frozenset({"-i", "--ignore-environment"})
#: ``env -S`` takes a command string. A wrapper inside that string is still the command.
_ENV_SPLIT = frozenset({"-S", "--split-string"})
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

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


def command_basename(token: str) -> str:
    """The program name of a command token, without a directory or a trailing ``.exe``."""
    base = token.replace("\\", "/").rsplit("/", 1)[-1]
    if len(base) > 4 and base[-4:].casefold() == ".exe":
        base = base[:-4]
    return base.casefold()


def _wrapper_in_command_text(text: str) -> str | None:
    """A privilege wrapper heading a command string, else ``None``. An unparsable string is not one."""
    try:
        parts = shlex.split(text, posix=True)
    except ValueError:
        return None
    if not parts:
        return None
    return privilege_wrapper(parts)


def _consume_env_option(tokens: list[str], index: int) -> tuple[int, str | None]:
    """Skip one ``env`` option at ``index``. The second item is a wrapper found inside it."""
    token = tokens[index]
    if token == "-":
        return index + 1, None
    name, separator, attached = token.partition("=")
    if name in _ENV_IGNORE:
        return index + 1, None
    if token.startswith("-S") and token not in ("-S",) and not token.startswith("-S="):
        return index + 1, _wrapper_in_command_text(token[2:])
    if name in _ENV_SPLIT:
        if separator:
            return index + 1, _wrapper_in_command_text(attached)
        if index + 1 < len(tokens):
            return index + 2, _wrapper_in_command_text(tokens[index + 1])
        return index + 1, None
    if name in _ENV_VALUE_FLAGS and not separator and index + 1 < len(tokens):
        following = command_basename(tokens[index + 1])
        if following in _PRIVILEGE_WRAPPERS:
            return index + 1, following
        if not _ASSIGNMENT.match(tokens[index + 1]) and not tokens[index + 1].startswith("-"):
            return index + 2, None
    return index + 1, None


def privilege_wrapper(tokens: list[str]) -> str | None:
    """The privilege-escalation wrapper that heads ``tokens``, else ``None``.

    The wrapper may be the first token (``sudo``, ``su``, ``doas``, ``pkexec``, ``chroot``), the same
    name after a path prefix (``/usr/bin/sudo``), or the command after leading ``KEY=VAL`` assignments
    and one ``env`` launcher. ``env -``, ``env -i`` and ``env --ignore-environment`` are ignored, and
    ``env -S`` is scanned as its own command string. A wrapper later in the line, as an argument of
    another program, is not a match.
    """
    index = 0
    seen_env = False
    while index < len(tokens):
        token = tokens[index]
        if _ASSIGNMENT.match(token):
            index += 1
            continue
        base = command_basename(token)
        if base in _PRIVILEGE_WRAPPERS:
            return base
        if base == _ENV_COMMAND and not seen_env:
            seen_env = True
            index += 1
            continue
        if seen_env and (token == "-" or (len(token) > 1 and token.startswith("-"))):
            index, wrapper = _consume_env_option(tokens, index)
            if wrapper is not None:
                return wrapper
            continue
        return None
    return None


def _split_env_command(text: str) -> list[str] | None:
    """Tokens of an ``env -S`` command string, without leading ``KEY=VAL`` assignments.

    ``None`` means ``shlex`` could not parse ``text``. The caller keeps the original tokens.
    """
    try:
        parts = shlex.split(text, posix=True)
    except ValueError:
        return None
    index = 0
    while index < len(parts) and _ASSIGNMENT.match(parts[index]):
        index += 1
    return parts[index:]


def _unwrap_env_option(tokens: list[str], index: int) -> tuple[str, int, list[str]] | None:
    """Skip one ``env`` option, using the same consumption rules as ``privilege_wrapper``.

    ``("split", end, command)`` replaces the option with the parsed ``-S`` command. ``end`` is the
    index of the first token after the option, which the caller keeps. ``None`` means the split
    string could not be parsed.
    """
    token = tokens[index]
    if token == "-":
        return ("skip", index + 1, [])
    name, separator, attached = token.partition("=")
    if name in _ENV_IGNORE:
        return ("skip", index + 1, [])
    if token.startswith("-S") and token not in ("-S",) and not token.startswith("-S="):
        command = _split_env_command(token[2:])
        if command is None:
            return None
        return ("split", index + 1, command)
    if name in _ENV_SPLIT:
        if separator:
            command = _split_env_command(attached)
            if command is None:
                return None
            return ("split", index + 1, command)
        if index + 1 < len(tokens):
            command = _split_env_command(tokens[index + 1])
            if command is None:
                return None
            return ("split", index + 2, command)
        return ("skip", index + 1, [])
    if name in _ENV_VALUE_FLAGS and not separator and index + 1 < len(tokens):
        following = command_basename(tokens[index + 1])
        if following in _PRIVILEGE_WRAPPERS:
            return ("skip", index + 1, [])
        if not _ASSIGNMENT.match(tokens[index + 1]) and not tokens[index + 1].startswith("-"):
            return ("skip", index + 2, [])
    return ("skip", index + 1, [])


def unwrap_env_command(tokens: list[str]) -> list[str]:
    """The command after leading ``KEY=VAL`` assignments and one ``env`` launcher.

    Option consumption matches ``privilege_wrapper``: ``-``, ``-i`` / ``--ignore-environment``,
    value flags, and one ``-S`` / ``--split-string``. Assignments between those options and the
    inner command are dropped. A split string is parsed with ``shlex``; an unparsable string
    returns ``tokens`` unchanged. This does not look for a privilege wrapper.
    """
    index = 0
    seen_env = False
    while index < len(tokens):
        token = tokens[index]
        if _ASSIGNMENT.match(token):
            index += 1
            continue
        base = command_basename(token)
        if base == _ENV_COMMAND and not seen_env:
            seen_env = True
            index += 1
            continue
        if seen_env and (token == "-" or (len(token) > 1 and token.startswith("-"))):
            expanded = _unwrap_env_option(tokens, index)
            if expanded is None:
                return tokens
            kind, index, command = expanded
            if kind == "split":
                return command + tokens[index:]
            continue
        break
    return tokens[index:]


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
