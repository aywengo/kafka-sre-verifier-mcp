"""Text secret rules for knowledge-base text (contract 3.2, rules 1, 3 and 4) and the control-character rule.

Rule 1 is ``secret_scan.string_rule`` on the whole text and on each line. Rule 3 is the assignment
rule (``name: value``, ``name=value``, a Markdown table row, ``--flag value``) with the
overlay-sensitive name predicate, plus the text form of a Kubernetes env pair (a ``name:`` line with a
sensitive name, then a ``value:`` line, so a pair inside a Markdown fence is found). Rule 4 is the set of
value shapes (key headers, cloud and repository token prefixes, a long mixed-case base64-like run). The
rules are a safety net, not a guarantee: a secret in prose with no name next to it is out of reach.

Every regular expression here is linear. No quantified group contains a quantifier that can match
the same text another way, the assignment rule matches only the name and the separator (the value is
tested with one forward search from there, never captured with ``.+``), and a failed attempt costs
at most the 100 characters of a name. A 200 kB line is scanned in well under a second.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable

from . import secret_scan

#: Closed names of the rules, as returned by ``secret_rule``.
RULE_STRING = "string-rule"
RULE_ASSIGNMENT = "assignment"
RULE_TABLE_ROW = "table-row"
RULE_FLAG = "flag"
RULE_VALUE_SHAPE = "value-shape"
RULE_ENV_PAIR = "env-pair"

_EXTRA_CONTAINS = ("secret", "keydata", "userinfo", "connectionstring", "sastoken")
_EXTRA_EQUALS = frozenset({"sig", "signature"})

# Name and separator only. The value is looked at afterwards, from ``match.end()``.
_ASSIGN = re.compile(r"""(?<![A-Za-z0-9_.-])["']?([A-Za-z0-9_.-]{1,100})["']?\s*[:=]""")
# A character that survives stripping whitespace, quotes, backticks and commas: the value is not empty.
_VALUE_CHAR = re.compile(r"""[^\s'"`,]""")
_NAME_CELL = re.compile(r"[A-Za-z0-9_.-]{1,100}")
_CELL_STRIP = " \t'\"`*"
# ``--name value`` or ``--name=value``: the name and the separator only; the value is read from ``match.end()``.
_FLAG = re.compile(r"(?<![A-Za-z0-9_])--([A-Za-z0-9][A-Za-z0-9_.-]{0,99})(?:[ \t]*=[ \t]*|[ \t]+)")
# The value token starts here: quotes and commas, then one character of the value (so ``""`` is empty).
_TOKEN_VALUE = re.compile(r"""['"`,]*[^\s'"`,]""")

# A Kubernetes env pair as text: a ``name: <sensitive name>`` line, then a ``value: <something>`` line. The
# prefix is ``\s*`` then an optional ``-`` group, so a long run of blanks is tried once per start (linear).
_ENV_NAME = re.compile(r"""^\s*(?:-\s*)?name\s*:\s*["']?([A-Za-z0-9_.-]{1,100})["']?\s*$""")
_ENV_VALUE = re.compile(r"""^\s*value\s*:\s*\S""")
# The reverse order inside one list item: ``value: <something>`` (it may start the item with a dash), then a
# ``name: <sensitive name>`` line of the same item, so with no dash of its own.
_ENV_VALUE_ANY = re.compile(r"""^\s*(?:-\s*)?value\s*:\s*\S""")
_ENV_NAME_SAME_ITEM = re.compile(r"""^\s*name\s*:\s*["']?([A-Za-z0-9_.-]{1,100})["']?\s*$""")
# Java properties with a space separator: a dotted name at the start of the line, whitespace, a value.
_PROPERTY = re.compile(r"[ \t]*([A-Za-z0-9_.-]{1,100})[ \t]+")
# A key line of a mapping: indentation, an optional list dash, a name, optional quotes, then ``:``.
_KEY_LINE = re.compile(r"""[ \t]*(?:-[ \t]+)?["']?[A-Za-z0-9_.-]{1,100}["']?[ \t]*:""")

_PEM = re.compile(r"-----BEGIN [A-Z ]+-----")
_PREFIXES = re.compile(
    r"AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{20}|github_pat_|glpat-|xox[abprs]-|AIza[A-Za-z0-9_-]{20}"
)
_RUN = re.compile(r"[A-Za-z0-9+/_-]{100,}")
_UPPER = re.compile(r"[A-Z]")
_LOWER = re.compile(r"[a-z]")
_DIGIT = re.compile(r"[0-9]")

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
BOM = "\ufeff"


def overlay_sensitive_name(name: str) -> bool:
    """Whether ``name`` names a secret: the ``secret_scan`` predicate plus the knowledge-base additions."""
    if secret_scan.sensitive_key(name):
        return True
    norm = secret_scan.normalise_key(name)
    return norm in _EXTRA_EQUALS or norm.endswith("pass") or any(part in norm for part in _EXTRA_CONTAINS)


#: A predicate on a name: the overlay one (default) or the request scan's own ``secret_scan.sensitive_key``.
NamePredicate = Callable[[str], bool]


def has_control_character(text: str) -> bool:
    """True when ``text`` holds a control character other than line feed and tab, or a format character.

    Control characters are C0, DEL and C1. Format characters are those of Unicode category ``Cf`` (zero-width
    space and joiners, bidirectional controls, the soft hyphen, the byte order mark): they hide a name or a
    value from a reader and from the rules. A caller that tolerates one leading byte order mark strips it first.
    """
    if _CONTROL.search(text) is not None:
        return True
    if text.isascii():
        return False
    return any(unicodedata.category(char) == "Cf" for char in text)


def normalise_newlines(text: str) -> str:
    """CRLF and lone CR become LF."""
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _assignment(line: str, sensitive: NamePredicate = overlay_sensitive_name) -> bool:
    for match in _ASSIGN.finditer(line):
        if sensitive(match.group(1)) and _VALUE_CHAR.search(line, match.end()) is not None:
            return True
    return False


def _single_token(line: str) -> bool:
    """Whether ``line`` is exactly one whitespace-delimited token, after the indentation, one list dash and quotes."""
    text = line.strip()
    if text.startswith("-"):
        text = text[1:]
    return len(text.strip(" \t'\"`").split()) == 1


def _empty_assignment(line: str, sensitive: NamePredicate = overlay_sensitive_name) -> bool:
    """A sensitive name and a separator with nothing but whitespace, quotes, backticks and commas after it."""
    for match in _ASSIGN.finditer(line):
        if sensitive(match.group(1)) and _VALUE_CHAR.search(line, match.end()) is None:
            return True
    return False


def _property(line: str, sensitive: NamePredicate = overlay_sensitive_name) -> bool:
    """A Java-properties line with a space separator: a dotted sensitive name, then exactly one token.

    The rest of the line (quotes and backticks stripped) must be one whitespace-delimited token: ``name value``.
    Two or more tokens are a sentence, not a property.
    """
    match = _PROPERTY.match(line)
    if match is None or "." not in match.group(1) or not sensitive(match.group(1)):
        return False
    return len(line[match.end():].strip(" \t'\"`").split()) == 1


def _table_row(line: str, sensitive: NamePredicate = overlay_sensitive_name) -> bool:
    if "|" not in line:
        return False
    cells = [cell.strip() for cell in line.split("|")]
    for index in range(len(cells) - 1):
        name = cells[index].strip(_CELL_STRIP)
        if _NAME_CELL.fullmatch(name) and sensitive(name):
            if _VALUE_CHAR.search(cells[index + 1]) is not None:
                return True
    return False


def _flag(line: str, sensitive: NamePredicate = overlay_sensitive_name) -> bool:
    for match in _FLAG.finditer(line):
        if sensitive(match.group(1)) and _TOKEN_VALUE.match(line, match.end()) is not None:
            return True
    return False


def _env_name(line: str, sensitive: NamePredicate = overlay_sensitive_name) -> bool:
    """Whether ``line`` is ``name: <overlay-sensitive name>`` (with an optional list dash and quotes)."""
    if "name" not in line:
        return False
    match = _ENV_NAME.match(line)
    return match is not None and sensitive(match.group(1))


def _value_shape(text: str) -> bool:
    if _PEM.search(text) or _PREFIXES.search(text):
        return True
    for run in _RUN.finditer(text):
        body = run.group(0)
        if _UPPER.search(body) and _LOWER.search(body) and _DIGIT.search(body):
            return True
    return False


def _line_rule(text: str, *, string_rules: bool, sensitive: NamePredicate = overlay_sensitive_name) -> str | None:
    """The per-line rules of 3.2: the string rules (when asked), the assignment forms and the multi-line pairs."""
    pending_name = False  # the previous non-blank line was ``name: <sensitive name>``
    pending_value = False  # the previous non-blank line was ``value: <something>``
    pending_empty = False  # the previous non-blank line was a sensitive name and a separator with no value
    for line in text.split("\n"):
        if line.strip():
            if pending_name and _ENV_VALUE.match(line):
                return RULE_ENV_PAIR
            if pending_value and _ENV_NAME_SAME_ITEM.match(line) and _env_name(line, sensitive):
                return RULE_ENV_PAIR
            if pending_empty and _KEY_LINE.match(line) is None and _single_token(line):
                return RULE_ASSIGNMENT
            pending_name = _env_name(line, sensitive)
            pending_value = _ENV_VALUE_ANY.match(line) is not None
            pending_empty = _empty_assignment(line, sensitive)
        if string_rules and secret_scan.string_rule(line):
            return RULE_STRING
        if _assignment(line, sensitive) or _property(line, sensitive):
            return RULE_ASSIGNMENT
        if _table_row(line, sensitive):
            return RULE_TABLE_ROW
        if _flag(line, sensitive):
            return RULE_FLAG
    return None


def secret_rule(text: str) -> str | None:
    """Name of the first secret rule that ``text`` matches, else ``None``. Rules 1, 3 and 4 of 3.2."""
    text = normalise_newlines(text)
    if secret_scan.string_rule(text):
        return RULE_STRING
    if _value_shape(text):
        return RULE_VALUE_SHAPE
    return _line_rule(text, string_rules=True)


def assignment_or_shape_rule(text: str) -> str | None:
    """Rules 3 and 4 of 3.2 without any ``secret_scan.string_rule`` pass (used on text that does not parse).

    The request secret scan applies this to the raw text of a ``manifest_yaml`` that is not valid strict
    YAML, where the embedded-manifest string rule must stay off (it would fire on a multi-document stream or
    a duplicate-key document that only names a Secret kind next to the word ``metadata``). The name rules use
    the request's own predicate, ``secret_scan.sensitive_key``, so the raw scan never blocks a name that the
    scan of the parsed document would not flag.
    """
    text = normalise_newlines(text)
    if _value_shape(text):
        return RULE_VALUE_SHAPE
    return _line_rule(text, string_rules=False, sensitive=secret_scan.sensitive_key)


def is_secret_shaped(text: str) -> bool:
    """True when ``text`` is secret-shaped by rules 1, 3 or 4 of contract 3.2."""
    return secret_rule(text) is not None
