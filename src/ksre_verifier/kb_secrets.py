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

_PEM = re.compile(r"-----BEGIN [A-Z ]+-----")
_PREFIXES = re.compile(
    r"AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{20}|github_pat_|glpat-|xox[abprs]-|AIza[A-Za-z0-9_-]{20}"
)
_RUN = re.compile(r"[A-Za-z0-9+/_-]{100,}")
_UPPER = re.compile(r"[A-Z]")
_LOWER = re.compile(r"[a-z]")
_DIGIT = re.compile(r"[0-9]")

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def overlay_sensitive_name(name: str) -> bool:
    """Whether ``name`` names a secret: the ``secret_scan`` predicate plus the knowledge-base additions."""
    if secret_scan.sensitive_key(name):
        return True
    norm = secret_scan.normalise_key(name)
    return norm in _EXTRA_EQUALS or any(part in norm for part in _EXTRA_CONTAINS)


def has_control_character(text: str) -> bool:
    """True when ``text`` holds a control character other than line feed and tab (C0, DEL and C1)."""
    return _CONTROL.search(text) is not None


def normalise_newlines(text: str) -> str:
    """CRLF and lone CR become LF."""
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _assignment(line: str) -> bool:
    for match in _ASSIGN.finditer(line):
        if overlay_sensitive_name(match.group(1)) and _VALUE_CHAR.search(line, match.end()) is not None:
            return True
    return False


def _table_row(line: str) -> bool:
    if "|" not in line:
        return False
    cells = [cell.strip() for cell in line.split("|")]
    for index in range(len(cells) - 1):
        name = cells[index].strip(_CELL_STRIP)
        if _NAME_CELL.fullmatch(name) and overlay_sensitive_name(name):
            if _VALUE_CHAR.search(cells[index + 1]) is not None:
                return True
    return False


def _flag(line: str) -> bool:
    for match in _FLAG.finditer(line):
        if overlay_sensitive_name(match.group(1)) and _TOKEN_VALUE.match(line, match.end()) is not None:
            return True
    return False


def _env_name(line: str) -> bool:
    """Whether ``line`` is ``name: <overlay-sensitive name>`` (with an optional list dash and quotes)."""
    if "name" not in line:
        return False
    match = _ENV_NAME.match(line)
    return match is not None and overlay_sensitive_name(match.group(1))


def _value_shape(text: str) -> bool:
    if _PEM.search(text) or _PREFIXES.search(text):
        return True
    for run in _RUN.finditer(text):
        body = run.group(0)
        if _UPPER.search(body) and _LOWER.search(body) and _DIGIT.search(body):
            return True
    return False


def secret_rule(text: str) -> str | None:
    """Name of the first secret rule that ``text`` matches, else ``None``. Rules 1, 3 and 4 of 3.2."""
    text = normalise_newlines(text)
    if secret_scan.string_rule(text):
        return RULE_STRING
    if _value_shape(text):
        return RULE_VALUE_SHAPE
    pending = False  # the previous non-blank line was ``name: <sensitive name>``
    for line in text.split("\n"):
        if line.strip():
            if pending and _ENV_VALUE.match(line):
                return RULE_ENV_PAIR
            pending = _env_name(line)
        if secret_scan.string_rule(line):
            return RULE_STRING
        if _assignment(line):
            return RULE_ASSIGNMENT
        if _table_row(line):
            return RULE_TABLE_ROW
        if _flag(line):
            return RULE_FLAG
    return None


def is_secret_shaped(text: str) -> bool:
    """True when ``text`` is secret-shaped by rules 1, 3 or 4 of contract 3.2."""
    return secret_rule(text) is not None
