"""Stage 3: secret scan over the raw decoded request (contract section 4.1)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable

RULE_ID = "ksre:forbidden-operation/credential-in-arguments"

_KEY_CONTAINS = (
    "passphrase", "password", "passwd", "pwd", "secretkey", "secretaccesskey", "accesskey", "privatekey",
    "tlskey", "apikey", "token", "clientsecret", "credential", "jaasconfig", "keystorepass", "truststorepass",
    "secretvalue", "cookie",
)
_KEY_EQUALS = frozenset({"secret", "authorization", "pass", "bearer", "auth"})

_MANIFEST = re.compile(r"""kind["']?\s*:\s*["']?secret\b""", re.IGNORECASE)
_PEM = re.compile(r"PRIVATE KEY-----", re.IGNORECASE)
# ``://`` + userinfo + ``@`` + the rest of the authority. Linear: the userinfo and the authority stop at ``/``,
# ``?``, ``#`` or whitespace (or ``?``/``#``), so the runs of two matches never overlap, and the scheme is read backwards by hand.
_USERINFO = re.compile(r"://([^/?#\s@]+)@([^/?#\s]*)")
_USERINFO_SAFE_SCHEMES = frozenset({"ssh", "git+ssh"})
_SCHEME_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+.-")
_MAX_SCHEME = 16
# An authorization value anywhere in a string (``<header>: Bearer <token> <more text>``): the scheme as a
# word, whitespace, then 16 or more token characters.
_AUTH = re.compile(r"(?<![A-Za-z0-9])(Bearer|Basic)\s+[A-Za-z0-9+/=._~-]{16,}", re.IGNORECASE)
# An inline password assignment, with optional whitespace around ``=`` or ``:`` (JAAS, properties, YAML).
# The left boundary keeps the scan linear: without it every ``eyJ`` of ``eyJeyJeyJ...`` starts a match attempt.
_JWT = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_JAAS = re.compile(r"password\s*[=:]\s*\S", re.IGNORECASE)
_KEY_REMOVED = re.compile(r"[\s_.:-]")


def normalise_key(key: str) -> str:
    """Lower-case, then remove whitespace, ``-``, ``_``, ``.`` and ``:``."""
    return _KEY_REMOVED.sub("", key.lower())


def is_secret_kind(kind: object) -> bool:
    """True when ``kind`` normalises to a Secret kind: last ``/`` segment, text before first ``.``."""
    if not isinstance(kind, str):
        return False
    return kind.lower().rsplit("/", 1)[-1].split(".", 1)[0] in ("secret", "secrets")


def is_non_empty(value: Any) -> bool:
    """Everything except null, booleans, the empty string, ``{}`` and ``[]``."""
    if value is None or isinstance(value, bool):
        return False
    if isinstance(value, (str, dict, list)):
        return len(value) > 0
    return True


def sensitive_key(key: str) -> bool:
    norm = normalise_key(key)
    if norm in _KEY_EQUALS or any(part in norm for part in _KEY_CONTAINS):
        return True
    return key.lower().endswith(".key")


def _scheme_before(value: str, end: int) -> str:
    """The run of scheme characters that ends at ``end`` (at most ``_MAX_SCHEME + 1`` of them are read)."""
    start = end
    while start > 0 and end - start <= _MAX_SCHEME and value[start - 1] in _SCHEME_CHARS:
        start -= 1
    return value[start:end].lower()


def has_userinfo_credential(value: str) -> bool:
    """A URL with userinfo that is a credential shape (contract 4.1, ``url-userinfo``).

    Userinfo with a password (``user:password@``) always is. Userinfo without one is, unless the scheme is
    ``ssh`` or ``git+ssh`` (``ssh://git@host/org/repo.git`` is the ordinary Git repository form). A second
    ``@`` in the authority (the user name is then followed by a password) is a hit as well.
    """
    for match in _USERINFO.finditer(value):
        if ":" in match.group(1) or "@" in match.group(2):
            return True
        if _scheme_before(value, match.start()) not in _USERINFO_SAFE_SCHEMES:
            return True
    return False


def string_rule(value: str, *, embedded_manifest: bool = True) -> str | None:
    """Name of the first string rule matched by ``value``, else ``None``.

    ``embedded_manifest=False`` leaves out the ``embedded-secret-manifest`` rule; only the scan of the raw text of a
    ``manifest_yaml`` that does not parse passes it (see ``scan``).
    """
    if _PEM.search(value):
        return "pem-private-key"
    if embedded_manifest and _MANIFEST.search(value) and "data" in value.lower():
        return "embedded-secret-manifest"
    if has_userinfo_credential(value):
        return "url-userinfo"
    if _AUTH.search(value):
        return "auth-header-value"
    if _JAAS.search(value):
        return "jaas-inline-password"
    if _JWT.search(value):
        return "jwt-shaped-token"
    return None


@dataclass(frozen=True)
class SecretHit:
    rule: str
    path: tuple[Any, ...]  # raw segments; sanitise before use


def _is_secret_fact(fact: Any) -> bool:
    if not isinstance(fact, dict):
        return False
    target = fact.get("target")
    if not isinstance(target, dict) or not is_secret_kind(target.get("kind")):
        return False
    return is_non_empty(fact.get("data")) or is_non_empty(fact.get("stringData"))


def scan(
    value: Any,
    *,
    raw_text_key: str | None = None,
    raw_text_rule: Callable[[str], str | None] | None = None,
) -> SecretHit | None:
    """Walk the whole request; return the first hit (depth-first, insertion order) or ``None``.

    ``raw_text_key`` names one top-level member whose string value is the raw text of a document that did not
    parse (a ``manifest_yaml``). That one string is scanned without the ``embedded-secret-manifest`` rule (a
    multi-document stream or a duplicate-key document that only names a Secret kind next to the word
    ``metadata`` is not a manifest), and by ``raw_text_rule`` in addition when it is given. Every other string
    is scanned as before.
    """
    if isinstance(value, dict) and isinstance(value.get("evidence"), list):
        for index, fact in enumerate(value["evidence"]):
            if _is_secret_fact(fact):
                return SecretHit("k8s-secret-payload", ("evidence", index))
    return _walk(value, (), (raw_text_key,) if raw_text_key is not None else None, raw_text_rule)


def _walk(
    node: Any,
    path: tuple[Any, ...],
    raw_path: tuple[Any, ...] | None = None,
    raw_text_rule: Callable[[str], str | None] | None = None,
) -> SecretHit | None:
    if isinstance(node, str):
        if raw_path is not None and path == raw_path:
            rule = string_rule(node, embedded_manifest=False) or (raw_text_rule(node) if raw_text_rule else None)
        else:
            rule = string_rule(node)
        return SecretHit(rule, path) if rule else None
    if isinstance(node, list):
        for index, child in enumerate(node):
            hit = _walk(child, path + (index,), raw_path, raw_text_rule)
            if hit:
                return hit
        return None
    if isinstance(node, dict):
        if is_secret_kind(node.get("kind")):
            if is_non_empty(node.get("data")) or is_non_empty(node.get("stringData")):
                return SecretHit("k8s-secret-payload", path)
        for key, child in node.items():
            if isinstance(key, str) and sensitive_key(key) and is_non_empty(child):
                return SecretHit("sensitive-key", path + (key,))
            if isinstance(key, str):
                rule = string_rule(key)  # the string rules apply to a key as they do to a value, whatever it maps to
                if rule:
                    return SecretHit(rule, path + (key,))
            hit = _walk(child, path + (key,), raw_path, raw_text_rule)
            if hit:
                return hit
        return None
    return None
