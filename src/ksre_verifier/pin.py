"""The ontology pin: single source of truth for which ontology version is verified against."""

from __future__ import annotations

import json
import re
from functools import cache
from importlib import resources
from typing import Any

#: Lowest ontology version that may be pinned as a release. Code constant, not a pin field.
MINIMUM_ONTOLOGY_RELEASE = "0.3.0"

PIN_FIELDS = (
    "package",
    "repository",
    "version",
    "git_commit",
    "release_tag",
    "bundle_digest",
    "pin_status",
)

#: Fields echoed in every envelope under ``ontology``.
ENVELOPE_FIELDS = PIN_FIELDS

PIN_STATUSES = ("release", "unreleased-commit")

_SEMVER = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
_COMMIT = re.compile(r"[0-9a-f]{40}")
DIGEST_PATTERN = r"^sha256:[0-9a-f]{64}$"
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


class PinError(Exception):
    """The pin file is invalid. The message is static."""


def parse_semver(value: object) -> tuple[int, int, int]:
    """Parse ``MAJOR.MINOR.PATCH`` into an integer triple; raise ``ValueError`` otherwise."""
    if not isinstance(value, str):
        raise ValueError("version must be a string")
    match = _SEMVER.match(value)
    if match is None or value.endswith("\n"):
        raise ValueError("version must be MAJOR.MINOR.PATCH")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def compare_versions(left: str, right: str) -> int:
    """Return -1, 0 or 1 comparing two versions as integer triples (0.10.0 > 0.3.0)."""
    a, b = parse_semver(left), parse_semver(right)
    return (a > b) - (a < b)


def validate_pin(pin: Any) -> None:
    """Raise ``PinError`` unless ``pin`` satisfies the contract section 9 rules."""
    if not isinstance(pin, dict) or set(pin) != set(PIN_FIELDS):
        raise PinError("pin file has wrong fields")
    for name in ("package", "repository", "version", "git_commit", "pin_status"):
        if not isinstance(pin[name], str) or not pin[name]:
            raise PinError("pin file has an invalid field")
    try:
        version = parse_semver(pin["version"])
    except ValueError as exc:
        raise PinError("pin version is not a semantic version") from exc
    if _COMMIT.fullmatch(pin["git_commit"]) is None:
        raise PinError("pin git_commit is not a full commit SHA")
    if version < parse_semver(MINIMUM_ONTOLOGY_RELEASE):
        raise PinError("pin version is below the minimum ontology release")
    digest = pin["bundle_digest"]
    if not isinstance(digest, str) or _DIGEST.fullmatch(digest) is None:
        raise PinError("pin bundle_digest is not sha256:<64 lowercase hex>")
    status, tag = pin["pin_status"], pin["release_tag"]
    if status == "release":
        if not isinstance(tag, str) or not tag:
            raise PinError("release pin requires a release tag")
    elif status == "unreleased-commit":
        if tag is not None:
            raise PinError("an unreleased-commit pin has no release tag")
    else:
        raise PinError("pin_status must be release or unreleased-commit")


@cache
def _load_pin_text() -> str:
    return (resources.files("ksre_verifier") / "ontology_pin.json").read_text(encoding="utf-8")


def load_pin() -> dict[str, Any]:
    """Return a fresh, validated copy of the packaged pin."""
    try:
        pin = json.loads(_load_pin_text())
    except (OSError, ValueError) as exc:
        raise PinError("pin file cannot be read") from exc
    validate_pin(pin)
    return pin


def envelope_block(pin: dict[str, Any]) -> dict[str, Any]:
    """The ``ontology`` object carried by every envelope."""
    return {name: pin[name] for name in ENVELOPE_FIELDS}
