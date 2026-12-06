#!/usr/bin/env python3
"""Fail when the ontology pin is behind the ontology's published releases.

Standard library only. Run from the repository root: ``uv run python scripts/check_ontology_pin.py``.
Not part of the test suite (it uses the network). Exit codes:

* 0: the pin is a release at or above the minimum; or the pin is an unreleased commit and the
  ontology repository has published neither a GitHub release nor a tag on the pin's minor line (the
  version with the pin's major and minor and patch 0, or any later version, and never below the
  minimum); or the network or API is unavailable (a warning is printed, never a failure).
* 1: the pin version is below the minimum release, or the pin is an unreleased commit while the
  ontology has published a release or tag at or above that line. Move the pin to the published
  release and its published bundle digest (this is the intended CI failure once 0.3.x is released).
* 2: the pin file or the minimum cannot be read (a repository error, not a network problem).

The default-branch ``pyproject.toml`` version is deliberately not a signal: it already says 0.3.0
for the merged, unreleased commit this repository pins.

An optional ``GITHUB_TOKEN`` environment variable is sent to ``api.github.com`` only, and never printed.
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

ROOT = Path(__file__).resolve().parent.parent
PIN_PATH = ROOT / "src" / "ksre_verifier" / "ontology_pin.json"
PIN_MODULE = ROOT / "src" / "ksre_verifier" / "pin.py"

# A semantic version, optionally with a ``v`` and optionally behind a prefix that ends in ``-``, ``_`` or ``/``
# (``0.3.1``, ``v0.3.1``, ``ksre-v0.3.1``). Anything after the patch number (a pre-release such as
# ``0.3.1-rc.1``) is not a release, and neither is a prefix that names a pre-release channel.
_VERSION = re.compile(r"^(?:([A-Za-z][A-Za-z0-9._/-]*)[-_/])?v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
_PRERELEASE_WORDS = frozenset({"rc", "nightly", "dev", "alpha", "beta", "pre", "snapshot"})
_WORDS = re.compile(r"[A-Za-z]+")
_REPOSITORY = re.compile(r"^https://github\.com/([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+?)(?:\.git)?/?$")
TIMEOUT_SECONDS = 20


@dataclass(frozen=True)
class Outcome:
    code: int
    message: str


def parse_version(text: object) -> tuple[int, int, int] | None:
    """``0.3.0``, ``v0.3.0`` or ``ksre-v0.3.0`` -> ``(0, 3, 0)``; anything else (including pre-releases) -> ``None``."""
    if not isinstance(text, str):
        return None
    match = _VERSION.match(text.strip())
    if match is None:
        return None
    prefix = match.group(1) or ""
    if any(word.lower() in _PRERELEASE_WORDS for word in _WORDS.findall(prefix)):
        return None
    return int(match.group(2)), int(match.group(3)), int(match.group(4))


def decide(
    pin: dict[str, Any],
    minimum: str,
    release_versions: Iterable[str],
    tag_versions: Iterable[str],
    unavailable: tuple[str, ...] = (),
) -> Outcome:
    """Pure decision. ``*_versions`` are raw names (``v0.3.0``); unparsable names are ignored."""
    floor = parse_version(minimum)
    if floor is None:
        return Outcome(2, "the minimum ontology release is not a version")
    pinned = parse_version(pin.get("version"))
    if pinned is None:
        return Outcome(2, "the pin version is not a version")
    if pinned < floor:
        return Outcome(1, f"FAIL: the ontology pin {pin.get('version')} is below the minimum release {minimum}.")
    if pin.get("pin_status") == "release":
        return Outcome(0, f"ok: the pin is a release ({pin.get('version')}) at or above the minimum {minimum}")

    line = max(floor, (pinned[0], pinned[1], 0))  # the pin's minor line: 0.3.x for a pin at 0.3.0
    signals = []
    for label, names in (("release", release_versions), ("tag", tag_versions)):
        landed = sorted(v for v in (parse_version(n) for n in names) if v is not None and v >= line)
        if landed:
            signals.append(f"{label} {'.'.join(map(str, landed[-1]))}")
    if signals:
        return Outcome(
            1,
            f"FAIL: the ontology pin is '{pin.get('pin_status')}' at {pin.get('version')}, but the ontology has published "
            f"{', '.join(signals)}. Move the pin to the published release and its published bundle digest.",
        )
    if unavailable:
        return Outcome(0, f"warning: could not check {', '.join(unavailable)}; not failing. The pin is an unreleased commit at {pin.get('version')}.")
    return Outcome(0, f"ok: the pin is the unreleased commit at {pin.get('version')} and the ontology has published no release or tag from {'.'.join(map(str, line))}")


def read_minimum(source: str) -> str | None:
    match = re.search(r'^MINIMUM_ONTOLOGY_RELEASE\s*=\s*"([^"]+)"', source, re.MULTILINE)
    return match.group(1) if match else None


def repository_parts(repository: object) -> tuple[str, str] | None:
    match = _REPOSITORY.match(repository) if isinstance(repository, str) else None
    return (match.group(1), match.group(2)) if match else None


Fetch = Callable[[str, bool], Any]


def _fetch(url: str, with_token: bool) -> bytes:
    headers = {"User-Agent": "kafka-sre-verifier-pin-check", "Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN")
    if token and with_token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310 (fixed https GitHub URLs)
        return response.read(2_000_000)


PAGE_SIZE = 100
MAX_PAGES = 20  # at most 2000 releases or tags: far more than the ontology will ever publish


def _paged(api: str, collection: str, fetch: Fetch) -> list[Any]:
    """Every item of a GitHub list endpoint, page by page, until a short page or ``MAX_PAGES``."""
    items: list[Any] = []
    for page in range(1, MAX_PAGES + 1):
        data = json.loads(fetch(f"{api}/{collection}?per_page={PAGE_SIZE}&page={page}", True))
        if not isinstance(data, list):
            raise ValueError("unexpected reply")
        items.extend(data)
        if len(data) < PAGE_SIZE:
            break
    return items


def discover(owner: str, repo: str, fetch: Fetch = _fetch) -> tuple[list[str], list[str], tuple[str, ...]]:
    """Query the two public signals. A signal that cannot be read is reported in the last element."""
    api = f"https://api.github.com/repos/{owner}/{repo}"
    unavailable: list[str] = []
    releases: list[str] = []
    tags: list[str] = []
    try:
        data = _paged(api, "releases", fetch)
        releases = [r["tag_name"] for r in data if isinstance(r, dict) and not r.get("prerelease") and not r.get("draft") and "tag_name" in r]
    except Exception:
        unavailable.append("releases")
    try:
        data = _paged(api, "tags", fetch)
        tags = [t["name"] for t in data if isinstance(t, dict) and "name" in t]
    except Exception:
        unavailable.append("tags")
    return releases, tags, tuple(unavailable)


def main() -> int:
    try:
        pin = json.loads(PIN_PATH.read_text(encoding="utf-8"))
        minimum = read_minimum(PIN_MODULE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        print("error: cannot read the pin file or the minimum release", file=sys.stderr)
        return 2
    parts = repository_parts(pin.get("repository"))
    if minimum is None or parts is None:
        print("error: the pin repository or the minimum release is not valid", file=sys.stderr)
        return 2
    releases, tags, unavailable = discover(*parts)
    outcome = decide(pin, minimum, releases, tags, unavailable)
    print(outcome.message, file=sys.stderr if outcome.code else sys.stdout)
    return outcome.code


if __name__ == "__main__":
    raise SystemExit(main())
