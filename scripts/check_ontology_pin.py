#!/usr/bin/env python3
"""Verify the ontology pin against the ontology's published releases.

Standard library only. Run from the repository root: ``uv run python scripts/check_ontology_pin.py``.
Not part of the test suite (it uses the network). Exit codes:

* 0: the pin is a release at or above the minimum, its ``release_tag`` is a published GitHub release that names
  the pin version, the tag resolves to the pinned commit, and the bundle digest published in
  ``contract-manifest.json`` at that commit equals the pinned digest; or the pin is an unreleased commit, the
  ontology repository has published neither a GitHub release nor a tag on the pin's minor line (the version with
  the pin's major and minor and patch 0, or any later version, and never below the minimum) and the bundle digest
  published in ``contract-manifest.json`` at the pinned commit equals the pinned digest; or a fact could not be
  fetched (network error, rate limit, unexpected reply) and nothing else failed (a warning naming it is printed,
  never a failure).
* 1: the pin version is below the minimum release; or a release pin names a tag that is not a published release,
  does not name the pin version, resolves to another commit, or whose published digest differs from the pin, or the
  tag or the manifest does not exist (HTTP 404, or 422 for the tag); or the pin is an unreleased commit while the
  ontology has published a release or tag at or above that line (move the pin to the published release and its
  published bundle digest), or the bundle digest published at the pinned commit differs from the pin, or no
  ``contract-manifest.json`` exists at that commit.
* 2: the pin file or the minimum cannot be read (a repository error, not a network problem).

The default-branch ``pyproject.toml`` version is deliberately not a signal: the default branch can run ahead of the
last release, so it says nothing about what has been published.

An optional ``GITHUB_TOKEN`` environment variable is sent to ``api.github.com`` only (a redirect to any other host or
to plain http is refused), and never printed.
"""

from __future__ import annotations

import base64
import json
import os
import re
import sys
import urllib.error
import urllib.parse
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
_TAG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
_COMMIT = re.compile(r"^[0-9a-f]{40}$")
TIMEOUT_SECONDS = 20
NOT_FOUND = "not-found"  # a definite absence (HTTP 404, or 422 for a tag), as opposed to None (could not be read)
API_HOST = "api.github.com"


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


@dataclass(frozen=True)
class ReleaseFacts:
    """What the published ontology says about a release pin. ``None`` means the fact could not be read;
    ``NOT_FOUND`` means GitHub answered that it does not exist."""

    tag_commit: str | None = None
    manifest_digest: str | None = None


def _release_outcome(pin: dict[str, Any], release_versions: Iterable[str], unavailable: tuple[str, ...], facts: ReleaseFacts | None) -> Outcome:
    version, tag, commit, digest = pin.get("version"), pin.get("release_tag"), pin.get("git_commit"), pin.get("bundle_digest")
    if parse_version(tag) is None or parse_version(tag) != parse_version(version):
        return Outcome(1, f"FAIL: the release tag {tag!r} does not name the pin version {version}; a release pin needs the tag of the published release.")
    if not isinstance(commit, str) or _COMMIT.match(commit) is None:
        return Outcome(1, f"FAIL: the pinned commit {commit!r} is not a full commit SHA.")
    facts = facts or ReleaseFacts()
    failures: list[str] = []
    missing: list[str] = []
    if "releases" in unavailable:
        missing.append("the published releases")
    elif tag not in set(release_versions):
        failures.append(f"the release tag {tag} is not a published release of the ontology")
    if facts.tag_commit == NOT_FOUND:
        failures.append(f"the release tag {tag} does not exist in the ontology repository")
    elif facts.tag_commit is None:
        missing.append(f"the commit of tag {tag}")
    elif facts.tag_commit != commit:
        failures.append(f"the release tag {tag} resolves to commit {facts.tag_commit}, but the pin is commit {commit}")
    if facts.manifest_digest == NOT_FOUND:
        failures.append(f"no contract-manifest.json is published at commit {commit}")
    elif facts.manifest_digest is None:
        missing.append(f"the bundle digest published at commit {commit}")
    elif facts.manifest_digest != digest:
        failures.append(f"the bundle digest published at commit {commit} is {facts.manifest_digest}, but the pin is {digest}")
    if failures:
        return Outcome(1, "FAIL: " + "; ".join(failures) + ". Move the pin to the published release, its commit and its published bundle digest.")
    if missing:
        return Outcome(0, f"warning: could not check {', '.join(missing)}; not failing. The pin is release {tag} at {version}.")
    return Outcome(0, f"ok: the pin is release {tag} at {version}; its commit {commit} and bundle digest {digest} are verified against the published release")


def decide(
    pin: dict[str, Any],
    minimum: str,
    release_versions: Iterable[str],
    tag_versions: Iterable[str],
    unavailable: tuple[str, ...] = (),
    facts: ReleaseFacts | None = None,
) -> Outcome:
    """Pure decision. ``*_versions`` are raw names (``v0.3.0``); unparsable names are ignored.

    ``facts`` holds the tag commit (a release pin only) and the digest published at the pinned commit (both kinds
    of pin). An unreleased-commit pin given no ``facts`` is decided from the published lines alone."""
    floor = parse_version(minimum)
    if floor is None:
        return Outcome(2, "the minimum ontology release is not a version")
    pinned = parse_version(pin.get("version"))
    if pinned is None:
        return Outcome(2, "the pin version is not a version")
    if pinned < floor:
        return Outcome(1, f"FAIL: the ontology pin {pin.get('version')} is below the minimum release {minimum}.")
    if pin.get("pin_status") == "release":
        return _release_outcome(pin, release_versions, unavailable, facts)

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
    commit, digest = pin.get("git_commit"), pin.get("bundle_digest")
    missing = list(unavailable)
    verified = ""
    if facts is not None:
        if not isinstance(commit, str) or _COMMIT.match(commit) is None:
            return Outcome(1, f"FAIL: the pinned commit {commit!r} is not a full commit SHA.")
        if facts.manifest_digest == NOT_FOUND:
            return Outcome(1, f"FAIL: no contract-manifest.json is published at commit {commit}. Pin a commit of the ontology that publishes its bundle digest.")
        if facts.manifest_digest is None:
            missing.append(f"the bundle digest published at commit {commit}")
        elif facts.manifest_digest != digest:
            return Outcome(
                1,
                f"FAIL: the bundle digest published at commit {commit} is {facts.manifest_digest}, but the pin is {digest}. "
                "Pin the bundle digest that commit publishes.",
            )
        else:
            verified = f"; its commit {commit} publishes the pinned bundle digest {digest}"
    if missing:
        return Outcome(0, f"warning: could not check {', '.join(missing)}; not failing. The pin is an unreleased commit at {pin.get('version')}.")
    return Outcome(0, f"ok: the pin is the unreleased commit at {pin.get('version')} and the ontology has published no release or tag from {'.'.join(map(str, line))}{verified}")


def read_minimum(source: str) -> str | None:
    match = re.search(r'^MINIMUM_ONTOLOGY_RELEASE\s*=\s*"([^"]+)"', source, re.MULTILINE)
    return match.group(1) if match else None


def repository_parts(repository: object) -> tuple[str, str] | None:
    match = _REPOSITORY.match(repository) if isinstance(repository, str) else None
    return (match.group(1), match.group(2)) if match else None


Fetch = Callable[[str, bool], Any]


def _is_api_url(url: str) -> bool:
    parts = urllib.parse.urlsplit(url)
    try:
        port = parts.port
    except ValueError:
        return False
    return (
        parts.scheme == "https"
        and parts.hostname == API_HOST
        and port in (None, 443)
        and parts.username is None
        and parts.password is None
    )


class _ApiOnlyRedirects(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to https on api.github.com (GitHub answers a renamed repository with one), so the token never leaves it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        if not _is_api_url(newurl):
            raise urllib.error.HTTPError(req.full_url, code, "redirect to a host other than the GitHub API refused", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_ApiOnlyRedirects())


def _open(request: urllib.request.Request, timeout: float) -> Any:
    return _OPENER.open(request, timeout=timeout)


def _fetch(url: str, with_token: bool) -> bytes:
    if not _is_api_url(url):
        raise ValueError("refusing to request a URL that is not on the GitHub API")
    headers = {"User-Agent": "kafka-sre-verifier-pin-check", "Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN")
    if token and with_token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers)
    with _open(request, TIMEOUT_SECONDS) as response:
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


def discover(owner: str, repo: str, fetch: Fetch = _fetch, with_tags: bool = True) -> tuple[list[str], list[str], tuple[str, ...]]:
    """Query the public signals (tags only when ``with_tags``). A signal that cannot be read is reported in the last element."""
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
        data = _paged(api, "tags", fetch) if with_tags else []
        tags = [t["name"] for t in data if isinstance(t, dict) and "name" in t]
    except Exception:
        unavailable.append("tags")
    return releases, tags, tuple(unavailable)


def _absent(error: Exception, *statuses: int) -> bool:
    return isinstance(error, urllib.error.HTTPError) and error.code in statuses


def release_facts(owner: str, repo: str, pin: dict[str, Any], fetch: Fetch = _fetch) -> ReleaseFacts:
    """The commit the pinned tag resolves to and the digest published at the pinned commit.

    Whatever cannot be read is ``None``; a definite absence (404, or 422 for the tag) is ``NOT_FOUND``."""
    tag, commit = pin.get("release_tag"), pin.get("git_commit")
    api = f"https://api.github.com/repos/{owner}/{repo}"
    tag_commit = digest = None
    if isinstance(tag, str) and _TAG.match(tag):
        try:
            sha = json.loads(fetch(f"{api}/commits/tags/{urllib.parse.quote(tag, safe='')}", True)).get("sha")
            tag_commit = sha if isinstance(sha, str) and _COMMIT.match(sha) else None
        except Exception as error:
            tag_commit = NOT_FOUND if _absent(error, 404, 422) else None
    if isinstance(commit, str) and _COMMIT.match(commit):
        try:
            reply = json.loads(fetch(f"{api}/contents/contract-manifest.json?ref={urllib.parse.quote(commit, safe='')}", True))
            manifest = json.loads(base64.b64decode(reply["content"]))
            value = manifest.get("digest")
            digest = value if isinstance(value, str) else None
        except Exception as error:
            digest = NOT_FOUND if _absent(error, 404) else None
    return ReleaseFacts(tag_commit, digest)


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
    if pin.get("pin_status") == "release":
        releases, tags, unavailable = discover(*parts, with_tags=False)
        outcome = decide(pin, minimum, releases, tags, unavailable, release_facts(*parts, pin))
    else:
        releases, tags, unavailable = discover(*parts)
        # No tag exists for an unreleased commit: only the digest published at the pinned commit is read.
        outcome = decide(pin, minimum, releases, tags, unavailable, release_facts(*parts, {**pin, "release_tag": None}))
    print(outcome.message, file=sys.stderr if outcome.code else sys.stdout)
    return outcome.code


if __name__ == "__main__":
    raise SystemExit(main())
