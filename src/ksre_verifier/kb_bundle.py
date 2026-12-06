"""Strict, offline, read-only loader of a checksummed public bundle (contract 2).

``load_bundle`` reads a bundle directory with the read rule of ``kb_fs``, verifies all of it (the
checksums, the shape, the licence fields, the facts block, every frame and the index) and builds an
immutable result. Any verification failure raises ``BundleRejected`` with a code from ``REASONS``;
the exception carries no path and no content, and no chained exception. A frame that verified but
cannot be served (unknown collector, secret-shaped text, a record that does not validate) is refused
and counted; it never rejects the bundle.

Verification without a pin shows only that the bundle agrees with itself. ``Bundle.known_release``
says whether the manifest digest is in the small table of known releases that the package ships.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from functools import cache
from importlib import resources
from types import MappingProxyType
from typing import Any, Final, Iterable, Mapping

from . import kb_fs
from .kb_records import (
    MAX_TEXT,
    PROVENANCE_PUBLIC,
    KbRecord,
    RecordSource,
    UpstreamSource,
    is_servable,
)
from .kb_secrets import has_control_character, is_secret_shaped

BUNDLE_FORMAT: Final = "kafka-sre-public-bundle/1"
INDEX_FORMAT: Final = "kafka-sre-public-bundle/kb-index/1"
MANIFEST_PATH: Final = "manifest.json"
SUMS_PATH: Final = "SHA256SUMS"
KAFKA_FRAMES: Final = "facts/fact_frames.kafka.jsonl"
STRIMZI_FRAMES: Final = "facts/fact_frames.strimzi.jsonl"
INDEX_PATH: Final = "facts/kb_index.json"
FRAME_SCHEMA_PATH: Final = "facts/fact-frame.schema.json"
CONFIG_PATH: Final = "catalogues/kafka_config.json"
FRAME_FILES: Final = {"kafka": KAFKA_FRAMES, "strimzi": STRIMZI_FRAMES}
UPSTREAM_COMPONENTS: Final = ("kafka", "strimzi", "argocd", "kubernetes")
ROLES: Final = (
    "catalogue", "schema_slice", "fact_frames", "kb_index", "frame_schema", "notice", "licence", "upstream_notice",
)
OWN_ROLES: Final = ("licence", "notice", "frame_schema", "kb_index")
OWN_LICENCE: Final = "Apache-2.0"

REQUIRED_FIELDS: Final = (
    "format", "name", "bundle_version", "upstream", "extra_sources", "ontology", "inputs", "artifacts", "counts",
    "bundle_sha256", "facts", "content_sources",
)
FRAME_FIELDS: Final = frozenset(
    {"id", "kind", "component", "version", "condition", "title", "claim", "sources", "required_collector", "collector_rule"}
)
SOURCE_FIELDS: Final = frozenset({"source", "path", "commit", "repo"})

#: The closed set of rejection codes.
REASONS: Final = frozenset(
    {
        "platform", "root-unopenable", "manifest-unreadable", "manifest-malformed", "manifest-not-canonical",
        "manifest-fields", "unsupported-format", "manifest-name", "manifest-version", "manifest-upstream",
        "manifest-counts", "artifact-entry", "artifact-path", "artifact-duplicate", "artifact-order",
        "artifact-case-collision", "artifact-reserved", "limits", "artifact-unreadable", "artifact-size",
        "artifact-hash", "tree-unlistable", "tree-link", "tree-special", "tree-extra", "tree-missing", "bundle-hash",
        "sums-unreadable", "sums-mismatch", "shape-role", "shape-count", "shape-path", "catalogue-config",
        "content-sources", "licences", "facts-sources", "facts-block", "frames-encoding", "frames-canonical",
        "frames-fields", "frames-component", "frames-version", "frames-sources", "frames-id", "frames-order",
        "frames-counts", "index-mismatch", "release-table", "internal",
    }
)


class BundleRejected(Exception):
    """The bundle failed verification. ``reason`` is one of ``REASONS``; the message is the code only."""

    def __init__(self, reason: str) -> None:
        if reason not in REASONS:
            reason = "internal"
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Limits:
    """Bounds of a bundle (contract 2.1). Injectable so that a test can use small ones."""

    max_artifacts: int = 4096
    max_artifact_bytes: int = 64 * 1024 * 1024
    max_total_bytes: int = 256 * 1024 * 1024
    max_manifest_bytes: int = 8 * 1024 * 1024
    max_sums_bytes: int = 1024 * 1024
    max_entries: int = 16384


DEFAULT_LIMITS: Final = Limits()


@dataclass(frozen=True)
class RefusedCounts:
    secret_shaped: int = 0
    unknown_collector: int = 0
    unservable: int = 0


@dataclass(frozen=True)
class Bundle:
    """A verified bundle. Everything in it is immutable."""

    name: str
    bundle_version: str
    manifest_sha256: str
    bundle_sha256: str
    known_release: bool
    components: Mapping[str, str]  # ``kafka`` and ``strimzi`` to the pinned upstream version
    frames_verified: int
    records: tuple[KbRecord, ...]  # served frames, kafka file first, each file in id order
    refused: RefusedCounts
    by_config_key: Mapping[str, tuple[str, ...]]  # served frames only
    by_collector: Mapping[str, tuple[str, ...]]  # served frames only

    @property
    def frames_served(self) -> int:
        return len(self.records)


# --------------------------------------------------------------------------------------------
# small helpers


def _reject(reason: str) -> BundleRejected:
    return BundleRejected(reason)


def _is_count(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _non_empty_str(value: object) -> bool:
    return isinstance(value, str) and bool(value)


_SHA256 = re.compile(r"[0-9a-f]{64}")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}")
# The semantic version expression of the reference verifier, unchanged (``\d`` is Unicode ``\d`` there as well).
_SEMVER = re.compile(
    r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?"
)
# A version string that reaches a response: a short token, never free text.
_UPSTREAM_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+-]{0,31}")
MAX_BUNDLE_VERSION = 64
_TOKEN = re.compile(r"[\w.\-]+")
_FRAMES_NAME = re.compile(r"facts/fact_frames\.([a-z0-9]+)\.jsonl")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _no_constant(name: str) -> Any:
    raise ValueError("non-finite number")


def _strict_loads(data: bytes) -> Any:
    """UTF-8, JSON, no duplicate key, no NaN or Infinity. Raises ``ValueError`` (``RecursionError`` is mapped too)."""
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    except RecursionError:
        raise ValueError("too deep") from None


def canonical_manifest_bytes(value: Any) -> bytes:
    """The canonical serialization of the bundle's JSON files (contract 2.2 rule 2)."""
    return (json.dumps(value, indent=1, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")


def frame_line(frame: Any) -> bytes:
    """The canonical line of a frame, with its line feed."""
    text = json.dumps(frame, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return (text + "\n").encode("utf-8")


def sums_text(entries: Iterable[tuple[str, str]]) -> str:
    """``entries`` are ``(sha256, path)``; the lines ``<sha256>  <path>`` in path order."""
    return "".join(f"{sha}  {path}\n" for sha, path in sorted(entries, key=lambda item: item[1]))


# --------------------------------------------------------------------------------------------
# rule 2 and the manifest-level checks (rules 3, 4, 9, 10, 11), callable on a parsed manifest


def parse_manifest_bytes(data: bytes) -> dict[str, Any]:
    """Rule 2: parse strictly and require the canonical serialization. Raises ``BundleRejected``."""
    try:
        manifest = _strict_loads(data)
    except (ValueError, UnicodeDecodeError):
        raise _reject("manifest-malformed") from None
    if not isinstance(manifest, dict):
        raise _reject("manifest-malformed")
    try:
        canonical = canonical_manifest_bytes(manifest)
    except (ValueError, TypeError, UnicodeEncodeError, RecursionError):
        raise _reject("manifest-not-canonical") from None
    if canonical != data:
        raise _reject("manifest-not-canonical")
    return manifest


def check_manifest_fields(manifest: Mapping[str, Any]) -> None:
    """Rules 3 and 4: the required fields, their shapes, and the artifact entries and paths."""
    for field in REQUIRED_FIELDS:
        if field not in manifest:
            raise _reject("manifest-fields")
    if manifest["format"] != BUNDLE_FORMAT:
        raise _reject("unsupported-format")
    name = manifest["name"]
    if not isinstance(name, str) or _NAME.fullmatch(name) is None:
        raise _reject("manifest-name")
    version = manifest["bundle_version"]
    if not isinstance(version, str) or len(version) > MAX_BUNDLE_VERSION or _SEMVER.fullmatch(version) is None:
        raise _reject("manifest-version")
    for field in ("inputs", "upstream", "ontology", "extra_sources"):
        if not isinstance(manifest[field], dict):
            raise _reject("manifest-fields")
    upstream = manifest["upstream"]
    for component in UPSTREAM_COMPONENTS:
        item = upstream.get(component)
        if not isinstance(item, dict) or not all(_non_empty_str(item.get(key)) for key in ("version", "repo", "commit")):
            raise _reject("manifest-upstream")
    for item in upstream.values():  # every upstream entry that names a version, not only the four components
        if isinstance(item, dict) and "version" in item:
            version_text = item["version"]
            if not isinstance(version_text, str) or _UPSTREAM_VERSION.fullmatch(version_text) is None:
                raise _reject("manifest-upstream")
    counts = manifest["counts"]
    if not isinstance(counts, dict) or not all(_is_count(value) for value in counts.values()):
        raise _reject("manifest-counts")
    if not _non_empty_str(manifest["bundle_sha256"]) or _SHA256.fullmatch(manifest["bundle_sha256"]) is None:
        raise _reject("manifest-fields")
    artifacts = manifest["artifacts"]
    if not isinstance(artifacts, list):
        raise _reject("artifact-entry")
    paths: list[str] = []
    for entry in artifacts:
        if not isinstance(entry, dict):
            raise _reject("artifact-entry")
        path, sha, size, role, licences = (entry.get(key) for key in ("path", "sha256", "bytes", "role", "licences"))
        if not (isinstance(path, str) and isinstance(sha, str) and _SHA256.fullmatch(sha) and _is_count(size)
                and isinstance(role, str) and isinstance(licences, list) and licences
                and all(_non_empty_str(item) for item in licences)):
            raise _reject("artifact-entry")
        if not kb_fs.is_relative_path(path):
            raise _reject("artifact-path")
        if path in (MANIFEST_PATH, SUMS_PATH):
            raise _reject("artifact-reserved")
        paths.append(path)
    if len(set(paths)) != len(paths):
        raise _reject("artifact-duplicate")
    if paths != sorted(paths):
        raise _reject("artifact-order")
    if len({path.casefold() for path in paths}) != len(paths):
        raise _reject("artifact-case-collision")


def _roles(manifest: Mapping[str, Any]) -> dict[str, list[str]]:
    roles: dict[str, list[str]] = {}
    for entry in manifest["artifacts"]:
        roles.setdefault(entry["role"], []).append(entry["path"])
    return roles


def check_manifest_shape(manifest: Mapping[str, Any]) -> None:
    """Rule 9 as far as the manifest alone decides it: the roles and the paths of the singular artifacts."""
    roles = _roles(manifest)
    if any(role not in ROLES for role in roles):
        raise _reject("shape-role")
    singular = {"licence": ["LICENSE"], "notice": ["NOTICE"], "kb_index": [INDEX_PATH], "frame_schema": [FRAME_SCHEMA_PATH]}
    for role, expected in singular.items():
        if roles.get(role, []) != expected:
            raise _reject("shape-path" if len(roles.get(role, [])) == 1 else "shape-count")
    if sorted(roles.get("fact_frames", [])) != sorted(FRAME_FILES.values()):
        raise _reject("shape-count" if len(roles.get("fact_frames", [])) != 2 else "shape-path")
    for role in ("catalogue", "schema_slice", "upstream_notice"):
        if not roles.get(role):
            raise _reject("shape-count")
    if CONFIG_PATH not in roles.get("catalogue", []):
        raise _reject("catalogue-config")


def check_manifest_content(manifest: Mapping[str, Any]) -> None:
    """Rule 10: the content sources and the licence fields, as the reference verifier's content check."""
    content = manifest["content_sources"]
    if not isinstance(content, dict) or not content:
        raise _reject("content-sources")
    by_path = {entry["path"]: entry for entry in manifest["artifacts"]}
    drawn: dict[str, set[str]] = {}
    for item in content.values():
        if not isinstance(item, dict) or not all(_non_empty_str(item.get(key)) for key in ("repo", "commit", "licence")):
            raise _reject("content-sources")
        if "ref" in item and not _non_empty_str(item["ref"]):
            raise _reject("content-sources")
        paths = item.get("artifacts")
        if not (isinstance(paths, list) and paths and all(isinstance(path, str) for path in paths)):
            raise _reject("content-sources")
        if paths != sorted(set(paths)):
            raise _reject("content-sources")
        for path in paths:
            entry = by_path.get(path)
            if entry is None or entry["role"] in OWN_ROLES:
                raise _reject("content-sources")
            drawn.setdefault(path, set()).add(item["licence"])
    for path, entry in by_path.items():
        if entry["role"] in OWN_ROLES:
            expected = [OWN_LICENCE]
        elif path in drawn:
            expected = sorted(drawn[path])
        else:
            raise _reject("licences")
        if entry["licences"] != expected:
            raise _reject("licences")
    facts = manifest["facts"]
    if isinstance(facts, dict) and isinstance(facts.get("sources"), dict):
        for name, ref in facts["sources"].items():
            item = content.get(name)
            if not (isinstance(item, dict) and isinstance(ref, dict) and all(item.get(k) == ref.get(k) for k in ("repo", "commit", "licence"))):
                raise _reject("facts-sources")


def check_manifest_facts(manifest: Mapping[str, Any]) -> None:
    """Rule 11 as far as the manifest alone decides it: the shapes of the ``facts`` block."""
    facts = manifest["facts"]
    if not isinstance(facts, dict):
        raise _reject("facts-block")
    for key in ("entries_sha256", "collector_rules_sha256", "ontology_collectors_sha256"):
        if not (isinstance(facts.get(key), str) and _SHA256.fullmatch(facts[key])):
            raise _reject("facts-block")
    for key in ("frames", "conditional_frames", "frames_with_collector"):
        if not _is_count(facts.get(key)):
            raise _reject("facts-block")
    dataset = facts.get("dataset")
    if not (isinstance(dataset, dict) and all(_non_empty_str(dataset.get(key)) for key in ("repo", "revision"))):
        raise _reject("facts-block")
    audit = facts.get("audit")
    if not (isinstance(audit, dict) and audit):
        raise _reject("facts-block")
    for key in ("sample_size", "rated_ok", "rated_partial", "rated_wrong", "bar_fixed_beforehand"):
        if not _is_count(audit.get(key)):
            raise _reject("facts-block")
    if not isinstance(audit.get("bar_met"), bool):
        raise _reject("facts-block")
    sources = facts.get("sources")
    if not (isinstance(sources, dict) and sources):
        raise _reject("facts-block")
    for item in sources.values():
        if not (isinstance(item, dict) and all(_non_empty_str(item.get(key)) for key in ("repo", "commit", "licence"))):
            raise _reject("facts-block")


def check_manifest(manifest: Mapping[str, Any]) -> None:
    """The checks that need only a parsed manifest: rules 3, 4, 9 (the roles), 10 and 11 (the block shapes)."""
    check_manifest_fields(manifest)
    check_manifest_shape(manifest)
    check_manifest_facts(manifest)
    check_manifest_content(manifest)


# --------------------------------------------------------------------------------------------
# reading (rules 1, 5, 6, 8)


def _read(fs: kb_fs.Root, path: str, limit: int, reason: str) -> bytes:
    try:
        return fs.read(path, limit)
    except kb_fs.KbFsError as exc:
        raise _reject("platform" if exc.reason == "platform" else reason) from None


def _check_tree(fs: kb_fs.Root, paths: set[str], limits: Limits) -> None:
    """Rule 6: exact names in both directions, no link, nothing but files and directories, nothing unlisted."""
    ancestors: set[str] = set()
    for path in paths:
        parts = path.split("/")[:-1]
        ancestors.update("/".join(parts[: i + 1]) for i in range(len(parts)))
    allowed = paths | {MANIFEST_PATH, SUMS_PATH}
    seen: set[str] = set()
    pending = [""]
    counted = 0
    while pending:
        current = pending.pop()
        code = ""
        try:
            # The remaining budget bounds the listing itself: a huge directory is never read into memory.
            entries = fs.list_dir(current, limits.max_entries - counted)
        except kb_fs.KbFsError as exc:
            code = "limits" if exc.reason == "too-many-entries" else "tree-unlistable"
        if code:
            raise _reject(code)
        subdirectories = []
        for entry in entries:
            counted += 1
            if counted > limits.max_entries:
                raise _reject("limits")
            child = f"{current}/{entry.name}" if current else entry.name
            if entry.kind == kb_fs.SYMLINK:
                raise _reject("tree-link")
            if entry.kind == kb_fs.OTHER:
                raise _reject("tree-special")
            if entry.kind == kb_fs.FILE:
                if child not in allowed:
                    raise _reject("tree-extra")
                seen.add(child)
            elif child in ancestors:
                subdirectories.append(child)
            else:
                raise _reject("tree-extra")  # a directory that holds no artifact
        pending.extend(reversed(subdirectories))
    if seen != allowed:
        raise _reject("tree-missing")


# --------------------------------------------------------------------------------------------
# frames (rule 12), the index (rule 13), per-frame refusal (2.3)


def _frame_error(frame: Any) -> str | None:
    """The code of the first problem of a parsed frame, else ``None`` (the field rules of rule 12)."""
    if not isinstance(frame, dict) or set(frame) != FRAME_FIELDS:
        return "frames-fields"
    for key in ("id", "kind", "title", "claim", "version", "component"):
        if not _non_empty_str(frame[key]):
            return "frames-fields"
    for key in ("condition", "required_collector", "collector_rule"):
        if frame[key] is not None and not _non_empty_str(frame[key]):
            return "frames-fields"
    if (frame["required_collector"] is None) != (frame["collector_rule"] is None):
        return "frames-fields"
    sources = frame["sources"]
    if not isinstance(sources, list) or not sources:
        return "frames-fields"
    for source in sources:
        if not isinstance(source, dict) or set(source) != SOURCE_FIELDS:
            return "frames-fields"
        if not all(_non_empty_str(source[key]) for key in SOURCE_FIELDS) or _COMMIT.fullmatch(source["commit"]) is None:
            return "frames-fields"
    return None


def _parse_frames(path: str, data: bytes, component: str, manifest: Mapping[str, Any]) -> list[dict[str, Any]]:
    if data and not data.endswith(b"\n"):
        raise _reject("frames-canonical")
    version = manifest["upstream"][component]["version"]
    facts_sources = manifest["facts"]["sources"]
    frames: list[dict[str, Any]] = []
    for raw in data.split(b"\n")[:-1] if data else []:
        try:
            frame = _strict_loads(raw)
        except (ValueError, UnicodeDecodeError):
            raise _reject("frames-encoding") from None
        error = _frame_error(frame)
        if error:
            raise _reject(error)
        try:
            canonical = frame_line(frame)
        except (ValueError, TypeError, UnicodeEncodeError, RecursionError):
            raise _reject("frames-canonical") from None
        if canonical != raw + b"\n":
            raise _reject("frames-canonical")
        if frame["component"] != component:
            raise _reject("frames-component")
        if frame["version"] != version:
            raise _reject("frames-version")
        for source in frame["sources"]:
            ref = facts_sources.get(source["source"])
            if not (isinstance(ref, dict) and ref.get("repo") == source["repo"] and ref.get("commit") == source["commit"]):
                raise _reject("frames-sources")
        frames.append(frame)
    return frames


def _config_keys(data: bytes) -> list[str]:
    try:
        catalogue = json.loads(data.decode("utf-8"))
        entries = catalogue["entries"]
        keys = [entry.get("key") for entry in entries] if isinstance(entries, list) else []
        keys = [key for key in keys if isinstance(key, str)]
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        keys = []
    if not keys:
        raise _reject("catalogue-config")
    return keys


def _config_key_matches(frames: list[dict[str, Any]], keys: list[str]) -> dict[str, list[str]]:
    dotted = {key for key in keys if "." in key}
    found: dict[str, set[str]] = {}
    for frame in frames:
        for text in (frame["title"], frame["condition"], frame["claim"]):
            if not text:
                continue
            for match in _TOKEN.finditer(text):
                token = match.group(0)
                if token in dotted:
                    found.setdefault(token, set()).add(frame["id"])
                elif token.endswith(".") and token[:-1] in dotted:
                    found.setdefault(token[:-1], set()).add(frame["id"])
    return {key: sorted(ids) for key, ids in sorted(found.items())}


def _expected_index(parsed: dict[str, list[dict[str, Any]]], manifest: Mapping[str, Any], keys: list[str]) -> dict[str, Any]:
    frames = [frame for path in sorted(parsed) for frame in parsed[path]]
    by_kind: dict[str, list[str]] = {}
    by_collector: dict[str, list[str]] = {}
    for frame in frames:
        by_kind.setdefault(frame["kind"], []).append(frame["id"])
        if frame["required_collector"] is not None:
            by_collector.setdefault(frame["required_collector"], []).append(frame["id"])
    components = {
        component: {
            "version": manifest["upstream"][component]["version"],
            "file": path,
            "frames": len(parsed[path]),
            "conditional": sum(1 for frame in parsed[path] if frame["condition"] is not None),
        }
        for component, path in FRAME_FILES.items()
    }
    return {
        "format": INDEX_FORMAT,
        "frames": len(frames),
        "components": components,
        "by_kind": {kind: sorted(ids) for kind, ids in sorted(by_kind.items())},
        "conditional": sorted(frame["id"] for frame in frames if frame["condition"] is not None),
        "by_collector": {collector: sorted(ids) for collector, ids in sorted(by_collector.items())},
        "by_config_key": _config_key_matches(frames, keys),
    }


def _strings_of(frame: Mapping[str, Any]) -> list[str]:
    values = [frame["id"], frame["kind"], frame["title"], frame["claim"]]
    if frame["condition"] is not None:
        values.append(frame["condition"])
    for source in frame["sources"]:
        values += [source["source"], source["path"], source["commit"], source["repo"]]
    return values


def frame_record(frame: Mapping[str, Any], path: str) -> KbRecord:
    """The record of a frame (contract 4.4). Only the claim is cut, at 2000 characters."""
    claim = frame["claim"]
    return KbRecord(
        id=frame["id"],
        provenance=PROVENANCE_PUBLIC,
        kind=frame["kind"],
        component=frame["component"],
        version=frame["version"],
        conditions=() if frame["condition"] is None else (frame["condition"],),
        required_collectors=() if frame["required_collector"] is None else (frame["required_collector"],),
        title=frame["title"],
        text=claim[:MAX_TEXT],
        text_truncated=len(claim) > MAX_TEXT,
        full_text=claim if len(claim) > MAX_TEXT else None,
        source=RecordSource(
            path=path,
            lines=None,
            upstream=tuple(UpstreamSource(s["source"], s["repo"], s["path"], s["commit"]) for s in frame["sources"]),
        ),
    )


def refuse_or_record(frame: Mapping[str, Any], path: str, collector_ids: frozenset[str]) -> tuple[str | None, KbRecord | None]:
    """``(None, record)`` for a servable frame, else ``(reason, None)``; the first matching reason wins.

    The order is: ``unknown_collector``, ``secret_shaped``, ``unservable``. A frame is counted once.
    """
    if frame["required_collector"] is not None and frame["required_collector"] not in collector_ids:
        return "unknown_collector", None
    for value in _strings_of(frame):
        if has_control_character(value) or is_secret_shaped(value):
            return "secret_shaped", None
    record = frame_record(frame, path)
    if not is_servable(record):
        return "unservable", None
    return None, record


# --------------------------------------------------------------------------------------------
# known releases


KNOWN_RELEASES_SHA256: Final = "c84ef894adae8887d6a194fb998dde10aa96fc5037c51ad60376535817c0e188"


@cache
def known_releases() -> Mapping[str, Mapping[str, str]]:
    """The packaged table of known release identities: ``manifest_sha256`` to ``name`` and ``bundle_version``."""
    try:
        data = (resources.files("ksre_verifier") / "data" / "known_releases.json").read_bytes()
        table = json.loads(data.decode("utf-8")) if _sha256(data) == KNOWN_RELEASES_SHA256 else None
    except Exception:
        table = None
    if not isinstance(table, dict) or not table:
        raise _reject("release-table")
    rows: dict[str, Mapping[str, str]] = {}
    for digest, row in table.items():
        if not (isinstance(digest, str) and _SHA256.fullmatch(digest) and isinstance(row, dict)
                and set(row) == {"name", "bundle_version"} and all(_non_empty_str(v) for v in row.values())):
            raise _reject("release-table")
        rows[digest] = MappingProxyType(dict(row))
    return MappingProxyType(rows)


# --------------------------------------------------------------------------------------------
# the loader


def _load(root_path: Any, collector_ids: frozenset[str], limits: Limits, releases: Mapping[str, Mapping[str, str]]) -> Bundle:
    try:
        fs = kb_fs.open_root(root_path)
    except kb_fs.KbFsError as exc:
        raise _reject("platform" if exc.reason == "platform" else "root-unopenable") from None
    with fs:
        # Rule 1 and 2: the manifest, read once.
        manifest_bytes = _read(fs, MANIFEST_PATH, limits.max_manifest_bytes, "manifest-unreadable")
        manifest_sha256 = _sha256(manifest_bytes)
        manifest = parse_manifest_bytes(manifest_bytes)
        # Rules 3 and 4.
        check_manifest_fields(manifest)
        artifacts = manifest["artifacts"]
        if len(artifacts) > limits.max_artifacts:
            raise _reject("limits")
        if any(entry["bytes"] > limits.max_artifact_bytes for entry in artifacts):
            raise _reject("limits")
        if sum(entry["bytes"] for entry in artifacts) > limits.max_total_bytes:
            raise _reject("limits")
        # Rule 5: every artifact once; these bytes are used for everything after.
        files: dict[str, bytes] = {}
        for entry in artifacts:
            try:
                data = fs.read(entry["path"], entry["bytes"])
            except kb_fs.KbFsError as exc:
                raise _reject("artifact-size" if exc.reason == "too-large" else "artifact-unreadable") from None
            if len(data) != entry["bytes"]:
                raise _reject("artifact-size")
            if _sha256(data) != entry["sha256"]:
                raise _reject("artifact-hash")
            files[entry["path"]] = data
        # Rule 6: the tree.
        _check_tree(fs, set(files), limits)
        # Rule 7.
        lines = sums_text((entry["sha256"], entry["path"]) for entry in artifacts)
        if _sha256(lines.encode("utf-8")) != manifest["bundle_sha256"]:
            raise _reject("bundle-hash")
        # Rule 8.
        sums = _read(fs, SUMS_PATH, limits.max_sums_bytes, "sums-unreadable")
        expected = sums_text([(entry["sha256"], entry["path"]) for entry in artifacts] + [(manifest_sha256, MANIFEST_PATH)])
        if sums != expected.encode("utf-8"):
            raise _reject("sums-mismatch")
    # Rules 9, 10, 11 (manifest level).
    check_manifest_shape(manifest)
    check_manifest_facts(manifest)
    check_manifest_content(manifest)
    keys = _config_keys(files[CONFIG_PATH])
    # Rule 12: the frames.
    parsed: dict[str, list[dict[str, Any]]] = {}
    seen_ids: set[str] = set()
    for component, path in FRAME_FILES.items():
        frames = _parse_frames(path, files[path], component, manifest)
        ids = [frame["id"] for frame in frames]
        if ids != sorted(ids):
            raise _reject("frames-order")
        if seen_ids.intersection(ids) or len(set(ids)) != len(ids):
            raise _reject("frames-id")
        seen_ids.update(ids)
        parsed[path] = frames
    everything = [frame for path in sorted(parsed) for frame in parsed[path]]
    facts, counts = manifest["facts"], manifest["counts"]
    totals = {
        "frames": len(everything),
        "conditional_frames": sum(1 for frame in everything if frame["condition"] is not None),
        "frames_with_collector": sum(1 for frame in everything if frame["required_collector"] is not None),
    }
    if any(facts[key] != value for key, value in totals.items()):
        raise _reject("frames-counts")
    for key, counted in (("fact_frames", "frames"), ("conditional_frames", "conditional_frames"), ("frames_with_collector", "frames_with_collector")):
        if key in counts and counts[key] != totals[counted]:
            raise _reject("frames-counts")
    # Rule 13: the index, rebuilt from the frames.
    index = _expected_index(parsed, manifest, keys)
    if files[INDEX_PATH] != canonical_manifest_bytes(index):
        raise _reject("index-mismatch")
    # 2.3: per-frame refusal.
    refused = {"secret_shaped": 0, "unknown_collector": 0, "unservable": 0}
    records: list[KbRecord] = []
    for path in (KAFKA_FRAMES, STRIMZI_FRAMES):
        for frame in parsed[path]:
            reason, record = refuse_or_record(frame, path, collector_ids)
            if record is None and reason is not None:
                refused[reason] += 1
            elif record is not None:
                records.append(record)
    served = {record.id for record in records}
    by_config_key = {
        key: tuple(i for i in ids if i in served) for key, ids in index["by_config_key"].items()
    }
    by_collector = {
        key: tuple(i for i in ids if i in served) for key, ids in index["by_collector"].items()
    }
    row = releases.get(manifest_sha256)
    return Bundle(
        name=manifest["name"],
        bundle_version=manifest["bundle_version"],
        manifest_sha256=manifest_sha256,
        bundle_sha256=manifest["bundle_sha256"],
        known_release=row is not None and row.get("name") == manifest["name"] and row.get("bundle_version") == manifest["bundle_version"],
        components=MappingProxyType({c: manifest["upstream"][c]["version"] for c in FRAME_FILES}),
        frames_verified=len(everything),
        records=tuple(records),
        refused=RefusedCounts(**refused),
        by_config_key=MappingProxyType({k: v for k, v in by_config_key.items() if v}),
        by_collector=MappingProxyType({k: v for k, v in by_collector.items() if v}),
    )


def load_bundle(
    root_path: Any,
    collector_ids: Iterable[str],
    *,
    limits: Limits = DEFAULT_LIMITS,
    known: Mapping[str, Mapping[str, str]] | None = None,
) -> Bundle:
    """Load and verify the bundle in the directory ``root_path``. Raises ``BundleRejected``, only.

    ``collector_ids`` are the collector ids of the pinned ontology. ``known`` replaces the packaged
    table of known releases (for tests). Whatever goes wrong, the exception raised is a fresh
    ``BundleRejected`` with a closed code: no path, no content, no chained exception.
    """
    code = ""
    result: Bundle | None = None
    try:
        releases = known if known is not None else known_releases()
        result = _load(root_path, frozenset(collector_ids), limits, releases)
    except BundleRejected as exc:
        code = exc.reason
    except Exception:
        code = "internal"
    if result is None:
        raise BundleRejected(code or "internal")
    return result
