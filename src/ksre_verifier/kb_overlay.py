"""Strict, offline, read-only loader of a private overlay directory of Markdown and YAML notes (contract 3).

``load_overlay`` walks the directory with the read rule of ``kb_fs`` (descriptor-relative, no link is
ever followed), refuses single entries and single files, and builds an immutable ``Overlay``.

Three layers of refusal:

* a whole-overlay rejection (``OverlayRejected``, a closed reason code, no path, no content): the root
  or a directory cannot be opened or listed, or a bound is passed (entries, files, bytes, records);
* a per-entry refusal (counted as ``entry``): a symlink, a FIFO or device, a directory that is too deep,
  a hard-linked, foreign-device, oversize or unreadable file, a name outside the name rule;
* a per-file refusal for content (counted as ``secret_shaped`` or ``malformed``): the whole file is left
  out and contributes nothing, not a record, a title, a path or a digest line.

Hidden entries (a name starting with ``.``) and regular files with another suffix are skipped silently.

The result depends only on the bytes and the relative paths of the files: entries are sorted by name,
the digest and the records are in path order, and nothing reads the clock, the locale or the environment.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Final, Iterable

from . import kb_fs, secret_scan
from .kb_records import COMPONENTS, PROVENANCE_OVERLAY, KbRecord, RecordSource, is_servable
from .kb_secrets import BOM, has_control_character, is_secret_shaped, normalise_newlines, overlay_sensitive_name, secret_rule
from .strict_yaml import load_strict

#: The closed set of whole-overlay rejection codes.
REASONS: Final = frozenset(
    {
        "platform",  # the platform lacks the descriptor-relative calls
        "root-unopenable",  # the root cannot be opened
        "unlistable",  # a directory cannot be listed
        "too-many-entries",
        "too-many-files",
        "too-many-bytes",
        "too-many-records",
        "internal",  # an unexpected failure; fail closed
    }
)

KINDS: Final = ("runbook", "note", "postmortem", "topology", "fact")
SUFFIXES: Final = (".md", ".yaml", ".yml")
MAX_PART: Final = 2000
MAX_TITLE: Final = 300
MAX_META_TITLE: Final = 200
MAX_CONDITION: Final = 600
MAX_LIST: Final = 16
MAX_YAML_RECORDS: Final = 200
MAX_BODY: Final = 2000
TITLE_SEPARATOR: Final = " / "

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+-]{0,31}")
_META_KEYS: Final = frozenset({"title", "kind", "component", "version", "conditions", "required_collectors", "symptoms"})
_YAML_KEYS: Final = _META_KEYS | {"body"}

_SECRET: Final = "secret_shaped"
_MALFORMED: Final = "malformed"


class OverlayRejected(Exception):
    """The overlay as a whole is refused. ``reason`` is one of ``REASONS``; the message is the code only."""

    def __init__(self, reason: str) -> None:
        if reason not in REASONS:
            reason = "internal"
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Limits:
    """Bounds of an overlay (contract 3.1). Injectable so that a test can use small ones."""

    max_entries: int = 20000
    max_files: int = 2000
    max_total_bytes: int = 33554432
    max_records: int = 50000
    max_records_per_file: int = 500  # a Markdown file with more records is refused as malformed
    max_file_bytes: int = 262144
    max_depth: int = 8  # a directory deeper than this many levels below the root is refused


DEFAULT_LIMITS: Final = Limits()


@dataclass(frozen=True)
class OverlayFile:
    """A loaded file: its relative path, the SHA-256 of its bytes and its size."""

    path: str
    sha256: str
    size: int


@dataclass(frozen=True)
class RefusedCounts:
    secret_shaped: int = 0
    malformed: int = 0
    entry: int = 0


@dataclass(frozen=True)
class Overlay:
    """A loaded overlay. Everything in it is immutable.

    ``digest`` is the SHA-256 of the lines ``<sha256 of file bytes>  <path>\\n`` over the loaded files in
    path order. ``files`` and ``records`` are in path order (records in file order inside a file). Each
    record's declared symptoms are ``record.symptoms``; they are not part of a response record.
    """

    digest: str
    files: tuple[OverlayFile, ...]
    records: tuple[KbRecord, ...]
    refused: RefusedCounts


class _Refuse(Exception):
    """Internal: the current file is refused, ``kind`` is ``secret_shaped`` or ``malformed``."""

    def __init__(self, kind: str) -> None:
        super().__init__(kind)
        self.kind = kind


class _TooManyRecords(Exception):
    pass


def _malformed() -> _Refuse:
    return _Refuse(_MALFORMED)


# --------------------------------------------------------------------------------------------
# metadata


@dataclass(frozen=True)
class _Meta:
    title: str | None
    kind: str
    component: str | None
    version: str | None
    conditions: tuple[str, ...]
    collectors: tuple[str, ...]
    symptoms: tuple[str, ...]


def _single_line(value: object, maximum: int) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= maximum:
        raise _malformed()
    if "\n" in value or has_control_character(value) or not value.strip():
        raise _malformed()
    return value


def _id_list(value: object, allowed: frozenset[str]) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > MAX_LIST:
        raise _malformed()
    if not all(isinstance(item, str) and item in allowed for item in value):
        raise _malformed()
    return tuple(value)


def _metadata(doc: dict[str, Any], collectors: frozenset[str], symptoms: frozenset[str], title_required: bool) -> _Meta:
    """Validate the known keys of ``doc``. A known key with an invalid value refuses the file."""
    if title_required and "title" not in doc:
        raise _malformed()
    title = _single_line(doc["title"], MAX_META_TITLE) if "title" in doc else None
    kind = doc.get("kind", "note")
    if not isinstance(kind, str) or kind not in KINDS:
        raise _malformed()
    component = doc.get("component")
    if "component" in doc and (not isinstance(component, str) or component not in COMPONENTS):
        raise _malformed()
    version = doc.get("version")
    if "version" in doc:
        if component is None or not isinstance(version, str) or _VERSION.fullmatch(version) is None:
            raise _malformed()
    conditions: tuple[str, ...] = ()
    if "conditions" in doc:
        items = doc["conditions"]
        if not isinstance(items, list) or len(items) > MAX_LIST:
            raise _malformed()
        conditions = tuple(_single_line(item, MAX_CONDITION) for item in items)
    required = _id_list(doc["required_collectors"], collectors) if "required_collectors" in doc else ()
    declared = _id_list(doc["symptoms"], symptoms) if "symptoms" in doc else ()
    return _Meta(title, kind, component, version, conditions, required, declared)


# --------------------------------------------------------------------------------------------
# secret rule 2 on a parsed document


def _parsed_secret(node: Any) -> bool:
    """Contract 3.2 rule 2 on a parsed document, with the overlay-sensitive names.

    ``secret_scan.scan`` reports a hit; a mapping key that is overlay-sensitive holds a non-empty value
    (so a value on the line after the key is seen as well); a mapping with a string ``name`` that is
    overlay-sensitive and a non-empty ``value`` (the Kubernetes environment variable pair).
    """
    if secret_scan.scan(node) is not None:
        return True
    return _walk_secret(node)


def _walk_secret(node: Any) -> bool:
    if isinstance(node, list):
        return any(_walk_secret(item) for item in node)
    if not isinstance(node, dict):
        return False
    name = node.get("name")
    if isinstance(name, str) and overlay_sensitive_name(name) and secret_scan.is_non_empty(node.get("value")):
        return True
    for key, child in node.items():
        if overlay_sensitive_name(key) and secret_scan.is_non_empty(child):
            return True
        if _walk_secret(child):
            return True
    return False


# --------------------------------------------------------------------------------------------
# Markdown: headings, fences, sections, parts. All of it is hand-written and linear.


def _heading(line: str) -> tuple[int, str] | None:
    """``(level, text)`` when ``line`` matches ``^ {0,3}(#{1,3})(?:[ \\t]+(.*?))?[ \\t]*#*[ \\t]*$``, else ``None``.

    Equal to the contract's expression (a test compares them exhaustively on short lines) without its
    backtracking: the text is the part after the hashes with one trailing run of blanks and ``#`` removed.
    """
    size = len(line)
    start = 0
    while start < size and start < 4 and line[start] == " ":
        start += 1
    if start > 3 or start >= size or line[start] != "#":
        return None
    end = start
    while end < size and line[end] == "#":
        end += 1
    hashes = end - start
    level = min(hashes, 3)
    rest = line[start + level:]
    if hashes > 3:
        return (level, "") if rest.rstrip(" \t").strip("#") == "" else None
    if rest == "":
        return (level, "")
    if rest[0] in " \t":
        text = rest.lstrip(" \t").rstrip(" \t").rstrip("#").rstrip(" \t")
        return (level, text.strip())
    return None


def _fence_open(line: str) -> tuple[str, int] | None:
    """The fence character and length when ``line`` opens a fence (``^ {0,3}(`{3,}|~{3,})``)."""
    size = len(line)
    start = 0
    while start < size and start < 4 and line[start] == " ":
        start += 1
    if start > 3 or start >= size or line[start] not in "`~":
        return None
    char = line[start]
    end = start
    while end < size and line[end] == char:
        end += 1
    return (char, end - start) if end - start >= 3 else None


def _fence_closes(line: str, fence: tuple[str, int]) -> bool:
    """Whether ``line`` closes ``fence``: up to 3 spaces, the same character at least as often, then blanks."""
    char, count = fence
    size = len(line)
    start = 0
    while start < size and start < 4 and line[start] == " ":
        start += 1
    if start > 3:
        return False
    end = start
    while end < size and line[end] == char:
        end += 1
    return end - start >= count and line[end:].strip(" \t") == ""


@dataclass
class _Section:
    heading: str | None
    lines: list[tuple[int, bool]]  # (index into the line list, True when it separates paragraphs)


def _sections(lines: list[str], body_start: int) -> tuple[list[_Section], str | None]:
    """Cut the body into sections; also the text of the first heading (``None`` without one)."""
    sections: list[_Section] = []
    current = _Section(None, [])
    first_heading: str | None = None
    fence: tuple[str, int] | None = None
    for index in range(body_start, len(lines)):
        line = lines[index]
        if fence is not None:
            current.lines.append((index, False))
            if _fence_closes(line, fence):
                fence = None
            continue
        heading = _heading(line)
        if heading is not None:
            sections.append(current)
            current = _Section(heading[1], [])
            if first_heading is None:
                first_heading = heading[1]
            current.lines.append((index, False))
            continue
        current.lines.append((index, line.strip() == ""))
        fence = _fence_open(line)
    sections.append(current)
    return [s for s in sections if s.heading is not None or any(lines[i].strip() for i, _ in s.lines)], first_heading


class _Parts:
    """Cuts a section into parts of at most ``MAX_PART`` characters. A part is a run of line indices."""

    def __init__(self, lines: list[str]) -> None:
        self.lines = lines
        self.prefix = [0]
        for line in lines:
            self.prefix.append(self.prefix[-1] + len(line))

    def size(self, first: int, last: int) -> int:
        """The length of the lines ``first..last`` joined with ``\\n``."""
        return self.prefix[last + 1] - self.prefix[first] + (last - first)

    def _part(self, first: int, last: int) -> tuple[str, int, int] | None:
        while first <= last and not self.lines[first].strip():
            first += 1
        while last >= first and not self.lines[last].strip():
            last -= 1
        if first > last:
            return None
        return "\n".join(self.lines[first:last + 1]), first + 1, last + 1

    def _cut(self, first: int, last: int) -> list[tuple[str, int, int]]:
        """One paragraph that is too long: cut at line ends, and a line that is too long at 2000 characters."""
        out: list[tuple[str, int, int]] = []

        def emit(a: int, b: int) -> None:
            part = self._part(a, b)
            if part is not None:
                out.append(part)

        start = first
        for index in range(first, last + 1):
            if index > start and self.size(start, index) > MAX_PART:
                emit(start, index - 1)
                start = index
            if len(self.lines[index]) > MAX_PART:
                line = self.lines[index]
                for offset in range(0, len(line), MAX_PART):
                    chunk = line[offset:offset + MAX_PART]
                    if chunk.strip():
                        out.append((chunk, index + 1, index + 1))
                start = index + 1
        if start <= last:
            emit(start, last)
        return out

    def parts(self, section: _Section) -> list[tuple[str, int, int]]:
        """``(text, first line, last line)`` of each part, lines 1-based."""
        paragraphs: list[tuple[int, int]] = []
        begin: int | None = None
        previous = -1
        for index, separator in section.lines:
            if separator:
                if begin is not None:
                    paragraphs.append((begin, previous))
                    begin = None
            elif begin is None:
                begin = index
            previous = index
        if begin is not None:
            paragraphs.append((begin, previous))
        out: list[tuple[str, int, int]] = []
        current: tuple[int, int] | None = None

        def flush() -> None:
            if current is not None:
                part = self._part(*current)
                if part is not None:
                    out.append(part)

        for first, last in paragraphs:
            if self.size(first, last) > MAX_PART:
                flush()
                current = None
                out.extend(self._cut(first, last))
            elif current is None:
                current = (first, last)
            elif self.size(current[0], last) <= MAX_PART:
                current = (current[0], last)
            else:
                flush()
                current = (first, last)
        flush()
        return out


def _file_stem(path: str) -> str:
    name = path.rsplit("/", 1)[-1]
    for suffix in SUFFIXES:
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


@dataclass(frozen=True)
class _Context:
    collectors: frozenset[str]
    symptoms: frozenset[str]
    budget: int  # records that the overlay may still take
    file_cap: int = 500  # records that one Markdown file may hold


def _check_budget(count: int, ctx: _Context) -> None:
    if count > ctx.budget:
        raise _TooManyRecords


def _markdown(path: str, text: str, ctx: _Context) -> list[KbRecord]:
    lines = text.split("\n")
    meta = _Meta(None, "note", None, None, (), (), ())
    body_start = 0
    if lines[0] == "---":
        close = next((i for i in range(1, len(lines)) if lines[i] == "---"), None)
        if close is None:
            raise _malformed()  # opened and never closed: fail closed rather than guess
        front = load_strict("\n".join(lines[1:close]), allow_anchors=False)
        if not isinstance(front, dict):
            raise _malformed()
        if _parsed_secret(front):
            raise _Refuse(_SECRET)
        meta = _metadata(front, ctx.collectors, ctx.symptoms, title_required=False)
        body_start = close + 1
    sections, first_heading = _sections(lines, body_start)
    base = meta.title or first_heading or _file_stem(path)
    cutter = _Parts(lines)
    records: list[KbRecord] = []
    for section in sections:
        title = base
        if section.heading and section.heading != base:
            title = base + TITLE_SEPARATOR + section.heading
        title = title[:MAX_TITLE]
        for part_text, first, last in cutter.parts(section):
            records.append(
                KbRecord(
                    id=f"overlay:{path}#{len(records) + 1}",
                    provenance=PROVENANCE_OVERLAY,
                    kind=meta.kind,
                    component=meta.component,
                    version=meta.version,
                    conditions=meta.conditions,
                    required_collectors=meta.collectors,
                    title=title,
                    text=part_text,
                    text_truncated=False,
                    source=RecordSource(path, (first, last), ()),
                    symptoms=meta.symptoms,
                )
            )
            if len(records) > ctx.file_cap:
                raise _malformed()  # one file does not reject the whole overlay: it is refused, the rest loads
    _check_budget(len(records), ctx)
    return records


def _yaml_records(path: str, text: str, ctx: _Context) -> list[KbRecord]:
    doc = load_strict(text, allow_list=True, allow_anchors=False)
    if doc is None:
        raise _malformed()
    if _parsed_secret(doc):
        raise _Refuse(_SECRET)
    items = doc if isinstance(doc, list) else [doc]
    if not 1 <= len(items) <= MAX_YAML_RECORDS:
        raise _malformed()
    _check_budget(len(items), ctx)
    records: list[KbRecord] = []
    for item in items:
        if not isinstance(item, dict) or not set(item) <= _YAML_KEYS or "body" not in item:
            raise _malformed()
        meta = _metadata(item, ctx.collectors, ctx.symptoms, title_required=True)
        body = item["body"]
        if not isinstance(body, str) or not 1 <= len(body) <= MAX_BODY or not body.strip() or has_control_character(body):
            raise _malformed()
        assert meta.title is not None
        records.append(
            KbRecord(
                id=f"overlay:{path}#{len(records) + 1}",
                provenance=PROVENANCE_OVERLAY,
                kind=meta.kind,
                component=meta.component,
                version=meta.version,
                conditions=meta.conditions,
                required_collectors=meta.collectors,
                title=meta.title[:MAX_TITLE],
                text=body,
                text_truncated=False,
                source=RecordSource(path, None, ()),
                symptoms=meta.symptoms,
            )
        )
    return records


def _record_strings(record: KbRecord) -> Iterable[str]:
    yield record.id
    yield record.title
    yield record.text
    yield from record.conditions


def _parse_file(path: str, data: bytes, ctx: _Context) -> list[KbRecord]:
    """The records of one file, or ``_Refuse``. Order: UTF-8, secret rules on path and text, controls, parse."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise _malformed() from None
    if text.startswith(BOM):
        text = text[1:]  # one leading byte order mark is tolerated and stripped; any other format character is not
    text = normalise_newlines(text)
    if secret_rule(text) is not None:
        raise _Refuse(_SECRET)
    if has_control_character(text):
        raise _malformed()
    records = _markdown(path, text, ctx) if path.endswith(".md") else _yaml_records(path, text, ctx)
    # Strings that the parser produced (escapes, folded scalars) were not all seen by the text scan.
    if any(is_secret_shaped(value) for record in records for value in _record_strings(record)):
        raise _Refuse(_SECRET)
    if not all(is_servable(record) for record in records):
        raise _malformed()
    return records


# --------------------------------------------------------------------------------------------
# the walk


class _Walk:
    def __init__(self, fs: kb_fs.Root, limits: Limits, ctx_ids: tuple[frozenset[str], frozenset[str]]) -> None:
        self.fs = fs
        self.limits = limits
        self.collectors, self.symptoms = ctx_ids
        self.entries = 0
        self.files = 0
        self.bytes = 0
        self.record_count = 0
        self.secret = 0
        self.malformed = 0
        self.entry = 0
        self.loaded: dict[str, tuple[OverlayFile, list[KbRecord]]] = {}

    def walk(self, rel: str, depth: int) -> None:
        code = ""
        entries: tuple[kb_fs.Entry, ...] = ()
        try:
            entries = self.fs.list_dir(rel, self.limits.max_entries - self.entries)
        except kb_fs.KbFsError as error:
            code = error.reason
        if code:
            raise OverlayRejected("too-many-entries" if code == "too-many-entries" else "unlistable")
        self.entries += len(entries)
        for entry in sorted(entries, key=lambda item: item.name):
            name = entry.name
            if name.startswith("."):
                continue  # hidden: not descended, not opened
            if entry.kind in (kb_fs.SYMLINK, kb_fs.OTHER):
                self.entry += 1
                continue
            child = f"{rel}/{name}" if rel else name
            if entry.kind == kb_fs.DIRECTORY:
                if depth + 1 > self.limits.max_depth or _NAME.fullmatch(name) is None:
                    self.entry += 1
                    continue
                self.walk(child, depth + 1)
                continue
            if not name.endswith(SUFFIXES):
                continue  # another suffix: skipped silently
            if (
                _NAME.fullmatch(name) is None
                or entry.st_nlink != 1
                or entry.st_dev != self.fs.device
                or entry.st_size > self.limits.max_file_bytes
            ):
                self.entry += 1
                continue
            self.file(child, entry)

    def file(self, path: str, entry: kb_fs.Entry) -> None:
        self.files += 1
        if self.files > self.limits.max_files:
            raise OverlayRejected("too-many-files")
        self.bytes += entry.st_size
        if self.bytes > self.limits.max_total_bytes:
            raise OverlayRejected("too-many-bytes")
        if is_secret_shaped(path):
            self.secret += 1
            return
        code = ""
        data = b""
        try:
            data = self.fs.read(path, self.limits.max_file_bytes, single_link=True)
        except kb_fs.KbFsError as error:
            code = error.reason
        if code:
            self.entry += 1  # vanished, replaced by a link, linked twice, unreadable: the entry is refused
            return
        # The listed size is a first bound; the bytes actually read are counted as well (a file that grew).
        self.bytes += max(0, len(data) - entry.st_size)
        if self.bytes > self.limits.max_total_bytes:
            raise OverlayRejected("too-many-bytes")
        ctx = _Context(
            self.collectors, self.symptoms, self.limits.max_records - self.record_count, self.limits.max_records_per_file
        )
        kind = ""
        records: list[KbRecord] = []
        try:
            records = _parse_file(path, data, ctx)
        except _Refuse as refusal:
            kind = refusal.kind
        except _TooManyRecords:
            kind = "too-many-records"
        if kind == "too-many-records":
            raise OverlayRejected("too-many-records")
        if kind == _SECRET:
            self.secret += 1
            return
        if kind:
            self.malformed += 1
            return
        self.record_count += len(records)
        self.loaded[path] = (OverlayFile(path, hashlib.sha256(data).hexdigest(), len(data)), records)


def _load(root_path: Any, collector_ids: Iterable[str], symptom_ids: Iterable[str], limits: Limits) -> Overlay:
    ids = (frozenset(collector_ids), frozenset(symptom_ids))
    code = ""
    fs: kb_fs.Root | None = None
    try:
        fs = kb_fs.open_root(root_path)
    except kb_fs.KbFsError as error:
        code = "platform" if error.reason == "platform" else "root-unopenable"
    if fs is None:
        raise OverlayRejected(code or "root-unopenable")
    try:
        walk = _Walk(fs, limits, ids)
        walk.walk("", 0)
    finally:
        fs.close()
    paths = sorted(walk.loaded)
    files = tuple(walk.loaded[path][0] for path in paths)
    records = tuple(record for path in paths for record in walk.loaded[path][1])
    digest = hashlib.sha256("".join(f"{item.sha256}  {item.path}\n" for item in files).encode("utf-8")).hexdigest()
    return Overlay(digest, files, records, RefusedCounts(walk.secret, walk.malformed, walk.entry))


def load_overlay(
    root_path: Any,
    collector_ids: Iterable[str],
    symptom_ids: Iterable[str],
    *,
    limits: Limits = DEFAULT_LIMITS,
) -> Overlay:
    """Load the overlay below ``root_path``. Raises ``OverlayRejected`` for a whole-overlay rejection.

    ``collector_ids`` and ``symptom_ids`` are the ids of the pinned ontology. The exception carries a
    closed reason code and nothing else: no path, no content, no chained exception.
    """
    code = ""
    try:
        return _load(root_path, collector_ids, symptom_ids, limits)
    except OverlayRejected as error:
        code = error.reason
    except Exception:  # noqa: BLE001 - fail closed on anything unexpected
        code = "internal"
    raise OverlayRejected(code)
