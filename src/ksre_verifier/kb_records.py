"""The immutable knowledge-base record and the JSON Schema of one response record (contract 4.4).

``KbRecord`` holds what a record is in the knowledge base. ``rank`` and ``match`` belong to one
response, so they are not members: ``render_record`` adds them. ``RECORD_SCHEMA`` is the schema of a
record as it appears in a response, with ``rank`` and ``match``. It bounds every string and array and
closes every object. The tool output schemas embed this exact dict, and every record that the
knowledge base serves is validated against it at load time, with a placeholder rank and match, so a
lookup can never fail its own output schema because of knowledge-base content.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from functools import cache
from typing import Any, Final

from jsonschema import Draft202012Validator

PROVENANCE_PUBLIC: Final = "public-pinned"
PROVENANCE_OVERLAY: Final = "org-overlay"
PROVENANCES: Final = (PROVENANCE_OVERLAY, PROVENANCE_PUBLIC)
MATCHES: Final = ("filter", "symptom-collector", "exact-symbol", "lexical")
COMPONENTS: Final = ("kafka", "strimzi", "argocd", "kubernetes")

MAX_ID: Final = 300
MAX_KIND: Final = 64
MAX_TITLE: Final = 300
MAX_TEXT: Final = 2000
MAX_CONDITION: Final = 2000
MAX_CONDITIONS: Final = 16
MAX_COLLECTORS: Final = 16
MAX_UPSTREAM: Final = 16
MAX_PATH: Final = 1024
MAX_RANK: Final = 50

PLACEHOLDER_RANK: Final = 1
PLACEHOLDER_MATCH: Final = "filter"


@dataclass(frozen=True)
class UpstreamSource:
    """Where the documentation behind a public frame lives."""

    source: str
    repo: str
    path: str
    commit: str


@dataclass(frozen=True)
class RecordSource:
    """``path`` is relative to the bundle or overlay directory; ``lines`` is ``(first, last)`` or ``None``."""

    path: str
    lines: tuple[int, int] | None
    upstream: tuple[UpstreamSource, ...]


@dataclass(frozen=True)
class KbRecord:
    id: str
    provenance: str
    kind: str
    component: str | None
    version: str | None
    conditions: tuple[str, ...]
    required_collectors: tuple[str, ...]
    title: str
    text: str
    text_truncated: bool
    source: RecordSource
    #: Symptom ids that the record declares (an overlay record may list them). Never part of a response
    #: record: ``render_record`` does not emit it, so the JSON shape of contract 4.4 is unchanged.
    symptoms: tuple[str, ...] = ()
    #: The whole text when ``text`` was cut at ``MAX_TEXT`` (``None`` otherwise). Never part of a response record:
    #: the index reads it, so symbols and BM25 statistics see the whole text; only ``text`` is served.
    full_text: str | None = None


def render_record(record: KbRecord, rank: int = PLACEHOLDER_RANK, match: str = PLACEHOLDER_MATCH) -> dict[str, Any]:
    """The JSON object of ``record`` as it appears in a response (a new dict; every member is present)."""
    return {
        "rank": rank,
        "id": record.id,
        "provenance": record.provenance,
        "kind": record.kind,
        "component": record.component,
        "version": record.version,
        "conditions": list(record.conditions),
        "required_collectors": list(record.required_collectors),
        "title": record.title,
        "text": record.text,
        "text_truncated": record.text_truncated,
        "match": match,
        "source": {
            "path": record.source.path,
            "lines": None if record.source.lines is None else list(record.source.lines),
            "upstream": [
                {"source": u.source, "repo": u.repo, "path": u.path, "commit": u.commit} for u in record.source.upstream
            ],
        },
    }


# A relative POSIX path: printable ASCII (space included) without backslash, not absolute, not a drive prefix, and
# no empty, ``.`` or ``..`` component.
_RELATIVE_PATH = r"^(?![A-Za-z]:)(?!/)(?!.*(?:^|/)\.{0,2}(?:/|$))[\x20-\x5b\x5d-\x7e]+$(?!\n)"
# Text without control characters other than line feed and tab.
_PLAIN_TEXT = r"^[^\x00-\x08\x0b-\x1f\x7f-\x9f]*$(?!\n)"
_VERSION = r"^[0-9A-Za-z][0-9A-Za-z.+-]{0,31}$(?!\n)"
_COLLECTOR = r"^[A-Za-z0-9][A-Za-z0-9:/._-]{0,199}$(?!\n)"
_REPO = r"^https://[A-Za-z0-9.-]+/[A-Za-z0-9._/-]+$(?!\n)"
_COMMIT = r"^[0-9a-f]{40}$(?!\n)"


def _text(maximum: int) -> dict[str, Any]:
    return {"type": "string", "minLength": 1, "maxLength": maximum, "pattern": _PLAIN_TEXT}


RECORD_SCHEMA: Final[dict[str, Any]] = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "rank", "id", "provenance", "kind", "component", "version", "conditions", "required_collectors", "title",
        "text", "text_truncated", "match", "source",
    ],
    "properties": {
        "rank": {"type": "integer", "minimum": 1, "maximum": MAX_RANK},
        "id": _text(MAX_ID),
        "provenance": {"enum": list(PROVENANCES)},
        "kind": _text(MAX_KIND),
        "component": {"enum": [*COMPONENTS, None]},
        "version": {"anyOf": [{"type": "null"}, {"type": "string", "maxLength": 32, "pattern": _VERSION}]},
        "conditions": {"type": "array", "maxItems": MAX_CONDITIONS, "items": _text(MAX_CONDITION)},
        "required_collectors": {
            "type": "array",
            "maxItems": MAX_COLLECTORS,
            "items": {"type": "string", "minLength": 1, "maxLength": 200, "pattern": _COLLECTOR},
        },
        "title": _text(MAX_TITLE),
        "text": _text(MAX_TEXT),
        "text_truncated": {"type": "boolean"},
        "match": {"enum": list(MATCHES)},
        "source": {
            "type": "object",
            "additionalProperties": False,
            "required": ["path", "lines", "upstream"],
            "properties": {
                "path": {"type": "string", "minLength": 1, "maxLength": MAX_PATH, "pattern": _RELATIVE_PATH},
                "lines": {
                    "anyOf": [
                        {"type": "null"},
                        {"type": "array", "minItems": 2, "maxItems": 2, "items": {"type": "integer", "minimum": 1, "maximum": 100000000}},
                    ]
                },
                "upstream": {
                    "type": "array",
                    "maxItems": MAX_UPSTREAM,
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["source", "repo", "path", "commit"],
                        "properties": {
                            "source": {"type": "string", "minLength": 1, "maxLength": 100, "pattern": _PLAIN_TEXT},
                            "repo": {"type": "string", "minLength": 1, "maxLength": 300, "pattern": _REPO},
                            "path": {"type": "string", "minLength": 1, "maxLength": MAX_PATH, "pattern": _RELATIVE_PATH},
                            "commit": {"type": "string", "minLength": 40, "maxLength": 40, "pattern": _COMMIT},
                        },
                    },
                },
            },
        },
    },
}


def record_schema_document() -> dict[str, Any]:
    """A copy of ``RECORD_SCHEMA`` as a standalone draft 2020-12 document."""
    return {"$schema": "https://json-schema.org/draft/2020-12/schema", **copy.deepcopy(RECORD_SCHEMA)}


@cache
def _validator() -> Draft202012Validator:
    Draft202012Validator.check_schema(record_schema_document())
    return Draft202012Validator(record_schema_document())


def is_servable(record: KbRecord) -> bool:
    """Whether the record, rendered with a placeholder rank and match, validates against ``RECORD_SCHEMA``."""
    try:
        return _validator().is_valid(render_record(record))
    except Exception:
        return False
