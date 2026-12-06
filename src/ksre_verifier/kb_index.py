"""The lookup index of the knowledge base (contract 4.3).

``Index`` is built once, at startup, from the served records (overlay records and public frames) and is
never changed afterwards: every member is a tuple, an ``array`` or a read-only mapping, so request
threads only read it. A lookup never scans the text of the records: it reads postings lists.

Two kinds of tokens exist.

* Symbol tokens are the maximal runs of ``[\\w.\\-]+`` (``str`` semantics) of each field (title, each
  condition, text). A symbol ``s`` matches a field when some token equals ``s``, or ends with a dot and
  equals ``s`` plus that one dot (the whole-token rule, the same rule as ``by_config_key``). Case sensitive.
* Lexical tokens are the maximal runs of ``[A-Za-z0-9]+``, lower-cased. The score is Okapi BM25 with
  ``k1 = 1.2`` and ``b = 0.75`` (written as literals in the one expression, as in the contract) over all served records. Scores are summed with ``math.fsum``; they decide
  the order only, and never leave the process.

The postings of lexical tokens store the finished term of each record (the ``idf * tf * 2.2 / (...)``
factor), computed with the contract's expression in its own operand order, so the number is identical to
a per-request computation.
"""

from __future__ import annotations

import heapq
import math
import re
from array import array
from collections import Counter
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, Iterable, Mapping, Sequence

from .kb_records import MATCHES, KbRecord

__all__ = ["Hits", "Index", "MATCH_FILTER", "MATCH_SYMPTOM_COLLECTOR", "MATCH_EXACT_SYMBOL", "MATCH_LEXICAL"]

MATCH_FILTER: Final = "filter"
MATCH_SYMPTOM_COLLECTOR: Final = "symptom-collector"
MATCH_EXACT_SYMBOL: Final = "exact-symbol"
MATCH_LEXICAL: Final = "lexical"
assert {MATCH_FILTER, MATCH_SYMPTOM_COLLECTOR, MATCH_EXACT_SYMBOL, MATCH_LEXICAL} == set(MATCHES)

_SYMBOL_TOKEN = re.compile(r"[\w.\-]+")
_LEXICAL_TOKEN = re.compile(r"[A-Za-z0-9]+")
# ``[^\W_]`` is a Unicode letter or digit.
_DOT_OR_UNDERSCORE = re.compile(r"[^\W_][._][^\W_]")  # (a)
_CAMEL_CASE = re.compile(r"[a-z][A-Z]")  # (b)
_LEADING_DOUBLE_DASH = re.compile(r"--[^\W_]")  # (c)
_INNER_HYPHEN = re.compile(r"(?<=[^\W_])-(?=[^\W_])")  # (d), counted: at least two

#: Words that are removed from the lexical terms of a query (never from the index).
STOP_WORDS: Final = frozenset(
    "a an and are as at be by can do does for from has have how i if in into is it its no not of on or should so "
    "such than that the their then there these this to was we what when where which while who why will with you".split()
)


@dataclass(frozen=True)
class Hits:
    """The outcome of one lookup: counts before the limit and the first ``limit`` records with their match kind."""

    total: int
    overlay: int
    public: int
    top: tuple[tuple[KbRecord, str], ...]


_EMPTY: Final = Hits(0, 0, 0, ())


def _fields(record: KbRecord) -> list[str]:
    return [record.title, *record.conditions, record.text if record.full_text is None else record.full_text]


def query_symbols(query: str) -> tuple[str, ...]:
    """The symbols of a query: tokens, trailing dots removed, that look like a name (contract 4.3)."""
    found: dict[str, None] = {}
    for token in _SYMBOL_TOKEN.findall(query):
        symbol = token.rstrip(".")
        if symbol and (
            _DOT_OR_UNDERSCORE.search(symbol)
            or _CAMEL_CASE.search(symbol)
            or _LEADING_DOUBLE_DASH.match(symbol)
            or len(_INNER_HYPHEN.findall(symbol)) >= 2
        ):
            found[symbol] = None
    return tuple(found)


def lexical_tokens(text: str) -> list[str]:
    """The lexical tokens of a string: maximal runs of ASCII letters and digits, lower-cased."""
    return [token.lower() for token in _LEXICAL_TOKEN.findall(text)]


class Index:
    """Immutable lookup index. Build with ``Index.build``; the constructor is not part of the API."""

    __slots__ = (
        "_records", "_ids", "_n_overlay", "_components", "_versions", "_symbols", "_postings", "_by_component",
        "_by_symptom", "_by_config_key", "_by_collector",
    )

    def __init__(
        self,
        records: tuple[KbRecord, ...],
        n_overlay: int,
        symbols: Mapping[str, array],
        postings: Mapping[str, tuple[array, array]],
        by_symptom: Mapping[str, tuple[int, ...]],
        by_config_key: Mapping[str, tuple[int, ...]],
        by_collector: Mapping[str, tuple[int, ...]],
    ) -> None:
        self._records = records
        self._ids = tuple(r.id for r in records)
        self._n_overlay = n_overlay
        self._components = tuple(r.component for r in records)
        self._versions = tuple(r.version for r in records)
        self._symbols = symbols
        self._postings = postings
        by_component: dict[str, list[int]] = {}
        for position, component in enumerate(self._components):
            if component is not None:
                by_component.setdefault(component, []).append(position)
        self._by_component = MappingProxyType({k: tuple(v) for k, v in by_component.items()})
        self._by_symptom = by_symptom
        self._by_config_key = by_config_key
        self._by_collector = by_collector

    # ------------------------------------------------------------------ construction

    @classmethod
    def build(
        cls,
        overlay: Iterable[KbRecord],
        public: Iterable[KbRecord],
        by_config_key: Mapping[str, Sequence[str]] | None = None,
        by_collector: Mapping[str, Sequence[str]] | None = None,
    ) -> "Index":
        """Index ``overlay`` and ``public`` records (each part in id order, overlay first).

        ``by_config_key`` and ``by_collector`` are the verified indexes of the bundle (ids of served frames).
        """
        overlay_sorted = sorted(overlay, key=lambda r: r.id)
        public_sorted = sorted(public, key=lambda r: r.id)
        records = tuple(overlay_sorted) + tuple(public_sorted)
        n_overlay = len(overlay_sorted)
        total = len(records)

        symbol_lists: dict[str, list[int]] = {}
        term_ids: dict[str, list[int]] = {}
        term_tfs: dict[str, list[int]] = {}
        lengths: list[int] = []
        for position, record in enumerate(records):
            fields = _fields(record)
            seen: set[str] = set()
            for text in fields:
                for token in _SYMBOL_TOKEN.findall(text):
                    seen.add(token)
                    if token.endswith(".") and len(token) > 1:
                        seen.add(token[:-1])
            for token in seen:
                symbol_lists.setdefault(token, []).append(position)
            document = [token for text in fields for token in lexical_tokens(text)]
            lengths.append(len(document))
            for token, tf in Counter(document).items():
                term_ids.setdefault(token, []).append(position)
                term_tfs.setdefault(token, []).append(tf)

        average = math.fsum(lengths) / total if total else 0.0
        postings: dict[str, tuple[array, array]] = {}
        for token, ids in term_ids.items():
            df = len(ids)
            idf = math.log(1 + (total - df + 0.5) / (df + 0.5))
            terms = array("d")
            for position, tf in zip(ids, term_tfs[token]):
                # The contract's expression, operand for operand: 0.75 * dl / avgdl is (0.75 * dl) / avgdl.
                length_term = 1 - 0.75 + 0.75 * lengths[position] / average if average else 1 - 0.75
                terms.append(idf * tf * 2.2 / (tf + 1.2 * length_term))
            postings[token] = (array("I", ids), terms)

        position_of = {record.id: position for position, record in enumerate(records) if position >= n_overlay}
        by_symptom: dict[str, list[int]] = {}
        for position in range(n_overlay):
            for symptom in records[position].symptoms:
                by_symptom.setdefault(symptom, []).append(position)

        def resolve(table: Mapping[str, Sequence[str]] | None) -> Mapping[str, tuple[int, ...]]:
            out: dict[str, tuple[int, ...]] = {}
            for key, ids in (table or {}).items():
                found = sorted({position_of[i] for i in ids if i in position_of})
                if found:
                    out[key] = tuple(found)
            return MappingProxyType(out)

        return cls(
            records,
            n_overlay,
            MappingProxyType({k: array("I", v) for k, v in symbol_lists.items()}),
            MappingProxyType(postings),
            MappingProxyType({k: tuple(v) for k, v in by_symptom.items()}),
            resolve(by_config_key),
            resolve(by_collector),
        )

    # ------------------------------------------------------------------ queries

    @property
    def size(self) -> int:
        return len(self._records)

    def _admits(self, position: int, component: str | None, version: str | None) -> bool:
        if component is not None and self._components[position] != component:
            return False
        return version is None or self._versions[position] == version

    def frames(
        self,
        *,
        component: str | None,
        version: str | None,
        config_key: str | None,
        symptom: str | None,
        symptom_collectors: Sequence[str] = (),
        limit: int,
    ) -> Hits:
        """``lookup_fact_frames``: all given filters hold; overlay records first, then public, each by id.

        The match of a record is ``filter``, except a public frame found only through the collector join of a
        symptom, which is ``symptom-collector``. A record that qualifies by a filter as well is ``filter``.
        """
        candidates: set[int] | None = None
        if config_key is not None:
            found = {p for p in self._symbols.get(config_key, ()) if p < self._n_overlay}
            found.update(self._by_config_key.get(config_key, ()))
            candidates = found
        if symptom is not None:
            joined: set[int] = set(self._by_symptom.get(symptom, ()))
            for collector in symptom_collectors:
                joined.update(self._by_collector.get(collector, ()))
            candidates = joined if candidates is None else candidates & joined
        if candidates is None:
            if component is None:
                pool: Iterable[int] = range(len(self._records))
            else:
                pool = self._by_component.get(component, ())
            chosen = [p for p in pool if self._admits(p, component, version)]
        else:
            chosen = sorted(p for p in candidates if self._admits(p, component, version))
        match_public = MATCH_SYMPTOM_COLLECTOR if symptom is not None and config_key is None else MATCH_FILTER
        overlay_count = sum(1 for p in chosen if p < self._n_overlay)
        top = tuple(
            (self._records[p], MATCH_FILTER if p < self._n_overlay else match_public) for p in chosen[:limit]
        )
        return Hits(len(chosen), overlay_count, len(chosen) - overlay_count, top)

    def search(self, query: str, *, component: str | None, version: str | None, limit: int) -> Hits:
        """``lookup_kb``: exact-symbol tier first (overlay, then score, then id), then lexical (score, then overlay, then id)."""
        exact: set[int] = set()
        for symbol in query_symbols(query):
            for position in self._symbols.get(symbol, ()):
                if self._admits(position, component, version):
                    exact.add(position)
        terms: dict[int, list[float]] = {}
        for token in sorted(set(lexical_tokens(query)) - STOP_WORDS):
            posting = self._postings.get(token)
            if posting is None:
                continue
            for position, term in zip(*posting):
                if not self._admits(position, component, version):
                    continue
                bucket = terms.get(position)
                if bucket is None:
                    terms[position] = [term]
                else:
                    bucket.append(term)
        keys: list[tuple[int, int, int, str, int]] = []  # (tier, first, second, id, position)
        n_overlay = self._n_overlay
        for position in exact.union(terms):
            score = math.fsum(terms[position]) if position in terms else 0.0
            tier = 0 if position in exact else 1
            if tier == 1 and not score > 0:
                continue
            provenance = 0 if position < n_overlay else 1
            q = round(score * 1e9)
            # Tier 0: (provenance, -q, id). Tier 1: (-q, provenance, id).
            first, second = (provenance, -q) if tier == 0 else (-q, provenance)
            keys.append((tier, first, second, self._ids[position], position))
        if not keys:
            return _EMPTY
        overlay_count = sum(1 for key in keys if key[4] < n_overlay)
        best = heapq.nsmallest(limit, keys)
        top = tuple(
            (self._records[key[4]], MATCH_EXACT_SYMBOL if key[0] == 0 else MATCH_LEXICAL) for key in best
        )
        return Hits(len(keys), overlay_count, len(keys) - overlay_count, top)

