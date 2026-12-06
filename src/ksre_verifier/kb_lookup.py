"""``lookup_fact_frames`` and ``lookup_kb`` after the common stages (contract 4.2 and 4.4).

Both tools are always proposals: they read knowledge and decide nothing about an action. The steps run in
a fixed order and the first that applies decides:

1. no knowledge base is loaded: missing precondition ``kb-not-loaded``;
2. ``expected_kb_manifest_sha256`` is given and differs from the loaded bundle's (or no bundle is loaded):
   fail closed, rule ``kb-bundle-mismatch``;
3. (``lookup_fact_frames``) the symptom is not one of the pinned ontology: ``unknown-symptom``;
4. ``version`` is not supported for ``component``: ``unsupported-kb-version``;
5. nothing matches: ``kb-no-match``;
6. otherwise ``pass`` with claim status ``cited``.

Nothing from the request is echoed: the envelope carries records of the knowledge base, counts and the
static identity block, never the query, a filter value or a symbol.
"""

from __future__ import annotations

from typing import Any

from . import envelope as env
from . import results
from .context import Context, EvaluationError
from .kb import KnowledgeBase
from .kb_index import Hits
from .kb_records import PROVENANCE_OVERLAY, PROVENANCE_PUBLIC, render_record

__all__ = ["lookup_fact_frames", "lookup_kb"]

DEFAULT_FRAMES_LIMIT = 20
DEFAULT_KB_LIMIT = 5


def _limit(args: dict[str, Any], default: int) -> int:
    """The limit as an ``int``: a JSON Schema ``integer`` also admits a float with no fraction, such as ``5.0``."""
    return int(args.get("limit", default))


def _common(ctx: Context, kb: KnowledgeBase | None) -> dict[str, Any] | None:
    """Steps 1 and 2. ``None`` means: go on."""
    if kb is None or not kb.loaded:
        return env.missing_precondition(ctx.tool, ctx.gate, "kb-not-loaded")
    expected = ctx.args.get("expected_kb_manifest_sha256")
    if expected is not None and expected != kb.manifest_sha256:
        return env.fail_closed(
            ctx.tool, ctx.gate, results.UNKNOWN_SCHEMA, "kb-bundle-mismatch", "/expected_kb_manifest_sha256",
            kb=kb.identity(),
        )
    return None


def _version_gate(ctx: Context, kb: KnowledgeBase) -> dict[str, Any] | None:
    """Step 4."""
    version = ctx.args.get("version")
    if version is not None and not kb.supports(ctx.args["component"], version):
        return env.missing_precondition(ctx.tool, ctx.gate, "unsupported-kb-version", "/version", kb=kb.identity())
    return None


def _finish(ctx: Context, kb: KnowledgeBase, hits: Hits) -> dict[str, Any]:
    """Steps 5 and 6."""
    if hits.total == 0:
        return env.missing_precondition(ctx.tool, ctx.gate, "kb-no-match", kb=kb.identity())
    records = [render_record(record, rank, match) for rank, (record, match) in enumerate(hits.top, start=1)]
    return env.build(
        ctx.tool,
        results.passed(ctx.gate, "cited"),
        kb=kb.identity(),
        records=records,
        total_matches=hits.total,
        matches_by_provenance={PROVENANCE_OVERLAY: hits.overlay, PROVENANCE_PUBLIC: hits.public},
        truncated=hits.total > len(records),
    )


def lookup_fact_frames(ctx: Context) -> dict[str, Any]:
    kb = ctx.kb
    early = _common(ctx, kb)
    if early is not None:
        return early
    if kb is None:
        raise EvaluationError
    args = ctx.args
    symptom = args.get("symptom")
    if symptom is not None and symptom not in ctx.ontology.symptoms:
        return env.missing_precondition(ctx.tool, ctx.gate, "unknown-symptom", "/symptom", kb=kb.identity())
    blocked = _version_gate(ctx, kb)
    if blocked is not None:
        return blocked
    hits = kb.lookup_frames(
        component=args.get("component"),
        version=args.get("version"),
        config_key=args.get("config_key"),
        symptom=symptom,
        limit=_limit(args, DEFAULT_FRAMES_LIMIT),
    )
    return _finish(ctx, kb, hits)


def lookup_kb(ctx: Context) -> dict[str, Any]:
    kb = ctx.kb
    early = _common(ctx, kb)
    if early is not None:
        return early
    if kb is None:
        raise EvaluationError
    args = ctx.args
    blocked = _version_gate(ctx, kb)
    if blocked is not None:
        return blocked
    hits = kb.search(
        args["query"],
        component=args.get("component"),
        version=args.get("version"),
        limit=_limit(args, DEFAULT_KB_LIMIT),
    )
    return _finish(ctx, kb, hits)
