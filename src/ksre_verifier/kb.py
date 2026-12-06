"""The knowledge base: an optional verified bundle and an optional private overlay behind one lookup index.

A ``KnowledgeBase`` is built once, at startup, and is immutable afterwards (a frozen dataclass whose members
are tuples, frozen sets and read-only mappings). Request threads only read it; no request reads a file.

``KnowledgeBase.from_paths`` loads from two directories (either may be ``None``). ``load_knowledge_base``
is the startup entry point: it raises ``KbLoadError`` carrying one closed reason and nothing else, so a caller
can log a static line without a path or an exception text.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Callable, Final, Mapping, Sequence

from jsonschema import Draft202012Validator

from . import kb_bundle, kb_overlay
from .context import EvaluationError
from .kb_bundle import Bundle
from .kb_index import Hits, Index
from .kb_overlay import Overlay
from .ontology import READ_ACTION_CLASS, Ontology, get_ontology
from .schemas import load_schema

__all__ = [
    "KnowledgeBase",
    "KbLoadError",
    "REASON_BUNDLE_REJECTED",
    "REASON_OVERLAY_REJECTED",
    "load_knowledge_base",
    "symptom_collector_table",
]

REASON_BUNDLE_REJECTED: Final = "kb-bundle-rejected"
REASON_OVERLAY_REJECTED: Final = "kb-overlay-rejected"


class KbLoadError(Exception):
    """The knowledge base cannot be built. ``reason`` is ``kb-bundle-rejected`` or ``kb-overlay-rejected``; nothing else is kept."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def symptom_collector_table(
    ontology: Ontology, plan: Callable[..., Any] | None = None
) -> Mapping[str, tuple[str, ...]]:
    """Symptom id to the ``verification_collectors`` of the pinned diagnostic plan, validated as ``plan_diagnostics`` does.

    Computed once at startup. Raises ``EvaluationError`` when a plan is unusable.
    """
    from ksre import causal as ksre_causal

    planner = plan or ksre_causal.plan_diagnostic_investigation
    table: dict[str, tuple[str, ...]] = {}
    for symptom in ontology.symptoms:
        result = planner(ontology.document("causal"), symptom)
        if getattr(result, "symptom_id", None) != symptom:
            raise EvaluationError
        collectors = getattr(result, "verification_collectors", None)
        if not isinstance(collectors, (list, tuple)) or not collectors:
            raise EvaluationError
        for cid in collectors:
            if not isinstance(cid, str) or ontology.collectors.get(cid) != READ_ACTION_CLASS:
                raise EvaluationError
        table[symptom] = tuple(collectors)
    return MappingProxyType(table)


def _bundle_identity(bundle: Bundle) -> dict[str, Any]:
    return {
        "name": bundle.name,
        "bundle_version": bundle.bundle_version,
        "manifest_sha256": bundle.manifest_sha256,
        "bundle_sha256": bundle.bundle_sha256,
        "known_release": bundle.known_release,
        "components": {"kafka": bundle.components["kafka"], "strimzi": bundle.components["strimzi"]},
        "frames": bundle.frames_served,
        "refused": {
            "secret_shaped": bundle.refused.secret_shaped,
            "unknown_collector": bundle.refused.unknown_collector,
            "unservable": bundle.refused.unservable,
        },
    }


def _overlay_identity(overlay: Overlay) -> dict[str, Any]:
    return {
        "digest": overlay.digest,
        "files": len(overlay.files),
        "records": len(overlay.records),
        "refused": {
            "secret_shaped": overlay.refused.secret_shaped,
            "malformed": overlay.refused.malformed,
            "entry": overlay.refused.entry,
        },
    }


def _supported_versions(bundle: Bundle | None, overlay: Overlay | None) -> Mapping[str, frozenset[str]]:
    supported: dict[str, set[str]] = {}
    if bundle is not None:
        for component in ("kafka", "strimzi"):
            if any(record.component == component for record in bundle.records):
                supported.setdefault(component, set()).add(bundle.components[component])
    if overlay is not None:
        for record in overlay.records:
            if record.component is not None and record.version is not None:
                supported.setdefault(record.component, set()).add(record.version)
    return MappingProxyType({component: frozenset(versions) for component, versions in supported.items()})


@dataclass(frozen=True)
class KnowledgeBase:
    """The loaded knowledge. Build it with ``build``, ``from_paths`` or ``load_knowledge_base``."""

    bundle: Bundle | None
    overlay: Overlay | None
    index: Index
    symptom_collectors: Mapping[str, tuple[str, ...]]
    supported_versions: Mapping[str, frozenset[str]]
    #: The ``details.kb`` block as canonical JSON text (a string cannot be mutated).
    identity_json: str

    @classmethod
    def build(
        cls,
        bundle: Bundle | None,
        overlay: Overlay | None,
        symptom_collectors: Mapping[str, Sequence[str]],
    ) -> "KnowledgeBase":
        """Index ``bundle`` and ``overlay`` (either may be ``None``). ``symptom_collectors`` is the startup join table."""
        identity = {
            "bundle": None if bundle is None else _bundle_identity(bundle),
            "overlay": None if overlay is None else _overlay_identity(overlay),
        }
        # The identity must fit its own output schema, so that a lookup can never fail it at request time.
        definition = load_schema("lookup_kb", "output")["$defs"]["kb_identity"]
        Draft202012Validator.check_schema(definition)
        Draft202012Validator(definition).validate(identity)
        index = Index.build(
            () if overlay is None else overlay.records,
            () if bundle is None else bundle.records,
            None if bundle is None else bundle.by_config_key,
            None if bundle is None else bundle.by_collector,
        )
        return cls(
            bundle=bundle,
            overlay=overlay,
            index=index,
            symptom_collectors=MappingProxyType({k: tuple(v) for k, v in symptom_collectors.items()}),
            supported_versions=_supported_versions(bundle, overlay),
            identity_json=json.dumps(identity, sort_keys=True, separators=(",", ":")),
        )

    @classmethod
    def from_paths(
        cls,
        bundle_dir: Any = None,
        overlay_dir: Any = None,
        *,
        ontology: Ontology | None = None,
        plan: Callable[..., Any] | None = None,
    ) -> "KnowledgeBase":
        """Load the bundle and the overlay from directories (``None`` skips one). Raises ``BundleRejected`` or ``OverlayRejected``."""
        ont = ontology or get_ontology()
        bundle = None if bundle_dir is None else kb_bundle.load_bundle(bundle_dir, ont.collectors)
        overlay = None if overlay_dir is None else kb_overlay.load_overlay(overlay_dir, ont.collectors, ont.symptoms)
        return cls.build(bundle, overlay, symptom_collector_table(ont, plan))

    # ------------------------------------------------------------------ read-only views

    @property
    def loaded(self) -> bool:
        return self.bundle is not None or self.overlay is not None

    @property
    def manifest_sha256(self) -> str | None:
        return None if self.bundle is None else self.bundle.manifest_sha256

    def identity(self) -> dict[str, Any]:
        """A fresh copy of the ``details.kb`` block."""
        value: dict[str, Any] = json.loads(self.identity_json)
        return value

    def supports(self, component: str, version: str) -> bool:
        """Exact string equality with a version that the bundle or a served overlay record declares for ``component``."""
        return version in self.supported_versions.get(component, frozenset())

    def collectors_of(self, symptom: str) -> tuple[str, ...]:
        return self.symptom_collectors.get(symptom, ())

    def lookup_frames(
        self, *, component: str | None, version: str | None, config_key: str | None, symptom: str | None, limit: int
    ) -> Hits:
        return self.index.frames(
            component=component,
            version=version,
            config_key=config_key,
            symptom=symptom,
            symptom_collectors=() if symptom is None else self.collectors_of(symptom),
            limit=limit,
        )

    def search(self, query: str, *, component: str | None, version: str | None, limit: int) -> Hits:
        return self.index.search(query, component=component, version=version, limit=limit)

    def log_counts(self) -> dict[str, int]:
        """The integer members of the ``kb-loaded`` log line."""
        bundle, overlay = self.bundle, self.overlay
        return {
            "kb_frames": 0 if bundle is None else bundle.frames_served,
            "kb_frames_refused": 0
            if bundle is None
            else bundle.refused.secret_shaped + bundle.refused.unknown_collector + bundle.refused.unservable,
            "kb_overlay_files": 0 if overlay is None else len(overlay.files),
            "kb_overlay_records": 0 if overlay is None else len(overlay.records),
            "kb_overlay_refused_secret": 0 if overlay is None else overlay.refused.secret_shaped,
            "kb_overlay_refused_malformed": 0 if overlay is None else overlay.refused.malformed,
            "kb_overlay_refused_entry": 0 if overlay is None else overlay.refused.entry,
        }


def load_knowledge_base(bundle_dir: Any = None, overlay_dir: Any = None) -> KnowledgeBase:
    """Startup entry point. Any failure is a ``KbLoadError`` with a closed reason, whatever went wrong inside.

    A bundle failure (including an unusable index of the bundle) is ``kb-bundle-rejected``; an overlay failure is
    ``kb-overlay-rejected``. A failure after both loaded is attributed to the bundle when there is one.
    """
    try:
        ont = get_ontology()
        table = symptom_collector_table(ont)
    except Exception:
        raise KbLoadError(REASON_BUNDLE_REJECTED if bundle_dir is not None else REASON_OVERLAY_REJECTED) from None
    bundle: Bundle | None = None
    overlay: Overlay | None = None
    if bundle_dir is not None:
        try:
            bundle = kb_bundle.load_bundle(bundle_dir, ont.collectors)
        except Exception:  # BundleRejected, and anything unexpected
            raise KbLoadError(REASON_BUNDLE_REJECTED) from None
    if overlay_dir is not None:
        try:
            overlay = kb_overlay.load_overlay(overlay_dir, ont.collectors, ont.symptoms)
        except Exception:  # OverlayRejected, and anything unexpected
            raise KbLoadError(REASON_OVERLAY_REJECTED) from None
    try:
        return KnowledgeBase.build(bundle, overlay, table)
    except Exception:
        raise KbLoadError(REASON_BUNDLE_REJECTED if bundle is not None else REASON_OVERLAY_REJECTED) from None

