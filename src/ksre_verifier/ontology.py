"""Read-once, immutable view of the four pinned operational documents."""

from __future__ import annotations

import copy
import json
import re
from importlib import metadata
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Callable, Mapping

import ksre
from ksre import actions as ksre_actions
from ksre import bundle as ksre_bundle
from ksre import causal as ksre_causal
from ksre import ownership as ksre_ownership
from ksre import schemas as ksre_schemas
from ksre import verdicts as ksre_verdicts

from .pin import PinError, load_pin, validate_pin

DOCUMENT_NAMES = ("actions", "causal", "collectors", "ownership")

READ_ACTION_CLASS = "ksre:action-class/read"
GITOPS_TIERS = frozenset({"ksre:tier/gitops-source", "ksre:tier/gitops-controller"})


class StartupError(Exception):
    """The ontology or pin cannot be used. The message is static (no request data is involved)."""


def _load_collectors_doc() -> dict[str, Any]:
    import yaml  # PyYAML is a dependency of ksre; ksre has no loader for the full collectors document.

    try:
        path = ksre_schemas.operational_dir() / "collectors.yaml"
        with open(path, encoding="utf-8") as handle:
            data = yaml.safe_load(handle)
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def default_loaders() -> dict[str, Callable[[], Any]]:
    return {
        "actions": ksre_actions.load_actions_doc,
        "causal": ksre_causal.load_causal_doc,
        "collectors": _load_collectors_doc,
        "ownership": ksre_ownership.load_ownership_doc,
    }


def load_documents(loaders: Mapping[str, Callable[[], Any]] | None = None) -> dict[str, Any]:
    """Run the loaders once. Loader failures become empty documents (detected by the self-check)."""
    active = dict(default_loaders())
    if loaders:
        active.update(loaders)
    docs: dict[str, Any] = {}
    for name in DOCUMENT_NAMES:
        try:
            docs[name] = active[name]()
        except Exception:
            docs[name] = None
    return docs


def self_check(docs: Mapping[str, Any] | None = None, pin: Mapping[str, Any] | None = None) -> None:
    """Startup self-check. Raises ``StartupError`` with static text; never includes data.

    * ``ksre.__version__`` equals the pin version;
    * the ontology's own bundle check finds the installed files identical to its published manifest
      (``ksre.bundle.check()`` returns no problems; its messages are never kept or printed) and the
      manifest digest equals the pinned digest (``ksre.bundle.published_digest()``);
    * the verdict contract version is a 0.4.x version;
    * the four operational documents load non-empty.
    """
    try:
        active_pin = dict(pin) if pin is not None else load_pin()
        validate_pin(active_pin)
    except (PinError, TypeError, ValueError) as exc:
        raise StartupError("ontology pin is invalid") from exc
    if ksre.__version__ != active_pin["version"]:
        raise StartupError("installed ontology version differs from the pin")
    try:
        digest = ksre_bundle.published_digest()
        problems = ksre_bundle.check()
        contract = ksre_verdicts.contract_version()
    except Exception as exc:
        raise StartupError("the ontology bundle cannot be verified") from exc
    if digest != active_pin["bundle_digest"]:
        raise StartupError("installed ontology bundle digest differs from the pin")
    if problems:
        raise StartupError("installed ontology files differ from the published bundle")
    if not isinstance(contract, str) or re.fullmatch(r"0\.4\.(0|[1-9][0-9]*)", contract) is None:
        raise StartupError("installed ontology verdict contract is not a 0.4.x version")
    loaded = docs if docs is not None else load_documents()
    for name in DOCUMENT_NAMES:
        doc = loaded.get(name)
        if not isinstance(doc, dict) or not doc:
            raise StartupError("an operational ontology document is missing or empty")
    try:
        from .pinned_data import verify_catalogues

        verify_catalogues()
    except Exception as exc:
        raise StartupError("pinned catalogues do not match the pin") from exc


def installed_commit_id() -> str | None:
    """The git commit the installed ``ksre`` distribution was built from, else ``None``.

    Read from the distribution's ``direct_url.json`` (PEP 610), which an installer writes for a
    VCS requirement. ``None`` when that file is absent, unreadable or carries no commit (an index
    or wheel install): the commit then cannot be verified, which is not an error.
    """
    try:
        text = metadata.distribution("ksre").read_text("direct_url.json")
        info = json.loads(text) if text else None
    except Exception:
        return None
    vcs = info.get("vcs_info") if isinstance(info, dict) else None
    commit = vcs.get("commit_id") if isinstance(vcs, dict) else None
    return commit if isinstance(commit, str) and commit else None


def verify_installed_commit(pin: Mapping[str, Any] | None = None) -> bool:
    """``True`` when the installed commit equals the pin, ``False`` when it cannot be known.

    Raises ``StartupError`` (static text) when the installed distribution records a different commit.
    """
    active = dict(pin) if pin is not None else load_pin()
    commit = installed_commit_id()
    if commit is None:
        return False
    if commit != active["git_commit"]:
        raise StartupError("installed ontology commit differs from the pin")
    return True


@dataclass(frozen=True)
class ActionInfo:
    id: str
    required_collectors: tuple[str, ...]
    preconditions: tuple[str, ...]
    requires_human_approval: bool


@dataclass(frozen=True)
class ResourceInfo:
    id: str
    kind: str
    tier: str
    canonical_mutation_path: str
    group: str = ""
    parent: str | None = None
    reconciled_by: str | None = None


@dataclass(frozen=True)
class Edge:
    source: str
    target: str
    condition: str
    collector: str | None
    premature: tuple[str, ...]


def _as_tuple(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    return tuple(item for item in value if isinstance(item, str))


#: Parents the ownership model accepts for a resource besides its ``parent_resource``. A StrimziPodSet is
#: owned by a KafkaNodePool (the model parent) or directly by the Kafka custom resource; the pinned resolver
#: follows the observed parent and redirects there (ownership invariant R5).
ALTERNATIVE_PARENTS: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {"ksre:resource/broker-strimzipodset": ("ksre:resource/strimzi-kafka-cr",)}
)


def group_key(value: Any) -> str:
    """Api group as the resolver compares it: lower-case, with the empty group and ``core`` equal."""
    text = value.strip().lower() if isinstance(value, str) else ""
    return "core" if text in ("", "core") else text


def reconciler_accepted(resource: "ResourceInfo", stated: Any) -> bool:
    """Whether a STATED ``reconciling_controller`` is acceptable for ``resource``.

    At least as strict as the pinned resolver's comparison for the request target: a resource that declares no
    ``reconciled_by`` accepts any stated value; otherwise the stated value must equal it exactly (no
    normalisation, case-sensitive; an empty string is a stated value and does not match). The 0.4.0 resolver
    strips surrounding whitespace before it compares and reads an empty value as no statement; this function
    does not, so it refuses every value the resolver refuses and the padded and empty spellings as well. An
    ABSENT value is never compared (the resolver accepts it), so callers only ask when the key is present.
    """
    return resource.reconciled_by is None or stated == resource.reconciled_by


class Ontology:
    """Immutable catalogue derived from the pinned documents. Raw documents stay private."""

    def __init__(self, docs: Mapping[str, Any], pin: Mapping[str, Any]) -> None:
        self_check(docs, pin)
        self._docs = {name: copy.deepcopy(docs[name]) for name in DOCUMENT_NAMES}
        actions = self._docs["actions"].get("actions") or []
        self.actions: Mapping[str, ActionInfo] = MappingProxyType(
            {
                a["id"]: ActionInfo(
                    id=a["id"],
                    required_collectors=_as_tuple(a.get("required_collectors")),
                    preconditions=_as_tuple(a.get("preconditions")),
                    requires_human_approval=a.get("requires_human_approval") is True,
                )
                for a in actions
            }
        )
        self.symptoms: tuple[str, ...] = tuple(s["id"] for s in self._docs["causal"].get("symptoms") or [])
        nodes = []
        for cat in ("symptoms", "intermediate_states", "root_causes"):
            nodes.extend(n["id"] for n in self._docs["causal"].get(cat) or [])
        self.causal_nodes: frozenset[str] = frozenset(nodes)
        self.edges: frozenset[tuple[str, str, str, str | None]] = frozenset(
            (e["from"], e["to"], e.get("condition", ""), e.get("verification_collector"))
            for e in self._docs["causal"].get("edges") or []
        )
        self.collectors: Mapping[str, str] = MappingProxyType(
            {c["id"]: c.get("action_class", "") for c in self._docs["collectors"].get("collectors") or []}
        )
        self.resources: Mapping[str, ResourceInfo] = MappingProxyType(
            {
                r["id"]: ResourceInfo(
                    r["id"],
                    r.get("kind", ""),
                    r.get("tier", ""),
                    r.get("canonical_mutation_path", ""),
                    r.get("group", "") if isinstance(r.get("group"), str) else "",
                    r.get("parent_resource") if isinstance(r.get("parent_resource"), str) else None,
                    r.get("reconciled_by") if isinstance(r.get("reconciled_by"), str) and r.get("reconciled_by") else None,
                )
                for r in self._docs["ownership"].get("resources") or []
            }
        )
        self.invariants: frozenset[str] = frozenset(i["id"] for i in self._docs["ownership"].get("invariants") or [])
        self.on_violations: frozenset[str] = frozenset(
            i["on_violation"] for i in self._docs["ownership"].get("invariants") or [] if isinstance(i.get("on_violation"), str)
        )
        self.mutation_paths: frozenset[str] = frozenset(r.canonical_mutation_path for r in self.resources.values())
        self.resource_kinds: frozenset[str] = frozenset(r.kind.casefold() for r in self.resources.values())

    # Raw documents are handed to ksre only; never serialised into a response.
    def document(self, name: str) -> dict[str, Any]:
        return copy.deepcopy(self._docs[name])

    def registers_group(self, kind: Any, api_group: Any) -> bool:
        """True when a registered resource of ``kind`` (case-insensitive) has ``api_group`` (``""`` and ``core`` are equal)."""
        if not isinstance(kind, str):
            return False
        folded = kind.casefold()
        return any(r.kind.casefold() == folded and group_key(r.group) == group_key(api_group) for r in self.resources.values())

    def parents_of(self, resource: "ResourceInfo | None") -> tuple["ResourceInfo", ...]:
        """The resources the model accepts as the parent of ``resource``: its ``parent_resource`` first, then
        any registered alternative (``ALTERNATIVE_PARENTS``). Empty when the resource has no parent."""
        if resource is None:
            return ()
        ids = ([resource.parent] if resource.parent else []) + list(ALTERNATIVE_PARENTS.get(resource.id, ()))
        return tuple(self.resources[i] for i in dict.fromkeys(ids) if i in self.resources)

    def is_gitops_resource(self, resource_id: str) -> bool:
        info = self.resources.get(resource_id)
        return info is not None and info.tier in GITOPS_TIERS


_cached: Ontology | None = None


def get_ontology() -> Ontology:
    """Load (once per process) and return the pinned ontology; raises ``StartupError``."""
    global _cached
    if _cached is None:
        try:
            pin = load_pin()
        except PinError as exc:
            raise StartupError("ontology pin is invalid") from exc
        docs = load_documents()
        try:
            _cached = Ontology(docs, pin)
        except StartupError:
            raise
        except Exception as exc:
            raise StartupError("an operational ontology document is malformed") from exc
    return _cached
