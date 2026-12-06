"""Agreement of alternative representations of one observation (contract section 5.2).

The pinned evaluator (``ksre.actions``) reads several logical observations from more than one field
(``phase`` or ``pod_phase``; ``containers_ready``, ``ready``, ``pod_ready`` or the container counts; ...).
For some it takes the first available representation, so a fact that states two different things can
look healthy through the first one. This module defines every such group in ONE table and rejects a
request that contains such a fact before the evaluator is called.

The check is deliberately broader than what the evaluator reads: every fact that is not stale is checked
against every group, whatever the action, the collector, the fact's target or the other evidence. No
scope reasoning is copied from the evaluator, so a change in what it reads cannot silently skip a check.

| group | representations | rule |
|---|---|---|
| ``urp-count`` | ``urp_count``, ``under_replicated_partitions`` | equal |
| ``pod-phase`` | ``phase``, ``pod_phase`` | equal |
| ``pod-readiness`` | ``containers_ready``, ``ready``, ``pod_ready``, ``ready_containers`` + ``total_containers`` | flags equal; ``ready_containers <= total_containers``; counts mean ``ready_containers == total_containers and total_containers > 0`` |
| ``other-brokers-restarting`` | ``other_brokers_restarting``, ``other_broker_restarting``, ``restarting_brokers`` | flags equal; the list means "some listed broker is not the request target" |
| ``cluster-health`` | ``cluster_brokers_healthy``, ``cluster_healthy``, ``all_brokers_healthy``, ``healthy_peers`` | equal |
| ``partition-inventory`` | ``hosted_partition_count``, ``partitions`` | the count equals the list length |
| ``git-staged`` | ``git_staged``, ``git_commit_staged`` | equal |
| ``lossless-scope`` | ``lossless_rollback_verified``, ``patch_scope`` | the flag equals ``patch_scope == "lossless_operational_annotation"`` |

``BINDING_GROUPS`` covers the untyped broker and Kafka-cluster binding keys, read from the fact and its
``target``, ``facts`` and ``payload`` objects. Across facts: non-stale facts with the same collector and the
same target identity (cluster, namespace, kind case-insensitively, name, api group when present) must give
the same value for every group. A stale duplicate next to a fresh fact is ignored.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Mapping, Sequence

from .freshness import is_fresh

LOSSLESS_SCOPE = "lossless_operational_annotation"

Path = tuple[str, ...]
Observation = tuple[Path, Any]


@dataclass(frozen=True)
class AliasGroup:
    """One logical observation and the typed fields that carry it, in the evaluator's preference order."""

    name: str
    fields: tuple[str, ...]
    rule: str


ALIAS_GROUPS: tuple[AliasGroup, ...] = (
    AliasGroup("urp-count", ("urp_count", "under_replicated_partitions"), "equal"),
    AliasGroup("pod-phase", ("phase", "pod_phase"), "equal"),
    AliasGroup("pod-readiness", ("containers_ready", "ready", "pod_ready", "ready_containers", "total_containers"), "readiness"),
    AliasGroup("other-brokers-restarting",
               ("other_brokers_restarting", "other_broker_restarting", "restarting_brokers"), "restarting"),
    AliasGroup("cluster-health",
               ("cluster_brokers_healthy", "cluster_healthy", "all_brokers_healthy", "healthy_peers"), "equal"),
    AliasGroup("partition-inventory", ("hosted_partition_count", "partitions"), "inventory"),
    AliasGroup("git-staged", ("git_staged", "git_commit_staged"), "equal"),
    AliasGroup("lossless-scope", ("lossless_rollback_verified", "patch_scope"), "lossless"),
)

#: Typed telemetry fields that carry their observation in exactly one representation (or whose alias
#: chain can only make the evaluator stricter: ``True`` wins, so a second representation cannot mask).
SINGLE_REPRESENTATION_FIELDS: frozenset[str] = frozenset({
    "restarting",                 # peer pod: True wins (blocks)
    "degraded",                   # peer pod: True wins (blocks)
    "gitops_managed",             # with argo_synced: either True blocks
    "argo_synced",
    "complete_partition_inventory",
    "healthy_surviving_brokers",
    "decommissioned",
    "consumer_group_state",
})

#: Facts that are not telemetry and never part of a group.
NON_TELEMETRY_FIELDS = frozenset({"target", "observed_at", "max_age_seconds", "evidence_ref", "ownership_observation"})

_BINDING_CONTAINERS = ("", "target", "facts", "payload")  # "" is the fact itself


@dataclass(frozen=True)
class BindingGroup:
    """Untyped keys that the evaluator reads from the fact and from nested ``target``/``facts``/``payload``."""

    name: str
    keys: tuple[str, ...]


BINDING_GROUPS: tuple[BindingGroup, ...] = (
    BindingGroup("broker-binding", ("broker_id", "target_broker_id")),
    BindingGroup("kafka-cluster-binding", ("kafka_cluster", "cluster_name")),
)


@dataclass(frozen=True)
class Disagreement:
    index: int           # position of the disagreeing fact in the request evidence
    path: Path           # path of the first disagreeing field inside that fact
    stale_collectors: tuple[str, ...]  # collectors in the catalogue that have only stale facts


# ----------------------------------------------------------------------------- observations

def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _as_int(value: Any) -> int | None:
    if _is_int(value):
        return int(value)
    if isinstance(value, float) and value == value and value not in (float("inf"), float("-inf")) and value.is_integer():
        return int(value)
    return None


def _present(fact: Mapping[str, Any], names: Sequence[str]) -> list[tuple[str, Any]]:
    return [(n, fact[n]) for n in names if n in fact]


def _equal(group: AliasGroup, fact: Mapping[str, Any], target_name: str) -> tuple[list[Observation], Path | None]:
    out: list[Observation] = []
    for name, value in _present(fact, group.fields):
        if group.name == "urp-count":
            number = _as_int(value)
            if number is None:
                continue
            value = number
        elif group.name == "pod-phase":
            if not isinstance(value, str):
                continue
        elif not isinstance(value, bool):
            continue
        out.append(((name,), value))
    return out, None


def _readiness(group: AliasGroup, fact: Mapping[str, Any], target_name: str) -> tuple[list[Observation], Path | None]:
    out: list[Observation] = [((n,), v) for n, v in _present(fact, group.fields[:3]) if isinstance(v, bool)]
    ready, total = _as_int(fact.get("ready_containers")), _as_int(fact.get("total_containers"))
    if ready is not None and total is not None:
        if ready > total:
            return out, ("ready_containers",)
        out.append((("ready_containers",), ready == total and total > 0))
    return out, None


def _restarting(group: AliasGroup, fact: Mapping[str, Any], target_name: str) -> tuple[list[Observation], Path | None]:
    out: list[Observation] = [((n,), v) for n, v in _present(fact, group.fields[:2]) if isinstance(v, bool)]
    listed = fact.get("restarting_brokers")
    if isinstance(listed, list):
        out.append((("restarting_brokers",), any(str(b) != target_name for b in listed)))
    return out, None


def _inventory(group: AliasGroup, fact: Mapping[str, Any], target_name: str) -> tuple[list[Observation], Path | None]:
    count, listed = _as_int(fact.get("hosted_partition_count")), fact.get("partitions")
    out: list[Observation] = []
    if count is not None:
        out.append((("hosted_partition_count",), count))
    if isinstance(listed, list):
        out.append((("partitions",), len(listed)))
    return out, None


def _lossless(group: AliasGroup, fact: Mapping[str, Any], target_name: str) -> tuple[list[Observation], Path | None]:
    out: list[Observation] = []
    if isinstance(fact.get("lossless_rollback_verified"), bool):
        out.append((("lossless_rollback_verified",), fact["lossless_rollback_verified"]))
    if isinstance(fact.get("patch_scope"), str):
        out.append((("patch_scope",), fact["patch_scope"] == LOSSLESS_SCOPE))
    return out, None


_RULES: dict[str, Callable[[AliasGroup, Mapping[str, Any], str], tuple[list[Observation], Path | None]]] = {
    "equal": _equal,
    "readiness": _readiness,
    "restarting": _restarting,
    "inventory": _inventory,
    "lossless": _lossless,
}


def observations(group: AliasGroup, fact: Mapping[str, Any], target_name: str) -> tuple[list[Observation], Path | None]:
    """The present representations of ``group`` in ``fact`` as ``(field path, canonical value)``, in table order.

    The second member is the path of a field that is inconsistent on its own (``ready_containers`` above
    ``total_containers``), else ``None``.
    """
    return _RULES[group.rule](group, fact, target_name)


def binding_observations(group: BindingGroup, fact: Mapping[str, Any]) -> list[Observation]:
    out: list[Observation] = []
    for container in _BINDING_CONTAINERS:
        source = fact if container == "" else fact.get(container)
        if not isinstance(source, Mapping):
            continue
        for key in group.keys:
            if source.get(key) is not None:
                path = (key,) if container == "" else (container, key)
                out.append((path, str(source[key]).strip()))
    return out


# ----------------------------------------------------------------------------- agreement

def _identity(collector: str, fact: Mapping[str, Any]) -> tuple[Any, ...]:
    target = fact.get("target") if isinstance(fact.get("target"), Mapping) else {}
    return (
        collector,
        _text(target.get("cluster")),
        _text(target.get("namespace")),
        _text(target.get("kind")).casefold(),
        _text(target.get("name")),
        target.get("api_group"),
    )


def _text(value: Any) -> str:
    return str(value or "").strip()


def find_disagreement(facts: Sequence[Mapping[str, Any]], target_name: str, now: datetime, catalogue: Any) -> Disagreement | None:
    """The first disagreement among the non-stale facts, else ``None``. Independent of action, collector and scope."""
    fresh_collectors: set[str] = set()
    stale_collectors: set[str] = set()
    live: list[tuple[int, str, Mapping[str, Any]]] = []
    for index, fact in enumerate(facts):
        ref = fact.get("evidence_ref")
        collector = ref.get("collector_id") if isinstance(ref, Mapping) else None
        if not isinstance(collector, str) or not collector:
            continue
        if is_fresh(fact, now):
            fresh_collectors.add(collector)
            live.append((index, collector, fact))
        else:
            stale_collectors.add(collector)
    stale = tuple(sorted(c for c in stale_collectors - fresh_collectors if c in catalogue))
    first: dict[tuple[Any, ...], Any] = {}

    for index, collector, fact in live:
        about = _identity(collector, fact)
        checks: list[tuple[str, list[Observation], Path | None]] = []
        for group in ALIAS_GROUPS:
            observed, inconsistent = observations(group, fact, target_name)
            checks.append((group.name, observed, inconsistent))
        for binding in BINDING_GROUPS:
            checks.append((binding.name, binding_observations(binding, fact), None))
        for name, observed, inconsistent in checks:
            if inconsistent is not None:
                return Disagreement(index, inconsistent, stale)
            if not observed:
                continue
            baseline = observed[0][1]
            for path, value in observed[1:]:
                if value != baseline:
                    return Disagreement(index, path, stale)
            key = (name, *about)
            if key in first and first[key] != baseline:
                return Disagreement(index, observed[0][0], stale)
            first.setdefault(key, baseline)
    return None
