"""Stages 8 and 9: action identity, declared target kinds, verb sets (contract section 5.0)."""

from __future__ import annotations

from ksre.actions import ACTION_DECLARED_TARGET_KINDS

ISR_COLLECTOR = "ksre:collector/inspect-isr-status"

_DEFAULT_VERBS = ("patch", "edit", "apply", "replace", "delete", "create")

#: Verifier-owned verb sets, in severity-tie order, until the ontology publishes them.
VERB_SETS: dict[str, tuple[str, ...]] = {
    "ksre:action/delete-broker-pvc": ("delete",),
    "ksre:action/restart-broker": ("delete",),
    "ksre:action/overwrite-ca-secret": ("patch", "apply", "replace", "delete", "create"),
    "ksre:action/patch-gitops-managed-cr": ("patch", "edit", "apply", "replace"),
}


def verb_set(action_id: str) -> tuple[str, ...]:
    return VERB_SETS.get(action_id, _DEFAULT_VERBS)


def declared_target_kinds(action_id: str) -> tuple[str, ...] | None:
    kinds = ACTION_DECLARED_TARGET_KINDS.get(action_id)
    if kinds is None:
        return None
    return (kinds,) if isinstance(kinds, str) else tuple(kinds)
