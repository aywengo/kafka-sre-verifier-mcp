"""Ownership of operator-managed workloads for the tools that take no evidence facts (contract section 5.1.1).

``check_command`` and ``check_manifest`` see a live operation on a workload (a StatefulSet or a StrimziPodSet)
without the evidence ``check_action`` resolves ownership from. The decision is the ontology's
``ksre.ownership.operation_rule`` and it is turned into a verdict exactly as the ontology's own parity runner
does (``ksre.parity.run_case``, kind ``ownership``):

| ``operation_rule`` status | finding | verdict |
|---|---|---|
| ``prohibited`` | ownership-violation, rule = the invariant id, ``redirect_target`` when the rule gives one | ``ksre.verdicts.operation_verdict`` (repair for a redirecting invariant) |
| ``unresolved`` | missing-precondition, ``verifier:rule/ownership-unresolved`` | block on tool-execution, repair on proposal |
| ``unregistered`` | missing-precondition, ``verifier:rule/unregistered-resource`` | block on tool-execution, repair on proposal |
| ``permitted`` | none | decided by the other checks of the tool |

A StatefulSet is managed by the operator only in some clusters (``requires_reconciler_evidence``), so with no
observed reconciler its ownership is ``unresolved``: nothing is redirected to a Kafka custom resource that may
not exist. A StrimziPodSet is always the operator's; its redirect names the owning custom resource (Kafka or
KafkaNodePool) only when the parent was observed, and is withheld otherwise.

The optional request member ``context.ownership_observation`` carries what the caller's ownership collector
observed for the workload (``reconciling_controller``, ``parent_kind``, ``parent_api_group``). It is handed to
``operation_rule`` unchanged and never copied into a response. It can make a redirect specific or withhold it;
it never turns a prohibited operation into a permitted one.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from ksre import ownership as ksre_ownership

from . import results
from .context import Context, EvaluationError
from .names import public_id, public_name
from .phase1 import MISSING, Finding

#: The workloads this stage decides, by ontology resource id, with the kubectl spellings of each (plural, singular
#: and short name; compared lower-case). A resource the pinned model does not register is not decided here.
WORKLOAD_SPELLINGS: dict[str, tuple[str, ...]] = {
    "ksre:resource/broker-statefulset": ("statefulset", "statefulsets", "sts"),
    "ksre:resource/broker-strimzipodset": ("strimzipodset", "strimzipodsets", "sps"),
}

#: kubectl subcommands that change a resource. Every other subcommand (get, describe, logs, ...) only reads and
#: is not an ownership question.
KUBECTL_MUTATIONS = frozenset(
    {"annotate", "apply", "autoscale", "create", "delete", "edit", "label", "patch", "replace", "rollout", "scale", "set"}
)
#: ``kubectl rollout`` subcommands that only read the workload (the ontology's ``rollout status`` and ``rollout history``).
ROLLOUT_READS = frozenset({"status", "history"})
#: Manifest verbs that only read.
READ_VERBS = frozenset({"get", "list", "watch"})

OBSERVATION_KEYS = ("reconciling_controller", "parent_kind", "parent_api_group")

_VERSION = re.compile(r"v[0-9]+((alpha|beta)[0-9]+)?")


@dataclass(frozen=True)
class Workload:
    kind: str   # the registered kind, as the ownership model spells it
    group: str  # the API group the request states, or "" when it states none


def workload_kinds(ctx: Context) -> dict[str, str]:
    """Lower-case registered kind -> registered kind, for the workloads of the pinned model."""
    out: dict[str, str] = {}
    for resource_id in WORKLOAD_SPELLINGS:
        info = ctx.ontology.resources.get(resource_id)
        if info is not None and info.kind:
            out[info.kind.casefold()] = info.kind
    return out


def is_workload_kind(ctx: Context, kind: Any) -> bool:
    return isinstance(kind, str) and kind.casefold() in workload_kinds(ctx)


def _spellings(ctx: Context) -> dict[str, str]:
    out: dict[str, str] = {}
    for resource_id, names in WORKLOAD_SPELLINGS.items():
        info = ctx.ontology.resources.get(resource_id)
        if info is None or not info.kind:
            continue
        for name in names:
            out[name] = info.kind
    return out


def _resource_token(token: str, spellings: dict[str, str]) -> Workload | None:
    """The workload a kubectl resource token names: ``TYPE``, ``TYPE.GROUP`` or ``TYPE.VERSION.GROUP``."""
    parts = token.strip().lower().split(".")
    kind = spellings.get(parts[0])
    if kind is None:
        return None
    rest = parts[1:]
    if len(rest) > 1 and _VERSION.fullmatch(rest[0]):
        rest = rest[1:]
    return Workload(kind, ".".join(rest))


def kubectl_workloads(ctx: Context, arguments: list[str]) -> list[Workload]:
    """The workloads a kubectl argument list names, in order, without duplicates.

    The resource type is the first argument (a comma-separated list is allowed) and the head of every
    ``TYPE/NAME`` argument. A later bare argument is a resource name and is not read as a type.
    """
    spellings = _spellings(ctx)
    tokens: list[str] = []
    for index, argument in enumerate(arguments):
        if "/" in argument:
            tokens.append(argument.split("/", 1)[0])
        elif index == 0:
            tokens.extend(argument.split(","))
    found: list[Workload] = []
    for token in tokens:
        workload = _resource_token(token, spellings)
        if workload is not None and workload not in found:
            found.append(workload)
    return found


def kubectl_verb(path: list[str]) -> str | None:
    """The ontology verb of a kubectl command path, or ``None`` when the command only reads."""
    if not path or path[0] not in KUBECTL_MUTATIONS:
        return None
    if path[0] == "rollout":
        if len(path) < 2:
            return "rollout"
        return None if path[1] in ROLLOUT_READS else f"rollout {path[1]}"
    return path[0]


def observation_of(context: Any) -> dict[str, str]:
    """The string members of ``context.ownership_observation`` that ``operation_rule`` takes."""
    observed = context.get("ownership_observation") if isinstance(context, dict) else None
    if not isinstance(observed, dict):
        return {}
    return {key: observed[key] for key in OBSERVATION_KEYS if isinstance(observed.get(key), str)}


def findings(
    ctx: Context, workload: Workload, verb: str, observation: dict[str, str], path: tuple[object, ...]
) -> list[Finding] | None:
    """The ownership findings of one live operation on a workload.

    ``None`` means the ownership model permits the operation (no invariant prohibits it); the caller's other
    checks decide. A list is final for this workload.
    """
    rule = ksre_ownership.operation_rule(
        ctx.ontology.document("ownership"),
        verb=verb,
        resource_kind=workload.kind,
        api_group=workload.group,
        reconciling_controller=observation.get("reconciling_controller"),
        parent_kind=observation.get("parent_kind"),
        parent_api_group=observation.get("parent_api_group"),
    )
    name = public_name(workload.kind)
    if rule.status == "permitted":
        return None
    if rule.status == "prohibited":
        ont = ctx.ontology
        redirect = rule.redirect_target
        if rule.invariant not in ont.invariants or (redirect is not None and redirect not in ont.resources):
            raise EvaluationError
        payload = results.operation(ctx.gate, None, rule.on_violation, redirect)
        if payload["verdict"] == "pass" or not payload["violations"]:
            raise EvaluationError
        out = []
        for violation in payload["violations"]:
            target = violation.get("redirect_target")
            out.append(
                Finding(
                    code=violation["code"],
                    rule=rule.invariant,
                    verdict=payload["verdict"],
                    message=violation["message"],
                    claim="cited",
                    name=name,
                    path=path,
                    redirect_target=public_id(target) if isinstance(target, str) else None,
                )
            )
        return out
    rule_name = "ownership-unresolved" if rule.status == "unresolved" else "unregistered-resource"
    return [
        Finding(
            code=MISSING,
            rule=results.RULE_PREFIX + rule_name,
            verdict=results.missing_precondition(ctx.gate, [rule_name])["verdict"],
            message=results.MESSAGES[rule_name],
            claim="unverified",
            name=name,
            path=path,
        )
    ]
