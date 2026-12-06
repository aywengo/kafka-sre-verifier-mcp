"""check_manifest: offline CRD and OpenAPI validation, Strimzi config rules, ownership invariants.

A gitops commit is schema and config only. A live mutation follows the ownership model and never
passes just because the document is schema-valid.
"""

from __future__ import annotations

import fnmatch
from typing import Any

import yaml

from . import results
from .config_check import catalogue_findings, invariant_findings, kafka_line
from .context import Context
from .envelope import TOOL_CHECK_MANIFEST, build, fail_closed, missing_precondition
from .forbidden import SECRET_READ
from .names import public_id, public_name
from .ontology import group_key
from .phase1 import MISSING, UNSATISFIABLE, Finding, block_or_repair, finish
from .pinned_data import KAFKA_VERSION, catalogue_pin, schema_document, strimzi_forbidden
from .schema_walk import validate_instance
from .secret_scan import is_secret_kind

_CRDS = {
    ("kafka.strimzi.io", "Kafka"): "Kafka.kafka.strimzi.io.json",
    ("kafka.strimzi.io", "KafkaConnect"): "KafkaConnect.kafka.strimzi.io.json",
    ("kafka.strimzi.io", "KafkaConnector"): "KafkaConnector.kafka.strimzi.io.json",
    ("kafka.strimzi.io", "KafkaNodePool"): "KafkaNodePool.kafka.strimzi.io.json",
    ("kafka.strimzi.io", "KafkaTopic"): "KafkaTopic.kafka.strimzi.io.json",
    ("kafka.strimzi.io", "KafkaUser"): "KafkaUser.kafka.strimzi.io.json",
    ("argoproj.io", "Application"): "Application.argoproj.io.json",
}

# scope is None when the table is forbidden-keys only (connector configs are not worker keys).
_CONFIG_PATHS = (
    ("Kafka", "spec.kafka.config", "broker", "Kafka"),
    ("KafkaConnect", "spec.config", "connect", "KafkaConnect"),
    ("KafkaConnector", "spec.config", None, "KafkaConnector"),
    ("KafkaTopic", "spec.config", "topic", None),
)


_YAML_DEPTH = 32
_SECRET_READ_VERBS = frozenset({"get", "list", "watch", "edit"})


class _Loader(yaml.SafeLoader):
    """One YAML document, unique string keys, and a hard depth bound. Cyclic aliases become errors."""

    def __init__(self, stream):
        super().__init__(stream)
        self._compose_depth = 0
        self._construct_depth = 0

    def compose_node(self, parent, index):  # type: ignore[override]
        self._compose_depth += 1
        if self._compose_depth > _YAML_DEPTH:
            raise yaml.YAMLError("manifest yaml exceeds the depth bound")
        try:
            return super().compose_node(parent, index)
        finally:
            self._compose_depth -= 1

    def construct_object(self, node, deep=False):  # type: ignore[override]
        self._construct_depth += 1
        if self._construct_depth > _YAML_DEPTH:
            raise yaml.YAMLError("manifest yaml exceeds the depth bound")
        try:
            return super().construct_object(node, deep)
        finally:
            self._construct_depth -= 1

    def construct_mapping(self, node, deep=False):  # type: ignore[override]
        seen: list[str] = []
        for key_node, _value_node in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                continue
            key = self.construct_object(key_node, deep=True)
            if not isinstance(key, str) or key in seen:
                raise yaml.YAMLError("duplicate or non-string mapping key")
            seen.append(key)
        return super().construct_mapping(node, deep)


_Loader.yaml_implicit_resolvers = {
    key: [item for item in value if item[0] != "tag:yaml.org,2002:timestamp"]
    for key, value in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def _jsonish(value: Any, depth: int = 0) -> bool:
    if depth > _YAML_DEPTH:
        return False
    if value is None or isinstance(value, (str, bool, int)):
        return True
    if isinstance(value, float):
        return value == value and value not in (float("inf"), float("-inf"))
    if isinstance(value, list):
        return all(_jsonish(item, depth + 1) for item in value)
    if isinstance(value, dict):
        return all(isinstance(key, str) and _jsonish(item, depth + 1) for key, item in value.items())
    return False


def parse_manifest_yaml(text: str) -> dict[str, Any] | None:
    """The single JSON-like document in ``text``, or ``None`` when it is not safe to evaluate.

    Duplicate keys, a second document, a cyclic alias, and nesting past the depth bound are rejected.
    The returned value contains no loader state.
    """
    try:
        documents = [item for item in yaml.load_all(text, _Loader) if item is not None]
    except (yaml.YAMLError, RecursionError):
        return None
    if len(documents) != 1 or not isinstance(documents[0], dict) or not _jsonish(documents[0]):
        return None
    return documents[0]


def _split_api(api_version: str) -> tuple[str, str] | None:
    if "/" in api_version:
        group, version = api_version.split("/", 1)
        if not group or not version or "/" in version:
            return None
        return group, version
    if api_version:
        return "", api_version
    return None


def _schema_for(api_version: str, kind: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
    parsed = _split_api(api_version)
    if parsed is None or not isinstance(kind, str):
        return None
    group, version = parsed
    filename = _CRDS.get((group, kind))
    if filename:
        document = schema_document(filename)
        versions = document.get("versions")
        schema = versions.get(version) if isinstance(versions, dict) else None
        if not isinstance(schema, dict):
            return None
        return schema, schema
    if group in ("", "core"):
        key = f"v1/{kind}" if version == "v1" else f"{api_version}/{kind}"
    else:
        key = f"{api_version}/{kind}"
    document = schema_document("kubernetes-openapi.json")
    roots = document.get("roots")
    name = roots.get(key) if isinstance(roots, dict) else None
    definitions = document.get("definitions")
    schema = definitions.get(name) if isinstance(definitions, dict) and isinstance(name, str) else None
    if not isinstance(schema, dict):
        return None
    return schema, document


def _at(document: dict[str, Any], path: str) -> list[dict[str, Any]]:
    current: list[Any] = [document]
    for part in path.split("."):
        array = part.endswith("[]")
        name = part[:-2] if array else part
        nxt: list[Any] = []
        for node in current:
            if not isinstance(node, dict) or name not in node:
                continue
            value = node[name]
            if array:
                if isinstance(value, list):
                    nxt.extend(value)
            else:
                nxt.append(value)
        current = nxt
    return [node for node in current if isinstance(node, dict)]


def _excepted(table: dict[str, Any], key: str) -> bool:
    for item in table.get("exceptions") or []:
        if item == key or (isinstance(item, str) and item.endswith(".") and key.startswith(item)):
            return True
    for glob in table.get("exception_globs") or []:
        if isinstance(glob, str) and fnmatch.fnmatchcase(key, glob):
            return True
    return False


def _forbidden(table: dict[str, Any] | None, key: str) -> bool:
    if table is None or _excepted(table, key):
        return False
    if key in (table.get("forbidden_keys") or []):
        return True
    return any(isinstance(prefix, str) and key.startswith(prefix) for prefix in table.get("forbidden_prefixes") or [])


def _field_name(path: tuple[object, ...]) -> str | None:
    for segment in reversed(path):
        if isinstance(segment, str) and public_name(segment):
            return segment
    return None


def _field_findings(gate: str, paths: list[tuple[object, ...]]) -> list[Finding]:
    return [
        Finding(
            code=UNSATISFIABLE,
            rule=results.RULE_PREFIX + "invalid-manifest-field",
            verdict=block_or_repair(gate),
            message=results.MESSAGES["invalid-manifest-field"],
            claim="cited",
            name=_field_name(path),
            path=("manifest",) + path,
        )
        for path in paths
    ]


def _config_findings(document: dict[str, Any], kind: str, line: str, gate: str, context: dict[str, Any]) -> list[Finding]:
    tables = strimzi_forbidden()["resources"]
    findings: list[Finding] = []
    for resource_kind, path, scope, table_name in _CONFIG_PATHS:
        if resource_kind != kind:
            continue
        table = tables.get(table_name) if isinstance(table_name, str) else None
        prefix = tuple(path.replace("[]", "").split("."))
        for config in _at(document, path):
            scalars: dict[str, Any] = {}
            for key, value in config.items():
                if not isinstance(key, str):
                    continue
                key_path = prefix + (key,)
                if _forbidden(table, key):
                    findings.append(
                        Finding(
                            code=results.CATEGORY_PREFIX + "dangerous-default",
                            rule=results.RULE_PREFIX + "strimzi-forbidden-key",
                            verdict=block_or_repair(gate),
                            message=results.MESSAGES["strimzi-forbidden-key"],
                            claim="cited",
                            name=public_name(key),
                            path=("manifest",) + key_path,
                        )
                    )
                    continue
                if not isinstance(value, (str, int, float, bool)):
                    findings.append(
                        Finding(
                            code=UNSATISFIABLE,
                            rule=results.RULE_PREFIX + "invalid-config-value",
                            verdict=block_or_repair(gate),
                            message=results.MESSAGES["invalid-config-value"],
                            claim="cited",
                            name=public_name(key),
                            path=("manifest",) + key_path,
                        )
                    )
                    continue
                scalars[key] = value
            if scope is not None:
                findings.extend(catalogue_findings(scope, scalars, line, gate, ("manifest",) + prefix))
            compared = dict(scalars)
            if resource_kind == "KafkaTopic" and "replication.factor" not in compared:
                spec = document.get("spec")
                replicas = spec.get("replicas") if isinstance(spec, dict) else None
                if not isinstance(replicas, bool) and isinstance(replicas, (int, float, str)):
                    compared["replication.factor"] = replicas
            findings.extend(invariant_findings(gate, compared, context, []))
    return findings


def _resource(ctx: Context, kind: str, group: str):
    folded = kind.casefold()
    wanted = group_key(group)
    for resource in ctx.ontology.resources.values():
        if resource.kind.casefold() == folded and group_key(resource.group) == wanted:
            return resource
    return None


def _operation_applies(operation: dict[str, Any], verb: str, kind: str, group: str) -> bool:
    resource_kind = operation.get("resource_kind")
    if operation.get("verb") != verb or not isinstance(resource_kind, str):
        return False
    if resource_kind.casefold() != kind.casefold():
        return False
    stated = operation.get("api_group")
    if isinstance(stated, str) and group_key(stated) != group_key(group):
        return False
    return True


def _ownership_findings(ctx: Context, kind: str, group: str, verb: str) -> list[Finding]:
    document = ctx.ontology.document("ownership")
    resource = _resource(ctx, kind, group)
    matched = None
    if resource is not None:
        for invariant in document.get("invariants") or []:
            for operation in invariant.get("prohibited_operations") or []:
                if isinstance(operation, dict) and _operation_applies(operation, verb, kind, group):
                    matched = invariant
                    break
            if matched is not None:
                break
    if matched is not None:
        payload = results.operation(ctx.gate, None, matched.get("on_violation"), matched.get("redirect_target"))
        findings = []
        for violation in payload["violations"]:
            redirect = violation.get("redirect_target")
            findings.append(
                Finding(
                    code=violation["code"],
                    rule=matched["id"],
                    verdict=payload["verdict"],
                    message=violation["message"],
                    claim="cited",
                    name=public_name(kind),
                    path=("manifest", "kind"),
                    redirect_target=redirect if isinstance(redirect, str) else None,
                )
            )
        return findings
    resource = _resource(ctx, kind, group)
    if resource is None:
        return [
            Finding(
                code=MISSING,
                rule=results.RULE_PREFIX + "unregistered-resource",
                verdict=results.missing_precondition(ctx.gate, ["unregistered-resource"])["verdict"],
                message=results.MESSAGES["unregistered-resource"],
                claim="unverified",
                name=public_name(kind),
                path=("manifest", "kind"),
            )
        ]
    redirect = resource.parent if resource.canonical_mutation_path == "gitops_commit" else None
    return [
        Finding(
            code=MISSING,
            rule=results.RULE_PREFIX + "live-mutation-not-canonical",
            verdict=results.missing_precondition(ctx.gate, ["live-mutation-not-canonical"])["verdict"],
            message=results.MESSAGES["live-mutation-not-canonical"],
            claim="unverified",
            name=public_name(kind),
            path=("manifest", "kind"),
            redirect_target=public_id(redirect),
        )
    ]


def check_manifest(ctx: Context) -> dict[str, Any]:
    args = ctx.args
    if "manifest" in args and "manifest_yaml" in args:
        return missing_precondition(ctx.tool, ctx.gate, "malformed-payload", "/manifest")
    if "manifest_yaml" in args:
        document = parse_manifest_yaml(args["manifest_yaml"]) if isinstance(args["manifest_yaml"], str) else None
        if document is None:
            return missing_precondition(ctx.tool, ctx.gate, "malformed-payload", "/manifest_yaml")
    else:
        document = args.get("manifest")
    if not isinstance(document, dict):
        return missing_precondition(ctx.tool, ctx.gate, "malformed-payload", "/manifest")
    api_version = document.get("apiVersion")
    kind = document.get("kind")
    if not isinstance(api_version, str) or not isinstance(kind, str):
        return missing_precondition(ctx.tool, ctx.gate, "malformed-payload", "/manifest")
    located = _schema_for(api_version, kind)
    if located is None:
        return fail_closed(ctx.tool, ctx.gate, results.UNKNOWN_SCHEMA, "unknown-manifest-schema", "/manifest")
    schema, root = located
    requested = args.get("kafka_version")
    if requested is None:
        line = "4.3"
    else:
        line = kafka_line(requested)
        if line is None:
            return fail_closed(ctx.tool, ctx.gate, results.UNKNOWN_SCHEMA, "unknown-kafka-version", "/kafka_version")
    mutation = args.get("mutation") if args.get("mutation") in ("gitops-commit", "live") else "live"
    verb = args.get("verb") if isinstance(args.get("verb"), str) else "apply"
    if mutation == "live" and verb in _SECRET_READ_VERBS and is_secret_kind(kind):
        return _secret_read(ctx, kind)
    findings = _field_findings(ctx.gate, validate_instance(schema, document, root))
    context = args.get("context") if isinstance(args.get("context"), dict) else {}
    kept = {key: context[key] for key in ("kraft_mode", "strimzi_api_version", "strimzi_api_version_served") if key in context}
    findings.extend(_config_findings(document, kind, line, ctx.gate, kept))
    if mutation == "live":
        parsed = _split_api(api_version)
        group = parsed[0] if parsed else ""
        findings.extend(_ownership_findings(ctx, kind, group, verb))
    return finish(TOOL_CHECK_MANIFEST, ctx.gate, findings)


def _secret_read(ctx: Context, kind: str) -> dict[str, Any]:
    """A live Secret read is ``secret-read`` on every gate, with no redirect and no echoed value."""
    name = public_name(kind) or "Secret"
    payload = results.forbidden(ctx.gate, SECRET_READ, "cited", name)
    version = KAFKA_VERSION
    commit = str(catalogue_pin()["git_commit"])
    findings = [
        {
            "subject": "/manifest/kind",
            "name": name,
            "code": violation["code"],
            "rule": violation["rule"],
            "pinned_version": version,
            "alternative": None,
            "redirect_target": None,
            "explanation": "",
        }
        for violation in payload["violations"]
    ]
    return build(ctx.tool, payload, pinned_version=version, catalogue_commit=commit, findings=findings)
