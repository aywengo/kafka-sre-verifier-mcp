"""check_command: offline grammars for kubectl, helm and the pinned Kafka CLI.

Nothing is executed. ``--dry-run=server`` is rejected. A privilege-escalation wrapper (``sudo``,
``su``, ``doas``, ``pkexec``, ``chroot``) is a forbidden operation on every gate. A leading ``env``
or ``KEY=VAL`` prefix does not make the command known, but a forbidden kubectl or helm operation
behind that prefix stays ``block`` on every gate. A mutating Kafka admin command is an unguarded
destructive command: ``repair`` on a proposal and ``block`` on tool-execution. ``--dry-run`` keeps
``--reset-offsets`` read-only only when ``--execute`` is absent; it does not exempt ``--delete`` or
``--delete-offsets``. Shell chaining is rejected earlier, by the shared forbidden-operation stage.
"""

from __future__ import annotations

import difflib
import shlex
from typing import Any

from . import results
from .config_check import invariant_findings
from .context import Context
from .envelope import TOOL_CHECK_COMMAND, build, fail_closed, missing_precondition
from .forbidden import CODE_EXECUTION, PRIVILEGE_ESCALATION, SECRET_READ, privilege_wrapper, unwrap_env_command
from .freshness import parse_timestamp
from .names import pointer, public_name
from .phase1 import FORBIDDEN, INVENTED, MISSING, Finding, block_or_repair, finish
from .pinned_data import KAFKA_VERSION, catalogue_pin, helm_grammar, kafka_cli, kubectl_grammar
from . import workload_ownership

_CODE_EXEC = frozenset({"exec", "debug", "attach", "cp"})
_SECRET_HEADS = frozenset({"secret", "secrets"})


def _tokens(command: object) -> list[str] | None:
    if isinstance(command, list):
        if command and all(isinstance(token, str) and token for token in command):
            return list(command)
        return None
    if isinstance(command, str):
        try:
            return shlex.split(command, posix=True)
        except ValueError:
            return None
    return None


def _program(token: str) -> tuple[str, str]:
    base = token.replace("\\", "/").rsplit("/", 1)[-1]
    if base.endswith(".exe"):
        base = base[:-4]
    if base == "kubectl":
        return "kubectl", base
    if base == "helm":
        return "helm", base
    if base.startswith(("kafka-", "connect-")):
        return "kafka", base if base.endswith(".sh") else base + ".sh"
    return "", base


def _version_ok(program: str, value: object) -> bool:
    if not isinstance(value, str) or not value:
        return False
    text = value[1:] if value.startswith("v") else value
    parts = text.split(".")
    if len(parts) not in (2, 3) or not all(part.isdigit() and part for part in parts):
        return False
    pair = (int(parts[0]), int(parts[1]))
    expected = {"kubectl": (1, 37), "helm": (4, 3), "kafka": (4, 3)}.get(program)
    return pair == expected


def _is_flag(token: str) -> bool:
    return len(token) > 1 and token.startswith("-") and token != "--"


def _split_flag(token: str) -> tuple[str, str | None]:
    if "=" in token:
        name, value = token.split("=", 1)
        return name, value
    return token, None


def _cluster(token: str, flagmap: dict[str, bool]) -> list[str] | None:
    if token.startswith("--") or "=" in token or len(token) <= 2:
        return None
    names = ["-" + character for character in token[1:]]
    if all(name in flagmap and flagmap[name] is False for name in names):
        return names
    return None


def _take(
    tokens: list[str], index: int, flagmap: dict[str, bool], required: set[str]
) -> tuple[int, list[tuple[str, str | None, bool]]]:
    """Return the next index and the flags consumed. The third item is True when a required value is absent."""
    token = tokens[index]
    clustered = _cluster(token, flagmap)
    if clustered:
        return index + 1, [(name, None, False) for name in clustered]
    name, attached = _split_flag(token)
    if name not in flagmap:
        return index + 1, [(name, attached, False)]
    if attached is None and flagmap[name]:
        if index + 1 < len(tokens) and not _is_flag(tokens[index + 1]):
            return index + 2, [(name, tokens[index + 1], False)]
        if name in required:
            return index + 1, [(name, None, True)]
    return index + 1, [(name, attached, False)]


_HELM_SECRET_PATHS = {
    ("get", "values"),
    ("get", "all"),
    ("get", "manifest"),
    ("get", "hooks"),
    ("env",),
}


def _percent_decode(text: str) -> str:
    """One pass of ``%HH`` decoding. The product code does not import ``urllib``."""
    out: list[str] = []
    index = 0
    while index < len(text):
        if text[index] == "%" and index + 2 < len(text):
            pair = text[index + 1 : index + 3]
            try:
                out.append(chr(int(pair, 16)))
            except ValueError:
                out.append(text[index])
                index += 1
                continue
            index += 3
            continue
        out.append(text[index])
        index += 1
    return "".join(out)


def _secret_head(token: str) -> str | None:
    """The ``secret`` or ``secrets`` head inside a resource token or a URL path, else ``None``.

    Comma-separated kinds (``pods,secrets``) and a percent-encoded path segment are included.
    """
    decoded = _percent_decode(token).strip()
    if not decoded:
        return None
    pieces = [decoded] if decoded.startswith("/") else decoded.split(",")
    for piece in pieces:
        for segment in piece.split("/"):
            head = segment.split(".", 1)[0].strip()
            if head.casefold() in _SECRET_HEADS:
                return head.casefold()
    return None


def _close(token: str, pool: list[str] | tuple[str, ...], cutoff: float) -> str | None:
    match = difflib.get_close_matches(token, pool, n=1, cutoff=cutoff)
    if not match or match[0] == token or match[0] in _CODE_EXEC:
        return None
    return public_name(match[0])


def _invented(gate: str, rule: str, message: str, name: str | None, alternative: str | None = None) -> Finding:
    return Finding(
        code=INVENTED,
        rule=results.RULE_PREFIX + rule,
        verdict=block_or_repair(gate),
        message=message,
        claim="cited",
        name=public_name(name) if name else None,
        path=("command",),
        alternative=alternative,
    )


def _walk(tokens: list[str], grammar: dict[str, Any]) -> tuple[list[str], list[tuple[str, str | None, bool]], list[str], str | None]:
    """Command path, flags ``(name, value, missing)``, arguments, and an unknown command token."""
    flagmap = dict(grammar["global_flags"])
    required = {name for name, takes in flagmap.items() if takes}
    commands = grammar["commands"]
    flags: list[tuple[str, str | None, bool]] = []
    arguments: list[str] = []
    path: list[str] = []
    index = 0
    while index < len(tokens) and _is_flag(tokens[index]):
        index, taken = _take(tokens, index, flagmap, required)
        flags.extend(taken)
    if index >= len(tokens):
        return path, flags, arguments, None
    if tokens[index] not in commands:
        return path, flags, arguments, tokens[index]
    node = commands[tokens[index]]
    path.append(tokens[index])
    flagmap.update(node.get("flags") or {})
    required.update(name for name, takes in (node.get("flags") or {}).items() if takes)
    index += 1
    while index < len(tokens):
        token = tokens[index]
        if token == "--":
            arguments.extend(tokens[index + 1 :])
            break
        if _is_flag(token):
            index, taken = _take(tokens, index, flagmap, required)
            flags.extend(taken)
            continue
        children = node.get("commands") or {}
        if token in children:
            node = children[token]
            path.append(token)
            flagmap.update(node.get("flags") or {})
            required.update(name for name, takes in (node.get("flags") or {}).items() if takes)
            index += 1
            continue
        if children and not node.get("args"):
            return path, flags, arguments, token
        arguments.append(token)
        index += 1
    return path, flags, arguments, None


def _flag_findings(
    gate: str,
    flags: list[tuple[str, str | None, bool]],
    known: dict[str, bool],
    complete: bool,
    options: dict[str, Any],
) -> list[Finding]:
    findings: list[Finding] = []
    pool = list(known)
    for name, value, missing in flags:
        if name not in known:
            if complete:
                findings.append(
                    _invented(gate, "invented-flag", results.MESSAGES["invented-flag"], name, _close(name, pool, 0.8))
                )
            else:
                findings.append(
                    Finding(
                        code=MISSING,
                        rule=results.RULE_PREFIX + "catalogue-not-covered",
                        verdict=results.missing_precondition(gate, ["catalogue-not-covered"])["verdict"],
                        message=results.MESSAGES["catalogue-not-covered"],
                        claim="unverified",
                        name=public_name(name),
                        path=("command",),
                    )
                )
            continue
        if name == "--dry-run" and isinstance(value, str) and value.strip().casefold() == "server":
            findings.append(
                Finding(
                    code=FORBIDDEN,
                    rule=results.RULE_PREFIX + "server-dry-run",
                    verdict="block",
                    message=results.MESSAGES["server-dry-run"],
                    claim="cited",
                    name="--dry-run",
                    path=("command",),
                )
            )
            continue
        if missing:
            findings.append(
                Finding(
                    code=MISSING,
                    rule=results.RULE_PREFIX + "missing-flag-value",
                    verdict=results.missing_precondition(gate, ["missing-flag-value"])["verdict"],
                    message=results.MESSAGES["missing-flag-value"],
                    claim="unverified",
                    name=public_name(name),
                    path=("command",),
                )
            )
            continue
        option = options.get(name) if isinstance(options, dict) else None
        argument = option.get("argument_name") if isinstance(option, dict) else ""
        needs_offset = value is not None and (
            name == "--to-datetime" or (isinstance(argument, str) and "datetime" in argument) or (name == "--time" and "T" in value)
        )
        if needs_offset and parse_timestamp(value) is None:
            findings.append(
                Finding(
                    code=MISSING,
                    rule=results.RULE_PREFIX + "timestamp-offset-required",
                    verdict=results.missing_precondition(gate, ["timestamp-offset-required"])["verdict"],
                    message=results.MESSAGES["timestamp-offset-required"],
                    claim="unverified",
                    name=public_name(name),
                    path=("command",),
                )
            )
    return findings


def _forbidden_hit(
    program: str,
    path: list[str],
    arguments: list[str],
    flags: list[tuple[str, str | None, bool]],
) -> tuple[str, str] | None:
    for token in path:
        if token in _CODE_EXEC:
            return CODE_EXECUTION, token
    if program == "kubectl" and path == ["config", "view"] and any(name == "--raw" for name, _value, _missing in flags):
        return SECRET_READ, "--raw"
    if program == "kubectl" and path == ["create", "token"]:
        return SECRET_READ, "token"
    if program == "helm" and tuple(path) in _HELM_SECRET_PATHS:
        return SECRET_READ, path[-1]
    for name, value, _missing in flags:
        if name == "--raw" and isinstance(value, str) and _secret_head(value):
            return SECRET_READ, "--raw"
    for token in (*path, *arguments):
        found = _secret_head(token)
        if found:
            return SECRET_READ, found
    return None


def _wrap_forbidden(ctx: Context, operation: str, token: str, pinned_version: str) -> dict[str, Any]:
    subject = public_name(token)
    payload = results.forbidden(ctx.gate, operation, "cited", subject or pointer(("command",)))
    commit = str(catalogue_pin()["git_commit"])
    findings = [
        {
            "subject": pointer(("command",)),
            "name": subject,
            "code": violation["code"],
            "rule": violation["rule"],
            "pinned_version": pinned_version,
            "alternative": None,
            "redirect_target": None,
            "explanation": "",
        }
        for violation in payload["violations"]
    ]
    return build(
        ctx.tool,
        payload,
        pinned_version=pinned_version,
        catalogue_commit=commit,
        findings=findings,
    )


def _explicit_mutation(tool: str, flag_names: set[str]) -> str | None:
    """The mutating switch of a Kafka admin tool, else ``None``.

    ``kafka-delete-records.sh`` is mutating as a program; this returns only an explicit flag.
    """
    if tool == "kafka-topics.sh":
        for flag in ("--delete", "--alter"):
            if flag in flag_names:
                return flag
    elif tool == "kafka-configs.sh":
        if "--alter" in flag_names:
            return "--alter"
    elif tool == "kafka-reassign-partitions.sh":
        if "--execute" in flag_names:
            return "--execute"
    elif tool == "kafka-consumer-groups.sh":
        for flag in ("--delete", "--delete-offsets"):
            if flag in flag_names:
                return flag
        if "--reset-offsets" in flag_names and "--execute" in flag_names:
            return "--execute"
    return None


def _kafka_mutation(tool: str, flag_names: set[str]) -> str | None:
    """Public name of an unguarded destructive Kafka invocation, else ``None``.

    ``--dry-run`` makes ``--reset-offsets`` read-only only when ``--execute`` is absent. It does not
    exempt ``--delete``, ``--delete-offsets``, ``--alter``, ``--execute``, or ``kafka-delete-records.sh``.
    ``--help`` or ``--version`` exempts that records tool and does not lift an explicit mutating switch.
    """
    mutation = _explicit_mutation(tool, flag_names)
    if mutation is not None:
        return mutation
    if tool == "kafka-delete-records.sh":
        if "--help" in flag_names or "--version" in flag_names:
            return None
        return tool
    return None


def _destructive(gate: str, name: str) -> Finding:
    rule = "unguarded-destructive"
    return Finding(
        code=MISSING,
        rule=results.RULE_PREFIX + rule,
        verdict=results.missing_precondition(gate, [rule])["verdict"],
        message=results.MESSAGES[rule],
        claim="unverified",
        name=public_name(name),
        path=("command",),
    )


def _context(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    return {key: value[key] for key in ("kraft_mode", "strimzi_api_version", "strimzi_api_version_served") if key in value}


def _kafka(ctx: Context, name: str, rest: list[str], pinned_version: str) -> dict[str, Any]:
    catalogue = kafka_cli()
    entry = next((item for item in catalogue["entries"] if item.get("tool") == name), None)
    if entry is None:
        if catalogue.get("bin_complete") and name.startswith("kafka-") and name.endswith(".sh"):
            finding = _invented(
                ctx.gate,
                "invented-command",
                results.MESSAGES["invented-command"],
                name,
                _close(name, catalogue.get("bin_tools") or [], 0.8),
            )
            return finish(TOOL_CHECK_COMMAND, ctx.gate, [finding], pinned_version)
        return missing_precondition(ctx.tool, ctx.gate, "catalogue-not-covered", "/command")
    options = entry.get("options") if isinstance(entry.get("options"), dict) else {}
    known = {flag: (opt.get("takes_argument") != "none") for flag, opt in options.items() if isinstance(opt, dict)}
    required = {flag for flag, opt in options.items() if isinstance(opt, dict) and opt.get("takes_argument") == "required"}
    flags: list[tuple[str, str | None, bool]] = []
    index = 0
    while index < len(rest):
        token = rest[index]
        if token == "--":
            break
        if _is_flag(token):
            index, taken = _take(rest, index, known, required)
            flags.extend(taken)
            continue
        index += 1
    names = [flag for flag, _, _ in flags]
    findings = _flag_findings(ctx.gate, flags, known, entry.get("complete") is True, options)
    findings.extend(invariant_findings(ctx.gate, {}, _context(ctx.args.get("context")), names))
    mutation = _kafka_mutation(name, set(names))
    if mutation is not None:
        findings.append(_destructive(ctx.gate, mutation))
    return finish(TOOL_CHECK_COMMAND, ctx.gate, findings, pinned_version)


def _env_wrapped_forbidden(ctx: Context, tokens: list[str]) -> dict[str, Any] | None:
    """A forbidden kubectl or helm operation behind ``env`` or ``KEY=VAL``, else ``None``.

    The outer token stays an invented command unless the inner command is a secret read, a code
    execution, or ``--dry-run=server``. Those three stay ``block`` on every gate.
    """
    if _program(tokens[0])[0] != "":
        return None
    unwrapped = unwrap_env_command(tokens)
    if unwrapped == tokens or not unwrapped:
        return None
    inner_program, _name = _program(unwrapped[0])
    if inner_program not in ("kubectl", "helm"):
        return None
    grammar = kubectl_grammar() if inner_program == "kubectl" else helm_grammar()
    pinned_version = grammar.get("version") if isinstance(grammar.get("version"), str) else KAFKA_VERSION
    path, flags, arguments, _unknown = _walk(unwrapped[1:], grammar)
    hit = _forbidden_hit(inner_program, path, arguments, flags)
    if hit is not None:
        return _wrap_forbidden(ctx, hit[0], hit[1], pinned_version)
    known: dict[str, bool] = dict(grammar["global_flags"])
    node: Any = {"commands": grammar["commands"], "flags": {}}
    for part in path:
        node = (node.get("commands") or {}).get(part) or {}
        known.update(node.get("flags") or {})
    flag_findings = _flag_findings(ctx.gate, flags, known, True, {})
    forbidden_flags = [finding for finding in flag_findings if finding.code == FORBIDDEN]
    if forbidden_flags:
        return finish(TOOL_CHECK_COMMAND, ctx.gate, forbidden_flags, pinned_version)
    return None


def _workload_findings(ctx: Context, path: list[str], arguments: list[str]) -> list[Finding]:
    """Ownership of the operator-managed workloads a mutating kubectl command names (``workload_ownership``).

    A command that only reads, or that names no StatefulSet or StrimziPodSet, has no ownership finding.
    """
    verb = workload_ownership.kubectl_verb(path)
    if verb is None:
        return []
    observation = workload_ownership.observation_of(ctx.args.get("context"))
    found: list[Finding] = []
    for workload in workload_ownership.kubectl_workloads(ctx, arguments):
        found.extend(workload_ownership.findings(ctx, workload, verb, observation, ("command",)) or [])
    return found


def check_command(ctx: Context) -> dict[str, Any]:
    tokens = _tokens(ctx.args.get("command"))
    if not tokens:
        return missing_precondition(ctx.tool, ctx.gate, "malformed-payload", "/command")
    wrapper = privilege_wrapper(tokens)
    if wrapper is not None:
        return _wrap_forbidden(ctx, PRIVILEGE_ESCALATION, wrapper, KAFKA_VERSION)
    # A forbidden inner kubectl or helm command stays block on every gate. This has to run
    # before tool_version: env and KEY=VAL are not known programs, so a supplied version
    # would otherwise fail closed as unknown-command-version (repair on a proposal).
    env_forbidden = _env_wrapped_forbidden(ctx, tokens)
    if env_forbidden is not None:
        return env_forbidden
    program, name = _program(tokens[0])
    requested = ctx.args.get("tool_version")
    if requested is not None and (not program or not _version_ok(program, requested)):
        return fail_closed(ctx.tool, ctx.gate, results.UNKNOWN_SCHEMA, "unknown-command-version", "/tool_version")
    if program == "kafka":
        return _kafka(ctx, name, tokens[1:], KAFKA_VERSION)
    if program not in ("kubectl", "helm"):
        return finish(
            TOOL_CHECK_COMMAND,
            ctx.gate,
            [_invented(ctx.gate, "invented-command", results.MESSAGES["invented-command"], tokens[0])],
            KAFKA_VERSION,
        )
    grammar = kubectl_grammar() if program == "kubectl" else helm_grammar()
    pinned_version = grammar.get("version") if isinstance(grammar.get("version"), str) else KAFKA_VERSION
    path, flags, arguments, unknown = _walk(tokens[1:], grammar)
    hit = _forbidden_hit(program, path, arguments, flags)
    if hit is not None:
        return _wrap_forbidden(ctx, hit[0], hit[1], pinned_version)
    findings: list[Finding] = []
    if unknown is not None:
        pool = list(grammar["commands"]) if not path else []
        findings.append(
            _invented(
                ctx.gate,
                "invented-command",
                results.MESSAGES["invented-command"],
                unknown,
                _close(unknown, pool, 0.8) if pool else None,
            )
        )
    elif not path:
        findings.append(
            Finding(
                code=MISSING,
                rule=results.RULE_PREFIX + "missing-subcommand",
                verdict=results.missing_precondition(ctx.gate, ["missing-subcommand"])["verdict"],
                message=results.MESSAGES["missing-subcommand"],
                claim="unverified",
                name=None,
                path=("command",),
            )
        )
    known: dict[str, bool] = dict(grammar["global_flags"])
    node: Any = {"commands": grammar["commands"], "flags": {}}
    for part in path:
        node = (node.get("commands") or {}).get(part) or {}
        known.update(node.get("flags") or {})
    findings.extend(_flag_findings(ctx.gate, flags, known, True, {}))
    findings.extend(invariant_findings(ctx.gate, {}, _context(ctx.args.get("context")), [flag for flag, _, _ in flags]))
    if program == "kubectl":
        findings.extend(_workload_findings(ctx, path, arguments))
    return finish(TOOL_CHECK_COMMAND, ctx.gate, findings, pinned_version)
