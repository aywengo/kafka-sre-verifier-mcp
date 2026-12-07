"""Structured audit record, schema version 1 (``docs/audit-v1.md``), written to stderr when ``--audit-log`` is given.

A record says that a decision was made, with which closed words, and a hash of what was asked; it never holds what was asked.
Every string of a record is a word of a closed list, an id matched against pinned data or a closed set the service owns, a
sha256, a version or a timestamp. The record is built from the finished envelope, each value is re-derived and checked, and a
value that fails its check becomes ``null`` (or is dropped from its list) with its field name added to ``withheld``. The last
step checks the serialised line once more (``guarded_line``); if that trips, only the four-key minimal record is written.
Nothing here raises: a failure of the audit path is silent and never changes the answer of a call.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Callable, Iterator

from ksre import verdicts as ksre_verdicts

from . import __version__, forbidden, kb_secrets, results, risk_judge, secret_scan
from .envelope import PROPOSAL, TOOL_EVALUATE_RISK, TOOL_EXECUTION, TOOL_UNKNOWN, TOOLS, VERDICTS, canonical_json
from .logging_setup import write_audit_line
from .names import public_id
from .pin import load_pin

SCHEMA_VERSION = 1
MAX_LIST = 12
MAX_ID = 120
MAX_LINE_BYTES = 8192
TRANSPORT_WORDS = frozenset({"http", "stdio"})

TOOL_WORDS = frozenset({*TOOLS, TOOL_UNKNOWN})
GATE_WORDS = frozenset({TOOL_EXECUTION, PROPOSAL})
VERDICT_WORDS = frozenset(VERDICTS)
CLAIM_STATUSES = frozenset({"observed", "cited", "unverified"})
FAILURE_MODES = frozenset({results.UNKNOWN_SCHEMA, results.MALFORMED_REPLY, results.TIMEOUT})
JUDGE_VERDICTS = frozenset(risk_judge.JUDGE_VERDICTS)
JUDGE_STATUSES = frozenset({
    risk_judge.NOT_EVALUATED, risk_judge.NOT_ENABLED, risk_judge.INVALID, risk_judge.NOT_REVIEWED, risk_judge.FAILED,
    risk_judge.UNVERIFIED_JUDGE, *risk_judge.JUDGE_VERDICTS,
})
#: The codes of a record are members of this closed set of the pinned ontology.
KNOWN_CODES = frozenset(ksre_verdicts.known_violation_codes())
#: Rule ids the service itself emits (verifier rule names, the secret-scan and forbidden-operation ids): the only rules of an ``evaluate_risk`` record.
OWN_RULES = frozenset({
    *(results.RULE_PREFIX + name for name in results.RULE_NAMES),
    secret_scan.RULE_ID,
    forbidden.SECRET_READ,
    forbidden.CODE_EXECUTION,
    forbidden.SHELL_FRAGMENT,
    forbidden.PRIVILEGE_ESCALATION,
})

#: The names ``withheld`` can hold (``record`` only in the minimal record), in record order.
WITHHELD_FIELDS = (
    "tool", "request_hash", "gate.context", "verifier.tool", "verifier.verdict", "verifier.deterministic_verdict",
    "verifier.claim_status", "verifier.codes", "verifier.rules", "verifier.failure_mode", "judge.enabled", "judge.called",
    "judge.status", "judge.verdict", "ontology.version", "ontology.bundle_digest", "verifier_version", "final_verdict",
)
WITHHELD_RECORD = "record"

HASH_PATTERN = r"sha256:[0-9a-f]{64}"
VERSION_PATTERN = r"[0-9A-Za-z][0-9A-Za-z.+-]{0,63}"
_HASH = re.compile(HASH_PATTERN)
_VERSION = re.compile(VERSION_PATTERN)
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z")
#: Synthetic markers and a PEM header: never in a line, whatever else the checks said.
_MARKERS = ("synthetic-secret-marker", "ksre-synthetic", "-----begin ")


def timestamp(now: datetime | None = None) -> str:
    moment = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def valid_hash(value: Any) -> str | None:
    return value if isinstance(value, str) and _HASH.fullmatch(value) else None


def request_hash(tool: str, arguments: dict[str, Any]) -> str:
    """``sha256:`` and the hex SHA-256 of the UTF-8 canonical JSON of ``{"arguments": ..., "tool": ...}``. May raise."""
    return "sha256:" + hashlib.sha256(canonical_json({"arguments": arguments, "tool": tool}).encode("utf-8")).hexdigest()


def _synthetic(text: str) -> bool:
    folded = text.lower()
    return any(marker in folded for marker in _MARKERS)


# ------------------------------------------------------------------------------------------------ field checks


def _word(found: set[str], name: str, value: Any, allowed: frozenset[str], optional: bool = False) -> str | None:
    """``value`` when it is a member of the closed set ``allowed``; else ``None``, and ``name`` is withheld (unless an absent optional value)."""
    if isinstance(value, str) and value in allowed:
        return value
    if not (optional and value is None):
        found.add(name)
    return None


def _flag(found: set[str], name: str, value: Any) -> bool | None:
    if type(value) is bool:
        return value
    found.add(name)
    return None


def _strict_rule(rule: Any) -> bool:
    """A rule id of a result the service built from pinned data: a strict id, at most ``MAX_ID`` characters, no synthetic marker."""
    return isinstance(rule, str) and len(rule) <= MAX_ID and public_id(rule) is not None and not _synthetic(rule)


def _risk_rule(rule: Any) -> bool:
    return isinstance(rule, str) and rule in OWN_RULES


def _checked_codes(values: list[Any]) -> list[Any]:
    return [value for value in values if isinstance(value, str) and value in KNOWN_CODES]


def _checked_rules(values: list[Any], risk: bool) -> list[Any]:
    return [value for value in values if (_risk_rule if risk else _strict_rule)(value)]


def _distinct(violations: Any, member: str) -> tuple[list[Any], bool]:
    """The distinct present values of ``member`` over the violations, in order; and whether the shape was not as expected."""
    out: list[Any] = []
    odd = not isinstance(violations, list)
    for violation in violations if isinstance(violations, list) else ():
        if not isinstance(violation, dict):
            odd = True
            continue
        value = violation.get(member)
        if value is None:
            continue
        try:
            if value not in out:
                out.append(value)
        except Exception:
            odd = True
    return out, odd


def _listed(found: set[str], name: str, values: list[Any], checked: list[Any], odd: bool) -> list[Any]:
    """``checked`` cut to ``MAX_LIST``; ``name`` is withheld when anything was dropped, cut or oddly shaped."""
    if odd or len(checked) != len(values) or len(checked) > MAX_LIST:
        found.add(name)
    return checked[:MAX_LIST]


def _judge(found: set[str], envelope: dict[str, Any], tool: str | None) -> dict[str, Any]:
    if tool != TOOL_EVALUATE_RISK:
        return {"enabled": False, "called": False, "status": None, "verdict": None}
    details = envelope.get("details")
    judge = details.get("judge") if isinstance(details, dict) else None
    judge = judge if isinstance(judge, dict) else {}
    return {
        "enabled": _flag(found, "judge.enabled", judge.get("enabled")),
        "called": _flag(found, "judge.called", judge.get("called")),
        "status": _word(found, "judge.status", judge.get("status"), JUDGE_STATUSES),
        "verdict": _word(found, "judge.verdict", judge.get("verdict"), JUDGE_VERDICTS, optional=True),
    }


def _ontology(found: set[str]) -> dict[str, Any]:
    try:
        pin = load_pin()
        version, digest = pin["version"], pin["bundle_digest"]
    except Exception:
        version = digest = None
    if not (isinstance(version, str) and _VERSION.fullmatch(version)):
        found.add("ontology.version")
        version = None
    if valid_hash(digest) is None:
        found.add("ontology.bundle_digest")
        digest = None
    return {"version": version, "bundle_digest": digest}


def build_record(envelope: Any, arguments: Any, transport: str, now: datetime | None = None) -> dict[str, Any]:
    """The full record of one finished call. Raises for a non-object envelope or an unknown transport (``Audit`` then writes the minimal record)."""
    if transport not in TRANSPORT_WORDS:
        raise ValueError("unknown transport")
    found: set[str] = set()
    result = envelope.get("result")
    result = result if isinstance(result, dict) else {}
    tool = _word(found, "tool", envelope.get("tool"), TOOL_WORDS)
    risk = tool == TOOL_EVALUATE_RISK
    digest: str | None = None
    if tool in TOOLS and isinstance(arguments, dict):
        try:
            digest = request_hash(tool, arguments)
        except Exception:
            found.add("request_hash")
    violations = result.get("violations")
    codes, odd_codes = _distinct(violations, "code")
    rules, odd_rules = _distinct(violations, "rule")
    verdict = _word(found, "final_verdict", result.get("verdict"), VERDICT_WORDS)
    verifier = {
        "called": True,
        "tool": tool,
        "verdict": verdict,
        "deterministic_verdict": _word(found, "verifier.deterministic_verdict", result.get("deterministic_verdict"), VERDICT_WORDS),
        "claim_status": _word(found, "verifier.claim_status", result.get("claim_status"), CLAIM_STATUSES, optional=True),
        "codes": _listed(found, "verifier.codes", codes, _checked_codes(codes), odd_codes),
        "rules": _listed(found, "verifier.rules", rules, _checked_rules(rules, risk), odd_rules),
        "failure_mode": _word(found, "verifier.failure_mode", result.get("failure_mode"), FAILURE_MODES, optional=True),
    }
    if verifier["verdict"] is None:
        found.add("verifier.verdict")
    if "tool" in found:
        found.add("verifier.tool")
    gate = {"context": _word(found, "gate.context", result.get("gate_context"), GATE_WORDS),
            "action": None, "action_class": None, "trust": None, "ownership": None, "redirect_invariant": None}
    judge = _judge(found, envelope, tool)
    ontology = _ontology(found)
    if not (isinstance(__version__, str) and _VERSION.fullmatch(__version__)):
        found.add("verifier_version")
    return {
        "schema_version": SCHEMA_VERSION,
        "timestamp": timestamp(now),
        "source": None,
        "tool": tool,
        "request_kind": None,
        "request_hash": digest,
        "environment": None,
        "environment_matched": None,
        "collectors": [],
        "gate": gate,
        "verifier": verifier,
        "judge": judge,
        "ontology": ontology,
        "verifier_commit": None,
        "verifier_version": __version__ if "verifier_version" not in found else None,
        "transport": transport,
        "final_verdict": verdict,
        "operator": {"decision": None},
        "withheld": [name for name in WITHHELD_FIELDS if name in found],
    }


# ------------------------------------------------------------------------------------------------ the guard


def minimal_record(digest: Any = None, stamp: Any = None) -> dict[str, Any]:
    """The four-key record written when the guard trips or no record could be built. ``digest`` is kept only when it is a well-formed hash."""
    return {
        "schema_version": SCHEMA_VERSION,
        "timestamp": stamp if isinstance(stamp, str) and _TIMESTAMP.fullmatch(stamp) else timestamp(),
        "request_hash": valid_hash(digest),
        "withheld": [WITHHELD_RECORD],
    }


def _dump(record: dict[str, Any]) -> str:
    return json.dumps(record, separators=(",", ":"), ensure_ascii=True)  # key order is the record's own


def _strings(node: Any) -> Iterator[str]:
    if isinstance(node, str):
        yield node
    elif isinstance(node, list):
        for child in node:
            yield from _strings(child)
    elif isinstance(node, dict):
        for key, child in node.items():
            yield from _strings(key)
            yield from _strings(child)


def guard_trips(record: dict[str, Any], line: str) -> bool:
    """Whether the serialised ``line`` of ``record`` must not be written: too long, a synthetic marker or PEM header, or anything
    the service's own secret rules flag in a string of the record (bearer or JWT token, URL user-info, password or token
    assignment, a Kubernetes Secret payload)."""
    if len(line.encode("utf-8")) > MAX_LINE_BYTES or _synthetic(line):
        return True
    if secret_scan.scan(record) is not None:
        return True
    return any(
        _synthetic(text) or secret_scan.string_rule(text) is not None or kb_secrets.secret_rule(text) is not None
        for text in _strings(record)
    )


def guarded_line(record: dict[str, Any]) -> str:
    """The line to write for ``record``: its compact JSON, or the minimal record when the guard trips or serialising fails."""
    try:
        line = _dump(record)
        if not guard_trips(record, line):
            return line
        return _dump(minimal_record(record.get("request_hash"), record.get("timestamp")))
    except Exception:
        return _dump(minimal_record())


class Audit:
    """The audit writer of one server. ``emit`` writes exactly one line for a verification call and never raises."""

    def __init__(self, write: Callable[[str], None] = write_audit_line) -> None:
        self._write = write

    def emit(self, transport: str, envelope: Any, arguments: Any) -> None:
        try:
            try:
                line = guarded_line(build_record(envelope, arguments, transport))
            except Exception:
                line = _dump(minimal_record())
            self._write(line)
        except Exception:
            return
