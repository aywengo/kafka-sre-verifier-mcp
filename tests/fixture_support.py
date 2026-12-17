"""Shared helpers: load the shared fixture suite and expand its time tokens."""

from __future__ import annotations

import base64
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parent.parent
CASES_PATH = ROOT / "fixtures" / "v1" / "cases.json"

TOKEN = re.compile(r"^@now([+-][0-9]+)s$")
MARKER_PREFIX = "KSRE-SYNTHETIC-SECRET-MARKER-"
MARKERS = [f"{MARKER_PREFIX}{i:02d}" for i in range(1, 10)] + [f"{MARKER_PREFIX}10"]


def load_suite() -> dict[str, Any]:
    return json.loads(CASES_PATH.read_text(encoding="utf-8"))


def expand(value: Any, now: datetime) -> Any:
    """Replace every string exactly matching the time-token rule; everything else is unchanged."""
    if isinstance(value, str):
        match = TOKEN.match(value)
        if match:
            stamp = (now + timedelta(seconds=int(match.group(1)))).astimezone(timezone.utc)
            return stamp.strftime("%Y-%m-%dT%H:%M:%SZ")
        return value
    if isinstance(value, list):
        return [expand(v, now) for v in value]
    if isinstance(value, dict):
        return {k: expand(v, now) for k, v in value.items()}
    return value


def marker_forms() -> list[str]:
    forms: list[str] = []
    for marker in MARKERS:
        forms += [marker, marker.lower(), base64.b64encode(marker.encode()).decode()]
        forms.append(base64.b64encode(marker.lower().encode()).decode())
    return forms


def fixed_clock(moment: datetime) -> Callable[[], datetime]:
    return lambda: moment


def case_by_id(case_id: str) -> dict[str, Any]:
    for case in load_suite()["cases"]:
        if case["id"] == case_id:
            return case
    raise KeyError(case_id)


def base_args(now: datetime | None = None) -> dict[str, Any]:
    """Expanded arguments of KSV1-CA-001, a request that reaches ``pass``."""
    return expand(case_by_id("KSV1-CA-001")["arguments"], now or datetime.now(timezone.utc))


def pinned_digest() -> str:
    from ksre_verifier.pin import load_pin

    return load_pin()["bundle_digest"]


def gate_of_request(tool: str, arguments: Any) -> str:
    """The gate context a request is evaluated in (plan_diagnostics and the lookup tools are always proposals)."""
    if tool in ("plan_diagnostics", "lookup_fact_frames", "lookup_kb"):
        return "proposal"
    if isinstance(arguments, dict) and arguments.get("gate_context") == "proposal":
        return "proposal"
    return "tool-execution"


def assert_envelope_sane(env: dict[str, Any], tool: str | None = None) -> None:
    """Universal assertions: every envelope, on every path, must satisfy these."""
    from ksre import verdicts

    from ksre_verifier.envelope import canonical_json, validate_envelope

    assert validate_envelope(env), canonical_json(env)
    assert env["grants_write_authority"] is False
    result = env["result"]
    digest = pinned_digest()
    assert verdicts.check_payload(result, expected_digest=digest).ok
    assert verdicts.resolve_reply(result, result["gate_context"], expected_digest=digest) == result
    assert result["verdict"] == result["deterministic_verdict"]
    assert result["verdict"] in ("pass", "repair", "block", "escalate")
    if result["verdict"] == "escalate":
        # A cited config rule, or an outstanding approval after every deterministic precondition held (observed).
        approval = [v["category"].endswith("/approval-required") for v in result["violations"]]
        assert result["violations"] and result["claim_status"] == ("observed" if any(approval) else "cited")
        assert all(approval) or not any(approval)
    for violation in result["violations"]:
        if violation["category"].endswith("/approval-required"):
            assert result["verdict"] == "escalate" and env["details"]["requires_human_approval"] is True
        if violation["category"].endswith("/precondition-failed"):
            assert result["claim_status"] in ("observed", "unverified") and result["verdict"] in ("block", "repair")
        if violation["category"].endswith("/missing-precondition"):
            assert result["claim_status"] == "unverified"
    assert result["bundle_digest"] == digest
    assert result["contract_version"] == verdicts.contract_version()
    assert "claims" not in result and "judge" not in result
    if result["verdict"] == "pass":
        assert result["claim_status"] != "unverified"
        assert result["violations"] == []
    if result["quarantined"]:
        assert result["verdict"] == "repair"
        assert result["claim_status"] == "unverified"
    assert result["claim_status"] != "inferred"
    for violation in result["violations"]:
        assert violation["rule"]
        assert violation.get("subject", "x") != ""
        assert "redirect_target" not in violation or violation["redirect_target"]
    if tool is not None:
        assert env["tool"] == tool
    text = canonical_json(env)
    for form in marker_forms():
        assert form not in text


KNOWN_EXPECT_KEYS = {
    "verdict", "violation_codes", "rules", "claim_status", "quarantined", "failure_mode", "redirect_target",
    "ownership_owner", "plan", "missing_collectors", "stale_collectors", "known_symptoms",
}
REQUIRED_EXPECT_KEYS = {"verdict", "violation_codes", "rules", "claim_status", "quarantined", "failure_mode"}


def assert_case_expectations(env: dict[str, Any], case: dict[str, Any], arguments: Any = None) -> None:
    """Assert one envelope against a fixture case's ``expect`` block (shared by every runner)."""
    expect = case["expect"]
    assert set(expect) <= KNOWN_EXPECT_KEYS, "the runner must handle every expect key"
    assert REQUIRED_EXPECT_KEYS <= set(expect)
    known_tool = case["tool"] in ("check_action", "plan_diagnostics", "check_config", "check_manifest", "check_command", "lookup_fact_frames", "lookup_kb", "evaluate_risk")
    if case["tool"] == "check_action":
        assert "redirect_target" in expect
    assert_envelope_sane(env, case["tool"] if known_tool else "unknown")
    result = env["result"]
    args = arguments if arguments is not None else case["arguments"]
    if known_tool:
        assert result["gate_context"] == gate_of_request(case["tool"], args)
    assert result["verdict"] == expect["verdict"]
    assert result["deterministic_verdict"] == expect["verdict"]
    assert [v["code"] for v in result["violations"]] == expect["violation_codes"]
    assert [v["category"] for v in result["violations"]] == expect["violation_codes"]
    assert [v["rule"] for v in result["violations"]] == expect["rules"]
    assert result["claim_status"] == expect["claim_status"]
    assert result["quarantined"] is expect["quarantined"]
    assert result.get("failure_mode") == expect["failure_mode"]
    assert ("failure_mode" in result) == (expect["failure_mode"] is not None)
    if "redirect_target" in expect:
        targets = [v["redirect_target"] for v in result["violations"] if "redirect_target" in v]
        assert targets == ([] if expect["redirect_target"] is None else [expect["redirect_target"]])
    details = env["details"]
    if "ownership_owner" in expect:
        assert details["ownership"]["owner"] == expect["ownership_owner"]
    if "missing_collectors" in expect:
        assert details["missing_collectors"] == expect["missing_collectors"]
    if "stale_collectors" in expect:
        assert details["stale_collectors"] == expect["stale_collectors"]
    if "known_symptoms" in expect:
        assert details["known_symptoms"] == expect["known_symptoms"]
    if "plan" in expect:
        if expect["plan"] is None:
            assert details["plan"] is None
        else:
            assert [c["id"] for c in details["plan"]["collectors"]] == expect["plan"]["collectors"]
            assert all(c["read_only"] is True for c in details["plan"]["collectors"])
            assert details["plan"]["premature_actions_to_avoid"] == expect["plan"]["premature_actions_to_avoid"]
    # An ownership violation always names the owner; only a redirect-bearing verdict carries a redirect_target.
    if details.get("ownership") is not None:
        assert result["violations"][0]["category"].endswith("/ownership-violation")


def rule_names(env: dict[str, Any]) -> list[str]:
    """Violation rules of an envelope, with the ``verifier:rule/`` prefix removed (other ids unchanged)."""
    return [v["rule"].removeprefix("verifier:rule/") for v in env["result"]["violations"]]


def categories(env: dict[str, Any]) -> list[str]:
    """Short violation category names (text after the last ``/``) of an envelope."""
    return [v["category"].rsplit("/", 1)[1] for v in env["result"]["violations"]]


def verdict_of(env: dict[str, Any]) -> str:
    return env["result"]["verdict"]
