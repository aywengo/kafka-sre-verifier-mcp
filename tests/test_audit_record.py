"""The audit record (docs/audit-v1.md): shape, per-field checks, ``withheld``, ``request_hash``, and that it never raises."""

from __future__ import annotations

import copy
import hashlib
import json
from datetime import datetime, timezone
from typing import Any

import pytest

from audit_support import (
    GATE_KEYS, JUDGE_KEYS, MINIMAL_KEYS, RECORD_KEYS, VERIFIER_KEYS, assert_schema_valid, expected_hash, secret_classes, tool_requests,
)
from fixture_support import expand, load_suite
from risk_support import StubJudge, answer, det_result, request
from ksre import verdicts
from ksre_verifier import __version__, audit, results
from ksre_verifier import envelope as env
from ksre_verifier.audit import Audit, build_record, guarded_line, minimal_record, request_hash
from ksre_verifier.core import Verifier
from ksre_verifier.pin import load_pin

NOW = datetime.now(timezone.utc)
REQUESTS = tool_requests(NOW)
VERIFIER = Verifier()


def record_of(tool: str, arguments: Any, verifier: Verifier = VERIFIER, transport: str = "http") -> tuple[dict[str, Any], dict[str, Any]]:
    envelope = verifier.evaluate(tool, arguments)
    return json.loads(guarded_line(build_record(envelope, arguments, transport))), envelope


def collect() -> tuple[Audit, list[str]]:
    lines: list[str] = []
    return Audit(write=lines.append), lines


# ------------------------------------------------------------------------------------------------ shape


@pytest.mark.parametrize("tool", env.TOOLS)
def test_a_record_of_each_tool_has_the_exact_shape(tool):
    record, envelope = record_of(tool, REQUESTS[tool])
    assert list(record) == RECORD_KEYS
    assert list(record["gate"]) == GATE_KEYS and list(record["verifier"]) == VERIFIER_KEYS and list(record["judge"]) == JUDGE_KEYS
    assert list(record["ontology"]) == ["version", "bundle_digest"] and list(record["operator"]) == ["decision"]
    assert_schema_valid(record)
    assert record["schema_version"] == 1 and "event" not in record and "gate_context" not in record
    assert record["tool"] == tool == record["verifier"]["tool"]
    assert record["transport"] == "http" and record["verifier_version"] == __version__ and record["verifier_commit"] is None
    assert (record["source"], record["request_kind"], record["environment"], record["environment_matched"], record["collectors"]) == (None, None, None, None, [])
    assert record["gate"]["context"] == envelope["result"]["gate_context"]
    assert {k: v for k, v in record["gate"].items() if k != "context"} == {k: None for k in GATE_KEYS[1:]}
    assert record["operator"] == {"decision": None} and record["withheld"] == []
    assert record["final_verdict"] == record["verifier"]["verdict"] == envelope["result"]["verdict"]
    assert record["verifier"]["deterministic_verdict"] == envelope["result"]["deterministic_verdict"]
    assert record["verifier"]["called"] is True
    pin = load_pin()
    assert record["ontology"] == {"version": pin["version"], "bundle_digest": pin["bundle_digest"]}
    assert record["request_hash"] == expected_hash(tool, REQUESTS[tool])


def test_the_timestamp_is_utc_with_milliseconds_and_z():
    record, _ = record_of("check_action", REQUESTS["check_action"])
    assert record["timestamp"].endswith("Z") and len(record["timestamp"]) == 24
    parsed = datetime.strptime(record["timestamp"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    assert abs((datetime.now(timezone.utc) - parsed).total_seconds()) < 60


def test_the_line_is_compact_ascii_and_unsorted():
    line = guarded_line(build_record(VERIFIER.evaluate("check_action", REQUESTS["check_action"]), REQUESTS["check_action"], "stdio"))
    assert line.isascii() and "\n" not in line and ": " not in line and ", " not in line
    assert line.index('"schema_version"') < line.index('"timestamp"') < line.index('"tool"') < line.index('"withheld"')
    assert list(json.loads(line)) == RECORD_KEYS


def test_the_gate_context_follows_the_envelope():
    args = copy.deepcopy(REQUESTS["check_action"])
    args["gate_context"] = "proposal"
    assert record_of("check_action", args)[0]["gate"]["context"] == "proposal"
    assert record_of("check_action", REQUESTS["check_action"])[0]["gate"]["context"] == "tool-execution"
    assert record_of("lookup_kb", REQUESTS["lookup_kb"])[0]["gate"]["context"] == "proposal"  # a proposal-only tool


def test_every_case_of_the_fixture_suite_gives_a_clean_schema_valid_record():
    tripped = []
    for case in load_suite()["cases"]:
        arguments = expand(case["arguments"], NOW)
        record, envelope = record_of(case["tool"], arguments)
        assert_schema_valid(record)
        assert list(record) == RECORD_KEYS, case["id"]
        if record["withheld"]:
            tripped.append((case["id"], record["withheld"]))
        assert record["final_verdict"] == envelope["result"]["verdict"]
        if case["tool"] not in env.TOOLS:
            assert record["tool"] == "unknown" and record["request_hash"] is None
    assert tripped == []


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_the_0_4_0_action_outcomes_give_a_clean_schema_valid_record(gate):
    """approval-required (escalate, observed) and precondition-failed (observed) are recorded like any other result."""
    from support_verifier import args_for, pvc_result, resolved_ok, verifier_with, with_gate

    outcomes = [
        (pvc_result("requires_approval", verified_preconditions=["p"]), "escalate",
         ["ksre:violation-category/approval-required"], ["verifier:rule/human-approval-required"], "observed"),
        (pvc_result("blocked_precondition", failed_preconditions=["f"], failure_basis="observed-evidence"),
         "block" if gate == "tool-execution" else "repair",
         ["ksre:violation-category/precondition-failed"], ["verifier:rule/precondition-failed"], "observed"),
        (pvc_result("blocked_precondition", failed_preconditions=["f"], unverified_checks=["u"],
                    failure_basis="observed-evidence"),
         "block" if gate == "tool-execution" else "repair",
         ["ksre:violation-category/missing-precondition", "ksre:violation-category/precondition-failed"],
         ["verifier:rule/missing-precondition", "verifier:rule/precondition-failed"], "unverified"),
    ]
    for evaluation, verdict, codes, rules, claim in outcomes:
        arguments = with_gate(args_for("KSV1-CA-030"), gate)
        verifier = verifier_with(resolve=lambda *a, **k: resolved_ok(), evaluate=lambda *a, **k: evaluation)
        envelope = verifier.evaluate("check_action", arguments)
        record = build_record(envelope, arguments, "http", NOW)
        assert_schema_valid(record)
        assert list(record) == RECORD_KEYS and record["withheld"] == []
        assert record["final_verdict"] == record["verifier"]["verdict"] == verdict
        assert record["verifier"]["codes"] == codes and record["verifier"]["rules"] == rules
        assert record["verifier"]["claim_status"] == claim and record["verifier"]["failure_mode"] is None
        assert record["gate"]["context"] == gate
        assert guarded_line(record)


def test_codes_and_rules_are_the_ids_of_the_result():
    arguments = expand(next(c for c in load_suite()["cases"] if c["id"] == "KSV1-SEC-001")["arguments"], NOW)
    record, _ = record_of("check_action", arguments)
    assert record["final_verdict"] == "block"
    assert record["verifier"]["rules"] == ["ksre:forbidden-operation/credential-in-arguments"]
    assert "ksre:violation-category/secret-exposure" in record["verifier"]["codes"]
    assert record["verifier"]["claim_status"] == "unverified" and record["verifier"]["failure_mode"] is None


def test_a_failure_mode_is_one_of_the_three_words():
    slow = Verifier(deadline_seconds=0.05, evaluate_action_preconditions=lambda *a, **k: __import__("time").sleep(5))
    record, _ = record_of("check_action", REQUESTS["check_action"], slow)
    assert record["verifier"]["failure_mode"] == "timeout" and record["verifier"]["rules"] == ["verifier:rule/evaluation-timeout"]
    bad = copy.deepcopy(REQUESTS["check_action"])
    bad["api_version"] = "9"
    assert record_of("check_action", bad)[0]["verifier"]["failure_mode"] == "unknown-schema-or-version"


def test_any_other_failure_mode_word_of_a_passed_through_result_is_null_and_named():
    """``verifier-unreachable`` is an ontology word, not one of the three of the schema: it is not written."""
    det = verdicts.fail_closed("verifier-unreachable", "tool-execution", bundle_digest=results.pinned_digest())
    record, envelope = record_of("evaluate_risk", request(det))
    assert envelope["result"]["failure_mode"] == "verifier-unreachable"  # the control: it was passed through
    assert record["verifier"]["failure_mode"] is None and record["withheld"] == ["verifier.failure_mode"]
    assert_schema_valid(record)
    kept = verdicts.fail_closed("timeout", "tool-execution", bundle_digest=results.pinned_digest())
    record, _ = record_of("evaluate_risk", request(kept))
    assert record["verifier"]["failure_mode"] == "timeout" and record["withheld"] == []


# ------------------------------------------------------------------------------------------------ request_hash


def test_the_hash_is_the_documented_one_and_depends_on_tool_and_arguments():
    a, b = REQUESTS["check_action"], copy.deepcopy(REQUESTS["check_action"])
    b["target"]["name"] = "other"
    one, two = record_of("check_action", a)[0], record_of("check_action", b)[0]
    assert one["request_hash"] == expected_hash("check_action", a) == request_hash("check_action", a)
    assert one["request_hash"] != two["request_hash"] and two["request_hash"] == expected_hash("check_action", b)
    assert request_hash("check_action", a) != request_hash("check_config", a)
    assert request_hash("check_action", {"b": 1, "a": 2}) == request_hash("check_action", {"a": 2, "b": 1})  # canonical: sorted keys
    assert len(one["request_hash"]) == len("sha256:") + 64 and one["request_hash"] == one["request_hash"].lower()


def test_the_hash_rendering_is_pinned_by_an_explicit_canonical_string():
    """Numbers are rendered as Python's ``json`` renders the decoded value; a producer in another language must do the same."""
    text = '{"zeta": {"y": 1.0, "x": 1e1}, "alpha": [1e22, "caf\\u00e9 \\u4e2d"], "n": {"k2": 1, "k1": 2}}'
    arguments = json.loads(text)
    canonical = '{"arguments":{"alpha":[1e+22,"caf\u00e9 \u4e2d"],"n":{"k1":2,"k2":1},"zeta":{"x":10.0,"y":1.0}},"tool":"check_action"}'
    assert "10.0" in canonical and '"x":10.0' in canonical and "1e+22" in canonical and "caf\u00e9" in canonical  # not ASCII-escaped, floats keep .0
    expected = "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    assert request_hash("check_action", arguments) == expected
    assert build_record(VERIFIER.evaluate("check_action", REQUESTS["check_action"]), arguments, "http")["request_hash"] == expected


def test_non_finite_numbers_are_hashed_as_the_python_json_tokens():
    """Over HTTP a non-finite number is decoded and hashed; stdio receives ``null`` there, so the hash differs (contract 2.3)."""
    canonical = '{"arguments":{"a":NaN,"b":Infinity,"c":-Infinity},"tool":"check_action"}'
    expected = "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    assert request_hash("check_action", {"a": float("nan"), "b": float("inf"), "c": float("-inf")}) == expected
    assert request_hash("check_action", {"a": None, "b": None, "c": None}) != expected
    assert request_hash("check_action", {"a": float("nan"), "b": float("inf")}) != request_hash("check_action", {"a": None, "b": None})


def test_the_hash_is_null_for_an_unknown_tool_or_without_arguments():
    for name, arguments in (("nope", {"a": 1}), (None, {"a": 1}), ("check_action", None)):
        envelope = VERIFIER.evaluate(name, arguments)
        record = json.loads(guarded_line(build_record(envelope, arguments, "http")))
        assert record["request_hash"] is None and "request_hash" not in record["withheld"], (name, arguments)
    assert record_of("nope", {"a": 1})[0]["tool"] == "unknown"


def test_a_hash_that_cannot_be_computed_is_null_and_named(monkeypatch):
    lone = {"api_version": "1", "x": "\ud800"}  # not encodable as UTF-8
    envelope = VERIFIER.evaluate("check_action", REQUESTS["check_action"])
    record = build_record(envelope, lone, "http")
    assert record["request_hash"] is None and record["withheld"] == ["request_hash"]
    monkeypatch.setattr(audit, "request_hash", lambda tool, arguments: (_ for _ in ()).throw(RuntimeError("x")))
    record = build_record(envelope, REQUESTS["check_action"], "http")
    assert record["request_hash"] is None and record["withheld"] == ["request_hash"]
    assert_schema_valid(json.loads(guarded_line(record)))


# ------------------------------------------------------------------------------------------------ judge


def judged(response: Any = None, raises: BaseException | None = None) -> Verifier:
    return Verifier(judge=StubJudge(response=response, raises=raises, timeout_ms=300))


def test_a_deterministic_tool_has_the_not_enabled_judge_shape():
    for tool in env.TOOLS[:-1]:
        assert record_of(tool, REQUESTS[tool])[0]["judge"] == {"enabled": False, "called": False, "status": None, "verdict": None}


@pytest.mark.parametrize("reply, status, verdict, final", [
    (answer("pass"), "pass", "pass", "pass"),
    (answer("warn"), "warn", "warn", "pass"),
    (answer("escalate"), "escalate", "escalate", "escalate"),
])
def test_evaluate_risk_with_a_judge(reply, status, verdict, final):
    record, _ = record_of("evaluate_risk", REQUESTS["evaluate_risk"], judged(reply))
    assert record["judge"] == {"enabled": True, "called": True, "status": status, "verdict": verdict}
    assert record["final_verdict"] == final and record["verifier"]["deterministic_verdict"] == "pass"
    assert_schema_valid(record)


def test_a_judge_escalation_of_a_pass_differs_from_the_deterministic_verdict():
    record, _ = record_of("evaluate_risk", REQUESTS["evaluate_risk"], judged(answer("escalate")))
    assert record["verifier"]["verdict"] == record["final_verdict"] == "escalate"
    assert record["verifier"]["deterministic_verdict"] == "pass"


def test_evaluate_risk_without_a_judge_or_with_a_failing_one():
    record, _ = record_of("evaluate_risk", REQUESTS["evaluate_risk"])
    assert record["judge"] == {"enabled": False, "called": False, "status": "not-enabled", "verdict": None}
    assert record["final_verdict"] == "block" and record["verifier"]["rules"] == ["verifier:rule/judge-not-enabled"]
    record, _ = record_of("evaluate_risk", REQUESTS["evaluate_risk"], judged(raises=RuntimeError("x")))
    assert record["judge"] == {"enabled": True, "called": True, "status": "failed", "verdict": None} and record["final_verdict"] == "escalate"
    record, _ = record_of("evaluate_risk", request(det_result("block", "tool-execution")), judged(answer("pass")))
    assert record["judge"] == {"enabled": True, "called": False, "status": "not-reviewed", "verdict": None}
    assert record["verifier"]["rules"] == ["ksre:forbidden-operation/shell-fragment"] and record["withheld"] == []
    record, _ = record_of("evaluate_risk", request(det_result("pass", "proposal"), gate="tool-execution"), judged(answer("pass")))
    assert record["judge"]["status"] == "deterministic-result-invalid" and record["verifier"]["rules"] == ["verifier:rule/deterministic-result-invalid"]


# ------------------------------------------------------------------------------------------------ withheld


def risk_envelope(rules: list[str], codes: list[str] | None = None) -> dict[str, Any]:
    envelope = VERIFIER.evaluate("evaluate_risk", request(det_result("block", "tool-execution")))
    base = {"code": "ksre:violation-category/forbidden-operation", "category": "ksre:violation-category/forbidden-operation", "message": "m"}
    envelope["result"]["violations"] = [{**base, "rule": rule, **({"code": code} if code else {})} for rule, code in zip(rules, codes or [None] * len(rules))]
    return envelope


def test_an_unknown_rule_of_an_evaluate_risk_result_is_dropped_and_named():
    envelope = risk_envelope(["ksre:forbidden-operation/shell-fragment", "ksre:forbidden-operation/invented", "verifier:rule/also-invented"])
    record = build_record(envelope, {}, "http")
    assert record["verifier"]["rules"] == ["ksre:forbidden-operation/shell-fragment"] and record["withheld"] == ["verifier.rules"]
    assert_schema_valid(json.loads(guarded_line(record)))


def test_the_rules_of_an_evaluate_risk_record_are_a_closed_set_the_service_owns():
    assert "ksre:forbidden-operation/shell-fragment" in audit.OWN_RULES and "verifier:rule/judge-not-enabled" in audit.OWN_RULES
    assert "ksre:forbidden-operation/credential-in-arguments" in audit.OWN_RULES
    assert all(rule.startswith(("verifier:rule/", "ksre:forbidden-operation/")) for rule in audit.OWN_RULES)


def test_a_code_outside_the_ontology_is_dropped_and_named():
    envelope = risk_envelope(["verifier:rule/malformed-payload"] * 2, ["ksre:violation-category/forbidden-operation", "ksre:violation-category/invented"])
    record = build_record(envelope, {}, "http")
    assert record["verifier"]["codes"] == ["ksre:violation-category/forbidden-operation"] and record["withheld"] == ["verifier.codes"]


def test_the_ids_of_the_other_tools_pass_a_strict_pattern():
    envelope = VERIFIER.evaluate("check_action", REQUESTS["check_action"])
    ids = ["ksre:ownership-invariant/R3", "ksre:action/restart-broker", "verifier:rule/x" + "y" * 200, "no id", "ksre:action/SYNTHETIC-SECRET-MARKER-1",
           "ksre:action/KSRE-SYNTHETIC-1", "ksre:action/ok name", "ksre:action/x;y", "a:b/c\n"]
    envelope["result"]["violations"] = [{"code": "ksre:violation-category/forbidden-operation", "rule": rule} for rule in ids]
    record = build_record(envelope, {}, "http")
    assert record["verifier"]["rules"] == ["ksre:ownership-invariant/R3", "ksre:action/restart-broker"] and record["withheld"] == ["verifier.rules"]


def test_more_than_twelve_ids_are_cut_and_named():
    envelope = VERIFIER.evaluate("check_action", REQUESTS["check_action"])
    envelope["result"]["violations"] = [{"code": "ksre:violation-category/forbidden-operation", "rule": f"ksre:action/a{i}"} for i in range(15)]
    record = build_record(envelope, {}, "http")
    assert record["verifier"]["rules"] == [f"ksre:action/a{i}" for i in range(12)] and record["verifier"]["codes"] == ["ksre:violation-category/forbidden-operation"]
    assert record["withheld"] == ["verifier.rules"]
    envelope["result"]["violations"] = [{"code": "ksre:violation-category/forbidden-operation", "rule": f"ksre:action/a{i}"} for i in range(12)]
    assert build_record(envelope, {}, "http")["withheld"] == []  # exactly twelve is not a cut


def test_every_checked_field_becomes_null_and_is_named_once():
    envelope = VERIFIER.evaluate("check_action", REQUESTS["check_action"])
    envelope["tool"] = "invented"
    envelope["result"].update({"verdict": "maybe", "deterministic_verdict": 1, "claim_status": {"x": 1}, "failure_mode": "boom", "gate_context": "x"})
    envelope["result"]["violations"] = "not a list"
    record = build_record(envelope, {}, "http")
    assert record["tool"] is None and record["final_verdict"] is None and record["gate"]["context"] is None
    assert record["verifier"]["tool"] is None and record["verifier"]["verdict"] is None and record["verifier"]["deterministic_verdict"] is None
    assert record["verifier"]["claim_status"] is None and record["verifier"]["failure_mode"] is None
    assert record["verifier"]["codes"] == [] and record["verifier"]["rules"] == []
    assert record["withheld"] == ["tool", "gate.context", "verifier.tool", "verifier.verdict", "verifier.deterministic_verdict", "verifier.claim_status",
                                  "verifier.codes", "verifier.rules", "verifier.failure_mode", "final_verdict"]
    assert len(set(record["withheld"])) == len(record["withheld"])
    assert_schema_valid(json.loads(guarded_line(record)))


def test_a_judge_member_that_fails_its_check_is_withheld():
    envelope = VERIFIER.evaluate("evaluate_risk", REQUESTS["evaluate_risk"])
    envelope["details"]["judge"].update({"enabled": "yes", "called": 1, "status": "free text", "verdict": "block"})
    record = build_record(envelope, {}, "http")
    assert record["judge"] == {"enabled": None, "called": None, "status": None, "verdict": None}
    assert record["withheld"] == ["judge.enabled", "judge.called", "judge.status", "judge.verdict"]


def test_the_withheld_names_are_the_closed_list_of_the_schema():
    from ksre_verifier.schemas import load_audit_schema

    assert tuple(load_audit_schema()["$defs"]["record"]["properties"]["withheld"]["items"]["enum"]) == audit.WITHHELD_FIELDS


# ------------------------------------------------------------------------------------------------ the guard


def clean_record() -> dict[str, Any]:
    return json.loads(guarded_line(build_record(VERIFIER.evaluate("check_action", REQUESTS["check_action"]), REQUESTS["check_action"], "http")))


def assert_minimal(line: str, digest: str | None, forbidden_text: list[str]) -> None:
    record = json.loads(line)
    assert list(record) == MINIMAL_KEYS and record["withheld"] == ["record"] and record["request_hash"] == digest and record["schema_version"] == 1
    assert_schema_valid(record)
    lowered = line.lower()
    for text in forbidden_text:
        assert text.lower() not in lowered


@pytest.mark.parametrize("name", list(secret_classes()))
@pytest.mark.parametrize("place", ["environment", "rules", "nested", "key"])
def test_a_secret_class_in_a_string_of_the_record_gives_the_minimal_record(name, place):
    text, needle = secret_classes()[name]
    record = clean_record()
    digest = record["request_hash"]
    if place == "environment":
        record["environment"] = text
    elif place == "rules":
        record["verifier"]["rules"] = [text]
    elif place == "nested":
        record["collectors"] = [[{"deep": text}]]
    else:
        record["ontology"][text] = "x"
    line = guarded_line(record)
    assert_minimal(line, digest, [text, needle])


def test_a_clean_record_is_written_unchanged():
    record = clean_record()
    assert guarded_line(record) == json.dumps(record, separators=(",", ":"))


def test_an_over_long_record_gives_the_minimal_record():
    record = clean_record()
    record["environment"] = "e" * audit.MAX_LINE_BYTES
    assert_minimal(guarded_line(record), record["request_hash"], ["eeee"])
    record["environment"] = "e" * 100
    assert len(guarded_line(record).encode()) < audit.MAX_LINE_BYTES and json.loads(guarded_line(record))["environment"] == "e" * 100


def test_the_minimal_record_never_holds_the_input_and_checks_its_hash():
    text = secret_classes()["bearer"][0]
    for bad in (text, "sha256:xyz", "sha256:" + "A" * 64, "sha256:" + "a" * 63, 5, None, ["sha256:" + "a" * 64]):
        assert minimal_record(bad)["request_hash"] is None
    good = "sha256:" + "a" * 64
    assert minimal_record(good)["request_hash"] == good
    record = clean_record()
    record["request_hash"] = text
    record["environment"] = text
    assert_minimal(guarded_line(record), None, [text])
    assert minimal_record(None, text)["timestamp"] != text and minimal_record(None, "2026-01-01T00:00:00.000Z")["timestamp"] == "2026-01-01T00:00:00.000Z"


def test_a_record_that_cannot_be_serialised_gives_the_minimal_record_with_a_null_hash():
    record = clean_record()
    record["environment"] = object()
    assert_minimal(guarded_line(record), None, [])


def test_a_synthetic_marker_in_any_case_or_a_pem_header_trips_the_guard():
    for text in ("SYNTHETIC-SECRET-MARKER", "synthetic-secret-marker-1", "x Synthetic-Secret-Marker y", "KSRE-SYNTHETIC-X", "ksre-synthetic", "-----BEGIN CERTIFICATE-----"):
        record = clean_record()
        record["environment"] = text
        assert_minimal(guarded_line(record), record["request_hash"], [text])


# ------------------------------------------------------------------------------------------------ never raises


def test_a_failing_writer_is_silent():
    def broken(line: str) -> None:
        raise OSError("closed")

    Audit(write=broken).emit("http", VERIFIER.evaluate("check_action", REQUESTS["check_action"]), REQUESTS["check_action"])


@pytest.mark.parametrize("bad", [None, [], "x", 5, {}, {"tool": 1}, {"result": 1}, {"result": None, "details": []}, {"tool": "evaluate_risk", "details": {"judge": 1}}])
def test_a_malformed_envelope_never_raises_and_never_leaks(bad):
    audit_log, lines = collect()
    audit_log.emit("http", bad, {"a": 1})
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert_schema_valid(record)
    assert list(record) in (MINIMAL_KEYS, RECORD_KEYS)


def test_a_non_dict_envelope_is_the_minimal_record_with_a_null_hash():
    audit_log, lines = collect()
    audit_log.emit("stdio", ["x"], {"a": 1})
    assert json.loads(lines[0])["request_hash"] is None and list(json.loads(lines[0])) == MINIMAL_KEYS


def test_an_unknown_transport_is_the_minimal_record():
    audit_log, lines = collect()
    audit_log.emit("smtp", VERIFIER.evaluate("check_action", REQUESTS["check_action"]), REQUESTS["check_action"])
    assert list(json.loads(lines[0])) == MINIMAL_KEYS


def test_a_failing_build_gives_the_minimal_record(monkeypatch):
    monkeypatch.setattr(audit, "build_record", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    audit_log, lines = collect()
    audit_log.emit("http", VERIFIER.evaluate("check_action", REQUESTS["check_action"]), REQUESTS["check_action"])
    assert_minimal(lines[0], None, [])


def test_the_default_writer_is_the_log_module_writer_and_drops_a_line_break(capsys):
    from ksre_verifier import logging_setup

    logging_setup.write_audit_line("one")
    logging_setup.write_audit_line("two\nthree")
    logging_setup.write_audit_line("a\rb")
    logging_setup.write_audit_line(5)  # type: ignore[arg-type]
    assert capsys.readouterr().err == "one\n"
    assert Audit()._write is logging_setup.write_audit_line
