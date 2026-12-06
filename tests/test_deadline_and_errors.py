"""Deadline, catch-all, envelope self-validation and decoding limits."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timedelta, timezone

import pytest

from fixture_support import MARKERS, assert_envelope_sane, base_args, categories, rule_names
from ksre_verifier import core
from ksre_verifier.core import Verifier, canonical_json, transport_failure_envelope
from ksre_verifier.decode import MAX_BYTES, MAX_DEPTH, check_limits
from support_verifier import action_result, args_for, resolved_ok, verifier_with, with_gate

DEADLINE = 0.05


def codes(env):
    """Rule names of the violations (``verifier:rule/`` prefix removed)."""
    return rule_names(env)


class Gate:
    """A callable that blocks until released; keeps deadline tests fast and deterministic."""

    def __init__(self, result):
        self.release = threading.Event()
        self.entered = threading.Event()
        self.result = result

    def __call__(self, *args, **kwargs):
        self.entered.set()
        self.release.wait(10)
        return self.result


@pytest.fixture
def gate_release():
    gates = []
    yield gates.append
    for g in gates:
        g.release.set()


@pytest.mark.parametrize("which", ["resolver", "evaluator"])
@pytest.mark.parametrize("gate,verdict,quarantine", [("tool-execution", "block", False), ("proposal", "repair", True)])
def test_deadline_on_both_stages_and_gates(which, gate, verdict, quarantine, gate_release):
    slow = Gate(resolved_ok() if which == "resolver" else action_result("ready_for_execution"))
    gate_release(slow)
    verifier = verifier_with(resolve=slow if which == "resolver" else None,
                             evaluate=slow if which == "evaluator" else None, deadline_seconds=DEADLINE)
    env = verifier.evaluate("check_action", with_gate(args_for("KSV1-CA-001"), gate))
    assert slow.entered.is_set()
    assert codes(env) == ["evaluation-timeout"] and categories(env) == ["verifier-failure"]
    result = env["result"]
    assert (result["verdict"], result["quarantined"], result["claim_status"]) == (verdict, quarantine, "unverified")
    assert result["failure_mode"] == "timeout" and result["gate_context"] == gate
    assert_envelope_sane(env, "check_action")
    snapshot = canonical_json(env)
    slow.release.set()  # the abandoned worker finishes; it must not be able to change anything
    for thread in threading.enumerate():
        if thread.name == "verifier-eval":
            thread.join(2)
    assert canonical_json(env) == snapshot


def test_deadline_for_plan_diagnostics(gate_release):
    slow = Gate(None)
    gate_release(slow)
    env = verifier_with(plan=slow, deadline_seconds=DEADLINE).evaluate(
        "plan_diagnostics", {"api_version": "1", "symptom": "ksre:symptom/urp-spike"})
    result = env["result"]
    assert codes(env) == ["evaluation-timeout"] and result["verdict"] == "repair" and result["quarantined"] is True
    assert result["failure_mode"] == "timeout" and result["gate_context"] == "proposal"


def test_a_fast_call_is_not_a_timeout():
    env = Verifier(deadline_seconds=5).evaluate("check_action", args_for("KSV1-CA-001"))
    assert env["result"]["verdict"] == "pass"


class Boom(Exception):
    pass


class HardBoom(BaseException):
    pass


@pytest.mark.parametrize("exc_type", [Boom, KeyError, ValueError, OverflowError, AttributeError, RecursionError, HardBoom])
@pytest.mark.parametrize("which", ["resolver", "evaluator", "planner"])
@pytest.mark.parametrize("gate,verdict,quarantine", [("tool-execution", "block", False), ("proposal", "repair", True)])
def test_exceptions_become_evaluation_error_without_exception_text(exc_type, which, gate, verdict, quarantine):
    def raiser(*args, **kwargs):
        raise exc_type(MARKERS[0] + " " + MARKERS[1])

    if which == "planner":
        env = verifier_with(plan=raiser).evaluate("plan_diagnostics", {"api_version": "1", "symptom": "ksre:symptom/urp-spike"})
        verdict, quarantine = "repair", True
    else:
        verifier = verifier_with(resolve=raiser if which == "resolver" else None, evaluate=raiser if which == "evaluator" else None)
        env = verifier.evaluate("check_action", with_gate(args_for("KSV1-CA-001"), gate))
    assert codes(env) == ["evaluation-error"] and categories(env) == ["verifier-failure"]
    assert (env["result"]["verdict"], env["result"]["quarantined"]) == (verdict, quarantine)
    assert env["result"]["failure_mode"] == "malformed-reply"
    assert_envelope_sane(env)
    assert MARKERS[0] not in canonical_json(env) and "Boom" not in canonical_json(env)


def test_a_clock_without_a_timezone_is_an_evaluation_error():
    env = Verifier(clock=lambda: datetime(2026, 1, 1)).evaluate("check_action", args_for("KSV1-CA-001"))
    assert codes(env) == ["evaluation-error"]


def test_the_injected_clock_controls_freshness():
    args = base_args()
    observed = datetime.now(timezone.utc)
    late = Verifier(clock=lambda: observed + timedelta(days=1))
    assert codes(late.evaluate("check_action", args)) == ["stale-evidence"]
    assert Verifier(clock=lambda: observed).evaluate("check_action", args)["result"]["verdict"] == "pass"


def test_envelope_self_validation_failure_is_an_evaluation_error(monkeypatch):
    verifier = Verifier()
    monkeypatch.setattr(core, "validate_envelope", lambda envelope: False)
    for gate, verdict in (("tool-execution", "block"), ("proposal", "repair")):
        env = verifier.evaluate("check_action", with_gate(args_for("KSV1-CA-001"), gate))
        assert codes(env) == ["evaluation-error"] and env["result"]["verdict"] == verdict
    monkeypatch.undo()
    assert verifier.evaluate("check_action", args_for("KSV1-CA-001"))["result"]["verdict"] == "pass"


def test_validate_envelope_rejects_tampered_envelopes():
    from ksre_verifier.envelope import validate_envelope

    good = Verifier().evaluate("check_action", args_for("KSV1-CA-001"))
    assert validate_envelope(good)
    unknown_code = "ksre:violation-category/nope"
    for mutate in (
        lambda e: e.update(grants_write_authority=True),
        lambda e: e["result"].update(verdict="unverified"),
        lambda e: e["result"].update(verdict="block"),  # differs from deterministic_verdict
        lambda e: e["result"].update(deterministic_verdict="block", verdict="block"),  # a block names no violation
        lambda e: e.update(extra="x"),
        lambda e: e["result"].update(extra="x"),
        lambda e: e["result"].update(claim_status="unverified"),  # a pass is never unverified
        lambda e: e["result"].update(quarantined=True),
        lambda e: e["result"].update(bundle_digest="sha256:" + "0" * 64),
        lambda e: e["result"].pop("bundle_digest"),
        lambda e: e["result"].update(contract_version="0.2.0"),
        lambda e: e["result"].update(gate_context="banana"),
        lambda e: e["result"].update(judge={"action": "annotate"}),
        lambda e: e["result"].update(claims=[]),
        lambda e: e["result"].update(failure_mode="timeout"),
        lambda e: e["result"].update(deterministic_verdict="block", verdict="block",
                                     violations=[{"code": unknown_code, "category": unknown_code}]),
        lambda e: e["ontology"].update(extra=1),
        lambda e: e["details"].pop("ownership"),
        lambda e: e.pop("details"),
        lambda e: e.update(tool="other"),
    ):
        tampered = json.loads(json.dumps(good))
        mutate(tampered)
        assert not validate_envelope(tampered)
    assert not validate_envelope("x") and not validate_envelope(None)


# ---- decoding limits -------------------------------------------------------------------------


def nested(depth):
    value = {}
    node = value
    for _ in range(depth - 1):
        node["a"] = {}
        node = node["a"]
    return value


def test_depth_limit():
    assert check_limits(nested(MAX_DEPTH)) == "ok"
    assert check_limits(nested(MAX_DEPTH + 1)) == "malformed-payload"
    assert check_limits(nested(100000)) == "malformed-payload"  # no recursion error
    deep_list = {"a": []}
    node = deep_list["a"]
    for _ in range(40):
        node.append([])
        node = node[0]
    assert check_limits(deep_list) == "malformed-payload"


def test_non_finite_numbers_and_foreign_types():
    for value in (float("nan"), float("inf"), float("-inf")):
        assert check_limits({"a": [value]}) == "malformed-payload"
    assert check_limits({"a": 1.5, "b": 10**30, "c": None, "d": True}) == "ok"
    assert check_limits({"a": b"bytes"}) == "malformed-payload"
    assert check_limits({1: "x"}) == "malformed-payload"
    assert check_limits({"a": (1, 2)}) == "malformed-payload"


def test_size_limit_is_measured_on_compact_utf8_json():
    overhead = len(json.dumps({"a": ""}, separators=(",", ":")))
    at_limit = {"a": "x" * (MAX_BYTES - overhead)}
    assert check_limits(at_limit) == "ok"
    assert check_limits({"a": "x" * (MAX_BYTES - overhead + 1)}) == "payload-too-large"
    multibyte = {"a": "é" * (MAX_BYTES // 2)}  # two bytes each in UTF-8 plus the overhead
    assert check_limits(multibyte) == "payload-too-large"


@pytest.mark.parametrize("tool", ["check_action", "plan_diagnostics"])
@pytest.mark.parametrize("bad,code", [
    ([], "malformed-payload"), ("x", "malformed-payload"), (None, "malformed-payload"), (7, "malformed-payload"),
    (nested(40), "malformed-payload"), ({"a": float("nan")}, "malformed-payload"),
    ({"a": "x" * (MAX_BYTES + 1)}, "payload-too-large"),
])
def test_stage_2_violations_always_block(tool, bad, code):
    env = Verifier().evaluate(tool, bad)
    result = env["result"]
    assert codes(env) == [code] and categories(env) == ["missing-precondition"] and result["verdict"] == "block"
    assert result["quarantined"] is False and result["claim_status"] == "unverified"
    assert result["gate_context"] == ("proposal" if tool == "plan_diagnostics" else "tool-execution")
    assert_envelope_sane(env, tool)


def test_stage_2_precedes_the_secret_scan():
    env = Verifier().evaluate("check_action", ["password"])
    assert codes(env) == ["malformed-payload"]


def test_unknown_tools_are_blocked_without_echo():
    for name in ("x", "", MARKERS[7], None, 5, ["check_action"]):
        env = Verifier().evaluate(name, base_args())
        assert codes(env) == ["unknown-tool"] and env["tool"] == "unknown" and env["result"]["verdict"] == "block"
        assert env["details"] == {}
        assert_envelope_sane(env)


def test_expected_ontology_version_equal_to_the_pin_is_the_same_as_absent():
    from ksre_verifier.pin import load_pin

    version = load_pin()["version"]
    plain = Verifier().evaluate("check_action", args_for("KSV1-CA-001"))
    args = args_for("KSV1-CA-001")
    args["expected_ontology_version"] = version
    assert Verifier().evaluate("check_action", args) == plain
    pd = {"api_version": "1", "symptom": "ksre:symptom/urp-spike"}
    assert Verifier().evaluate("plan_diagnostics", pd | {"expected_ontology_version": version}) == Verifier().evaluate("plan_diagnostics", pd)


def test_expected_bundle_digest_equal_to_the_pin_is_the_same_as_absent():
    from ksre_verifier.pin import load_pin

    digest = load_pin()["bundle_digest"]
    plain = Verifier().evaluate("check_action", args_for("KSV1-CA-001"))
    args = args_for("KSV1-CA-001")
    args["expected_bundle_digest"] = digest
    assert Verifier().evaluate("check_action", args) == plain
    pd = {"api_version": "1", "symptom": "ksre:symptom/urp-spike"}
    assert Verifier().evaluate("plan_diagnostics", pd | {"expected_bundle_digest": digest}) == Verifier().evaluate("plan_diagnostics", pd)


def test_a_version_mismatch_wins_over_a_digest_mismatch():
    args = args_for("KSV1-CA-001") | {"expected_ontology_version": "9.9.9", "expected_bundle_digest": "sha256:" + "0" * 64}
    assert codes(Verifier().evaluate("check_action", args)) == ["ontology-version-mismatch"]


# ---- transport helpers -----------------------------------------------------------------------


@pytest.mark.parametrize("code", ["malformed-payload", "payload-too-large", "unknown-tool"])
@pytest.mark.parametrize("tool", [None, "check_action", "plan_diagnostics"])
def test_transport_failure_envelopes(code, tool):
    env = transport_failure_envelope(code, tool)
    assert_envelope_sane(env)
    assert env["result"]["verdict"] == "block" and env["result"]["quarantined"] is False and codes(env) == [code]
    assert env["tool"] == ("unknown" if code == "unknown-tool" else (tool or "check_action"))


def test_transport_failure_envelope_rejects_other_codes():
    with pytest.raises(ValueError):
        transport_failure_envelope("secret-exposure")
    with pytest.raises(ValueError):
        transport_failure_envelope("malformed-payload", "nope")


def test_canonical_json():
    assert canonical_json({"b": 1, "a": [1, {"d": "é", "c": None}]}) == '{"a":[1,{"c":null,"d":"é"}],"b":1}'


def test_routes():
    assert core.http_route_for("check_action") == "/v1/check-action"
    assert core.http_route_for("plan_diagnostics") == "/v1/plan-diagnostics"
    assert core.http_route_for("check_config") == "/v1/check-config"
    assert core.http_route_for("check_manifest") == "/v1/check-manifest"
    assert core.http_route_for("check_command") == "/v1/check-command"
    assert core.tool_for_route("/v1/check-action") == "check_action"
    assert core.tool_for_route("/v1/plan-diagnostics") == "plan_diagnostics"
    assert core.tool_for_route("/v1/check-config") == "check_config"
    for route in ("/v1/check_action", "/v1/", "", "/v1/check-action/", "/v1/CHECK-ACTION", MARKERS[7]):
        assert core.tool_for_route(route) is None
    assert core.http_route_for("lookup_fact_frames") == "/v1/lookup-fact-frames"
    assert core.http_route_for("lookup_kb") == "/v1/lookup-kb"
    assert core.tool_for_route("/v1/lookup-fact-frames") == "lookup_fact_frames"
    assert core.tool_for_route("/v1/lookup-kb") == "lookup_kb"
    with pytest.raises(KeyError):
        core.http_route_for("lookup_nothing")
