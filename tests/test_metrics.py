"""The metrics registry (contract section 8.3): closed label sets, bounded series, and no request or caller text."""

from __future__ import annotations

import json
import math
from typing import Any

import pytest
from ksre import verdicts as ksre_verdicts

from fixture_support import base_args
from ksre_verifier import envelope as env
from ksre_verifier import metrics as m
from ksre_verifier.core import Verifier
from ksre_verifier.envelope import transport_failure_envelope
from ksre_verifier.logging_setup import CATEGORY_NAMES
from ksre_verifier.metrics import Metrics
from ops_support import MARKER, InProcessServer, parse_exposition

JSON = {"Content-Type": "application/json"}
LONG = "x" * 4000
HOSTILE_TEXT = [MARKER, f'"{MARKER}"', f"a\n{MARKER}\nb", "\\", LONG, "", "ksre:violation-category/" + MARKER, "verifier:rule/" + MARKER, "{}", "\u202e"]
ALLOWED = {
    "tool": m.TOOL_VALUES | {m.OTHER},
    "gate": m.GATE_VALUES | {m.OTHER},
    "verdict": m.VERDICT_VALUES | {m.OTHER},
    "code": m.VIOLATION_CODES | m.REJECTION_CODES | {m.OTHER},
    "failure_mode": m.FAILURE_MODES | {m.OTHER},
    "le": set(m.BUCKET_LABELS),
    "version": {"0.1.1"},
    "ontology_version": {"0.3.0"},
}


def hostile_envelope(text: str, violations: int = 3) -> dict[str, Any]:
    """An ``evaluate_risk`` envelope whose passed-through result members are caller text."""
    violation = {"category": text, "rule": text, "message": text, "subject": text}
    return {
        "tool": env.TOOL_EVALUATE_RISK,
        "result": {"verdict": text, "gate_context": text, "failure_mode": text, "violations": [dict(violation) for _ in range(violations)]},
        "details": {"judge": {"status": text}},
    }


def check_exposition(text: str) -> list[tuple[str, dict[str, str], float]]:
    types, samples = parse_exposition(text)
    for name, labels, _ in samples:
        for label, value in labels.items():
            assert value in ALLOWED[label], (name, label, value)
    return samples


def series_bound() -> int:
    tools, gates, verdicts = len(m.TOOL_VALUES) + 1, len(m.GATE_VALUES) + 1, len(m.VERDICT_VALUES) + 1
    codes, modes, rejections = len(m.VIOLATION_CODES) + 1, len(m.FAILURE_MODES) + 1, len(m.REJECTION_CODES) + 1
    histogram = tools * (len(m.BUCKET_LABELS) + 2)
    return 1 + tools * gates * verdicts + tools * gates * codes + tools * modes + rejections + histogram


# ----------------------------------------------------------------------------- the vocabularies

def test_the_violation_code_vocabulary_is_the_pinned_category_names():
    categories = {c for c in ksre_verdicts.known_violation_codes() if c.startswith(ksre_verdicts.CATEGORY_PREFIX)}
    assert categories and m.VIOLATION_CODES == {c.rsplit("/", 1)[1] for c in categories} == set(CATEGORY_NAMES)
    assert all(c == ksre_verdicts.CATEGORY_PREFIX + c.rsplit("/", 1)[1] for c in categories)
    assert len(m.VIOLATION_CODES) == len(categories)  # finite, and one name per category


def test_the_other_vocabularies():
    assert m.TOOL_VALUES == set(env.TOOLS) | {"unknown"} and len(env.TOOLS) == 8
    assert m.GATE_VALUES == {"tool-execution", "proposal"} and m.VERDICT_VALUES == set(env.VERDICTS)
    assert m.REJECTION_CODES == {"malformed-payload", "payload-too-large", "unknown-tool"}
    assert {"timeout", "malformed-reply", "unknown-schema-or-version"} <= m.FAILURE_MODES
    assert m.BUCKET_LABELS == ("0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "10", "+Inf")


# ----------------------------------------------------------------------------- the registry, driven directly

def test_a_fresh_registry_has_only_build_info():
    types, samples = parse_exposition(Metrics().render())
    assert len(types) == 6 and [(n, l, v) for n, l, v in samples] == [("ksre_verifier_build_info", {"version": "0.1.1", "ontology_version": "0.3.0"}, 1.0)]


def test_build_info_values_pass_a_strict_check_or_become_unknown():
    for bad in (MARKER + " x", "a\"b", "a\nb", "", "x" * 65, 5, "-1"):
        assert 'version="unknown",ontology_version="unknown"' in Metrics(version=bad, ontology_version=bad).render()  # type: ignore[arg-type]
    assert 'version="1.2.3+rc-1",ontology_version="0.3.0"' in Metrics(version="1.2.3+rc-1").render()


@pytest.mark.parametrize("text", HOSTILE_TEXT)
def test_hostile_pass_through_results_become_other(text):
    registry = Metrics()
    registry.record_verification(hostile_envelope(text), 0.01)
    rendered = registry.render()
    samples = check_exposition(rendered)
    assert MARKER not in rendered and LONG not in rendered and "\u202e" not in rendered
    assert {"tool": "evaluate_risk", "gate": "other", "verdict": "other"} in [labels for name, labels, _ in samples if name == "ksre_verifier_verifications_total"]
    assert [value for name, labels, value in samples if name == "ksre_verifier_violations_total" and labels["code"] == "other"] == [3.0]
    assert [value for name, labels, value in samples if name == "ksre_verifier_failures_total" and labels["failure_mode"] == "other"] == [1.0]


def test_a_category_must_be_the_full_pinned_id_to_count_as_a_code():
    registry = Metrics()
    envelope = hostile_envelope("x", violations=0)
    envelope["result"]["violations"] = [
        {"category": "ksre:violation-category/missing-precondition"},
        {"category": "other-prefix/missing-precondition"},
        {"category": "missing-precondition"},
        {"category": ["ksre:violation-category/missing-precondition"]},
        {"category": {"a": 1}},
        "not a dict",
        None,
    ]
    registry.record_verification(envelope, 0.0)
    samples = check_exposition(registry.render())
    codes = {labels["code"]: value for name, labels, value in samples if name == "ksre_verifier_violations_total"}
    assert codes == {"missing-precondition": 1.0, "other": 6.0}


@pytest.mark.parametrize("value", [
    None, 0, 1.5, True, "text", b"bytes", [], [1], {}, {"result": None}, {"result": []}, {"result": "x"}, {"tool": []}, {"tool": {}},
    {"tool": "check_action", "result": {"violations": {"a": 1}}}, {"tool": "check_action", "result": {"violations": [[]], "verdict": []}},
    {"tool": "check_action", "result": {"failure_mode": []}}, {"tool": "check_action", "result": {"failure_mode": {}, "gate_context": {}}},
    {"tool": "check_action", "result": {"violations": [{"category": object()}]}},
])
def test_recording_never_raises_for_malformed_envelopes(value):
    registry = Metrics()
    registry.record_verification(value, 0.1)
    registry.record_transport_rejection(value)
    check_exposition(registry.render())


@pytest.mark.parametrize("seconds", [math.nan, math.inf, -math.inf, -1.0, 0, 1e300, "x", None, [1]])
def test_recording_never_raises_for_odd_durations(seconds):
    registry = Metrics()
    registry.record_verification(transport_failure_envelope("unknown-tool"), seconds)  # type: ignore[arg-type]
    check_exposition(registry.render())


def test_deeply_wrong_envelopes_do_not_raise():
    deep: Any = "x"
    for _ in range(5000):
        deep = [deep]
    registry = Metrics()
    registry.record_verification({"tool": deep, "result": {"violations": deep, "verdict": deep}}, 0.0)
    registry.record_transport_rejection({"result": {"violations": deep}})
    check_exposition(registry.render())


def test_a_transport_rejection_code_comes_from_the_rule_and_is_closed():
    registry = Metrics()
    for code in ("malformed-payload", "payload-too-large", "unknown-tool"):
        registry.record_transport_rejection(transport_failure_envelope(code))
    registry.record_transport_rejection(env.internal_error_envelope("check_action", "tool-execution"))
    registry.record_transport_rejection(hostile_envelope(MARKER))
    samples = check_exposition(registry.render())
    assert {labels["code"]: value for name, labels, value in samples if name == "ksre_verifier_transport_rejections_total"} == {
        "malformed-payload": 1.0, "payload-too-large": 1.0, "unknown-tool": 1.0, "other": 2.0}


def test_a_failure_mode_of_a_real_fail_closed_envelope_is_counted_by_name():
    registry = Metrics()
    registry.record_verification(env.internal_error_envelope("check_action", "tool-execution", "evaluation-timeout"), 0.2)
    registry.record_verification(env.internal_error_envelope("lookup_kb", "proposal"), 0.2)
    samples = check_exposition(registry.render())
    assert {(labels["tool"], labels["failure_mode"]): value for name, labels, value in samples if name == "ksre_verifier_failures_total"} == {
        ("check_action", "timeout"): 1.0, ("lookup_kb", "malformed-reply"): 1.0}


def test_the_histogram_buckets_are_cumulative_with_sum_and_count():
    registry = Metrics()
    envelope = transport_failure_envelope("unknown-tool")
    for seconds in (0.001, 0.005, 0.006, 0.3, 11.0, 11.0):
        registry.record_verification(envelope, seconds)
    samples = check_exposition(registry.render())
    buckets = {labels["le"]: value for name, labels, value in samples if name == "ksre_verifier_request_duration_seconds_bucket"}
    assert buckets == {"0.005": 2, "0.01": 3, "0.025": 3, "0.05": 3, "0.1": 3, "0.25": 3, "0.5": 4, "1": 4, "2.5": 4, "5": 4, "10": 4, "+Inf": 6}
    assert [v for n, _, v in samples if n == "ksre_verifier_request_duration_seconds_count"] == [6]
    assert math.isclose([v for n, _, v in samples if n == "ksre_verifier_request_duration_seconds_sum"][0], 22.312)


def test_series_are_sorted_and_the_family_order_is_fixed():
    registry = Metrics()
    for tool in ("lookup_kb", "check_action", "evaluate_risk", "unknown"):
        registry.record_verification(transport_failure_envelope("unknown-tool") | {"tool": tool}, 0.0)
    rendered = registry.render()
    names = [line.split()[2] for line in rendered.splitlines() if line.startswith("# TYPE")]
    assert names == [m.BUILD_INFO, m.VERIFICATIONS, m.VIOLATIONS, m.FAILURES, m.REJECTIONS, m.DURATION]
    tools = [line.split('tool="')[1].split('"')[0] for line in rendered.splitlines() if line.startswith(m.VERIFICATIONS + "{")]
    assert tools == sorted(tools) == ["check_action", "evaluate_risk", "lookup_kb", "unknown"]


def test_the_registry_is_thread_safe():
    import threading

    registry = Metrics()
    envelope = transport_failure_envelope("unknown-tool")

    def work() -> None:
        for _ in range(200):
            registry.record_verification(envelope, 0.001)
            registry.record_transport_rejection(envelope)
            registry.render()

    threads = [threading.Thread(target=work) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    samples = check_exposition(registry.render())
    assert [v for n, _, v in samples if n == "ksre_verifier_verifications_total"] == [1600.0]
    assert [v for n, _, v in samples if n == "ksre_verifier_transport_rejections_total"] == [1600.0]


# ----------------------------------------------------------------------------- over HTTP, a hostile mixture

class HostileVerifier(Verifier):
    """A real verifier, except that ``evaluate_risk`` with ``hostile`` in the arguments answers a pass-through envelope."""

    def evaluate(self, tool_name: str, arguments: object) -> dict[str, Any]:
        if tool_name == env.TOOL_EVALUATE_RISK and isinstance(arguments, dict) and "hostile" in arguments:
            return hostile_envelope(str(arguments["hostile"]))
        return super().evaluate(tool_name, arguments)


def routes() -> list[str]:
    return ["/v1/" + tool.replace("_", "-") for tool in env.TOOLS]


def test_a_hostile_mixture_keeps_every_label_in_its_closed_set():
    secret = "AKIA" + "ABCDEFGHIJKLMNOP"  # an access-key shaped value: the secret scan answers block
    deep: Any = {"a": 1}
    for _ in range(80):
        deep = {"a": deep}
    bodies = [
        json.dumps(base_args()).encode(),
        b'{"api_version":"1","symptom":"ksre:symptom/urp-spike"}',
        json.dumps({"api_version": "1", "config": {"password": secret}}).encode(),
        json.dumps({"api_version": "1", "query": MARKER, "component": MARKER}).encode(),
        json.dumps({"api_version": "1", "deterministic_result": {"verdict": MARKER}}).encode(),
        json.dumps(deep).encode(),  # over-deep
        b'{"a": NaN}',
        b"{" + b'"k":"' + b"y" * 300000 + b'"}',  # too large
        b"{not json", b"[]", b"",
    ]
    with InProcessServer(HostileVerifier()) as srv:
        for route in routes():
            for body in bodies:
                srv.request("POST", route, body, JSON)
        for text in HOSTILE_TEXT:
            srv.request("POST", "/v1/evaluate-risk", json.dumps({"api_version": "1", "hostile": text}).encode(), JSON)
        for path in (f"/{MARKER}", f"/v1/{MARKER}", "/v1/check-action/"):
            srv.request("POST", path, b"{}", JSON)
            srv.request("GET", path)
        srv.request("POST", "/v1/check-action", b"{}", {"Content-Type": MARKER})
        srv.request("POST", "/v1/check-action", b"{}", {"Content-Type": "application/json", "Content-Length": "x9"})
        srv.request("GET", "/v1/check-action", host=f"{MARKER}:1")
        status, headers, raw = srv.request("GET", "/metrics")
    assert status == 200
    text = raw.decode()
    samples = check_exposition(text)
    assert MARKER not in text and LONG not in text and secret not in text
    names = {name for name, _, _ in samples}
    assert names == {
        "ksre_verifier_build_info", "ksre_verifier_verifications_total", "ksre_verifier_violations_total", "ksre_verifier_failures_total",
        "ksre_verifier_transport_rejections_total", "ksre_verifier_request_duration_seconds_bucket", "ksre_verifier_request_duration_seconds_sum",
        "ksre_verifier_request_duration_seconds_count",
    }
    observed_tools = {labels["tool"] for _, labels, _ in samples if "tool" in labels}
    assert observed_tools == m.TOOL_VALUES  # all eight tools and the unknown route were exercised
    assert len(samples) <= series_bound()
    # every histogram count equals that tool's verification count
    for tool in observed_tools:
        verifications = sum(v for n, labels, v in samples if n == "ksre_verifier_verifications_total" and labels["tool"] == tool)
        counted = [v for n, labels, v in samples if n == "ksre_verifier_request_duration_seconds_count" and labels["tool"] == tool]
        assert counted == [verifications]
    # the limit rejections of a decoded body are verifications, the undecodable ones are transport rejections
    rejections = {labels["code"]: v for n, labels, v in samples if n == "ksre_verifier_transport_rejections_total"}
    assert rejections.get("malformed-payload", 0) > 0 and set(rejections) <= m.REJECTION_CODES | {"other"}
    assert any(n == "ksre_verifier_verifications_total" and labels["gate"] == "other" for n, labels, _ in samples)


def test_a_decoded_body_limit_rejection_is_a_verification_and_not_a_transport_rejection():
    deep: Any = {"a": 1}
    for _ in range(80):
        deep = {"a": deep}
    with InProcessServer() as srv:
        assert srv.request("POST", "/v1/check-action", json.dumps(deep).encode(), JSON)[0] == 400
        assert srv.request("POST", "/v1/check-action", b'{"a": NaN}', JSON)[0] == 400
        samples = check_exposition(srv.request("GET", "/metrics")[2].decode())
    assert [v for n, labels, v in samples if n == "ksre_verifier_verifications_total" and labels == {"tool": "check_action", "gate": "tool-execution", "verdict": "block"}] == [2.0]
    assert not [s for s in samples if s[0] == "ksre_verifier_transport_rejections_total"]


def test_each_server_has_its_own_registry():
    with InProcessServer() as one, InProcessServer() as two:
        one.request("POST", "/v1/check-action", b"{}", JSON)
        assert [s for s in parse_exposition(two.request("GET", "/metrics")[2].decode())[1] if s[0] == "ksre_verifier_verifications_total"] == []
        assert [s for s in parse_exposition(one.request("GET", "/metrics")[2].decode())[1] if s[0] == "ksre_verifier_verifications_total"] != []
