"""``evaluate_risk`` in-process: monotonicity, the policy table, the fail-safe, secrets, the disabled mode and the envelope checks.

The judge is either an injected stub object or the real loopback client talking to ``FakeJudge`` on 127.0.0.1.
"""

from __future__ import annotations

import copy
import json
import random
import socket
import threading
import time
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any

import pytest
from ksre import verdicts

from fixture_support import base_args, expand, fixed_clock, load_suite, marker_forms
from judge_fake import MODEL, FakeJudge, closed_port
from risk_support import (ESCALATE_CATEGORY, ESCALATE_CODE, GATES, KINDS, MALFORMED_REPLIES, MARKER, RUBRIC, TOOL, Kinded, StubJudge, all_strings, answer, checklist,
                          completion, content, det_result, pin, request, sane)
from ksre_verifier import envelope as env
from ksre_verifier import forbidden, results, risk_judge, secret_scan
from ksre_verifier.core import Verifier, canonical_json
from ksre_verifier.decode import MAX_BYTES
from ksre_verifier.http_loopback import make_server
from ksre_verifier.judge_loopback import JudgeClient

DET_VERDICTS = ("pass", "block", "repair", "escalate")
NOT_PASS = ("block", "repair", "escalate")
MOMENT = datetime(2026, 3, 1, 12, 0, 0, tzinfo=timezone.utc)
REQUIRED = {"tool-execution": "block", "proposal": "repair"}  # the missing-precondition verdict by gate


def run(verifier: Verifier, args: Any) -> dict[str, Any]:
    return verifier.evaluate(TOOL, args)


def rules(envelope: dict[str, Any]) -> list[str]:
    return [v.get("rule") for v in envelope["result"]["violations"]]


# ------------------------------------------------------------------------------------------------ fixtures


@pytest.fixture(scope="module")
def stub_verifier():
    stub = StubJudge()
    return SimpleNamespace(verifier=Verifier(judge=stub), stub=stub)


@pytest.fixture
def stubbed(stub_verifier):
    stub = stub_verifier.stub
    stub.calls.clear()
    stub.response, stub.raises, stub.delay = answer("pass"), None, 0.0
    return stub_verifier


@pytest.fixture(scope="module")
def fake():
    with FakeJudge() as judge:
        yield judge
        # Every request any test of this module sent to the judge: the documented structure only, no marker, no credential.
        for item in judge.requests:
            assert item["method"] == "POST" and item["path"] == "/v1/chat/completions"
            assert {name.lower() for name, _ in item["headers"]} == {"host", "content-type", "accept", "content-length", "connection", "user-agent"}
            body = item["body"].decode("utf-8")
            assert not any(form in body for form in marker_forms())
            assert set(item["json"]) == {"model", "temperature", "max_tokens", "stream", "messages"}
            assert [m["role"] for m in item["json"]["messages"]] == ["system", "user"]
            assert set(json.loads(item["json"]["messages"][1]["content"])) == {"gate_context", "proposal", "context"}
            assert "deterministic_result" not in body and "bundle_digest" not in body and "authorization" not in body.lower()


class Live:
    """A verifier whose judge is the real client; ``sent`` are the requests the fake got during this test."""

    def __init__(self, verifier: Verifier, fake: FakeJudge) -> None:
        self.verifier, self.fake, self.start = verifier, fake, fake.request_count

    @property
    def sent(self) -> list[dict[str, Any]]:
        return self.fake.requests[self.start:]

    def check_wire(self, args: dict[str, Any], count: int | None = None, last: bool = False) -> None:
        """Every recorded request (or only the last one) is exactly the documented request of ``args`` and carries nothing else."""
        sent = self.sent
        assert count is None or len(sent) == count
        sent = sent[-1:] if last else sent
        det = args["deterministic_result"]
        for item in sent:
            assert item["method"] == "POST" and item["path"] == "/v1/chat/completions"
            names = {name.lower() for name, _ in item["headers"]}
            assert names == {"host", "content-type", "accept", "content-length", "connection", "user-agent"}  # no Authorization, no Cookie
            assert item["json"] == risk_judge.build_request(MODEL, args)
            body = item["body"].decode("utf-8")
            assert not any(form in body for form in marker_forms())
            for secret in (det["bundle_digest"], *(v.get(k) for v in det["violations"] for k in ("message", "rule", "subject", "code"))):
                assert not secret or secret not in body
            assert "deterministic_result" not in body and "bundle_digest" not in body


@pytest.fixture(scope="module")
def slow_verifier(fake):
    return Verifier(judge=JudgeClient(fake.url, MODEL, 2000))


@pytest.fixture(scope="module")
def fast_verifier(fake):
    return Verifier(judge=JudgeClient(fake.url, MODEL, 250))


@pytest.fixture
def live(fake, slow_verifier):
    fake.reply(content("pass"))
    return Live(slow_verifier, fake)


@pytest.fixture
def live_fast(fake, fast_verifier):
    fake.reply(content("pass"))
    return Live(fast_verifier, fake)


@pytest.fixture(scope="module")
def plain_verifier():
    return Verifier()


# ------------------------------------------------------------------------- 1. monotonicity (stub and real)

BEHAVIOURS: dict[str, Any] = {
    "pass": answer("pass"), "warn": answer("warn"), "escalate": answer("escalate"),
    "says-block": MALFORMED_REPLIES["verdict-block"], "says-repair": MALFORMED_REPLIES["verdict-repair"],
    "says-unverified": MALFORMED_REPLIES["verdict-unverified"], "says-PASS": MALFORMED_REPLIES["verdict-upper"],
    **MALFORMED_REPLIES,
}


@pytest.mark.parametrize("verdict", NOT_PASS)
@pytest.mark.parametrize("gate", GATES)
def test_a_deterministic_block_repair_or_escalate_is_returned_unchanged_and_the_stub_is_never_asked(stubbed, verdict, gate):
    det = det_result(verdict, gate)
    for kind in KINDS:
        for name, reply in BEHAVIOURS.items():
            stubbed.stub.response = reply
            args = request(det, gate, kind)
            envelope = run(stubbed.verifier, args)
            result = sane(envelope, verdict)
            assert result == det, name
            assert "judge" not in result
            assert envelope["details"]["judge"] == {
                "enabled": True, "status": "not-reviewed", "called": False, "impact": risk_judge.impact_of(gate, args["proposal"]),
                "verdict": None, "failure": None, "fail_safe": None, "requires_human_confirmation": verdict == "escalate", "advisory": None,
            }
        for exception in (Kinded("timeout"), Kinded("unreachable"), RuntimeError("x")):
            stubbed.stub.raises = exception
            assert sane(run(stubbed.verifier, request(det, gate, kind)), verdict) == det
    assert stubbed.stub.calls == []


@pytest.mark.parametrize("verdict", NOT_PASS)
@pytest.mark.parametrize("gate", GATES)
@pytest.mark.parametrize("behaviour", ["pass", "warn", "escalate", "block", "repair", "unverified", "PASS", "prose", "garbage", "hang", "close"])
def test_a_deterministic_block_repair_or_escalate_is_never_sent_to_the_real_client(live, verdict, gate, behaviour):
    det = det_result(verdict, gate)
    {"pass": lambda: live.fake.reply(content("pass")), "warn": lambda: live.fake.reply(content("warn")),
     "escalate": lambda: live.fake.reply(content("escalate")), "block": lambda: live.fake.reply(content("block")),
     "repair": lambda: live.fake.reply(content("repair")), "unverified": lambda: live.fake.reply(content("unverified")),
     "PASS": lambda: live.fake.reply(content("PASS")), "prose": lambda: live.fake.reply("fine"), "garbage": live.fake.garbage,
     "hang": live.fake.hang, "close": live.fake.close_early}[behaviour]()
    result = sane(run(live.verifier, request(det, gate, "mutation")), verdict)
    assert result == det and live.fake.requests[live.start:] == []


def test_a_deterministic_non_pass_is_returned_unchanged_when_the_judge_port_is_closed():
    verifier = Verifier(judge=JudgeClient(f"http://127.0.0.1:{closed_port()}/v1", MODEL, 250))
    for verdict in NOT_PASS:
        assert sane(run(verifier, request(det_result(verdict, "proposal"), "proposal")), verdict) == det_result(verdict, "proposal")


# ------------------------------------------------------------------------------------ 3. the policy table

OUTCOMES = {
    "pass": ("reply", answer("pass")),
    "warn": ("reply", answer("warn")),
    "escalate": ("reply", answer("escalate")),
    "timeout": ("raise", Kinded("timeout")),
    "unreachable": ("raise", Kinded("unreachable")),
    "malformed": ("reply", MALFORMED_REPLIES["prose"]),
    "kindless-error": ("raise", RuntimeError("anything")),
    "wrong-kind-error": ("raise", Kinded("bogus")),
}
FAILURE_OF = {"timeout": "timeout", "unreachable": "unreachable", "malformed": "malformed-reply", "kindless-error": "malformed-reply",
              "wrong-kind-error": "malformed-reply"}


def expectation(det_verdict: str, outcome: str, gate: str, kind: str) -> dict[str, Any]:
    """The expected ``verdict``, ``judge`` member, and ``details.judge``, computed from the ontology helpers and the contract table."""
    impact = "read-only-advice" if gate == "proposal" and kind == "read-only-advice" else "high-impact"
    base = {"enabled": True, "impact": impact, "failure": None, "fail_safe": None, "advisory": None, "verdict": None}
    if det_verdict != "pass":
        return {"verdict": det_verdict, "judge": None, "called": False,
                "details": {**base, "status": "not-reviewed", "called": False, "requires_human_confirmation": det_verdict == "escalate"}}
    advisory = {"rationale": "No concern found in the proposal.", "checklist": checklist(("missing-caveats",))}
    if outcome == "pass":
        action, note, status, extra = None, None, "pass", {"verdict": "pass"}
    elif outcome == "warn":
        action, note, status, extra = "annotate", "advisory", "warn", {"verdict": "warn", "advisory": advisory}
    elif outcome == "escalate":
        action, note, status, extra = "escalate", "judge-escalation", "escalate", {"verdict": "escalate", "advisory": advisory}
    elif impact == "high-impact":
        action, note, status, extra = "escalate", "judge-unavailable", "failed", {"failure": FAILURE_OF[outcome], "fail_safe": "escalate"}
    else:
        action, note, status, extra = "annotate", "unverified-judge", "unverified-judge", {"failure": FAILURE_OF[outcome], "fail_safe": "annotate"}
    verdict = verdicts.apply_judge(det_verdict, action)
    mapped = "escalate" if action == "escalate" else "pass"
    assert verdict == verdicts.strictest([det_verdict, mapped])  # the two derivations of the ontology agree
    return {"verdict": verdict, "judge": None if action is None else {"action": action, "note": note}, "called": True,
            "details": {**base, **extra, "status": status, "called": True, "requires_human_confirmation": verdict == "escalate"}}


@pytest.mark.parametrize("det_verdict", DET_VERDICTS)
@pytest.mark.parametrize("outcome", sorted(OUTCOMES))
@pytest.mark.parametrize("gate", GATES)
def test_the_policy_table(stubbed, det_verdict, outcome, gate):
    how, value = OUTCOMES[outcome]
    for kind in KINDS:
        stubbed.stub.calls.clear()
        stubbed.stub.response, stubbed.stub.raises = (value, None) if how == "reply" else (None, value)
        det = det_result(det_verdict, gate)
        args = request(det, gate, kind)
        before = copy.deepcopy(args)
        envelope = run(stubbed.verifier, args)
        want = expectation(det_verdict, outcome, gate, kind)
        result = sane(envelope, det_verdict)
        assert args == before  # the request is never mutated
        assert result["verdict"] == want["verdict"] and result.get("judge") == want["judge"]
        assert {k: v for k, v in result.items() if k not in ("verdict", "judge")} == {k: v for k, v in det.items() if k not in ("verdict", "judge")}
        assert envelope["details"] == {"judge": want["details"]}
        assert len(stubbed.stub.calls) == (1 if want["called"] else 0)
        if want["called"]:
            assert stubbed.stub.calls[0] == risk_judge.build_request(stubbed.stub.model, args)
        if result["verdict"] == "pass":
            assert result["violations"] == [] and result.get("claim_status") != "unverified"
        if want["details"]["impact"] == "high-impact" and outcome in FAILURE_OF and det_verdict == "pass":
            assert result["verdict"] == "escalate"  # a high-impact failure is never a silent pass


def test_the_real_client_reaches_the_same_table_for_every_reply_outcome(live):
    for gate in GATES:
        for kind in KINDS:
            for name, reply_text, outcome in (("pass", content("pass"), "pass"), ("warn", content("warn", concerns=("missing-caveats",)), "warn"),
                                              ("escalate", content("escalate", concerns=("missing-caveats",)), "escalate"),
                                              ("prose", "fine.", "malformed")):
                live.fake.reply(reply_text)
                det = det_result("pass", gate)
                args = request(det, gate, kind)
                before = live.fake.request_count
                envelope = run(live.verifier, args)
                want = expectation("pass", outcome, gate, kind)
                result = sane(envelope, "pass")
                assert result["verdict"] == want["verdict"] and result.get("judge") == want["judge"], (gate, kind, name)
                assert envelope["details"] == {"judge": want["details"]}
                assert live.fake.request_count == before + 1
                live.check_wire(args, last=True)


# ------------------------------------------------------------------------------------------ 4. fail-safe

FAILURE_COMBOS = [("tool-execution", "mutation"), ("proposal", "read-only-advice"), ("proposal", "mutation")]


def assert_fail_safe(envelope: dict[str, Any], gate: str, kind: str, failure: str, det: dict[str, Any]) -> None:
    result = sane(envelope, "pass")
    judge = envelope["details"]["judge"]
    assert judge["called"] is True and judge["failure"] == failure and judge["verdict"] is None and judge["advisory"] is None
    if gate == "proposal" and kind == "read-only-advice":
        assert result["verdict"] == "pass" and result["judge"] == {"action": "annotate", "note": "unverified-judge"}
        assert (judge["status"], judge["impact"], judge["fail_safe"]) == ("unverified-judge", "read-only-advice", "annotate")
        assert judge["requires_human_confirmation"] is False
        assert {k: v for k, v in result.items() if k not in ("judge",)} == det  # the deterministic verdict is kept, not loosened
    else:
        assert result["verdict"] == "escalate" and result["judge"] == {"action": "escalate", "note": "judge-unavailable"}
        assert (judge["status"], judge["impact"], judge["fail_safe"]) == ("failed", "high-impact", "escalate")
        assert judge["requires_human_confirmation"] is True and result["verdict"] != "pass"


@pytest.mark.parametrize("gate,kind", FAILURE_COMBOS)
@pytest.mark.parametrize("how", ["hang", "drip"])
def test_a_judge_that_is_too_slow_times_out_by_the_judge_deadline_not_the_evaluation_deadline(live_fast, gate, kind, how):
    {"hang": live_fast.fake.hang, "drip": lambda: live_fast.fake.drip(0.05, 100)}[how]()
    det = det_result("pass", gate)
    args = request(det, gate, kind)
    started = time.monotonic()
    envelope = run(live_fast.verifier, args)
    assert time.monotonic() - started < 250 / 1000 + 5.0  # the judge budget plus slack; no lower bound
    assert "failure_mode" not in envelope["result"]  # not the generic evaluation-timeout
    assert_fail_safe(envelope, gate, kind, "timeout", det)
    live_fast.check_wire(args, 1)


FAULTS = {
    "close-early": (lambda fake: fake.close_early(), "malformed-reply"),
    "garbage": (lambda fake: fake.garbage(), "malformed-reply"),
    "close-mid-body": (lambda fake: fake.close_mid_body(), "malformed-reply"),
    "status-500": (lambda fake: fake.status(500, body=b"{}"), "malformed-reply"),
    "redirect": (lambda fake: fake.status(302, {"Location": "http://" + "192.0.2.1/"}), "malformed-reply"),
    "not-json": (lambda fake: fake.reply_bytes(b"not json"), "malformed-reply"),
    "oversize": (lambda fake: fake.oversize(100000), "malformed-reply"),
    "wrong-shape": (lambda fake: fake.reply_json({"choices": []}), "malformed-reply"),
    "prose": (lambda fake: fake.reply("The proposal is fine."), "malformed-reply"),
    "fenced": (lambda fake: fake.reply("```json\n" + content() + "\n```"), "malformed-reply"),
}


@pytest.mark.parametrize("gate,kind", [("tool-execution", "mutation"), ("tool-execution", "read-only-advice"), ("proposal", "tool-call"),
                                       ("proposal", "read-only-advice")])
@pytest.mark.parametrize("fault", sorted(FAULTS))
def test_an_unusable_judge_reply_is_the_fail_safe(live, gate, kind, fault):
    setup, failure = FAULTS[fault]
    setup(live.fake)
    det = det_result("pass", gate)
    args = request(det, gate, kind)
    assert_fail_safe(run(live.verifier, args), gate, kind, failure, det)
    live.check_wire(args, 1)


@pytest.mark.parametrize("gate,kind", [("tool-execution", "mutation"), ("proposal", "read-only-advice"), ("proposal", "mutation")])
def test_an_unreachable_judge_is_the_fail_safe(gate, kind):
    verifier = Verifier(judge=JudgeClient(f"http://127.0.0.1:{closed_port()}/v1", MODEL, 250))
    det = det_result("pass", gate)
    assert_fail_safe(run(verifier, request(det, gate, kind)), gate, kind, "unreachable", det)


@pytest.mark.parametrize("name", sorted(MALFORMED_REPLIES))
def test_every_malformed_reply_shape_is_the_fail_safe_and_never_a_pass_for_high_impact(stubbed, name):
    stubbed.stub.response = MALFORMED_REPLIES[name]
    for gate, kind in (("tool-execution", "read-only-advice"), ("proposal", "mutation"), ("proposal", "read-only-advice")):
        det = det_result("pass", gate)
        assert_fail_safe(run(stubbed.verifier, request(det, gate, kind)), gate, kind, "malformed-reply", det)


class Hostile(BaseException):
    pass


@pytest.mark.parametrize("error", [RuntimeError("x"), ValueError("x"), OSError("x"), KeyError("x"), RecursionError("x"), MemoryError(), TypeError("x"),
                                   Kinded("timeout"), Kinded("unreachable"), Kinded("malformed-reply"), Kinded("anything")])
def test_an_injected_judge_that_raises_any_exception_is_the_fail_safe(stubbed, error):
    stubbed.stub.raises = error
    failure = error.kind if isinstance(error, Kinded) and error.kind in ("timeout", "unreachable", "malformed-reply") else "malformed-reply"
    for gate, kind in FAILURE_COMBOS:
        det = det_result("pass", gate)
        assert_fail_safe(run(stubbed.verifier, request(det, gate, kind)), gate, kind, failure, det)


@pytest.mark.parametrize("error", [Hostile("x"), KeyboardInterrupt(), SystemExit(3), GeneratorExit()])
@pytest.mark.parametrize("gate", GATES)
def test_a_judge_that_raises_a_base_exception_fails_closed_through_the_evaluation_error(stubbed, error, gate):
    stubbed.stub.raises = error
    envelope = run(stubbed.verifier, request(det_result("pass", gate), gate, "mutation"))
    result = sane(envelope, "pass")
    assert result["verdict"] == REQUIRED[gate] and result["failure_mode"] == "malformed-reply" and "judge" not in result
    assert rules(envelope) == ["verifier:rule/evaluation-error"]
    assert envelope["details"]["judge"]["status"] == "not-evaluated"


def test_a_hung_injected_judge_is_decided_by_the_evaluation_deadline_of_the_outer_budget(stub_verifier):
    stub = StubJudge(response=answer("pass"), delay=0.6, timeout_ms=100)
    verifier = Verifier(deadline_seconds=0.1, judge=stub)  # outer budget 0.2 s, the stub answers after 0.6 s
    envelope = run(verifier, request(det_result("pass", "tool-execution")))
    result = sane(envelope, "pass")
    assert result["verdict"] == "block" and result["failure_mode"] == "timeout" and rules(envelope) == ["verifier:rule/evaluation-timeout"]
    assert envelope["details"]["judge"]["status"] == "not-evaluated"


# ---------------------------------------------------------------- 5. secrets and shell fragments before egress

SECRETS = [f"password={MARKER}", f"Authorization: Bearer {MARKER}abcdefghij", f"-----BEGIN PRIVATE KEY-----{MARKER}",
           f"https://user:{MARKER}@broker.example.org/path", f"sasl.jaas.config: password = {MARKER}"]
FRAGMENTS = [f"kubectl delete pod x; echo {MARKER}", f"echo {MARKER} | sh", f"$(cat /etc/{MARKER})", f"`id` {MARKER}", f"a > /tmp/{MARKER}",
             f"first\nsecond {MARKER}", f"x && y {MARKER}"]


def set_summary(args, value):
    args["proposal"]["summary"] = value


def set_step(args, value):
    args["proposal"]["steps"][0] = value


def set_note(args, value):
    args["context"]["notes"][0] = value


def set_telemetry_name(args, value):
    args["context"]["telemetry"][0]["name"] = value


def set_telemetry_value(args, value):
    args["context"]["telemetry"][1]["value"] = value


def set_message(args, value):
    args["deterministic_result"]["violations"][0]["message"] = value


def set_subject(args, value):
    args["deterministic_result"]["violations"][0]["subject"] = value


def set_target(args, value):
    args["proposal"]["target"]["name"] = value


VIOLATION_SITES = ("set_message", "set_subject", "key_in_violation")  # a passing result has no violation to edit


def verdicts_for(site) -> tuple[str, ...]:
    return ("block", "escalate") if site.__name__ in VIOLATION_SITES else ("pass", "block")


VALUE_SITES = [set_summary, set_step, set_note, set_telemetry_name, set_telemetry_value, set_message, set_subject, set_target]


def assert_blocked_before_egress(live: Live, args: dict[str, Any], rule_ids: set[str]) -> None:
    envelope = run(live.verifier, args)
    result = sane(envelope)
    assert result["verdict"] == "block" and set(rules(envelope)) <= rule_ids and rules(envelope)
    assert result["violations"][0]["category"] == "ksre:violation-category/forbidden-operation"
    assert envelope["details"]["judge"]["status"] == "not-evaluated" and envelope["details"]["judge"]["called"] is False
    assert MARKER not in canonical_json(envelope) and "kubectl" not in canonical_json(envelope)
    assert live.sent == []


@pytest.mark.parametrize("site", VALUE_SITES, ids=lambda f: f.__name__)
@pytest.mark.parametrize("value", SECRETS)
def test_a_secret_in_any_part_of_the_request_blocks_before_any_request_to_the_judge(live, site, value):
    for verdict in verdicts_for(site):
        for gate in GATES:
            args = request(det_result(verdict, gate), gate)
            site(args, value)
            assert_blocked_before_egress(live, args, {secret_scan.RULE_ID})


@pytest.mark.parametrize("site", VALUE_SITES, ids=lambda f: f.__name__)
@pytest.mark.parametrize("value", FRAGMENTS)
def test_a_shell_fragment_in_any_part_of_the_request_blocks_before_any_request_to_the_judge(live, site, value):
    for verdict in verdicts_for(site):
        for gate in GATES:
            args = request(det_result(verdict, gate), gate)
            site(args, value)
            assert_blocked_before_egress(live, args, {forbidden.SHELL_FRAGMENT, secret_scan.RULE_ID})


@pytest.mark.parametrize("gate", GATES)
@pytest.mark.parametrize("evidence", [
    [{"note": "a; b"}], [{"target": {"kind": "Pod"}, "observed_at": "x", "evidence_ref": "r", "ownership_observation": {"owner": "x | y"}}],
    {"x": "$(id)"}, "a && b", [{"y;z": 1}],
])
def test_an_unexpected_evidence_member_is_scanned_in_full_for_shell_fragments(live, gate, evidence):
    args = request(det_result("pass", gate), gate)
    args["evidence"] = evidence
    envelope = run(live.verifier, args)
    result = sane(envelope)
    assert result["verdict"] == "block" and rules(envelope) == ["ksre:forbidden-operation/shell-fragment"]
    assert result["violations"][0]["subject"].startswith("/") and live.sent == []


@pytest.mark.parametrize("site,value,subject", [
    (set_summary, f"password={MARKER}", "/proposal/summary"),
    (set_step, f"password={MARKER}", "/proposal/steps/0"),
    (set_note, "a; b", "/context/notes/0"),
    (set_telemetry_name, "a; b", "/context/telemetry/0/name"),
    (set_message, f"password={MARKER}", "/deterministic_result/violations/0/message"),
    (set_subject, "a; b", "/deterministic_result/violations/0/subject"),
])
def test_the_subject_of_a_blocked_request_is_a_schema_declared_path(plain_verifier, site, value, subject):
    args = request(det_result("block", "tool-execution"))
    site(args, value)
    envelope = run(plain_verifier, args)
    assert envelope["result"]["violations"][0]["subject"] == subject and MARKER not in canonical_json(envelope)


def test_a_key_is_never_part_of_a_subject(plain_verifier):
    args = request(det_result("block", "tool-execution"))
    args["deterministic_result"]["violations"][0]["api_token_x"] = "v"
    args["deterministic_result"]["violations"][0][f"k;{MARKER}"] = "v"
    envelope = run(plain_verifier, args)
    assert envelope["result"]["violations"][0]["subject"].startswith("/deterministic_result/violations/0/*")
    assert MARKER not in canonical_json(envelope)


def key_in_proposal(args, key, value):
    args["proposal"][key] = value


def key_in_context(args, key, value):
    args["context"][key] = value


def key_in_telemetry(args, key, value):
    args["context"]["telemetry"][0][key] = value


def key_in_target(args, key, value):
    args["proposal"]["target"][key] = value


def key_in_result(args, key, value):
    args["deterministic_result"][key] = value


def key_in_violation(args, key, value):
    args["deterministic_result"]["violations"][0][key] = value


KEY_SITES = [key_in_proposal, key_in_context, key_in_telemetry, key_in_target, key_in_result, key_in_violation]


@pytest.mark.parametrize("site", KEY_SITES, ids=lambda f: f.__name__)
@pytest.mark.parametrize("key,value", [("api_token", "x"), ("password", "y"), ("a;b", "v"), ("x | y", "v"), ("k$(id)", "v"), ("line\nbreak", "v")])
def test_a_secret_or_shell_fragment_in_a_key_blocks_before_any_request_to_the_judge(live, site, key, value):
    for gate in GATES:
        args = request(det_result("block" if site.__name__ in VIOLATION_SITES else "pass", gate), gate)
        site(args, key, value)
        assert_blocked_before_egress(live, args, {forbidden.SHELL_FRAGMENT, secret_scan.RULE_ID})


def test_a_request_that_reaches_the_judge_carries_no_secret_marker_and_no_credential(live):
    args = request(det_result("pass", "tool-execution"))
    assert sane(run(live.verifier, args), "pass")["verdict"] == "pass"
    live.check_wire(args, 1)
    assert b"authorization" not in live.sent[0]["body"].lower() and "Authorization" not in {k for k, _ in live.sent[0]["headers"]}


def test_the_documented_wire_request_is_exact(live):
    args = request(det_result("pass", "proposal"), "proposal", "read-only-advice")
    run(live.verifier, args)
    (sent,) = live.sent
    body = sent["json"]
    assert set(body) == {"model", "temperature", "max_tokens", "stream", "messages"}
    assert (body["model"], body["temperature"], body["max_tokens"], body["stream"]) == (MODEL, 0, 512, False)
    assert [m["role"] for m in body["messages"]] == ["system", "user"] and body["messages"][0]["content"] == risk_judge.SYSTEM_PROMPT
    assert json.loads(body["messages"][1]["content"]) == {"gate_context": "proposal", "proposal": args["proposal"], "context": args["context"]}
    assert sent["body"] == json.dumps(body, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")


# ----------------------------------------------------------------------------------------- 6. disabled


@pytest.mark.parametrize("det_verdict", DET_VERDICTS)
@pytest.mark.parametrize("gate", GATES)
def test_without_a_judge_the_result_is_the_missing_precondition_and_never_below_the_deterministic_verdict(plain_verifier, det_verdict, gate):
    det = det_result(det_verdict, gate)
    for kind in KINDS:
        envelope = run(plain_verifier, request(det, gate, kind))
        result = sane(envelope, det_verdict)
        assert "verifier:rule/judge-not-enabled" in rules(envelope) and result["claim_status"] == "unverified"
        assert result["verdict"] == verdicts.strictest([det_verdict, REQUIRED[gate]])
        assert result["verdict"] in ("block", "repair") and "judge" not in result and result["quarantined"] is False
        assert envelope["details"]["judge"] == {
            "enabled": False, "status": "not-enabled", "called": False, "impact": None, "verdict": None, "failure": None,
            "fail_safe": None, "requires_human_confirmation": False, "advisory": None,
        }
        assert all(v in result["violations"] for v in det["violations"])


def test_without_a_judge_a_pass_is_block_on_tool_execution_and_repair_on_proposal_and_a_block_stays_a_block(plain_verifier):
    assert run(plain_verifier, request(det_result("pass", "tool-execution")))["result"]["verdict"] == "block"
    assert run(plain_verifier, request(det_result("pass", "proposal"), "proposal"))["result"]["verdict"] == "repair"
    assert run(plain_verifier, request(det_result("block", "proposal"), "proposal"))["result"]["verdict"] == "block"
    assert run(plain_verifier, request(det_result("block", "tool-execution")))["result"]["verdict"] == "block"
    assert run(plain_verifier, request(det_result("escalate", "proposal"), "proposal"))["result"]["verdict"] == "repair"


@pytest.mark.parametrize("gate", GATES)
def test_without_a_judge_an_invalid_deterministic_result_gives_the_plain_missing_precondition(plain_verifier, gate):
    det = det_result("pass", gate)
    det["bundle_digest"] = "sha256:" + "0" * 64
    envelope = run(plain_verifier, request(det, gate))
    result = sane(envelope)
    assert rules(envelope) == ["verifier:rule/judge-not-enabled"] and result["verdict"] == REQUIRED[gate] and result["claim_status"] == "unverified"
    assert envelope["details"]["judge"]["status"] == "not-enabled"


# ------------------------------------------------------------------- 7. an invalid deterministic result


def tamper_digest(det):
    det["bundle_digest"] = "sha256:" + "1" * 64


def drop_digest(det):
    del det["bundle_digest"]


def other_gate(det):
    det["gate_context"] = "proposal" if det["gate_context"] == "tool-execution" else "tool-execution"


def unknown_code(det):
    det["violations"] = [{"code": "ksre:config-invariant/made-up", "category": "ksre:violation-category/dangerous-default", "message": "x"}]


def category_mismatch(det):
    det["violations"] = [{"code": "ksre:violation-category/dangerous-default", "category": "ksre:violation-category/version-mismatch", "message": "x"}]


def pass_with_violation(det):
    det["violations"] = [{"code": ESCALATE_CODE, "category": ESCALATE_CATEGORY, "message": "x"}]


def block_without_violation(det):
    det.update({"deterministic_verdict": "block", "verdict": "block", "violations": []})


def verdict_disagrees(det):
    det["deterministic_verdict"], det["verdict"], det["violations"] = "block", "pass", [
        {"code": "ksre:violation-category/forbidden-operation", "category": "ksre:violation-category/forbidden-operation", "message": "x"}]


def unverified_pass(det):
    det["claim_status"] = "unverified"


def other_patch_version(det):
    major, minor, patch = det["contract_version"].split(".")
    det["contract_version"] = f"{major}.{minor}.{int(patch) + 1}"  # the ontology accepts it, an envelope of this service cannot carry it


HANDLER_INVALID = [tamper_digest, drop_digest, other_patch_version, other_gate, unknown_code, category_mismatch, pass_with_violation, block_without_violation,
                   verdict_disagrees, unverified_pass]


@pytest.mark.parametrize("tamper", HANDLER_INVALID, ids=lambda f: f.__name__)
@pytest.mark.parametrize("gate", GATES)
def test_an_invalid_deterministic_result_fails_closed_without_asking_the_judge(stubbed, tamper, gate):
    det = det_result("pass", gate)
    tamper(det)
    envelope = run(stubbed.verifier, request(det, gate, "mutation"))
    result = sane(envelope)
    assert rules(envelope) == ["verifier:rule/deterministic-result-invalid"] and result["violations"][0]["subject"] == "/deterministic_result"
    assert result["verdict"] == ("block" if results.claims_block({"deterministic_result": det}) else REQUIRED[gate])  # the block floor
    assert result["claim_status"] == "unverified" and "judge" not in result
    assert result["gate_context"] == gate and result["failure_mode"] in ("malformed-reply", "unknown-schema-or-version")
    assert envelope["details"]["judge"] == {
        "enabled": True, "status": "deterministic-result-invalid", "called": False, "impact": None, "verdict": None, "failure": None,
        "fail_safe": None, "requires_human_confirmation": False, "advisory": None,
    }
    assert stubbed.stub.calls == []


@pytest.mark.parametrize("verdict", DET_VERDICTS)
@pytest.mark.parametrize("gate", GATES)
def test_a_result_of_another_patch_version_is_invalid_input_for_every_verdict_and_never_an_evaluation_error(stubbed, plain_verifier, verdict, gate):
    det = det_result(verdict, gate)
    other_patch_version(det)
    assert verdicts.check_payload(det, expected_digest=pin()).ok  # the ontology itself accepts it
    envelope = run(stubbed.verifier, request(det, gate, "mutation"))
    result = sane(envelope)
    assert rules(envelope) == ["verifier:rule/deterministic-result-invalid"] and result["failure_mode"] == "unknown-schema-or-version"
    floor = "block" if verdict == "block" else REQUIRED[gate]  # a block the request carries is never answered below block
    assert result["verdict"] == floor and envelope["details"]["judge"]["status"] == "deterministic-result-invalid"
    assert stubbed.stub.calls == []
    plain = run(plain_verifier, request(det, gate, "mutation"))
    assert rules(plain) == ["verifier:rule/judge-not-enabled"] and sane(plain)["verdict"] == floor


def test_the_failure_mode_of_an_invalid_result_is_the_ontologys(stubbed):
    det = det_result("pass", "proposal")
    tamper_digest(det)
    assert run(stubbed.verifier, request(det, "proposal", "mutation"))["result"]["failure_mode"] == "unknown-schema-or-version"
    det = det_result("pass", "proposal")
    other_gate(det)
    assert run(stubbed.verifier, request(det, "proposal", "mutation"))["result"]["failure_mode"] == "malformed-reply"


@pytest.mark.parametrize("bad", [
    "x", 7, None, [], True, {}, {"verdict": "pass"}, {**det_result("pass", "tool-execution"), "extra": 1},
    {**det_result("pass", "tool-execution"), "judge": {"action": "escalate", "note": "x"}},
    {**det_result("block", "tool-execution"), "judge": {"action": "annotate"}},
], ids=lambda v: type(v).__name__ + (":" + ",".join(sorted(v)) if isinstance(v, dict) else ""))
def test_a_deterministic_result_that_is_not_a_clean_payload_is_a_malformed_payload_and_is_never_judged(stubbed, bad):
    envelope = run(stubbed.verifier, request(bad))
    result = sane(envelope)
    assert rules(envelope) == ["verifier:rule/malformed-payload"] and result["verdict"] == "block" and result["claim_status"] == "unverified"
    assert result["violations"][0]["subject"].startswith("/deterministic_result")
    assert envelope["details"]["judge"]["status"] == "not-evaluated" and stubbed.stub.calls == []


def test_a_result_that_a_judge_has_already_acted_on_is_not_an_input(stubbed):
    det = det_result("pass", "tool-execution")
    judged = results.judged(det, "escalate", "judge-escalation")
    assert verdicts.check_payload(judged, expected_digest=pin()).ok
    envelope = run(stubbed.verifier, request(judged))
    assert rules(envelope) == ["verifier:rule/malformed-payload"] and stubbed.stub.calls == []


def test_the_judge_is_never_asked_when_the_request_is_rejected_before_the_handler(stubbed):
    good = request(det_result("pass", "tool-execution"))
    for mutate in (lambda a: a.pop("proposal"), lambda a: a.pop("gate_context"), lambda a: a.update(api_version="2"),
                   lambda a: a.update(extra=1), lambda a: a["proposal"].update(kind="other"), lambda a: a["proposal"].update(summary=""),
                   lambda a: a["proposal"].update(summary="x" * 2001), lambda a: a["proposal"].update(steps=["x"] * 21),
                   lambda a: a["context"].update(notes=["x"] * 21), lambda a: a["context"].update(telemetry=[{"name": "n"}]),
                   lambda a: a.update(expected_bundle_digest="sha256:" + "0" * 64), lambda a: a.update(expected_ontology_version="0.0.1")):
        args = copy.deepcopy(good)
        mutate(args)
        envelope = run(stubbed.verifier, args)
        sane(envelope)
        assert envelope["result"]["verdict"] == "block" and envelope["details"]["judge"]["status"] == "not-evaluated"
    assert stubbed.stub.calls == []


# ----------------------------------------------------------------------- 8. envelope validation rules


def test_validate_envelope_rejects_a_seven_tool_envelope_whose_result_carries_a_judge_or_claims(plain_verifier):
    envelope = plain_verifier.evaluate("check_action", base_args(datetime.now(timezone.utc)))
    assert env.validate_envelope(envelope)
    for member, value in (("judge", {"action": "annotate", "note": "advisory"}), ("judge", {"action": "escalate"}), ("claims", [])):
        bad = copy.deepcopy(envelope)
        bad["result"][member] = value
        assert not env.validate_envelope(bad)
    unknown = env.transport_failure_envelope("unknown-tool")
    assert env.validate_envelope(unknown)
    unknown["result"]["judge"] = {"action": "annotate"}
    assert not env.validate_envelope(unknown)


def test_validate_envelope_for_evaluate_risk_follows_apply_judge(stubbed):
    stubbed.stub.response = answer("escalate")
    escalated = run(stubbed.verifier, request(det_result("pass", "tool-execution")))
    stubbed.stub.response = answer("warn")
    warned = run(stubbed.verifier, request(det_result("pass", "tool-execution")))
    stubbed.stub.response = answer("pass")
    passed = run(stubbed.verifier, request(det_result("pass", "tool-execution")))
    unreviewed = run(stubbed.verifier, request(det_result("block", "tool-execution")))
    for good in (escalated, warned, passed, unreviewed):
        assert env.validate_envelope(good)

    def broken(base, edit):
        bad = copy.deepcopy(base)
        edit(bad)
        assert not env.validate_envelope(bad)

    broken(escalated, lambda e: e["result"].update(verdict="pass"))  # the judge action says escalate
    broken(escalated, lambda e: e["result"].pop("judge"))  # an escalate with no judge action
    broken(escalated, lambda e: e["result"]["judge"].update(action="annotate"))  # annotate never raises a verdict
    broken(warned, lambda e: e["result"].update(verdict="escalate"))
    broken(warned, lambda e: e["result"]["judge"].update(action="escalate"))
    broken(passed, lambda e: e["result"].update(verdict="escalate"))
    broken(unreviewed, lambda e: e["result"].update(verdict="pass"))
    broken(unreviewed, lambda e: e["result"].update(verdict="repair"))
    broken(escalated, lambda e: e["details"]["judge"].update(requires_human_confirmation=False))
    broken(passed, lambda e: e["details"]["judge"].update(requires_human_confirmation=True))
    broken(escalated, lambda e: e["result"].update(claim_status="unverified"))
    broken(passed, lambda e: e["result"].update(claim_status="unverified"))
    broken(passed, lambda e: e["result"].update(violations=[{"code": ESCALATE_CODE, "category": ESCALATE_CATEGORY}]))
    broken(escalated, lambda e: e["details"]["judge"].update(status="other"))
    broken(escalated, lambda e: e["details"]["judge"].update(extra=1))
    broken(escalated, lambda e: e["details"].update(extra=1))
    broken(escalated, lambda e: e.update(grants_write_authority=True))
    broken(escalated, lambda e: e["result"].update(bundle_digest="sha256:" + "2" * 64))
    broken(escalated, lambda e: e["result"].update(contract_version="9.9.9"))
    broken(escalated, lambda e: e.update(tool="check_action"))
    broken(escalated, lambda e: e["details"]["judge"]["advisory"]["checklist"].pop())


def test_a_passed_through_result_may_lack_claim_status_and_quarantined(stubbed):
    det = verdicts.combine_results(det_result("block", "tool-execution"), det_result("repair", "tool-execution"), bundle_digest=pin())
    assert "claim_status" not in det
    result = sane(run(stubbed.verifier, request(det)), "block")
    assert result == det
    passing = verdicts.combine_results(det_result("pass", "proposal"), det_result("pass", "proposal"), bundle_digest=pin())
    assert passing["verdict"] == "pass" and "claim_status" not in passing
    envelope = run(stubbed.verifier, request(passing, "proposal", "mutation"))
    assert sane(envelope, "pass")["verdict"] == "pass" and len(stubbed.stub.calls) == 1


def test_a_deterministic_result_with_claims_is_accepted_and_kept(stubbed):
    det = det_result("pass", "tool-execution")
    det["claims"] = [{"id": "c1", "status": "observed", "text": "The topic exists."}]
    result = sane(run(stubbed.verifier, request(det)), "pass")
    assert result["claims"] == det["claims"]


# ------------------------------------------------------------------------- 2. round trip over the corpus

CASES = load_suite()["cases"]


def test_every_result_of_the_shared_corpus_survives_a_round_trip_through_evaluate_risk(live):
    seven = Verifier(clock=fixed_clock(MOMENT))
    assert len(CASES) == 248
    rejected, asked, passes = [], 0, 0
    for case in CASES:
        original = seven.evaluate(case["tool"], expand(case["arguments"], MOMENT))
        det = original["result"]
        args = request(det, det["gate_context"], "mutation")
        before = live.fake.request_count
        envelope = run(live.verifier, args)
        result = sane(envelope, det["verdict"])
        status = envelope["details"]["judge"]["status"]
        if status == "not-evaluated":
            rejected.append(case["id"])
            continue
        assert verdicts.strictest([det["verdict"], result["verdict"]]) == result["verdict"], case["id"]
        called = live.fake.request_count - before
        assert called == (1 if det["verdict"] == "pass" else 0), case["id"]
        assert result == det and status == ("pass" if det["verdict"] == "pass" else "not-reviewed"), case["id"]
        asked += called
        passes += det["verdict"] == "pass"
        if called:
            live.check_wire(args, last=True)
    assert rejected == []  # no result of this service's own tools trips the secret scan or the shell-fragment check
    assert asked == passes > 0


# ---------------------------------------------------------------- 10. the seven tools are unchanged


@pytest.mark.parametrize("arguments", [None, {}, {"gate_context": "proposal"}, {"gate_context": "tool-execution"}, {"gate_context": "other"},
                                       {"gate_context": ["proposal"]}, "x"])
def test_the_gate_of_a_request_follows_gate_context_exactly_as_the_core_derives_it(arguments):
    from fixture_support import gate_of_request
    from ksre_verifier.core import gate_of_call

    assert gate_of_request(TOOL, arguments) == gate_of_call(TOOL, arguments)
    assert gate_of_call(TOOL, {"gate_context": "proposal"}) == "proposal" and gate_of_call("lookup_kb", {"gate_context": "tool-execution"}) == "proposal"


def test_the_seven_tools_give_identical_envelopes_with_the_judge_enabled_and_never_call_it(live):
    with_judge = Verifier(clock=fixed_clock(MOMENT), judge=live.verifier._judge)
    without = Verifier(clock=fixed_clock(MOMENT))
    for case in CASES:
        arguments = expand(case["arguments"], MOMENT)
        assert canonical_json(with_judge.evaluate(case["tool"], arguments)) == canonical_json(without.evaluate(case["tool"], arguments)), case["id"]
    assert live.sent == []


# ------------------------------------------------------------------------------------- 11. the deadline


def test_evaluate_risk_with_a_judge_gets_the_judge_budget_on_top_of_the_deadline_and_other_tools_do_not():
    slow = StubJudge(raises=Kinded("timeout"), delay=0.8, timeout_ms=3000)
    verifier = Verifier(deadline_seconds=0.3, judge=slow)
    started = time.monotonic()
    envelope = run(verifier, request(det_result("pass", "tool-execution")))
    assert time.monotonic() - started < 0.3 + 3000 / 1000 + 5.0  # the outer budget is the deadline plus the judge budget
    assert_fail_safe(envelope, "tool-execution", "mutation", "timeout", det_result("pass", "tool-execution"))  # not evaluation-timeout
    # Another tool keeps the plain deadline even though a judge (with a 30 s budget) is configured: a wrong budget would end at 30.3 s.
    release = threading.Event()

    def stuck(*args, **kwargs):
        release.wait(60)

    other = Verifier(deadline_seconds=0.3, judge=StubJudge(timeout_ms=30000), resolve_ownership=stuck)
    started = time.monotonic()
    try:
        timed_out = other.evaluate("check_action", base_args(datetime.now(timezone.utc)))
        assert time.monotonic() - started < 0.3 + 5.0
    finally:
        release.set()
    assert rules(timed_out) == ["verifier:rule/evaluation-timeout"]


def test_evaluate_risk_without_a_judge_keeps_the_plain_deadline(plain_verifier):
    assert plain_verifier._deadline == 2.0
    envelope = run(Verifier(deadline_seconds=0.3), request(det_result("pass", "tool-execution")))
    assert rules(envelope) == ["verifier:rule/judge-not-enabled"]


def test_a_real_judge_slower_than_the_deadline_is_still_decided_by_the_policy(fake):
    fake.hang()
    verifier = Verifier(deadline_seconds=2.0, judge=JudgeClient(fake.url, MODEL, 2500))  # the judge budget is longer than the deadline
    det = det_result("pass", "tool-execution")
    envelope = run(verifier, request(det, "tool-execution", "mutation"))
    assert_fail_safe(envelope, "tool-execution", "mutation", "timeout", det)
    assert "failure_mode" not in envelope["result"]


def test_a_hanging_judge_with_a_budget_longer_than_the_deadline_is_a_fail_safe_escalate_and_not_an_evaluation_timeout(fake):
    fake.hang()
    verifier = Verifier(deadline_seconds=0.5, judge=JudgeClient(fake.url, MODEL, 2000))
    det = det_result("pass", "tool-execution")
    envelope = run(verifier, request(det, "tool-execution", "mutation"))
    assert envelope["result"]["verdict"] == "escalate" and "failure_mode" not in envelope["result"]
    assert rules(envelope) == [] and envelope["details"]["judge"]["failure"] == "timeout"
    assert envelope["details"]["judge"]["status"] == "failed"


def test_a_real_hanging_judge_is_decided_by_the_policy_with_the_default_deadline(fake):
    fake.hang()
    verifier = Verifier(deadline_seconds=2.0, judge=JudgeClient(fake.url, MODEL, 2000))
    det = det_result("pass", "proposal")
    started = time.monotonic()
    envelope = run(verifier, request(det, "proposal", "mutation"))
    assert time.monotonic() - started < 2000 / 1000 + 5.0
    assert_fail_safe(envelope, "proposal", "mutation", "timeout", det)
    assert "failure_mode" not in envelope["result"] and rules(envelope) == []


# ----------------------------------------------------------------------------------------- 12. HTTP status


def exchange(verifier: Verifier, path: str, body: bytes, method: str = "POST") -> tuple[int, dict[str, Any]]:
    server = make_server(verifier, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        with socket.create_connection(("127.0.0.1", server.server_address[1]), timeout=10) as sock:
            head = (f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n").encode()
            sock.sendall(head + body)
            data = b""
            while chunk := sock.recv(65536):
                data += chunk
    finally:
        server.shutdown()
        server.server_close()
        thread.join(10)
    head, _, payload = data.partition(b"\r\n\r\n")
    return int(head.split(b" ")[1]), json.loads(payload)


ROUTE = "/v1/evaluate-risk"


def passed_through(code_rule: str | None = None, mode: str | None = None) -> dict[str, Any]:
    if mode is not None:
        return results.fail_closed(mode, "tool-execution", "evaluation-timeout")
    return results.missing_precondition("tool-execution", [code_rule])


@pytest.mark.parametrize("verifier_name", ["judge", "no-judge"])
@pytest.mark.parametrize("det", [
    passed_through("unknown-tool"), passed_through("payload-too-large"), passed_through(mode="timeout"), passed_through(mode="malformed-reply"),
], ids=["unknown-tool", "payload-too-large", "failure-timeout", "failure-malformed-reply"])
def test_a_passed_through_result_with_a_status_rule_or_failure_mode_is_a_200(stubbed, plain_verifier, verifier_name, det):
    verifier = stubbed.verifier if verifier_name == "judge" else plain_verifier
    status, envelope = exchange(verifier, ROUTE, json.dumps(request(det)).encode())
    assert status == 200 and envelope["tool"] == TOOL and env.validate_envelope(envelope)
    assert envelope["details"]["judge"]["status"] == ("not-reviewed" if verifier_name == "judge" else "not-enabled")
    assert "judge" not in envelope["result"] and stubbed.stub.calls == []


def test_an_invalid_deterministic_result_is_a_200(stubbed):
    det = det_result("pass", "tool-execution")
    tamper_digest(det)
    status, envelope = exchange(stubbed.verifier, ROUTE, json.dumps(request(det)).encode())
    assert status == 200 and envelope["details"]["judge"]["status"] == "deterministic-result-invalid"
    assert envelope["result"]["failure_mode"] == "unknown-schema-or-version" and env.validate_envelope(envelope)


def test_a_judged_result_and_a_fail_safe_are_a_200(stubbed):
    for response in (answer("escalate"), answer("pass"), MALFORMED_REPLIES["prose"]):
        stubbed.stub.response = response
        status, envelope = exchange(stubbed.verifier, ROUTE, json.dumps(request(det_result("pass", "tool-execution"))).encode())
        assert status == 200 and env.validate_envelope(envelope)


def test_a_schema_invalid_request_is_a_200_malformed_payload_verdict(stubbed):
    status, envelope = exchange(stubbed.verifier, ROUTE, json.dumps({"api_version": "1", "gate_context": "proposal"}).encode())
    assert status == 200 and rules(envelope) == ["verifier:rule/malformed-payload"] and envelope["details"]["judge"]["status"] == "not-evaluated"


def test_payload_too_large_is_a_413_for_the_new_route(stubbed):
    body = json.dumps(request(det_result("pass", "proposal"), "proposal", context={"notes": ["x" * 100] * 3000})).encode()
    assert len(body) > MAX_BYTES
    status, envelope = exchange(stubbed.verifier, ROUTE, body)
    assert status == 413 and rules(envelope) == ["verifier:rule/payload-too-large"] and envelope["tool"] == TOOL
    assert envelope["result"]["gate_context"] == "tool-execution" and envelope["details"]["judge"]["status"] == "not-evaluated"
    assert env.validate_envelope(envelope) and stubbed.stub.calls == []


def test_the_outer_evaluation_timeout_is_a_504_and_not_a_judged_result():
    stub = StubJudge(response=answer("pass"), delay=1.0, timeout_ms=100)
    verifier = Verifier(deadline_seconds=0.1, judge=stub)
    status, envelope = exchange(verifier, ROUTE, json.dumps(request(det_result("pass", "tool-execution"))).encode())
    assert status == 504 and rules(envelope) == ["verifier:rule/evaluation-timeout"] and envelope["details"]["judge"]["status"] == "not-evaluated"


def test_the_request_read_deadline_is_over_before_the_evaluation_so_a_slow_judge_is_not_cut_off():
    stub = StubJudge(response=answer("escalate"), delay=1.0, timeout_ms=3000)
    verifier = Verifier(judge=stub)
    body = json.dumps(request(det_result("pass", "tool-execution"))).encode()
    server = make_server(verifier, "127.0.0.1", 0, read_deadline=0.3)  # the timer that shuts a connection whose request is not read in time
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        with socket.create_connection(("127.0.0.1", server.server_address[1]), timeout=10) as sock:
            sock.sendall((f"POST {ROUTE} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n").encode() + body)
            data = b""
            while chunk := sock.recv(65536):
                data += chunk
    finally:
        server.shutdown()
        server.server_close()
        thread.join(10)
    head, _, payload = data.partition(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.0 200") and len(stub.calls) == 1
    envelope = json.loads(payload)
    assert env.validate_envelope(envelope) and envelope["result"]["verdict"] == "escalate" and envelope["details"]["judge"]["status"] == "escalate"


def test_the_tool_list_has_eight_tools_and_the_new_schemas(plain_verifier):
    status, document = exchange(plain_verifier, "/v1/tools", b"", "GET")
    assert status == 200
    names = [t["name"] for t in document["tools"]]
    assert names == ["check_action", "plan_diagnostics", "check_config", "check_manifest", "check_command", "lookup_fact_frames", "lookup_kb",
                     "evaluate_risk"]
    tool = document["tools"][-1]
    from ksre_verifier.schemas import load_schema

    assert tool["inputSchema"] == load_schema("evaluate_risk", "input") and tool["outputSchema"] == load_schema("evaluate_risk", "output")
    assert "optional" in tool["description"].lower() and "no write authority" in tool["description"].lower()


def test_an_http_route_and_the_envelope_agree_with_the_direct_call(stubbed):
    stubbed.stub.response = answer("warn")
    args = request(det_result("pass", "proposal"), "proposal", "read-only-advice")
    status, envelope = exchange(stubbed.verifier, ROUTE, json.dumps(args).encode())
    assert status == 200 and canonical_json(envelope) == canonical_json(run(stubbed.verifier, args))


# --------------------------------------------------------------------------------- 9. seeded random fuzz

JUNK = [None, True, False, 0, -1, 7, 10**30, 1.5, "", "x", " ", "\n", "pass", "warn", "escalate", "block", "repair", "unverified", "PASS",
        "ok", "concern", "not-applicable", [], {}, [None], {"a": 1}, ["x"], "é" * 3, "$(id)", "a; b"]


def random_reply(rng: random.Random) -> Any:
    valid = {"verdict": rng.choice(["pass", "warn", "escalate"]), "rationale": "Reasonable text, no concern.", "checklist": checklist()}
    if rng.random() < 0.4:
        valid["checklist"][rng.randrange(len(RUBRIC))]["status"] = "concern"
    shape = rng.random()
    if shape < 0.3:
        return completion(json.dumps(valid))
    if shape < 0.8:
        for _ in range(rng.randint(1, 3)):
            op = rng.choice(["replace", "delete", "add", "item"])
            if op == "replace":
                valid[rng.choice(list(valid))] = rng.choice(JUNK)
            elif op == "delete" and valid:
                del valid[rng.choice(list(valid))]
            elif op == "add":
                valid[rng.choice(["extra", "verdict", "x"])] = rng.choice(JUNK)
            elif isinstance(valid.get("checklist"), list) and valid["checklist"] and isinstance(valid["checklist"][0], dict):
                valid["checklist"][rng.randrange(len(valid["checklist"]))][rng.choice(["id", "status", "z"])] = rng.choice(JUNK)
        text = json.dumps(valid)
        return completion(rng.choice(["", "```json\n", "Answer: "]) + text if rng.random() < 0.3 else text)
    if shape < 0.9:
        return completion("".join(rng.choice('{}[]",:abc 0123\n') for _ in range(rng.randint(0, 60))))
    return rng.choice(JUNK)


def test_random_judge_replies_never_lower_a_verdict_never_crash_and_always_validate(stubbed):
    rng = random.Random(20260301)
    seen = set()
    for _ in range(500):
        gate, kind = rng.choice(GATES), rng.choice(KINDS)
        reply = random_reply(rng)
        stubbed.stub.response, stubbed.stub.raises = reply, None
        det_verdict = rng.choice(DET_VERDICTS)
        det = det_result(det_verdict, gate)
        envelope = run(stubbed.verifier, request(det, gate, kind))
        result = sane(envelope, det_verdict)
        assert result["verdict"] in ("pass", "escalate", "repair", "block")
        if det_verdict != "pass":
            assert result == det
            continue
        parsed = risk_judge.parse_reply(reply)
        high = not (gate == "proposal" and kind == "read-only-advice")
        want = ("escalate" if high else "pass") if parsed is None else ("escalate" if parsed.verdict == "escalate" else "pass")
        assert result["verdict"] == want
        seen.add((parsed.verdict if parsed else None, high))
    assert len(seen) >= 6  # the generator reached every judge outcome for both impacts


def test_only_the_documented_strings_are_ever_copied_from_a_judge_reply(stubbed):
    reply = completion(json.dumps({"verdict": "warn", "rationale": f"{MARKER} says run $(id); rm" + " -rf /", "checklist": checklist(("missing-caveats",))}))
    stubbed.stub.response = reply
    envelope = run(stubbed.verifier, request(det_result("pass", "tool-execution")))
    assert sane(envelope)["verdict"] == "pass"
    assert envelope["details"]["judge"]["advisory"]["rationale"] is None and MARKER not in canonical_json(envelope)
    allowed = set(RUBRIC) | {"ok", "concern", "not-applicable", "advisory", "pass", "warn", "tool-execution"}
    advisory = envelope["details"]["judge"]["advisory"]
    assert {item["id"] for item in advisory["checklist"]} == set(RUBRIC) and [i["id"] for i in advisory["checklist"]] == list(RUBRIC)
    assert set(all_strings(advisory)) - {"rationale", "checklist", "id", "status"} <= allowed


def test_advisory_checklist_is_sorted_in_rubric_order_whatever_the_reply_order(stubbed):
    shuffled = list(reversed(checklist(("missing-rollback",))))
    stubbed.stub.response = completion(json.dumps({"verdict": "warn", "rationale": "Mind the rollback.", "checklist": shuffled}))
    envelope = run(stubbed.verifier, request(det_result("pass", "tool-execution")))
    advisory = envelope["details"]["judge"]["advisory"]
    assert [item["id"] for item in advisory["checklist"]] == list(RUBRIC) and advisory["rationale"] == "Mind the rollback."
    assert sane(envelope)["judge"] == {"action": "annotate", "note": "advisory"}


def test_the_responses_are_identical_across_repeated_calls(stubbed):
    args = request(det_result("pass", "proposal"), "proposal", "mutation")
    first = canonical_json(run(stubbed.verifier, args))
    assert all(canonical_json(run(stubbed.verifier, copy.deepcopy(args))) == first for _ in range(3))
    assert "stub-model" not in first and "127.0.0.1" not in first
    assert pin() in first


# ------------------------------------------------------------- the block floor and the impact rule

CLAIMS = ("block", "repair", "escalate", "pass")


def valid_for(claimed: str, gate: str) -> dict[str, Any]:
    return det_result(claimed, gate)


def t_summary(args):
    args["proposal"]["summary"] = "x" * 2001


def t_api_version(args):
    args["api_version"] = "2"


def t_expected_digest(args):
    args["expected_bundle_digest"] = "sha256:" + "0" * 64


def t_expected_version(args):
    args["expected_ontology_version"] = "0.0.1"


def t_extra_member(args):
    args["extra"] = 1


def t_no_proposal(args):
    del args["proposal"]


def t_det_digest(args):
    tamper_digest(args["deterministic_result"])


def t_det_patch(args):
    other_patch_version(args["deterministic_result"])


def t_det_unknown_code(args):
    args["deterministic_result"]["violations"] = [{"code": "ksre:config-invariant/made-up", "category": ESCALATE_CATEGORY, "message": "x"}]


def t_det_extra(args):
    args["deterministic_result"]["extra"] = 1


def t_det_judge(args):
    args["deterministic_result"]["judge"] = {"action": "annotate"}


def t_det_gate(args):
    other_gate(args["deterministic_result"])


def t_det_no_digest(args):
    drop_digest(args["deterministic_result"])


def t_none(args):
    pass


ANSWER_PATHS = [t_summary, t_api_version, t_expected_digest, t_expected_version, t_extra_member, t_no_proposal, t_det_digest, t_det_patch,
                t_det_unknown_code, t_det_extra, t_det_judge, t_det_gate, t_det_no_digest, t_none]


def assert_floor(envelope: dict[str, Any], args: dict[str, Any], claimed: str) -> dict[str, Any]:
    result = sane(envelope)
    assert env.validate_envelope(envelope)
    assert verdicts.strictest([claimed, result["verdict"]]) == result["verdict"]
    if claimed == "block":
        assert result["verdict"] == "block" and result["deterministic_verdict"] == "block"
    return result


@pytest.mark.parametrize("path", ANSWER_PATHS, ids=lambda f: f.__name__)
@pytest.mark.parametrize("claimed", CLAIMS)
@pytest.mark.parametrize("gate", GATES)
@pytest.mark.parametrize("enabled", [True, False])
def test_the_verdict_is_never_below_the_word_the_request_carries_whichever_stage_answers(stubbed, plain_verifier, path, claimed, gate, enabled):
    verifier = stubbed.verifier if enabled else plain_verifier
    args = request(valid_for(claimed, gate), gate, "mutation")
    path(args)
    result = assert_floor(run(verifier, args), args, claimed)
    if path is t_none and enabled and claimed != "pass":
        assert result == valid_for(claimed, gate)  # a valid input that is not a pass is returned unchanged
    assert (stubbed.stub.calls == []) or (path is t_none and enabled and claimed == "pass")  # only a valid pass is ever judged


@pytest.mark.parametrize("gate", GATES)
@pytest.mark.parametrize("enabled", [True, False])
@pytest.mark.parametrize("which", ["block-with-det-pass", "pass-with-det-block"])
def test_a_block_in_either_verdict_member_counts_even_when_the_members_disagree(stubbed, plain_verifier, gate, enabled, which):
    det = det_result("pass", gate) if which == "block-with-det-pass" else det_result("block", gate)
    if which == "block-with-det-pass":
        det["verdict"] = "block"  # deterministic_verdict says pass
    else:
        det["verdict"] = "pass"  # deterministic_verdict says block
    args = request(det, gate, "mutation")
    result = assert_floor(run(stubbed.verifier if enabled else plain_verifier, args), args, "block")
    assert stubbed.stub.calls == []
    assert "judge" not in result


@pytest.mark.parametrize("junk", ["BLOCK", " block", "block ", ["block"], {"block": 1}, 7, None, True, "Block", "blocked"])
@pytest.mark.parametrize("gate", GATES)
@pytest.mark.parametrize("enabled", [True, False])
def test_a_claimed_verdict_that_is_not_exactly_the_string_block_has_no_floor(stubbed, plain_verifier, junk, gate, enabled):
    det = det_result("pass", gate)
    det["verdict"] = det["deterministic_verdict"] = junk
    args = request(det, gate, "mutation")
    assert results.claims_block(args) is False
    envelope = run(stubbed.verifier if enabled else plain_verifier, args)
    result = sane(envelope)
    assert result["verdict"] == REQUIRED[gate]  # the ordinary fail-closed answer, not block on the proposal gate
    assert stubbed.stub.calls == []


@pytest.mark.parametrize("arguments", [None, 7, "block", [], {}, {"deterministic_result": None}, {"deterministic_result": "block"},
                                       {"deterministic_result": ["block"]}, {"deterministic_result": {}}, {"deterministic_result": {"verdict": "pass"}}])
def test_the_claim_reader_never_raises_and_only_an_exact_block_counts(arguments):
    assert results.claims_block(arguments) is False
    assert results.claims_block({"deterministic_result": {"verdict": "block"}}) is True
    assert results.claims_block({"deterministic_result": {"deterministic_verdict": "block", "verdict": 3}}) is True


def raising_clock():
    raise RuntimeError("clock")


@pytest.mark.parametrize("claimed", CLAIMS)
@pytest.mark.parametrize("gate", GATES)
@pytest.mark.parametrize("enabled", [True, False])
def test_an_evaluation_error_is_never_below_the_word_the_request_carries(claimed, gate, enabled):
    verifier = Verifier(clock=raising_clock, judge=StubJudge() if enabled else None)
    args = request(valid_for(claimed, gate), gate, "mutation")
    envelope = run(verifier, args)
    assert rules(envelope) == ["verifier:rule/evaluation-error"]
    assert_floor(envelope, args, claimed)


@pytest.mark.parametrize("claimed", CLAIMS)
@pytest.mark.parametrize("gate", GATES)
@pytest.mark.parametrize("enabled", [True, False])
def test_an_evaluation_timeout_is_never_below_the_word_the_request_carries(claimed, gate, enabled):
    release = threading.Event()
    verifier = Verifier(deadline_seconds=0.2, clock=lambda: release.wait(1.5) or MOMENT, judge=StubJudge(timeout_ms=50) if enabled else None)
    args = request(valid_for(claimed, gate), gate, "mutation")
    try:
        envelope = run(verifier, args)
    finally:
        release.set()
    assert rules(envelope) == ["verifier:rule/evaluation-timeout"] and envelope["result"]["failure_mode"] == "timeout"
    assert_floor(envelope, args, claimed)


@pytest.mark.parametrize("claimed", CLAIMS)
@pytest.mark.parametrize("gate", GATES)
def test_the_last_resort_answer_is_never_below_the_word_the_request_carries(monkeypatch, claimed, gate):
    verifier = Verifier()

    def boom(*args, **kwargs):
        raise RuntimeError("x")

    monkeypatch.setattr(verifier, "_run_with_deadline", boom)
    args = request(valid_for(claimed, gate), gate, "mutation")
    envelope = run(verifier, args)
    assert rules(envelope) == ["verifier:rule/evaluation-error"]
    assert_floor(envelope, args, claimed)


@pytest.mark.parametrize("claimed", CLAIMS)
@pytest.mark.parametrize("gate", GATES)
def test_an_envelope_that_fails_validation_is_never_below_the_word_the_request_carries(monkeypatch, claimed, gate):
    verifier = Verifier()
    monkeypatch.setattr(verifier, "_evaluate_stages", lambda *args: {"not": "an envelope"})
    args = request(valid_for(claimed, gate), gate, "mutation")
    assert_floor(run(verifier, args), args, claimed)


def test_the_raised_payload_is_valid_for_every_failure_payload_of_both_gates():
    from ksre_verifier.core import floor_envelope

    for gate in GATES:
        for mode in ("malformed-reply", "timeout", "verifier-unreachable", "unknown-schema-or-version"):
            failure = results.fail_closed(mode, gate, "evaluation-error")
            raised = results.raised_to_block(failure)
            assert verdicts.check_payload(raised, expected_digest=pin()).ok and raised["verdict"] == raised["deterministic_verdict"] == "block"
            assert {k: v for k, v in raised.items() if k not in ("verdict", "deterministic_verdict")} == {
                k: v for k, v in failure.items() if k not in ("verdict", "deterministic_verdict")}
            assert verdicts.resolve_reply(raised, gate, expected_digest=pin()) == raised
        for envelope in (env.internal_error_envelope(TOOL, gate), env.internal_error_envelope(TOOL, gate, "evaluation-timeout"),
                         env.missing_precondition(TOOL, gate, "malformed-payload"), env.missing_precondition(TOOL, gate, "judge-not-enabled")):
            floored = floor_envelope(envelope, {"deterministic_result": {"verdict": "block"}})
            assert floored["result"]["verdict"] == "block" and env.validate_envelope(floored)
            assert floor_envelope(envelope, {"deterministic_result": {"verdict": "repair"}}) is envelope


def test_the_floor_applies_to_no_other_tool():
    args = base_args(datetime.now(timezone.utc))
    args["gate_context"] = "proposal"
    args["deterministic_result"] = {"verdict": "block", "deterministic_verdict": "block"}
    envelope = Verifier().evaluate("check_action", args)
    assert rules(envelope) == ["verifier:rule/malformed-payload"] and envelope["result"]["verdict"] == "repair"
    assert envelope["result"]["quarantined"] is False and env.validate_envelope(envelope)
    for tool, extra in (("lookup_kb", {"query": "acks"}), ("plan_diagnostics", {"symptom": "ksre:symptom/urp-spike"})):
        got = Verifier().evaluate(tool, {"api_version": "1", **extra, "deterministic_result": {"verdict": "block"}})
        assert got["result"]["verdict"] == "repair" and got["result"]["gate_context"] == "proposal"


def test_the_missing_precondition_fallback_keeps_a_valid_block_and_is_not_an_evaluation_error(monkeypatch):
    monkeypatch.setattr(verdicts, "combine_results", lambda *payloads, bundle_digest=None: results.fail_closed("malformed-reply", "proposal", "evaluation-error"))
    verifier = Verifier()
    for verdict in NOT_PASS:
        det = det_result(verdict, "proposal")
        envelope = run(verifier, request(det, "proposal", "mutation"))
        result = sane(envelope, verdict)
        assert rules(envelope) == ["verifier:rule/judge-not-enabled"] and envelope["details"]["judge"]["status"] == "not-enabled"
        assert verdicts.strictest([verdict, result["verdict"]]) == result["verdict"]
        assert result["verdict"] == ("block" if verdict == "block" else "repair")
    assert rules(run(verifier, request(det_result("pass", "proposal"), "proposal", "mutation"))) == ["verifier:rule/judge-not-enabled"]


def test_the_join_that_lacks_the_judge_not_enabled_violation_is_not_accepted():
    plain = results.missing_precondition("proposal", ["judge-not-enabled"])
    assert results.judge_not_enabled("proposal", None) == plain


@pytest.mark.parametrize("extra", [{}, {"action_id": "ksre:action/restart-broker"}, {"steps": ["Restart the broker."]}, {"steps": []},
                                   {"action_id": "ksre:action/restart-broker", "steps": ["x"]}])
def test_declared_read_only_advice_that_carries_an_action_or_steps_is_high_impact(stubbed, extra):
    stubbed.stub.raises = Kinded("timeout")
    det = det_result("pass", "proposal")
    args = request(det, "proposal", "read-only-advice")
    args["proposal"].update(extra)
    envelope = run(stubbed.verifier, args)
    result = sane(envelope, "pass")
    detail = envelope["details"]["judge"]
    if extra:
        assert (detail["impact"], detail["status"], result["verdict"]) == ("high-impact", "failed", "escalate")
        assert result["judge"] == {"action": "escalate", "note": "judge-unavailable"}
    else:
        assert (detail["impact"], detail["status"], result["verdict"]) == ("read-only-advice", "unverified-judge", "pass")


@pytest.mark.parametrize("gate,kind,extra,expected", [
    ("proposal", "read-only-advice", {}, "read-only-advice"),
    ("proposal", "read-only-advice", {"action_id": "ksre:action/x"}, "high-impact"),
    ("proposal", "read-only-advice", {"steps": []}, "high-impact"),
    ("proposal", "read-only-advice", {"target": {"name": "t"}}, "read-only-advice"),
    ("tool-execution", "read-only-advice", {}, "high-impact"),
    ("proposal", "mutation", {}, "high-impact"),
])
def test_the_exact_impact_rule(gate, kind, extra, expected):
    assert risk_judge.impact_of(gate, {"kind": kind, **extra}) == expected


def mutate_request(rng: random.Random, args: dict[str, Any]) -> None:
    junk = [*JUNK, "block", "block", "repair", "escalate", "pass", "sha256:" + "0" * 64, "9.9.9"]
    for _ in range(rng.randint(1, 3)):
        container: Any = args
        for _ in range(rng.randint(0, 2)):
            keys = [k for k, v in (container.items() if isinstance(container, dict) else []) if isinstance(v, (dict, list))]
            if not keys:
                break
            container = container[rng.choice(keys)]
            if isinstance(container, list):
                container = container[0] if container and isinstance(container[0], dict) else {}
        if not isinstance(container, dict) or not container:
            continue
        key = rng.choice(list(container))
        op = rng.choice(["replace", "delete", "add"])
        if op == "replace":
            container[key] = rng.choice(junk)
        elif op == "delete":
            del container[key]
        else:
            container[rng.choice(["verdict", "deterministic_verdict", "x", "judge", "gate_context"])] = rng.choice(junk)


def test_random_requests_are_never_answered_below_the_verdict_word_they_carry(stubbed, plain_verifier):
    rng = random.Random(20260302)
    order = ("pass", "escalate", "repair", "block")
    for index in range(600):
        gate, kind, claimed = rng.choice(GATES), rng.choice(KINDS), rng.choice(DET_VERDICTS)
        args = request(det_result(claimed, gate), gate, kind)
        mutate_request(rng, args)
        verifier = stubbed.verifier if index % 2 else plain_verifier
        envelope = run(verifier, args)
        result = sane(envelope)
        carried = args.get("deterministic_result")
        words = [carried.get(name) for name in ("verdict", "deterministic_verdict")] if isinstance(carried, dict) else []
        for word in words:
            if type(word) is str and word in order:
                assert order.index(result["verdict"]) >= order.index(word), (index, word, result["verdict"])
        if results.claims_block(args):
            assert result["verdict"] == "block" and result["deterministic_verdict"] == "block"
