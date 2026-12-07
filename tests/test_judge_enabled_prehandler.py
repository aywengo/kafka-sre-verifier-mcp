"""Pre-handler ``evaluate_risk`` rejections report whether a judge is configured.

A rejection in stages 1–7, a last-resort fallback, or an HTTP rejection made before ``Verifier.evaluate``
keeps ``details.judge.status`` at ``not-evaluated`` and ``called`` false, and sets ``enabled`` from the
service configuration (``self._judge is not None``). The block floor still preserves a claimed ``block``.
Stdio builds no envelopes of its own: every call goes through ``Verifier.evaluate``.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any

import anyio
import pytest
from mcp.shared.memory import create_connected_server_and_client_session

from judge_fake import MODEL, FakeJudge
from ops_support import InProcessServer
from risk_support import content, det_result, request
from ksre_verifier import envelope as env
from ksre_verifier.core import Verifier, canonical_json, floor_envelope
from ksre_verifier.decode import MAX_BYTES
from ksre_verifier.envelope import TOOL_EVALUATE_RISK, validate_envelope
from ksre_verifier.forbidden import SHELL_FRAGMENT
from ksre_verifier.judge_loopback import JudgeClient
from ksre_verifier.mcp_stdio import build_server
from ksre_verifier.secret_scan import RULE_ID as SECRET_RULE

ROUTE = "/v1/evaluate-risk"
TOOL = TOOL_EVALUATE_RISK
MOMENT = datetime(2026, 1, 1, tzinfo=timezone.utc)
CASES = (
    "malformed-payload",
    "payload-too-large",
    "shell-fragment",
    "secret-scan",
    "ontology-version-mismatch",
    "bundle-digest-mismatch",
    "floor-block",
)


def _rules(envelope: dict[str, Any]) -> list[str]:
    return [item.get("rule") for item in envelope["result"]["violations"]]


def _oversized() -> tuple[bytes, dict[str, Any]]:
    """A body of at most MAX_BYTES whose compact re-serialisation is larger (``1e1`` becomes ``10.0``)."""
    head = json.dumps({"api_version": "1", "gate_context": "proposal"}, separators=(",", ":"))[:-1]
    count = (MAX_BYTES - len(head) - len(',"filler":[]}')) // 4
    raw = (head + ',"filler":[' + ",".join(["1e1"] * count) + "]}").encode()
    parsed = json.loads(raw)
    assert len(raw) <= MAX_BYTES
    assert len(json.dumps(parsed, separators=(",", ":")).encode()) > MAX_BYTES
    return raw, parsed


def _case(name: str, oversized: dict[str, Any]) -> tuple[dict[str, Any], str, str]:
    """Arguments, the rule of the rejection, and the verdict the block floor leaves."""
    if name == "malformed-payload":
        # Proposal gate: a schema rejection is repair until a claimed block raises it.
        return {"api_version": "1", "gate_context": "proposal"}, "verifier:rule/malformed-payload", "repair"
    if name == "payload-too-large":
        return oversized, "verifier:rule/payload-too-large", "block"
    if name == "shell-fragment":
        args = request(det_result("pass", "proposal"), "proposal")
        args["proposal"]["summary"] = "Wait; then continue the rollout."
        return args, SHELL_FRAGMENT, "block"
    if name == "secret-scan":
        args = request(det_result("pass", "proposal"), "proposal")
        args["proposal"]["summary"] = "password=example"
        return args, SECRET_RULE, "block"
    if name == "ontology-version-mismatch":
        args = request(det_result("pass", "tool-execution"))
        args["expected_ontology_version"] = "9.9.9"
        return args, "verifier:rule/ontology-version-mismatch", "block"
    if name == "bundle-digest-mismatch":
        args = request(det_result("pass", "tool-execution"))
        args["expected_bundle_digest"] = "sha256:" + "0" * 64
        return args, "verifier:rule/bundle-digest-mismatch", "block"
    if name == "floor-block":
        # The same schema rejection as malformed-payload, plus a claimed block: the floor raises repair to block.
        return (
            {"api_version": "1", "gate_context": "proposal", "deterministic_result": {"verdict": "block"}},
            "verifier:rule/malformed-payload",
            "block",
        )
    raise AssertionError(name)


def _assert_prehandler(envelope: dict[str, Any], enabled: bool, rule: str, verdict: str) -> None:
    judge = envelope["details"]["judge"]
    assert judge["enabled"] is enabled
    assert judge["called"] is False
    assert judge["status"] == "not-evaluated"
    assert envelope["tool"] == TOOL
    assert set(_rules(envelope)) == {rule}
    assert envelope["result"]["verdict"] == verdict
    assert validate_envelope(envelope)


@pytest.fixture(scope="module")
def surfaces():
    raw, parsed = _oversized()
    fake = FakeJudge().reply(content("pass"))
    off = Verifier()
    on = Verifier(judge=JudgeClient(fake.url, MODEL, 2000))
    http_off = InProcessServer(off)
    http_on = InProcessServer(on)
    try:
        yield SimpleNamespace(
            fake=fake,
            raw_oversized=raw,
            oversized=parsed,
            off=off,
            on=on,
            http={False: http_off, True: http_on},
            stdio={False: build_server(off), True: build_server(on)},
        )
    finally:
        http_off.close()
        http_on.close()
        fake.close()


def _http(server: InProcessServer, arguments: dict[str, Any], raw: bytes | None) -> dict[str, Any]:
    body = raw if raw is not None else json.dumps(arguments).encode()
    status, _, payload = server.request("POST", ROUTE, body, {"Content-Type": "application/json"})
    envelope = json.loads(payload)
    if raw is not None:
        assert status == 413
    return envelope


def _stdio(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    async def call() -> dict[str, Any]:
        async with create_connected_server_and_client_session(server) as client:
            reply = await client.call_tool(TOOL, arguments)
            assert reply.isError is False
            return reply.structuredContent

    return anyio.run(call)


@pytest.mark.parametrize("enabled", [False, True], ids=["judge-off", "judge-on"])
@pytest.mark.parametrize("transport", ["evaluate", "http", "stdio"])
@pytest.mark.parametrize("name", CASES)
def test_prehandler_rejections_report_the_configured_judge(surfaces, enabled, transport, name):
    arguments, rule, verdict = _case(name, surfaces.oversized)
    raw = surfaces.raw_oversized if name == "payload-too-large" else None
    verifier = surfaces.on if enabled else surfaces.off
    before = surfaces.fake.request_count
    if transport == "evaluate":
        envelope = verifier.evaluate(TOOL, arguments)
    elif transport == "http":
        envelope = _http(surfaces.http[enabled], arguments, raw)
    else:
        envelope = _stdio(surfaces.stdio[enabled], arguments)
    assert surfaces.fake.request_count == before
    _assert_prehandler(envelope, enabled, rule, verdict)
    assert canonical_json(envelope) == canonical_json(verifier.evaluate(TOOL, arguments))


def test_a_call_that_reaches_the_handler_does_use_the_fake(surfaces):
    """The zero-call assertions above are meaningful: the same fake records a call that gets that far."""
    before = surfaces.fake.request_count
    envelope = surfaces.on.evaluate(TOOL, request(det_result("pass", "tool-execution")))
    assert surfaces.fake.request_count == before + 1
    assert envelope["details"]["judge"]["enabled"] is True
    assert envelope["details"]["judge"]["called"] is True
    assert validate_envelope(envelope)


@pytest.mark.parametrize("enabled", [False, True], ids=["judge-off", "judge-on"])
@pytest.mark.parametrize(
    "body, headers, status, rule",
    [
        (b"{", {"Content-Type": "application/json"}, 400, "verifier:rule/malformed-payload"),
        (b"{}", {"Content-Type": "text/plain"}, 415, "verifier:rule/malformed-payload"),
        (b"x" * (MAX_BYTES + 1), {"Content-Type": "application/json"}, 413, "verifier:rule/payload-too-large"),
    ],
    ids=["invalid-json", "wrong-type", "content-length"],
)
def test_http_transport_rejections_report_the_configured_judge(surfaces, enabled, body, headers, status, rule):
    before = surfaces.fake.request_count
    got, _, payload = surfaces.http[enabled].request("POST", ROUTE, body, headers)
    envelope = json.loads(payload)
    assert got == status
    assert surfaces.fake.request_count == before
    _assert_prehandler(envelope, enabled, rule, "block")


@pytest.mark.parametrize("enabled", [False, True], ids=["judge-off", "judge-on"])
def test_last_resort_and_static_envelopes_match_the_configured_judge(surfaces, enabled):
    verifier = surfaces.on if enabled else surfaces.off
    for gate in ("tool-execution", "proposal"):
        stored = verifier._last_resort[(TOOL, gate)]
        fresh = verifier._fallback(TOOL, gate)
        assert stored == env.internal_error_envelope(TOOL, gate, judge_enabled=enabled)
        assert fresh == stored
        judge = fresh["details"]["judge"]
        assert judge["enabled"] is enabled and judge["called"] is False and judge["status"] == "not-evaluated"
        assert validate_envelope(fresh)
        fresh["details"]["judge"]["enabled"] = "scribble"
        assert verifier._fallback(TOOL, gate)["details"]["judge"]["enabled"] is enabled
    assert "judge" not in verifier._last_resort[("check_action", "tool-execution")]["details"]
    assert surfaces.on._last_resort[("check_action", "proposal")] == surfaces.off._last_resort[("check_action", "proposal")]


def test_judge_enabled_copies_do_not_share_containers_with_the_template():
    first = env.transport_failure_envelope("malformed-payload", TOOL, "proposal", judge_enabled=True)
    first["details"]["judge"].clear()
    second = env.internal_error_envelope(TOOL, "proposal", "evaluation-timeout", judge_enabled=True)
    assert second["details"]["judge"]["enabled"] is True
    assert second["details"]["judge"]["status"] == "not-evaluated"
    assert env._RISK_DETAILS["judge"]["enabled"] is False
    untouched = env.transport_failure_envelope("malformed-payload", "check_action", judge_enabled=True)
    assert "judge" not in untouched["details"]
    assert validate_envelope(second) and validate_envelope(untouched)


def test_floor_envelope_preserves_block_and_the_prehandler_flag(monkeypatch):
    claimed = {"gate_context": "proposal", "deterministic_result": {"verdict": "block"}}
    for enabled in (False, True):
        repair = env.missing_precondition(TOOL, "proposal", "malformed-payload", judge_enabled=enabled)
        assert repair["result"]["verdict"] == "repair"
        assert floor_envelope(repair, {"deterministic_result": {"verdict": "repair"}}) is repair
        floored = floor_envelope(repair, claimed)
        assert floored is not repair
        assert floored["result"]["verdict"] == "block"
        assert floored["details"]["judge"]["enabled"] is enabled
        assert floored["details"]["judge"]["called"] is False
        assert floored["details"]["judge"]["status"] == "not-evaluated"
        assert validate_envelope(floored)
    monkeypatch.setattr("ksre_verifier.core.validate_envelope", lambda envelope: False)
    for enabled in (False, True):
        repair = env.missing_precondition(TOOL, "proposal", "malformed-payload", judge_enabled=enabled)
        fallback = floor_envelope(repair, claimed)
        assert fallback["result"]["verdict"] == "block"
        assert fallback["details"]["judge"]["enabled"] is enabled
        assert fallback["details"]["judge"]["status"] == "not-evaluated"
        assert fallback["details"]["judge"]["called"] is False
        assert validate_envelope(fallback)


@pytest.mark.parametrize("enabled", [False, True], ids=["judge-off", "judge-on"])
def test_internal_error_and_timeout_fallbacks_report_the_configured_judge(surfaces, enabled):
    args = request(det_result("pass", "tool-execution"))
    judge = JudgeClient(surfaces.fake.url, MODEL, 50) if enabled else None

    def raising_clock() -> datetime:
        raise RuntimeError("clock")

    broken = Verifier(clock=raising_clock, judge=judge)
    before = surfaces.fake.request_count
    errored = broken.evaluate(TOOL, args)
    assert surfaces.fake.request_count == before
    _assert_prehandler(errored, enabled, "verifier:rule/evaluation-error", "block")

    def slow_clock() -> datetime:
        time.sleep(0.5)
        return MOMENT

    slow = Verifier(deadline_seconds=0.05, clock=slow_clock, judge=judge)
    timed = slow.evaluate(TOOL, args)
    assert surfaces.fake.request_count == before
    _assert_prehandler(timed, enabled, "verifier:rule/evaluation-timeout", "block")
