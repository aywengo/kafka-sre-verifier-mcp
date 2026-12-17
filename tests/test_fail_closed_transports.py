"""Fail-closed behaviour on both real transports with an injected evaluator (see tests/launchers/launch.py)."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from fixture_support import MARKERS, assert_envelope_sane, base_args, case_by_id, categories, expand, rule_names
from ksre_verifier.core import canonical_json
from support_verifier import with_gate
from transport_harness import HttpServer, RawStdio, launcher_command

EXPECTED = {
    # mode: (HTTP status, {gate: (verdict, quarantined)}, verifier rule names, logged category names, failure_mode)
    "slow": (504, {"tool-execution": ("block", False), "proposal": ("repair", True)}, ["evaluation-timeout"], ["verifier-failure"], "timeout"),
    "raise": (500, {"tool-execution": ("block", False), "proposal": ("repair", True)}, ["evaluation-error"], ["verifier-failure"], "malformed-reply"),
    # requires_approval with every deterministic precondition holding: approval-required, escalate on both gates, HTTP 200.
    "escalate": (200, {"tool-execution": ("escalate", False), "proposal": ("escalate", False)}, ["human-approval-required"], ["approval-required"], None),
    # requires_approval beside an unverified check: never an approval; a missing precondition (block / repair), HTTP 200.
    "approval-unmet": (200, {"tool-execution": ("block", False), "proposal": ("repair", False)}, ["missing-precondition"], ["missing-precondition"], None),
}
#: Modes whose request is ``delete-broker-pvc`` (KSV1-CA-030), an action whose model requires human approval.
APPROVAL_MODES = ("escalate", "approval-unmet")


def request_args(mode, gate):
    now = datetime.now(timezone.utc)
    args = expand(case_by_id("KSV1-CA-030")["arguments"], now) if mode in APPROVAL_MODES else base_args(now)
    return with_gate(args, gate)


@pytest.fixture(scope="module", params=sorted(EXPECTED))
def run(request, tmp_path_factory):
    mode = request.param
    directory = tmp_path_factory.mktemp(f"failclosed-{mode}")
    http = HttpServer(directory, command=launcher_command("http", mode))
    stdio = None
    try:
        stdio = RawStdio(directory, command=launcher_command("stdio", mode))
        stdio.initialize()
        out = {"mode": mode, "http": {}, "stdio": {}}
        for gate in ("tool-execution", "proposal"):
            args = request_args(mode, gate)
            status, headers, body = http.post_json("/v1/check-action", args)
            out["http"][gate] = (status, json.loads(body), body)
            reply = stdio.call("check_action", args)
            assert reply["result"]["isError"] is False
            out["stdio"][gate] = reply["result"]["structuredContent"]
        out["http_server"], out["stdio_server"] = http, stdio
        yield out
    except BaseException:
        http.stop()
        if stdio is not None:
            stdio.stop()
        raise
    assert http.stop() == 0
    assert stdio.finish() == 0


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_envelopes_are_identical_and_correct(run, gate):
    status_expected, verdicts, rules, _, failure_mode = EXPECTED[run["mode"]]
    status, http_env, _ = run["http"][gate]
    mcp_env = run["stdio"][gate]
    assert status == status_expected
    assert canonical_json(http_env) == canonical_json(mcp_env)
    assert_envelope_sane(mcp_env, "check_action")
    verdict, quarantine = verdicts[gate]
    result = mcp_env["result"]
    assert result["verdict"] == verdict and result["quarantined"] is quarantine and result["gate_context"] == gate
    assert rule_names(mcp_env) == rules
    assert result.get("failure_mode") == failure_mode
    assert mcp_env["grants_write_authority"] is False
    assert categories(mcp_env) == EXPECTED[run["mode"]][3]
    escalated = run["mode"] == "escalate"
    assert mcp_env["details"]["requires_human_approval"] is escalated
    assert (result["verdict"] == "escalate") is escalated
    assert result["claim_status"] == ("observed" if escalated else "unverified")
    assert result["deterministic_verdict"] == result["verdict"]


def test_no_marker_anywhere_and_log_lines_present(run):
    http, stdio = run["http_server"], run["stdio_server"]
    # The injected evaluator's exception message carries a marker; it must not surface in any output.
    texts = [http.stderr, stdio.stderr, *[raw.decode("latin-1") for raw in http.transcript], *stdio.stdout_lines]
    for text in texts:
        for marker in MARKERS:
            assert marker not in text and marker.lower() not in text.lower()
    codes = EXPECTED[run["mode"]][3]
    for server in (http, stdio):
        requests = [line for line in server.log_lines() if line["event"] == "request"]
        assert len(requests) == 2
        assert [line["codes"] for line in requests] == [codes, codes]
        assert [line["verdict"] for line in requests] == [EXPECTED[run["mode"]][1][g][0] for g in ("tool-execution", "proposal")]
