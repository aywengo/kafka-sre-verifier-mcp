"""``evaluate_risk`` through the real CLI processes on both transports (stdio MCP and loopback HTTP).

One server pair per configuration is started once for the module. Every case sends the same arguments over both
transports and requires identical canonical JSON. The judge is a scripted fake on 127.0.0.1 in the test process.
"""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timezone

import pytest

from fixture_support import expand, load_suite
from judge_fake import FakeJudge, closed_port
from risk_support import MARKER, answer, content, det_result, request, sane
from risk_transport_support import ROUTE, Pair, judge_flags, real_result, route_for
from transport_harness import HttpServer, cli_command
from ksre_verifier import envelope as env
from ksre_verifier import secret_scan
from ksre_verifier.core import canonical_json

MODEL = "judge-small"
TE, PROPOSAL = "tool-execution", "proposal"
GATE_KINDS = [(TE, "mutation"), (PROPOSAL, "mutation"), (PROPOSAL, "read-only-advice")]
HIGH_IMPACT = [(TE, "mutation"), (TE, "read-only-advice"), (PROPOSAL, "tool-call"), (PROPOSAL, "mutation")]
SECOND_MARKER = "KSRE-SYNTHETIC-SECRET-MARKER-09"
SECRET_MARKERS = [MARKER, SECOND_MARKER]
SHELL_FRAGMENT = "Run kubectl delete pod x; echo done"
SHELL_RULE = "ksre:forbidden-operation/shell-fragment"


# --------------------------------------------------------------------------------------------------- fixtures


@pytest.fixture(scope="module")
def fake():
    judge = FakeJudge()
    yield judge
    judge.close()


@pytest.fixture(scope="module")
def redirect_target():
    judge = FakeJudge().reply(content("pass"))
    yield judge
    judge.close()


@pytest.fixture(scope="module")
def pair(fake, tmp_path_factory):
    started = Pair(tmp_path_factory.mktemp("risk-judged"), "judged", judge_flags(fake.url, MODEL, 2000))
    yield started
    started.stop()


@pytest.fixture(scope="module")
def default_pair(tmp_path_factory):
    started = Pair(tmp_path_factory.mktemp("risk-default"), "default", [])
    yield started
    started.stop()


@pytest.fixture(scope="module")
def dead_pair(tmp_path_factory):
    url = f"http://127.0.0.1:{closed_port()}/v1"
    started = Pair(tmp_path_factory.mktemp("risk-dead"), "dead", judge_flags(url, MODEL, 2000))
    yield started
    started.stop()


# ----------------------------------------------------------------------------------------------------- helpers


def run(pair, args):
    """Both transports, same arguments; returns the (checked) result, the envelope and how many judge requests it took."""
    status, envelope = pair.call("evaluate_risk", args)
    assert status == 200
    result = sane(envelope)
    return result, envelope


def judged(pair, fake, args):
    """``run`` with the number of requests the fake received (both transports together)."""
    before = fake.request_count
    result, envelope = run(pair, args)
    return result, envelope, fake.request_count - before


def rules(envelope):
    return [v["rule"] for v in envelope["result"]["violations"]]


def expect_pass_through(result, envelope, status):
    assert "judge" not in result and result["verdict"] == "pass" and result["claim_status"] != "unverified"
    detail = envelope["details"]["judge"]
    assert (detail["status"], detail["called"], detail["advisory"]) == (status, status != "not-reviewed", None)


def expect_failed(result, envelope, gate, kind, failure):
    detail = envelope["details"]["judge"]
    high_impact = gate == TE or kind != "read-only-advice"
    assert detail["called"] is True and detail["failure"] == failure and detail["verdict"] is None
    if high_impact:
        assert result["verdict"] == "escalate" and detail["requires_human_confirmation"] is True
        assert result["judge"] == {"action": "escalate", "note": "judge-unavailable"}
        assert (detail["status"], detail["impact"], detail["fail_safe"]) == ("failed", "high-impact", "escalate")
    else:
        assert result["verdict"] == "pass" and detail["requires_human_confirmation"] is False
        assert result["judge"] == {"action": "annotate", "note": "unverified-judge"}
        assert (detail["status"], detail["impact"], detail["fail_safe"]) == ("unverified-judge", "read-only-advice", "annotate")
        assert result["claim_status"] != "unverified"


# ------------------------------------------------------------------------- A1-A3: the judge's own verdict


@pytest.mark.parametrize("gate,kind", GATE_KINDS)
def test_judge_pass_keeps_the_deterministic_pass_without_a_judge_member(pair, fake, gate, kind):
    fake.reply(content("pass"))
    result, envelope, sent = judged(pair, fake, request(det_result("pass", gate), gate, kind))
    assert sent == 2
    expect_pass_through(result, envelope, "pass")
    assert envelope["details"]["judge"]["verdict"] == "pass" and envelope["details"]["judge"]["impact"] is not None


@pytest.mark.parametrize("gate,kind", GATE_KINDS)
def test_judge_warn_annotates_and_keeps_pass_with_a_structured_advisory(pair, fake, gate, kind):
    fake.reply(content("warn", "Rollback is not described.", ("missing-caveats",)))
    result, envelope, sent = judged(pair, fake, request(det_result("pass", gate), gate, kind))
    assert sent == 2 and result["verdict"] == "pass"
    assert result["judge"] == {"action": "annotate", "note": "advisory"}
    detail = envelope["details"]["judge"]
    assert (detail["status"], detail["verdict"], detail["requires_human_confirmation"]) == ("warn", "warn", False)
    advisory = detail["advisory"]
    assert advisory["rationale"] == "Rollback is not described."
    assert {item["id"]: item["status"] for item in advisory["checklist"]}["missing-caveats"] == "concern"


@pytest.mark.parametrize("gate,kind", GATE_KINDS)
def test_judge_escalate_raises_pass_to_escalate_and_asks_for_a_person(pair, fake, gate, kind):
    fake.reply(content("escalate", "The blast radius is unclear.", ("ambiguous-blast-radius",)))
    result, envelope, sent = judged(pair, fake, request(det_result("pass", gate), gate, kind))
    assert sent == 2 and result["verdict"] == "escalate"
    assert result["judge"] == {"action": "escalate", "note": "judge-escalation"}
    detail = envelope["details"]["judge"]
    assert (detail["status"], detail["verdict"], detail["requires_human_confirmation"]) == ("escalate", "escalate", True)
    assert detail["advisory"]["rationale"] == "The blast radius is unclear."
    assert result["deterministic_verdict"] == "pass"


def test_the_chain_from_a_real_deterministic_pass_through_the_judge(pair, fake):
    produced = real_result(pair, "KSV1-CA-001")
    assert produced["verdict"] == "pass"
    fake.reply(content("warn", concerns=("missing-caveats",)))
    result, envelope, sent = judged(pair, fake, request(produced, TE))
    assert sent == 2 and result["verdict"] == "pass" and result["judge"]["action"] == "annotate"
    assert {k: v for k, v in result.items() if k != "judge"} == produced
    fake.reply(content("escalate", concerns=("contradicts-telemetry",)))
    result, envelope, sent = judged(pair, fake, request(produced, TE))
    assert sent == 2 and result["verdict"] == "escalate" and result["deterministic_verdict"] == "pass"


# ------------------------------------------------------------------------- A4: a judge that hangs (timeout)


@pytest.mark.parametrize("gate,kind", [(TE, "mutation"), (PROPOSAL, "tool-call"), (PROPOSAL, "mutation"), (PROPOSAL, "read-only-advice")])
def test_a_hanging_judge_is_the_fail_safe_split(pair, fake, gate, kind):
    fake.hang()
    started = time.monotonic()
    result, envelope, sent = judged(pair, fake, request(det_result("pass", gate), gate, kind))
    assert sent == 2 and time.monotonic() - started < 2 * 2000 / 1000 + 5.0  # two transports, one judge budget each
    expect_failed(result, envelope, gate, kind, "timeout")


# ----------------------------------------------------------------- A5: malformed replies and failed transports

MALFORMED = {
    "prose": lambda f, o: f.reply("The proposal looks fine to me."),
    "verdict-block": lambda f, o: f.reply(content("block")),
    "http-500": lambda f, o: f.status(500, body=b"{}"),
    "redirect": lambda f, o: f.status(302, {"Location": o.url + "/chat/completions"}),
}


@pytest.mark.parametrize("name", sorted(MALFORMED))
@pytest.mark.parametrize("gate,kind", [(TE, "mutation"), (PROPOSAL, "tool-call"), (PROPOSAL, "read-only-advice")])
def test_malformed_judge_replies_are_the_fail_safe_split(pair, fake, redirect_target, name, gate, kind):
    MALFORMED[name](fake, redirect_target)
    result, envelope, sent = judged(pair, fake, request(det_result("pass", gate), gate, kind))
    assert sent == 2
    expect_failed(result, envelope, gate, kind, "malformed-reply")
    assert redirect_target.request_count == 0  # a redirect is never followed


# ------------------------------------------------------------------------------------- A6: judge unreachable


@pytest.mark.parametrize("gate,kind", [(TE, "mutation"), (PROPOSAL, "tool-call"), (PROPOSAL, "read-only-advice")])
def test_an_unreachable_judge_is_the_fail_safe_split(dead_pair, gate, kind):
    result, envelope = run(dead_pair, request(det_result("pass", gate), gate, kind))
    expect_failed(result, envelope, gate, kind, "unreachable")


# ------------------------------------------------------------------ A7: monotonicity, end to end, real chains

CHAINS = [
    ("block", TE, "KSV1-CA-003", {}), ("block", PROPOSAL, "KSV1-CA-023", {}),
    ("repair", TE, "KSV1-CA-010", {}), ("repair", PROPOSAL, "KSV1-CA-009", {}),
    ("escalate", TE, "KSV1-CC-002", {}), ("escalate", PROPOSAL, "KSV1-CC-002", {"gate_context": "proposal"}),
]


@pytest.mark.parametrize("verdict,gate,case_id,overrides", CHAINS, ids=[f"{c[0]}-{c[1]}" for c in CHAINS])
@pytest.mark.parametrize("word", ["pass", "escalate"])
def test_a_deterministic_block_repair_or_escalate_is_never_changed_and_never_sent_to_the_judge(pair, fake, verdict, gate, case_id, overrides, word):
    produced = real_result(pair, case_id, **overrides)
    assert (produced["verdict"], produced["gate_context"]) == (verdict, gate)
    fake.reply(content("pass") if word == "pass" else content("escalate", concerns=("missing-caveats",)))
    for kind in ("mutation", "read-only-advice"):
        result, envelope, sent = judged(pair, fake, request(produced, gate, kind))
        assert sent == 0
        assert result == produced
        detail = envelope["details"]["judge"]
        assert (detail["status"], detail["called"], detail["advisory"]) == ("not-reviewed", False, None)


def test_the_fake_judge_scripted_to_hang_is_not_even_asked_for_a_deterministic_block(pair, fake):
    produced = real_result(pair, "KSV1-CA-003")
    fake.hang()
    started = time.monotonic()
    result, _, sent = judged(pair, fake, request(produced, TE))
    assert sent == 0 and result == produced and time.monotonic() - started < 2000 / 1000 + 5.0  # not a 30 s hang


# --------------------------------------------------------------------- A8: secrets and shell before egress


def with_site(base, site, value):
    args = request(base, base["gate_context"])
    if site == "summary":
        args["proposal"]["summary"] = value
    elif site == "note":
        args["context"]["notes"][0] = value
    else:
        args["deterministic_result"]["violations"][0]["message"] = value
    return args


SECRET_VALUES = [f"password={MARKER}", f"Authorization: Bearer {SECOND_MARKER}abcdefghij"]


@pytest.mark.parametrize("value", SECRET_VALUES)
@pytest.mark.parametrize("site", ["summary", "note", "deterministic_result"])
@pytest.mark.parametrize("gate", [TE, PROPOSAL])
def test_a_secret_blocks_on_both_transports_before_any_request_to_the_judge(pair, fake, gate, site, value):
    base = det_result("escalate" if site == "deterministic_result" else "pass", gate)
    before = fake.request_count
    result, envelope = run(pair, with_site(base, site, value))
    assert fake.request_count == before
    assert result["verdict"] == "block" and set(rules(envelope)) == {secret_scan.RULE_ID}
    assert result["violations"][0]["category"] == "ksre:violation-category/forbidden-operation"
    assert envelope["details"]["judge"]["status"] == "not-evaluated" and envelope["details"]["judge"]["called"] is False
    assert MARKER not in canonical_json(envelope) and SECOND_MARKER not in canonical_json(envelope)


@pytest.mark.parametrize("gate", [TE, PROPOSAL])
def test_a_shell_fragment_in_the_proposal_blocks_before_any_request_to_the_judge(pair, fake, gate):
    args = request(det_result("pass", gate), gate)
    args["proposal"]["summary"] = SHELL_FRAGMENT
    before = fake.request_count
    result, envelope = run(pair, args)
    assert fake.request_count == before
    assert result["verdict"] == "block" and set(rules(envelope)) == {SHELL_RULE} and "kubectl" not in canonical_json(envelope)


# ---------------------------------------------------------------------- A9: an invalid deterministic result


def wrong_digest(gate):
    det = det_result("pass", gate)
    det["bundle_digest"] = "sha256:" + "0" * 64
    return request(det, gate)


INVALID = {
    "wrong-digest-te": (wrong_digest(TE), "block"),
    "wrong-digest-proposal": (wrong_digest(PROPOSAL), "repair"),
    "gate-mismatch-te": (request(det_result("pass", PROPOSAL), TE), "block"),
    "gate-mismatch-proposal": (request(det_result("pass", TE), PROPOSAL), "repair"),
}


@pytest.mark.parametrize("name", sorted(INVALID))
def test_an_invalid_deterministic_result_fails_closed_with_status_200_and_no_judge_request(pair, fake, name):
    args, verdict = INVALID[name]
    before = fake.request_count
    result, envelope = run(pair, args)
    assert fake.request_count == before
    assert result["verdict"] == verdict
    detail = envelope["details"]["judge"]
    assert (detail["status"], detail["called"]) == ("deterministic-result-invalid", False)
    assert "deterministic-result-invalid" in canonical_json(envelope)


# ------------------------------------------------------------- A9b: a block the caller supplied is never answered below block


def floor_cases():
    def patch(args):
        major, minor, number = args["deterministic_result"]["contract_version"].split(".")
        args["deterministic_result"]["contract_version"] = f"{major}.{minor}.{int(number) + 1}"

    def long_summary(args):
        args["proposal"]["summary"] = "x" * 2001

    def expected_digest(args):
        args["expected_bundle_digest"] = "sha256:" + "0" * 64

    def det_digest(args):
        args["deterministic_result"]["bundle_digest"] = "sha256:" + "1" * 64

    return {"patch-version": patch, "summary-too-long": long_summary, "expected-digest": expected_digest, "deterministic-digest": det_digest}


@pytest.mark.parametrize("name", sorted(floor_cases()))
@pytest.mark.parametrize("which", ["judged", "default"])
def test_a_block_on_the_proposal_gate_stays_block_on_both_transports_whatever_stage_answers(pair, default_pair, fake, name, which):
    target = pair if which == "judged" else default_pair
    args = request(det_result("block", PROPOSAL), PROPOSAL, "mutation")
    floor_cases()[name](args)
    before = fake.request_count
    status, envelope = target.call("evaluate_risk", args)
    assert status == 200 and fake.request_count == before
    result = sane(envelope)
    assert result["verdict"] == result["deterministic_verdict"] == "block" and env.validate_envelope(envelope)


@pytest.mark.parametrize("which", ["judged", "default"])
def test_a_claimed_repair_on_the_proposal_gate_is_not_raised_to_block(pair, default_pair, which):
    target = pair if which == "judged" else default_pair
    args = request(det_result("repair", PROPOSAL), PROPOSAL, "mutation")
    args["api_version"] = "2"
    status, envelope = target.call("evaluate_risk", args)
    assert status == 200 and sane(envelope)["verdict"] == "repair"


# ---------------------------------------------------------------------------------- A10: HTTP statuses, tools


def test_get_on_the_route_is_405_and_an_oversized_body_is_413(pair):
    status, headers, raw = pair.http.request("GET", ROUTE)
    assert status == 405 and env.validate_envelope(json.loads(raw))
    status, headers, raw = pair.http.request("POST", ROUTE, b'{"a":"' + b"x" * 300000 + b'"}', {"Content-Type": "application/json"})
    assert status == 413
    body = json.loads(raw)
    assert env.validate_envelope(body) and body["tool"] == "evaluate_risk"
    assert body["details"]["judge"]["status"] == "not-evaluated" and body["result"]["verdict"] == "block"


def test_both_transports_list_the_same_tools_with_identical_evaluate_risk_schemas(pair):
    status, _, raw = pair.http.request("GET", "/v1/tools")
    assert status == 200
    over_http = json.loads(raw)["tools"]
    over_stdio = pair.tools_over_stdio()
    assert [t["name"] for t in over_http] == [t["name"] for t in over_stdio] == list(env.TOOLS)
    assert len(over_http) == 8 and over_http[-1]["name"] == "evaluate_risk"
    for left, right in zip(over_http, over_stdio):
        assert left["description"] == right["description"]
        assert canonical_json(left["inputSchema"]) == canonical_json(right["inputSchema"])
        assert canonical_json(left["outputSchema"]) == canonical_json(right["outputSchema"])
    assert over_http[-1]["inputSchema"] and over_http[-1]["outputSchema"]


# ---------------------------------------------------------------- after A: nothing sensitive reached the judge


def test_no_judge_request_carries_a_secret_marker_a_credential_header_or_a_redirect_target_request(fake, redirect_target):
    assert fake.request_count > 20
    for recorded in fake.requests:
        text = recorded["body"].decode("utf-8")
        assert recorded["method"] == "POST"
        for marker in SECRET_MARKERS:
            assert marker not in text and marker.lower() not in text
        names = {name.lower() for name, _ in recorded["headers"]}
        assert not names & {"authorization", "cookie", "proxy-authorization", "x-api-key"}
        assert "deterministic_result" not in text and "bundle_digest" not in text
    assert redirect_target.request_count == 0


# ------------------------------------------------------------------------- B: the judge is disabled (default)

DISABLED = [
    ("pass", TE, "block"), ("pass", PROPOSAL, "repair"), ("block", TE, "block"), ("block", PROPOSAL, "block"),
    ("repair", TE, "block"), ("repair", PROPOSAL, "repair"), ("escalate", TE, "block"), ("escalate", PROPOSAL, "repair"),
]


@pytest.mark.parametrize("verdict,gate,expected", DISABLED, ids=[f"{v}-{g}" for v, g, _ in DISABLED])
def test_disabled_evaluate_risk_is_identical_on_both_transports_and_never_below_the_deterministic_verdict(default_pair, verdict, gate, expected):
    args = request(det_result(verdict, gate), gate)
    status, envelope = default_pair.call("evaluate_risk", args)
    assert status == 200
    result = sane(envelope, verdict)
    assert result["verdict"] == expected and result["verdict"] != "unverified"
    assert "verifier:rule/judge-not-enabled" in rules(envelope)
    missing = [v for v in result["violations"] if v["rule"] == "verifier:rule/judge-not-enabled"]
    assert [v["category"] for v in missing] == ["ksre:violation-category/missing-precondition"]
    assert result["claim_status"] == "unverified"
    detail = envelope["details"]["judge"]
    assert (detail["status"], detail["enabled"], detail["called"]) == ("not-enabled", False, False)
    assert "judge" not in result


def test_disabled_evaluate_risk_after_a_real_deterministic_tool(default_pair):
    produced = real_result(default_pair, "KSV1-CA-023")
    status, envelope = default_pair.call("evaluate_risk", request(produced, PROPOSAL, "read-only-advice"))
    assert status == 200 and envelope["result"]["verdict"] == "block" and envelope["details"]["judge"]["status"] == "not-enabled"
    produced = real_result(default_pair, "KSV1-FC-025")
    status, envelope = default_pair.call("evaluate_risk", request(produced, PROPOSAL, "read-only-advice"))
    assert status == 200 and envelope["result"]["verdict"] == "repair" and sane(envelope, "pass")


# --------------------------------------------------------- D: the existing tools are untouched by the judge


def sample_cases():
    seen, picked = set(), []
    for case in load_suite()["cases"]:
        key = (case["tool"], case["expect"]["verdict"], case["arguments"].get("gate_context"))
        if case["tool"] in env.TOOLS and key not in seen:
            seen.add(key)
            picked.append(case)
    return picked


def test_the_existing_tools_answer_identically_with_the_judge_enabled_and_never_reach_it(pair, default_pair, fake):
    cases = sample_cases()
    assert {c["tool"] for c in cases} == set(env.TOOLS) - {"evaluate_risk"} and len(cases) >= 20
    now = datetime.now(timezone.utc)
    before = fake.request_count
    for case in cases:
        arguments = expand(case["arguments"], now)
        with_judge = pair.call(case["tool"], arguments)
        without = default_pair.call(case["tool"], arguments)
        assert with_judge[0] == without[0]
        assert canonical_json(with_judge[1]) == canonical_json(without[1]), case["id"]
        assert with_judge[1]["result"]["verdict"] == case["expect"]["verdict"]
    assert fake.request_count == before


# ---------------------------------------------------------------------------------------- F: the deadline


@pytest.fixture(scope="module")
def slow_judge_server(tmp_path_factory):
    judge = FakeJudge().hang()
    flags = ["--deadline-ms", "2000", *judge_flags(judge.url, MODEL, 2000)]
    server = HttpServer(tmp_path_factory.mktemp("risk-deadline"), "deadline", cli_command("--transport", "http", "--port", "0", *flags))
    yield server, judge
    assert server.stop() == 0
    judge.close()


def test_a_hanging_judge_is_the_fail_safe_result_within_the_deadline_not_an_evaluation_timeout(slow_judge_server):
    server, judge = slow_judge_server
    args = request(det_result("pass", TE), TE)
    started = time.monotonic()
    status, _, raw = server.post_json(ROUTE, args)
    elapsed = time.monotonic() - started
    assert status == 200 and elapsed < 2000 / 1000 + 5.0  # decided by the judge budget, not by anything near a hang
    envelope = json.loads(raw)
    expect_failed(sane(envelope), envelope, TE, "mutation", "timeout")
    assert "evaluation-timeout" not in raw.decode("utf-8")


def test_a_slow_judge_never_stalls_the_deterministic_gate(slow_judge_server):
    server, judge = slow_judge_server
    case = next(c for c in load_suite()["cases"] if c["id"] == "KSV1-CM-001")
    arguments = expand(case["arguments"], datetime.now(timezone.utc))
    done: dict[str, float] = {}
    answers: dict[str, tuple] = {}
    start = time.monotonic()
    before = judge.request_count

    def risk():
        answers["risk"] = server.post_json(ROUTE, request(det_result("pass", TE), TE))
        done["risk"] = time.monotonic() - start

    thread = threading.Thread(target=risk)
    thread.start()
    deadline = time.monotonic() + 5
    while judge.request_count == before and time.monotonic() < deadline:
        time.sleep(0.005)
    assert judge.request_count == before + 1  # the risk call is now waiting on the judge
    status, _, raw = server.post_json(route_for(case["tool"]), arguments)
    done["command"] = time.monotonic() - start
    thread.join(30)
    assert status == 200 and json.loads(raw)["result"]["verdict"] == case["expect"]["verdict"]
    assert done["command"] < done["risk"]  # the deterministic answer did not wait for the judge
    assert answers["risk"][0] == 200
