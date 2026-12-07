"""The block floor of ``evaluate_risk`` on the HTTP transport's own decoded-body rejections.

Over stdio a request beyond a decoding limit goes through ``Verifier.evaluate`` (stage 2) and is floored. Over HTTP the
handler answers it itself (``Handler._reject``); it must apply the same floor, so both transports give one envelope.
"""

from __future__ import annotations

import json

import pytest

from risk_support import det_result
from risk_transport_support import Pair
from test_http_handler_robustness import _exchange, _post, _split
from ksre_verifier import envelope as env
from ksre_verifier import http_loopback
from ksre_verifier.core import Verifier, canonical_json, floor_envelope
from ksre_verifier.decode import MAX_BYTES
from ksre_verifier.envelope import TOOL_EVALUATE_RISK, transport_failure_envelope, validate_envelope

GATES = ["proposal", "tool-execution"]
CLAIMS = ["verdict", "deterministic_verdict"]
ROUTE = "/v1/evaluate-risk"


def _claim(word: str) -> dict:
    return {word: "block"}


def _nested(levels: int) -> list:
    value: list = []
    for _ in range(levels - 1):
        value = [value]
    return value


def _depth_request(gate: str, claim: dict | None) -> dict:
    """33 levels of nesting in total (the top-level object is level 1): one beyond the limit."""
    arguments = {"api_version": "1", "gate_context": gate, "nest": _nested(32)}
    if claim is not None:
        arguments["deterministic_result"] = claim
    return arguments


def _size_body(gate: str, claim: dict) -> bytes:
    """A body of at most MAX_BYTES whose compact re-serialisation is larger: ``1e1`` (3 bytes) becomes ``10.0`` (4)."""
    head = json.dumps({"api_version": "1", "gate_context": gate, "deterministic_result": claim}, separators=(",", ":"))[:-1]
    count = (MAX_BYTES - len(head) - len(',"filler":[]}')) // 4
    body = (head + ',"filler":[' + ",".join(["1e1"] * count) + "]}").encode()
    assert len(body) <= MAX_BYTES
    assert len(json.dumps(json.loads(body), separators=(",", ":")).encode()) > MAX_BYTES
    return body


@pytest.fixture(scope="module")
def pair(tmp_path_factory):
    started = Pair(tmp_path_factory.mktemp("reject-floor"), "reject-floor", [])
    yield started
    started.stop()


def _repair_builder():
    """A schema-valid, non-block ``evaluate_risk`` answer for the proposal gate, in place of the static envelope."""
    envelope = env.missing_precondition(TOOL_EVALUATE_RISK, "proposal", "malformed-payload")
    assert validate_envelope(envelope) and envelope["result"]["verdict"] == "repair"

    def build(code, tool=None, gate=None, **_extra):
        return json.loads(canonical_json(envelope))

    return build


def _post_in_process(tool_route: str, arguments, capsys=None):
    raw = _post(tool_route, json.dumps(arguments).encode())
    status_line, envelope = _split(_exchange(Verifier(), raw))
    return int(status_line.split()[1]), envelope


# ------------------------------------------------------------------------------------------------ a. parity


def _check_parity(pair, http_status, http_envelope, arguments, status):
    assert http_status == status
    in_process = Verifier().evaluate(TOOL_EVALUATE_RISK, arguments)
    over_stdio = pair.call_stdio(TOOL_EVALUATE_RISK, arguments)
    assert canonical_json(http_envelope) == canonical_json(in_process) == canonical_json(over_stdio)
    assert validate_envelope(http_envelope)
    assert http_envelope["tool"] == TOOL_EVALUATE_RISK
    assert http_envelope["result"]["verdict"] == "block"


@pytest.mark.parametrize("gate", GATES)
@pytest.mark.parametrize("claim", CLAIMS)
def test_depth_limit_answer_is_the_same_block_on_both_transports(pair, gate, claim):
    arguments = _depth_request(gate, _claim(claim))
    status, envelope = pair.call_http(TOOL_EVALUATE_RISK, arguments)
    _check_parity(pair, status, envelope, arguments, 400)
    assert envelope["result"]["gate_context"] == gate


@pytest.mark.parametrize("gate", GATES)
@pytest.mark.parametrize("claim", CLAIMS)
def test_size_limit_answer_is_the_same_block_on_both_transports(pair, gate, claim):
    body = _size_body(gate, _claim(claim))
    status, _, raw = pair.http.request("POST", ROUTE, body, {"Content-Type": "application/json"})
    _check_parity(pair, status, json.loads(raw), json.loads(body), 413)


# ------------------------------------------------------------------------------------------ b. wiring proof


@pytest.mark.parametrize("claim", CLAIMS)
def test_reject_floors_a_non_block_static_answer_when_the_request_claims_block(monkeypatch, claim):
    monkeypatch.setattr(http_loopback, "transport_failure_envelope", _repair_builder())
    status, envelope = _post_in_process(ROUTE, _depth_request("proposal", _claim(claim)))
    assert status == 400
    assert validate_envelope(envelope) and envelope["tool"] == TOOL_EVALUATE_RISK
    assert envelope["result"]["verdict"] == "block" and envelope["result"]["gate_context"] == "proposal"


def test_reject_leaves_the_static_answer_alone_when_the_request_does_not_claim_block(monkeypatch):
    builder = _repair_builder()
    monkeypatch.setattr(http_loopback, "transport_failure_envelope", builder)
    for claim in (None, {"verdict": "pass"}, {"verdict": "repair"}):
        status, envelope = _post_in_process(ROUTE, _depth_request("proposal", claim))
        assert status == 400
        assert envelope == builder("malformed-payload") and envelope["result"]["verdict"] == "repair"


def test_the_floored_answer_is_the_one_that_is_logged(monkeypatch, capsys):
    monkeypatch.setattr(http_loopback, "transport_failure_envelope", _repair_builder())
    _post_in_process(ROUTE, _depth_request("proposal", _claim("verdict")))
    lines = [json.loads(line) for line in capsys.readouterr().err.splitlines() if line.strip().startswith("{")]
    rejected = [line for line in lines if line.get("event") == "rejected"]
    assert len(rejected) == 1 and rejected[0]["verdict"] == "block"


# -------------------------------------------------------------------------------- c. only evaluate_risk


def test_check_action_is_not_floored_by_reject(monkeypatch):
    builder = _repair_builder()
    monkeypatch.setattr(http_loopback, "transport_failure_envelope", builder)
    status, envelope = _post_in_process("/v1/check-action", _depth_request("proposal", _claim("verdict")))
    assert status == 400
    assert envelope == builder("malformed-payload") and envelope["result"]["verdict"] == "repair"


def test_check_action_over_the_depth_limit_gets_the_ordinary_static_envelope():
    status, envelope = _post_in_process("/v1/check-action", _depth_request("proposal", _claim("verdict")))
    assert status == 400 and envelope == transport_failure_envelope("malformed-payload", "check_action", "proposal")


# ---------------------------------------------------------------------- d. fallback of floor_envelope


@pytest.mark.parametrize("gate", GATES)
def test_the_last_resort_answer_of_floor_envelope_is_block_in_every_gate(monkeypatch, gate):
    repair = env.missing_precondition(TOOL_EVALUATE_RISK, "proposal", "malformed-payload")
    repair["result"]["gate_context"] = gate
    arguments = {"deterministic_result": {"verdict": "block"}, "gate_context": gate}
    monkeypatch.setattr("ksre_verifier.core.validate_envelope", lambda envelope: False)
    answer = floor_envelope(repair, arguments)
    assert validate_envelope(answer)  # the real validator, not the patched one in core
    assert answer["tool"] == TOOL_EVALUATE_RISK
    assert answer["result"]["gate_context"] == gate
    assert answer["result"]["verdict"] == "block"


def test_the_fallback_is_the_strict_static_envelope_of_the_gate():
    for gate in GATES:
        assert transport_failure_envelope("malformed-payload", TOOL_EVALUATE_RISK, gate)["result"]["verdict"] == "block"


@pytest.mark.parametrize("arguments", [None, [], ["block"], "block", {"deterministic_result": "block"}, {"deterministic_result": ["block"]}])
def test_floor_envelope_does_not_raise_for_hostile_arguments(arguments):
    repair = env.missing_precondition(TOOL_EVALUATE_RISK, "proposal", "malformed-payload")
    assert floor_envelope(repair, arguments) == repair
    assert floor_envelope({"result": None}, arguments) == {"result": None}
    assert floor_envelope(None, {"deterministic_result": det_result("block", "proposal")}) is None


# --------------------------------------------------------------------------------- e. early-error path


@pytest.mark.parametrize(
    "raw, status_line",
    [
        (b"GET /KSRE-EARLY HTTP/9.9\r\nHost: 127.0.0.1\r\n\r\n", b"HTTP/1.0 400 Bad Request"),
        (b"NONSENSE\r\n\r\n", b"HTTP/1.0 400 Bad Request"),
        (b"FETCH /v1/evaluate-risk HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", b"HTTP/1.0 405 Method Not Allowed"),
    ],
)
def test_an_early_stdlib_error_gets_its_static_envelope(raw, status_line):
    got_line, envelope = _split(_exchange(Verifier(), raw))
    assert got_line.split()[1] == status_line.split()[1]
    assert envelope["result"]["verdict"] == "block" and validate_envelope(envelope)
    assert envelope == transport_failure_envelope("malformed-payload")
