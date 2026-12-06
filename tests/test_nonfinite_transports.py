"""Non-finite numbers are NOT handled alike by the two transports (contract 2.3); this pins what each does.

HTTP decodes ``NaN``, ``Infinity`` and ``-Infinity``, and the common limits answer 400 with the gate of
the request. The MCP SDK re-serialises the request arguments before the verifier sees them and turns
every one of them into ``null``, so over MCP the request is evaluated with ``null`` in that place.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from fixture_support import base_args
from ksre_verifier.core import Verifier, canonical_json
from transport_harness import HttpServer, RawStdio

LITERALS = ["NaN", "Infinity", "-Infinity"]
JSON = {"Content-Type": "application/json"}


def build(literal: str, gate: str, where: str):
    """A check_action request whose ``where`` position holds ``literal``; also returns the same request with ``null``."""
    args = base_args(datetime.now(timezone.utc))
    args["gate_context"] = gate
    placeholder = "KSRE-NONFINITE-PLACEHOLDER"
    if where == "urp_count":
        args["evidence"][3]["urp_count"] = placeholder
    elif where == "broker_id":
        args["target"]["broker_id"] = placeholder
    else:
        args["evidence"][3]["free_form_number"] = placeholder
    text = json.dumps(args).replace(f'"{placeholder}"', literal)
    args_null = json.loads(json.dumps(args).replace(f'"{placeholder}"', "null"))
    return text, args_null


@pytest.fixture(scope="module")
def http_server(tmp_path_factory):
    server = HttpServer(tmp_path_factory.mktemp("nonfinite-http"))
    try:
        yield server
    finally:
        assert server.stop() == 0


@pytest.fixture(scope="module")
def stdio(tmp_path_factory):
    driver = RawStdio(tmp_path_factory.mktemp("nonfinite-stdio"))
    driver.initialize()
    try:
        yield driver
    finally:
        driver.finish()


def call_mcp(driver: RawStdio, text: str) -> dict:
    driver._next_id += 1
    request_id = driver._next_id
    frame = '{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"check_action","arguments":%s}}\n' % (request_id, text)
    driver.send_raw(frame.encode())
    while True:
        reply = driver.next_frame()
        if reply.get("id") == request_id:
            return reply["result"]["structuredContent"]


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
@pytest.mark.parametrize("where", ["urp_count", "broker_id", "free_form_number"])
@pytest.mark.parametrize("literal", LITERALS)
def test_http_rejects_a_non_finite_number_with_the_gate_of_the_request(http_server, literal, where, gate):
    text, _ = build(literal, gate, where)
    status, _, raw = http_server.request("POST", "/v1/check-action", text.encode(), JSON)
    assert status == 400
    envelope = json.loads(raw)
    assert envelope["result"]["verdict"] == "block" and envelope["result"]["gate_context"] == gate
    assert [v["rule"] for v in envelope["result"]["violations"]] == ["verifier:rule/malformed-payload"]


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
@pytest.mark.parametrize("where", ["urp_count", "broker_id"])
@pytest.mark.parametrize("literal", LITERALS)
def test_mcp_evaluates_a_typed_position_as_null_and_never_passes(stdio, literal, where, gate):
    text, args_null = build(literal, gate, where)
    envelope = call_mcp(stdio, text)
    assert canonical_json(envelope) == canonical_json(Verifier().evaluate("check_action", args_null))  # the value arrived as null
    assert envelope["result"]["verdict"] != "pass"
    assert envelope["result"]["verdict"] == ("repair" if gate == "proposal" else "block")
    assert [v["rule"] for v in envelope["result"]["violations"]] == ["verifier:rule/malformed-payload"]


@pytest.mark.parametrize("literal", LITERALS)
def test_mcp_evaluates_an_untyped_position_as_null_so_it_can_still_be_answered_normally(stdio, literal):
    """The one place where the difference is a real difference: a free-form field is accepted as ``null``."""
    text, args_null = build(literal, "tool-execution", "free_form_number")
    envelope = call_mcp(stdio, text)
    assert canonical_json(envelope) == canonical_json(Verifier().evaluate("check_action", args_null))
    assert envelope["result"]["verdict"] == "pass"
