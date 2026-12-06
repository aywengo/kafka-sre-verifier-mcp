"""Stateless evaluation: no mutable object is shared between returned envelopes or with module state."""

from __future__ import annotations

import copy
from datetime import datetime, timezone
from typing import Any

import pytest

from fixture_support import expand, fixed_clock, load_suite
from ksre_verifier import envelope as env_module
from ksre_verifier.core import Verifier, canonical_json

MOMENT = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
CASES = load_suite()["cases"]


def scribble(node: Any) -> int:
    """Mutate every list and dict reachable from ``node`` in place; returns how many were touched."""
    touched = 0
    if isinstance(node, dict):
        for value in list(node.values()):
            touched += scribble(value)
        node["scribble"] = ["scribble"]
        node.clear()
        node["scribble"] = {"scribble": [1]}
        touched += 1
    elif isinstance(node, list):
        for value in list(node):
            touched += scribble(value)
        node.append("scribble")
        node.reverse()
        touched += 1
    return touched


def fresh() -> Verifier:
    return Verifier(clock=fixed_clock(MOMENT))


@pytest.fixture(scope="module")
def reused() -> Verifier:
    return fresh()


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_mutating_a_returned_envelope_changes_no_later_answer(case, reused):
    arguments = expand(case["arguments"], MOMENT)
    expected = canonical_json(fresh().evaluate(case["tool"], copy.deepcopy(arguments)))
    first = reused.evaluate(case["tool"], copy.deepcopy(arguments))
    assert canonical_json(first) == expected
    assert scribble(first) > 0
    assert canonical_json(reused.evaluate(case["tool"], copy.deepcopy(arguments))) == expected
    assert canonical_json(fresh().evaluate(case["tool"], copy.deepcopy(arguments))) == expected


def test_two_envelopes_of_one_call_share_no_container():
    verifier = fresh()
    case = next(c for c in CASES if c["id"] == "KSV1-CA-001")
    a = verifier.evaluate(case["tool"], expand(case["arguments"], MOMENT))
    b = verifier.evaluate(case["tool"], expand(case["arguments"], MOMENT))

    def containers(node: Any) -> list[Any]:
        found = [node] if isinstance(node, (dict, list)) else []
        for child in (node.values() if isinstance(node, dict) else node if isinstance(node, list) else []):
            found += containers(child)
        return found

    ids_a = {id(c) for c in containers(a)}
    assert not ids_a & {id(c) for c in containers(b)}


@pytest.mark.parametrize("tool", ["check_action", "plan_diagnostics"])
@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_the_static_envelopes_are_fresh_on_every_call(tool, gate):
    verifier = fresh()
    expected = canonical_json(fresh()._fallback(tool, gate))
    for _ in range(2):
        envelope = verifier._fallback(tool, gate)
        assert canonical_json(envelope) == expected
        scribble(envelope)
    for code in ("malformed-payload", "payload-too-large"):
        first = env_module.transport_failure_envelope(code, tool, gate)
        want = canonical_json(first)
        scribble(first)
        assert canonical_json(env_module.transport_failure_envelope(code, tool, gate)) == want
    internal = env_module.internal_error_envelope(tool, gate)
    want = canonical_json(internal)
    scribble(internal)
    assert canonical_json(env_module.internal_error_envelope(tool, gate)) == want


def test_the_default_detail_lists_are_never_handed_out():
    defaults = copy.deepcopy((env_module._CHECK_ACTION_DETAILS, env_module._PLAN_DETAILS))
    for tool in ("check_action", "plan_diagnostics"):
        built = env_module.build(tool, {})
        scribble(built)
    assert (env_module._CHECK_ACTION_DETAILS, env_module._PLAN_DETAILS) == defaults
    passed_in = {"missing_collectors": ["x"]}
    built = env_module.build("check_action", {}, **passed_in)
    built["details"]["missing_collectors"].append("y")
    assert passed_in == {"missing_collectors": ["x"]}


def test_the_tool_descriptors_are_fresh_copies():
    verifier = fresh()
    expected = canonical_json(fresh().tools())
    first = verifier.tools()
    assert scribble(first) > 0
    assert canonical_json(verifier.tools()) == expected
    assert canonical_json(fresh().tools()) == expected
