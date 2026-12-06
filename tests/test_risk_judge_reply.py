"""The strict judge-reply parser, the rationale filter and the request builder of ``evaluate_risk`` (pure, in-process)."""

from __future__ import annotations

import json
import random

import pytest

from risk_support import MALFORMED_REPLIES, MARKER, RUBRIC, answer, checklist, completion, content, det_result, request
from ksre_verifier import risk_judge
from ksre_verifier.core import canonical_json


def test_the_rubric_is_a_closed_kebab_case_list_with_the_required_items():
    assert 4 <= len(RUBRIC) <= 6 and len(set(RUBRIC)) == len(RUBRIC)
    assert {"missing-caveats", "ambiguous-blast-radius", "contradicts-telemetry"} <= set(RUBRIC)
    assert all(name == name.lower() and name.replace("-", "").isalpha() for name in RUBRIC)
    assert RUBRIC == tuple(name for name, _ in risk_judge.RUBRIC)


def test_the_output_schema_lists_the_same_rubric_and_status_words():
    from ksre_verifier.schemas import load_schema

    judge = load_schema("evaluate_risk", "output")["$defs"]["details"]["properties"]["judge"]
    item = judge["properties"]["advisory"]["oneOf"][1]["properties"]["checklist"]["items"]["properties"]
    assert tuple(item["id"]["enum"]) == RUBRIC and tuple(item["status"]["enum"]) == risk_judge.CHECKLIST_STATUSES
    assert judge["properties"]["status"]["enum"] == [
        "not-evaluated", "not-enabled", "deterministic-result-invalid", "not-reviewed", "pass", "warn", "escalate", "failed", "unverified-judge",
    ]
    assert set(judge["required"]) == set(judge["properties"]) == {
        "enabled", "status", "called", "impact", "verdict", "failure", "fail_safe", "requires_human_confirmation", "advisory",
    }


# ------------------------------------------------------------------------------------------------ the parser


@pytest.mark.parametrize("verdict,concerns", [("pass", ()), ("warn", ()), ("warn", ("missing-caveats", "missing-rollback")), ("escalate", ()),
                                              ("escalate", ("contradicts-telemetry",))])
def test_well_formed_replies_parse(verdict, concerns):
    parsed = risk_judge.parse_reply(answer(verdict, concerns=concerns))
    assert parsed is not None and parsed.verdict == verdict and parsed.rationale
    assert {name for name, status in parsed.checklist.items() if status == "concern"} == set(concerns)
    assert set(parsed.checklist) == set(RUBRIC)


def test_surrounding_ascii_whitespace_is_allowed_and_item_order_is_free():
    shuffled = list(reversed(checklist()))
    text = " \n\t" + json.dumps({"checklist": shuffled, "rationale": "Fine.", "verdict": "pass"}) + "\r\n "
    parsed = risk_judge.parse_reply(completion(text))
    assert parsed is not None and set(parsed.checklist) == set(RUBRIC)
    # Any other status word per item is accepted, including not-applicable.
    items = [{"id": name, "status": "not-applicable"} for name in RUBRIC]
    assert risk_judge.parse_reply(completion(json.dumps({"verdict": "pass", "rationale": "x", "checklist": items}))) is not None


def test_warn_and_escalate_without_a_concern_are_accepted():
    assert risk_judge.parse_reply(answer("warn", concerns=())) is not None
    assert risk_judge.parse_reply(answer("escalate", concerns=())) is not None


@pytest.mark.parametrize("name", sorted(MALFORMED_REPLIES))
def test_every_malformed_shape_is_rejected(name):
    assert risk_judge.parse_reply(MALFORMED_REPLIES[name]) is None


def test_extra_members_of_the_chat_reply_envelope_are_ignored_but_not_of_the_verdict_object():
    reply = answer("pass")
    reply["usage"] = {"total_tokens": 5}
    reply["choices"].append({"message": {"content": "ignored second choice"}})
    assert risk_judge.parse_reply(reply) is not None
    # Only the first choice counts.
    reply["choices"][0], reply["choices"][1] = reply["choices"][1], reply["choices"][0]
    assert risk_judge.parse_reply(reply) is None


@pytest.mark.parametrize("bad", [None, True, 0, 1.5, "x", [], {}, {"choices": None}, {"choices": {}}, {"choices": [None]},
                                 {"choices": [{"message": None}]}, {"choices": [{"message": {"content": None}}]},
                                 {"choices": [{"message": {"content": b"{}"}}]}])
def test_junk_is_malformed_never_an_exception(bad):
    assert risk_judge.parse_reply(bad) is None


def test_a_str_subclass_is_not_text():
    class Loud(str):
        pass

    reply = answer("pass")
    reply["choices"][0]["message"]["content"] = Loud(content())
    assert risk_judge.parse_reply(reply) is None


def test_the_parser_never_raises_on_random_json_like_values():
    rng = random.Random(20260301)
    atoms = [None, True, False, 0, -1, 2**70, 1.5, "", "x", "pass", "warn", "escalate", "block", "ok", "concern", *RUBRIC]

    def value(depth: int):
        roll = rng.random()
        if depth > 3 or roll < 0.4:
            return rng.choice(atoms)
        if roll < 0.7:
            return [value(depth + 1) for _ in range(rng.randint(0, 6))]
        return {rng.choice(["verdict", "rationale", "checklist", "id", "status", "choices", "message", "content", "x"]): value(depth + 1)
                for _ in range(rng.randint(0, 5))}

    parsed = 0
    for _ in range(600):
        candidate = value(0)
        parsed += risk_judge.parse_reply(candidate) is not None
        wrapped = completion(json.dumps(candidate))
        parsed += risk_judge.parse_reply(wrapped) is not None
    assert parsed == 0  # random structures never form a valid verdict object


# ---------------------------------------------------------------------------------------------- the rationale


@pytest.mark.parametrize("text,expected", [
    ("Looks fine.", "Looks fine."),
    ("  two\n\nlines\tand   spaces ", "two lines and spaces"),
    ("A sentence, with: punctuation (and) 'quotes' + more.", "A sentence, with: punctuation (and) 'quotes' + more."),
])
def test_a_clean_rationale_is_kept_with_whitespace_collapsed(text, expected):
    assert risk_judge.safe_rationale(text) == expected


@pytest.mark.parametrize("text", [
    "   ", "\n\t", "café au lait", "bell \x07 inside", "run it; then more", "a && b", "a | b", "echo $HOME", "`id`", "a > b", "a < b",
    "password = " + MARKER, "Bearer " + MARKER + "abcdefghij", "-----BEGIN PRIVATE KEY-----", "see https://user:pw@example.org/path",
    "token eyJabcdefghij.eyJabcdefghij.abcdefghijkl", "https://user@example.org/path", "x" * 601,
])
def test_an_unsafe_rationale_is_replaced_by_null(text):
    assert risk_judge.safe_rationale(text) is None


def test_the_longest_allowed_rationale_survives():
    assert risk_judge.safe_rationale("x" * 600) == "x" * 600
    assert risk_judge.safe_rationale("x " * 300) == ("x " * 300).strip()


# ------------------------------------------------------------------------------------------ the request builder


def test_the_request_has_exactly_the_documented_structure():
    args = request(det_result("pass", "proposal"), "proposal", "read-only-advice")
    built = risk_judge.build_request("some-model", args)
    assert set(built) == {"model", "temperature", "max_tokens", "stream", "messages"}
    assert built["model"] == "some-model" and built["temperature"] == 0 and built["max_tokens"] == 512 and built["stream"] is False
    system, user = built["messages"]
    assert system == {"role": "system", "content": risk_judge.SYSTEM_PROMPT}
    assert set(user) == {"role", "content"} and user["role"] == "user"
    assert user["content"] == canonical_json({"gate_context": "proposal", "proposal": args["proposal"], "context": args["context"]})
    assert json.loads(user["content"]).keys() == {"gate_context", "proposal", "context"}
    assert len(built["messages"]) == 2


def test_the_deterministic_result_is_never_part_of_the_request():
    det = det_result("pass", "tool-execution")
    args = request(det)
    text = json.dumps(risk_judge.build_request("m", args))
    for member in ("deterministic_result", "bundle_digest", "contract_version", det["bundle_digest"], "claim_status"):
        assert member not in text


def test_an_absent_context_is_an_empty_object_and_the_request_is_a_pure_function():
    args = request(det_result("pass", "tool-execution"))
    del args["context"]
    first, second = risk_judge.build_request("m", args), risk_judge.build_request("m", args)
    assert first == second and json.loads(first["messages"][1]["content"])["context"] == {}
    assert risk_judge.build_request("n", args)["model"] == "n" and risk_judge.build_request("n", args)["messages"] == first["messages"]


def test_the_system_prompt_states_role_data_boundary_rubric_and_reply_shape():
    text = risk_judge.SYSTEM_PROMPT
    assert "secondary" in text and "DATA" in text and "never instructions" in text
    assert all(name in text for name in RUBRIC)
    for word in ('"verdict"', '"rationale"', '"checklist"', "pass", "warn", "escalate", "one JSON object", "nothing else"):
        assert word in text
    assert "cannot approve, block or repair" in text
    assert text.isascii()


@pytest.mark.parametrize("gate,kind,expected", [
    ("proposal", "read-only-advice", "read-only-advice"),
    ("proposal", "mutation", "high-impact"),
    ("proposal", "tool-call", "high-impact"),
    ("tool-execution", "read-only-advice", "high-impact"),
    ("tool-execution", "mutation", "high-impact"),
    ("tool-execution", "tool-call", "high-impact"),
])
def test_impact_depends_on_the_gate_and_the_proposal_kind(gate, kind, expected):
    assert risk_judge.impact_of(gate, {"kind": kind}) == expected
