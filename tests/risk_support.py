"""Shared helpers of the ``evaluate_risk`` tests: deterministic results, requests, judge replies and a stub judge."""

from __future__ import annotations

import copy
import json
import threading
from typing import Any

from ksre import verdicts

from ksre_verifier import envelope as env
from ksre_verifier import results, risk_judge
from ksre_verifier.core import canonical_json

MARKER = "KSRE-SYNTHETIC-SECRET-MARKER-07"
GATES = ("tool-execution", "proposal")
KINDS = ("tool-call", "mutation", "read-only-advice")
RUBRIC = risk_judge.RUBRIC_IDS
TOOL = "evaluate_risk"
ESCALATE_CODE = "ksre:config-invariant/unclean-leader-election-enabled"
ESCALATE_CATEGORY = "ksre:violation-category/dangerous-default"


def pin() -> str:
    return results.pinned_digest()


# ------------------------------------------------------------------------------------ deterministic results


def det_result(verdict: str, gate: str) -> dict[str, Any]:
    """A valid deterministic result of the given verdict for ``gate``, built with the service's own helpers."""
    if verdict == "pass":
        return results.passed(gate, "observed")
    if verdict == "block":
        return results.forbidden(gate, "ksre:forbidden-operation/shell-fragment", "cited", "/target/name")
    if verdict == "repair":
        return results.ownership_violation(gate, "ksre:ownership-invariant/R3", "deny_and_redirect_to_gitops", "ksre:resource/gitops-kafka-repo")
    if verdict == "escalate":
        return {
            "contract_version": verdicts.contract_version(),
            "bundle_digest": pin(),
            "gate_context": gate,
            "deterministic_verdict": "escalate",
            "verdict": "escalate",
            "violations": [{"code": ESCALATE_CODE, "category": ESCALATE_CATEGORY, "message": "Unclean leader election is enabled.",
                            "rule": ESCALATE_CODE}],
            "claim_status": "cited",
            "quarantined": False,
        }
    raise ValueError(verdict)


def request(det: Any, gate: str = "tool-execution", kind: str = "mutation", **extra: Any) -> dict[str, Any]:
    """A valid ``evaluate_risk`` request around ``det``; ``extra`` replaces or adds top-level members."""
    body: dict[str, Any] = {
        "api_version": "1",
        "gate_context": gate,
        "deterministic_result": det,
        "proposal": {
            "kind": kind,
            "summary": "Raise the retention of the events topic from one day to three days.",
            "action_id": "ksre:action/restart-broker",
            "target": {"kind": "KafkaTopic", "name": "events", "namespace": "kafka"},
            "steps": ["Edit the topic resource in the GitOps repository.", "Wait for the sync."],
        },
        "context": {
            "notes": ["The consumers are idle at night."],
            "telemetry": [
                {"name": "disk.used.percent", "value": 61.5, "observed_at": "2026-03-01T11:59:00Z"},
                {"name": "under.replicated.partitions", "value": 0},
                {"name": "maintenance.window", "value": True},
                {"name": "cluster.state", "value": "stable"},
            ],
        },
    }
    if kind == "read-only-advice":  # advice that describes no action (an action_id or steps would make it high impact)
        del body["proposal"]["action_id"], body["proposal"]["steps"]
    body.update(extra)
    return body


# ------------------------------------------------------------------------------------------- judge replies


def checklist(concerns: tuple[str, ...] = ()) -> list[dict[str, str]]:
    return [{"id": name, "status": "concern" if name in concerns else "ok"} for name in RUBRIC]


def content(verdict: str = "pass", rationale: str = "No concern found in the proposal.", concerns: tuple[str, ...] = ()) -> str:
    return json.dumps({"verdict": verdict, "rationale": rationale, "checklist": checklist(concerns)})


def completion(text: str) -> dict[str, Any]:
    return {"id": "x", "object": "chat.completion", "choices": [{"index": 0, "message": {"role": "assistant", "content": text}}]}


def answer(verdict: str = "pass", **kwargs: Any) -> dict[str, Any]:
    concerns = kwargs.pop("concerns", ("missing-caveats",) if verdict != "pass" else ())
    return completion(content(verdict, concerns=concerns, **kwargs))


#: Reply bodies (already-parsed JSON) that are all malformed, by name.
MALFORMED_REPLIES: dict[str, Any] = {
    "not-an-object": ["x"],
    "no-choices": {"x": 1},
    "empty-choices": {"choices": []},
    "choice-not-object": {"choices": ["x"]},
    "no-message": {"choices": [{}]},
    "content-not-text": {"choices": [{"message": {"content": 7}}]},
    "prose": completion("The proposal looks fine to me."),
    "fenced": completion("```json\n" + content() + "\n```"),
    "prose-around": completion("Sure: " + content()),
    "two-objects": completion(content() + content()),
    "empty": completion(""),
    "array": completion("[" + content() + "]"),
    "extra-key": completion(json.dumps({**json.loads(content()), "extra": 1})),
    "missing-key": completion(json.dumps({"verdict": "pass", "checklist": checklist()})),
    "verdict-block": completion(content("block")),
    "verdict-repair": completion(content("repair")),
    "verdict-unverified": completion(content("unverified")),
    "verdict-upper": completion(content("PASS")),
    "verdict-not-text": completion(json.dumps({"verdict": 1, "rationale": "x", "checklist": checklist()})),
    "pass-with-concern": completion(content("pass", concerns=("missing-caveats",))),
    "short-checklist": completion(json.dumps({"verdict": "pass", "rationale": "x", "checklist": checklist()[:-1]})),
    "duplicate-id": completion(json.dumps({"verdict": "warn", "rationale": "x", "checklist": checklist()[:-1] + [checklist()[0]]})),
    "unknown-id": completion(json.dumps({"verdict": "warn", "rationale": "x", "checklist": checklist()[:-1] + [{"id": "other", "status": "ok"}]})),
    "bad-status": completion(json.dumps({"verdict": "warn", "rationale": "x", "checklist": [{**c, "status": "fine"} for c in checklist()]})),
    "empty-rationale": completion(content(rationale="")),
    "long-rationale": completion(content(rationale="x" * 601)),
    "duplicate-key": completion('{"verdict":"pass","verdict":"escalate","rationale":"x","checklist":' + json.dumps(checklist()) + "}"),
    "nan": completion('{"verdict":"pass","rationale":"x","checklist":' + json.dumps(checklist()) + ',"n":NaN}'),
}


class Kinded(Exception):
    """A judge failure with a ``kind`` (what ``JudgeFailure`` carries)."""

    def __init__(self, kind: str) -> None:
        super().__init__(kind)
        self.kind = kind


class StubJudge:
    """An injected judge object: records every payload; replies with ``response`` or raises ``raises``."""

    def __init__(self, response: Any = None, raises: BaseException | None = None, timeout_ms: int = 300, delay: float = 0.0) -> None:
        self.model = "stub-model"
        self.timeout_ms = timeout_ms
        self.response = response
        self.raises = raises
        self.delay = delay
        self.calls: list[dict[str, Any]] = []

    def post_json(self, payload: dict[str, Any]) -> object:
        self.calls.append(copy.deepcopy(payload))
        if self.delay:
            threading.Event().wait(self.delay)
        if self.raises is not None:
            raise self.raises
        return copy.deepcopy(self.response)


# ------------------------------------------------------------------------------------------------- checks


def sane(envelope: dict[str, Any], verdict_of_input: str | None = None) -> dict[str, Any]:
    """The self-checks every produced ``evaluate_risk`` envelope must pass; returns its ``result``."""
    assert env.validate_envelope(envelope), canonical_json(envelope)
    assert envelope["tool"] == TOOL and envelope["grants_write_authority"] is False
    result, digest = envelope["result"], pin()
    assert verdicts.check_payload(result, expected_digest=digest).ok
    assert verdicts.resolve_reply(result, result["gate_context"], expected_digest=digest) == result
    assert result["verdict"] in ("pass", "escalate", "repair", "block")
    assert result["verdict"] != "unverified"
    assert result["bundle_digest"] == digest
    judge = result.get("judge")
    assert result["verdict"] == verdicts.apply_judge(result["deterministic_verdict"], judge["action"] if judge else None)
    if verdict_of_input is not None:
        assert verdicts.strictest([verdict_of_input, result["verdict"]]) == result["verdict"]
    assert envelope["details"]["judge"]["requires_human_confirmation"] is (result["verdict"] == "escalate")
    return result


def all_strings(node: Any) -> list[str]:
    out: list[str] = []
    if isinstance(node, str):
        out.append(node)
    elif isinstance(node, list):
        for child in node:
            out += all_strings(child)
    elif isinstance(node, dict):
        for key, child in node.items():
            out += [key] + all_strings(child)
    return out
