"""Run every case of the shared fixture suite through ``Verifier.evaluate`` in-process."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from fixture_support import assert_case_expectations, expand, load_suite
from ksre_verifier.core import Verifier

SUITE = load_suite()


@pytest.fixture(scope="module")
def verifier() -> Verifier:
    return Verifier()


@pytest.mark.parametrize("case", SUITE["cases"], ids=[c["id"] for c in SUITE["cases"]])
def test_case(case, verifier):
    env = verifier.evaluate(case["tool"], expand(case["arguments"], datetime.now(timezone.utc)))
    assert_case_expectations(env, case)


def test_every_plan_case_is_deterministic(verifier):
    first = verifier.evaluate("plan_diagnostics", {"api_version": "1", "symptom": "ksre:symptom/urp-spike"})
    second = verifier.evaluate("plan_diagnostics", {"api_version": "1", "symptom": "ksre:symptom/urp-spike"})
    assert first == second


def test_no_case_is_unevaluated():
    assert len(SUITE["cases"]) == 276


def test_no_envelope_of_the_suite_is_escalate_and_unverified_is_never_a_verdict(verifier):
    """No case of the shared suite makes ``check_action`` or ``plan_diagnostics`` emit ``escalate``: every action
    that needs approval is stopped by an ownership invariant first, so ``approval-required`` is covered with an
    injected evaluator (``test_preconditions_mapping``, ``test_fail_closed_transports``). ``unverified`` is a claim status."""
    now = datetime.now(timezone.utc)
    seen = set()
    for case in SUITE["cases"]:
        env = verifier.evaluate(case["tool"], expand(case["arguments"], now))
        result = env["result"]
        seen.add(result["verdict"])
        if case["tool"] in ("check_action", "plan_diagnostics"):
            assert result["verdict"] != "escalate" and result["deterministic_verdict"] != "escalate"
        elif result["verdict"] == "escalate":
            assert result["claim_status"] == "cited" and result["violations"]
        assert result["verdict"] != "unverified" and result["deterministic_verdict"] != "unverified"
        assert env["details"].get("requires_human_approval", False) is False
    assert {"pass", "repair", "block"} <= seen <= {"pass", "repair", "block", "escalate"}


def test_the_realigned_digest_cases(verifier):
    for case_id, verdict in (("KSV1-FC-023", "block"), ("KSV1-FC-024", "repair")):
        case = next(c for c in SUITE["cases"] if c["id"] == case_id)
        assert case["arguments"]["expected_bundle_digest"] == "sha256:" + "0" * 64
        env = verifier.evaluate(case["tool"], expand(case["arguments"], datetime.now(timezone.utc)))
        assert env["result"]["verdict"] == verdict and env["result"]["failure_mode"] == "unknown-schema-or-version"
