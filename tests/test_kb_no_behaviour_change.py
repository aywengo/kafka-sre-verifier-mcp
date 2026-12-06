"""Loading a knowledge base changes nothing for the five pre-existing tools.

Every shared case of a pre-existing tool is evaluated by a ``Verifier`` that holds the fixture knowledge base and by
one that holds none, with one fixed clock and one expansion of the time tokens. The envelopes must be identical.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from fixture_support import assert_case_expectations, expand, fixed_clock, load_suite
from kb_support import FIXTURE_BUNDLE, ROOT
from ksre_verifier.core import Verifier, canonical_json
from ksre_verifier.kb import KnowledgeBase

FIXTURE_OVERLAY = ROOT / "tests" / "fixtures" / "kb" / "overlay"
NEW_TOOLS = ("lookup_fact_frames", "lookup_kb")
MOMENT = datetime(2026, 3, 1, 12, 0, 0, tzinfo=timezone.utc)
CASES = [c for c in load_suite()["cases"] if c["tool"] not in NEW_TOOLS]


@pytest.fixture(scope="module")
def without_kb() -> Verifier:
    return Verifier(clock=fixed_clock(MOMENT))


@pytest.fixture(scope="module", params=["bundle-and-overlay", "bundle", "overlay"])
def with_kb(request) -> Verifier:
    bundle = FIXTURE_BUNDLE if "bundle" in request.param else None
    overlay = FIXTURE_OVERLAY if "overlay" in request.param else None
    return Verifier(clock=fixed_clock(MOMENT), kb=KnowledgeBase.from_paths(bundle, overlay))


def test_the_guard_covers_every_pre_existing_case():
    assert len(CASES) == 219
    assert {c["tool"] for c in CASES} >= {"check_action", "plan_diagnostics", "check_config", "check_manifest", "check_command"}


def test_every_pre_existing_case_gets_the_same_envelope_with_or_without_a_knowledge_base(with_kb, without_kb):
    for case in CASES:
        arguments = expand(case["arguments"], MOMENT)
        loaded = with_kb.evaluate(case["tool"], arguments)
        plain = without_kb.evaluate(case["tool"], arguments)
        assert canonical_json(loaded) == canonical_json(plain), case["id"]
        assert_case_expectations(loaded, case, arguments)
