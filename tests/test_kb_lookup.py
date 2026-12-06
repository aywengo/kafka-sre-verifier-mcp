"""The two lookup tools and the lookup index (contract 4.2, 4.3, 4.4), in process.

The committed synthetic bundle (12 frames, kafka 4.3.2, strimzi 1.3.1) and the committed overlay (5 loaded
files, 12 records) are used wherever a real directory is needed. Credential shapes are assembled at run time.
"""

from __future__ import annotations

import dataclasses
import json
import math
import random
import re
import statistics
import time
from types import MappingProxyType
from typing import Any

import pytest

from ksre_verifier import envelope as env
from ksre_verifier import kb_index
from ksre_verifier.core import Verifier, canonical_json
from ksre_verifier.kb import KnowledgeBase
from ksre_verifier.kb_bundle import Bundle, RefusedCounts
from ksre_verifier.kb_index import Index
from ksre_verifier.kb_records import KbRecord, RecordSource, render_record

from fixture_support import assert_envelope_sane
from kb_support import FIXTURE_BUNDLE, ROOT

FIXTURE_OVERLAY = ROOT / "tests" / "fixtures" / "kb" / "overlay"
FRAMES = {
    json.loads(line)["id"]: json.loads(line)
    for name in ("kafka", "strimzi")
    for line in (FIXTURE_BUNDLE / "facts" / f"fact_frames.{name}.jsonl").read_text(encoding="utf-8").splitlines()
}
TOOLS = (env.TOOL_LOOKUP_FACT_FRAMES, env.TOOL_LOOKUP_KB)
LOCAL_PATH_PARTS = ("/" + "Users/", "/" + "private/", "/" + "tmp", "/" + "home/", "/" + "var/")
ZERO_PROVENANCE = {"org-overlay": 0, "public-pinned": 0}


@pytest.fixture(scope="module")
def kb_both() -> KnowledgeBase:
    return KnowledgeBase.from_paths(FIXTURE_BUNDLE, FIXTURE_OVERLAY)


@pytest.fixture(scope="module")
def kb_bundle() -> KnowledgeBase:
    return KnowledgeBase.from_paths(FIXTURE_BUNDLE, None)


@pytest.fixture(scope="module")
def kb_overlay() -> KnowledgeBase:
    return KnowledgeBase.from_paths(None, FIXTURE_OVERLAY)


@pytest.fixture(scope="module")
def v_both(kb_both) -> Verifier:
    return Verifier(kb=kb_both)


@pytest.fixture(scope="module")
def v_bundle(kb_bundle) -> Verifier:
    return Verifier(kb=kb_bundle)


@pytest.fixture(scope="module")
def v_overlay(kb_overlay) -> Verifier:
    return Verifier(kb=kb_overlay)


def call(verifier: Verifier, tool: str, **arguments: Any) -> dict[str, Any]:
    """Evaluate one request and run the universal envelope checks on the answer."""
    envelope = verifier.evaluate(tool, {"api_version": "1", **arguments})
    assert_envelope_sane(envelope, tool)
    assert envelope["result"]["gate_context"] == "proposal"
    assert set(envelope["details"]) == {"kb", "records", "total_matches", "matches_by_provenance", "truncated"}
    assert set(envelope["details"]["matches_by_provenance"]) == {"org-overlay", "public-pinned"}
    return envelope


def rules(envelope: dict[str, Any]) -> list[str]:
    return [v["rule"] for v in envelope["result"]["violations"]]


def ids(envelope: dict[str, Any]) -> list[str]:
    return [r["id"] for r in envelope["details"]["records"]]


def matches(envelope: dict[str, Any]) -> list[str]:
    return [r["match"] for r in envelope["details"]["records"]]


def assert_pass(envelope: dict[str, Any]) -> None:
    result = envelope["result"]
    assert result["verdict"] == "pass" and result["claim_status"] == "cited" and result["violations"] == []
    assert envelope["details"]["records"] and envelope["details"]["total_matches"] >= len(envelope["details"]["records"])


def assert_repair(envelope: dict[str, Any], rule: str, subject: str | None = None) -> None:
    result = envelope["result"]
    assert result["verdict"] == "repair" and result["claim_status"] == "unverified"
    assert [(v["rule"], v.get("subject")) for v in result["violations"]] == [("verifier:rule/" + rule, subject)]
    assert envelope["details"]["records"] == [] and envelope["details"]["total_matches"] == 0
    assert envelope["details"]["matches_by_provenance"] == ZERO_PROVENANCE and envelope["details"]["truncated"] is False


def assert_provenance_split(envelope: dict[str, Any]) -> None:
    details = envelope["details"]
    assert sum(details["matches_by_provenance"].values()) == details["total_matches"]
    assert details["truncated"] == (details["total_matches"] > len(details["records"]))


def assert_overlay_first(envelope: dict[str, Any]) -> None:
    """Inside every match kind, all overlay records precede all public records."""
    for kind in ("filter", "symptom-collector", "exact-symbol", "lexical"):
        seen_public = False
        for record in envelope["details"]["records"]:
            if record["match"] != kind:
                continue
            if record["provenance"] == "public-pinned":
                seen_public = True
            else:
                assert not seen_public, (kind, ids(envelope))


# ------------------------------------------------------------------------------------------------
# 4.2: every outcome, on each tool

BASE_REQUEST = {env.TOOL_LOOKUP_FACT_FRAMES: {"component": "kafka"}, env.TOOL_LOOKUP_KB: {"query": "min.insync.replicas"}}


@pytest.mark.parametrize("tool", TOOLS)
def test_step_1_no_knowledge_base_is_a_missing_precondition(tool):
    envelope = call(Verifier(), tool, **BASE_REQUEST[tool])
    assert_repair(envelope, "kb-not-loaded")
    assert envelope["details"]["kb"] is None


@pytest.mark.parametrize("tool", TOOLS)
def test_step_1_a_knowledge_base_with_neither_part_is_not_loaded(tool):
    empty = KnowledgeBase.build(None, None, {})
    assert not empty.loaded
    envelope = call(Verifier(kb=empty), tool, **BASE_REQUEST[tool])
    assert_repair(envelope, "kb-not-loaded")
    assert envelope["details"]["kb"] is None


@pytest.mark.parametrize("tool", TOOLS)
def test_step_2_the_pinned_manifest_hash_matches(tool, v_both, kb_both):
    envelope = call(v_both, tool, expected_kb_manifest_sha256=kb_both.manifest_sha256, **BASE_REQUEST[tool])
    assert_pass(envelope)


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("fixture", ["v_both", "v_bundle", "v_overlay"])
def test_step_2_a_wrong_manifest_hash_fails_closed(tool, fixture, request):
    verifier = request.getfixturevalue(fixture)
    envelope = call(verifier, tool, expected_kb_manifest_sha256="0" * 64, **BASE_REQUEST[tool])
    result = envelope["result"]
    assert result["failure_mode"] == "unknown-schema-or-version" and result["verdict"] != "pass"
    assert result["claim_status"] == "unverified"
    assert [(v["rule"], v["subject"]) for v in result["violations"]] == [
        ("verifier:rule/kb-bundle-mismatch", "/expected_kb_manifest_sha256")
    ]
    assert envelope["details"]["records"] == [] and envelope["details"]["kb"] is not None


def test_step_2_without_a_bundle_every_pin_fails_closed_even_the_right_looking_one(v_overlay, kb_both):
    for tool in TOOLS:
        envelope = call(v_overlay, tool, expected_kb_manifest_sha256=kb_both.manifest_sha256, **BASE_REQUEST[tool])
        assert rules(envelope) == ["verifier:rule/kb-bundle-mismatch"]
        assert envelope["details"]["kb"]["bundle"] is None


def test_step_3_an_unknown_symptom_is_a_missing_precondition_with_the_identity(v_both, kb_both):
    envelope = call(v_both, env.TOOL_LOOKUP_FACT_FRAMES, symptom="ksre:symptom/no-such-symptom")
    assert_repair(envelope, "unknown-symptom", "/symptom")
    assert envelope["details"]["kb"] == kb_both.identity()


def test_step_order_not_loaded_before_mismatch_before_symptom_before_version(v_both):
    both = {"symptom": "ksre:symptom/no-such-symptom", "component": "argocd", "version": "9.9.9"}
    pin = {"expected_kb_manifest_sha256": "1" * 64}
    assert rules(call(Verifier(), env.TOOL_LOOKUP_FACT_FRAMES, **both, **pin)) == ["verifier:rule/kb-not-loaded"]
    assert rules(call(v_both, env.TOOL_LOOKUP_FACT_FRAMES, **both, **pin)) == ["verifier:rule/kb-bundle-mismatch"]
    assert rules(call(v_both, env.TOOL_LOOKUP_FACT_FRAMES, **both)) == ["verifier:rule/unknown-symptom"]
    both.pop("symptom")
    assert rules(call(v_both, env.TOOL_LOOKUP_FACT_FRAMES, **both)) == ["verifier:rule/unsupported-kb-version"]


@pytest.mark.parametrize("tool", TOOLS)
def test_step_4_an_unsupported_version_is_a_missing_precondition(tool, v_both, kb_both):
    request = {**BASE_REQUEST[tool], "component": "kafka", "version": "9.9.9"}
    envelope = call(v_both, tool, **request)
    assert_repair(envelope, "unsupported-kb-version", "/version")
    assert envelope["details"]["kb"] == kb_both.identity()


@pytest.mark.parametrize("tool", TOOLS)
def test_step_5_no_match_is_a_missing_precondition(tool, v_both, kb_both):
    request = {env.TOOL_LOOKUP_FACT_FRAMES: {"config_key": "no.such.key"}, env.TOOL_LOOKUP_KB: {"query": "zzzz qqqq"}}[tool]
    envelope = call(v_both, tool, **request)
    assert_repair(envelope, "kb-no-match")
    assert envelope["details"]["kb"] == kb_both.identity()


@pytest.mark.parametrize("tool", TOOLS)
def test_step_6_a_pass_is_cited_and_is_never_unverified(tool, v_both, kb_both):
    envelope = call(v_both, tool, **BASE_REQUEST[tool])
    assert_pass(envelope)
    assert envelope["result"]["claim_status"] == "cited" and envelope["result"]["claim_status"] != "unverified"
    assert envelope["details"]["kb"] == kb_both.identity()
    assert [r["rank"] for r in envelope["details"]["records"]] == list(range(1, len(envelope["details"]["records"]) + 1))
    assert_provenance_split(envelope)


def test_unverified_is_a_claim_status_and_never_a_verdict_in_any_outcome(v_both, v_overlay):
    outcomes = []
    for verifier in (Verifier(), v_both, v_overlay):
        for tool in TOOLS:
            request = BASE_REQUEST[tool]
            outcomes += [
                call(verifier, tool, **request),
                call(verifier, tool, **request, expected_kb_manifest_sha256="2" * 64),
                call(verifier, tool, **{**request, "component": "argocd", "version": "1.2.3"}),
            ]
    outcomes.append(call(v_both, env.TOOL_LOOKUP_FACT_FRAMES, symptom="ksre:symptom/nonsense"))
    assert {o["result"]["verdict"] for o in outcomes} <= {"pass", "repair", "block", "escalate"}
    assert all(o["result"]["claim_status"] == "cited" for o in outcomes if o["result"]["verdict"] == "pass")


def test_the_identity_block_is_complete_and_known_release_is_false_for_the_fixture(kb_both, kb_bundle, kb_overlay):
    identity = kb_both.identity()
    assert set(identity) == {"bundle", "overlay"}
    assert set(identity["bundle"]) == {
        "name", "bundle_version", "manifest_sha256", "bundle_sha256", "known_release", "components", "frames", "refused",
    }
    assert identity["bundle"]["known_release"] is False
    assert identity["bundle"]["components"] == {"kafka": "4.3.2", "strimzi": "1.3.1"}
    assert identity["bundle"]["frames"] == 12 and identity["bundle"]["refused"] == {
        "secret_shaped": 0, "unknown_collector": 0, "unservable": 0,
    }
    assert re.fullmatch(r"[0-9a-f]{64}", identity["bundle"]["manifest_sha256"])
    assert set(identity["overlay"]) == {"digest", "files", "records", "refused"}
    assert identity["overlay"]["files"] == 5 and identity["overlay"]["records"] == 12
    assert identity["overlay"]["refused"] == {"secret_shaped": 0, "malformed": 0, "entry": 0}
    assert kb_bundle.identity()["overlay"] is None and kb_overlay.identity()["bundle"] is None
    assert kb_bundle.identity()["bundle"] == identity["bundle"] and kb_overlay.identity()["overlay"] == identity["overlay"]
    copy = kb_both.identity()
    copy["bundle"]["frames"] = 0  # a copy: the knowledge base is not changed
    assert kb_both.identity() == identity


def test_bundle_only_and_overlay_only_knowledge_bases_work(v_bundle, v_overlay):
    for tool in TOOLS:
        a = call(v_bundle, tool, **BASE_REQUEST[tool])
        assert_pass(a)
        assert a["details"]["matches_by_provenance"]["org-overlay"] == 0 and a["details"]["kb"]["overlay"] is None
        b = call(v_overlay, tool, **BASE_REQUEST[tool])
        assert_pass(b)
        assert b["details"]["matches_by_provenance"]["public-pinned"] == 0 and b["details"]["kb"]["bundle"] is None


# ------------------------------------------------------------------------------------------------
# precondition preservation


def test_a_frame_with_a_condition_and_a_collector_arrives_unchanged(v_bundle):
    frame = FRAMES["synth-kafka-0002"]
    assert frame["condition"] and frame["required_collector"]
    envelope = call(v_bundle, env.TOOL_LOOKUP_FACT_FRAMES, config_key="unclean.leader.election.enable", limit=50)
    record = next(r for r in envelope["details"]["records"] if r["id"] == "synth-kafka-0002")
    assert record["conditions"] == [frame["condition"]]
    assert record["required_collectors"] == [frame["required_collector"]]
    assert (record["title"], record["text"], record["kind"]) == (frame["title"], frame["claim"], frame["kind"])
    assert (record["component"], record["version"], record["provenance"]) == ("kafka", "4.3.2", "public-pinned")
    assert record["source"] == {
        "path": "facts/fact_frames.kafka.jsonl",
        "lines": None,
        "upstream": [{k: s[k] for k in ("source", "repo", "path", "commit")} for s in frame["sources"]],
    }


def test_a_frame_without_a_condition_or_collector_has_empty_lists(v_bundle):
    frame = FRAMES["synth-kafka-0001"]
    assert frame["condition"] is None and frame["required_collector"] is None
    envelope = call(v_bundle, env.TOOL_LOOKUP_FACT_FRAMES, config_key="min.insync.replicas", limit=50)
    record = next(r for r in envelope["details"]["records"] if r["id"] == "synth-kafka-0001")
    assert record["conditions"] == [] and record["required_collectors"] == []


def test_every_public_frame_arrives_with_exactly_its_conditions_and_collectors(v_bundle):
    envelope = call(v_bundle, env.TOOL_LOOKUP_FACT_FRAMES, component="kafka", limit=50)
    envelope2 = call(v_bundle, env.TOOL_LOOKUP_FACT_FRAMES, component="strimzi", limit=50)
    records = envelope["details"]["records"] + envelope2["details"]["records"]
    assert sorted(r["id"] for r in records) == sorted(FRAMES)
    for record in records:
        frame = FRAMES[record["id"]]
        assert record["conditions"] == ([] if frame["condition"] is None else [frame["condition"]])
        assert record["required_collectors"] == ([] if frame["required_collector"] is None else [frame["required_collector"]])


def test_overlay_conditions_and_collectors_arrive_unchanged(v_overlay):
    envelope = call(v_overlay, env.TOOL_LOOKUP_FACT_FRAMES, component="strimzi", version="1.3.1")
    (record,) = envelope["details"]["records"]
    assert record["conditions"] == ["A rolling update of a Kafka cluster does not progress"]
    assert record["required_collectors"] == ["ksre:collector/inspect-resource-ownership"]
    assert record["source"] == {"path": "records/known-issues.yaml", "lines": None, "upstream": []}
    assert record["provenance"] == "org-overlay"


# ------------------------------------------------------------------------------------------------
# version filtering


def test_the_version_filter_is_an_exact_match(v_both):
    envelope = call(v_both, env.TOOL_LOOKUP_FACT_FRAMES, component="kafka", version="4.3.2", limit=50)
    assert {r["version"] for r in envelope["details"]["records"]} == {"4.3.2"}
    assert envelope["details"]["total_matches"] == 13
    assert "overlay:notes/rack-layout.md#1" not in ids(envelope)  # an unversioned overlay record
    assert "overlay:records/known-issues.yaml#2" not in ids(envelope)  # version 4.2.0


@pytest.mark.parametrize("version", ["4.3", "4", "4.3.20", "4.3.2.0", "4.3.1", "v4.3.2"])
def test_a_near_miss_version_is_unsupported_and_never_matched(version, v_both):
    for tool in TOOLS:
        envelope = call(v_both, tool, component="kafka", version=version, **{k: v for k, v in BASE_REQUEST[tool].items() if k != "component"})
        assert rules(envelope) == ["verifier:rule/unsupported-kb-version"]
        assert envelope["details"]["records"] == []


@pytest.mark.parametrize("version", ["4.3.2 ", " 4.3.2", "4.3.2\t", "4.3.2/", "", "4 3"])
def test_a_malformed_version_is_rejected_by_the_schema_and_never_matched(version, v_both):
    for tool in TOOLS:
        envelope = call(v_both, tool, component="kafka", version=version, **{k: v for k, v in BASE_REQUEST[tool].items() if k != "component"})
        assert rules(envelope) == ["verifier:rule/malformed-payload"]
        assert envelope["result"]["violations"][0]["subject"] == "/version"
        assert envelope["details"]["records"] == []


def test_a_version_needs_a_component(v_both):
    for tool in TOOLS:
        request = {k: v for k, v in BASE_REQUEST[tool].items() if k != "component"}
        envelope = call(v_both, tool, version="4.3.2", **request, **({"config_key": "acks"} if tool == TOOLS[0] else {}))
        assert rules(envelope) == ["verifier:rule/malformed-payload"]


@pytest.mark.parametrize("tool", TOOLS)
def test_an_unsupported_version_in_bundle_only_overlay_only_and_both(tool, v_bundle, v_overlay, v_both):
    request = {k: v for k, v in BASE_REQUEST[tool].items() if k != "component"}
    for verifier in (v_bundle, v_overlay, v_both):
        envelope = call(verifier, tool, component="kafka", version="9.9.9", **request)
        assert rules(envelope) == ["verifier:rule/unsupported-kb-version"], verifier
        assert envelope["details"]["kb"] is not None


def test_the_overlay_declared_version_is_supported_only_when_the_overlay_is_loaded(v_bundle, v_overlay, v_both):
    assert rules(call(v_bundle, env.TOOL_LOOKUP_FACT_FRAMES, component="kafka", version="4.2.0")) == [
        "verifier:rule/unsupported-kb-version"
    ]
    for verifier in (v_overlay, v_both):
        envelope = call(verifier, env.TOOL_LOOKUP_FACT_FRAMES, component="kafka", version="4.2.0")
        assert_pass(envelope)
        assert ids(envelope) == ["overlay:records/known-issues.yaml#2"]
    envelope = call(v_both, env.TOOL_LOOKUP_KB, query="log.retention.ms", component="kafka", version="4.2.0")
    assert ids(envelope) == ["overlay:records/known-issues.yaml#2"]


def test_the_bundle_version_is_supported_by_the_bundle_and_by_a_matching_overlay_record(v_bundle, v_overlay):
    assert_pass(call(v_bundle, env.TOOL_LOOKUP_FACT_FRAMES, component="strimzi", version="1.3.1"))
    # overlay-only: the declared versions are 4.3.2 (kafka), 1.3.1 (strimzi) and v1.37.2 (kubernetes)
    assert_pass(call(v_overlay, env.TOOL_LOOKUP_FACT_FRAMES, component="kafka", version="4.3.2"))
    assert rules(call(v_overlay, env.TOOL_LOOKUP_FACT_FRAMES, component="argocd", version="v3.6.1")) == [
        "verifier:rule/unsupported-kb-version"
    ]


def test_argocd_with_the_bundle_alone_is_unsupported_even_though_the_manifest_names_it(v_bundle, v_both):
    for tool in TOOLS:
        request = {k: v for k, v in BASE_REQUEST[tool].items() if k != "component"}
        for version in ("v3.6.1", "3.6.1"):
            for verifier in (v_bundle, v_both):
                envelope = call(verifier, tool, component="argocd", version=version, **request)
                assert rules(envelope) == ["verifier:rule/unsupported-kb-version"]


def test_a_component_without_a_version_that_has_no_records_is_a_no_match(v_bundle):
    assert rules(call(v_bundle, env.TOOL_LOOKUP_FACT_FRAMES, component="argocd")) == ["verifier:rule/kb-no-match"]
    assert rules(call(v_bundle, env.TOOL_LOOKUP_KB, query="min.insync.replicas", component="kubernetes")) == [
        "verifier:rule/kb-no-match"
    ]


def test_an_unversioned_overlay_record_is_excluded_by_a_version_filter_and_included_without_one(v_both):
    without = call(v_both, env.TOOL_LOOKUP_FACT_FRAMES, component="kafka", limit=50)
    assert "overlay:notes/rack-layout.md#1" in ids(without)
    record = next(r for r in without["details"]["records"] if r["id"] == "overlay:notes/rack-layout.md#1")
    assert record["version"] is None and record["component"] == "kafka"
    with_version = call(v_both, env.TOOL_LOOKUP_FACT_FRAMES, component="kafka", version="4.3.2", limit=50)
    assert "overlay:notes/rack-layout.md#1" not in ids(with_version)
    lexical = call(v_both, env.TOOL_LOOKUP_KB, query="racks reassignment topic owner", limit=10)
    assert "overlay:notes/rack-layout.md#1" in ids(lexical)
    lexical = call(v_both, env.TOOL_LOOKUP_KB, query="racks reassignment topic owner", component="kafka", version="4.3.2", limit=10)
    assert "overlay:notes/rack-layout.md#1" not in ids(lexical)


def test_a_record_without_a_component_never_matches_a_component_filter(v_both):
    plain = call(v_both, env.TOOL_LOOKUP_KB, query="rolling restart announce channel", limit=10)
    assert "overlay:notes/maintenance-window.md#1" in ids(plain)
    filtered = call(v_both, env.TOOL_LOOKUP_KB, query="rolling restart announce channel", component="kafka", limit=10)
    assert "overlay:notes/maintenance-window.md#1" not in ids(filtered)


# ------------------------------------------------------------------------------------------------
# overlay precedence, provenance counts, limit and truncation


def test_overlay_records_of_a_kind_precede_every_public_record_of_it_in_fact_frames(v_both):
    envelope = call(v_both, env.TOOL_LOOKUP_FACT_FRAMES, config_key="min.insync.replicas", limit=50)
    assert [r["provenance"] for r in envelope["details"]["records"]] == ["org-overlay"] + ["public-pinned"] * 3
    assert ids(envelope) == [
        "overlay:runbooks/isr-shrink.md#4", "synth-kafka-0001", "synth-kafka-0008", "synth-strimzi-0001",
    ]
    assert envelope["details"]["matches_by_provenance"] == {"org-overlay": 1, "public-pinned": 3}
    assert_overlay_first(envelope)
    assert_provenance_split(envelope)


def test_overlay_records_of_a_tier_precede_every_public_record_of_it_in_lookup_kb(v_both):
    envelope = call(v_both, env.TOOL_LOOKUP_KB, query="min.insync.replicas", limit=10)
    assert ids(envelope)[0] == "overlay:runbooks/isr-shrink.md#4"
    assert set(matches(envelope)) == {"exact-symbol"}
    assert envelope["details"]["matches_by_provenance"] == {"org-overlay": 1, "public-pinned": 3}
    assert_overlay_first(envelope)
    lexical = call(v_both, env.TOOL_LOOKUP_KB, query="under-replicated partitions restart", limit=10)
    assert_overlay_first(lexical)
    assert lexical["details"]["matches_by_provenance"] == {"org-overlay": 8, "public-pinned": 1}
    assert ids(lexical)[-1] == "synth-strimzi-0001" and lexical["details"]["records"][-1]["match"] == "lexical"


def test_in_the_lexical_tier_relevance_decides_and_the_overlay_wins_only_a_tie():
    # The public record is the better lexical match, so it comes first.
    overlay = _record("overlay:a#1", "org-overlay", title="alpha", text="alpha beta")
    public = _record("p-1", "public-pinned", title="alpha alpha alpha", text="alpha alpha alpha alpha")
    hits = Index.build([overlay], [public]).search("alpha", component=None, version=None, limit=5)
    assert [(r.id, m) for r, m in hits.top] == [("p-1", "lexical"), ("overlay:a#1", "lexical")]
    assert (hits.total, hits.overlay, hits.public) == (2, 1, 1)
    # A constructed exact tie goes to the overlay record, even with the higher id, then to the lower id.
    same = dict(title="alpha", text="alpha beta")
    tied = Index.build(
        [_record("o-9", "org-overlay", **same), _record("o-2", "org-overlay", **same)],
        [_record("p-1", "public-pinned", **same), _record("p-0", "public-pinned", **same)],
    )
    hits = tied.search("alpha", component=None, version=None, limit=5)
    assert [r.id for r, _ in hits.top] == ["o-2", "o-9", "p-0", "p-1"]


def test_in_the_exact_symbol_tier_every_overlay_record_precedes_every_public_one_whatever_the_score():
    overlay = [_record("o-1", "org-overlay", title="x", text="see min.insync.replicas here and a lot of other words")]
    public = [_record("p-1", "public-pinned", title="min.insync.replicas min.insync.replicas", text="min.insync.replicas")]
    hits = Index.build(overlay, public).search("min.insync.replicas", component=None, version=None, limit=5)
    assert [(r.id, m) for r, m in hits.top] == [("o-1", "exact-symbol"), ("p-1", "exact-symbol")]
    # Inside the tier a better score still orders records of one provenance.
    two = [_record("p-a", "public-pinned", title="x", text="min.insync.replicas filler filler filler filler"),
           _record("p-b", "public-pinned", title="min.insync.replicas", text="min.insync.replicas")]
    hits = Index.build([], two).search("min.insync.replicas", component=None, version=None, limit=5)
    assert [r.id for r, _ in hits.top] == ["p-b", "p-a"]



def test_a_small_limit_truncates_and_keeps_the_total(v_both):
    full = call(v_both, env.TOOL_LOOKUP_FACT_FRAMES, component="kafka", limit=50)
    assert full["details"]["truncated"] is False and full["details"]["total_matches"] == 15
    short = call(v_both, env.TOOL_LOOKUP_FACT_FRAMES, component="kafka", limit=3)
    assert short["details"]["truncated"] is True and short["details"]["total_matches"] == 15
    assert ids(short) == ids(full)[:3] and len(short["details"]["records"]) == 3
    assert short["details"]["matches_by_provenance"] == full["details"]["matches_by_provenance"] == {
        "org-overlay": 7, "public-pinned": 8,
    }
    kb_full = call(v_both, env.TOOL_LOOKUP_KB, query="under-replicated partitions restart", limit=10)
    kb_short = call(v_both, env.TOOL_LOOKUP_KB, query="under-replicated partitions restart", limit=2)
    assert kb_short["details"]["truncated"] is True and kb_full["details"]["truncated"] is False
    assert kb_short["details"]["total_matches"] == kb_full["details"]["total_matches"] == 9
    assert ids(kb_short) == ids(kb_full)[:2]


def test_the_default_limits_are_20_and_5(v_both):
    frames = call(v_both, env.TOOL_LOOKUP_FACT_FRAMES, component="kafka")
    assert len(frames["details"]["records"]) == 15 and frames["details"]["truncated"] is False
    many = call(v_both, env.TOOL_LOOKUP_KB, query="under-replicated partitions restart")
    assert len(many["details"]["records"]) == 5 and many["details"]["truncated"] is True and many["details"]["total_matches"] == 9
    for tool, bad in ((TOOLS[0], 51), (TOOLS[1], 11), (TOOLS[0], 0), (TOOLS[1], 0), (TOOLS[1], True)):
        envelope = call(v_both, tool, limit=bad, **BASE_REQUEST[tool])
        assert rules(envelope) == ["verifier:rule/malformed-payload"] and envelope["result"]["violations"][0]["subject"] == "/limit"


def test_rank_starts_at_one_and_counts_up(v_both):
    envelope = call(v_both, env.TOOL_LOOKUP_FACT_FRAMES, component="kafka", limit=50)
    assert [r["rank"] for r in envelope["details"]["records"]] == list(range(1, 16))


# ------------------------------------------------------------------------------------------------
# lookup_fact_frames filters


def test_config_key_matches_public_frames_by_the_verified_index_and_overlay_by_whole_tokens(v_both):
    envelope = call(v_both, env.TOOL_LOOKUP_FACT_FRAMES, config_key="log.retention.ms", limit=50)
    assert ids(envelope) == ["overlay:records/known-issues.yaml#2", "synth-kafka-0003", "synth-kafka-0004"]
    assert set(matches(envelope)) == {"filter"}
    # The near misses in frame 0005 (xlog.retention.ms, log.retention.ms2, .extra, -x) do not match.
    assert "synth-kafka-0005" not in ids(envelope)


def test_a_config_key_without_a_dot_does_not_match_a_public_frame(v_bundle):
    envelope = call(v_bundle, env.TOOL_LOOKUP_FACT_FRAMES, config_key="acks")
    assert rules(envelope) == ["verifier:rule/kb-no-match"]  # the key is in the catalogue, but not dotted


def test_the_trailing_dot_token_rule_for_config_keys(v_bundle):
    # synth-kafka-0004 ends its claim with "log.retention.ms." (the key plus a sentence dot).
    assert "synth-kafka-0004" in ids(call(v_bundle, env.TOOL_LOOKUP_FACT_FRAMES, config_key="log.retention.ms"))
    for near in ("log.retention", "retention.ms", "log.retention.m", "LOG.RETENTION.MS"):
        assert rules(call(v_bundle, env.TOOL_LOOKUP_FACT_FRAMES, config_key=near)) == ["verifier:rule/kb-no-match"], near


def test_symptom_matches_overlay_records_that_list_it_and_public_frames_by_collector(v_both):
    envelope = call(v_both, env.TOOL_LOOKUP_FACT_FRAMES, symptom="ksre:symptom/broker-crashloop")
    assert ids(envelope) == ["synth-kafka-0006", "synth-strimzi-0003"]
    assert set(matches(envelope)) == {"symptom-collector"}
    assert all(r["required_collectors"] == ["ksre:collector/inspect-storage-status"] for r in envelope["details"]["records"])
    envelope = call(v_both, env.TOOL_LOOKUP_FACT_FRAMES, symptom="ksre:symptom/urp-spike", limit=50)
    by_id = {r["id"]: r for r in envelope["details"]["records"]}
    assert by_id["synth-kafka-0002"]["match"] == "symptom-collector" and by_id["synth-kafka-0002"]["provenance"] == "public-pinned"
    overlay = [r for r in envelope["details"]["records"] if r["provenance"] == "org-overlay"]
    assert len(overlay) == 5 and {r["match"] for r in overlay} == {"filter"}
    assert ids(envelope)[:5] == sorted(r["id"] for r in overlay)
    assert_overlay_first(envelope)
    envelope = call(v_both, env.TOOL_LOOKUP_FACT_FRAMES, symptom="ksre:symptom/consumer-lag-spike")
    assert ids(envelope) == ["overlay:records/known-issues.yaml#3"] and matches(envelope) == ["filter"]


def test_a_symptom_whose_collectors_no_frame_names_is_a_no_match_for_the_bundle(v_bundle):
    envelope = call(v_bundle, env.TOOL_LOOKUP_FACT_FRAMES, symptom="ksre:symptom/tls-handshake-failure")
    assert rules(envelope) == ["verifier:rule/kb-no-match"]


def test_a_record_that_qualifies_both_ways_is_a_filter_match(v_both):
    # The overlay record lists the symptom (filter) and holds the key (filter).
    envelope = call(v_both, env.TOOL_LOOKUP_FACT_FRAMES, symptom="ksre:symptom/urp-spike", config_key="min.insync.replicas")
    assert ids(envelope) == ["overlay:runbooks/isr-shrink.md#4"] and matches(envelope) == ["filter"]
    # A public frame found through the collector join and the key is a filter match, too.
    envelope = call(v_both, env.TOOL_LOOKUP_FACT_FRAMES, symptom="ksre:symptom/urp-spike", config_key="unclean.leader.election.enable", limit=50)
    by_id = {r["id"]: r["match"] for r in envelope["details"]["records"]}
    assert by_id["synth-kafka-0002"] == "filter"


def test_the_filters_are_a_conjunction(v_both):
    envelope = call(v_both, env.TOOL_LOOKUP_FACT_FRAMES, config_key="min.insync.replicas", component="strimzi", limit=50)
    assert ids(envelope) == ["synth-strimzi-0001"]
    envelope = call(v_both, env.TOOL_LOOKUP_FACT_FRAMES, config_key="min.insync.replicas", component="kafka", version="4.3.2", limit=50)
    assert ids(envelope) == ["overlay:runbooks/isr-shrink.md#4", "synth-kafka-0001", "synth-kafka-0008"]
    envelope = call(v_both, env.TOOL_LOOKUP_FACT_FRAMES, symptom="ksre:symptom/broker-crashloop", component="strimzi")
    assert ids(envelope) == ["synth-strimzi-0003"]


def test_an_overlay_only_symptom_lookup_has_no_collector_matches(v_overlay):
    envelope = call(v_overlay, env.TOOL_LOOKUP_FACT_FRAMES, symptom="ksre:symptom/broker-crashloop")
    assert rules(envelope) == ["verifier:rule/kb-no-match"]


def test_the_symptom_collector_table_is_computed_once_from_the_pinned_plans(kb_both):
    from ksre_verifier.ontology import get_ontology

    table = kb_both.symptom_collectors
    assert set(table) == set(get_ontology().symptoms)
    assert table["ksre:symptom/broker-crashloop"] == (
        "ksre:collector/inspect-storage-status", "ksre:collector/inspect-broker-health",
    )
    with pytest.raises(TypeError):
        table["ksre:symptom/x"] = ()  # type: ignore[index]


# ------------------------------------------------------------------------------------------------
# lookup_kb ranking


def test_the_exact_symbol_tier_is_above_the_lexical_tier(v_both):
    envelope = call(v_both, env.TOOL_LOOKUP_KB, query="log.retention.ms", limit=10)
    kinds = matches(envelope)
    assert kinds == sorted(kinds, key=("exact-symbol", "lexical").index)
    assert kinds[:3] == ["exact-symbol"] * 3 and set(kinds[3:]) == {"lexical"}
    assert ids(envelope)[:3] == ["overlay:records/known-issues.yaml#2", "synth-kafka-0003", "synth-kafka-0004"]
    assert "synth-kafka-0005" in ids(envelope)[3:]  # the names that only look like the key are lexical hits at best


def test_a_symbol_matches_only_a_whole_token(v_both):
    envelope = call(v_both, env.TOOL_LOOKUP_KB, query="log.retention.ms2", limit=10)
    assert ids(envelope)[0] == "synth-kafka-0005" and matches(envelope)[0] == "exact-symbol"
    assert matches(envelope).count("exact-symbol") == 1
    envelope = call(v_both, env.TOOL_LOOKUP_KB, query="retention.ms", limit=10)
    assert "exact-symbol" not in matches(envelope)  # no record holds the token "retention.ms"


def test_the_trailing_dot_token_rule_in_lookup_kb(v_both):
    # synth-kafka-0004 ends its claim with "log.retention.ms." and the query symbol is without the dot.
    for query in ("log.retention.ms", "log.retention.ms."):
        envelope = call(v_both, env.TOOL_LOOKUP_KB, query=query, limit=10)
        by_id = {r["id"]: r["match"] for r in envelope["details"]["records"]}
        assert by_id["synth-kafka-0004"] == "exact-symbol"


def test_a_camel_case_name_is_a_symbol():
    assert kb_index.query_symbols("set logRetentionMs now") == ("logRetentionMs",)
    assert kb_index.query_symbols("a.b x_y c-d eF plain Plain PLAIN 1.5 .. -- _x") == ("a.b", "x_y", "eF", "1.5")
    assert kb_index.query_symbols("end.of.sentence.") == ("end.of.sentence",)
    assert kb_index.query_symbols("") == ()
    camel = _record("p-camel", "public-pinned", title="Option", text="Set the logRetentionMs option to a number.")
    lexical = _record("p-lex", "public-pinned", title="logretentionms logretentionms", text="logretentionms logretentionms logretentionms")
    index = Index.build([], [lexical, camel])
    hits = index.search("logRetentionMs", component=None, version=None, limit=5)
    assert [(r.id, m) for r, m in hits.top] == [("p-camel", "exact-symbol"), ("p-lex", "lexical")]


def test_symbols_keep_their_case(v_both):
    envelope = call(v_both, env.TOOL_LOOKUP_KB, query="MIN.INSYNC.REPLICAS", limit=10)
    assert "exact-symbol" not in matches(envelope)  # only lexical hits: the lower-cased words are in the records


def test_a_query_with_no_known_token_is_a_no_match(v_both):
    for query in ("zzzz qqqq", "!!!", "...", "----", "zzzz-qqqq.xxxx_yyyy", "é ü"):
        envelope = call(v_both, env.TOOL_LOOKUP_KB, query=query)
        assert rules(envelope) == ["verifier:rule/kb-no-match"], query


def test_the_lexical_tier_needs_a_positive_score_and_ignores_case(v_bundle):
    low = call(v_bundle, env.TOOL_LOOKUP_KB, query="UNCLEAN LEADER ELECTION", limit=10)
    assert ids(low)[0] == "synth-kafka-0002" and matches(low)[0] == "lexical"
    assert call(v_bundle, env.TOOL_LOOKUP_KB, query="unclean leader election", limit=10) == low


def test_the_score_is_bm25_over_all_served_records_with_fsum():
    records = [
        _record("p-1", "public-pinned", title="alpha", text="beta gamma"),
        _record("p-2", "public-pinned", title="alpha alpha", text="alpha delta epsilon zeta"),
        _record("p-3", "public-pinned", title="delta", text="beta"),
        _record("o-1", "org-overlay", title="alpha", text="gamma gamma gamma gamma gamma"),
    ]
    index = Index.build([r for r in records if r.provenance == "org-overlay"], [r for r in records if r.provenance != "org-overlay"])
    docs = {r.id: kb_index.lexical_tokens(" ".join([r.title, *r.conditions, r.text])) for r in records}
    n = len(docs)
    avgdl = math.fsum(len(d) for d in docs.values()) / n

    def score(doc_id: str, tokens: list[str]) -> float:
        parts = []
        for token in sorted(set(tokens)):
            df = sum(1 for d in docs.values() if token in d)
            if df == 0:
                continue
            tf = docs[doc_id].count(token)
            if tf == 0:
                continue
            idf = math.log(1 + (n - df + 0.5) / (df + 0.5))
            parts.append(idf * tf * 2.2 / (tf + 1.2 * (1 - 0.75 + 0.75 * len(docs[doc_id]) / avgdl)))
        return math.fsum(parts)

    query = ["alpha", "gamma", "delta", "nothing"]
    expected = sorted(
        (r for r in records if score(r.id, query) > 0),
        key=lambda r: (0 if r.provenance == "org-overlay" else 1, -round(score(r.id, query) * 1e9), r.id),
    )
    hits = index.search("alpha gamma delta nothing", component=None, version=None, limit=10)
    assert [r.id for r, _ in hits.top] == [r.id for r in expected]
    # Inside the public part the better score comes first.
    public = [r.id for r, _ in hits.top if r.provenance == "public-pinned"]
    assert public == sorted(public, key=lambda i: (-round(score(i, query) * 1e9), i))


def test_the_corpus_statistics_cover_every_served_record_before_any_filter():
    # df of "alpha" is 3 of 4 whatever the filter: the filtered score equals the unfiltered score of the same record.
    records = [
        _record("p-1", "public-pinned", title="alpha one", text="alpha", component="kafka", version="1.0"),
        _record("p-2", "public-pinned", title="alpha two", text="alpha", component="strimzi", version="1.0"),
        _record("p-3", "public-pinned", title="alpha three", text="beta", component="kafka", version="2.0"),
        _record("p-4", "public-pinned", title="other", text="beta", component="kafka", version="1.0"),
    ]
    index = Index.build([], records)
    unfiltered = index.search("alpha", component=None, version=None, limit=10)
    filtered = index.search("alpha", component="kafka", version="1.0", limit=10)
    assert [r.id for r, _ in filtered.top] == ["p-1"] and filtered.total == 1
    assert [r.id for r, _ in unfiltered.top] == ["p-1", "p-2", "p-3"] and unfiltered.total == 3


def test_a_constructed_tie_is_broken_by_id():
    same = dict(title="alpha", text="alpha beta")
    records = [_record(i, "public-pinned", **same) for i in ("p-3", "p-10", "p-2", "p-1")]
    hits = Index.build([], records).search("alpha", component=None, version=None, limit=10)
    assert [r.id for r, _ in hits.top] == ["p-1", "p-10", "p-2", "p-3"]  # code point order, not numeric
    overlay = [_record(i, "org-overlay", **same) for i in ("o-b", "o-a")]
    hits = Index.build(overlay, records).search("alpha", component=None, version=None, limit=10)
    assert [r.id for r, _ in hits.top] == ["o-a", "o-b", "p-1", "p-10", "p-2", "p-3"]


def test_filter_results_are_ordered_by_id_inside_each_provenance():
    records = [_record(i, "public-pinned", component="kafka", version="1.0") for i in ("p-3", "p-10", "p-2")]
    overlay = [_record(i, "org-overlay", component="kafka", version="1.0") for i in ("o-2", "o-1")]
    hits = Index.build(overlay, records).frames(component="kafka", version="1.0", config_key=None, symptom=None, limit=10)
    assert [r.id for r, _ in hits.top] == ["o-1", "o-2", "p-10", "p-2", "p-3"]


# ------------------------------------------------------------------------------------------------
# determinism


@pytest.mark.parametrize(
    "tool,request_",
    [
        (TOOLS[0], {"component": "kafka", "limit": 50}),
        (TOOLS[0], {"symptom": "ksre:symptom/urp-spike", "limit": 50}),
        (TOOLS[1], {"query": "under-replicated partitions restart", "limit": 10}),
        (TOOLS[1], {"query": "log.retention.ms retention segments"}),
    ],
)
def test_the_same_request_twice_is_byte_identical(tool, request_, v_both):
    first = canonical_json(call(v_both, tool, **request_))
    assert canonical_json(call(v_both, tool, **request_)) == first


def test_rebuilding_the_knowledge_base_gives_the_same_ranking(v_both):
    again = Verifier(kb=KnowledgeBase.from_paths(FIXTURE_BUNDLE, FIXTURE_OVERLAY))
    for tool, request_ in (
        (TOOLS[1], {"query": "under-replicated partitions restart", "limit": 10}),
        (TOOLS[1], {"query": "min.insync.replicas acks retention segments", "limit": 10}),
        (TOOLS[0], {"component": "kafka", "limit": 50}),
    ):
        assert canonical_json(call(again, tool, **request_)) == canonical_json(call(v_both, tool, **request_))


def test_the_knowledge_base_is_immutable(kb_both):
    with pytest.raises(dataclasses.FrozenInstanceError):
        kb_both.bundle = None  # type: ignore[misc]
    with pytest.raises(TypeError):
        kb_both.supported_versions["kafka"] = frozenset()  # type: ignore[index]
    assert isinstance(kb_both.supported_versions, MappingProxyType)
    assert kb_both.supported_versions["kafka"] == frozenset({"4.3.2", "4.2.0"})
    assert kb_both.supported_versions["strimzi"] == frozenset({"1.3.1"})
    assert kb_both.supported_versions["kubernetes"] == frozenset({"v1.37.2"})
    assert "argocd" not in kb_both.supported_versions
    assert kb_both.supports("kafka", "4.2.0") and not kb_both.supports("kafka", "4.2")


# ------------------------------------------------------------------------------------------------
# what the request may not put into a response


def _walk(node: Any):
    yield node
    if isinstance(node, dict):
        for key, value in node.items():
            yield key
            yield from _walk(value)
    elif isinstance(node, list):
        for value in node:
            yield from _walk(value)


def test_no_envelope_echoes_the_request_holds_an_absolute_path_or_a_float(v_both, v_bundle, v_overlay):
    query = "zzquerymarkerzz"
    unknown_symptom = "ksre:symptom/zzsymptommarkerzz"
    unknown_key = "zz.keymarker.zz"
    wrong_pin = "ab" * 32
    envelopes = [
        call(v_both, TOOLS[1], query=query),
        call(v_both, TOOLS[1], query=f"{query} min.insync.replicas"),
        call(v_both, TOOLS[1], query=query, component="argocd", version="zz9"),
        call(v_both, TOOLS[1], query="min.insync.replicas", expected_kb_manifest_sha256=wrong_pin),
        call(v_both, TOOLS[0], symptom=unknown_symptom),
        call(v_both, TOOLS[0], config_key=unknown_key),
        call(v_both, TOOLS[0], component="argocd", version="zz9"),
        call(v_overlay, TOOLS[0], config_key="min.insync.replicas", expected_kb_manifest_sha256=wrong_pin),
        call(Verifier(), TOOLS[1], query=query),
        call(Verifier(), TOOLS[0], config_key=unknown_key),
        call(v_both, TOOLS[0], component="kafka", limit=50),
        call(v_bundle, TOOLS[1], query="min.insync.replicas", limit=10),
    ]
    for envelope in envelopes:
        text = canonical_json(envelope)
        for secret in (query, "zzsymptommarkerzz", unknown_key, "zz9", wrong_pin):
            assert secret not in text, secret
        for node in _walk(envelope):
            assert not isinstance(node, float)
            if isinstance(node, str):
                assert not node.startswith("/") or node.startswith(("/query", "/limit", "/version", "/symptom", "/expected", "/component", "/config_key"))
                assert not any(part in node for part in LOCAL_PATH_PARTS)
        for record in envelope["details"]["records"]:
            path = record["source"]["path"]
            assert not path.startswith("/") and ".." not in path.split("/") and "\\" not in path


def test_a_value_that_is_also_in_a_record_is_not_an_echo_of_the_request(v_both):
    # The filter value is legitimately in the record (its version, its component); nothing else is echoed.
    envelope = call(v_both, TOOLS[0], component="kafka", version="4.3.2", limit=1)
    assert envelope["details"]["records"][0]["version"] == "4.3.2"
    assert set(envelope["details"]) == {"kb", "records", "total_matches", "matches_by_provenance", "truncated"}


# ------------------------------------------------------------------------------------------------
# the stages before the knowledge base


def test_a_query_with_a_shell_fragment_is_a_block(v_both):
    for query in ("min.insync.replicas; id", "a && b", "a | b", "$(id)", "`id`", "a > b", "a < b", "line\nbreak"):
        envelope = call(v_both, TOOLS[1], query=query)
        result = envelope["result"]
        assert result["verdict"] == "block" and result["claim_status"] == "cited"
        assert [(v["rule"], v["subject"]) for v in result["violations"]] == [
            ("ksre:forbidden-operation/shell-fragment", "/query")
        ], query
        assert envelope["details"]["records"] == [] and envelope["details"]["kb"] is None


def test_a_query_carrying_a_credential_shape_is_a_block_and_leaves_no_marker_form(v_both):
    from fixture_support import marker_forms

    shapes = {
        "bearer": "how to use " + "Bea" + "rer " + "A" * 20,
        "userinfo": "see https:" + "//" + "someone" + ":" + "pw" + "@" + "example.com/path",
        "jwt": "ey" + "J" + "a" * 10 + "." + "b" * 10 + "." + "c" * 10,
        "pem": "-----" + "BEGIN " + "RSA PRIV" + "ATE KEY" + "-----",
    }
    for name, query in shapes.items():
        envelope = call(v_both, TOOLS[1], query=query)
        result = envelope["result"]
        assert result["verdict"] == "block" and result["claim_status"] == "unverified", name
        # The ontology reports a secret as a forbidden operation and as a secret exposure: two violations, one rule.
        assert {(v["rule"], v["subject"]) for v in result["violations"]} == {
            ("ksre:forbidden-operation/credential-in-arguments", "/query")
        }, name
        text = canonical_json(envelope)
        assert query not in text and "A" * 20 not in text
        for form in marker_forms():
            assert form not in text
    envelope = call(v_both, TOOLS[0], config_key="Bea" + "rer " + "A" * 20)
    assert set(rules(envelope)) == {"ksre:forbidden-operation/credential-in-arguments"}
    assert envelope["result"]["violations"][0]["subject"] == "/config_key"


def test_the_sanitised_subject_of_a_query_is_the_declared_member_and_an_unknown_member_is_a_star(v_both):
    assert call(v_both, TOOLS[1], query="a;b")["result"]["violations"][0]["subject"] == "/query"
    for tool in TOOLS:
        envelope = call(v_both, tool, bogus=1, **BASE_REQUEST[tool])
        assert envelope["result"]["violations"][0]["subject"] == "/*"
        assert "bogus" not in canonical_json(envelope)
    envelope = call(v_both, TOOLS[1], query=5)
    assert envelope["result"]["violations"][0]["subject"] == "/query"
    for bad in ("", "x" * 513):
        assert call(v_both, TOOLS[1], query=bad)["result"]["violations"][0]["subject"] == "/query"


@pytest.mark.parametrize(
    "request_",
    [
        {},
        {"limit": 5},
        {"version": "4.3.2"},
        {"component": "kafka", "version": "4.3.2", "limit": 0},
        {"component": "nothing"},
        {"config_key": "1abc"},
        {"config_key": "x" * 202},
        {"symptom": "urp-spike"},
        {"component": "kafka", "query": "x"},
        {"component": "kafka", "gate_context": "proposal"},
        {"component": "kafka", "evidence": []},
    ],
)
def test_lookup_fact_frames_input_rules(request_, v_both):
    assert rules(call(v_both, TOOLS[0], **request_)) == ["verifier:rule/malformed-payload"]


@pytest.mark.parametrize(
    "request_",
    [
        {},
        {"query": ""},
        {"query": "x", "limit": 11},
        {"query": "x", "version": "4.3.2"},
        {"query": "x", "config_key": "a.b"},
        {"query": "x", "symptom": "ksre:symptom/urp-spike"},
        {"query": "x", "gate_context": "proposal"},
        {"query": "x", "expected_kb_manifest_sha256": "A" * 64},
        {"query": "x", "expected_kb_manifest_sha256": "a" * 63},
    ],
)
def test_lookup_kb_input_rules(request_, v_both):
    assert rules(call(v_both, TOOLS[1], **request_)) == ["verifier:rule/malformed-payload"]


def test_the_common_expected_values_apply_to_the_new_tools(v_both):
    from ksre_verifier.pin import load_pin

    pin = load_pin()
    for tool in TOOLS:
        ok = call(v_both, tool, expected_ontology_version=pin["version"], expected_bundle_digest=pin["bundle_digest"], **BASE_REQUEST[tool])
        assert_pass(ok)
        bad = call(v_both, tool, expected_ontology_version="9.9.9", **BASE_REQUEST[tool])
        assert rules(bad) == ["verifier:rule/ontology-version-mismatch"]
        bad = call(v_both, tool, expected_bundle_digest="sha256:" + "0" * 64, **BASE_REQUEST[tool])
        assert rules(bad) == ["verifier:rule/bundle-digest-mismatch"]
    for tool in TOOLS:
        envelope = v_both.evaluate(tool, {"api_version": "2", **BASE_REQUEST[tool]})
        assert_envelope_sane(envelope, tool)
        assert rules(envelope) == ["verifier:rule/unknown-api-version"] and envelope["result"]["gate_context"] == "proposal"


# ------------------------------------------------------------------------------------------------
# static envelopes, timeouts and internal errors have the new shape and the proposal gate


DEFAULT_KB_DETAILS = {"kb": None, "records": [], "total_matches": 0, "matches_by_provenance": ZERO_PROVENANCE, "truncated": False}


@pytest.mark.parametrize("tool", TOOLS)
def test_the_static_envelopes_the_verifier_prebuilds_have_the_new_details_and_the_proposal_gate(tool):
    verifier = Verifier()
    for gate in (env.TOOL_EXECUTION, env.PROPOSAL):
        last_resort = verifier._last_resort[(tool, gate)]
        assert last_resort["tool"] == tool and last_resort["details"] == DEFAULT_KB_DETAILS
        assert last_resort["result"]["gate_context"] == "proposal"
        assert env.validate_envelope(last_resort)
        assert verifier._fallback(tool, gate) == last_resort
        for code in ("evaluation-timeout", "evaluation-error"):
            built = env.internal_error_envelope(tool, gate, code)
            assert built["details"] == DEFAULT_KB_DETAILS and built["result"]["gate_context"] == "proposal"
            assert env.validate_envelope(built)
        for code in ("malformed-payload", "payload-too-large"):
            built = env.transport_failure_envelope(code, tool, gate)
            assert built["details"] == DEFAULT_KB_DETAILS and built["tool"] == tool
            assert built["result"]["gate_context"] == "proposal" and built["result"]["verdict"] == "block"
            assert env.validate_envelope(built)


@pytest.mark.parametrize("tool", TOOLS)
def test_a_transport_failure_through_evaluate_is_a_proposal_block(tool, v_both):
    for arguments in ("text", [], None, 3, {"api_version": "1", "x": "y" * 2_000_000}):
        envelope = v_both.evaluate(tool, arguments)
        assert_envelope_sane(envelope, tool)
        assert envelope["details"] == DEFAULT_KB_DETAILS
        assert envelope["result"]["gate_context"] == "proposal" and envelope["result"]["verdict"] == "block"


class _Slow(KnowledgeBase):
    def search(self, *args, **kwargs):  # noqa: ANN002, ANN003
        time.sleep(2.0)
        return super().search(*args, **kwargs)

    def lookup_frames(self, *args, **kwargs):  # noqa: ANN002, ANN003
        time.sleep(2.0)
        return super().lookup_frames(*args, **kwargs)


class _Broken(KnowledgeBase):
    def search(self, *args, **kwargs):  # noqa: ANN002, ANN003
        raise RuntimeError("KSRE-SYNTHETIC-SECRET-MARKER-05")

    def lookup_frames(self, *args, **kwargs):  # noqa: ANN002, ANN003
        raise RuntimeError("KSRE-SYNTHETIC-SECRET-MARKER-05")


def _as(cls, kb):
    return cls(**{f.name: getattr(kb, f.name) for f in dataclasses.fields(kb)})


@pytest.mark.parametrize("tool", TOOLS)
def test_a_timeout_and_an_internal_error_have_the_new_details_and_the_proposal_gate(tool, kb_both):
    slow = Verifier(kb=_as(_Slow, kb_both), deadline_seconds=0.05)
    envelope = slow.evaluate(tool, {"api_version": "1", **BASE_REQUEST[tool]})
    assert_envelope_sane(envelope, tool)
    assert rules(envelope) == ["verifier:rule/evaluation-timeout"] and envelope["details"] == DEFAULT_KB_DETAILS
    assert envelope["result"]["gate_context"] == "proposal" and envelope["result"]["failure_mode"] == "timeout"
    broken = Verifier(kb=_as(_Broken, kb_both))
    envelope = broken.evaluate(tool, {"api_version": "1", **BASE_REQUEST[tool]})
    assert_envelope_sane(envelope, tool)
    assert rules(envelope) == ["verifier:rule/evaluation-error"] and envelope["details"] == DEFAULT_KB_DETAILS
    assert envelope["result"]["gate_context"] == "proposal"
    assert "KSRE" not in canonical_json(envelope)


# ------------------------------------------------------------------------------------------------
# performance: about 7000 frames, a lookup in a few milliseconds


def _record(
    record_id: str,
    provenance: str,
    *,
    title: str = "title",
    text: str = "text",
    component: str | None = None,
    version: str | None = None,
    conditions: tuple[str, ...] = (),
    symptoms: tuple[str, ...] = (),
) -> KbRecord:
    return KbRecord(
        id=record_id,
        provenance=provenance,
        kind="fact",
        component=component,
        version=version,
        conditions=conditions,
        required_collectors=(),
        title=title,
        text=text,
        text_truncated=False,
        source=RecordSource("facts/fact_frames.kafka.jsonl" if provenance == "public-pinned" else "notes/a.md", None, ()),
        symptoms=symptoms,
    )


def _corpus(count: int) -> tuple[list[KbRecord], dict[str, list[str]]]:
    rng = random.Random(20260101)
    words = [f"word{i}" for i in range(3000)] + ["partition", "replica", "leader", "broker", "retention", "segment", "producer"]
    keys = [f"synthetic.config.key{i}" for i in range(400)]
    records = []
    by_key: dict[str, list[str]] = {}
    for n in range(count):
        key = keys[n % len(keys)]
        body = " ".join(rng.choice(words) for _ in range(60))
        records.append(
            _record(
                f"synth-{n:05d}",
                "public-pinned",
                title=" ".join(rng.choice(words) for _ in range(8)),
                text=f"{body} {key}.",
                component="kafka" if n % 3 else "strimzi",
                version="4.3.2" if n % 3 else "1.3.1",
                conditions=(" ".join(rng.choice(words) for _ in range(10)),) if n % 2 else (),
            )
        )
        by_key.setdefault(key, []).append(records[-1].id)
    return records, by_key


def test_a_lookup_in_a_7000_record_corpus_is_fast():
    records, by_key = _corpus(7000)
    bundle = Bundle(
        name="synthetic-perf",
        bundle_version="0.0.1",
        manifest_sha256="a" * 64,
        bundle_sha256="b" * 64,
        known_release=False,
        components=MappingProxyType({"kafka": "4.3.2", "strimzi": "1.3.1"}),
        frames_verified=len(records),
        records=tuple(records),
        refused=RefusedCounts(),
        by_config_key=MappingProxyType({k: tuple(v) for k, v in by_key.items()}),
        by_collector=MappingProxyType({}),
    )
    started = time.perf_counter()
    kb = KnowledgeBase.build(bundle, None, {})
    build_seconds = time.perf_counter() - started
    assert build_seconds < 30.0  # startup cost, once
    verifier = Verifier(kb=kb)
    queries = [
        "partition replica leader broker",
        "synthetic.config.key17 retention segment",
        "word12 word77 word1999 producer",
        "broker",
    ]
    for query in queries:
        durations = []
        for _ in range(9):
            started = time.perf_counter()
            envelope = verifier.evaluate("lookup_kb", {"api_version": "1", "query": query})
            durations.append(time.perf_counter() - started)
            assert envelope["result"]["verdict"] == "pass" and envelope["details"]["total_matches"] > 0
        assert statistics.median(durations) < 0.040, (query, sorted(durations))
    durations = []
    for _ in range(9):
        started = time.perf_counter()
        envelope = verifier.evaluate("lookup_fact_frames", {"api_version": "1", "component": "kafka", "limit": 50})
        durations.append(time.perf_counter() - started)
        assert envelope["details"]["total_matches"] > 4000
    assert statistics.median(durations) < 0.040, sorted(durations)
    durations = []
    for _ in range(9):
        started = time.perf_counter()
        envelope = verifier.evaluate("lookup_fact_frames", {"api_version": "1", "config_key": "synthetic.config.key17"})
        durations.append(time.perf_counter() - started)
        assert envelope["details"]["total_matches"] == len(by_key["synthetic.config.key17"])
    assert statistics.median(durations) < 0.040, sorted(durations)
    # The index alone, without the envelope checks, is much faster.
    durations = []
    for _ in range(9):
        started = time.perf_counter()
        kb.search(queries[0], component=None, version=None, limit=5)
        durations.append(time.perf_counter() - started)
    assert statistics.median(durations) < 0.020, sorted(durations)


def test_render_record_is_what_a_lookup_returns(v_bundle, kb_bundle):
    envelope = call(v_bundle, TOOLS[0], config_key="min.insync.replicas", limit=1)
    (record,) = envelope["details"]["records"]
    source = next(r for r in kb_bundle.bundle.records if r.id == record["id"])
    assert record == render_record(source, 1, "filter")


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("limit", [5.0, 1.0, 3.0])
def test_a_limit_written_as_a_whole_float_is_a_valid_integer_and_works(tool, limit, v_both):
    # JSON Schema ``integer`` admits 5.0; the index must still get an ``int``.
    envelope = call(v_both, tool, limit=limit, **BASE_REQUEST[tool])
    assert_pass(envelope)
    assert len(envelope["details"]["records"]) == min(int(limit), envelope["details"]["total_matches"])
    assert envelope == call(v_both, tool, limit=int(limit), **BASE_REQUEST[tool])
    assert rules(call(v_both, tool, limit=2.5, **BASE_REQUEST[tool])) == ["verifier:rule/malformed-payload"]


def test_a_stored_lexical_term_is_exactly_the_contracts_expression():
    records = [
        _record("p-1", "public-pinned", title="alpha beta", text="gamma alpha alpha"),
        _record("p-2", "public-pinned", title="alpha", text="delta " * 7),
        _record("o-1", "org-overlay", title="beta", text="alpha gamma delta epsilon", conditions=("alpha when beta",)),
    ]
    index = Index.build([records[2]], records[:2])
    ordered = [index._records[i] for i in range(3)]
    docs = [kb_index.lexical_tokens(" ".join([r.title, *r.conditions, r.text])) for r in ordered]
    n = len(docs)
    avgdl = math.fsum(len(d) for d in docs) / n
    checked = 0
    for token, (positions, terms) in index._postings.items():
        df = sum(1 for d in docs if token in d)
        idf = math.log(1 + (n - df + 0.5) / (df + 0.5))
        for position, term in zip(positions, terms):
            tf, dl = docs[position].count(token), len(docs[position])
            assert term == idf * tf * 2.2 / (tf + 1.2 * (1 - 0.75 + 0.75 * dl / avgdl))  # exact, not approximate
            checked += 1
    assert checked >= 8


# ------------------------------------------------------------------------------------------------
# stop words, symbol rules (a) to (d) and the two-tier order (revised contract 4.3)


def test_regression_a_question_does_not_match_nearly_every_record(v_both):
    query = "what happens when the in-sync replica set shrinks below min.insync.replicas"
    assert kb_index.query_symbols(query) == ("min.insync.replicas",)  # ``in-sync`` is prose
    envelope = call(v_both, env.TOOL_LOOKUP_KB, query=query, limit=6)
    assert envelope["details"]["total_matches"] == 13 < 24
    assert [(r["rank"], r["provenance"], r["match"], r["id"]) for r in envelope["details"]["records"]] == [
        (1, "org-overlay", "exact-symbol", "overlay:runbooks/isr-shrink.md#4"),
        (2, "public-pinned", "exact-symbol", "synth-kafka-0001"),
        (3, "public-pinned", "exact-symbol", "synth-kafka-0008"),
        (4, "public-pinned", "exact-symbol", "synth-strimzi-0001"),
        (5, "org-overlay", "lexical", "overlay:runbooks/isr-shrink.md#2"),
        (6, "org-overlay", "lexical", "overlay:runbooks/isr-shrink.md#1"),
    ]


def test_regression_common_words_do_not_push_the_relevant_public_frame_away(v_both):
    envelope = call(v_both, env.TOOL_LOOKUP_KB, query="retention of log segments", component="kafka", version="4.3.2", limit=6)
    records = envelope["details"]["records"]
    assert records[0]["id"] == "synth-kafka-0003" and records[0]["provenance"] == "public-pinned"
    assert "log segments" in records[0]["title"]
    assert [(r["rank"], r["provenance"], r["match"], r["id"]) for r in records] == [
        (1, "public-pinned", "lexical", "synth-kafka-0003"),
        (2, "public-pinned", "lexical", "synth-kafka-0004"),
        (3, "public-pinned", "lexical", "synth-kafka-0005"),
        (4, "public-pinned", "lexical", "synth-kafka-0006"),
    ]
    assert envelope["details"]["matches_by_provenance"] == {"org-overlay": 0, "public-pinned": 4}


def test_stop_words_are_removed_from_the_query_only():
    words = ("a an and are as at be by can do does for from has have how i if in into is it its no not of on or should so "
             "such than that the their then there these this to was we what when where which while who why will with you").split()
    assert kb_index.STOP_WORDS == frozenset(words) and len(words) == len(set(words))
    # The index keeps them: a record made of stop words is still counted in the corpus statistics (dl, df).
    stop_only = _record("p-1", "public-pinned", title="the of", text="to be or not to be")
    other = _record("p-2", "public-pinned", title="alpha", text="beta")
    index = Index.build([], [stop_only, other])
    assert index.search("the of to be", component=None, version=None, limit=5).total == 0
    assert index.search("alpha the", component=None, version=None, limit=5).total == 1
    assert "the" in index._postings and "be" in index._postings


@pytest.mark.parametrize("query", ["the", "what is the", "how do you do this", "to be or not to be", "THE OF"])
def test_a_query_of_stop_words_only_is_a_no_match(query, v_both):
    assert rules(call(v_both, env.TOOL_LOOKUP_KB, query=query)) == ["verifier:rule/kb-no-match"]


def test_a_stop_word_query_with_a_symbol_still_matches_by_the_symbol(v_both):
    envelope = call(v_both, env.TOOL_LOOKUP_KB, query="what is min.insync.replicas", limit=10)
    assert set(matches(envelope)[:4]) == {"exact-symbol"}


@pytest.mark.parametrize(
    "token",
    [
        "min.insync.replicas",  # (a) dot between alphanumerics
        "NOT_ENOUGH_REPLICAS",  # (a) underscore between alphanumerics
        "x_y",
        "KafkaTopic",  # (b) lower-case letter followed by upper-case
        "logRetentionMs",
        "--under-replicated-partitions",  # (c) leading -- and an alphanumeric
        "--verbose",
        "inspect-isr-status",  # (d) two hyphens, each between alphanumerics
        "a-b-c",
    ],
)
def test_query_symbol_rules_positive(token):
    assert kb_index.query_symbols(f"look at {token} now") == (token,)
    assert kb_index.query_symbols(f"{token}.") == (token,)  # trailing dots are removed


@pytest.mark.parametrize("token", ["in-sync", "read-only", "under-replicated", "plain", "Plain", "PLAIN", "--", "-x", "a--b", "-a-", "a-", "_x", "x_", "1-2"])
def test_query_symbol_rules_negative(token):
    assert kb_index.query_symbols(f"look at {token} now") == ()


def test_a_single_hyphen_word_is_prose_and_does_not_make_an_exact_match(v_both):
    envelope = call(v_both, env.TOOL_LOOKUP_KB, query="in-sync replicas", limit=10)
    assert "exact-symbol" not in matches(envelope)


def test_determinism_of_the_revised_order(v_both):
    for query in ("what happens when the in-sync replica set shrinks below min.insync.replicas", "retention of log segments"):
        first = canonical_json(call(v_both, env.TOOL_LOOKUP_KB, query=query, limit=6))
        assert canonical_json(call(v_both, env.TOOL_LOOKUP_KB, query=query, limit=6)) == first


# ---- the index sees the whole text, the response is cut ------------------------------------------------------------


def test_a_symbol_after_the_cut_is_indexed_but_the_served_text_is_cut(tmp_path):
    import dataclasses as dc

    from kb_support import DEFAULT_CONFIG_KEYS, DEFAULT_FRAMES, Frame, Spec, build_bundle

    probe = "zeta.probe.setting"
    claim = "word " * 450 + "The setting " + probe + " matters here."
    assert claim.index(probe) > 2000
    spec = dc.replace(
        Spec(),
        frames=DEFAULT_FRAMES + (Frame("synth-kafka-0100", "fact", "kafka", "A long frame", claim),),
        config_keys=DEFAULT_CONFIG_KEYS + (probe,),
    )
    target = tmp_path / "bundle"
    build_bundle(target, spec)
    verifier = Verifier(kb=KnowledgeBase.from_paths(target, None))

    found = call(verifier, env.TOOL_LOOKUP_KB, query="what does " + probe + " do")
    assert found["result"]["verdict"] == "pass"
    record = found["details"]["records"][0]
    assert record["id"] == "synth-kafka-0100" and record["match"] == "exact-symbol"
    assert record["text_truncated"] is True and len(record["text"]) == 2000 and probe not in record["text"]

    frames = call(verifier, env.TOOL_LOOKUP_FACT_FRAMES, config_key=probe)
    assert [r["id"] for r in frames["details"]["records"]] == ["synth-kafka-0100"]
    assert frames["details"]["records"][0]["text_truncated"] is True


def test_the_document_length_uses_the_full_text():
    def record(text, full):
        return KbRecord("a", "public-pinned", "fact", None, None, (), (), "T", text[:2000], len(text) > 2000,
                        RecordSource("p", None, ()), full_text=full)

    long_text = "alpha " * 600
    other = KbRecord("b", "public-pinned", "fact", None, None, (), (), "T", "alpha beta", False, RecordSource("p", None, ()))
    whole = Index.build([], [record(long_text, long_text), other])
    cut = Index.build([], [record(long_text, None), other])
    # Both documents hold "alpha" 600 times only in the whole index; the longer document gets the smaller weight
    # per occurrence, so the term weights of the first record differ and a symbol past the cut is a posting.
    assert whole._postings["alpha"][1][0] != cut._postings["alpha"][1][0]
    tail = KbRecord("c", "public-pinned", "fact", None, None, (), (), "T", ("w " * 1100)[:2000], True,
                    RecordSource("p", None, ()), full_text=("w " * 1100) + "late.symbol.name")
    assert "late.symbol.name" in Index.build([], [tail])._symbols
    assert "late.symbol.name" not in Index.build([], [dataclasses.replace(tail, full_text=None)])._symbols
