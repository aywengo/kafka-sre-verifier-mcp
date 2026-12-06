"""The two lookup tools on both real transports with a LOADED knowledge base (real CLI, real stdio and loopback HTTP).

The synthetic bundle and the synthetic overlay are the committed fixtures. For a matrix of requests the stdio MCP
structured result and the HTTP body must be the same canonical JSON, and no envelope may carry an absolute path.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

import pytest

from fixture_support import MARKER_PREFIX, assert_envelope_sane
from kb_support import FIXTURE_BUNDLE, ROOT
from kb_transport_support import Run, run_config
from ksre_verifier.core import Verifier, canonical_json
from ksre_verifier.logging_setup import LOG_KEYS

FIXTURE_OVERLAY = ROOT / "tests" / "fixtures" / "kb" / "overlay"
FF, KB = "lookup_fact_frames", "lookup_kb"
A = {"api_version": "1"}
MANIFEST_SHA256 = hashlib.sha256((FIXTURE_BUNDLE / "manifest.json").read_bytes()).hexdigest()
ALL_TOOLS = [
    "check_action", "plan_diagnostics", "check_config", "check_manifest", "check_command", FF, KB, "evaluate_risk",
]
BOTH_FLAGS = ["--bundle-dir", str(FIXTURE_BUNDLE), "--overlay-dir", str(FIXTURE_OVERLAY)]
NOT_LOADED = "verifier:rule/kb-not-loaded"
NO_MATCH = "verifier:rule/kb-no-match"
UNSUPPORTED = "verifier:rule/unsupported-kb-version"
UNKNOWN_SYMPTOM = "verifier:rule/unknown-symptom"
MISMATCH = "verifier:rule/kb-bundle-mismatch"
MALFORMED = "verifier:rule/malformed-payload"
UNKNOWN_API = "verifier:rule/unknown-api-version"
SHELL = "ksre:forbidden-operation/shell-fragment"
CREDENTIAL = "ksre:forbidden-operation/credential-in-arguments"
PASS = None  # no violation


def credential_value() -> str:
    """A synthetic marker; the key it is sent under (not the value) is what the service rejects."""
    return MARKER_PREFIX + "09"


# (label, tool, arguments, verdict, rules)
MATRIX: list[tuple[str, str, dict[str, Any], str, Any]] = [
    ("ff-component", FF, A | {"component": "kafka"}, "pass", PASS),
    ("ff-component-limit-truncated", FF, A | {"component": "kafka", "limit": 3}, "pass", PASS),
    ("ff-component-version", FF, A | {"component": "kafka", "version": "4.3.2"}, "pass", PASS),
    ("ff-strimzi-version", FF, A | {"component": "strimzi", "version": "1.3.1"}, "pass", PASS),
    ("ff-kubernetes-overlay-only", FF, A | {"component": "kubernetes", "version": "v1.37.2"}, "pass", PASS),
    ("ff-unsupported-version", FF, A | {"component": "kafka", "version": "9.9.9"}, "repair", [UNSUPPORTED]),
    ("ff-config-key", FF, A | {"config_key": "min.insync.replicas"}, "pass", PASS),
    ("ff-config-key-no-match", FF, A | {"config_key": "no.such.key"}, "repair", [NO_MATCH]),
    ("ff-component-no-match", FF, A | {"component": "argocd"}, "repair", [NO_MATCH]),
    ("ff-symptom", FF, A | {"symptom": "ksre:symptom/urp-spike"}, "pass", PASS),
    ("ff-symptom-overlay-only", FF, A | {"symptom": "ksre:symptom/consumer-lag-spike"}, "pass", PASS),
    ("ff-unknown-symptom", FF, A | {"symptom": "ksre:symptom/nope"}, "repair", [UNKNOWN_SYMPTOM]),
    ("ff-manifest-mismatch", FF, A | {"component": "kafka", "expected_kb_manifest_sha256": "0" * 64}, "repair", [MISMATCH]),
    ("ff-manifest-match", FF, A | {"component": "kafka", "expected_kb_manifest_sha256": MANIFEST_SHA256}, "pass", PASS),
    ("ff-malformed-no-filter", FF, A, "repair", [MALFORMED]),
    ("ff-unknown-api-version", FF, {"api_version": "2", "component": "kafka"}, "repair", [UNKNOWN_API]),
    ("ff-credential-key", FF, A | {"component": "kafka", "passphrase": credential_value()}, "block", [CREDENTIAL, CREDENTIAL]),
    ("kb-exact-symbol", KB, A | {"query": "min.insync.replicas"}, "pass", PASS),
    ("kb-lexical-limit-truncated", KB, A | {"query": "under replicated partitions", "limit": 2}, "pass", PASS),
    ("kb-component-filter", KB, A | {"query": "rack", "component": "kafka"}, "pass", PASS),
    ("kb-version-filter", KB, A | {"query": "retention", "component": "kafka", "version": "4.2.0"}, "pass", PASS),
    ("kb-no-match", KB, A | {"query": "nothing matches zzqq"}, "repair", [NO_MATCH]),
    ("kb-unsupported-version", KB, A | {"query": "retention", "component": "kafka", "version": "3.0.0"}, "repair", [UNSUPPORTED]),
    ("kb-manifest-mismatch", KB, A | {"query": "retention", "expected_kb_manifest_sha256": "0" * 64}, "repair", [MISMATCH]),
    ("kb-manifest-match", KB, A | {"query": "retention", "expected_kb_manifest_sha256": MANIFEST_SHA256}, "pass", PASS),
    ("kb-shell-fragment-comparison", KB, A | {"query": "replicas > 3"}, "block", [SHELL]),
    ("kb-shell-fragment-semicolon", KB, A | {"query": "isr; restart"}, "block", [SHELL]),
    ("kb-credential-query", KB, A | {"query": "admin password = " + credential_value()}, "block", [CREDENTIAL, CREDENTIAL]),
    ("kb-malformed-missing-query", KB, A, "repair", [MALFORMED]),
    ("kb-malformed-version-without-component", KB, A | {"query": "isr", "version": "4.3.2"}, "repair", [MALFORMED]),
    ("kb-unknown-api-version", KB, {"api_version": "2", "query": "isr"}, "repair", [UNKNOWN_API]),
]
LABELS = [row[0] for row in MATRIX]
REQUESTS = [(row[1], row[2]) for row in MATRIX]


def violation_rules(env: dict[str, Any]) -> list[str]:
    return [v["rule"] for v in env["result"]["violations"]]


def assert_no_local_path(run: Run, *directories: object) -> None:
    for text in run.every_text():
        for directory in directories:
            assert str(directory) not in text
        assert str(ROOT) not in text
        for part in ("/" + "Users/", "/" + "private/", "/" + "home/"):
            assert part not in text


def assert_relative(path: str) -> None:
    assert path and not path.startswith("/") and "\\" not in path
    assert ".." not in path.split("/")
    assert not re.match(r"^[A-Za-z]:", path)


def all_records(envs: list[dict[str, Any]]):
    for env in envs:
        yield from env["details"]["records"]


@pytest.fixture(scope="module")
def both(tmp_path_factory) -> Run:
    return run_config(tmp_path_factory.mktemp("kb-both"), BOTH_FLAGS, REQUESTS)


@pytest.fixture(scope="module")
def bundle_only(tmp_path_factory) -> Run:
    requests = [
        (FF, A | {"component": "kafka", "version": "4.3.2"}),
        (FF, A | {"component": "kafka", "version": "4.2.0"}),
        (KB, A | {"query": "min.insync.replicas"}),
        (KB, A | {"query": "retention", "expected_kb_manifest_sha256": MANIFEST_SHA256}),
    ]
    return run_config(tmp_path_factory.mktemp("kb-bundle"), ["--bundle-dir", str(FIXTURE_BUNDLE)], requests)


@pytest.fixture(scope="module")
def overlay_only(tmp_path_factory) -> Run:
    requests = [
        (KB, A | {"query": "rack", "component": "kafka"}),
        (FF, A | {"component": "kafka", "version": "4.3.2"}),
        (FF, A | {"component": "kafka", "expected_kb_manifest_sha256": MANIFEST_SHA256}),
        (KB, A | {"query": "min.insync.replicas"}),
    ]
    return run_config(tmp_path_factory.mktemp("kb-overlay"), ["--overlay-dir", str(FIXTURE_OVERLAY)], requests)


@pytest.fixture(scope="module")
def no_flags(tmp_path_factory) -> Run:
    requests = [(FF, A | {"component": "kafka"}), (KB, A | {"query": "min.insync.replicas"})]
    return run_config(tmp_path_factory.mktemp("kb-none"), [], requests)


def test_the_matrix_is_large_and_labelled_once():
    assert len(MATRIX) >= 20 and len(set(LABELS)) == len(LABELS)
    assert {row[1] for row in MATRIX} == {FF, KB}


@pytest.mark.parametrize("index", range(len(MATRIX)), ids=LABELS)
def test_stdio_and_http_answer_the_same_canonical_json(index, both):
    label, tool, arguments, verdict, rules = MATRIX[index]
    http_env, mcp_result = both.http_envs[index], both.stdio_results[index]
    assert both.http_status[index] == 200 and mcp_result.isError is False
    assert len(mcp_result.content) == 1 and mcp_result.content[0].type == "text"
    mcp_env = mcp_result.structuredContent
    assert mcp_result.content[0].text == canonical_json(mcp_env)
    assert both.http_bodies[index].decode("utf-8") == canonical_json(http_env)
    assert canonical_json(http_env) == canonical_json(mcp_env)
    for env in (http_env, mcp_env):
        assert_envelope_sane(env, tool)
        assert env["grants_write_authority"] is False
        assert env["result"]["gate_context"] == "proposal"
        assert env["result"]["verdict"] == verdict
        assert violation_rules(env) == (rules or [])
    kb = http_env["details"]["kb"]
    assert kb is None or set(kb) == {"bundle", "overlay"}


def test_the_matrix_exercises_every_outcome(both):
    envs = both.http_envs
    seen_rules = {rule for env in envs for rule in violation_rules(env)}
    assert {NO_MATCH, UNSUPPORTED, UNKNOWN_SYMPTOM, MISMATCH, MALFORMED, UNKNOWN_API, SHELL, CREDENTIAL} <= seen_rules
    assert NOT_LOADED not in seen_rules
    records = list(all_records(envs))
    assert {r["provenance"] for r in records} == {"org-overlay", "public-pinned"}
    assert {r["match"] for r in records} >= {"filter", "symptom-collector", "exact-symbol", "lexical"}
    assert any(env["details"]["truncated"] for env in envs)
    assert any(env["details"]["matches_by_provenance"]["org-overlay"] and env["details"]["matches_by_provenance"]["public-pinned"] for env in envs)
    passes = [env for env in envs if env["result"]["verdict"] == "pass"]
    assert passes and all(env["result"]["claim_status"] == "cited" for env in passes)
    for env in envs:
        if env["result"]["verdict"] == "pass":
            assert env["details"]["total_matches"] == sum(env["details"]["matches_by_provenance"].values())
            assert env["details"]["kb"]["bundle"]["manifest_sha256"] == MANIFEST_SHA256
        else:
            assert env["details"]["records"] == []


def test_the_answers_match_a_verifier_in_process(both):
    """The processes add nothing: the same directories loaded in this process give the same envelopes."""
    from ksre_verifier.kb import KnowledgeBase

    local = Verifier(kb=KnowledgeBase.from_paths(FIXTURE_BUNDLE, FIXTURE_OVERLAY))
    for (tool, arguments), env in zip(REQUESTS, both.http_envs):
        assert canonical_json(local.evaluate(tool, arguments)) == canonical_json(env)


def test_both_transports_list_the_same_eight_tools_with_identical_schemas(both):
    document = json.loads(both.http_tools_body)
    http_tools = document["tools"]
    assert [t["name"] for t in http_tools] == ALL_TOOLS
    assert [t["name"] for t in both.stdio_tools] == ALL_TOOLS
    assert canonical_json(http_tools) == canonical_json(both.stdio_tools) == canonical_json(Verifier().tools())
    for tool in http_tools:
        assert tool["description"] and tool["inputSchema"]["type"] == "object" and tool["outputSchema"]["type"] == "object"


def test_every_source_path_is_relative_and_no_absolute_path_leaves_the_process(both):
    records = list(all_records(both.http_envs))
    assert records
    for record in records:
        assert_relative(record["source"]["path"])
    assert {r["source"]["path"].split("/")[0] for r in records} >= {"facts", "notes", "records", "runbooks"}
    assert_no_local_path(both, FIXTURE_BUNDLE, FIXTURE_OVERLAY, FIXTURE_BUNDLE.parent)


def test_both_processes_exit_cleanly_and_log_only_the_closed_key_set(both):
    assert both.http_exit == 0
    for transport, lines in both.stderr_lines():
        assert all(set(line) <= LOG_KEYS for line in lines)
        loaded = [line for line in lines if line["event"] == "kb-loaded"]
        assert len(loaded) == 1 and loaded[0]["transport"] == transport
        assert lines.index(loaded[0]) == 0  # the startup line comes before any other line
        assert loaded[0]["kb_frames"] == 12 and loaded[0]["kb_overlay_files"] == 5 and loaded[0]["kb_overlay_records"] == 12
        assert loaded[0]["kb_frames_refused"] == loaded[0]["kb_overlay_refused_secret"] == 0
        assert loaded[0]["kb_overlay_refused_malformed"] == loaded[0]["kb_overlay_refused_entry"] == 0
    request_lines = [line for line in both.stderr_lines()[0][1] if line["event"] in ("request", "rejected")]
    assert len(request_lines) >= len(MATRIX)


# ------------------------------------------------------------------------------------------------
# one part alone, and no part


def assert_parity(run: Run) -> None:
    assert run.http_status == [200] * len(run.requests)
    for (tool, _), http_env, mcp_env in zip(run.requests, run.http_envs, run.stdio_envs):
        assert canonical_json(http_env) == canonical_json(mcp_env)
        assert_envelope_sane(http_env, tool)
        assert http_env["grants_write_authority"] is False
        for record in http_env["details"]["records"]:
            assert_relative(record["source"]["path"])
    assert run.http_exit == 0
    assert [t["name"] for t in run.stdio_tools] == ALL_TOOLS
    assert canonical_json(json.loads(run.http_tools_body)["tools"]) == canonical_json(run.stdio_tools)


def test_a_bundle_alone_serves_only_public_records(bundle_only):
    assert_parity(bundle_only)
    ok, unsupported, symbol, hashed = bundle_only.http_envs
    assert ok["result"]["verdict"] == "pass" and {r["provenance"] for r in ok["details"]["records"]} == {"public-pinned"}
    assert ok["details"]["kb"]["overlay"] is None and ok["details"]["kb"]["bundle"]["manifest_sha256"] == MANIFEST_SHA256
    assert violation_rules(unsupported) == [UNSUPPORTED]
    assert symbol["result"]["verdict"] == "pass" and symbol["details"]["matches_by_provenance"]["org-overlay"] == 0
    assert hashed["result"]["verdict"] == "pass"
    for transport, lines in bundle_only.stderr_lines():
        (loaded,) = [line for line in lines if line["event"] == "kb-loaded"]
        assert (loaded["kb_frames"], loaded["kb_overlay_files"], loaded["kb_overlay_records"]) == (12, 0, 0)
    assert_no_local_path(bundle_only, FIXTURE_BUNDLE)


def test_an_overlay_alone_serves_only_overlay_records(overlay_only):
    assert_parity(overlay_only)
    rack, version, mismatch, symbol = overlay_only.http_envs
    for env in (rack, version, symbol):
        assert env["result"]["verdict"] == "pass"
        assert {r["provenance"] for r in env["details"]["records"]} == {"org-overlay"}
        assert env["details"]["kb"]["bundle"] is None and env["details"]["kb"]["overlay"]["files"] == 5
    assert violation_rules(mismatch) == [MISMATCH]  # no bundle is loaded, so no hash can match
    for transport, lines in overlay_only.stderr_lines():
        (loaded,) = [line for line in lines if line["event"] == "kb-loaded"]
        assert (loaded["kb_frames"], loaded["kb_overlay_files"], loaded["kb_overlay_records"]) == (0, 5, 12)
    assert_no_local_path(overlay_only, FIXTURE_OVERLAY)


def test_a_server_without_flags_answers_kb_not_loaded_on_both_transports(no_flags):
    assert_parity(no_flags)
    for env in no_flags.http_envs:
        assert env["result"]["verdict"] == "repair" and violation_rules(env) == [NOT_LOADED]
        assert env["result"]["claim_status"] == "unverified" and env["details"]["kb"] is None
        assert env["details"]["records"] == [] and env["details"]["total_matches"] == 0
    for transport, lines in no_flags.stderr_lines():
        assert all(set(line) <= LOG_KEYS for line in lines)
        assert not [line for line in lines if line["event"] == "kb-loaded"]
