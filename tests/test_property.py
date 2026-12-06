"""Property-style test: seeded random mutations never break the fail-closed guarantees."""

from __future__ import annotations

import copy
import random
from typing import Any

from fixture_support import assert_envelope_sane, base_args, case_by_id, expand
from ksre_verifier.core import Verifier
from ksre_verifier.freshness import parse_timestamp
from ksre_verifier.schemas import input_validator

from datetime import datetime, timezone

JUNK = [None, True, False, 0, -1, 7, 10**30, 1.5, float("inf"), "", "x", " ", "\n", "ksre:action/x", "ksre:symptom/urp-spike",
        "2026-01-01T00:00:00", "9.9.9", "tool-execution", "proposal", "sha256:" + "0" * 64, [], {}, [None], {"a": 1}, ["x"], "é" * 3, "../etc", "*"]
KEYS = ["gate_context", "note", "evidence", "target", "action", "api_version", "expected_bundle_digest", "id", "verb", "kind", "name", "cluster",
        "observed_at", "max_age_seconds", "ownership_observation", "evidence_ref", "collector_id", "kafka_cluster",
        "broker_id", "expected_ontology_version", "owned_live_resource", "parent_reference", "api_group", "password"]


def paths(node: Any, prefix=()):
    yield prefix
    if isinstance(node, dict):
        for k, v in node.items():
            yield from paths(v, prefix + (k,))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from paths(v, prefix + (i,))


def get(node, path):
    for p in path:
        node = node[p]
    return node


def mutate(rng: random.Random, doc: dict[str, Any]) -> dict[str, Any]:
    doc = copy.deepcopy(doc)
    for _ in range(rng.randint(1, 3)):
        candidates = [p for p in paths(doc) if p]
        path = rng.choice(candidates)
        parent = get(doc, path[:-1])
        op = rng.choice(["delete", "replace", "add", "swap", "dup"])
        if op == "delete":
            del parent[path[-1]]
        elif op == "replace":
            parent[path[-1]] = copy.deepcopy(rng.choice(JUNK))
        elif op == "add" and isinstance(parent, dict):
            parent[rng.choice(KEYS)] = copy.deepcopy(rng.choice(JUNK))
        elif op == "swap" and isinstance(parent, dict) and len(parent) > 1:
            a, b = rng.sample(list(parent), 2)
            parent[a], parent[b] = parent[b], parent[a]
        elif op == "dup" and isinstance(parent, list):
            parent.append(copy.deepcopy(parent[path[-1]]))
    return doc


def schema_valid(tool: str, doc: Any) -> bool:
    if not isinstance(doc, dict) or not input_validator(tool).is_valid(doc):
        return False
    return all(parse_timestamp(f["observed_at"]) is not None for f in doc.get("evidence", []))


def test_mutated_requests_fail_closed():
    rng = random.Random(20240607)
    verifier = Verifier()
    now = datetime.now(timezone.utc)
    seeds = [expand(case_by_id(i)["arguments"], now) for i in ("KSV1-CA-001", "KSV1-CA-010", "KSV1-CA-020", "KSV1-CA-030", "KSV1-CA-016")]
    seeds.append({"api_version": "1", "symptom": "ksre:symptom/urp-spike", "expected_ontology_version": "0.3.0"})
    invalid = 0
    for n in range(600):
        seed = seeds[n % len(seeds)]
        tool = "plan_diagnostics" if "symptom" in seed else "check_action"
        doc = mutate(rng, seed)
        env = verifier.evaluate(tool, doc)  # must never raise
        assert_envelope_sane(env, tool)
        if not schema_valid(tool, doc):
            invalid += 1
            assert env["result"]["verdict"] in ("block", "repair"), n
        assert env["result"]["verdict"] != "escalate", n
    assert invalid > 100  # the mutator really produces invalid requests


def test_arbitrary_decoded_values_never_raise():
    verifier = Verifier()
    rng = random.Random(7)
    for _ in range(200):
        value = rng.choice(JUNK)
        for tool in ("check_action", "plan_diagnostics"):
            env = verifier.evaluate(tool, value)
            assert_envelope_sane(env, tool)
            assert env["result"]["verdict"] in ("block", "repair")
