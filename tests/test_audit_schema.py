"""The packaged JSON Schema of the audit record: what it accepts and rejects, and that the built wheel carries it."""

from __future__ import annotations

import copy
import json
import sys
import zipfile
from importlib import resources
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from audit_support import MINIMAL_KEYS, assert_schema_valid, tool_requests
from ksre_verifier.audit import build_record, guarded_line
from ksre_verifier.core import Verifier
from ksre_verifier.schemas import AUDIT_RECORD_SCHEMA_FILE, SCHEMA_FILES, audit_validator, load_audit_schema
from test_fixture_file import _build_wheel, _copy_project

VERIFIER = Verifier()
REQUESTS = tool_requests()
HASH = "sha256:" + "0" * 64


def full() -> dict:
    return json.loads(guarded_line(build_record(VERIFIER.evaluate("check_action", REQUESTS["check_action"]), REQUESTS["check_action"], "http")))


def minimal() -> dict:
    return {"schema_version": 1, "timestamp": "2026-12-06T10:00:00.123Z", "request_hash": HASH, "withheld": ["record"]}


def errors(document: object) -> list[str]:
    return [error.message[:100] for error in audit_validator().iter_errors(document)]


def test_the_schema_is_draft_2020_12_with_a_urn_id_and_is_not_a_tool_schema():
    schema = load_audit_schema()
    Draft202012Validator.check_schema(schema)
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["$id"] == "urn:ksre-verifier:audit-record:v1" and schema["$id"].startswith("urn:")
    assert AUDIT_RECORD_SCHEMA_FILE not in SCHEMA_FILES and "v1" in AUDIT_RECORD_SCHEMA_FILE
    assert len(schema["oneOf"]) == 2
    assert load_audit_schema() is not load_audit_schema()


def test_every_object_of_the_schema_is_closed():
    open_objects = []

    def walk(node: object, path: str) -> None:
        if isinstance(node, dict):
            if node.get("type") == "object" and node.get("additionalProperties") is not False:
                open_objects.append(path)
            for key, child in node.items():
                walk(child, f"{path}/{key}")
        elif isinstance(node, list):
            for index, child in enumerate(node):
                walk(child, f"{path}/{index}")

    walk(load_audit_schema(), "")
    assert open_objects == []


def test_it_accepts_a_full_record_and_the_minimal_record():
    assert errors(full()) == [] and errors(minimal()) == []
    assert list(minimal()) == MINIMAL_KEYS
    assert errors({**minimal(), "request_hash": None}) == []


def test_it_rejects_an_extra_key_a_gate_context_key_and_an_event_key():
    for key in ("extra", "gate_context", "event"):
        assert errors({**full(), key: "x"}) != [], key
        assert errors({**minimal(), key: "x"}) != [], key
    nested = full()
    nested["gate"]["extra"] = 1
    assert errors(nested) != []
    nested = full()
    nested["verifier"]["extra"] = 1
    assert errors(nested) != []


def test_it_rejects_a_bad_hash_and_a_verdict_outside_the_four():
    for bad in ("sha256:abc", "sha256:" + "A" * 64, "md5:" + "0" * 64, "sha256:" + "0" * 65, 5):
        assert errors({**full(), "request_hash": bad}) != [], bad
        assert errors({**minimal(), "request_hash": bad}) != [], bad
    for word in ("unverified", "ask", "allow", "PASS", "", 1):
        record = full()
        record["final_verdict"] = word
        assert errors(record) != [], word
        record = full()
        record["verifier"]["verdict"] = word
        assert errors(record) != [], word


def test_it_rejects_free_text_where_a_closed_word_or_id_is_expected():
    for path, value in ((("tool",), "free text"), (("transport",), "grpc"), (("gate", "context"), "x"), (("judge", "status"), "ok"),
                        (("verifier", "claim_status"), "maybe"), (("verifier", "failure_mode"), "boom"), (("withheld",), ["anything"]),
                        (("verifier", "rules"), ["not an id"]), (("verifier", "codes"), ["x" * 200]), (("verifier", "rules"), ["a:b/c"] * 13),
                        (("timestamp",), "yesterday"), (("verifier_version",), "1 0"), (("collectors",), ["free"])):
        record = full()
        node = record
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value
        assert errors(record) != [], path


def test_it_rejects_a_minimal_record_with_another_withheld_or_a_full_record_that_names_record():
    assert errors({**minimal(), "withheld": []}) != [] and errors({**minimal(), "withheld": ["tool"]}) != []
    record = full()
    record["withheld"] = ["record"]
    assert errors(record) != []
    assert errors({k: v for k, v in minimal().items() if k != "timestamp"}) != []


def test_it_accepts_a_record_a_gateway_enriched():
    record = full()
    record.update({"environment": "staging-east", "environment_matched": True, "source": "claude-code", "request_kind": "mcp-tool",
                   "collectors": ["harness:collector/kafka"], "verifier_commit": "a" * 40})
    record["gate"].update({"action": "redirect", "action_class": "destructive", "trust": "ask", "ownership": "fresh",
                           "redirect_invariant": "ksre:ownership-invariant/R3"})
    record["operator"]["decision"] = "approved"
    assert errors(record) == []
    for key in ("environment", "environment_matched", "source", "request_kind", "collectors", "verifier_commit"):
        assert key in record
        stripped = {k: v for k, v in record.items() if k != key}
        assert errors(stripped) == [], key  # none of them is required
    record["environment"] = 5
    assert errors(record) != []


def test_the_members_a_downstream_system_fills_are_not_required():
    record = full()
    for key in ("source", "request_kind", "environment", "environment_matched", "collectors", "verifier_commit"):
        del record[key]
    for key in ("action", "action_class", "trust", "ownership", "redirect_invariant"):
        del record["gate"][key]
    del record["operator"]["decision"]
    assert errors(record) == []


def test_every_record_of_every_tool_is_valid():
    for tool, arguments in REQUESTS.items():
        assert_schema_valid(json.loads(guarded_line(build_record(VERIFIER.evaluate(tool, arguments), arguments, "stdio"))))


def test_the_schema_is_a_packaged_resource():
    assert (resources.files("ksre_verifier.schemas") / AUDIT_RECORD_SCHEMA_FILE).is_file()
    assert json.loads((resources.files("ksre_verifier.schemas") / AUDIT_RECORD_SCHEMA_FILE).read_text(encoding="utf-8")) == load_audit_schema()


def test_the_built_wheel_carries_the_schema_and_serves_it_on_its_own(tmp_path):
    import subprocess

    wheel = _build_wheel(_copy_project(tmp_path / "project"), tmp_path / "dist")
    name = f"ksre_verifier/schemas/{AUDIT_RECORD_SCHEMA_FILE}"
    source = Path(__file__).resolve().parent.parent / "src" / "ksre_verifier" / "schemas" / AUDIT_RECORD_SCHEMA_FILE
    with zipfile.ZipFile(wheel) as archive:
        assert archive.read(name) == source.read_bytes()
        archive.extractall(tmp_path / "unpacked")
    program = (
        "import sys; root = sys.argv[1]\n"
        "sys.path[:] = [root] + [p for p in sys.path if 'site-packages' not in p and 'dist-packages' not in p]\n"
        "import ksre_verifier; assert ksre_verifier.__file__.startswith(root)\n"
        "import importlib.resources as r, json\n"
        "text = (r.files('ksre_verifier') / 'schemas' / 'audit_record.v1.schema.json').read_text(encoding='utf-8')\n"
        "print(json.loads(text)['$id'])\n"
    )
    result = subprocess.run([sys.executable, "-I", "-c", program, str(tmp_path / "unpacked")], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr[-1000:]
    assert result.stdout.strip() == "urn:ksre-verifier:audit-record:v1"
