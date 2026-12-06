"""The knowledge-base record and the JSON Schema of one response record (contract 4.4)."""

from __future__ import annotations

import dataclasses
import json

import pytest
from jsonschema import Draft202012Validator

from ksre_verifier import kb_records
from ksre_verifier.kb_records import RECORD_SCHEMA, KbRecord, RecordSource, UpstreamSource, is_servable, render_record

COMMIT = "a" * 40


def make(**changes):
    base = KbRecord(
        id="kbe-0001",
        provenance="public-pinned",
        kind="fact",
        component="kafka",
        version="4.3.2",
        conditions=("No in-sync replica is available",),
        required_collectors=("ksre:collector/inspect-isr-status",),
        title="A title",
        text="A claim.",
        text_truncated=False,
        source=RecordSource("facts/fact_frames.kafka.jsonl", None, (UpstreamSource("apache-kafka", "https://github.com/apache/kafka.git", "docs/ops.md", COMMIT),)),
    )
    return dataclasses.replace(base, **changes)


def validator():
    return Draft202012Validator({"$schema": "https://json-schema.org/draft/2020-12/schema", **RECORD_SCHEMA})


def test_the_record_is_immutable():
    record = make()
    with pytest.raises(dataclasses.FrozenInstanceError):
        record.title = "changed"  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        record.source.path = "x"  # type: ignore[misc]
    assert {f.name for f in dataclasses.fields(KbRecord)} == {
        "id", "provenance", "kind", "component", "version", "conditions", "required_collectors", "title", "text",
        "text_truncated", "source", "symptoms", "full_text",
    }


def test_a_record_renders_to_the_contract_shape():
    rendered = render_record(make(), rank=3, match="lexical")
    assert list(rendered) == [
        "rank", "id", "provenance", "kind", "component", "version", "conditions", "required_collectors", "title", "text",
        "text_truncated", "match", "source",
    ]
    assert rendered["rank"] == 3 and rendered["match"] == "lexical"
    assert rendered["conditions"] == ["No in-sync replica is available"]
    assert rendered["source"] == {
        "path": "facts/fact_frames.kafka.jsonl", "lines": None,
        "upstream": [{"source": "apache-kafka", "repo": "https://github.com/apache/kafka.git", "path": "docs/ops.md", "commit": COMMIT}],
    }
    json.dumps(rendered)
    again = render_record(make())
    again["conditions"].append("x")
    assert make().conditions == ("No in-sync replica is available",)  # the render is a copy


def test_the_schema_is_a_valid_draft_2020_12_schema_and_accepts_a_record():
    Draft202012Validator.check_schema(kb_records.record_schema_document())
    assert validator().is_valid(render_record(make()))
    assert validator().is_valid(render_record(make(component=None, version=None, conditions=(), required_collectors=(),
                                                  provenance="org-overlay", source=RecordSource("notes/a.md", (3, 9), ()))))
    assert is_servable(make())


def walk(node, path="$"):
    """Yield (path, subschema) for every subschema that describes a value."""
    if isinstance(node, dict):
        yield path, node
        for key in ("properties",):
            for name, sub in node.get(key, {}).items():
                yield from walk(sub, f"{path}.{name}")
        for key in ("items",):
            if isinstance(node.get(key), dict):
                yield from walk(node[key], f"{path}[]")
        for key in ("anyOf", "oneOf", "allOf"):
            for i, sub in enumerate(node.get(key, [])):
                yield from walk(sub, f"{path}|{i}")


def test_every_object_is_closed_and_every_string_and_array_is_bounded():
    seen = {"object": 0, "string": 0, "array": 0}
    for path, sub in walk(RECORD_SCHEMA):
        kind = sub.get("type")
        if kind == "object":
            seen["object"] += 1
            assert sub["additionalProperties"] is False, path
            assert set(sub["required"]) == set(sub["properties"]), path
        if kind == "string":
            seen["string"] += 1
            assert isinstance(sub.get("maxLength"), int), path
        if kind == "array":
            seen["array"] += 1
            assert isinstance(sub.get("maxItems"), int), path
        for pattern in ([sub["pattern"]] if "pattern" in sub else []):
            assert pattern.endswith("$(?!\\n)"), path
    assert seen["object"] >= 3 and seen["string"] >= 8 and seen["array"] >= 4


def test_a_missing_or_extra_member_fails_at_every_level():
    good = render_record(make())
    for key in good:
        broken = {k: v for k, v in good.items() if k != key}
        assert not validator().is_valid(broken), key
    assert not validator().is_valid({**good, "score": 1.0})
    assert not validator().is_valid({**good, "source": {**good["source"], "extra": 1}})
    for key in ("path", "lines", "upstream"):
        assert not validator().is_valid({**good, "source": {k: v for k, v in good["source"].items() if k != key}})
    up = good["source"]["upstream"][0]
    assert not validator().is_valid({**good, "source": {**good["source"], "upstream": [{**up, "extra": "x"}]}})
    for key in up:
        assert not validator().is_valid({**good, "source": {**good["source"], "upstream": [{k: v for k, v in up.items() if k != key}]}})


@pytest.mark.parametrize(
    "changes",
    [
        {"id": ""}, {"id": "x" * 301}, {"kind": "k" * 65}, {"title": ""}, {"title": "t" * 301}, {"text": ""}, {"text": "t" * 2001},
        {"provenance": "other"}, {"component": "zookeeper"}, {"version": ""}, {"version": "v" * 33}, {"version": "-1"}, {"version": "1.0\n"},
        {"version": "1 0"}, {"conditions": ("c",) * 17}, {"conditions": ("",)}, {"conditions": ("c" * 2001,)},
        {"required_collectors": ("x",) * 17}, {"required_collectors": ("",)}, {"required_collectors": ("a b",)},
        {"title": "bell\x07"}, {"text": "nul\x00"}, {"text": "del\x7f"}, {"text": "c1\x85"}, {"text": "cr\r"}, {"conditions": ("bell\x07",)},
    ],
)
def test_out_of_range_values_do_not_validate(changes):
    assert not is_servable(make(**changes)), changes


def test_text_with_line_feed_and_tab_validates():
    assert is_servable(make(text="a\nb\tc\n"))
    assert is_servable(make(text="x" * 2000, text_truncated=True))
    assert is_servable(make(title="t" * 300, id="i" * 300, kind="k" * 64))
    assert is_servable(make(version="4.3.2-rc1+build.5"))


@pytest.mark.parametrize(
    "path",
    ["a", "facts/fact_frames.kafka.jsonl", "docs/a-b_c.d/e.md", ".github/workflows/ci.yml", "a..b/c", "docs/a(1)/[x].md", "a b/c d.md", "a ", " a", "a" * 1024],
)
def test_relative_source_paths_validate(path):
    record = make(source=RecordSource(path, None, ()))
    assert is_servable(record), path
    upstream = make(source=RecordSource("a", None, (UpstreamSource("s", "https://github.com/o/r.git", path, COMMIT),)))
    assert is_servable(upstream), path


@pytest.mark.parametrize(
    "path",
    ["", "/abs", "/", "..", "../a", "a/..", "a/../b", ".", "./a", "a/./b", "a//b", "a/", "a\\b", "C:x", "c:/x", "é", "a\x00b", "a\nb",
     "a\n", "a" * 1025],
)
def test_bad_source_paths_do_not_validate(path):
    assert not is_servable(make(source=RecordSource(path, None, ()))), repr(path)
    assert not is_servable(make(source=RecordSource("a", None, (UpstreamSource("s", "https://github.com/o/r.git", path, COMMIT),)))), repr(path)


@pytest.mark.parametrize(
    "repo",
    ["http://github.com/o/r.git", "https://github.com", "https://github.com/", "ssh://github.com/o/r", "https://" + "user" + "@" + "github.com/o/r",
     "https://github.com:443/o/r", "https://github.com/o r", "https://github.com/o/r\n", "https://git hub.com/o/r", "https://github.com/?x=1"],
)
def test_bad_upstream_repos_do_not_validate(repo):
    assert not is_servable(make(source=RecordSource("a", None, (UpstreamSource("s", repo, "p", COMMIT),)))), repo


@pytest.mark.parametrize("commit", ["", "a" * 39, "a" * 41, "A" * 40, "g" * 40, "a" * 40 + "\n"])
def test_bad_commits_do_not_validate(commit):
    assert not is_servable(make(source=RecordSource("a", None, (UpstreamSource("s", "https://github.com/o/r.git", "p", commit),))))


def test_more_than_sixteen_upstream_sources_do_not_validate():
    one = UpstreamSource("s", "https://github.com/o/r.git", "p", COMMIT)
    assert is_servable(make(source=RecordSource("a", None, (one,) * 16)))
    assert not is_servable(make(source=RecordSource("a", None, (one,) * 17)))


@pytest.mark.parametrize("lines", [(0, 1), (1, 0), (-1, 2), (1, 2, 3), (1,)])
def test_bad_line_ranges_do_not_validate(lines):
    assert not is_servable(make(source=RecordSource("a.md", lines, ())))  # type: ignore[arg-type]


def test_a_record_with_a_wrong_type_is_not_servable_and_does_not_raise():
    assert not is_servable(make(title=5))  # type: ignore[arg-type]
    assert not is_servable(make(conditions=5))  # type: ignore[arg-type]
    assert not is_servable(make(text_truncated="no"))  # type: ignore[arg-type]
