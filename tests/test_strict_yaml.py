"""The shared strict YAML loader: the manifest mode keeps its behaviour, the overlay mode is stricter."""

from __future__ import annotations

import time

import pytest

from ksre_verifier.manifest_check import parse_manifest_yaml
from ksre_verifier.strict_yaml import load_strict

ALIAS = "base: &b {x: 1}\nuse: *b\n"
ANCHOR_ONLY = "base: &b {x: 1}\n"
MERGE = "base: &b {x: 1}\nuse:\n  <<: *b\n  y: 2\n"
INLINE_MERGE = "use:\n  <<: {x: 1}\n  y: 2\n"
BOMB = "a: &a [x, x, x, x, x, x, x, x, x]\nb: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]\nc: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]\nd: [*c, *c, *c, *c, *c, *c, *c, *c, *c]\n"


# ---- check_manifest mode: unchanged behaviour (pinned here so that the refactor is provably neutral)


def test_the_manifest_mode_still_accepts_aliases_and_merge_keys():
    assert parse_manifest_yaml(ALIAS) == {"base": {"x": 1}, "use": {"x": 1}}
    assert parse_manifest_yaml(ANCHOR_ONLY) == {"base": {"x": 1}}
    assert parse_manifest_yaml(MERGE) == {"base": {"x": 1}, "use": {"x": 1, "y": 2}}
    assert parse_manifest_yaml(INLINE_MERGE) == {"use": {"x": 1, "y": 2}}


@pytest.mark.parametrize(
    "text",
    ["a: 1\na: 2\n", "1: x\n", "a: 1\n---\nb: 2\n", "- a\n- b\n", "", "a: [", "a: !!python/object/apply:os.getcwd []\n", "a: !!set {x}\n",
     "a: .nan\n", "a: .inf\n", "k: &a [*a]\n"],
)
def test_the_manifest_mode_refuses_what_it_always_refused(text):
    assert parse_manifest_yaml(text) is None


def test_the_manifest_mode_keeps_dates_as_text_and_drops_empty_documents():
    assert parse_manifest_yaml("when: 2026-01-02\n") == {"when": "2026-01-02"}
    assert parse_manifest_yaml("---\n---\na: 1\n") == {"a": 1}
    assert parse_manifest_yaml("a: 1\n") == {"a": 1}


def test_the_depth_bound_is_32_levels_in_both_modes():
    ok = "a: " + "[" * 29 + "]" * 29 + "\n"
    deep = "a: " + "[" * 40 + "]" * 40 + "\n"
    assert parse_manifest_yaml(ok) is not None and parse_manifest_yaml(deep) is None
    assert load_strict(ok, allow_anchors=False) is not None and load_strict(deep, allow_anchors=False) is None
    assert load_strict("[" * 5000 + "]" * 5000, allow_list=True) is None


# ---- overlay mode


def test_a_list_is_accepted_only_when_asked_for():
    assert load_strict("- a: 1\n- b: 2\n", allow_list=True) == [{"a": 1}, {"b": 2}]
    assert load_strict("- a: 1\n") is None
    assert load_strict("a: 1\n", allow_list=True) == {"a": 1}
    assert load_strict("- 1\n- [2]\n", allow_list=True) == [1, [2]]


@pytest.mark.parametrize("text", [ALIAS, ANCHOR_ONLY, MERGE, INLINE_MERGE, BOMB, "- &a x\n- *a\n", "- &a x\n", "k: &a !!str v\n"])
def test_the_overlay_mode_refuses_any_anchor_alias_or_merge_key(text):
    assert load_strict(text, allow_list=True, allow_anchors=False) is None


def test_an_alias_bomb_is_refused_without_being_expanded():
    start = time.monotonic()
    assert load_strict(BOMB * 1, allow_list=True, allow_anchors=False) is None
    big = "a: &a [" + ", ".join(["x"] * 200) + "]\n" + "".join(f"k{i}: [" + ", ".join(["*a"] * 200) + "]\n" for i in range(200))
    assert load_strict(big, allow_list=True, allow_anchors=False) is None
    assert time.monotonic() - start < 2.0


def test_the_overlay_mode_keeps_the_other_rules():
    for text in ("a: 1\na: 2\n", "1: x\n", "- a: 1\n---\n- b: 2\n", "", "a: .nan\n", "a: !!python/object/apply:os.getcwd []\n"):
        assert load_strict(text, allow_list=True, allow_anchors=False) is None
    assert load_strict("when: 2026-01-02\nv: 4.3.2\n", allow_anchors=False) == {"when": "2026-01-02", "v": "4.3.2"}


def test_the_text_of_an_anchor_is_data_not_a_trigger():
    assert load_strict("a: 'x &b y'\nc: \"*d\"\nf: x&y\n", allow_anchors=False) == {"a": "x &b y", "c": "*d", "f": "x&y"}


def _best_of_three(keys: int) -> float:
    text = "".join(f"k{i}: {i}\n" for i in range(keys))
    best = float("inf")
    for _ in range(3):
        started = time.perf_counter()
        loaded = load_strict(text, allow_list=False, allow_anchors=True)
        best = min(best, time.perf_counter() - started)
        assert loaded is not None and len(loaded) == keys
    return best


def test_a_mapping_with_many_unique_keys_parses_in_linear_time():
    # A ratio, not a wall-clock bound: 4x the keys cost about 4x the time when the duplicate check is a set
    # lookup, and about 16x when it scans a list per key. The bound sits between the two.
    small, large = _best_of_three(10_000), _best_of_three(40_000)
    assert large / small < 8, (small, large)
    text = "".join(f"k{i}: {i}\n" for i in range(40_000))
    # a duplicate at the very end is still found, and a non-string key is still refused
    assert load_strict(text + "k0: 1\n", allow_list=False, allow_anchors=True) is None
    assert load_strict("1: a\n", allow_list=False, allow_anchors=True) is None
