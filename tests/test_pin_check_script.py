"""Offline tests of scripts/check_ontology_pin.py (the network is never touched)."""

from __future__ import annotations

import importlib.util
import inspect
import io
import sys
import json
import urllib.error
from pathlib import Path

import pytest

from ksre_verifier.pin import MINIMUM_ONTOLOGY_RELEASE, load_pin

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "check_ontology_pin.py"
spec = importlib.util.spec_from_file_location("check_ontology_pin", SCRIPT)
script = importlib.util.module_from_spec(spec)
sys.modules["check_ontology_pin"] = script
spec.loader.exec_module(script)

UNRELEASED = {"version": "0.3.0", "pin_status": "unreleased-commit"}
RELEASE = {"version": "0.3.1", "pin_status": "release"}


def test_script_reads_the_same_minimum_and_pin_as_the_package():
    assert script.read_minimum(script.PIN_MODULE.read_text(encoding="utf-8")) == MINIMUM_ONTOLOGY_RELEASE
    assert json.loads(script.PIN_PATH.read_text(encoding="utf-8")) == load_pin()
    assert script.repository_parts(load_pin()["repository"]) == ("aywengo", "kafka-sre-ontology")


@pytest.mark.parametrize("text,expected", [
    ("0.3.0", (0, 3, 0)), ("v0.3.0", (0, 3, 0)), ("0.10.0", (0, 10, 0)), ("1.0.0", (1, 0, 0)),
    ("ksre-v0.3.1", (0, 3, 1)), ("ksre-0.3.1", (0, 3, 1)), ("kafka-sre-ontology_v0.4.0", (0, 4, 0)), ("release/v1.2.3", (1, 2, 3)),
    ("ksre-v0.3.1-rc1", None), ("ksre-v0.3", None), ("ksre-", None), ("-v0.3.1", None), ("9ksre-v0.3.1", None), ("ksrev0.3.1", None),
    ("0.3.0-rc1", None), ("0.3", None), ("v", None), ("latest", None), ("", None), (None, None), (3, None), ("01.2.3", None),
])
def test_parse_version(text, expected):
    assert script.parse_version(text) == expected


def test_semantic_comparison_not_string_comparison():
    outcome = script.decide(UNRELEASED, "0.3.0", [], ["v0.10.0"])
    assert outcome.code == 1


def test_a_prefixed_tag_counts_as_a_published_line():
    outcome = script.decide(UNRELEASED, "0.3.0", [], ["ksre-v0.3.1"])
    assert outcome.code == 1 and "tag 0.3.1" in outcome.message


@pytest.mark.parametrize("releases,tags,signal", [
    (["v0.3.0"], [], "release 0.3.0"),
    ([], ["0.3.1"], "tag 0.3.1"),
    ([], ["v0.4.0"], "tag 0.4.0"),
    (["v0.2.0"], ["v0.4.0"], "tag 0.4.0"),
    (["v0.3.0", "v0.3.2"], [], "release 0.3.2"),
])
def test_unreleased_pin_fails_once_the_pin_line_is_published_by_a_release_or_a_tag(releases, tags, signal):
    outcome = script.decide(UNRELEASED, "0.3.0", releases, tags)
    assert outcome.code == 1 and signal in outcome.message and "published release and its published bundle digest" in outcome.message


def test_the_default_branch_version_is_not_a_signal():
    """The ontology main branch already says 0.3.0 (merged, unreleased): that must not fail the check."""
    assert script.decide(UNRELEASED, "0.3.0", [], []).code == 0
    assert not hasattr(script, "tomllib")
    assert "pyproject" not in inspect.getsource(script.discover)


def test_a_later_pin_line_ignores_older_releases():
    pin = {"version": "0.4.0", "pin_status": "unreleased-commit"}
    assert script.decide(pin, "0.3.0", ["v0.3.0", "v0.3.9"], ["v0.3.9"]).code == 0
    assert script.decide(pin, "0.3.0", [], ["v0.4.0"]).code == 1


@pytest.mark.parametrize("version", ["0.2.0", "0.2.9"])
@pytest.mark.parametrize("status", ["unreleased-commit", "release", "interim"])
def test_a_pin_below_the_minimum_always_fails(version, status):
    outcome = script.decide({"version": version, "pin_status": status}, "0.3.0", [], [])
    assert outcome.code == 1 and "below the minimum" in outcome.message


def test_an_unparsable_pin_version_is_a_repository_error():
    assert script.decide({"version": "main", "pin_status": "release"}, "0.3.0", [], []).code == 2


@pytest.mark.parametrize("releases,tags", [
    ([], []), (["v0.2.0", "v0.1.0"], ["v0.2.0"]), (["v0.3.0-rc1"], ["0.3.0-beta"]), (["nightly"], ["junk"]),
])
def test_unreleased_pin_passes_while_the_line_has_not_been_published(releases, tags):
    assert script.decide(UNRELEASED, "0.3.0", releases, tags).code == 0


def test_release_pin_passes_even_when_newer_versions_exist():
    assert script.decide(RELEASE, "0.3.0", ["v0.3.1", "v0.4.0"], ["v0.4.0"]).code == 0


def test_unavailable_signals_warn_but_do_not_fail():
    outcome = script.decide(UNRELEASED, "0.3.0", [], [], ("releases", "tags"))
    assert outcome.code == 0 and outcome.message.startswith("warning:")


def test_a_published_release_still_fails_when_another_signal_is_unavailable():
    assert script.decide(UNRELEASED, "0.3.0", ["v0.3.0"], [], ("tags",)).code == 1


def test_bad_minimum_is_a_repository_error():
    assert script.decide(UNRELEASED, "latest", [], []).code == 2


def test_discover_with_a_failing_fetch_reports_every_signal_unavailable():
    def failing(url, with_token):
        raise urllib.error.URLError("offline")

    assert script.discover("o", "r", failing) == ([], [], ("releases", "tags"))


def test_discover_with_a_fake_fetch():
    calls = []

    def fake(url, with_token):
        calls.append((url, with_token))
        if url.endswith("/releases?per_page=100&page=1"):
            return json.dumps([{"tag_name": "v0.3.0", "prerelease": False}, {"tag_name": "v0.4.0", "prerelease": True}]).encode()
        if url.endswith("/tags?per_page=100&page=1"):
            return json.dumps([{"name": "v0.2.0"}]).encode()
        raise AssertionError("no other URL is fetched")

    releases, tags, unavailable = script.discover("o", "r", fake)
    assert (releases, tags, unavailable) == (["v0.3.0"], ["v0.2.0"], ())
    assert [with_token for url, with_token in calls] == [True, True]
    assert all(url.startswith("https://api.github.com/") for url, _ in calls)


def test_discover_pages_through_every_tag():
    pages = {1: [{"name": f"v0.1.{i}"} for i in range(100)], 2: [{"name": f"v0.2.{i}"} for i in range(100)], 3: [{"name": "ksre-v0.3.1"}]}
    calls = []

    def fake(url, with_token):
        calls.append(url)
        if "/releases" in url:
            return b"[]"
        page = int(url.rsplit("page=", 1)[1])
        return json.dumps(pages[page]).encode()

    releases, tags, unavailable = script.discover("o", "r", fake)
    assert releases == [] and unavailable == () and len(tags) == 201 and tags[-1] == "ksre-v0.3.1"
    assert [u.rsplit("page=", 1)[1] for u in calls if "/tags" in u] == ["1", "2", "3"]
    assert script.decide(UNRELEASED, "0.3.0", releases, tags).code == 1  # the signal sits on the last page


def test_discover_stops_at_the_page_cap_and_reports_an_unexpected_reply():
    seen = []

    def endless(url, with_token):
        seen.append(url)
        return json.dumps([{"name": "v0.1.0"}] * 100).encode()

    script.discover("o", "r", endless)
    assert len([u for u in seen if "/tags" in u]) == script.MAX_PAGES

    def odd(url, with_token):
        return b'{"message": "rate limited"}'

    assert script.discover("o", "r", odd) == ([], [], ("releases", "tags"))


def test_token_is_sent_to_the_api_only_and_never_printed(monkeypatch, capsys):
    token = "KSRE-SYNTHETIC-SECRET-MARKER-07"
    monkeypatch.setenv("GITHUB_TOKEN", token)
    seen = []

    class Response(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_urlopen(request, timeout):
        seen.append((request.full_url, request.get_header("Authorization")))
        return Response(b"[]")

    monkeypatch.setattr(script.urllib.request, "urlopen", fake_urlopen)
    assert script.main() == 0
    out = capsys.readouterr()
    assert token not in out.out and token not in out.err
    assert [auth for url, auth in seen if "api.github.com" in url] == [f"Bearer {token}"] * 2
    assert len(seen) == 2


def test_main_is_a_warning_not_a_failure_when_offline(monkeypatch, capsys):
    def offline(request, timeout):
        raise urllib.error.URLError("offline")

    monkeypatch.setattr(script.urllib.request, "urlopen", offline)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    assert script.main() == 0
    assert "warning" in capsys.readouterr().out


@pytest.mark.parametrize("tag", [
    "rc-0.3.1", "rc-v0.3.1", "nightly-0.3.1", "nightly/v0.3.1", "ksre-nightly-v0.3.1", "dev-0.3.1", "dev_v0.3.1",
    "alpha-0.3.1", "beta/0.3.1", "pre-0.3.1", "ksre-pre-v0.3.1", "snapshot-0.3.1", "SNAPSHOT-v0.3.1", "ksre-RC1-v0.3.1",
    "0.3.1-rc.1", "v0.3.1-rc1", "0.3.1-nightly", "0.3.1-dev.4", "0.3.1-alpha", "0.3.1-beta.2", "0.3.1-pre", "0.3.1-SNAPSHOT",
    "0.3.1+build5", "ksre-v0.3.1-rc.1",
])
def test_a_pre_release_or_nightly_tag_is_not_a_release(tag):
    assert script.parse_version(tag) is None
    assert script.decide(UNRELEASED, "0.3.0", [], [tag]).code == 0
    assert script.decide(UNRELEASED, "0.3.0", [tag], []).code == 0


@pytest.mark.parametrize("tag", ["ksre-v0.3.1", "release-0.3.1", "ksre_0.3.1", "kafka-sre-ontology/v0.3.1", "predictor-0.3.1", "devices-v0.3.1", "v0.3.1", "0.3.1"])
def test_ordinary_prefixes_still_count_as_a_release(tag):
    assert script.parse_version(tag) == (0, 3, 1)
    assert script.decide(UNRELEASED, "0.3.0", [], [tag]).code == 1
