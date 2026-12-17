"""Offline tests of scripts/check_ontology_pin.py (the network is never touched)."""

from __future__ import annotations

import base64
import importlib.util
import inspect
import io
import sys
import json
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from ksre_verifier.pin import MINIMUM_ONTOLOGY_RELEASE, load_pin

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "check_ontology_pin.py"
spec = importlib.util.spec_from_file_location("check_ontology_pin", SCRIPT)
script = importlib.util.module_from_spec(spec)
sys.modules["check_ontology_pin"] = script
spec.loader.exec_module(script)

UNRELEASED = {"version": "0.3.0", "pin_status": "unreleased-commit"}
COMMIT = "a0c74966ec2e931f410a045b2c2f9f63d95a94c8"
OTHER_COMMIT = "b0c74966ec2e931f410a045b2c2f9f63d95a94c8"
DIGEST = "sha256:" + "0123456789abcdef" * 4
OTHER_DIGEST = "sha256:" + "fedcba9876543210" * 4
RELEASE = {"package": "ksre", "repository": "https://github.com/o/r", "version": "0.3.0", "git_commit": COMMIT,
           "release_tag": "v0.3.0", "bundle_digest": DIGEST, "pin_status": "release"}
GOOD = script.ReleaseFacts(COMMIT, DIGEST)
RELEASE_TAG = "v0.4.0"


def packaged_release_pin(monkeypatch, tmp_path):
    """The packaged pin rewritten as a release pin (``RELEASE_TAG``) in a temporary pin file the script reads.

    The packaged pin is an unreleased commit; the release path of ``main`` is exercised with this copy."""
    pin = {**load_pin(), "pin_status": "release", "release_tag": RELEASE_TAG}
    pin_file = tmp_path / "ontology_pin.json"
    pin_file.write_text(json.dumps(pin), encoding="utf-8")
    monkeypatch.setattr(script, "PIN_PATH", pin_file)
    return pin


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
    """The default branch can run ahead of the last release (it may already say 0.3.0): that must not fail the check."""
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


def test_release_pin_passes_when_published_and_verified():
    outcome = script.decide(RELEASE, "0.3.0", ["v0.3.0"], [], (), GOOD)
    assert outcome.code == 0 and outcome.message.startswith("ok:") and "release v0.3.0 at 0.3.0" in outcome.message and "verified" in outcome.message


def test_release_pin_passes_even_when_newer_versions_exist():
    assert script.decide(RELEASE, "0.3.0", ["v0.3.1", "v0.4.0", "v0.3.0"], ["v0.4.0"], (), GOOD).code == 0


@pytest.mark.parametrize("pin,releases,facts,expected", [
    (RELEASE, ["v0.3.1"], GOOD, "not a published release"),
    (RELEASE, [], GOOD, "not a published release"),
    ({**RELEASE, "release_tag": "v0.3.1"}, ["v0.3.1"], GOOD, "does not name the pin version"),
    ({**RELEASE, "release_tag": None}, ["v0.3.0"], GOOD, "does not name the pin version"),
    ({**RELEASE, "release_tag": "latest"}, ["latest"], GOOD, "does not name the pin version"),
    ({**RELEASE, "release_tag": "v0.3.0-rc1"}, ["v0.3.0-rc1"], GOOD, "does not name the pin version"),
    ({k: v for k, v in RELEASE.items() if k != "release_tag"}, ["v0.3.0"], GOOD, "does not name the pin version"),
    (RELEASE, ["v0.3.0"], script.ReleaseFacts(OTHER_COMMIT, DIGEST), OTHER_COMMIT),
    (RELEASE, ["v0.3.0"], script.ReleaseFacts(COMMIT, OTHER_DIGEST), OTHER_DIGEST),
])
def test_release_pin_fails_on_a_definite_mismatch(pin, releases, facts, expected):
    outcome = script.decide(pin, "0.3.0", releases, [], (), facts)
    assert outcome.code == 1 and outcome.message.startswith("FAIL:") and expected in outcome.message


def test_a_mismatch_names_the_pinned_and_the_published_value():
    message = script.decide(RELEASE, "0.3.0", ["v0.3.0"], [], (), script.ReleaseFacts(OTHER_COMMIT, OTHER_DIGEST)).message
    assert COMMIT in message and OTHER_COMMIT in message and DIGEST in message and OTHER_DIGEST in message


@pytest.mark.parametrize("unavailable,facts,named", [
    (("releases",), GOOD, "published releases"),
    ((), script.ReleaseFacts(None, DIGEST), "commit of tag v0.3.0"),
    ((), script.ReleaseFacts(COMMIT, None), "bundle digest published"),
    (("releases",), script.ReleaseFacts(None, None), "published releases"),
])
def test_release_pin_warns_when_a_fact_is_unavailable(unavailable, facts, named):
    outcome = script.decide(RELEASE, "0.3.0", ["v0.3.0"], [], unavailable, facts)
    assert outcome.code == 0 and outcome.message.startswith("warning:") and named in outcome.message


def test_release_pin_without_any_facts_is_a_warning():
    assert script.decide(RELEASE, "0.3.0", ["v0.3.0"], []).message.startswith("warning:")


@pytest.mark.parametrize("unavailable,facts", [
    (("releases",), script.ReleaseFacts(OTHER_COMMIT, DIGEST)),
    ((), script.ReleaseFacts(None, OTHER_DIGEST)),
    ((), script.ReleaseFacts(OTHER_COMMIT, None)),
])
def test_a_mismatch_still_fails_when_another_fact_is_unavailable(unavailable, facts):
    assert script.decide(RELEASE, "0.3.0", ["v0.3.0"], [], unavailable, facts).code == 1


def test_a_tag_missing_from_the_releases_fails_even_when_the_other_facts_are_unavailable():
    assert script.decide(RELEASE, "0.3.0", ["v0.3.1"], [], (), script.ReleaseFacts(None, None)).code == 1


def test_a_draft_or_prerelease_with_the_pinned_tag_is_not_published():
    def fake(url, with_token):
        return json.dumps([{"tag_name": "v0.3.0", "draft": True}, {"tag_name": "v0.3.0", "prerelease": True}]).encode()

    releases, _, unavailable = script.discover("o", "r", fake, with_tags=False)
    assert releases == [] and unavailable == ()
    assert script.decide(RELEASE, "0.3.0", releases, [], unavailable, GOOD).code == 1


def test_release_facts_with_a_fake_fetch_quotes_and_stays_on_the_api():
    calls = []
    manifest = base64.b64encode(json.dumps({"digest": DIGEST, "files": []}).encode()).decode()

    def fake(url, with_token):
        calls.append((url, with_token))
        if "/commits/" in url:
            return json.dumps({"sha": COMMIT}).encode()
        return json.dumps({"content": manifest, "encoding": "base64"}).encode()

    assert script.release_facts("o", "r", RELEASE, fake) == GOOD
    assert [u for u, _ in calls] == ["https://api.github.com/repos/o/r/commits/tags/v0.3.0", f"https://api.github.com/repos/o/r/contents/contract-manifest.json?ref={COMMIT}"]
    assert all(with_token for _, with_token in calls)
    odd = {**RELEASE, "release_tag": "v0.3.0/../x?y", "git_commit": "main"}
    assert script.release_facts("o", "r", odd, lambda u, t: pytest.fail("no URL for a malformed pin")) == script.ReleaseFacts()


@pytest.mark.parametrize("reply", [b"not json", b"[]", b'{"sha": 3}', b'{"message": "rate limited"}', b'{"content": "@@@"}'])
def test_release_facts_treats_a_bad_reply_as_unavailable(reply):
    assert script.release_facts("o", "r", RELEASE, lambda u, t: reply) == script.ReleaseFacts()


def test_release_facts_treats_a_failing_fetch_as_unavailable():
    def failing(url, with_token):
        raise urllib.error.URLError("offline")

    assert script.release_facts("o", "r", RELEASE, failing) == script.ReleaseFacts()


def _http(code):
    return urllib.error.HTTPError("https://api.github.com/x", code, "x", {}, None)


def _fetch_failing_on(marker, error):
    def fake(url, with_token):
        if marker in url:
            raise error
        if "/commits/" in url:
            return json.dumps({"sha": COMMIT}).encode()
        return json.dumps({"content": base64.b64encode(json.dumps({"digest": DIGEST}).encode()).decode()}).encode()

    return fake


@pytest.mark.parametrize("marker,code,expected", [
    ("/contents/", 404, script.ReleaseFacts(COMMIT, script.NOT_FOUND)),
    ("/commits/", 404, script.ReleaseFacts(script.NOT_FOUND, DIGEST)),
    ("/commits/", 422, script.ReleaseFacts(script.NOT_FOUND, DIGEST)),
    ("/contents/", 422, script.ReleaseFacts(COMMIT, None)),
    ("/contents/", 403, script.ReleaseFacts(COMMIT, None)),
    ("/contents/", 500, script.ReleaseFacts(COMMIT, None)),
    ("/commits/", 403, script.ReleaseFacts(None, DIGEST)),
    ("/commits/", 429, script.ReleaseFacts(None, DIGEST)),
    ("/commits/", 500, script.ReleaseFacts(None, DIGEST)),
])
def test_release_facts_distinguishes_absent_from_unavailable(marker, code, expected):
    assert script.release_facts("o", "r", RELEASE, _fetch_failing_on(marker, _http(code))) == expected


@pytest.mark.parametrize("facts,expected", [
    (script.ReleaseFacts(script.NOT_FOUND, DIGEST), "the release tag v0.3.0 does not exist in the ontology repository"),
    (script.ReleaseFacts(COMMIT, script.NOT_FOUND), f"no contract-manifest.json is published at commit {COMMIT}"),
])
def test_a_missing_tag_or_manifest_fails(facts, expected):
    outcome = script.decide(RELEASE, "0.3.0", ["v0.3.0"], [], (), facts)
    assert outcome.code == 1 and outcome.message.startswith("FAIL:") and expected in outcome.message


@pytest.mark.parametrize("marker,code,exit_code", [
    ("/contents/", 404, 1), ("/commits/", 404, 1), ("/commits/", 422, 1),
    ("/contents/", 403, 0), ("/contents/", 500, 0), ("/commits/", 403, 0), ("/commits/", 500, 0),
])
def test_main_exit_code_for_an_http_error(monkeypatch, capsys, tmp_path, marker, code, exit_code):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    pin = packaged_release_pin(monkeypatch, tmp_path)
    manifest = base64.b64encode(json.dumps({"digest": pin["bundle_digest"]}).encode()).decode()

    def fake_open(request, timeout):
        url = request.full_url
        if marker in url:
            raise _http(code)
        if "/releases?" in url:
            return Response(json.dumps([{"tag_name": pin["release_tag"]}]).encode())
        if "/commits/" in url:
            return Response(json.dumps({"sha": pin["git_commit"]}).encode())
        return Response(json.dumps({"content": manifest}).encode())

    monkeypatch.setattr(script, "_open", fake_open)
    assert script.main() == exit_code
    out = capsys.readouterr()
    assert (out.err.startswith("FAIL:") if exit_code else out.out.startswith("warning:"))


def test_the_redirect_handler_keeps_the_token_on_the_api():
    handler = script._ApiOnlyRedirects()
    request = script.urllib.request.Request("https://api.github.com/x", headers={"Authorization": "Bearer t"})
    other = "https://" + ".".join(("other", "example", "org")) + "/y"
    for refused in (other, "http://api.github.com/y"):
        with pytest.raises(urllib.error.HTTPError):
            handler.redirect_request(request, None, 301, "Moved", {}, refused)
    followed = handler.redirect_request(request, None, 301, "Moved", {}, "https://api.github.com/y")
    assert followed is not None and followed.full_url == "https://api.github.com/y"
    with pytest.raises(urllib.error.HTTPError):
        handler.redirect_request(request, None, 301, "Moved", {}, "https://api.github.com:8443/y")
    on_default_port = handler.redirect_request(request, None, 301, "Moved", {}, "https://api.github.com:443/y")
    assert on_default_port is not None and on_default_port.full_url == "https://api.github.com:443/y"


@pytest.mark.parametrize(
    "url, expected",
    [
        ("https://api.github.com/y", True),
        ("https://api.github.com:443/y", True),
        ("https://api.github.com:8443/y", False),
        ("https://api.github.com:bad/y", False),
        ("https://user@api.github.com/y", False),
    ],
)
def test_is_api_url_requires_the_default_port(url, expected):
    assert script._is_api_url(url) is expected


def test_the_opener_has_only_the_token_safe_redirect_handler():
    assert [type(h) for h in script._OPENER.handlers if isinstance(h, urllib.request.HTTPRedirectHandler)] == [script._ApiOnlyRedirects]


def test_fetch_goes_through_open(monkeypatch):
    seen = []

    def fake_open(request, timeout):
        seen.append(request.full_url)
        return io.BytesIO(b"ok")

    monkeypatch.setattr(script, "_open", fake_open)
    assert script._fetch("https://api.github.com/x", True) == b"ok"
    assert seen == ["https://api.github.com/x"]


@pytest.mark.parametrize("url", ["http://api.github.com/x", "https://" + ".".join(("other", "example", "org")) + "/x", "file:///x"])
def test_fetch_refuses_a_non_api_url_before_opening_anything(monkeypatch, url):
    monkeypatch.setattr(script, "_open", lambda request, timeout: pytest.fail("no request may be made"))
    with pytest.raises(ValueError):
        script._fetch(url, True)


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


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _serve(monkeypatch, tmp_path, commit_sha=None, digest=None, releases=None):
    """Fake request opener serving a published release of the packaged pin; returns the list of (url, Authorization) seen."""
    pin = packaged_release_pin(monkeypatch, tmp_path)
    commit_sha = pin["git_commit"] if commit_sha is None else commit_sha
    digest = pin["bundle_digest"] if digest is None else digest
    releases = [{"tag_name": pin["release_tag"], "draft": False, "prerelease": False}] if releases is None else releases
    seen = []

    def fake_urlopen(request, timeout):
        seen.append((request.full_url, request.get_header("Authorization")))
        url = request.full_url
        if "/releases?" in url:
            return Response(json.dumps(releases).encode())
        if "/commits/" in url:
            return Response(json.dumps({"sha": commit_sha}).encode())
        if "/contents/contract-manifest.json" in url:
            return Response(json.dumps({"content": base64.b64encode(json.dumps({"digest": digest}).encode()).decode()}).encode())
        raise AssertionError(f"unexpected URL {url}")

    monkeypatch.setattr(script, "_open", fake_urlopen)
    return seen


def test_main_verifies_the_packaged_release_pin(monkeypatch, capsys, tmp_path):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    seen = _serve(monkeypatch, tmp_path)
    assert script.main() == 0
    out = capsys.readouterr()
    assert out.out.startswith("ok:") and f"release {RELEASE_TAG} at 0.4.0" in out.out and out.err == ""
    pin = load_pin()
    assert [url for url, _ in seen] == [
        "https://api.github.com/repos/aywengo/kafka-sre-ontology/releases?per_page=100&page=1",
        f"https://api.github.com/repos/aywengo/kafka-sre-ontology/commits/tags/{RELEASE_TAG}",
        f"https://api.github.com/repos/aywengo/kafka-sre-ontology/contents/contract-manifest.json?ref={pin['git_commit']}",
    ]


def test_main_fails_when_the_tag_resolves_to_a_different_commit(monkeypatch, capsys, tmp_path):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    _serve(monkeypatch, tmp_path, commit_sha=OTHER_COMMIT)
    assert script.main() == 1
    err = capsys.readouterr().err
    assert err.startswith("FAIL:") and OTHER_COMMIT in err


def test_main_fails_when_the_published_digest_differs(monkeypatch, capsys, tmp_path):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    _serve(monkeypatch, tmp_path, digest=OTHER_DIGEST)
    assert script.main() == 1
    assert OTHER_DIGEST in capsys.readouterr().err


def test_main_fails_when_the_tag_is_not_a_published_release(monkeypatch, capsys, tmp_path):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    _serve(monkeypatch, tmp_path, releases=[{"tag_name": RELEASE_TAG, "draft": True}])
    assert script.main() == 1
    assert "not a published release" in capsys.readouterr().err


def test_token_is_sent_to_the_api_only_and_never_printed(monkeypatch, capsys, tmp_path):
    token = "KSRE-SYNTHETIC-SECRET-MARKER-07"
    monkeypatch.setenv("GITHUB_TOKEN", token)
    seen = _serve(monkeypatch, tmp_path)
    assert script.main() == 0
    out = capsys.readouterr()
    assert token not in out.out and token not in out.err
    assert len(seen) == 3
    assert all(url.startswith("https://api.github.com/") for url, _ in seen)
    assert [auth for _, auth in seen] == [f"Bearer {token}"] * 3


def test_main_is_a_warning_not_a_failure_when_offline(monkeypatch, capsys):
    def offline(request, timeout):
        raise urllib.error.URLError("offline")

    monkeypatch.setattr(script, "_open", offline)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    assert script.main() == 0
    assert "warning" in capsys.readouterr().out


def _serve_unreleased(monkeypatch, digest=None, manifest_status=None, releases=b"[]", tags=b"[]"):
    """Fake opener for the packaged (unreleased-commit) pin: the two lists and the manifest at the pinned commit."""
    pin = load_pin()
    assert pin["pin_status"] == "unreleased-commit" and pin["release_tag"] is None
    digest = pin["bundle_digest"] if digest is None else digest
    seen = []

    def fake_urlopen(request, timeout):
        url = request.full_url
        seen.append(url)
        if "/releases?" in url:
            return Response(releases)
        if "/tags?" in url:
            return Response(tags)
        if "/contents/contract-manifest.json" in url:
            if manifest_status is not None:
                raise _http(manifest_status)
            return Response(json.dumps({"content": base64.b64encode(json.dumps({"digest": digest}).encode()).decode()}).encode())
        raise AssertionError(f"unexpected URL {url}")

    monkeypatch.setattr(script, "_open", fake_urlopen)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    return seen


def test_main_for_the_packaged_unreleased_pin_fetches_the_two_lists_and_the_manifest_at_the_pinned_commit(monkeypatch, capsys):
    seen = _serve_unreleased(monkeypatch)
    pin = load_pin()
    assert script.main() == 0
    out = capsys.readouterr().out
    assert out.startswith("ok:") and pin["git_commit"] in out and pin["bundle_digest"] in out
    assert [u.split("/repos/aywengo/kafka-sre-ontology/")[1] for u in seen] == [
        "releases?per_page=100&page=1", "tags?per_page=100&page=1",
        f"contents/contract-manifest.json?ref={pin['git_commit']}",
    ]
    assert not any("/commits/tags/" in u for u in seen)  # an unreleased commit has no tag to resolve


def test_main_fails_for_an_unreleased_pin_whose_commit_publishes_another_digest(monkeypatch, capsys):
    _serve_unreleased(monkeypatch, digest=OTHER_DIGEST)
    assert script.main() == 1
    err = capsys.readouterr().err
    assert err.startswith("FAIL:") and OTHER_DIGEST in err and load_pin()["bundle_digest"] in err


def test_main_fails_for_an_unreleased_pin_whose_commit_publishes_no_manifest(monkeypatch, capsys):
    _serve_unreleased(monkeypatch, manifest_status=404)
    assert script.main() == 1
    assert "no contract-manifest.json" in capsys.readouterr().err


@pytest.mark.parametrize("status", [403, 500])
def test_main_warns_for_an_unreleased_pin_whose_manifest_cannot_be_read(monkeypatch, capsys, status):
    _serve_unreleased(monkeypatch, manifest_status=status)
    assert script.main() == 0
    assert capsys.readouterr().out.startswith("warning:")


@pytest.mark.parametrize("releases,tags", [
    (json.dumps([{"tag_name": "v0.4.0"}]).encode(), b"[]"), (b"[]", json.dumps([{"name": "v0.4.1"}]).encode()),
])
def test_main_fails_for_the_packaged_unreleased_pin_once_its_line_is_published(monkeypatch, capsys, releases, tags):
    """The pin must then move to the published release; a matching digest at the commit does not excuse it."""
    _serve_unreleased(monkeypatch, releases=releases, tags=tags)
    assert script.main() == 1
    assert "Move the pin to the published release" in capsys.readouterr().err


@pytest.mark.parametrize("facts,code,text", [
    (script.ReleaseFacts(None, DIGEST), 0, "ok:"),
    (script.ReleaseFacts(None, OTHER_DIGEST), 1, OTHER_DIGEST),
    (script.ReleaseFacts(None, script.NOT_FOUND), 1, "no contract-manifest.json"),
    (script.ReleaseFacts(None, None), 0, "warning:"),
    (None, 0, "ok:"),
])
def test_decide_for_an_unreleased_pin_checks_the_digest_published_at_the_commit(facts, code, text):
    pin = {**RELEASE, "version": "0.4.0", "pin_status": "unreleased-commit", "release_tag": None}
    outcome = script.decide(pin, "0.4.0", [], [], (), facts)
    assert outcome.code == code and text in outcome.message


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
