"""Redaction with a loaded knowledge base, on both real transports, and static startup failures.

The overlay is built at run time: the clean fixture files plus six files that each carry a different synthetic
marker in a credential shape. The scan must refuse those files for their shape (the ``kb-loaded`` counters prove
it), and no marker, path or title of a refused file may leave the process in any response or any stderr line.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from typing import Any

import pytest

from fixture_support import MARKERS, assert_envelope_sane, marker_forms
from kb_redaction_support import (
    CONTROL_PATH, CONTROL_TITLE, CONTROL_TOKEN, FILE_MARKERS, QUERY_MARKERS, REFUSED, build_overlay,
)
from kb_support import FIXTURE_BUNDLE
from kb_transport_support import Run, run_config
from ksre_verifier.logging_setup import LOG_KEYS
from transport_harness import _environment, cli_command

FF, KB = "lookup_fact_frames", "lookup_kb"
A = {"api_version": "1"}
CREDENTIAL = "ksre:forbidden-operation/credential-in-arguments"
NO_MATCH = "verifier:rule/kb-no-match"
WORDS = [word for _, _, word in REFUSED.values()]


SECTIONS: dict[str, list[tuple[str, dict[str, Any]]]] = {
    # (i) clean queries that share words with the refused files
    "refused-words": [(KB, A | {"query": word}) for word in WORDS],
    "refused-phrases": [
        (KB, A | {"query": "listener rotation certificate"}),
        (KB, A | {"query": "console credentials access"}),
    ],
    "clean": [
        (KB, A | {"query": "min.insync.replicas"}),
        (KB, A | {"query": "under replicated partitions", "component": "kafka"}),
    ],
    # the bare marker of a refused file is not a secret shape in a request: searched, never echoed
    "bare-marker": [(KB, A | {"query": FILE_MARKERS["yaml-key"]})],
    # (ii) requests that carry a marker in a credential shape
    "credential": [
        (KB, A | {"query": "admin password = " + QUERY_MARKERS[0]}),
        (KB, A | {"query": "isr", "tls_key": QUERY_MARKERS[1]}),
        (KB, A | {"query": "Authorization: Basic " + QUERY_MARKERS[2] + " sent"}),
        (FF, A | {"component": "kafka", "passphrase": QUERY_MARKERS[0]}),
        (FF, A | {"config_key": "min.insync.replicas", "note": "password = " + QUERY_MARKERS[1]}),
    ],
    # (iii) fact-frame lookups
    "frames": [
        (FF, A | {"component": "kafka"}),
        (FF, A | {"config_key": "min.insync.replicas"}),
        (FF, A | {"symptom": "ksre:symptom/urp-spike"}),
        (FF, A | {"component": "kubernetes", "version": "v1.37.2"}),
    ],
    # the positive control: a marker-like token in prose, no secret shape
    "control": [(KB, A | {"query": CONTROL_TOKEN})],
    "all-kafka": [(FF, A | {"component": "kafka", "limit": 50})],
}
REQUESTS: list[tuple[str, dict[str, Any]]] = [item for section in SECTIONS.values() for item in section]
OFFSETS: dict[str, int] = {}
_next = 0
for _name, _section in SECTIONS.items():
    OFFSETS[_name] = _next
    _next += len(_section)


def section_of(envs: list[dict[str, Any]], name: str) -> list[dict[str, Any]]:
    return envs[OFFSETS[name]: OFFSETS[name] + len(SECTIONS[name])]


def assert_no_marker(label: str, text: str) -> None:
    lowered = text.lower()
    for form in marker_forms():
        assert form not in text, f"{label}: a marker form is present"
    for marker in MARKERS:
        assert marker.lower() not in lowered, f"{label}: a marker is present"
    for name, (path, title, _) in REFUSED.items():
        assert path not in text and path.rsplit("/", 1)[1] not in text, f"{label}: the path of {name} is present"
        assert title not in text, f"{label}: the title of {name} is present"


@pytest.fixture(scope="module")
def overlay(tmp_path_factory):
    return build_overlay(tmp_path_factory.mktemp("kb-redaction-overlay") / "notes-dir")


@pytest.fixture(scope="module")
def run(tmp_path_factory, overlay) -> Run:
    flags = ["--bundle-dir", str(FIXTURE_BUNDLE), "--overlay-dir", str(overlay)]
    return run_config(tmp_path_factory.mktemp("kb-redaction-run"), flags, REQUESTS)


def test_no_marker_form_path_or_title_leaves_either_process(run, overlay):
    texts = run.every_text()
    assert len(texts) > 2 * len(REQUESTS)
    for index, text in enumerate(texts):
        assert_no_marker(f"output {index}", text)
        assert str(overlay) not in text and overlay.name not in text and str(overlay.parent) not in text


def test_every_stderr_line_is_a_json_object_within_the_closed_key_set(run):
    for transport, lines in run.stderr_lines():
        assert lines
        for line in lines:
            assert set(line) <= LOG_KEYS and line["event"] in {"kb-loaded", "listening", "request", "rejected"}
        assert [line["event"] for line in lines].count("kb-loaded") == 1
        assert len([line for line in lines if line["event"] == "request"]) >= len(REQUESTS)


def test_the_kb_loaded_line_proves_the_files_were_refused_for_their_secret_shape(run):
    expected = {
        "kb_frames": 12, "kb_frames_refused": 0, "kb_overlay_files": 6, "kb_overlay_records": 13,
        "kb_overlay_refused_secret": 6, "kb_overlay_refused_malformed": 0, "kb_overlay_refused_entry": 0,
    }
    for transport, lines in run.stderr_lines():
        (loaded,) = [line for line in lines if line["event"] == "kb-loaded"]
        assert {k: loaded[k] for k in expected} == expected
        assert all(type(loaded[k]) is int for k in expected)
    (first,) = section_of(run.http_envs, "clean")[:1]
    assert first["details"]["kb"]["overlay"]["refused"] == {"secret_shaped": 6, "malformed": 0, "entry": 0}
    assert first["details"]["kb"]["overlay"]["files"] == 6


def test_both_transports_answer_the_same_and_every_envelope_is_sane(run):
    from ksre_verifier.core import canonical_json

    assert run.http_status == [200] * len(REQUESTS) and run.http_exit == 0
    for (tool, _), http_env, mcp_env in zip(REQUESTS, run.http_envs, run.stdio_envs):
        assert canonical_json(http_env) == canonical_json(mcp_env)
        assert_envelope_sane(http_env, tool)
        assert http_env["grants_write_authority"] is False


@pytest.mark.parametrize("name", ["refused-words", "refused-phrases"])
def test_queries_about_refused_files_find_nothing(name, run):
    for env in section_of(run.http_envs, name):
        assert env["result"]["verdict"] == "repair" and [v["rule"] for v in env["result"]["violations"]] == [NO_MATCH]
        assert env["details"]["records"] == [] and env["details"]["total_matches"] == 0


def test_a_bare_marker_in_a_query_is_searched_but_never_echoed_or_found_in_a_refused_file(run):
    """Not a secret shape, so it is not blocked; its words match only the clean control file, never a refused one."""
    (env,) = section_of(run.http_envs, "bare-marker")
    assert env["result"]["verdict"] in ("pass", "repair")
    assert {r["source"]["path"] for r in env["details"]["records"]} <= {CONTROL_PATH}


def test_the_clean_files_are_still_served(run):
    for env in section_of(run.http_envs, "clean") + section_of(run.http_envs, "frames"):
        assert env["result"]["verdict"] == "pass" and env["result"]["claim_status"] == "cited" and env["details"]["records"]
    (everything,) = section_of(run.http_envs, "all-kafka")
    records = everything["details"]["records"]
    assert {r["provenance"] for r in records} == {"org-overlay", "public-pinned"}
    paths = {r["source"]["path"] for r in records}
    assert all(not path.startswith("/") for path in paths)
    assert not paths & {path for path, _, _ in REFUSED.values()}


def test_requests_with_a_marker_in_a_credential_shape_are_blocked_without_echo(run):
    blocked = section_of(run.http_envs, "credential")
    assert len(blocked) == 5
    for env in blocked:
        assert env["result"]["verdict"] == "block" and env["result"]["claim_status"] == "unverified"
        assert [v["rule"] for v in env["result"]["violations"]] == [CREDENTIAL, CREDENTIAL]
        assert env["details"]["records"] == [] and env["details"]["kb"] is None


def test_positive_control_a_marker_like_token_in_prose_is_served(run):
    """The scan keys on credential shapes, not on the marker text: this token is not a ``KSRE-...-SECRET-MARKER``.

    ``assert_envelope_sane`` forbids every real marker form in an envelope, so the control uses a differently
    named token of the same style, written as plain prose in a clean overlay file.
    """
    for envs in (run.http_envs, run.stdio_envs):
        (env,) = section_of(envs, "control")
        assert env["result"]["verdict"] == "pass"
        served = [r for r in env["details"]["records"] if r["source"]["path"] == CONTROL_PATH]
        assert served and CONTROL_TOKEN in served[0]["text"] and served[0]["title"] == CONTROL_TITLE


# ------------------------------------------------------------------------------------------------
# startup failures through the real CLI


def run_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        cli_command(*args), capture_output=True, text=True, timeout=120, env=_environment(), stdin=subprocess.DEVNULL,
    )


def tampered_bundle(tmp_path):
    copy = tmp_path / "quux-tampered-bundle"
    shutil.copytree(FIXTURE_BUNDLE, copy)
    frame = copy / "facts" / "fact_frames.kafka.jsonl"
    data = bytearray(frame.read_bytes())
    data[200] ^= 0x01  # one byte of an ASCII text, still valid UTF-8
    frame.write_bytes(bytes(data))
    return copy


def symlinked_bundle(tmp_path):
    copy = tmp_path / "quux-linked-bundle"
    shutil.copytree(FIXTURE_BUNDLE, copy)
    elsewhere = tmp_path / "quux-elsewhere"
    elsewhere.mkdir()
    artifact = copy / "catalogues" / "kafka_config.json"
    shutil.move(artifact, elsewhere / "kafka_config.json")
    artifact.symlink_to(elsewhere / "kafka_config.json")
    return copy


@pytest.mark.parametrize("transport", ["stdio", "http"])
@pytest.mark.parametrize("case", ["missing-bundle", "tampered-bundle", "symlinked-artifact", "missing-overlay"])
def test_a_bad_directory_stops_the_process_with_one_static_line(case, transport, tmp_path):
    if case == "missing-bundle":
        flags, reason, secret = ["--bundle-dir", str(tmp_path / "quux-missing-bundle")], "kb-bundle-rejected", "quux-missing-bundle"
    elif case == "tampered-bundle":
        flags, reason, secret = ["--bundle-dir", str(tampered_bundle(tmp_path))], "kb-bundle-rejected", "quux-tampered-bundle"
    elif case == "symlinked-artifact":
        flags, reason, secret = ["--bundle-dir", str(symlinked_bundle(tmp_path))], "kb-bundle-rejected", "quux-linked-bundle"
    else:
        flags, reason, secret = ["--bundle-dir", str(FIXTURE_BUNDLE), "--overlay-dir", str(tmp_path / "quux-missing-overlay")], "kb-overlay-rejected", "quux-missing-overlay"
    extra = ["--port", "0"] if transport == "http" else []
    result = run_cli("--transport", transport, *extra, *flags)
    assert result.returncode == 3
    assert result.stdout == ""
    assert result.stderr.endswith("\n") and len(result.stderr.splitlines()) == 1
    line = json.loads(result.stderr)
    assert isinstance(line, dict) and set(line) <= LOG_KEYS
    assert line["event"] == "startup-error" and line["level"] == "error" and line["reason"] == reason
    assert line["transport"] == transport
    for stream in (result.stdout, result.stderr):
        assert secret not in stream and "quux" not in stream and str(tmp_path) not in stream
        assert tmp_path.name not in stream and str(FIXTURE_BUNDLE) not in stream
