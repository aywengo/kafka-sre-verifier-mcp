"""``GET /healthz``, ``/readyz`` and ``/metrics`` (contract section 8.3): bodies, statuses, silence and no request text."""

from __future__ import annotations

import json
import threading
from types import SimpleNamespace

import pytest

from fixture_support import base_args
from kb_support import FIXTURE_BUNDLE, ROOT
from ksre_verifier import metrics as metrics_module
from ksre_verifier.core import Verifier, canonical_json
from ksre_verifier.envelope import transport_failure_envelope
from ksre_verifier.kb import KnowledgeBase
from ksre_verifier.metrics import Metrics
from ksre_verifier.ontology import StartupError
from ksre_verifier.readiness import NOT_READY_DOCUMENT, ONTOLOGY_CACHE_SECONDS, Readiness
from ops_support import MARKER, InProcessServer, parse_exposition, sample_value

FIXTURE_OVERLAY = ROOT / "tests" / "fixtures" / "kb" / "overlay"
JSON = {"Content-Type": "application/json"}
OPS = ("/healthz", "/readyz", "/metrics")
STATIC_405 = canonical_json(transport_failure_envelope("malformed-payload"))
NOT_CONFIGURED = {"ontology": "ok", "kb_bundle": "not-configured", "kb_overlay": "not-configured"}


def ready_document(status: str, **checks: str) -> str:
    return canonical_json({"status": status, "checks": {**NOT_CONFIGURED, **checks}})


@pytest.fixture(scope="module")
def server():
    with InProcessServer() as srv:
        yield srv


@pytest.fixture(scope="module")
def knowledge_base() -> KnowledgeBase:
    return KnowledgeBase.from_paths(FIXTURE_BUNDLE, FIXTURE_OVERLAY)


def assert_headers(headers: dict[str, str], body: bytes, content_type: str = "application/json; charset=utf-8") -> None:
    assert headers["content-type"] == content_type
    assert headers["content-length"] == str(len(body))
    assert headers["cache-control"] == "no-store"
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["server"] == "kafka-sre-verifier-mcp"
    assert headers["connection"] == "close"


# ----------------------------------------------------------------------------- /healthz

def test_healthz_exact_body_and_headers(server, capsys):
    capsys.readouterr()
    status, headers, body = server.request("GET", "/healthz")
    assert status == 200 and body == canonical_json({"status": "ok"}).encode() == b'{"status":"ok"}'
    assert_headers(headers, body)
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("path", ["/healthz?a=1", "/healthz?", "/healthz#frag", "/healthz?x=%2e%2e#y"])
def test_query_string_and_fragment_are_ignored(server, path):
    status, _, body = server.request("GET", path)
    assert status == 200 and body == b'{"status":"ok"}'


@pytest.mark.parametrize("path", ["/healthz/", "/health", "/ready", "/v1/healthz", "/readyz/", "/metrics/", "/v1/metrics", "/Healthz","/healthz%2f", "/healthz;x"])
def test_near_miss_paths_are_unknown_tool(server, path):
    status, headers, body = server.request("GET", path)
    assert status == 404 and body.decode() == canonical_json(transport_failure_envelope("unknown-tool"))
    assert_headers(headers, body)


# ----------------------------------------------------------------------------- /readyz over HTTP

def test_readyz_without_a_knowledge_base(server, capsys):
    capsys.readouterr()
    status, headers, body = server.request("GET", "/readyz")
    assert status == 200 and body.decode() == ready_document("ready")
    assert json.loads(body) == {"status": "ready", "checks": NOT_CONFIGURED}
    assert_headers(headers, body)
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("which,expected", [
    ("both", {"kb_bundle": "ok", "kb_overlay": "ok"}),
    ("bundle", {"kb_bundle": "ok", "kb_overlay": "not-configured"}),
    ("overlay", {"kb_bundle": "not-configured", "kb_overlay": "ok"}),
])
def test_readyz_with_the_fixture_knowledge_base(which, expected):
    kb = KnowledgeBase.from_paths(FIXTURE_BUNDLE if which in ("both", "bundle") else None, FIXTURE_OVERLAY if which in ("both", "overlay") else None)
    with InProcessServer(Verifier(kb=kb)) as srv:
        status, _, body = srv.request("GET", "/readyz")
    assert status == 200 and body.decode() == ready_document("ready", **expected)


def test_readyz_503_when_the_self_check_fails():
    def failing() -> None:
        raise StartupError("static text")

    with InProcessServer(readiness=Readiness(Verifier(), ontology_check=failing)) as srv:
        status, headers, body = srv.request("GET", "/readyz")
    assert status == 503 and body.decode() == ready_document("not-ready", ontology="failed")
    assert_headers(headers, body)
    assert "static text" not in body.decode()


def test_readyz_503_when_the_loaded_identity_no_longer_matches(knowledge_base):
    fake = SimpleNamespace(identity_json=knowledge_base.identity_json, manifest_sha256=knowledge_base.manifest_sha256)
    readiness = Readiness(SimpleNamespace(knowledge_base=fake))
    with InProcessServer(readiness=readiness) as srv:
        assert srv.request("GET", "/readyz")[0] == 200
        fake.identity_json = fake.identity_json.replace('"frames":', '"frames": ', 1)  # any change of the reported identity
        status, _, body = srv.request("GET", "/readyz")
    assert status == 503
    assert body.decode() == ready_document("not-ready", kb_bundle="failed", kb_overlay="failed")


def test_an_exception_inside_the_check_is_the_static_503(monkeypatch):
    readiness = Readiness(Verifier())

    def boom() -> None:
        raise RuntimeError(MARKER)

    monkeypatch.setattr(readiness, "_kb_parts", boom)
    with InProcessServer(readiness=readiness) as srv:
        status, headers, body = srv.request("GET", "/readyz")
    assert status == 503 and body.decode() == canonical_json(NOT_READY_DOCUMENT)
    assert_headers(headers, body)
    assert MARKER not in body.decode()


def test_an_injected_check_that_raises_is_the_static_503():
    class Raising:
        def check(self):
            raise RuntimeError(MARKER)

    with InProcessServer(readiness=Raising()) as srv:  # type: ignore[arg-type]
        status, _, body = srv.request("GET", "/readyz")
    assert status == 503 and body.decode() == canonical_json(NOT_READY_DOCUMENT)


# ----------------------------------------------------------------------------- the readiness unit

def test_the_ontology_check_is_cached_for_the_period():
    now = [100.0]
    calls = []
    readiness = Readiness(Verifier(), clock=lambda: now[0], ontology_check=lambda: calls.append(1))
    for offset in (0.0, 1.0, ONTOLOGY_CACHE_SECONDS - 0.01):
        now[0] = 100.0 + offset
        assert readiness.check()[0] is True
    assert len(calls) == 1
    now[0] = 100.0 + ONTOLOGY_CACHE_SECONDS
    readiness.check()
    assert len(calls) == 2
    now[0] = 50.0  # a clock that went backwards is not trusted
    readiness.check()
    assert len(calls) == 3


def test_a_failed_outcome_is_cached_too():
    now = [0.0]
    calls = []

    def failing() -> None:
        calls.append(1)
        raise StartupError("x")

    readiness = Readiness(Verifier(), clock=lambda: now[0], ontology_check=failing)
    assert readiness.check()[0] is False and readiness.check()[0] is False
    assert len(calls) == 1


def test_concurrent_probes_make_one_run():
    calls = []
    gate = threading.Event()

    def slow() -> None:
        calls.append(1)
        gate.wait(5)

    readiness = Readiness(Verifier(), ontology_check=slow)
    results = []
    threads = [threading.Thread(target=lambda: results.append(readiness.check()[0])) for _ in range(6)]
    for thread in threads:
        thread.start()
    gate.set()
    for thread in threads:
        thread.join(20)
    assert results == [True] * 6 and len(calls) == 1


def test_the_default_check_runs_the_real_self_check_and_commit_check(monkeypatch):
    import ksre_verifier.ontology as ontology

    seen = []
    monkeypatch.setattr(ontology, "self_check", lambda *a, **k: seen.append("self_check"))
    monkeypatch.setattr(ontology, "verify_installed_commit", lambda *a, **k: seen.append("commit") or False)
    assert Readiness(Verifier()).check()[0] is True and seen == ["self_check", "commit"]
    monkeypatch.setattr(ontology, "verify_installed_commit", lambda *a, **k: (_ for _ in ()).throw(StartupError("different")))
    assert Readiness(Verifier()).check()[0] is False


def identity_parts(kb: KnowledgeBase) -> dict:
    return json.loads(kb.identity_json)


@pytest.mark.parametrize("mutate", [
    lambda identity: identity["bundle"].update(manifest_sha256="0" * 63),
    lambda identity: identity["bundle"].update(manifest_sha256="A" * 64),
    lambda identity: identity["bundle"].update(extra=1),
    lambda identity: identity["overlay"].update(digest="not-a-digest"),
    lambda identity: identity["overlay"].update(records=-1),
    lambda identity: identity.update(extra=1),
])
def test_an_identity_that_fails_the_schema_is_failed(knowledge_base, mutate):
    identity = identity_parts(knowledge_base)
    mutate(identity)
    fake = SimpleNamespace(identity_json=json.dumps(identity, sort_keys=True, separators=(",", ":")), manifest_sha256=knowledge_base.manifest_sha256)
    assert Readiness(SimpleNamespace(knowledge_base=fake)).check() == (False, {"status": "not-ready", "checks": {**NOT_CONFIGURED, "kb_bundle": "failed", "kb_overlay": "failed"}})


def test_a_manifest_digest_that_differs_from_the_loaded_one_is_failed(knowledge_base):
    fake = SimpleNamespace(identity_json=knowledge_base.identity_json, manifest_sha256="1" * 64)
    assert Readiness(SimpleNamespace(knowledge_base=fake)).check()[1]["checks"]["kb_bundle"] == "failed"


def test_an_unreadable_knowledge_base_is_failed_and_a_missing_attribute_is_not_configured():
    assert Readiness(SimpleNamespace(knowledge_base=object())).check()[1]["checks"] == {**NOT_CONFIGURED, "kb_bundle": "failed", "kb_overlay": "failed"}
    assert Readiness(object()).check()[1]["checks"] == NOT_CONFIGURED


def test_the_check_reads_no_knowledge_base_file(knowledge_base, monkeypatch):
    import os

    opened = []
    monkeypatch.setattr(os, "open", lambda *a, **k: opened.append(a) or (_ for _ in ()).throw(AssertionError("a file was opened")))
    readiness = Readiness(Verifier(kb=knowledge_base), ontology_check=lambda: None)
    assert readiness.check()[0] is True and opened == []


# ----------------------------------------------------------------------------- /metrics over HTTP

def families(text: str):
    types, samples = parse_exposition(text)
    return types, samples


def test_metrics_content_type_and_parseable_exposition():
    with InProcessServer() as srv:
        status, headers, body = srv.request("GET", "/metrics")
        assert status == 200
        assert_headers(headers, body, "text/plain; version=0.0.4; charset=utf-8")
        types, samples = families(body.decode())
        assert set(types) == {
            "ksre_verifier_build_info", "ksre_verifier_verifications_total", "ksre_verifier_violations_total",
            "ksre_verifier_failures_total", "ksre_verifier_transport_rejections_total", "ksre_verifier_request_duration_seconds",
        }
        assert [(name, labels) for name, labels, _ in samples] == [("ksre_verifier_build_info", {"version": "0.1.0", "ontology_version": "0.3.0"})]


def test_counters_move_by_exactly_one_and_the_histogram_is_cumulative():
    good = json.dumps(base_args()).encode()
    with InProcessServer() as srv:
        def scrape():
            return parse_exposition(srv.request("GET", "/metrics")[2].decode())[1]

        before = scrape()
        assert srv.request("POST", "/v1/check-action", good, JSON)[0] == 200
        after = scrape()
        key = {"tool": "check_action", "gate": "tool-execution", "verdict": "pass"}
        assert sample_value(after, "ksre_verifier_verifications_total", **key) == sample_value(before, "ksre_verifier_verifications_total", **key) + 1
        assert sample_value(after, "ksre_verifier_request_duration_seconds_count", tool="check_action") == 1
        for _ in range(4):
            srv.request("POST", "/v1/check-action", good, JSON)
        srv.request("POST", "/v1/plan-diagnostics", b'{"api_version":"1","symptom":"ksre:symptom/urp-spike"}', JSON)
        srv.request("POST", "/v1/check-action", b"{not json", JSON)  # a transport rejection: not a verification
        srv.request("POST", "/v1/no-such-tool", b"{}", JSON)  # an evaluated unknown-tool call
        final = scrape()
    assert sample_value(final, "ksre_verifier_verifications_total", **key) == 5
    assert sample_value(final, "ksre_verifier_transport_rejections_total", code="malformed-payload") == 1
    assert sample_value(final, "ksre_verifier_verifications_total", tool="unknown", gate="tool-execution", verdict="block") == 1
    assert sample_value(final, "ksre_verifier_violations_total", tool="unknown", gate="tool-execution", code="missing-precondition") == 1
    for tool, count in (("check_action", 5), ("plan_diagnostics", 1), ("unknown", 1)):
        buckets = [(labels["le"], value) for name, labels, value in final if name == "ksre_verifier_request_duration_seconds_bucket" and labels["tool"] == tool]
        assert [le for le, _ in buckets] == list(metrics_module.BUCKET_LABELS)
        values = [value for _, value in buckets]
        assert values == sorted(values) and values[-1] == count
        assert sample_value(final, "ksre_verifier_request_duration_seconds_count", tool=tool) == count
        assert sample_value(final, "ksre_verifier_request_duration_seconds_sum", tool=tool) >= 0


def test_the_exposition_is_deterministic():
    with InProcessServer() as srv:
        srv.request("POST", "/v1/check-action", json.dumps(base_args()).encode(), JSON)
        srv.request("POST", "/v1/no-such-tool", b"{}", JSON)
        assert srv.request("GET", "/metrics")[2] == srv.request("GET", "/metrics")[2]


# ----------------------------------------------------------------------------- silence, methods and Host

def test_get_on_the_three_routes_writes_no_log_line_and_counts_no_verification(capsys):
    with InProcessServer() as srv:
        capsys.readouterr()
        for _ in range(3):
            for route in OPS:
                assert srv.request("GET", route)[0] == 200
        assert capsys.readouterr().err == ""
        samples = parse_exposition(srv.request("GET", "/metrics")[2].decode())[1]
    assert [name for name, _, _ in samples] == ["ksre_verifier_build_info"]


@pytest.mark.parametrize("route", OPS)
@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"])
def test_other_methods_are_405_with_the_static_envelope_and_one_rejected_line(route, method, capsys):
    with InProcessServer() as srv:
        capsys.readouterr()
        body = b"{}" if method in ("POST", "PUT", "PATCH") else None
        status, headers, raw = srv.request(method, route, body, JSON if body else None)
        err = capsys.readouterr().err
        samples = parse_exposition(srv.request("GET", "/metrics")[2].decode())[1]
    assert status == 405 and raw.decode() == STATIC_405
    assert_headers(headers, raw)
    lines = [json.loads(line) for line in err.splitlines()]
    assert [(line["event"], line["tool"], line["verdict"], line["codes"]) for line in lines] == [("rejected", "check_action", "block", ["missing-precondition"])]
    assert sample_value(samples, "ksre_verifier_transport_rejections_total", code="malformed-payload") == 1
    assert not [s for s in samples if s[0] == "ksre_verifier_verifications_total"]


@pytest.mark.parametrize("route", OPS)
@pytest.mark.parametrize("host", ["stranger.example", "127.0.0.1:1", "", None])
def test_a_bad_host_is_421_on_the_ops_routes(route, host, capsys):
    with InProcessServer() as srv:
        capsys.readouterr()
        status, _, raw = srv.request("GET", route, host=host)
        err = capsys.readouterr().err
    assert status == 421 and raw.decode() == STATIC_405
    assert [json.loads(line)["event"] for line in err.splitlines()] == ["rejected"]


def test_a_duplicate_host_header_is_421():
    with InProcessServer() as srv:
        status, _, _ = srv.raw(f"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{srv.port}\r\nHost: localhost\r\n\r\n".encode())
    assert status == 421


# ----------------------------------------------------------------------------- no request text

def test_no_request_text_reaches_a_response_a_log_line_or_the_metrics(capsys):
    hostile_paths = [f"/healthz?{MARKER}={MARKER}", f"/readyz?q={MARKER}#{MARKER}", f"/metrics?{MARKER}", f"/{MARKER}", f"/healthz/{MARKER}", f"/v1/{MARKER}"]
    with InProcessServer() as srv:
        capsys.readouterr()
        bodies = []
        for path in hostile_paths:
            bodies.append(srv.request("GET", path, headers={f"X-{MARKER}": MARKER, "User-Agent": MARKER, "Accept": MARKER})[2])
        for route in OPS:
            bodies.append(srv.request("GET", route, headers={f"X-{MARKER}": MARKER, "Cookie": f"a={MARKER}"})[2])
            bodies.append(srv.request("GET", route, host=f"{MARKER}.example:{srv.port}")[2])
            bodies.append(srv.request("POST", f"{route}?{MARKER}", MARKER.encode(), {"Content-Type": f"{MARKER}/x"})[2])
        bodies.append(srv.raw(f"{MARKER} /healthz HTTP/1.1\r\nHost: 127.0.0.1:{srv.port}\r\n\r\n".encode())[2])
        bodies.append(srv.raw(f"GET /healthz {MARKER}\r\nHost: 127.0.0.1:{srv.port}\r\n\r\n".encode())[2])
        bodies.append(srv.request("GET", "/metrics")[2])
        text = b"".join(bodies).decode("utf-8", "replace") + capsys.readouterr().err
    assert MARKER not in text and MARKER.lower() not in text.lower()
    parse_exposition(bodies[-1].decode())


def test_metrics_module_has_no_dependency_on_the_request():
    registry = Metrics(version=MARKER + "!", ontology_version="a b")
    assert 'version="unknown",ontology_version="unknown"' in registry.render()
