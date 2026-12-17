"""Pin rules, startup self-check, immutable ontology view."""

from __future__ import annotations

import copy
import re
import tomllib
from types import MappingProxyType

import pytest

import ksre
from ksre_verifier import pin as pin_module
from ksre_verifier.ontology import DOCUMENT_NAMES, Ontology, StartupError, get_ontology, load_documents, self_check
from ksre_verifier.pin import MINIMUM_ONTOLOGY_RELEASE, PinError, compare_versions, load_pin, parse_semver, validate_pin

from fixture_support import ROOT

COMMIT = "97b7c5fec8ea7598efd30608c633089a6e914057"
DIGEST = "sha256:" + "0123456789abcdef" * 4
PUBLISHED_DIGEST = "sha256:df2764d9596b00a80bcd1347d3dcd929ff0ae953e5c356889e0a408fcee91232"


def unreleased(**kw):
    """An explicit unreleased-commit pin (its status and tag are set here, not read from the packaged pin)."""
    pin = load_pin()
    pin.update(pin_status="unreleased-commit", release_tag=None)
    pin.update(kw)
    return pin


def release(**kw):
    """An explicit release pin at 0.4.1 (never derived from the packaged pin's status or tag)."""
    pin = load_pin()
    pin.update(version="0.4.1", pin_status="release", release_tag="v0.4.1", bundle_digest=DIGEST)
    pin.update(kw)
    return pin


def test_packaged_pin_is_the_unreleased_0_4_0_commit():
    """Contract 1: ontology 0.4.0 at its exact commit and bundle digest, as an unreleased commit with no tag."""
    pin = load_pin()
    assert pin == {
        "package": "ksre", "repository": "https://github.com/aywengo/kafka-sre-ontology", "version": "0.4.0",
        "git_commit": "97b7c5fec8ea7598efd30608c633089a6e914057", "release_tag": None,
        "bundle_digest": "sha256:df2764d9596b00a80bcd1347d3dcd929ff0ae953e5c356889e0a408fcee91232",
        "pin_status": "unreleased-commit",
    }
    assert (pin["git_commit"], pin["bundle_digest"]) == (COMMIT, PUBLISHED_DIGEST)
    assert MINIMUM_ONTOLOGY_RELEASE == "0.4.0"
    validate_pin(pin)


def test_the_installed_bundle_handshake_is_strict_for_0_4_0():
    """Contract 1: the installed ontology is 0.4.0, its verdict contract is 0.4.0 and its published and computed
    bundle digest is the pinned one; every payload this service builds carries exactly those two values."""
    from ksre import bundle, verdicts

    from ksre_verifier import results

    pin = load_pin()
    assert ksre.__version__ == pin["version"] == "0.4.0"
    assert verdicts.contract_version() == "0.4.0"
    assert bundle.published_digest() == pin["bundle_digest"] == PUBLISHED_DIGEST
    assert bundle.check() == []
    self_check()
    payload = results.passed("tool-execution", "observed")
    assert (payload["contract_version"], payload["bundle_digest"]) == ("0.4.0", PUBLISHED_DIGEST)


@pytest.mark.parametrize("field,value", [
    ("bundle_digest", "sha256:5fb38c3104aa19e13382ae2af10bc25f3cc06dfbc8562e3ac277d0a18829242a"),  # the 0.3.0 bundle
    ("bundle_digest", "sha256:" + "0" * 64),
    ("version", "0.3.0"),
    ("version", "0.4.1"),
])
def test_the_handshake_refuses_a_pin_that_is_not_the_installed_bundle(field, value):
    pin = load_pin()
    pin[field] = value
    with pytest.raises(StartupError):
        self_check(pin=pin)


def test_semantic_comparison_uses_integer_triples():
    assert parse_semver("0.10.0") == (0, 10, 0)
    assert compare_versions("0.10.0", "0.3.0") == 1
    assert compare_versions("0.2.0", "0.3.0") == -1
    assert compare_versions("1.0.0", "1.0.0") == 0
    assert compare_versions("0.3.10", "0.3.9") == 1
    for bad in ("0.3", "v0.3.0", "0.3.0-rc1", "01.0.0", "0.3.0\n", 3, None, ""):
        with pytest.raises(ValueError):
            parse_semver(bad)


@pytest.mark.parametrize("pin", [
    unreleased(),
    unreleased(version="0.10.0"),
    load_pin(),                                     # the packaged unreleased-commit pin itself
    release(),
    release(version="0.10.0"),
    release(version="1.0.0", release_tag="v1.0.0"),
])
def test_valid_pins(pin):
    validate_pin(pin)


@pytest.mark.parametrize("pin", [
    unreleased(version="0.2.0"),                    # a pin below 0.4.0 is never valid, whatever its status
    unreleased(version="0.2.9"),
    unreleased(version="0.3.0"),
    release(version="0.3.9"),
    release(version="0.2.9"),
    unreleased(release_tag="v0.3.0"),               # unreleased-commit requires a null tag
    unreleased(pin_status="interim"),               # the old status no longer exists
    unreleased(pin_status="candidate"),
    unreleased(git_commit="main"),
    unreleased(git_commit=COMMIT[:12]),
    unreleased(git_commit=COMMIT.upper()),
    unreleased(git_commit=COMMIT + "\n"),
    unreleased(version="0.3"),
    unreleased(bundle_digest=None),                 # the digest is always required
    unreleased(bundle_digest="abc"),
    unreleased(bundle_digest=DIGEST.upper()),
    unreleased(bundle_digest=DIGEST[len("sha256:"):]),   # bare hex, no algorithm prefix
    unreleased(bundle_digest=DIGEST + "0"),
    unreleased(bundle_digest=DIGEST + "\n"),
    release(release_tag=None),
    release(release_tag=""),
    release(bundle_digest=None),
    release(bundle_digest="abc"),
    release(bundle_digest=DIGEST + "0"),
])
def test_invalid_pins(pin):
    with pytest.raises(PinError):
        validate_pin(pin)


@pytest.mark.parametrize("mutate", [lambda p: p.pop("package"), lambda p: p.update(extra=1), lambda p: p.update(package=""),
                                    lambda p: p.update(repository=None),
                                    lambda p: p.update(bundle_sha256=None), lambda p: p.pop("bundle_digest")])
def test_pin_shape_is_strict(mutate):
    pin = load_pin()
    mutate(pin)
    with pytest.raises(PinError):
        validate_pin(pin)
    with pytest.raises(PinError):
        validate_pin([])


def test_commit_agrees_between_pin_pyproject_and_lock():
    pin = load_pin()
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    # One source of truth: a PEP 508 direct reference, so no installer can resolve a same-named index package.
    requirements = [d for d in pyproject["project"]["dependencies"] if re.split(r"[ @<>=!~;\[]", d, maxsplit=1)[0] == "ksre"]
    assert requirements == [f"ksre @ git+{pin['repository']}@{pin['git_commit']}"]
    assert "sources" not in pyproject.get("tool", {}).get("uv", {})
    assert pyproject["tool"]["hatch"]["metadata"]["allow-direct-references"] is True
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    packages = [p for p in lock["package"] if p["name"] == "ksre"]
    assert len(packages) == 1
    assert packages[0]["version"] == pin["version"]
    assert packages[0]["source"]["git"].endswith("#" + pin["git_commit"])
    assert "file://" not in (ROOT / "uv.lock").read_text(encoding="utf-8")
    assert not any(isinstance(p.get("source"), dict) and ("path" in p["source"] or "directory" in p["source"]) and p["name"] == "ksre" for p in lock["package"])
    assert re.fullmatch(r"[0-9a-f]{40}", pin["git_commit"])


def test_installed_ontology_version_equals_the_pin():
    assert ksre.__version__ == load_pin()["version"]


def test_package_version():
    import ksre_verifier

    assert ksre_verifier.__version__ == "0.2.0"
    assert tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["license"] == "Apache-2.0"


# ---- startup self-check -----------------------------------------------------------------------


def test_self_check_passes_for_the_packaged_documents():
    self_check()
    assert set(load_documents()) == set(DOCUMENT_NAMES)


@pytest.mark.parametrize("name", DOCUMENT_NAMES)
@pytest.mark.parametrize("empty", [{}, None, [], "", {"version": "0.3.0"}.keys()])
def test_self_check_detects_empty_documents(name, empty):
    docs = load_documents()
    docs[name] = empty
    with pytest.raises(StartupError):
        self_check(docs)


def test_operational_documents_may_declare_another_version_than_the_pin():
    """A document that did not change still declares the version it last changed in (causal: 0.2.0); the bundle
    digest, not that field, ties them to the pin."""
    docs = load_documents()
    assert {doc["version"] for doc in docs.values() if "version" in doc} <= {"0.2.0", "0.3.0", "0.4.0"}
    self_check(docs)


def test_self_check_detects_a_loader_that_swallowed_an_error():
    docs = load_documents({"ownership": lambda: None, "actions": lambda: (_ for _ in ()).throw(ValueError("boom"))})
    with pytest.raises(StartupError):
        self_check(docs)


def test_self_check_detects_an_installed_version_mismatch(monkeypatch):
    monkeypatch.setattr(ksre, "__version__", "0.9.9")
    with pytest.raises(StartupError):
        self_check()


def test_self_check_rejects_an_invalid_pin():
    with pytest.raises(StartupError):
        self_check(pin={"version": "0.3.0"})
    with pytest.raises(StartupError):
        self_check(pin=unreleased(version="0.2.0"))


def test_self_check_detects_a_different_pinned_digest():
    with pytest.raises(StartupError) as info:
        self_check(pin={**load_pin(), "bundle_digest": DIGEST})
    assert str(info.value) == "installed ontology bundle digest differs from the pin"


def test_self_check_uses_the_ontologys_own_bundle_functions():
    from ksre import bundle

    assert bundle.published_digest() == load_pin()["bundle_digest"]
    assert bundle.check() == []  # the installed files are byte-identical to the published manifest


def test_self_check_detects_files_that_differ_from_the_published_bundle(monkeypatch):
    from ksre import bundle

    monkeypatch.setattr(bundle, "check", lambda *a, **k: ["changed since the manifest was written"])
    with pytest.raises(StartupError) as info:
        self_check()
    assert str(info.value) == "installed ontology files differ from the published bundle"  # the problem text is never relayed


def test_self_check_detects_an_unreadable_bundle(monkeypatch):
    from ksre import bundle

    def boom(*a, **k):
        raise OSError("/some/absolute/path")

    monkeypatch.setattr(bundle, "check", boom)
    with pytest.raises(StartupError) as info:
        self_check()
    assert "/" not in str(info.value)


def test_self_check_detects_a_foreign_verdict_contract(monkeypatch):
    from ksre import verdicts

    for foreign in ("0.3.0", "0.3.7", "0.5.0", "1.4.0", "0.4", "0.4.0\n", None):
        monkeypatch.setattr(verdicts, "contract_version", lambda foreign=foreign: foreign)
        with pytest.raises(StartupError) as info:
            self_check()
        assert str(info.value) == "installed ontology verdict contract is not a 0.4.x version"
    monkeypatch.setattr(verdicts, "contract_version", lambda: "0.4.7")
    self_check()  # any 0.4.x is the line this service speaks


def test_startup_errors_carry_no_data():
    docs = load_documents()
    docs["causal"] = {}
    with pytest.raises(StartupError) as info:
        self_check(docs)
    assert str(info.value) == "an operational ontology document is missing or empty"


# ---- immutable catalogue ----------------------------------------------------------------------


def test_catalogue_contents():
    ont = get_ontology()
    assert "ksre:action/restart-broker" in ont.actions and len(ont.actions) == 8
    assert ont.symptoms == tuple(ont.symptoms) and len(ont.symptoms) == 5
    assert ont.collectors["ksre:collector/inspect-isr-status"] == "ksre:action-class/read"
    assert ont.resources["ksre:resource/broker-pod"].kind == "Pod"
    assert ont.resources["ksre:resource/broker-pod"].tier == "ksre:tier/managed-k8s-resource"
    assert ont.is_gitops_resource("ksre:resource/gitops-kafka-repo")
    assert ont.is_gitops_resource("ksre:resource/argocd-application")
    assert not ont.is_gitops_resource("ksre:resource/strimzi-kafka-cr")
    assert ont.invariants == {f"ksre:ownership-invariant/R{i}" for i in (1, 2, 3, 4, 5)}
    assert {"statefulset", "strimzipodset", "pod"} <= ont.resource_kinds
    statefulset, podset = ont.resources["ksre:resource/broker-statefulset"], ont.resources["ksre:resource/broker-strimzipodset"]
    assert (statefulset.kind, statefulset.group, statefulset.parent) == ("StatefulSet", "apps", "ksre:resource/strimzi-kafka-cr")
    assert (podset.kind, podset.group, podset.parent) == ("StrimziPodSet", "core.strimzi.io", "ksre:resource/strimzi-nodepool-cr")
    assert [p.id for p in ont.parents_of(podset)] == ["ksre:resource/strimzi-nodepool-cr", "ksre:resource/strimzi-kafka-cr"]
    assert [p.id for p in ont.parents_of(statefulset)] == ["ksre:resource/strimzi-kafka-cr"]
    assert ont.parents_of(None) == () and ont.parents_of(ont.resources["ksre:resource/gitops-kafka-repo"]) == ()
    assert {"deny_and_redirect_to_cr", "deny_and_redirect_to_gitops", "block_destructive"} <= ont.on_violations
    assert "ksre:collector/inspect-resource-ownership" in ont.actions["ksre:action/restart-broker"].required_collectors


def test_catalogue_is_immutable():
    ont = get_ontology()
    assert isinstance(ont.actions, MappingProxyType) and isinstance(ont.collectors, MappingProxyType)
    assert isinstance(ont.resources, MappingProxyType)
    with pytest.raises(TypeError):
        ont.actions["x"] = None  # type: ignore[index]
    with pytest.raises(AttributeError):
        ont.symptoms.append("x")  # type: ignore[attr-defined]
    with pytest.raises(AttributeError):
        ont.invariants.add("x")  # type: ignore[attr-defined]
    with pytest.raises(Exception):
        ont.actions["ksre:action/restart-broker"].required_collectors = ()  # type: ignore[misc]


def test_documents_are_handed_out_as_copies():
    ont = get_ontology()
    ont.document("actions")["actions"].clear()
    assert len(ont.document("actions")["actions"]) == 8


def test_ontology_rejects_failing_documents_at_construction():
    docs = load_documents()
    docs["collectors"] = {}
    with pytest.raises(StartupError):
        Ontology(docs, load_pin())


def test_loading_happens_once():
    assert get_ontology() is get_ontology()
    assert pin_module.load_pin() is not pin_module.load_pin()  # fresh copies, never shared mutable state


# ---- installed commit (PEP 610 direct_url.json) -----------------------------------------------------


def test_the_installed_distribution_records_the_pinned_commit():
    from ksre_verifier.ontology import installed_commit_id, verify_installed_commit

    assert installed_commit_id() == COMMIT
    assert verify_installed_commit() is True


def _direct_url(monkeypatch, text):
    from importlib import metadata

    class Dist:
        def read_text(self, name):
            assert name == "direct_url.json"
            return text

    monkeypatch.setattr(metadata, "distribution", lambda name: Dist())


def test_a_different_installed_commit_is_a_startup_error(monkeypatch):
    from ksre_verifier.ontology import verify_installed_commit

    _direct_url(monkeypatch, '{"url":"https://example.org/x","vcs_info":{"vcs":"git","commit_id":"' + "0" * 40 + '"}}')
    with pytest.raises(StartupError) as info:
        verify_installed_commit()
    assert str(info.value) == "installed ontology commit differs from the pin"


@pytest.mark.parametrize("text", [None, "", "not json", "[]", "{}", '{"url":"x"}', '{"vcs_info":{}}', '{"vcs_info":{"commit_id":7}}',
                                  '{"archive_info":{"hash":"sha256=00"}}'])
def test_an_absent_commit_is_not_an_error_and_is_reported_as_unverified(monkeypatch, text):
    from ksre_verifier.ontology import installed_commit_id, verify_installed_commit

    _direct_url(monkeypatch, text)
    assert installed_commit_id() is None
    assert verify_installed_commit() is False


def test_a_missing_distribution_is_reported_as_unverified(monkeypatch):
    from importlib import metadata

    from ksre_verifier.ontology import verify_installed_commit

    def missing(name):
        raise metadata.PackageNotFoundError(name)

    monkeypatch.setattr(metadata, "distribution", missing)
    assert verify_installed_commit() is False
