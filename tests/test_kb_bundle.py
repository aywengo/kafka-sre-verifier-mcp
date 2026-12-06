"""The public bundle loader (contract 2): every rule of 2.2 has a negative test, 2.3 refuses single frames.

Variants are built in ``tmp_path`` by ``kb_support.build_bundle`` and broken at one layer; everything
below that layer is sealed again, so exactly one rule fails. Links, FIFOs and tampered copies are made
at test time. Credential-shaped text is assembled at run time from fragments.
"""

from __future__ import annotations

import dataclasses
import json
import os
import shutil
from pathlib import Path

import pytest

from ksre_verifier import kb_bundle, kb_fs
from ksre_verifier.kb_bundle import BundleRejected, Limits, load_bundle
from ksre_verifier.kb_records import is_servable
from ksre_verifier.ontology import get_ontology

import kb_support as kb
from kb_support import (
    CONFIG_PATH, DEFAULT_FRAMES, FIXTURE_BUNDLE, INDEX_PATH, KAFKA_FRAMES, STRIMZI_FRAMES, Frame, Spec, build_bundle,
    bundle_files, canonical_json, hard_timeout, sha256_hex, sums_text,
)

COLLECTORS = frozenset(get_ontology().collectors)
BEARER = "Bea" + "rer " + "A" * 20
JAAS = "pass" + "word" + "=" + "x"
_DELETE = object()


def edit(*path, value=_DELETE):
    """A mutator that sets (or deletes) the item at ``path`` of a dict or list."""

    def apply(root):
        node = root
        for key in path[:-1]:
            node = node[key]
        if value is _DELETE:
            del node[path[-1]]
        else:
            node[path[-1]] = value

    return apply


def artifact(manifest, path):
    return next(a for a in manifest["artifacts"] if a["path"] == path)


def rejected(path, reason, tmp_path=None, **kw):
    """Load ``path`` and assert it is rejected with ``reason``; the exception is clean."""
    assert reason in kb_bundle.REASONS
    with pytest.raises(BundleRejected) as caught:
        load_bundle(path, COLLECTORS, **kw)
    error = caught.value
    assert error.reason == reason, error.reason
    assert str(error) == reason and error.args == (reason,)
    assert error.__cause__ is None and error.__context__ is None
    assert str(path) not in repr(error)
    if tmp_path is not None:
        assert str(tmp_path) not in repr(error) + str(error)
    return error


HOOKS = {"frames": "mutate_frames", "frames_late": "mutate_frames_late", "index": "mutate_index", "files": "mutate_files", "manifest": "mutate_manifest", "late": "mutate_manifest_late"}


def variant(tmp_path, kind, fn, spec=None, name="bundle"):
    target = tmp_path / name
    build_bundle(target, spec, **{HOOKS[kind]: fn})
    return target


def plain(tmp_path, spec=None, name="bundle"):
    target = tmp_path / name
    build_bundle(target, spec)
    return target


def reseal_manifest(target: Path, mutate):
    """Edit a manifest on disk: rewrite it canonically, refresh ``bundle_sha256`` and ``SHA256SUMS``."""
    manifest = json.loads((target / "manifest.json").read_bytes())
    mutate(manifest)
    manifest["bundle_sha256"] = kb.bundle_sha256(manifest)
    kb.write_bundle(target, {}, canonical_json(manifest))


def edit_artifacts(target: Path, *, move=(), drop=(), copy_to=()):
    """Change the files on disk and the artifact list to match, then seal the manifest and the sums again."""
    for old, new in move:
        (target / new).parent.mkdir(parents=True, exist_ok=True)
        (target / old).rename(target / new)
    for old in drop:
        (target / old).unlink()
    for old, new in copy_to:
        (target / new).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(target / old, target / new)

    def mutate(manifest):
        entries = manifest["artifacts"]
        for old, new in move:
            artifact(manifest, old)["path"] = new
        for old in drop:
            entries.remove(artifact(manifest, old))
        for old, new in copy_to:
            entries.append({**artifact(manifest, old), "path": new})
        entries.sort(key=lambda a: a["path"])

    reseal_manifest(target, mutate)
    for old in [old for old, _ in move] + list(drop):
        parent = (target / old).parent
        while parent != target and not any(parent.iterdir()):
            parent.rmdir()
            parent = parent.parent


# ---------------------------------------------------------------------------------------------
# the committed fixture and the builder


def test_the_committed_fixture_loads():
    bundle = load_bundle(FIXTURE_BUNDLE, COLLECTORS)
    assert bundle.name == "synthetic-kafka-bundle" and bundle.bundle_version == "0.0.1"
    assert bundle.frames_verified == 12 and bundle.frames_served == 12
    assert bundle.refused == kb_bundle.RefusedCounts(0, 0, 0)
    assert dict(bundle.components) == {"kafka": "4.3.2", "strimzi": "1.3.1"}
    assert bundle.known_release is False
    assert len(bundle.manifest_sha256) == 64 and len(bundle.bundle_sha256) == 64
    manifest_bytes = (FIXTURE_BUNDLE / "manifest.json").read_bytes()
    assert bundle.manifest_sha256 == sha256_hex(manifest_bytes)
    assert bundle.bundle_sha256 == json.loads(manifest_bytes)["bundle_sha256"]
    assert all(is_servable(record) for record in bundle.records)
    assert [r.id for r in bundle.records] == sorted(r.id for r in bundle.records if r.component == "kafka") + sorted(
        r.id for r in bundle.records if r.component == "strimzi"
    )


def test_the_committed_fixture_is_what_the_builder_produces(tmp_path):
    built = plain(tmp_path)
    committed = bundle_files(FIXTURE_BUNDLE)
    assert bundle_files(built) == committed
    assert set(committed) == {
        "LICENSE", "NOTICE", "SHA256SUMS", "manifest.json", "catalogues/kafka_config.json", "facts/fact-frame.schema.json",
        "facts/fact_frames.kafka.jsonl", "facts/fact_frames.strimzi.jsonl", "facts/kb_index.json", "notices/apache-kafka/NOTICE",
        "schemas/strimzi/kafkas.kafka.strimzi.io.json",
    }


def test_the_committed_fixture_is_public_and_synthetic():
    import re

    from ksre_verifier.kb_secrets import secret_rule

    files = bundle_files(FIXTURE_BUNDLE)
    assert files["LICENSE"] == (kb.ROOT / "LICENSE").read_bytes()
    for path, data in files.items():
        text = data.decode("utf-8")
        assert not re.search("/Us" + "ers/|/ho" + "me/|/priv" + "ate/|/t" + "mp/|[A-Za-z]:\\\\", text), path
        assert not re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", text), path
        if path not in ("LICENSE", "manifest.json", "SHA256SUMS"):
            assert secret_rule(text) is None, path
        if path != "LICENSE":
            hosts = set(re.findall(r"https?://([A-Za-z0-9.-]+)", text))
            assert hosts <= {"github.com"}, (path, hosts)
    assert "synthetic test placeholder" in files["notices/apache-kafka/NOTICE"].decode()
    manifest = json.loads(files["manifest.json"])
    assert all(a["licences"] == ["Apache-2.0"] for a in manifest["artifacts"])
    commits = re.findall(r'"[0-9a-f]{40}"', files["manifest.json"].decode())
    assert commits and all(len(set(c.strip('"'))) == 1 for c in commits)  # repeating digits: clearly synthetic


def test_the_builder_is_deterministic(tmp_path):
    assert bundle_files(plain(tmp_path, name="a")) == bundle_files(plain(tmp_path, name="b"))


def test_the_fixture_covers_what_the_lookups_need():
    bundle = load_bundle(FIXTURE_BUNDLE, COLLECTORS)
    by_id = {r.id: r for r in bundle.records}
    kinds = {r.kind for r in bundle.records}
    assert kinds >= {"fact", "warning", "value", "procedure", "cross"}
    assert {r.component for r in bundle.records} == {"kafka", "strimzi"}
    assert any(not r.conditions for r in bundle.records) and any(r.conditions for r in bundle.records)
    assert set(bundle.by_collector) == {
        "ksre:collector/inspect-isr-status", "ksre:collector/inspect-resource-ownership", "ksre:collector/inspect-storage-status",
    }
    assert dict(bundle.by_config_key) == {
        "log.retention.ms": ("synth-kafka-0003", "synth-kafka-0004"),
        "min.insync.replicas": ("synth-kafka-0001", "synth-kafka-0008", "synth-strimzi-0001"),
        "unclean.leader.election.enable": ("synth-kafka-0002", "synth-kafka-0008"),
    }
    assert "synth-kafka-0005" not in {i for ids in bundle.by_config_key.values() for i in ids}  # the near misses
    assert by_id["synth-kafka-0004"].text.endswith("log.retention.ms.")  # the key followed by a sentence-ending dot
    frame = by_id["synth-kafka-0002"]
    assert frame.conditions == ("No in-sync replica is available to take on leadership",)
    assert frame.required_collectors == ("ksre:collector/inspect-isr-status",)
    assert frame.provenance == "public-pinned" and frame.source.path == KAFKA_FRAMES and frame.source.lines is None
    assert frame.source.upstream[0].repo == "https://github.com/apache/kafka.git"
    assert by_id["synth-kafka-0001"].conditions == () and by_id["synth-kafka-0001"].required_collectors == ()


def test_the_loaded_bundle_is_immutable():
    bundle = load_bundle(FIXTURE_BUNDLE, COLLECTORS)
    with pytest.raises(dataclasses.FrozenInstanceError):
        bundle.name = "x"  # type: ignore[misc]
    assert isinstance(bundle.records, tuple)
    for mapping in (bundle.by_config_key, bundle.by_collector, bundle.components):
        with pytest.raises(TypeError):
            mapping["x"] = ()  # type: ignore[index]
    assert all(isinstance(v, tuple) for v in [*bundle.by_config_key.values(), *bundle.by_collector.values()])
    assert load_bundle(FIXTURE_BUNDLE, COLLECTORS) == bundle


def test_loading_changes_nothing_on_disk(tmp_path):
    target = plain(tmp_path)
    before = bundle_files(target)
    stamps = {p: os.stat(p).st_mtime_ns for p in target.rglob("*")}
    load_bundle(target, COLLECTORS)
    assert bundle_files(target) == before
    assert {p: os.stat(p).st_mtime_ns for p in target.rglob("*")} == stamps


def test_a_variant_that_mirrors_the_real_bundle_loads(tmp_path):
    spec = kb.mirror_spec()
    target = plain(tmp_path, spec)
    manifest = json.loads((target / "manifest.json").read_bytes())
    assert artifact(manifest, kb.KUBERNETES_CATALOGUE)["licences"] == ["Apache-2.0", "CC-BY-4.0"]
    assert manifest["upstream"]["argocd"]["version"].startswith("v") and manifest["upstream"]["kubernetes"]["version"].startswith("v")
    assert manifest["extra_sources"] and manifest["ontology"]["version"] == "0.2.0"
    bundle = load_bundle(target, COLLECTORS)
    assert bundle.frames_served == 12


def test_a_variant_without_extra_sources_and_with_other_versions_loads(tmp_path):
    spec = dataclasses.replace(Spec(), extra_sources=False, versions=(("kafka", "4.3.3"), ("strimzi", "1.4.0"), ("argocd", "3.7.0"), ("kubernetes", "1.38.0")))
    bundle = load_bundle(plain(tmp_path, spec), COLLECTORS)
    assert dict(bundle.components) == {"kafka": "4.3.3", "strimzi": "1.4.0"}
    assert {r.version for r in bundle.records} == {"4.3.3", "1.4.0"}


def test_a_bundle_with_no_frames_loads(tmp_path):
    bundle = load_bundle(plain(tmp_path, dataclasses.replace(Spec(), frames=())), COLLECTORS)
    assert bundle.records == () and bundle.frames_verified == 0 and dict(bundle.by_collector) == {}


def test_the_root_may_be_a_symlink_and_a_hard_linked_artifact_is_fine(tmp_path):
    target = plain(tmp_path)
    (tmp_path / "root-link").symlink_to(target, target_is_directory=True)
    os.link(target / "NOTICE", tmp_path / "second-name")
    assert load_bundle(tmp_path / "root-link", COLLECTORS).frames_served == 12
    assert os.stat(target / "NOTICE").st_nlink == 2


def test_an_ontology_that_differs_from_the_manifest_is_not_a_rejection(tmp_path):
    spec = dataclasses.replace(Spec(), ontology_version="0.1.0")
    assert load_bundle(plain(tmp_path, spec), COLLECTORS).frames_served == 12


# ---------------------------------------------------------------------------------------------
# identity: the table of known releases


def test_the_packaged_table_holds_the_reference_release():
    table = kb_bundle.known_releases()
    assert dict(table) == {
        "d20c80e6f6f75ff0059f5a3722de85e82b8bcf44bf17785e301dfbbbe957d17e": {"name": "kafka-sre-public-bundle", "bundle_version": "0.1.0"}
    }
    with pytest.raises(TypeError):
        table["x"] = {}  # type: ignore[index]


def test_the_table_file_is_pinned(monkeypatch):
    kb_bundle.known_releases.cache_clear()
    monkeypatch.setattr(kb_bundle, "KNOWN_RELEASES_SHA256", "0" * 64)
    try:
        with pytest.raises(BundleRejected) as caught:
            kb_bundle.known_releases()
        assert caught.value.reason == "release-table"
        rejected(FIXTURE_BUNDLE, "release-table")
    finally:
        monkeypatch.undo()
        kb_bundle.known_releases.cache_clear()
    assert len(kb_bundle.known_releases()) == 1


def test_known_release_is_true_only_for_a_table_row_with_the_same_identity(tmp_path):
    target = plain(tmp_path)
    digest = sha256_hex((target / "manifest.json").read_bytes())
    row = {"name": "synthetic-kafka-bundle", "bundle_version": "0.0.1"}
    assert load_bundle(target, COLLECTORS, known={digest: row}).known_release is True
    assert load_bundle(target, COLLECTORS, known={digest: {**row, "bundle_version": "0.0.2"}}).known_release is False
    assert load_bundle(target, COLLECTORS, known={digest: {**row, "name": "other"}}).known_release is False
    assert load_bundle(target, COLLECTORS, known={"0" * 64: row}).known_release is False
    assert load_bundle(target, COLLECTORS, known={}).known_release is False


# ---------------------------------------------------------------------------------------------
# rule 1: the read rule, on the bundle


def test_a_missing_or_unusable_root_is_rejected(tmp_path):
    rejected(tmp_path / "missing", "root-unopenable", tmp_path)
    (tmp_path / "file").write_bytes(b"x")
    rejected(tmp_path / "file", "root-unopenable", tmp_path)
    (tmp_path / "empty").mkdir()
    rejected(tmp_path / "empty", "manifest-unreadable", tmp_path)


def test_a_platform_without_the_read_rule_is_rejected(tmp_path, monkeypatch):
    monkeypatch.delattr(os, "O_NOFOLLOW")
    rejected(FIXTURE_BUNDLE, "platform")


def test_a_symlinked_artifact_is_rejected(tmp_path):
    target = plain(tmp_path)
    shutil.copy(target / "NOTICE", tmp_path / "elsewhere")
    (target / "NOTICE").unlink()
    (target / "NOTICE").symlink_to(tmp_path / "elsewhere")
    rejected(target, "artifact-unreadable", tmp_path)


def test_a_symlinked_artifact_inside_the_bundle_is_rejected(tmp_path):
    target = plain(tmp_path)
    (target / "NOTICE").unlink()
    (target / "NOTICE").symlink_to("LICENSE")
    rejected(target, "artifact-unreadable", tmp_path)


def test_a_symlinked_directory_is_rejected(tmp_path):
    target = plain(tmp_path)
    shutil.copytree(target / "facts", tmp_path / "facts-copy")
    shutil.rmtree(target / "facts")
    (target / "facts").symlink_to(tmp_path / "facts-copy", target_is_directory=True)
    rejected(target, "artifact-unreadable", tmp_path)


@pytest.mark.parametrize("name", ["manifest.json", "SHA256SUMS"])
def test_a_symlinked_manifest_or_sums_is_rejected(tmp_path, name):
    target = plain(tmp_path)
    shutil.copy(target / name, tmp_path / "copy")
    (target / name).unlink()
    (target / name).symlink_to(tmp_path / "copy")
    rejected(target, "manifest-unreadable" if name == "manifest.json" else "tree-link", tmp_path)


def test_a_fifo_in_place_of_an_artifact_does_not_hang(tmp_path):
    target = plain(tmp_path)
    (target / "NOTICE").unlink()
    os.mkfifo(target / "NOTICE")
    with hard_timeout(30):
        rejected(target, "artifact-unreadable", tmp_path)


@pytest.mark.parametrize("name", ["manifest.json", "SHA256SUMS"])
def test_a_fifo_in_place_of_the_manifest_or_sums_does_not_hang(tmp_path, name):
    target = plain(tmp_path)
    (target / name).unlink()
    os.mkfifo(target / name)
    with hard_timeout(30):
        rejected(target, "manifest-unreadable" if name == "manifest.json" else "tree-special", tmp_path)


def test_a_fifo_next_to_the_artifacts_does_not_hang(tmp_path):
    target = plain(tmp_path)
    os.mkfifo(target / "extra-pipe")
    with hard_timeout(30):
        rejected(target, "tree-special", tmp_path)


def test_an_artifact_on_another_device_is_rejected(tmp_path, monkeypatch):
    target = plain(tmp_path)
    real = kb_fs.open_root

    def other_device(path):
        root = real(path)
        root.device += 1
        return root

    monkeypatch.setattr(kb_bundle.kb_fs, "open_root", other_device)
    rejected(target, "manifest-unreadable", tmp_path)


def test_a_directory_in_place_of_an_artifact_is_rejected(tmp_path):
    target = plain(tmp_path)
    (target / "NOTICE").unlink()
    (target / "NOTICE").mkdir()
    rejected(target, "artifact-unreadable", tmp_path)


# ---------------------------------------------------------------------------------------------
# rule 2: strict, canonical manifest


def write_manifest(target, data: bytes):
    (target / "manifest.json").write_bytes(data)


@pytest.mark.parametrize(
    ("label", "data"),
    [
        ("invalid-utf8", b"\xff\xfe{}"),
        ("bom", b"\xef\xbb\xbf{}\n"),
        ("not-json", b"{not json"),
        ("empty", b""),
        ("list", b"[]\n"),
        ("string", b'"x"\n'),
        ("duplicate-key", b'{"a": 1, "a": 2}\n'),
        ("nan", b'{"a": NaN}\n'),
        ("infinity", b'{"a": Infinity}\n'),
        ("minus-infinity", b'{"a": -Infinity}\n'),
        ("deep", b"[" * 200_000 + b"]" * 200_000),
    ],
)
def test_a_manifest_that_does_not_parse_strictly_is_rejected(tmp_path, label, data):
    target = plain(tmp_path)
    write_manifest(target, data)
    rejected(target, "manifest-malformed", tmp_path)


def test_a_duplicate_key_inside_the_manifest_is_rejected(tmp_path):
    target = plain(tmp_path)
    text = (target / "manifest.json").read_text(encoding="utf-8")
    write_manifest(target, text.replace('"format": "kafka-sre-public-bundle/1"', '"format": "kafka-sre-public-bundle/1",\n "format": "x"', 1).encode())
    rejected(target, "manifest-malformed", tmp_path)


@pytest.mark.parametrize(
    "rewrite",
    [
        lambda obj: json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        lambda obj: json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=False),
        lambda obj: json.dumps(dict(reversed(list(obj.items()))), indent=1, sort_keys=False, ensure_ascii=False) + "\n",
        lambda obj: json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n",
        lambda obj: json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=False).replace("\n", "\r\n") + "\r\n",
        lambda obj: json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=False) + "\n\n",
    ],
    ids=["indent-2", "no-final-newline", "unsorted", "compact", "crlf", "blank-line"],
)
def test_a_manifest_that_is_not_the_canonical_serialization_is_rejected(tmp_path, rewrite):
    target = plain(tmp_path)
    original = (target / "manifest.json").read_bytes()
    obj = json.loads(original)
    data = rewrite(obj).encode("utf-8")
    assert data != original
    write_manifest(target, data)
    rejected(target, "manifest-not-canonical", tmp_path)


def test_non_ascii_text_is_written_as_it_is_and_an_escaped_form_is_not_canonical(tmp_path):
    target = variant(tmp_path, "manifest", edit("ontology", "slice", value="Slice \u00e9"))
    assert load_bundle(target, COLLECTORS).frames_served == 12
    obj = json.loads((target / "manifest.json").read_bytes())
    write_manifest(target, (json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=True) + "\n").encode())
    assert b"\\u00e9" in (target / "manifest.json").read_bytes()
    rejected(target, "manifest-not-canonical", tmp_path)


def test_a_huge_number_that_is_not_finite_is_rejected(tmp_path):
    target = plain(tmp_path)
    text = (target / "manifest.json").read_text(encoding="utf-8")
    write_manifest(target, text.replace('"frames": 12,', '"frames": 1e999,', 1).encode())
    rejected(target, "manifest-not-canonical", tmp_path)


def test_a_lone_surrogate_in_the_manifest_is_rejected(tmp_path):
    target = plain(tmp_path)
    text = (target / "manifest.json").read_text(encoding="utf-8")
    write_manifest(target, text.replace("synthetic-kafka-bundle", "synthetic-kafka-bundle\\ud800", 1).encode())
    rejected(target, "manifest-not-canonical", tmp_path)


def test_the_manifest_size_limit_is_enforced(tmp_path):
    rejected(plain(tmp_path), "manifest-unreadable", tmp_path, limits=Limits(max_manifest_bytes=100))


# ---------------------------------------------------------------------------------------------
# rules 3 and 4: fields, shapes, entries, paths


@pytest.mark.parametrize("field", kb_bundle.REQUIRED_FIELDS)
def test_every_required_field_is_required(tmp_path, field):
    rejected(variant(tmp_path, "late", edit(field)), "manifest-fields", tmp_path)


@pytest.mark.parametrize("value", ["kafka-sre-public-bundle/2", "", None, 1, "KAFKA-SRE-PUBLIC-BUNDLE/1"])
def test_an_unknown_format_is_rejected(tmp_path, value):
    rejected(variant(tmp_path, "late", edit("format", value=value)), "unsupported-format", tmp_path)


@pytest.mark.parametrize("name", ["", "-x", ".x", "a b", "a/b", "a" * 101, "é", "x\n", None, 5, ["x"]])
def test_a_bad_name_is_rejected(tmp_path, name):
    rejected(variant(tmp_path, "late", edit("name", value=name)), "manifest-name", tmp_path)


@pytest.mark.parametrize(
    "version", ["", "1", "1.0", "01.0.0", "1.0.0.0", "1.0.0\n", "v1.0.0", "1.0.0-", "1.0.0+", "1.0.0-01", None, 1, 1.0],
)
def test_a_bad_bundle_version_is_rejected(tmp_path, version):
    rejected(variant(tmp_path, "late", edit("bundle_version", value=version)), "manifest-version", tmp_path)


def test_a_bundle_version_longer_than_64_characters_is_rejected(tmp_path):
    longest = "1.0.0-" + "a" * 58
    assert len(longest) == 64
    assert load_bundle(variant(tmp_path, "late", edit("bundle_version", value=longest)), COLLECTORS).bundle_version == longest
    rejected(variant(tmp_path, "late", edit("bundle_version", value=longest + "a"), name="long"), "manifest-version", tmp_path)


@pytest.mark.parametrize("version", ["4.3.2", "1.3.1", "v3.6.1", "v1.37.2", "0.1.0", "a" * 32, "1.0+build-5"])
def test_real_upstream_versions_are_accepted(tmp_path, version):
    target = variant(tmp_path, "late", edit("upstream", "argocd", "version", value=version))
    assert load_bundle(target, COLLECTORS).name


@pytest.mark.parametrize(
    "version", ["a" * 33, "-1.0", ".1", "1.0\n", "1 0", "1.0/x", "v1;rm", "\u0661.0", "4.3.2\u00e9", "1.0 ", "http://x"],
)
def test_an_unbounded_or_odd_upstream_version_is_rejected(tmp_path, version):
    # argocd is used by no frame, so only the shape rule can fail.
    rejected(variant(tmp_path, "late", edit("upstream", "argocd", "version", value=version)), "manifest-upstream", tmp_path)


@pytest.mark.parametrize("version", ["0.0.1", "1.2.3-rc.1", "1.2.3+build.5", "10.20.30-alpha-1+x.y", "1\u0661.0.0"])
def test_semantic_versions_are_accepted(tmp_path, version):
    assert load_bundle(variant(tmp_path, "late", edit("bundle_version", value=version)), COLLECTORS).bundle_version == version


@pytest.mark.parametrize("field", ["inputs", "upstream", "ontology", "extra_sources"])
@pytest.mark.parametrize("value", [[], "x", None, 3])
def test_the_object_fields_must_be_objects(tmp_path, field, value):
    rejected(variant(tmp_path, "late", edit(field, value=value)), "manifest-fields", tmp_path)


@pytest.mark.parametrize("version", ["a" * 33, "1 0", "v1;x", "1.0\n"])
def test_an_extra_upstream_entry_with_a_bad_version_is_rejected_too(tmp_path, version):
    target = variant(tmp_path, "late", edit("upstream", "zookeeper", value={"version": version, "repo": "r", "commit": "c"}))
    rejected(target, "manifest-upstream", tmp_path)


@pytest.mark.parametrize("component", ["kafka", "strimzi", "argocd", "kubernetes"])
@pytest.mark.parametrize("change", ["missing", "version", "repo", "commit", "empty", "number", "object"])
def test_every_upstream_component_needs_version_repo_and_commit(tmp_path, component, change):
    def mutate(m):
        item = m["upstream"][component]
        if change == "missing":
            del m["upstream"][component]
        elif change == "object":
            m["upstream"][component] = "x"
        elif change == "empty":
            item["version"] = ""
        elif change == "number":
            item["repo"] = 5
        else:
            del item[change]

    rejected(variant(tmp_path, "late", mutate), "manifest-upstream", tmp_path)


@pytest.mark.parametrize("counts", [[], "x", {"a": -1}, {"a": True}, {"a": 1.5}, {"a": "1"}, {"a": None}])
def test_counts_must_be_non_negative_integers(tmp_path, counts):
    rejected(variant(tmp_path, "late", edit("counts", value=counts)), "manifest-counts", tmp_path)


@pytest.mark.parametrize("value", ["", "A" * 64, "a" * 63, "a" * 65, None, 5])
def test_the_bundle_hash_field_must_be_a_hash(tmp_path, value):
    rejected(variant(tmp_path, "late", edit("bundle_sha256", value=value)), "manifest-fields", tmp_path)


@pytest.mark.parametrize("value", [{}, "x", None])
def test_artifacts_must_be_a_list(tmp_path, value):
    rejected(variant(tmp_path, "late", edit("artifacts", value=value)), "artifact-entry", tmp_path)


def set_entry(index, key, value=_DELETE):
    return edit("artifacts", index, key, value=value)


@pytest.mark.parametrize(
    "mutate",
    [
        edit("artifacts", 0, value="x"),
        set_entry(0, "path"), set_entry(0, "sha256"), set_entry(0, "bytes"), set_entry(0, "role"), set_entry(0, "licences"),
        set_entry(0, "path", 5), set_entry(0, "sha256", "A" * 64), set_entry(0, "sha256", "a" * 63), set_entry(0, "sha256", 5),
        set_entry(0, "bytes", -1), set_entry(0, "bytes", True), set_entry(0, "bytes", "1"), set_entry(0, "bytes", 1.0),
        set_entry(0, "role", 5), set_entry(0, "licences", []), set_entry(0, "licences", [""]), set_entry(0, "licences", "Apache-2.0"),
        set_entry(0, "licences", [5]),
    ],
)
def test_a_malformed_artifact_entry_is_rejected(tmp_path, mutate):
    rejected(variant(tmp_path, "late", mutate), "artifact-entry", tmp_path)


@pytest.mark.parametrize(
    "path",
    ["../NOTICE", "/NOTICE", "a/../b", "a\\b", "C:/x", "c:x", "é/x", "a//b", "./x", "a/.", "", "a/", "x\x00y", "caf\u00e9", "dir/./x"],
)
def test_an_unsafe_artifact_path_in_the_manifest_is_rejected(tmp_path, path):
    rejected(variant(tmp_path, "late", set_entry(1, "path", path)), "artifact-path", tmp_path)


@pytest.mark.parametrize("path", ["manifest.json", "SHA256SUMS"])
def test_the_manifest_and_the_sums_are_not_artifacts(tmp_path, path):
    rejected(variant(tmp_path, "late", set_entry(1, "path", path)), "artifact-reserved", tmp_path)


def test_a_duplicate_artifact_path_is_rejected(tmp_path):
    rejected(variant(tmp_path, "late", set_entry(1, "path", "LICENSE")), "artifact-duplicate", tmp_path)


def test_unsorted_artifacts_are_rejected(tmp_path):
    def swap(m):
        m["artifacts"][0], m["artifacts"][1] = m["artifacts"][1], m["artifacts"][0]

    rejected(variant(tmp_path, "late", swap), "artifact-order", tmp_path)


def test_artifacts_sorted_by_case_folding_rather_than_code_point_are_rejected(tmp_path):
    def fold_sorted(m):
        m["artifacts"].sort(key=lambda a: a["path"].casefold())

    rejected(variant(tmp_path, "late", fold_sorted), "artifact-order", tmp_path)


def test_two_artifacts_that_differ_only_by_case_are_rejected(tmp_path):
    def collide(m):
        entry = dict(artifact(m, "LICENSE"))
        entry["path"] = "License"
        m["artifacts"].append(entry)
        m["artifacts"].sort(key=lambda a: a["path"])

    rejected(variant(tmp_path, "late", collide), "artifact-case-collision", tmp_path)


def test_the_artifact_count_and_size_limits(tmp_path):
    target = plain(tmp_path)
    rejected(target, "limits", tmp_path, limits=Limits(max_artifacts=8))
    rejected(target, "limits", tmp_path, limits=Limits(max_artifact_bytes=100))
    rejected(target, "limits", tmp_path, limits=Limits(max_total_bytes=1000))
    rejected(target, "limits", tmp_path, limits=Limits(max_entries=3))
    rejected(target, "sums-unreadable", tmp_path, limits=Limits(max_sums_bytes=100))
    assert load_bundle(target, COLLECTORS, limits=Limits(max_artifacts=9)).frames_served == 12


# ---------------------------------------------------------------------------------------------
# rule 5: size and hash


def test_a_size_that_does_not_match_is_rejected(tmp_path):
    rejected(variant(tmp_path, "late", set_entry(1, "bytes", 10**6)), "artifact-size", tmp_path)
    notice_size = len((FIXTURE_BUNDLE / "NOTICE").read_bytes())
    rejected(variant(tmp_path, "late", set_entry(1, "bytes", notice_size - 1), name="b2"), "artifact-size", tmp_path)
    rejected(variant(tmp_path, "late", set_entry(1, "bytes", notice_size + 1), name="b3"), "artifact-size", tmp_path)


def test_a_hash_that_does_not_match_is_rejected(tmp_path):
    rejected(variant(tmp_path, "late", set_entry(1, "sha256", "0" * 64)), "artifact-hash", tmp_path)


def test_a_changed_file_with_the_same_size_is_rejected(tmp_path):
    target = plain(tmp_path)
    data = bytearray((target / "NOTICE").read_bytes())
    data[0] ^= 1
    (target / "NOTICE").write_bytes(bytes(data))
    rejected(target, "artifact-hash", tmp_path)


def test_a_missing_artifact_is_rejected(tmp_path):
    target = plain(tmp_path)
    (target / "NOTICE").unlink()
    rejected(target, "artifact-unreadable", tmp_path)


def test_every_artifact_is_read_once_through_the_read_rule(tmp_path, monkeypatch):
    target = plain(tmp_path)
    calls = []
    real = kb_fs.Root.read

    def counting(self, rel, limit):
        calls.append(rel)
        return real(self, rel, limit)

    monkeypatch.setattr(kb_fs.Root, "read", counting)
    load_bundle(target, COLLECTORS)
    assert sorted(calls) == sorted([*bundle_files(target)])
    assert len(calls) == len(set(calls))


# ---------------------------------------------------------------------------------------------
# rule 6: the tree


def test_the_tree_check_bounds_the_listing_itself(tmp_path, monkeypatch):
    target = plain(tmp_path)
    for i in range(40):
        (target / f"extra{i:02d}.txt").write_bytes(b"x")
    calls, raised = [], []
    real = kb_fs.Root.list_dir

    def spy(self, rel="", max_entries=None):
        calls.append(max_entries)
        try:
            return real(self, rel, max_entries)
        except kb_fs.KbFsError as exc:
            raised.append(exc.reason)
            raise

    monkeypatch.setattr(kb_fs.Root, "list_dir", spy)
    rejected(target, "limits", tmp_path, limits=Limits(max_entries=5))
    assert calls == [5] and raised == ["too-many-entries"]  # the root was never listed in full
    calls.clear()
    rejected(target, "tree-extra", tmp_path)  # within the default bound the old result is unchanged
    assert calls == [Limits().max_entries]


def test_an_extra_file_is_rejected(tmp_path):
    target = plain(tmp_path)
    (target / "extra.txt").write_bytes(b"x")
    rejected(target, "tree-extra", tmp_path)


def test_an_extra_hidden_file_is_rejected(tmp_path):
    target = plain(tmp_path)
    (target / ".DS_Store").write_bytes(b"x")
    rejected(target, "tree-extra", tmp_path)


def test_an_extra_file_in_a_listed_directory_is_rejected(tmp_path):
    target = plain(tmp_path)
    (target / "facts" / "extra.json").write_bytes(b"{}")
    rejected(target, "tree-extra", tmp_path)


def test_an_unlisted_directory_with_a_file_is_rejected(tmp_path):
    target = plain(tmp_path)
    (target / "other").mkdir()
    (target / "other" / "x").write_bytes(b"x")
    rejected(target, "tree-extra", tmp_path)


def test_an_empty_directory_is_rejected(tmp_path):
    target = plain(tmp_path)
    (target / "facts" / "empty").mkdir()
    rejected(target, "tree-extra", tmp_path)
    target2 = plain(tmp_path, name="second")
    (target2 / "unlisted").mkdir()
    rejected(target2, "tree-extra", tmp_path)


def test_an_extra_symlink_is_rejected(tmp_path):
    target = plain(tmp_path)
    (target / "link").symlink_to(target / "LICENSE")
    rejected(target, "tree-link", tmp_path)
    target2 = plain(tmp_path, name="second")
    (target2 / "dir-link").symlink_to(tmp_path, target_is_directory=True)
    rejected(target2, "tree-link", tmp_path)
    target3 = plain(tmp_path, name="third")
    (target3 / "dangling").symlink_to(tmp_path / "nowhere")
    rejected(target3, "tree-link", tmp_path)


def test_a_missing_sums_file_is_rejected(tmp_path):
    target = plain(tmp_path)
    (target / "SHA256SUMS").unlink()
    rejected(target, "tree-missing", tmp_path)


def test_a_directory_that_cannot_be_listed_is_rejected(tmp_path, monkeypatch):
    target = plain(tmp_path)
    real = kb_fs.Root.list_dir

    def fail_in_facts(self, rel="", max_entries=None):
        if rel == "facts":
            raise kb_fs.KbFsError("list-failed")
        return real(self, rel, max_entries)

    monkeypatch.setattr(kb_fs.Root, "list_dir", fail_in_facts)
    rejected(target, "tree-unlistable", tmp_path)


# ---------------------------------------------------------------------------------------------
# rules 7 and 8: bundle_sha256 and SHA256SUMS


def test_a_wrong_bundle_hash_is_rejected(tmp_path):
    rejected(variant(tmp_path, "late", edit("bundle_sha256", value="0" * 64)), "bundle-hash", tmp_path)


def test_the_bundle_hash_covers_the_lines_of_the_artifacts(tmp_path):
    target = plain(tmp_path)
    manifest = json.loads((target / "manifest.json").read_bytes())
    lines = sums_text([(a["sha256"], a["path"]) for a in manifest["artifacts"]])
    assert manifest["bundle_sha256"] == sha256_hex(lines.encode())
    assert lines.splitlines()[0].count("  ") == 1


def sums_of(target):
    return (target / "SHA256SUMS").read_bytes()


@pytest.mark.parametrize(
    "change",
    [
        lambda s: s.replace(b"\n", b"\r\n"),
        lambda s: s[:-1],
        lambda s: s + b"\n",
        lambda s: s + b"0" * 64 + b"  extra\n",
        lambda s: b"".join(reversed(s.splitlines(keepends=True))),
        lambda s: s.replace(b"  ", b" ", 1),
        lambda s: b"",
        lambda s: s.replace(b"a", b"b", 1) if b"a" in s else s + b"x",
        lambda s: b"\n".join(s.splitlines()[1:]) + b"\n",
    ],
    ids=["crlf", "no-final-newline", "blank-line", "extra-line", "unsorted", "one-space", "empty", "changed-hash", "missing-line"],
)
def test_a_sums_file_that_differs_is_rejected(tmp_path, change):
    target = plain(tmp_path)
    original = sums_of(target)
    (target / "SHA256SUMS").write_bytes(change(original))
    assert sums_of(target) != original
    rejected(target, "sums-mismatch", tmp_path)


def test_sums_without_the_manifest_line_are_rejected(tmp_path):
    target = plain(tmp_path)
    lines = [line for line in sums_of(target).splitlines(keepends=True) if not line.endswith(b"  manifest.json\n")]
    (target / "SHA256SUMS").write_bytes(b"".join(lines))
    rejected(target, "sums-mismatch", tmp_path)


def test_sums_that_are_valid_for_sha256sum_have_the_manifest_line_in_path_order(tmp_path):
    lines = sums_of(plain(tmp_path)).decode().splitlines()
    paths = [line.split("  ", 1)[1] for line in lines]
    assert paths == sorted(paths) and "manifest.json" in paths and "SHA256SUMS" not in paths


# ---------------------------------------------------------------------------------------------
# rule 9: shape


def set_role(path, role):
    return lambda m: artifact(m, path).__setitem__("role", role)


@pytest.mark.parametrize(
    ("mutate", "reason"),
    [
        (set_role("NOTICE", "readme"), "shape-role"),
        (set_role("NOTICE", ""), "shape-role"),
        (set_role("NOTICE", "Notice"), "shape-role"),
        (set_role("LICENSE", "notice"), "shape-count"),
        (set_role("NOTICE", "licence"), "shape-count"),
        (set_role("NOTICE", "upstream_notice"), "shape-count"),
        (set_role(CONFIG_PATH, "schema_slice"), "shape-count"),
        (set_role(kb.SLICE_PATH, "catalogue"), "shape-count"),
        (set_role("notices/apache-kafka/NOTICE", "catalogue"), "shape-count"),
        (set_role(INDEX_PATH, "catalogue"), "shape-count"),
        (set_role(kb.FRAME_SCHEMA_PATH, "catalogue"), "shape-count"),
        (set_role(KAFKA_FRAMES, "catalogue"), "shape-count"),
        (set_role(STRIMZI_FRAMES, "catalogue"), "shape-count"),
        (set_role(kb.SLICE_PATH, "fact_frames"), "shape-count"),
        (set_role(CONFIG_PATH, "kb_index"), "shape-count"),
        (set_role(CONFIG_PATH, "frame_schema"), "shape-count"),
        (set_role(CONFIG_PATH, "licence"), "shape-count"),
        (set_role(CONFIG_PATH, "notice"), "shape-count"),
    ],
)
def test_the_roles_must_have_the_whole_shape(tmp_path, mutate, reason):
    rejected(variant(tmp_path, "manifest", mutate), reason, tmp_path)


@pytest.mark.parametrize(
    ("old", "new", "role"),
    [
        ("LICENSE", "LICENSE.txt", "licence"),
        ("NOTICE", "docs/NOTICE", "notice"),
        (INDEX_PATH, "facts/index.json", "kb_index"),
        (kb.FRAME_SCHEMA_PATH, "facts/frame.schema.json", "frame_schema"),
        (KAFKA_FRAMES, "facts/fact_frames.kafka2.jsonl", "fact_frames"),
        (STRIMZI_FRAMES, "facts/fact_frames.other.jsonl", "fact_frames"),
    ],
)
def test_a_singular_artifact_at_another_path_is_rejected(tmp_path, old, new, role):
    target = plain(tmp_path)
    edit_artifacts(target, move=[(old, new)])
    rejected(target, "shape-path", tmp_path)


@pytest.mark.parametrize(
    "path", ["LICENSE", "NOTICE", INDEX_PATH, kb.FRAME_SCHEMA_PATH, "notices/apache-kafka/NOTICE", kb.SLICE_PATH, KAFKA_FRAMES, STRIMZI_FRAMES, CONFIG_PATH],
)
def test_a_bundle_without_a_required_artifact_is_rejected(tmp_path, path):
    target = plain(tmp_path)
    edit_artifacts(target, drop=[path])
    rejected(target, "shape-count", tmp_path)


def test_two_notices_are_rejected(tmp_path):
    target = plain(tmp_path)
    edit_artifacts(target, copy_to=[("NOTICE", "NOTICE.txt")])
    rejected(target, "shape-count", tmp_path)


def catalogue_with(content: bytes):
    def mutate(files):
        files[CONFIG_PATH] = content

    return mutate


@pytest.mark.parametrize(
    "content",
    [b"not json", b"[]", b"{}", b'{"entries": []}', b'{"entries": "x"}', b'{"entries": [{"key": 5}]}', b'{"entries": [{"name": "a.b"}]}',
     b'{"entries": [5]}', b'{"entries": null}', b"\xff\xfe", b""],
)
def test_the_config_catalogue_must_hold_at_least_one_key(tmp_path, content):
    rejected(variant(tmp_path, "files", catalogue_with(content)), "catalogue-config", tmp_path)


def test_the_config_catalogue_may_hold_entries_without_a_key_next_to_keys(tmp_path):
    target = variant(tmp_path, "files", catalogue_with(b'{"entries": [{"name": "x"}, {"key": "log.retention.ms"}, {"key": 7}]}'))
    rejected(target, "index-mismatch", tmp_path)  # the index of the default frames names more keys


@pytest.mark.parametrize("role", ["schema_slice", "upstream_notice"])
def test_the_config_catalogue_must_carry_the_catalogue_role(tmp_path, role):
    def mutate(manifest):
        artifact(manifest, CONFIG_PATH)["role"] = role

    target = variant(tmp_path, "late", mutate, spec=kb.mirror_spec())  # a second catalogue keeps the role count right
    rejected(target, "catalogue-config", tmp_path)


def test_a_bundle_without_the_config_catalogue_is_rejected(tmp_path):
    target = plain(tmp_path, kb.mirror_spec())  # a second catalogue keeps the role count right
    edit_artifacts(target, drop=[CONFIG_PATH])
    rejected(target, "catalogue-config", tmp_path)


# ---------------------------------------------------------------------------------------------
# rule 10: licence fields


def source(m, name="apache-kafka"):
    return m["content_sources"][name]


@pytest.mark.parametrize(
    ("mutate", "reason"),
    [
        (edit("content_sources", value={}), "content-sources"),
        (edit("content_sources", value=[]), "content-sources"),
        (edit("content_sources", value="x"), "content-sources"),
        (edit("content_sources", "strimzi", value="x"), "content-sources"),
        (edit("content_sources", "strimzi", "repo"), "content-sources"),
        (edit("content_sources", "strimzi", "commit"), "content-sources"),
        (edit("content_sources", "strimzi", "licence"), "content-sources"),
        (edit("content_sources", "strimzi", "repo", value=""), "content-sources"),
        (edit("content_sources", "strimzi", "ref", value=""), "content-sources"),
        (edit("content_sources", "strimzi", "ref", value=5), "content-sources"),
        (edit("content_sources", "strimzi", "artifacts", value=[]), "content-sources"),
        (edit("content_sources", "strimzi", "artifacts"), "content-sources"),
        (edit("content_sources", "strimzi", "artifacts", value="x"), "content-sources"),
        (edit("content_sources", "strimzi", "artifacts", value=[kb.SLICE_PATH, STRIMZI_FRAMES]), "content-sources"),  # unsorted
        (edit("content_sources", "strimzi", "artifacts", value=[STRIMZI_FRAMES, STRIMZI_FRAMES, kb.SLICE_PATH]), "content-sources"),
        (edit("content_sources", "strimzi", "artifacts", value=[STRIMZI_FRAMES, "nowhere.json"]), "content-sources"),
        (edit("content_sources", "strimzi", "artifacts", value=[STRIMZI_FRAMES, kb.SLICE_PATH, "NOTICE"]), "content-sources"),  # own file
        (edit("content_sources", "strimzi", "artifacts", value=[INDEX_PATH, STRIMZI_FRAMES, kb.SLICE_PATH]), "content-sources"),
        (edit("content_sources", "strimzi", "artifacts", value=[kb.FRAME_SCHEMA_PATH, STRIMZI_FRAMES, kb.SLICE_PATH]), "content-sources"),
        (edit("content_sources", "strimzi", "artifacts", value=["LICENSE", STRIMZI_FRAMES, kb.SLICE_PATH]), "content-sources"),
        (edit("content_sources", "strimzi", "artifacts", value=[STRIMZI_FRAMES]), "licences"),  # the slice is named by no source
        (lambda m: artifact(m, "LICENSE").__setitem__("licences", ["MIT"]), "licences"),
        (lambda m: artifact(m, "LICENSE").__setitem__("licences", ["Apache-2.0", "CC-BY-4.0"]), "licences"),
        (lambda m: artifact(m, CONFIG_PATH).__setitem__("licences", ["CC-BY-4.0"]), "licences"),
        (lambda m: artifact(m, CONFIG_PATH).__setitem__("licences", ["Apache-2.0", "Apache-2.0"]), "licences"),
        (lambda m: source(m).__setitem__("licence", "MIT"), "licences"),
        (edit("facts", "sources", "strimzi", "commit", value="9" * 40), "facts-sources"),
        (edit("facts", "sources", "strimzi", "repo", value="https://github.com/other/other.git"), "facts-sources"),
        (edit("facts", "sources", "strimzi", "licence", value="MIT"), "facts-sources"),
        (edit("facts", "sources", "apache-kafka", "commit", value="9" * 40), "facts-sources"),
    ],
)
def test_the_licence_fields_must_agree(tmp_path, mutate, reason):
    rejected(variant(tmp_path, "late", mutate), reason, tmp_path)


def test_a_facts_source_that_no_content_source_defines_is_rejected(tmp_path):
    def add(m):
        m["facts"]["sources"]["unlisted"] = dict(m["facts"]["sources"]["strimzi"])

    rejected(variant(tmp_path, "late", add), "facts-sources", tmp_path)


def test_an_artifact_with_the_cc_by_licence_is_not_a_rejection(tmp_path):
    bundle = load_bundle(plain(tmp_path, kb.mirror_spec()), COLLECTORS)
    assert bundle.frames_served == 12


def test_an_artifact_of_another_role_named_by_no_source_is_rejected(tmp_path):
    def drop(m):
        source(m)["artifacts"].remove(CONFIG_PATH)

    rejected(variant(tmp_path, "late", drop), "licences", tmp_path)


# ---------------------------------------------------------------------------------------------
# rule 11: the facts block


@pytest.mark.parametrize(
    "mutate",
    [
        edit("facts", value="x"), edit("facts", value=None),
        edit("facts", "entries_sha256"), edit("facts", "entries_sha256", value="x"), edit("facts", "entries_sha256", value="A" * 64),
        edit("facts", "collector_rules_sha256", value=5), edit("facts", "ontology_collectors_sha256", value="a" * 63),
        edit("facts", "frames", value=True), edit("facts", "frames", value=-1), edit("facts", "frames", value="12"),
        edit("facts", "conditional_frames"), edit("facts", "frames_with_collector", value=1.5),
        edit("facts", "dataset", value="x"), edit("facts", "dataset", "repo", value=""), edit("facts", "dataset", "revision"),
        edit("facts", "dataset", "revision", value=5),
        edit("facts", "audit"), edit("facts", "audit", value={}), edit("facts", "audit", value="x"),
        edit("facts", "audit", "bar_met", value="yes"), edit("facts", "audit", "bar_met", value=1), edit("facts", "audit", "bar_met"),
        edit("facts", "audit", "sample_size", value=-1), edit("facts", "audit", "rated_ok", value=True),
        edit("facts", "audit", "rated_partial", value="1"), edit("facts", "audit", "rated_wrong"),
        edit("facts", "audit", "bar_fixed_beforehand", value=1.5),
        edit("facts", "sources", value={}), edit("facts", "sources", value=[]), edit("facts", "sources"),
        edit("facts", "sources", "strimzi", value="x"), edit("facts", "sources", "strimzi", "repo"),
        edit("facts", "sources", "strimzi", "commit", value=""), edit("facts", "sources", "strimzi", "licence", value=5),
    ],
)
def test_the_facts_block_must_have_its_shape(tmp_path, mutate):
    rejected(variant(tmp_path, "late", mutate), "facts-block", tmp_path)


def test_the_audit_fields_that_the_reference_does_not_check_are_not_checked(tmp_path):
    def loosen(m):
        m["facts"]["audit"]["ok_share_percent"] = "n/a"
        m["facts"]["audit"]["interval_90_percent"] = []
        m["facts"]["audit"]["bar_met"] = False

    assert load_bundle(variant(tmp_path, "late", loosen), COLLECTORS).frames_served == 12


@pytest.mark.parametrize(
    "mutate",
    [
        edit("facts", "frames", value=13), edit("facts", "frames", value=0), edit("facts", "conditional_frames", value=0),
        edit("facts", "frames_with_collector", value=0), edit("facts", "frames_with_collector", value=6),
        edit("counts", "fact_frames", value=11), edit("counts", "conditional_frames", value=99),
        edit("counts", "frames_with_collector", value=0),
    ],
)
def test_the_counts_must_equal_the_frame_files(tmp_path, mutate):
    rejected(variant(tmp_path, "late", mutate), "frames-counts", tmp_path)


def test_counts_that_are_absent_are_not_compared(tmp_path):
    def drop(m):
        for key in ("fact_frames", "conditional_frames", "frames_with_collector"):
            del m["counts"][key]

    assert load_bundle(variant(tmp_path, "late", drop), COLLECTORS).frames_served == 12


# ---------------------------------------------------------------------------------------------
# rule 12: frames


def kafka_frame(by_file, index=0):
    return by_file[KAFKA_FRAMES][index]


def frame_edit(*path, value=_DELETE, file=KAFKA_FRAMES, index=0):
    def apply(by_file):
        edit(file, index, *path, value=value)(by_file)

    return apply


@pytest.mark.parametrize(
    "mutate",
    [
        *[frame_edit(field) for field in sorted(kb_bundle.FRAME_FIELDS)],  # a missing field is never read as null
        frame_edit("extra", value=1),
        frame_edit("id", value=""), frame_edit("id", value=5), frame_edit("kind", value=""), frame_edit("title", value=""),
        frame_edit("claim", value=None), frame_edit("version", value=""), frame_edit("component", value=""),
        frame_edit("condition", value=""), frame_edit("condition", value=5), frame_edit("required_collector", value=""),
        frame_edit("collector_rule", value=""), frame_edit("collector_rule", value="rule"),
        frame_edit("required_collector", value="ksre:collector/inspect-isr-status"),
        frame_edit("sources", value=[]), frame_edit("sources", value="x"), frame_edit("sources", value=[5]),
        frame_edit("sources", 0, "source"), frame_edit("sources", 0, "path"), frame_edit("sources", 0, "commit"),
        frame_edit("sources", 0, "repo"), frame_edit("sources", 0, "extra", value="x"), frame_edit("sources", 0, "path", value=""),
        frame_edit("sources", 0, "commit", value="a" * 39), frame_edit("sources", 0, "commit", value="A" * 40),
        frame_edit("sources", 0, "commit", value="g" * 40), frame_edit("sources", 0, "repo", value=5),
    ],
)
def test_a_frame_must_have_exactly_its_fields(tmp_path, mutate):
    rejected(variant(tmp_path, "frames_late", mutate), "frames-fields", tmp_path)


def test_a_frame_whose_collector_rule_is_set_without_a_collector_is_rejected(tmp_path):
    rejected(variant(tmp_path, "frames_late", frame_edit("collector_rule", value="isr-status")), "frames-fields", tmp_path)


def test_a_frame_in_the_wrong_file_is_rejected(tmp_path):
    rejected(variant(tmp_path, "frames_late", frame_edit("component", value="strimzi")), "frames-component", tmp_path)
    rejected(variant(tmp_path, "frames_late", frame_edit("component", value="argocd"), name="b2"), "frames-component", tmp_path)


@pytest.mark.parametrize("version", ["4.3.3", "v4.3.2", "4.3.2 ", "1.3.1"])
def test_a_frame_version_that_differs_from_the_manifest_is_rejected(tmp_path, version):
    rejected(variant(tmp_path, "frames_late", frame_edit("version", value=version)), "frames-version", tmp_path)


def test_a_frame_whose_source_disagrees_with_the_manifest_is_rejected(tmp_path):
    rejected(variant(tmp_path, "frames_late", frame_edit("sources", 0, "commit", value="9" * 40)), "frames-sources", tmp_path)
    rejected(variant(tmp_path, "frames_late", frame_edit("sources", 0, "repo", value="https://github.com/o/r.git"), name="b2"), "frames-sources", tmp_path)
    rejected(variant(tmp_path, "frames_late", frame_edit("sources", 0, "source", value="nowhere"), name="b3"), "frames-sources", tmp_path)


def test_a_duplicate_id_is_rejected(tmp_path):
    def same_in_file(by_file):
        by_file[KAFKA_FRAMES][1]["id"] = by_file[KAFKA_FRAMES][0]["id"]

    def same_across_files(by_file):
        by_file[STRIMZI_FRAMES][0]["id"] = by_file[KAFKA_FRAMES][0]["id"]

    rejected(variant(tmp_path, "frames_late", same_in_file), "frames-id", tmp_path)
    rejected(variant(tmp_path, "frames_late", same_across_files, name="b2"), "frames-id", tmp_path)


def test_ids_that_are_not_sorted_within_a_file_are_rejected(tmp_path):
    def reverse(by_file):
        by_file[KAFKA_FRAMES].reverse()

    rejected(variant(tmp_path, "frames_late", reverse), "frames-order", tmp_path)


def test_ids_sort_by_code_point(tmp_path):
    def reorder(by_file):
        kafka = by_file[KAFKA_FRAMES]
        kafka[0]["id"], kafka[1]["id"] = "b", "B"  # "B" < "b" by code point: this order is wrong

    rejected(variant(tmp_path, "frames_late", reorder), "frames-order", tmp_path)

    def right(by_file):
        kafka = by_file[KAFKA_FRAMES]
        kafka[0]["id"], kafka[1]["id"] = "B", "b"

    assert load_bundle(variant(tmp_path, "frames", right, name="ok"), COLLECTORS).frames_verified == 12


def reorder_keys(data):
    first, rest = data.split(b"\n", 1)
    reordered = json.dumps(dict(reversed(list(json.loads(first).items()))), separators=(",", ":"), ensure_ascii=False)
    return reordered.encode() + b"\n" + rest


@pytest.mark.parametrize(
    ("label", "change", "reason"),
    [
        ("crlf", lambda b: b.replace(b"\n", b"\r\n"), "frames-canonical"),
        ("no-final-newline", lambda b: b[:-1], "frames-canonical"),
        ("blank-line", lambda b: b + b"\n", "frames-encoding"),
        ("blank-line-between", lambda b: b.replace(b"\n", b"\n\n", 1), "frames-encoding"),
        ("pretty", lambda b: json.dumps(json.loads(b.split(b"\n")[0]), indent=1).encode() + b"\n" + b"\n".join(b.split(b"\n")[1:]), "frames-encoding"),
        ("spaced", lambda b: b.replace(b'":', b'": ', 1), "frames-canonical"),
        ("unsorted-keys", lambda b: reorder_keys(b), "frames-canonical"),
        ("escaped", lambda b: b.replace(b"KRaft", b"KR\\u0061ft", 1), "frames-canonical"),
        ("trailing-space", lambda b: b.replace(b"}\n", b"} \n", 1), "frames-canonical"),
        ("not-json", lambda b: b + b"not json\n", "frames-encoding"),
        ("not-object", lambda b: b + b"[1]\n", "frames-fields"),
        ("invalid-utf8", lambda b: b + b"\xff\n", "frames-encoding"),
        ("nan", lambda b: b + b'{"a":NaN}\n', "frames-encoding"),
        ("infinity", lambda b: b + b'{"a":Infinity}\n', "frames-encoding"),
        ("duplicate-key", lambda b: b.replace(b'{"claim"', b'{"claim":"x","claim"', 1), "frames-encoding"),
        ("bom", lambda b: b"\xef\xbb\xbf" + b, "frames-encoding"),
    ],
)
def test_a_frame_line_must_be_the_canonical_serialization(tmp_path, label, change, reason):
    def apply(files):
        files[KAFKA_FRAMES] = change(files[KAFKA_FRAMES])

    # The change must happen after the frames are written but before the hashes: ``mutate_files`` does exactly that.
    assert kb_support_changes(change) != kafka_bytes_default()
    rejected(variant(tmp_path, "files", apply), reason, tmp_path)


def kafka_bytes_default():
    return (FIXTURE_BUNDLE / KAFKA_FRAMES).read_bytes()


def kb_support_changes(change):
    return change(kafka_bytes_default())


def test_an_empty_frame_file_is_a_file_with_no_frames(tmp_path):
    def empty(by_file):
        by_file[KAFKA_FRAMES].clear()

    bundle = load_bundle(variant(tmp_path, "frames", empty), COLLECTORS)
    assert bundle.frames_verified == 4 and (tmp_path / "bundle" / KAFKA_FRAMES).read_bytes() == b""


# ---------------------------------------------------------------------------------------------
# rule 13: the index


@pytest.mark.parametrize(
    "mutate",
    [
        edit("format", value="kafka-sre-public-bundle/kb-index/2"),
        edit("frames", value=13), edit("frames", value="12"),
        edit("components", "kafka", "frames", value=99), edit("components", "kafka", "conditional", value=0),
        edit("components", "kafka", "version", value="4.3.3"), edit("components", "strimzi", "file", value=STRIMZI_FRAMES + "x"),
        edit("components", "strimzi"), edit("components", value={}),
        edit("by_kind", "fact", value=["synth-kafka-0001"]), edit("by_kind", "nothing", value=[]), edit("by_kind", "fact"),
        edit("conditional", value=[]), edit("conditional", value=["synth-kafka-0002", "synth-kafka-0001"]),
        edit("by_collector"), edit("by_collector", "ksre:collector/inspect-isr-status", value=[]),
        edit("by_collector", "ksre:collector/inspect-isr-status", value=["synth-kafka-0003"]),
        edit("by_collector", "ksre:collector/other", value=["synth-kafka-0003"]),
        edit("by_config_key", "log.retention.ms", value=["synth-kafka-0003"]),
        edit("by_config_key", "log.retention.ms", value=["synth-kafka-0004", "synth-kafka-0003"]),
        edit("by_config_key", "log.retention.ms", value=["synth-kafka-0003", "synth-kafka-0004", "synth-kafka-0005"]),
        edit("by_config_key", "log.retention.hours", value=["synth-kafka-0003"]),
        edit("by_config_key", "log.retention.ms"), edit("by_config_key", value={}),
        edit("extra", value=1),
        edit("frames"), edit("components"), edit("by_kind"), edit("conditional"), edit("by_collector"), edit("by_config_key"), edit("format"),
    ],
)
def test_the_index_must_equal_the_one_rebuilt_from_the_frames(tmp_path, mutate):
    rejected(variant(tmp_path, "index", mutate), "index-mismatch", tmp_path)


def test_the_index_must_be_in_canonical_bytes(tmp_path):
    def reformat(files):
        files[INDEX_PATH] = json.dumps(json.loads(files[INDEX_PATH]), indent=2, sort_keys=True).encode() + b"\n"

    rejected(variant(tmp_path, "files", reformat), "index-mismatch", tmp_path)

    def bad(files):
        files[INDEX_PATH] = b"not json"

    rejected(variant(tmp_path, "files", bad, name="b2"), "index-mismatch", tmp_path)


def test_by_config_key_follows_the_whole_token_rule(tmp_path):
    frames = (
        Frame("a-1", "fact", "kafka", "Title", "Set log.retention.ms. Done."),
        Frame("a-2", "fact", "kafka", "Title", "Set log.retention.ms, then wait.", "When log.retention.hours is set"),
        Frame("a-3", "fact", "kafka", "Title log.retention.ms", "Nothing."),
        Frame("a-4", "fact", "kafka", "Title", "xlog.retention.ms log.retention.ms2 log.retention.ms.extra log.retention.ms-x Log.Retention.Ms (log.retention.ms)"),
        Frame("a-5", "fact", "kafka", "Title", "The word acks and the word retention are not dotted keys."),
        Frame("a-6", "fact", "kafka", "Title", "log.retention.ms.."),
    )
    bundle = load_bundle(plain(tmp_path, dataclasses.replace(Spec(), frames=frames)), COLLECTORS)
    assert dict(bundle.by_config_key) == {
        "log.retention.hours": ("a-2",),
        "log.retention.ms": ("a-1", "a-2", "a-3", "a-4"),
    }


# ---------------------------------------------------------------------------------------------
# 2.3: per-frame refusal


def with_frames(*frames, base=DEFAULT_FRAMES):
    return dataclasses.replace(Spec(), frames=tuple(base) + tuple(frames))


def test_a_frame_with_an_unknown_collector_is_refused_and_counted(tmp_path):
    frame = Frame("synth-kafka-0100", "fact", "kafka", "A title", "A claim about min.insync.replicas.", "A condition",
                  "ksre:collector/not-in-the-ontology", "some-rule")
    bundle = load_bundle(plain(tmp_path, with_frames(frame)), COLLECTORS)
    assert bundle.refused == kb_bundle.RefusedCounts(0, 1, 0)
    assert bundle.frames_verified == 13 and bundle.frames_served == 12
    assert "synth-kafka-0100" not in {r.id for r in bundle.records}
    assert "ksre:collector/not-in-the-ontology" not in bundle.by_collector
    assert "synth-kafka-0100" not in {i for ids in bundle.by_config_key.values() for i in ids}


def test_the_collectors_are_those_that_the_caller_passes(tmp_path):
    target = plain(tmp_path)
    bundle = load_bundle(target, {"ksre:collector/inspect-isr-status"})
    assert bundle.refused.unknown_collector == 4 and bundle.frames_served == 8
    assert set(bundle.by_collector) == {"ksre:collector/inspect-isr-status"}
    assert load_bundle(target, iter(COLLECTORS)).frames_served == 12
    assert load_bundle(target, []).frames_served == 7  # every frame without a collector still serves


SECRET_FIELDS = {
    "claim": lambda s: dict(claim="A claim. " + s),
    "title": lambda s: dict(title="A title " + s),
    "condition": lambda s: dict(condition="A condition " + s),
    "kind": lambda s: dict(kind="fact " + s),
    "id": lambda s: dict(id="synth-kafka-0100 " + s),
    "source-path": lambda s: dict(sources=(("apache-kafka", "docs/" + s),)),
}


@pytest.mark.parametrize("shape", [BEARER, JAAS, "token: abc", "run --token abc", "AKIA" + "A1B2C3D4E5F6G7H8", "aB3" * 40])
@pytest.mark.parametrize("field", sorted(SECRET_FIELDS))
def test_a_secret_shaped_string_refuses_the_frame(tmp_path, field, shape):
    frame = Frame(**{"id": "synth-kafka-0100", "kind": "fact", "component": "kafka", "title": "T", "claim": "C", **SECRET_FIELDS[field](shape)})
    bundle = load_bundle(plain(tmp_path, with_frames(frame)), COLLECTORS)
    served = {r.id for r in bundle.records}
    assert bundle.refused == kb_bundle.RefusedCounts(1, 0, 0)
    assert bundle.frames_served == 12 and not any(i.startswith("synth-kafka-0100") for i in served)


@pytest.mark.parametrize("char", ["\x00", "\x07", "\x1b", "\x7f", "\x85", "\r"])
@pytest.mark.parametrize("field", ["claim", "title", "condition", "kind"])
def test_a_control_character_refuses_the_frame(tmp_path, field, char):
    frame = Frame(**{"id": "synth-kafka-0100", "kind": "fact", "component": "kafka", "title": "T", "claim": "C", **SECRET_FIELDS[field]("x" + char + "y")})
    bundle = load_bundle(plain(tmp_path, with_frames(frame)), COLLECTORS)
    assert bundle.refused == kb_bundle.RefusedCounts(1, 0, 0)


@pytest.mark.parametrize("char", ["\u200b", "\u200d", "\u202e", "\u00ad", "\ufeff"])
@pytest.mark.parametrize("field", ["claim", "title", "condition", "kind"])
def test_a_format_character_refuses_the_frame_as_secret_shaped(tmp_path, field, char):
    frame = Frame(**{"id": "synth-kafka-0100", "kind": "fact", "component": "kafka", "title": "T", "claim": "C", **SECRET_FIELDS[field]("x" + char + "y")})
    bundle = load_bundle(plain(tmp_path, with_frames(frame)), COLLECTORS)
    assert bundle.refused == kb_bundle.RefusedCounts(1, 0, 0)


def test_a_claim_that_starts_with_a_dotted_sensitive_name_and_a_sentence_is_served(tmp_path):
    claim = "ssl.keystore." + "password is the password of the key store.\nsasl.oauthbearer.token.endpoint.url names the token endpoint."
    bundle = load_bundle(plain(tmp_path, with_frames(Frame("synth-kafka-0100", "fact", "kafka", "T", claim))), COLLECTORS)
    assert bundle.refused == kb_bundle.RefusedCounts(0, 0, 0)
    assert any(r.id == "synth-kafka-0100" and r.text == claim for r in bundle.records)


def test_line_feed_and_tab_are_allowed_in_frame_text(tmp_path):
    frame = Frame("synth-kafka-0100", "fact", "kafka", "T", "First line.\nSecond\tline.", "Cond\nition")
    bundle = load_bundle(plain(tmp_path, with_frames(frame)), COLLECTORS)
    assert bundle.refused == kb_bundle.RefusedCounts(0, 0, 0)
    record = next(r for r in bundle.records if r.id == "synth-kafka-0100")
    assert record.text == "First line.\nSecond\tline." and record.conditions == ("Cond\nition",)


def test_the_scan_sees_the_whole_claim_even_when_it_is_cut(tmp_path):
    claim = "x " * 1500 + BEARER  # the secret lies after the cut at 2000 characters
    bundle = load_bundle(plain(tmp_path, with_frames(Frame("synth-kafka-0100", "fact", "kafka", "T", claim))), COLLECTORS)
    assert bundle.refused.secret_shaped == 1


def test_a_secret_shaped_frame_leaves_the_key_index(tmp_path):
    frames = (
        Frame("b-1", "fact", "kafka", "T", "Only this frame names log.retention.ms. " + BEARER),
        Frame("b-2", "fact", "kafka", "T", "This one names min.insync.replicas."),
    )
    bundle = load_bundle(plain(tmp_path, dataclasses.replace(Spec(), frames=frames)), COLLECTORS)
    assert dict(bundle.by_config_key) == {"min.insync.replicas": ("b-2",)}
    assert bundle.refused.secret_shaped == 1


def test_an_over_long_claim_is_cut_and_marked(tmp_path):
    claim = "w " * 1500
    bundle = load_bundle(plain(tmp_path, with_frames(Frame("synth-kafka-0100", "fact", "kafka", "T", claim))), COLLECTORS)
    record = next(r for r in bundle.records if r.id == "synth-kafka-0100")
    assert record.text == claim[:2000] and record.text_truncated is True
    assert next(r for r in bundle.records if r.id == "synth-kafka-0001").text_truncated is False
    assert bundle.refused == kb_bundle.RefusedCounts(0, 0, 0)
    exact = load_bundle(plain(tmp_path, with_frames(Frame("synth-kafka-0100", "fact", "kafka", "T", "e" * 2000)), name="b2"), COLLECTORS)
    assert next(r for r in exact.records if r.id == "synth-kafka-0100").text_truncated is False


MANY = tuple(("apache-kafka", f"docs/page-{i}.md") for i in range(17))


@pytest.mark.parametrize(
    "fields",
    [
        dict(title="t" * 301), dict(id="i" * 301), dict(condition="c" * 2001), dict(kind="k" * 65), dict(sources=MANY),
        dict(sources=(("apache-kafka", "docs/../x.md"),)), dict(sources=(("apache-kafka", "/abs.md"),)),
        dict(sources=(("apache-kafka", "C:x"),)), 
        dict(sources=(("apache-kafka", "docs\\x.md"),)), dict(sources=(("apache-kafka", "docs//x.md"),)),
        dict(sources=(("apache-kafka", "docs/\u00e9.md"),)), dict(sources=(("apache-kafka", "./x.md"),)),
        dict(sources=(("apache-kafka", "a" * 1025),)),
    ],
    ids=["title", "id", "condition", "kind", "17-sources", "dotdot", "absolute", "drive", "backslash", "empty-component", "non-ascii", "dot", "long-path"],
)
def test_a_frame_whose_record_does_not_validate_is_refused_as_unservable(tmp_path, fields):
    frame = Frame(**{"id": "synth-kafka-0100", "kind": "fact", "component": "kafka", "title": "T", "claim": "C", **fields})
    bundle = load_bundle(plain(tmp_path, with_frames(frame)), COLLECTORS)
    assert bundle.refused == kb_bundle.RefusedCounts(0, 0, 1)
    assert bundle.frames_verified == 13 and bundle.frames_served == 12


def test_a_space_in_a_source_path_is_servable(tmp_path):
    frame = Frame("synth-kafka-0100", "fact", "kafka", "T", "C", sources=(("apache-kafka", "docs/a b.md"),))
    bundle = load_bundle(plain(tmp_path, with_frames(frame)), COLLECTORS)
    assert bundle.refused == kb_bundle.RefusedCounts(0, 0, 0)


def test_sixteen_sources_and_a_300_character_title_are_servable(tmp_path):
    frame = Frame("synth-kafka-0100", "fact", "kafka", "t" * 300, "C", sources=MANY[:16])
    bundle = load_bundle(plain(tmp_path, with_frames(frame)), COLLECTORS)
    assert bundle.refused == kb_bundle.RefusedCounts(0, 0, 0)
    assert len(next(r for r in bundle.records if r.id == "synth-kafka-0100").source.upstream) == 16


def test_a_frame_is_counted_once_and_the_first_reason_wins(tmp_path):
    both = Frame("synth-kafka-0100", "fact", "kafka", "T", "C " + BEARER, "Cond", "ksre:collector/not-there", "r")
    secret_and_long = Frame("synth-kafka-0101", "fact", "kafka", "t" * 400, "C " + BEARER)
    bundle = load_bundle(plain(tmp_path, with_frames(both, secret_and_long)), COLLECTORS)
    assert bundle.refused == kb_bundle.RefusedCounts(secret_shaped=1, unknown_collector=1, unservable=0)
    assert bundle.frames_served == 12 and bundle.frames_verified == 14


def test_every_served_record_validates_against_the_record_schema():
    bundle = load_bundle(FIXTURE_BUNDLE, COLLECTORS)
    assert bundle.records and all(is_servable(record) for record in bundle.records)


# ---------------------------------------------------------------------------------------------
# the manifest-level checks on a parsed manifest, and the shape of every rejection


def test_the_manifest_level_checks_run_on_a_parsed_manifest_alone():
    data = (FIXTURE_BUNDLE / "manifest.json").read_bytes()
    manifest = kb_bundle.parse_manifest_bytes(data)
    kb_bundle.check_manifest(manifest)
    for function in (kb_bundle.check_manifest_fields, kb_bundle.check_manifest_shape, kb_bundle.check_manifest_facts, kb_bundle.check_manifest_content):
        function(manifest)
    broken = json.loads(data)
    broken["artifacts"][0]["licences"] = ["MIT"]
    with pytest.raises(BundleRejected) as caught:
        kb_bundle.check_manifest(broken)
    assert caught.value.reason == "licences"
    del broken["format"]
    with pytest.raises(BundleRejected) as caught:
        kb_bundle.check_manifest(broken)
    assert caught.value.reason == "manifest-fields"


def test_parse_manifest_bytes_is_strict():
    for data, reason in ((b"[]", "manifest-malformed"), (b'{"a":1,"a":2}', "manifest-malformed"), (b"{}", "manifest-not-canonical"), (b'{\n "a": 1\n}', "manifest-not-canonical")):
        with pytest.raises(BundleRejected) as caught:
            kb_bundle.parse_manifest_bytes(data)
        assert caught.value.reason == reason
    assert kb_bundle.parse_manifest_bytes(b'{\n "a": 1\n}\n') == {"a": 1}


def test_a_rejection_carries_a_closed_reason_and_nothing_else():
    assert BundleRejected("not-a-reason").reason == "internal"
    assert all(isinstance(reason, str) and reason == reason.lower() for reason in kb_bundle.REASONS)
    error = BundleRejected("artifact-hash")
    assert str(error) == "artifact-hash" and error.args == ("artifact-hash",)


def test_an_unexpected_error_inside_the_loader_is_still_a_clean_rejection(tmp_path, monkeypatch):
    target = plain(tmp_path)
    for error in (KeyError("secret path " + str(tmp_path)), TypeError(str(tmp_path)), RecursionError(), ValueError(str(tmp_path)), OSError(2, "x", str(tmp_path))):
        def explode(*args, error=error, **kwargs):
            raise error

        monkeypatch.setattr(kb_bundle, "parse_manifest_bytes", explode)
        rejected(target, "internal", tmp_path)


def test_a_bad_argument_is_a_clean_rejection(tmp_path):
    for root in (None, 5, "", b"\xff", object()):
        with pytest.raises(BundleRejected) as caught:
            load_bundle(root, COLLECTORS)
        assert caught.value.__cause__ is None and caught.value.__context__ is None
        assert caught.value.reason in ("root-unopenable", "internal")
    with pytest.raises(BundleRejected) as caught:
        load_bundle(FIXTURE_BUNDLE, 5)  # type: ignore[arg-type]
    assert caught.value.reason == "internal"


def test_no_rejection_message_holds_a_path_or_content(tmp_path):
    target = plain(tmp_path)
    (target / "NOTICE").write_bytes(b"changed secret content")
    error = rejected(target, "artifact-size", tmp_path)
    assert "NOTICE" not in repr(error) and "secret" not in repr(error)
