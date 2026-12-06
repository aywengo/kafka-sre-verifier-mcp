"""The overlay loader (contract 3): the walk, per-entry refusals, per-file refusals, records, the digest.

Directories are made in ``tmp_path``. Links, FIFOs and every credential-shaped text are created or
assembled at run time from fragments; none is committed. Each refusal has its own case and asserts the
specific counter, so a file refused for the wrong reason fails the test.
"""

from __future__ import annotations

import dataclasses
import hashlib
import os
import re
import time
from pathlib import Path

import pytest

from ksre_verifier import kb_fs, kb_overlay
from ksre_verifier.kb_overlay import Limits, Overlay, OverlayRejected, load_overlay
from ksre_verifier.kb_records import render_record, is_servable
from ksre_verifier.ontology import get_ontology

from fixture_support import MARKERS
from kb_support import hard_timeout

ONTOLOGY = get_ontology()
COLLECTORS = frozenset(ONTOLOGY.collectors)
SYMPTOMS = frozenset(ONTOLOGY.symptoms)
ISR = "ksre:collector/inspect-isr-status"
URP = "ksre:symptom/urp-spike"
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "kb" / "overlay"
EMPTY_DIGEST = hashlib.sha256(b"").hexdigest()
MARKER = MARKERS[4]


def write(root: Path, rel: str, content: str | bytes) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content.encode("utf-8") if isinstance(content, str) else content)
    return path


def make(tmp_path: Path, files: dict[str, str | bytes], name: str = "overlay") -> Path:
    root = tmp_path / name
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        write(root, rel, content)
    return root


def load(root: Path, **kw) -> Overlay:
    return load_overlay(root, COLLECTORS, SYMPTOMS, **kw)


def one(tmp_path: Path, rel: str, content: str | bytes, **kw) -> Overlay:
    """Load a directory that holds the one file ``rel``."""
    return load(make(tmp_path, {rel: content}), **kw)


def records_of(tmp_path: Path, text: str, rel: str = "note.md", **kw):
    return one(tmp_path, rel, text, **kw).records


def counters(overlay: Overlay) -> tuple[int, int, int]:
    return (overlay.refused.secret_shaped, overlay.refused.malformed, overlay.refused.entry)


def rejected(root: Path, reason: str, tmp_path: Path | None = None, **kw) -> OverlayRejected:
    assert reason in kb_overlay.REASONS
    with pytest.raises(OverlayRejected) as caught:
        load(root, **kw)
    error = caught.value
    assert error.reason == reason, error.reason
    assert str(error) == reason and error.args == (reason,)
    assert error.__cause__ is None and error.__context__ is None
    assert str(root) not in repr(error)
    if tmp_path is not None:
        assert str(tmp_path) not in repr(error)
    return error


def digest_of(files: dict[str, bytes | str]) -> str:
    lines = "".join(
        f"{hashlib.sha256(v.encode() if isinstance(v, str) else v).hexdigest()}  {k}\n" for k, v in sorted(files.items())
    )
    return hashlib.sha256(lines.encode()).hexdigest()


NOTE = "# Note\n\nSome text.\n"


# ---------------------------------------------------------------------------------------------
# the committed synthetic overlay


def test_the_committed_overlay_loads_and_every_record_is_pinned():
    overlay = load(FIXTURE)
    assert counters(overlay) == (0, 0, 0)
    assert [f.path for f in overlay.files] == [
        "notes/maintenance-window.md", "notes/rack-layout.md", "records/known-issues.yaml", "records/topology.yaml",
        "runbooks/isr-shrink.md",
    ]
    runbook = "Investigating shrinking in-sync replica sets"
    assert [(r.id, r.title, r.source.lines) for r in overlay.records] == [
        ("overlay:notes/maintenance-window.md#1", "Maintenance window etiquette", (1, 5)),
        ("overlay:notes/maintenance-window.md#2", "Maintenance window etiquette / After the restart", (7, 9)),
        ("overlay:notes/rack-layout.md#1", "Rack layout of the example environment", (10, 12)),
        ("overlay:records/known-issues.yaml#1", "Strimzi reconciliation can be paused per resource", None),
        ("overlay:records/known-issues.yaml#2", "Log retention on the older 4.2.0 clusters", None),
        ("overlay:records/known-issues.yaml#3", "Postmortem of a stuck consumer group after a restart", None),
        ("overlay:records/topology.yaml#1", "Cluster topology of the example environment", None),
        ("overlay:runbooks/isr-shrink.md#1", runbook + " / In-sync replica shrink", (14, 16)),
        ("overlay:runbooks/isr-shrink.md#2", runbook + " / Quick checks", (18, 27)),
        ("overlay:runbooks/isr-shrink.md#3", runbook + " / Settings that change the outcome", (29, 29)),
        ("overlay:runbooks/isr-shrink.md#4", runbook + " / Minimum in-sync replicas", (31, 34)),
        ("overlay:runbooks/isr-shrink.md#5", runbook + " / Unclean leader election", (36, 43)),
    ]
    assert len(overlay.records) == 12 and len(overlay.files) == 5


def test_the_committed_overlay_metadata():
    by_id = {r.id: r for r in load(FIXTURE).records}
    runbook = by_id["overlay:runbooks/isr-shrink.md#2"]
    assert (runbook.kind, runbook.component, runbook.version) == ("runbook", "kafka", "4.3.2")
    assert runbook.conditions == (
        "Under-replicated partitions are reported on one or more brokers",
        "A follower has fallen behind the leader of a partition",
    )
    assert runbook.required_collectors == (ISR,) and runbook.symptoms == (URP,)
    assert runbook.text.startswith("## Quick checks\n") and "# partitions with a smaller in-sync replica set" in runbook.text
    assert by_id["overlay:runbooks/isr-shrink.md#5"].text.endswith("A fourth level heading does not start a new section.")
    plain = by_id["overlay:notes/maintenance-window.md#1"]
    assert (plain.kind, plain.component, plain.version, plain.conditions, plain.symptoms) == ("note", None, None, (), ())
    unknown_keys = by_id["overlay:notes/rack-layout.md#1"]
    assert (unknown_keys.component, unknown_keys.version) == ("kafka", None) and unknown_keys.text.startswith("Brokers are")
    yaml_records = [by_id[f"overlay:records/known-issues.yaml#{n}"] for n in (1, 2, 3)]
    assert [(r.kind, r.component, r.version) for r in yaml_records] == [
        ("fact", "strimzi", "1.3.1"), ("fact", "kafka", "4.2.0"), ("postmortem", None, None),
    ]
    assert yaml_records[0].required_collectors == ("ksre:collector/inspect-resource-ownership",)
    assert yaml_records[2].symptoms == ("ksre:symptom/consumer-lag-spike",)
    topology = by_id["overlay:records/topology.yaml#1"]
    assert (topology.kind, topology.component, topology.version) == ("topology", "kubernetes", "v1.37.2")
    assert all(r.provenance == "org-overlay" and not r.text_truncated for r in by_id.values())


def test_the_committed_overlay_names_config_keys_as_whole_tokens():
    word = re.compile(r"[\w.\-]+")
    tokens = {t for r in load(FIXTURE).records for t in word.findall(r.text)}
    assert {"min.insync.replicas", "unclean.leader.election.enable", "log.retention.ms"} <= tokens
    assert "min.insync.replicas." in tokens  # the trailing-dot form, at the end of a sentence


def test_the_committed_overlay_digest_is_recomputed_from_the_file_bytes():
    loaded = [
        p for p in sorted(FIXTURE.rglob("*"))
        if p.is_file() and p.suffix in (".md", ".yaml", ".yml") and not any(part.startswith(".") for part in p.relative_to(FIXTURE).parts)
    ]
    expected = "".join(
        f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(FIXTURE).as_posix()}\n" for p in sorted(loaded, key=lambda p: p.relative_to(FIXTURE).as_posix())
    )
    overlay = load(FIXTURE)
    assert len(loaded) == 5
    assert overlay.digest == hashlib.sha256(expected.encode()).hexdigest()
    assert [f.sha256 for f in overlay.files] == [hashlib.sha256(p.read_bytes()).hexdigest() for p in loaded]


def test_the_committed_overlay_has_files_that_must_be_skipped_and_are_skipped():
    hidden = [p for p in FIXTURE.rglob("*") if p.is_file() and any(part.startswith(".") for part in p.relative_to(FIXTURE).parts)]
    other = [p for p in FIXTURE.rglob("*") if p.is_file() and p.suffix == ".txt"]
    assert hidden and any(p.parent.name.startswith(".") for p in hidden) and other
    for path in hidden + other:  # each of them would be a malformed file if it were read
        assert not any(f.path == path.relative_to(FIXTURE).as_posix() for f in load(FIXTURE).files)
    assert counters(load(FIXTURE)) == (0, 0, 0)


def test_the_committed_overlay_holds_no_credential_shaped_text():
    from ksre_verifier.kb_secrets import secret_rule

    for path in FIXTURE.rglob("*"):
        if path.is_file():
            assert secret_rule(path.read_text(encoding="utf-8")) is None, path.name


# ---------------------------------------------------------------------------------------------
# results are immutable, deterministic and clean


def test_the_result_is_immutable():
    overlay = load(FIXTURE)
    assert isinstance(overlay.files, tuple) and isinstance(overlay.records, tuple)
    for target, field in ((overlay, "digest"), (overlay.refused, "entry"), (overlay.files[0], "path"), (overlay.records[0], "title")):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(target, field, "x")
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(kb_overlay.DEFAULT_LIMITS, "max_files", 1)
    assert [f.name for f in dataclasses.fields(Overlay)] == ["digest", "files", "records", "refused"]


def test_loading_twice_gives_equal_objects_and_a_copy_elsewhere_too(tmp_path):
    import shutil

    assert load(FIXTURE) == load(FIXTURE)
    copy = tmp_path / "somewhere" / "else"
    shutil.copytree(FIXTURE, copy)
    assert load(copy) == load(FIXTURE)


def test_the_result_does_not_depend_on_the_listing_order(monkeypatch):
    expected = load(FIXTURE)
    real = kb_fs.Root.list_dir

    def reversed_listing(self, rel="", max_entries=None):
        return tuple(reversed(real(self, rel, max_entries)))

    monkeypatch.setattr(kb_fs.Root, "list_dir", reversed_listing)
    assert load(FIXTURE) == expected


def test_a_symptom_is_carried_on_the_record_but_not_in_the_response_shape():
    record = next(r for r in load(FIXTURE).records if r.symptoms and r.source.lines)
    rendered = render_record(record)
    assert "symptoms" not in rendered
    assert list(rendered) == [
        "rank", "id", "provenance", "kind", "component", "version", "conditions", "required_collectors", "title", "text",
        "text_truncated", "match", "source",
    ]
    assert rendered["source"] == {"path": record.source.path, "lines": list(record.source.lines), "upstream": []}


def test_every_record_is_servable():
    assert all(is_servable(r) for r in load(FIXTURE).records)


def test_an_empty_overlay_has_the_digest_of_nothing(tmp_path):
    overlay = load(make(tmp_path, {}))
    assert overlay == Overlay(EMPTY_DIGEST, (), (), kb_overlay.RefusedCounts())


# ---------------------------------------------------------------------------------------------
# whole-overlay rejections


def test_a_missing_root_is_rejected(tmp_path):
    rejected(tmp_path / "nowhere", "root-unopenable", tmp_path)


def test_a_root_that_is_a_file_is_rejected(tmp_path):
    rejected(write(tmp_path, "file.md", NOTE), "root-unopenable", tmp_path)


def test_the_root_itself_may_be_a_symlink(tmp_path):
    root = make(tmp_path, {"a.md": NOTE})
    link = tmp_path / "link"
    link.symlink_to(root, target_is_directory=True)
    assert load(link).digest == load(root).digest and len(load(link).records) == 1


def test_a_platform_without_the_calls_is_rejected(tmp_path, monkeypatch):
    def refuse():
        raise kb_fs.KbFsError("platform")

    monkeypatch.setattr(kb_fs, "require_platform", refuse)
    rejected(make(tmp_path, {}), "platform", tmp_path)


def test_more_entries_than_the_bound_are_rejected(tmp_path):
    limits = Limits(max_entries=20)
    ok = make(tmp_path, {f"f{i:02d}.txt": "x" for i in range(20)}, "ok")
    assert load(ok, limits=limits).refused == kb_overlay.RefusedCounts()
    rejected(make(tmp_path, {f"f{i:02d}.txt": "x" for i in range(21)}, "big"), "too-many-entries", tmp_path, limits=limits)


def test_hidden_entries_count_toward_the_entry_bound(tmp_path):
    root = make(tmp_path, {f".h{i:02d}": "x" for i in range(21)})
    rejected(root, "too-many-entries", tmp_path, limits=Limits(max_entries=20))


def test_the_entry_bound_is_over_the_whole_overlay_not_per_directory(tmp_path):
    files = {f"d{d}/f{i}.txt": "x" for d in range(5) for i in range(4)}  # 5 directories + 20 files = 25 entries
    rejected(make(tmp_path, files), "too-many-entries", tmp_path, limits=Limits(max_entries=24))
    assert load(make(tmp_path, files, "fits"), limits=Limits(max_entries=25)).refused == kb_overlay.RefusedCounts()


def test_more_files_than_the_bound_are_rejected(tmp_path):
    limits = Limits(max_files=3)
    assert len(load(make(tmp_path, {f"f{i}.md": NOTE for i in range(3)}, "ok"), limits=limits).files) == 3
    rejected(make(tmp_path, {f"f{i}.md": NOTE for i in range(4)}, "big"), "too-many-files", tmp_path, limits=limits)


def test_other_suffixes_do_not_count_as_overlay_files(tmp_path):
    files = {f"f{i}.md": NOTE for i in range(3)} | {f"g{i}.txt": "x" for i in range(5)}
    assert len(load(make(tmp_path, files), limits=Limits(max_files=3)).files) == 3


def test_more_bytes_than_the_bound_are_rejected(tmp_path):
    files = {"a.md": "a" * 100, "b.md": "b" * 100}
    assert len(load(make(tmp_path, files, "ok"), limits=Limits(max_total_bytes=200)).files) == 2
    rejected(make(tmp_path, files, "big"), "too-many-bytes", tmp_path, limits=Limits(max_total_bytes=199))


def test_more_records_than_the_bound_are_rejected(tmp_path):
    five = "".join(f"# H{i}\n\ntext\n\n" for i in range(5))
    assert len(records_of(tmp_path, five, limits=Limits(max_records=5))) == 5
    rejected(make(tmp_path, {"n.md": five}, "md"), "too-many-records", tmp_path, limits=Limits(max_records=4))
    yaml_list = "".join(f"- title: t{i}\n  body: b\n" for i in range(5))
    rejected(make(tmp_path, {"n.yaml": yaml_list}, "yaml"), "too-many-records", tmp_path, limits=Limits(max_records=4))
    two_files = {"a.md": "# A\n\ntext\n\n# B\n\ntext\n", "b.md": "# C\n\ntext\n\n# D\n\ntext\n"}
    rejected(make(tmp_path, two_files, "two"), "too-many-records", tmp_path, limits=Limits(max_records=3))
    assert len(load(make(tmp_path, two_files, "two-ok"), limits=Limits(max_records=4)).records) == 4


def test_the_default_limits_are_the_contract_numbers():
    assert dataclasses.asdict(kb_overlay.DEFAULT_LIMITS) == {
        "max_entries": 20000, "max_files": 2000, "max_total_bytes": 33554432, "max_records": 50000,
        "max_records_per_file": 500, "max_file_bytes": 262144, "max_depth": 8,
    }


def spy_on_the_read_rule(monkeypatch):
    """Record every path that the loader hands to ``Root.read`` and ``Root.list_dir``."""
    reads: list[str] = []
    listings: list[str] = []
    real_read, real_list = kb_fs.Root.read, kb_fs.Root.list_dir

    def read(self, rel, limit, **kw):
        reads.append(rel)
        return real_read(self, rel, limit, **kw)

    def list_dir(self, rel="", max_entries=None):
        listings.append(rel)
        return real_list(self, rel, max_entries)

    monkeypatch.setattr(kb_fs.Root, "read", read)
    monkeypatch.setattr(kb_fs.Root, "list_dir", list_dir)
    return reads, listings


def test_a_refused_entry_is_never_opened_or_descended(tmp_path, monkeypatch):
    outside = make(tmp_path, {"source.md": NOTE, "dir/x.md": NOTE}, "outside")
    files = {
        "good.md": NOTE, "ok-dir/inner.md": NOTE, "bad name.md": NOTE, "bad dir/inner.md": NOTE, "big.md": "a" * 262145,
        ".hidden.md": NOTE, ".hidden-dir/inner.md": NOTE, "other.txt": "x", "_bad.md": NOTE,
        "/".join("abcdefghi") + "/too-deep.md": NOTE, frag("AK", "IA", "A1B2C3D4E5F6G7H8", ".md"): NOTE,
    }
    root = make(tmp_path, files)
    (root / "link.md").symlink_to(root / "good.md")
    (root / "dirlink").symlink_to(outside / "dir", target_is_directory=True)
    os.link(outside / "source.md", root / "hard.md")
    os.mkfifo(root / "pipe.md")
    reads, listings = spy_on_the_read_rule(monkeypatch)
    with hard_timeout(15):
        overlay = load(root)
    assert sorted(reads) == ["good.md", "ok-dir/inner.md"]  # nothing else was ever opened
    chain = ["/".join("abcdefgh"[:n]) for n in range(1, 9)]
    assert sorted(listings) == sorted(["", "ok-dir", *chain])  # not the links, not the bad names, not the level-9 directory
    assert counters(overlay) == (1, 0, 9)  # the secret-shaped name, then link, link, hard link, FIFO, oversize, 2 names, 1 directory name
    assert [f.path for f in overlay.files] == ["good.md", "ok-dir/inner.md"]


def test_a_directory_that_cannot_be_listed_is_rejected(tmp_path, monkeypatch):
    root = make(tmp_path, {"sub/a.md": NOTE})
    real = kb_fs.os.scandir
    calls = []

    def second_fails(fd):
        calls.append(fd)
        if len(calls) == 2:
            raise PermissionError(13, "denied", str(tmp_path))
        return real(fd)

    monkeypatch.setattr(kb_fs.os, "scandir", second_fails)
    monkeypatch.setattr(kb_fs.os, "supports_fd", os.supports_fd | {second_fails})
    rejected(root, "unlistable", tmp_path)
    assert len(calls) == 2


def test_the_root_that_cannot_be_listed_is_rejected(tmp_path, monkeypatch):
    root = make(tmp_path, {"a.md": NOTE})

    def refuse(fd):
        raise PermissionError(13, "denied", str(tmp_path))

    monkeypatch.setattr(kb_fs.os, "scandir", refuse)
    monkeypatch.setattr(kb_fs.os, "supports_fd", os.supports_fd | {refuse})
    rejected(root, "unlistable", tmp_path)


def test_an_unexpected_failure_is_a_rejection_with_no_chain(tmp_path, monkeypatch):
    def boom(*args, **kw):
        raise RuntimeError(str(tmp_path))

    monkeypatch.setattr(kb_overlay, "_parse_file", boom)
    rejected(make(tmp_path, {"a.md": NOTE}), "internal", tmp_path)


def test_no_marker_appears_in_the_text_of_a_rejection(tmp_path, monkeypatch):
    files = {f"f{i}.md": frag("pass", "word = ", MARKER, "\n") for i in range(4)} | {"ok.md": f"# T\n\n{MARKER}\n"}
    root = make(tmp_path, files)
    error = rejected(root, "too-many-files", tmp_path, limits=Limits(max_files=2))

    def boom(*args, **kw):
        raise RuntimeError(MARKER + " " + MARKER.lower())

    monkeypatch.setattr(kb_overlay, "_parse_file", boom)
    internal = rejected(root, "internal", tmp_path)
    for caught in (error, internal):
        text = " ".join([str(caught), repr(caught), repr(caught.args), caught.reason])
        assert all(m not in text and m.lower() not in text for m in MARKERS)


def test_an_unknown_reason_becomes_internal():
    assert OverlayRejected("whatever").reason == "internal"


# ---------------------------------------------------------------------------------------------
# per-entry refusals: counted, the rest loads


def check_one_entry(overlay: Overlay, expected_digest_files=("good.md",)):
    assert counters(overlay) == (0, 0, 1)
    assert [f.path for f in overlay.files] == list(expected_digest_files)


def test_a_symlinked_file_is_refused(tmp_path):
    root = make(tmp_path, {"good.md": NOTE, "target.txt": NOTE})
    (root / "link.md").symlink_to(root / "target.txt")
    check_one_entry(load(root))


def test_a_symlink_to_a_loadable_file_in_the_root_is_still_refused(tmp_path):
    root = make(tmp_path, {"good.md": NOTE})
    (root / "alias.md").symlink_to(root / "good.md")
    check_one_entry(load(root))


def test_a_symlinked_directory_is_refused_and_not_descended(tmp_path):
    root = make(tmp_path, {"good.md": NOTE, "real/inner.md": NOTE})
    (root / "dirlink").symlink_to(root / "real", target_is_directory=True)
    overlay = load(root)
    assert counters(overlay) == (0, 0, 1)
    assert [f.path for f in overlay.files] == ["good.md", "real/inner.md"]


def test_a_symlink_that_points_outside_the_root_is_refused(tmp_path):
    outside = make(tmp_path, {"outside-note.md": NOTE, "dir/x.md": NOTE}, "outside")
    root = make(tmp_path, {"good.md": NOTE})
    (root / "file.md").symlink_to(outside / "outside-note.md")
    (root / "dir").symlink_to(outside / "dir", target_is_directory=True)
    (root / "dangling.md").symlink_to(tmp_path / "nowhere.md")
    overlay = load(root)
    assert counters(overlay) == (0, 0, 3)
    assert [f.path for f in overlay.files] == ["good.md"]


def test_a_hard_linked_file_is_refused(tmp_path):
    outside = make(tmp_path, {"source.md": NOTE}, "outside")
    root = make(tmp_path, {"good.md": NOTE})
    os.link(outside / "source.md", root / "linked.md")
    check_one_entry(load(root))


def test_both_names_of_a_hard_link_inside_the_root_are_refused(tmp_path):
    root = make(tmp_path, {"a.md": NOTE})
    os.link(root / "a.md", root / "b.md")
    overlay = load(root)
    assert counters(overlay) == (0, 0, 2) and overlay.files == ()


def test_a_fifo_is_refused_and_does_not_hang_the_loader(tmp_path):
    root = make(tmp_path, {"good.md": NOTE})
    os.mkfifo(root / "pipe.md")
    os.mkfifo(root / "pipe.txt")
    os.mkfifo(root / ".hidden-pipe")
    started = time.monotonic()
    with hard_timeout(15):
        overlay = load(root)
    assert time.monotonic() - started < 5.0
    assert counters(overlay) == (0, 0, 2)  # the hidden one is skipped
    assert [f.path for f in overlay.files] == ["good.md"]


def test_a_fifo_inside_a_subdirectory_is_refused(tmp_path):
    root = make(tmp_path, {"good.md": NOTE, "sub/x.md": NOTE})
    os.mkfifo(root / "sub" / "pipe.yaml")
    started = time.monotonic()
    with hard_timeout(15):
        overlay = load(root)
    assert time.monotonic() - started < 5.0
    assert counters(overlay) == (0, 0, 1) and len(overlay.files) == 2


def test_a_file_larger_than_the_bound_is_refused(tmp_path):
    big = "a" * 262145
    overlay = load(make(tmp_path, {"good.md": NOTE, "big.md": big}))
    check_one_entry(overlay)


def test_a_file_exactly_at_the_bound_is_read(tmp_path):
    overlay = one(tmp_path, "edge.md", "a" * 262144)
    assert counters(overlay) == (0, 0, 0) and len(overlay.files) == 1
    assert sum(len(r.text) for r in overlay.records) == 262144


def test_the_file_size_bound_can_be_lowered(tmp_path):
    root = make(tmp_path, {"good.md": NOTE, "big.md": "a" * 101})
    check_one_entry(load(root, limits=Limits(max_file_bytes=100)))


def test_a_directory_deeper_than_eight_levels_is_refused(tmp_path):
    deep8 = "/".join("abcdefgh")  # eight directories below the root
    deep9 = "/".join("abcdefghi")
    root = make(tmp_path, {"good.md": NOTE, f"{deep8}/ok.md": NOTE, f"{deep9}/too-deep.md": NOTE})
    overlay = load(root)
    assert counters(overlay) == (0, 0, 1)
    assert sorted(f.path for f in overlay.files) == sorted(["good.md", f"{deep8}/ok.md"])


def test_the_depth_bound_can_be_lowered(tmp_path):
    root = make(tmp_path, {"a/b/c.md": NOTE, "a/d.md": NOTE})
    overlay = load(root, limits=Limits(max_depth=1))
    assert counters(overlay) == (0, 0, 1) and [f.path for f in overlay.files] == ["a/d.md"]


@pytest.mark.parametrize(
    "name",
    ["bad name.md", "_leading.md", "-leading.md", "\u00e9.md", "a" * 98 + ".md", "tab\tname.md", "new\nline.md", "semi;colon.md", "a b.yaml"],
)
def test_a_file_name_outside_the_name_rule_is_refused(tmp_path, name):
    root = make(tmp_path, {"good.md": NOTE})
    write(root, name, NOTE)
    check_one_entry(load(root))


def test_a_file_name_of_100_characters_is_accepted_and_101_is_refused(tmp_path):
    root = make(tmp_path, {"a" * 97 + ".md": NOTE})
    assert counters(load(root)) == (0, 0, 0)
    write(root, "a" * 98 + ".md", NOTE)
    assert counters(load(root)) == (0, 0, 1)


def test_a_directory_name_with_a_space_is_refused_and_not_descended(tmp_path):
    root = make(tmp_path, {"good.md": NOTE, "bad dir/inner.md": NOTE, "ok-dir/inner.md": NOTE})
    overlay = load(root)
    assert counters(overlay) == (0, 0, 1)
    assert [f.path for f in overlay.files] == ["good.md", "ok-dir/inner.md"]


def test_a_non_ascii_or_leading_underscore_directory_is_refused(tmp_path):
    root = make(tmp_path, {"good.md": NOTE, "café/x.md": NOTE, "_priv/x.md": NOTE})
    assert counters(load(root)) == (0, 0, 2)


def test_a_file_on_another_device_is_refused(tmp_path, monkeypatch):
    root = make(tmp_path, {"good.md": NOTE, "foreign.md": NOTE})
    real = kb_fs.Root.list_dir

    def foreign(self, rel="", max_entries=None):
        return tuple(
            dataclasses.replace(e, st_dev=self.device + 1) if e.name == "foreign.md" else e for e in real(self, rel, max_entries)
        )

    monkeypatch.setattr(kb_fs.Root, "list_dir", foreign)
    check_one_entry(load(root))


def test_a_file_that_cannot_be_read_is_an_entry_refusal_not_a_rejection(tmp_path, monkeypatch):
    root = make(tmp_path, {"good.md": NOTE, "vanishing.md": NOTE})
    real = kb_fs.Root.read

    def read(self, rel, limit, **kw):
        if rel == "vanishing.md":
            raise kb_fs.KbFsError("unopenable")
        return real(self, rel, limit, **kw)

    monkeypatch.setattr(kb_fs.Root, "read", read)
    check_one_entry(load(root))


def test_a_file_replaced_by_a_link_after_listing_is_refused(tmp_path, monkeypatch):
    root = make(tmp_path, {"good.md": NOTE, "swap.md": NOTE, "elsewhere.md": NOTE})
    real = kb_fs.Root.list_dir

    def swap_after_listing(self, rel="", max_entries=None):
        listing = real(self, rel, max_entries)
        if rel == "":
            (root / "swap.md").unlink()
            (root / "swap.md").symlink_to(root / "elsewhere.md")
        return listing

    monkeypatch.setattr(kb_fs.Root, "list_dir", swap_after_listing)
    overlay = load(root)
    assert counters(overlay) == (0, 0, 1) and [f.path for f in overlay.files] == ["elsewhere.md", "good.md"]


# ---------------------------------------------------------------------------------------------
# skipped silently


def test_hidden_entries_are_skipped_and_not_counted(tmp_path):
    root = make(tmp_path, {"good.md": NOTE, ".hidden.md": NOTE, ".dir/inner.md": NOTE, "sub/.inner.md": NOTE, ".hidden bad name.md": NOTE})
    (root / ".link").symlink_to(root / "good.md")
    (root / ".dirlink").symlink_to(root / "sub", target_is_directory=True)
    os.mkfifo(root / ".pipe")
    overlay = load(root)
    assert counters(overlay) == (0, 0, 0) and [f.path for f in overlay.files] == ["good.md"]


def test_a_hidden_file_with_unreadable_content_is_never_opened(tmp_path):
    overlay = load(make(tmp_path, {"good.md": NOTE, ".broken.md": b"\xff\xfe\x00", ".d/x.yaml": "a: &x [*x]"}))
    assert counters(overlay) == (0, 0, 0)


@pytest.mark.parametrize("name", ["notes.txt", "data.json", "README", "image.png", "x.MD", "x.YAML", "x.Yml", "x.md.bak", "x.mdx", "x.md~", "md"])
def test_other_suffixes_are_skipped_and_not_counted(tmp_path, name):
    overlay = load(make(tmp_path, {"good.md": NOTE, name: b"\xff\xfe\x00 not read"}))
    assert counters(overlay) == (0, 0, 0) and [f.path for f in overlay.files] == ["good.md"]


def test_a_badly_named_file_with_another_suffix_is_skipped_not_refused(tmp_path):
    overlay = load(make(tmp_path, {"good.md": NOTE, "bad name.txt": "x", "café.json": "x"}))
    assert counters(overlay) == (0, 0, 0)


@pytest.mark.parametrize("name", ["a.md", "a.yaml", "a.yml"])
def test_the_three_suffixes_are_loaded(tmp_path, name):
    body = NOTE if name.endswith(".md") else "title: T\nbody: B\n"
    assert len(one(tmp_path, name, body).records) == 1


# ---------------------------------------------------------------------------------------------
# per-file refusals for content


def frag(*parts: str) -> str:
    return "".join(parts)


SECRET_CASES = {
    "yaml-token-key": ("a.yaml", frag("title: T\nbody: B\nto", "ken: ", MARKER, "\n")),
    "yaml-token-key-in-a-list-record": ("a.yaml", frag("- title: T\n  body: B\n- title: U\n  body: V\n  to", "ken: ", MARKER, "\n")),
    "yaml-record-body-assignment": ("a.yaml", frag("title: T\nbody: |-\n  line\n  pass", "word: ", MARKER, "\n")),
    "yaml-record-body-inline": ("a.yml", frag('title: T\nbody: "see pass', "word = ", MARKER, '"\n')),
    "front-matter-api-key": ("a.md", frag("---\ntitle: T\napi", "Key: ", MARKER, "\n---\ntext\n")),
    "tls-key-in-a-fence": ("a.md", frag("# T\n\n```yaml\ntls", ".key: ", MARKER, "\n```\n")),
    "prose-assignment": ("a.md", frag("The pass", "word is set with pass", "word = ", MARKER, " today.\n")),
    "prose-colon-assignment": ("a.md", frag("Use client_sec", "ret: ", MARKER, "\n")),
    "table-row": ("a.md", frag("| name | value |\n|---|---|\n| pass", "word | ", MARKER, " |\n")),
    "flag-with-space": ("a.md", frag("```sh\nrun --pass", "word ", MARKER, "\n```\n")),
    "flag-with-equals": ("a.md", frag("run --to", "ken=", MARKER, "\n")),
    "env-var-assignment": ("a.md", frag("export DB_PASS", "WORD=", MARKER, "\n")),
    "extra-sensitive-name": ("a.md", frag("the connection", "String: ", MARKER, "\n")),
    "signature": ("a.md", frag("sig", "nature: ", MARKER, "\n")),
    "sig-query": ("a.yaml", frag("title: T\nbody: B\nsi", "g: ", MARKER, "\n")),
    "bearer": ("a.md", frag("Authorization header with Bea", "rer ", "A" * 20, " ", MARKER, "\n")),
    "url-userinfo": ("a.md", frag("see https:", "//", "someone", ":", MARKER, "@example.org/path\n")),
    "jaas": ("a.md", frag("pass", "word=x ", MARKER, "\n")),
    "jwt": ("a.md", frag("ey", "J", "a" * 10, ".", "b" * 10, ".", "c" * 10, " ", MARKER, "\n")),
    "pem-private-key": ("a.md", frag("-----", "BEGIN RSA PRIV", "ATE KEY", "-----\n", MARKER, "\n")),
    "pem-public-header": ("a.md", frag("-----", "BEGIN PUB", "LIC KEY", "-----\n", MARKER, "\n")),
    "aws-akia": ("a.md", frag("AK", "IA", "A1B2C3D4E5F6G7H8 ", MARKER, "\n")),
    "aws-asia": ("a.md", frag("AS", "IA", "A1B2C3D4E5F6G7H8 ", MARKER, "\n")),
    "github-token": ("a.md", frag("gh", "p_", "a" * 20, " ", MARKER, "\n")),
    "github-pat": ("a.md", frag("github", "_pat_", "x ", MARKER, "\n")),
    "gitlab-pat": ("a.md", frag("gl", "pat-", "x ", MARKER, "\n")),
    "slack-token": ("a.md", frag("xo", "xb-", "1 ", MARKER, "\n")),
    "google-api-key": ("a.md", frag("AI", "za", "A" * 20, " ", MARKER, "\n")),
    "long-mixed-run": ("a.md", frag(("aB3" * 40)[:120], " ", MARKER, "\n")),
    "long-mixed-run-in-yaml": ("a.yaml", frag("title: T\nbody: ", ("aB3" * 40)[:120], " ", MARKER, "\n")),
    # rule 2 only: nothing in the text rules matches these, the parsed document does.
    "rule-2-sensitive-key-with-value-on-the-next-line": ("a.md", frag("---\ntitle: T\napi", "Key:\n  ", MARKER, "\n---\ntext\n")),
    "rule-2-sensitive-key-under-an-unknown-key": ("a.md", frag("---\ntitle: T\nextra:\n  client", "Secret:\n    ", MARKER, "\n---\ntext\n")),
    "rule-2-extra-sensitive-key-under-an-unknown-key": ("a.md", frag("---\ntitle: T\nextra:\n  key", "Data:\n    ", MARKER, "\n---\ntext\n")),
    "rule-2-sensitive-complex-key": ("a.md", frag("---\ntitle: T\n? api", "Key\n: ", MARKER, "\n---\ntext\n")),
    "rule-2-env-var-pair-in-front-matter": ("a.md", frag("---\ntitle: T\nenv:\n  - name: DB_PASS", "WORD\n    value: ", MARKER, "\n---\ntext\n")),
    "rule-2-env-var-pair-in-a-yaml-file": ("a.yaml", frag("title: T\nbody: B\n", "env:\n  - name: API_TO", "KEN\n    value: ", MARKER, "\n")),
    "rule-2-env-var-pair-with-an-extra-name": ("a.md", frag("---\ntitle: T\nenv:\n  - name: CLIENT_SEC", "RET\n    value: ", MARKER, "\n---\ntext\n")),
    "secret-manifest-in-front-matter": ("a.md", frag("---\ntitle: T\nitem:\n  kind: Sec", "ret\n  data:\n    x: ", MARKER, "\n---\ntext\n")),
    "userinfo-in-a-yaml-key": ("a.md", frag("---\ntitle: T\n? https:", "//", "u", ":", MARKER, "@example.org\n: x\n---\ntext\n")),
    # the parser produces a shape that the raw text does not show
    "escape-in-a-double-quoted-body": ("a.yaml", frag('title: T\nbody: "pass\\x77', "ord: ", MARKER, '"\n')),
    "escape-in-a-double-quoted-title": ("a.yaml", frag('title: "pass\\x77', "ord: ", MARKER, '"\nbody: B\n')),
    "escape-in-a-front-matter-title": ("a.md", frag('---\ntitle: "to\\x6b', "en: ", MARKER, '"\n---\ntext\n')),
    "escape-in-a-condition": ("a.yaml", frag('title: T\nbody: B\nconditions:\n  - "to\\x6b', "en: ", MARKER, '"\n')),
}


@pytest.mark.parametrize("case", sorted(SECRET_CASES))
def test_a_secret_bearing_file_is_refused_whole(tmp_path, case):
    rel, content = SECRET_CASES[case]
    assert MARKER in content
    root = make(tmp_path, {"good.md": NOTE, "sub/" + rel: content})
    overlay = load(root)
    assert counters(overlay) == (1, 0, 0), case
    assert [f.path for f in overlay.files] == ["good.md"]
    assert [r.id for r in overlay.records] == ["overlay:good.md#1"]
    assert overlay.digest == digest_of({"good.md": NOTE})
    for marker in MARKERS:
        assert marker not in repr(overlay) and marker.lower() not in repr(overlay).lower()
    assert "sub" not in repr(overlay)  # a refused file contributes no path


# The text form of the Kubernetes env pair (``name: <sensitive name>`` then ``value:``) is a text rule since the
# follow-up of slice 3, so these cases are seen by both rules.
ENV_PAIR_CASES = sorted(c for c in SECRET_CASES if "env-var-pair" in c)


@pytest.mark.parametrize("case", ENV_PAIR_CASES)
def test_the_env_var_pair_cases_are_caught_by_the_text_env_pair_rule(case):
    from ksre_verifier.kb_secrets import RULE_ENV_PAIR, secret_rule

    assert secret_rule(SECRET_CASES[case][1]) == RULE_ENV_PAIR


# A sensitive name with nothing after it and a value on a later line is a text rule (contract 12.5, rule 3).
NEXT_LINE_CASES = sorted(c for c in SECRET_CASES if c in {
    "rule-2-sensitive-key-with-value-on-the-next-line",
    "rule-2-sensitive-key-under-an-unknown-key",
    "rule-2-extra-sensitive-key-under-an-unknown-key",
})


@pytest.mark.parametrize("case", NEXT_LINE_CASES)
def test_the_next_line_value_cases_are_caught_by_the_text_assignment_rule(case):
    from ksre_verifier.kb_secrets import RULE_ASSIGNMENT, secret_rule

    assert secret_rule(SECRET_CASES[case][1]) == RULE_ASSIGNMENT


@pytest.mark.parametrize(
    "case",
    sorted(c for c in SECRET_CASES if c.startswith(("rule-2", "escape")) and c not in ENV_PAIR_CASES and c not in NEXT_LINE_CASES),
)
def test_the_rule_2_cases_are_invisible_to_the_text_rules(case):
    """These files are caught only because the parsed document (or the parsed strings) is scanned."""
    from ksre_verifier.kb_secrets import secret_rule

    assert secret_rule(SECRET_CASES[case][1]) is None


@pytest.mark.parametrize(
    "case", sorted(c for c in SECRET_CASES if not c.startswith(("rule-2", "escape")) and c not in ENV_PAIR_CASES)
)
def test_the_text_rule_cases_are_caught_by_the_text_rules(case):
    from ksre_verifier.kb_secrets import secret_rule

    assert secret_rule(SECRET_CASES[case][1]) is not None


@pytest.mark.parametrize("marker", MARKERS)
def test_every_marker_value_is_refused_in_the_same_shapes(tmp_path, marker):
    content = frag("pass", "word: ", marker, "\n")
    assert counters(one(tmp_path, "a.md", content)) == (1, 0, 0)


def test_a_bare_marker_is_not_a_secret_shape(tmp_path):
    # there is no rule keyed on the marker text: only shapes are refused
    overlay = one(tmp_path, "a.md", f"Notes about {MARKER}\n")
    assert counters(overlay) == (0, 0, 0) and MARKER in overlay.records[0].text


def test_a_secret_shaped_path_is_refused(tmp_path):
    name = frag("AK", "IA", "A1B2C3D4E5F6G7H8", ".md")
    root = make(tmp_path, {"good.md": NOTE, "dir/" + name: NOTE})
    overlay = load(root)
    assert counters(overlay) == (1, 0, 0) and [f.path for f in overlay.files] == ["good.md"]


def test_a_secret_in_a_refused_yaml_file_with_an_unknown_key_counts_as_secret_not_malformed(tmp_path):
    content = frag("title: T\nbody: B\nbogus: 1\nextra:\n  client", "Secret:\n    ", MARKER, "\n")
    assert counters(one(tmp_path, "a.yaml", content)) == (1, 0, 0)


def test_no_marker_appears_in_any_record_text_title_id_or_path(tmp_path):
    files = {f"f{i}.md": content for i, (_, content) in enumerate(SECRET_CASES.values()) if _ == "a.md"}
    files |= {"ok.md": "# Fine\n\nThis note is plain.\n"}
    overlay = load(make(tmp_path, files))
    blob = repr(overlay)
    assert all(m not in blob for m in MARKERS) and all(m.lower() not in blob.lower() for m in MARKERS)
    assert [f.path for f in overlay.files] == ["ok.md"] and overlay.refused.secret_shaped == len(files) - 1


def test_a_secret_scan_hit_is_not_an_exception(tmp_path):
    rel, content = SECRET_CASES["bearer"]
    overlay = one(tmp_path, rel, content)  # no OverlayRejected
    assert overlay.refused.secret_shaped == 1


@pytest.mark.parametrize(
    "content",
    [b"\xff\xfe\xfa", b"# T\n\xc3(\n", b"# T\n\x00\n", b"# T\x00", b"# T\n\x07bell\n", b"# T\n\x1b[0m\n", b"# T\n\x7f\n", b"# T\n\xc2\x85next\n", b"# T\x0c\n", b"\xed\xa0\x80"],
)
def test_bad_bytes_refuse_the_file_as_malformed(tmp_path, content):
    overlay = load(make(tmp_path, {"good.md": NOTE, "bad.md": content}))
    assert counters(overlay) == (0, 1, 0) and [f.path for f in overlay.files] == ["good.md"]


@pytest.mark.parametrize("content", ["# T\ttab is fine\n", "# T\n\ttabbed line\n", "# T\r\nCRLF is fine\r\n", "# T\rlone CR is fine\r"])
def test_tabs_and_line_ends_are_not_control_characters(tmp_path, content):
    assert counters(one(tmp_path, "a.md", content)) == (0, 0, 0)


MALFORMED_YAML = {
    "unknown-key": "title: T\nbody: B\nlayout: post\n",
    "unknown-key-in-a-list-record": "- title: T\n  body: B\n- title: U\n  body: V\n  tags: [a]\n",
    "missing-title": "body: B\n",
    "missing-body": "title: T\n",
    "empty-title": "title: ''\nbody: B\n",
    "blank-title": "title: '   '\nbody: B\n",
    "title-201-characters": f"title: {'t' * 201}\nbody: B\n",
    "title-not-a-string": "title: 5\nbody: B\n",
    "title-is-null": "title:\nbody: B\n",
    "multi-line-title": "title: |-\n  one\n  two\nbody: B\n",
    "body-not-a-string": "title: T\nbody: [a]\n",
    "empty-body": "title: T\nbody: ''\n",
    "blank-body": "title: T\nbody: '  '\n",
    "body-2001-characters": f"title: T\nbody: {'b' * 2001}\n",
    "kind-unknown": "title: T\nbody: B\nkind: guide\n",
    "kind-not-a-string": "title: T\nbody: B\nkind: [note]\n",
    "component-unknown": "title: T\nbody: B\ncomponent: zookeeper\n",
    "component-not-a-string": "title: T\nbody: B\ncomponent: 5\n",
    "numeric-version": "title: T\nbody: B\ncomponent: kafka\nversion: 4.3\n",
    "integer-version": "title: T\nbody: B\ncomponent: kafka\nversion: 4\n",
    "version-without-component": "title: T\nbody: B\nversion: '4.3.2'\n",
    "version-33-characters": f"title: T\nbody: B\ncomponent: kafka\nversion: '{'1' * 33}'\n",
    "version-with-a-space": "title: T\nbody: B\ncomponent: kafka\nversion: '4 3'\n",
    "version-leading-dot": "title: T\nbody: B\ncomponent: kafka\nversion: '.1'\n",
    "version-with-a-newline": "title: T\nbody: B\ncomponent: kafka\nversion: \"4.3\\n\"\n",
    "conditions-not-a-list": "title: T\nbody: B\nconditions: text\n",
    "conditions-17-items": "title: T\nbody: B\nconditions:\n" + "".join(f"  - c{i}\n" for i in range(17)),
    "condition-601-characters": f"title: T\nbody: B\nconditions:\n  - {'c' * 601}\n",
    "condition-empty": "title: T\nbody: B\nconditions:\n  - ''\n",
    "condition-not-a-string": "title: T\nbody: B\nconditions:\n  - 5\n",
    "condition-multi-line": "title: T\nbody: B\nconditions:\n  - |-\n    a\n    b\n",
    "unknown-collector": "title: T\nbody: B\nrequired_collectors:\n  - ksre:collector/no-such-collector\n",
    "collector-17-items": "title: T\nbody: B\nrequired_collectors:\n" + "".join(f"  - {ISR}\n" for _ in range(17)),
    "collectors-not-a-list": f"title: T\nbody: B\nrequired_collectors: {ISR}\n",
    "unknown-symptom": "title: T\nbody: B\nsymptoms:\n  - ksre:symptom/no-such-symptom\n",
    "symptom-is-a-collector": f"title: T\nbody: B\nsymptoms:\n  - {ISR}\n",
    "symptoms-17-items": "title: T\nbody: B\nsymptoms:\n" + "".join(f"  - {URP}\n" for _ in range(17)),
    "alias": "title: T\nbody: &b text\nconditions:\n  - *b\n",
    "anchor-without-alias": "title: &t T\nbody: B\n",
    "merge-key": "title: T\nbody: B\n<<: {kind: note}\n",
    "alias-bomb": "- &a [x, x, x]\n- &b [*a, *a, *a]\n- &c [*b, *b, *b]\n",
    "duplicate-key": "title: T\ntitle: U\nbody: B\n",
    "non-string-key": "1: x\ntitle: T\nbody: B\n",
    "two-documents": "title: T\nbody: B\n---\ntitle: U\nbody: V\n",
    "empty-file": "",
    "comment-only": "# nothing here\n",
    "scalar-top-level": "just text\n",
    "empty-list": "[]\n",
    "list-of-scalars": "- a\n- b\n",
    "list-with-a-scalar": "- title: T\n  body: B\n- x\n",
    "list-of-201-records": "".join(f"- title: t{i}\n  body: b\n" for i in range(201)),
    "invalid-yaml": "title: [unclosed\n",
    "python-tag": "title: !!python/object/apply:os.getcwd []\nbody: B\n",
    "binary-tag": "title: T\nbody: !!binary aGk=\n",
    "set-tag": "title: T\nbody: B\nconditions: !!set {a}\n",
    "nan": "title: T\nbody: B\nkind: .nan\n",
    "too-deep": "title: T\nbody: B\nconditions: " + "[" * 40 + "]" * 40 + "\n",
}


@pytest.mark.parametrize("case", sorted(MALFORMED_YAML))
@pytest.mark.parametrize("suffix", ["yaml", "yml"])
def test_a_malformed_yaml_file_is_refused_as_malformed(tmp_path, case, suffix):
    overlay = load(make(tmp_path, {"good.md": NOTE, f"bad.{suffix}": MALFORMED_YAML[case]}))
    assert counters(overlay) == (0, 1, 0), case
    assert [f.path for f in overlay.files] == ["good.md"] and len(overlay.records) == 1


def test_a_list_of_200_records_is_accepted_and_numbered(tmp_path):
    text = "".join(f"- title: t{i}\n  body: b{i}\n" for i in range(200))
    records = records_of(tmp_path, text, "many.yaml")
    assert len(records) == 200 and records[0].id == "overlay:many.yaml#1" and records[199].id == "overlay:many.yaml#200"
    assert records[199].title == "t199" and records[199].text == "b199"


def test_a_list_with_one_bad_record_refuses_the_whole_file(tmp_path):
    text = "- title: T\n  body: B\n- title: U\n  body: V\n  tags: [a]\n"
    overlay = one(tmp_path, "a.yaml", text)
    assert overlay.records == () and counters(overlay) == (0, 1, 0)


def test_the_boundary_values_of_every_yaml_key_are_accepted(tmp_path):
    text = (
        f"title: {'t' * 200}\nbody: {'b' * 2000}\nkind: fact\ncomponent: argocd\nversion: '{'v' * 32}'\n"
        f"conditions:\n" + "".join(f"  - {'c' * 600}\n" for _ in range(16))
        + "required_collectors:\n" + "".join(f"  - {ISR}\n" for _ in range(16))
        + "symptoms:\n" + "".join(f"  - {URP}\n" for _ in range(16))
    )
    overlay = one(tmp_path, "a.yaml", text)
    assert counters(overlay) == (0, 0, 0)
    record = overlay.records[0]
    assert (len(record.title), len(record.text), len(record.version), len(record.conditions)) == (200, 2000, 32, 16)
    assert (record.component, record.kind) == ("argocd", "fact")


def test_every_component_and_kind_is_accepted(tmp_path):
    for component in ("kafka", "strimzi", "argocd", "kubernetes"):
        for kind in ("runbook", "note", "postmortem", "topology", "fact"):
            text = f"title: T\nbody: B\nkind: {kind}\ncomponent: {component}\nversion: '1.0'\n"
            record = one(tmp_path / f"{component}-{kind}", "a.yaml", text).records[0]
            assert (record.component, record.kind, record.version) == (component, kind, "1.0")


def test_a_yaml_record_without_kind_is_a_note(tmp_path):
    record = records_of(tmp_path, "title: T\nbody: B\n", "a.yaml")[0]
    assert (record.kind, record.component, record.version, record.conditions, record.required_collectors, record.symptoms) == ("note", None, None, (), (), ())
    assert record.source.lines is None and record.source.upstream == () and record.source.path == "a.yaml"


def test_a_yaml_body_keeps_its_line_breaks(tmp_path):
    record = records_of(tmp_path, "title: T\nbody: |-\n  first\n\n  second\n", "a.yaml")[0]
    assert record.text == "first\n\nsecond"


def test_a_yaml_date_stays_text_and_a_quoted_version_is_a_string(tmp_path):
    record = records_of(tmp_path, "title: 2026-01-02\nbody: B\ncomponent: kafka\nversion: '4.3.2'\n", "a.yaml")[0]
    assert record.title == "2026-01-02" and record.version == "4.3.2"


def test_an_unquoted_dotted_version_with_two_dots_is_a_string(tmp_path):
    assert records_of(tmp_path, "title: T\nbody: B\ncomponent: kafka\nversion: 4.3.2\n", "a.yaml")[0].version == "4.3.2"


MALFORMED_FRONT = {
    "unknown-kind": "---\nkind: guide\n---\ntext\n",
    "numeric-version": "---\ncomponent: kafka\nversion: 4.3\n---\ntext\n",
    "version-without-component": "---\nversion: '4.3.2'\n---\ntext\n",
    "empty-title": "---\ntitle: ''\n---\ntext\n",
    "title-201": f"---\ntitle: {'t' * 201}\n---\ntext\n",
    "multi-line-title": "---\ntitle: |-\n  a\n  b\n---\ntext\n",
    "unknown-collector": "---\nrequired_collectors: [ksre:collector/nope]\n---\ntext\n",
    "unknown-symptom": "---\nsymptoms: [ksre:symptom/nope]\n---\ntext\n",
    "conditions-not-a-list": "---\nconditions: x\n---\ntext\n",
    "front-matter-is-a-list": "---\n- a\n- b\n---\ntext\n",
    "front-matter-is-a-scalar": "---\njust text\n---\ntext\n",
    "front-matter-is-empty": "---\n---\ntext\n",
    "front-matter-is-only-a-comment": "---\n# x\n---\ntext\n",
    "front-matter-invalid-yaml": "---\ntitle: [unclosed\n---\ntext\n",
    "front-matter-duplicate-key": "---\ntitle: a\ntitle: b\n---\ntext\n",
    "front-matter-alias": "---\ntitle: &t T\nextra: *t\n---\ntext\n",
    "front-matter-anchor-in-an-unknown-key": "---\nextra: &e x\n---\ntext\n",
    "front-matter-merge-key": "---\n<<: {title: T}\n---\ntext\n",
    "front-matter-never-closed": "---\ntitle: T\n\n# Heading\n\ntext\n",
    "front-matter-python-tag": "---\ntitle: !!python/object/apply:os.getcwd []\n---\ntext\n",
}


@pytest.mark.parametrize("case", sorted(MALFORMED_FRONT))
def test_malformed_front_matter_refuses_the_file(tmp_path, case):
    overlay = load(make(tmp_path, {"good.md": NOTE, "bad.md": MALFORMED_FRONT[case]}))
    assert counters(overlay) == (0, 1, 0), case
    assert [f.path for f in overlay.files] == ["good.md"]


def test_unknown_front_matter_keys_are_ignored(tmp_path):
    text = "---\nlayout: post\ntags: [a, b]\ndate: 2026-01-02\nauthor: someone\nnested:\n  deep: [1, 2.5, null, true]\ntitle: T\n---\nBody text.\n"
    overlay = one(tmp_path, "a.md", text)
    assert counters(overlay) == (0, 0, 0)
    assert [(r.title, r.text, r.source.lines, r.kind) for r in overlay.records] == [("T", "Body text.", (10, 10), "note")]


def test_a_dash_line_that_is_not_the_first_line_is_text(tmp_path):
    records = records_of(tmp_path, "# T\n\n---\n\nmore\n")
    assert len(records) == 1 and records[0].text == "# T\n\n---\n\nmore"


def test_front_matter_marker_must_be_exactly_three_dashes(tmp_path):
    for index, first in enumerate(("----", "--- ", " ---", "---x")):
        overlay = one(tmp_path / str(index), "a.md", f"{first}\ntitle: T\n---\ntext\n")
        assert counters(overlay) == (0, 0, 0) and len(overlay.records) == 1 and overlay.records[0].text.startswith(first.rstrip())


def test_front_matter_closing_line_must_be_exactly_three_dashes(tmp_path):
    overlay = one(tmp_path, "a.md", "---\ntitle: T\n--- \ntext\n---\nmore\n")
    # ``--- `` is not the closer, so the front matter runs to the later ``---``: the content between is not a mapping with a text line
    assert counters(overlay) == (0, 1, 0)


def test_a_front_matter_only_file_is_loaded_with_no_record(tmp_path):
    overlay = one(tmp_path, "a.md", "---\ntitle: T\n---\n")
    assert counters(overlay) == (0, 0, 0) and len(overlay.files) == 1 and overlay.records == ()


def test_an_empty_markdown_file_is_loaded_with_no_record(tmp_path):
    overlay = one(tmp_path, "a.md", "")
    assert counters(overlay) == (0, 0, 0) and len(overlay.files) == 1 and overlay.records == ()
    assert overlay.digest == digest_of({"a.md": ""})


def test_a_refused_file_contributes_nothing(tmp_path):
    files = {"a.md": NOTE, "b.md": "---\nkind: bogus\n---\ntext\n", "c.yaml": "title: T\nbody: B\nx: 1\n", "d.md": frag("pass", "word = x\n")}
    overlay = load(make(tmp_path, files))
    assert counters(overlay) == (1, 2, 0)
    assert [f.path for f in overlay.files] == ["a.md"] and [r.id for r in overlay.records] == ["overlay:a.md#1"]
    assert overlay.digest == digest_of({"a.md": NOTE})
    blob = repr(overlay)
    assert "b.md" not in blob and "c.yaml" not in blob and "d.md" not in blob


def test_a_record_that_is_not_servable_makes_its_file_malformed(tmp_path):
    long_dirs = "/".join(["d" * 99] * 3)  # the record id would be longer than 300 characters
    overlay = load(make(tmp_path, {"good.md": NOTE, f"{long_dirs}/note.md": NOTE}))
    assert counters(overlay) == (0, 1, 0) and [f.path for f in overlay.files] == ["good.md"]


def test_a_markdown_record_that_fails_the_record_schema_is_malformed(tmp_path, monkeypatch):
    monkeypatch.setattr(kb_overlay, "is_servable", lambda record: False)
    overlay = load(make(tmp_path, {"a.md": NOTE, "b.yaml": "title: T\nbody: B\n"}))
    assert counters(overlay) == (0, 2, 0) and overlay.records == ()


# ---------------------------------------------------------------------------------------------
# Markdown: line ends, fences, headings, sections, parts


def test_crlf_and_lone_cr_input_give_the_same_records_as_lf(tmp_path):
    text = "---\ntitle: T\nconditions:\n  - c1\n---\n# One\n\nfirst\nsecond\n\n```\n# not a heading\n```\n\n## Two\n\nthird\n"
    lf = records_of(tmp_path / "lf", text)
    crlf = records_of(tmp_path / "crlf", text.replace("\n", "\r\n"))
    cr = records_of(tmp_path / "cr", text.replace("\n", "\r"))
    pieces = text.split("\n")
    mixed_text = "".join(piece + ("\r\n", "\r", "\n")[i % 3] for i, piece in enumerate(pieces[:-1])) + pieces[-1]
    mixed = records_of(tmp_path / "mixed", mixed_text)
    assert lf == crlf == cr == mixed and len(lf) == 2
    assert lf[0].source.lines == (6, 13)
    for record in lf:
        assert "\r" not in record.text


def test_crlf_changes_the_digest_but_not_the_records(tmp_path):
    a = one(tmp_path / "a", "n.md", NOTE)
    b = one(tmp_path / "b", "n.md", NOTE.replace("\n", "\r\n"))
    assert a.records == b.records and a.digest != b.digest


def test_a_heading_inside_a_closed_fence_is_not_a_heading(tmp_path):
    text = "# Title\n\nintro\n\n```sh\n# a comment\n## still code\n```\n\n## Next\n\nafter\n"
    records = records_of(tmp_path, text)
    assert [(r.title, r.source.lines) for r in records] == [("Title", (1, 8)), ("Title / Next", (10, 12))]
    assert "# a comment\n## still code" in records[0].text


def test_an_unclosed_fence_runs_to_the_end_of_the_file(tmp_path):
    text = "# Title\n\n```sh\n# comment\n\n## Not a heading\n\ntext\n"
    records = records_of(tmp_path, text)
    assert len(records) == 1 and records[0].source.lines == (1, 8)
    assert records[0].text == text.strip("\n")


def test_blank_lines_inside_a_fence_do_not_split_paragraphs(tmp_path):
    text = "```\na\n\n\n\nb\n```\n"
    records = records_of(tmp_path, text)
    assert len(records) == 1 and records[0].text == "```\na\n\n\n\nb\n```" and records[0].source.lines == (1, 7)


def test_a_tilde_fence_hides_headings_and_a_backtick_line_does_not_close_it(tmp_path):
    text = "~~~\n# hidden\n```\n# still hidden\n~~~\n# Shown\n"
    records = records_of(tmp_path, text)
    assert [(r.title, r.source.lines) for r in records] == [("Shown", (1, 5)), ("Shown", (6, 6))]


def test_a_longer_closing_fence_closes_and_a_shorter_one_does_not(tmp_path):
    longer = records_of(tmp_path / "a", "```\n# code\n`````\n# Heading\n")
    assert [(r.title, r.source.lines) for r in longer] == [("Heading", (1, 3)), ("Heading", (4, 4))]
    shorter = records_of(tmp_path / "b", "````\n# code\n```\n# still code\n")
    assert len(shorter) == 1 and shorter[0].source.lines == (1, 4)
    exact = records_of(tmp_path / "c", "```\n# code\n```\n# Heading\n")
    assert [r.source.lines for r in exact] == [(1, 3), (4, 4)]


def test_a_closing_fence_with_text_after_it_does_not_close(tmp_path):
    records = records_of(tmp_path, "```\n# code\n``` not a closer\n# still code\n```\n# Heading\n")
    assert [r.source.lines for r in records] == [(1, 5), (6, 6)]


def test_a_closing_fence_may_have_trailing_blanks_and_up_to_three_spaces_of_indent(tmp_path):
    records = records_of(tmp_path, "```\n# code\n   ```  \t\n# Heading\n")
    assert [r.source.lines for r in records] == [(1, 3), (4, 4)]
    four = records_of(tmp_path / "b", "```\n# code\n    ```\n# still code\n")
    assert len(four) == 1


def test_a_fence_may_open_with_up_to_three_spaces_and_not_with_four(tmp_path):
    opened = records_of(tmp_path / "a", "   ```\n# code\n```\n# Heading\n")
    assert [r.source.lines for r in opened] == [(1, 3), (4, 4)]
    indented = records_of(tmp_path / "b", "    ```\n# Heading\ntext\n")
    assert [r.source.lines for r in indented] == [(1, 1), (2, 3)]  # indented code is ordinary text, so the heading counts


def test_two_backticks_do_not_open_a_fence(tmp_path):
    records = records_of(tmp_path, "``\n# Heading\n``\n")
    assert [r.source.lines for r in records] == [(1, 1), (2, 3)]


def test_a_mixed_fence_character_does_not_close(tmp_path):
    records = records_of(tmp_path, "```\n# code\n~~~\n# code\n")
    assert len(records) == 1


@pytest.mark.parametrize(
    ("line", "heading"),
    [
        ("# One", "One"), ("## Two", "Two"), ("### Three", "Three"), (" # one space", "one space"), ("   ### three spaces", "three spaces"),
        ("# Closing ##", "Closing"), ("## Closing #####  ", "Closing"), ("# Tabbed\t", "Tabbed"), ("#\tTab separator", "Tab separator"),
        ("#", ""), ("##", ""), ("###", ""), ("# #", ""), ("# ", ""), ("###   ###", ""), ("# C#", "C"), ("# a # b", "a # b"),
        ("#   padded   ", "padded"), ("####", ""), ("#####   ", ""),
    ],
)
def test_headings_of_level_one_to_three_split(tmp_path, line, heading):
    records = records_of(tmp_path, f"# Base\n\ntext\n\n{line}\n\nafter\n")
    assert len(records) == 2, line
    assert records[1].source.lines == (5, 7) and records[1].text.split("\n")[0] == line
    assert records[1].title == (f"Base / {heading}" if heading else "Base")


@pytest.mark.parametrize(
    "line",
    ["#### Four", "##### Five", "###### Six", "    # four spaces", "\t# tab indent", "#nospace", "##nospace", "\\# escaped", "- # list", "Title\n=====", "Title\n-----", "#!shebang", " ####x", "a # b"],
)
def test_other_lines_do_not_split(tmp_path, line):
    records = records_of(tmp_path, f"before\n\n{line}\n\nafter\n")
    assert len(records) == 1, line


def test_a_deeper_heading_stays_in_its_section(tmp_path):
    records = records_of(tmp_path, "# One\n\ntext\n\n#### Four\n\nmore\n")
    assert len(records) == 1 and records[0].source.lines == (1, 7)


def test_the_heading_matcher_equals_the_contract_expression():
    import itertools

    contract = re.compile(r"^ {0,3}(#{1,3})(?:[ \t]+(.*?))?[ \t]*#*[ \t]*$")
    checked = 0
    for length in range(0, 9):
        for chars in itertools.product("# \ta", repeat=length):
            line = "".join(chars)
            match = contract.match(line)
            expected = None if match is None else (len(match.group(1)), (match.group(2) or "").strip())
            assert kb_overlay._heading(line) == expected, repr(line)
            checked += 1
    assert checked > 80000
    for line in ["   # x", "    # x", "  ## a b ## ", "# nbsp", "#  x ", "# x#y#", "####### seven", "# é"]:
        match = contract.match(line)
        expected = None if match is None else (len(match.group(1)), (match.group(2) or "").strip())
        assert kb_overlay._heading(line) == expected, repr(line)


def test_text_before_the_first_heading_is_a_section_of_its_own(tmp_path):
    records = records_of(tmp_path, "intro line\n\n# One\n\ntext\n", "my-file.md")
    assert [(r.title, r.source.lines) for r in records] == [("One", (1, 1)), ("One", (3, 5))]


def test_a_blank_preface_is_not_a_section(tmp_path):
    records = records_of(tmp_path, "\n\n  \n# One\n\ntext\n")
    assert [(r.title, r.source.lines) for r in records] == [("One", (4, 6))]


def test_a_heading_with_no_body_is_a_record_of_its_own(tmp_path):
    records = records_of(tmp_path, "# One\n## Two\n### Three\n")
    assert [(r.title, r.text, r.source.lines) for r in records] == [
        ("One", "# One", (1, 1)), ("One / Two", "## Two", (2, 2)), ("One / Three", "### Three", (3, 3)),
    ]


def test_a_blank_only_file_has_no_record(tmp_path):
    overlay = one(tmp_path, "a.md", "\n  \n\t\n")
    assert overlay.records == () and len(overlay.files) == 1


def test_leading_and_trailing_blank_lines_are_removed_from_a_record(tmp_path):
    records = records_of(tmp_path, "\n\nintro\n\n\n\n# One\n\n\ntext\n\n\n")
    assert [(r.text, r.source.lines) for r in records] == [("intro", (3, 3)), ("# One\n\n\ntext", (7, 10))]


def test_indentation_inside_a_record_is_kept(tmp_path):
    records = records_of(tmp_path, "  indented first\n    deeper\n")
    assert records[0].text == "  indented first\n    deeper"


# ---- parts


def paragraph(n: int, char: str = "a") -> str:
    return char * n


def test_short_paragraphs_are_packed_into_one_part(tmp_path):
    records = records_of(tmp_path, "one\n\ntwo\n\nthree\n")
    assert len(records) == 1 and records[0].text == "one\n\ntwo\n\nthree" and records[0].source.lines == (1, 5)


def test_a_part_is_exactly_2000_characters_at_most(tmp_path):
    fits = f"{paragraph(999)}\n\n{paragraph(999, 'b')}\n"  # 999 + 2 separators + 999 = 2000
    records = records_of(tmp_path / "fits", fits)
    assert len(records) == 1 and len(records[0].text) == 2000
    over = f"{paragraph(999)}\n\n{paragraph(1000, 'b')}\n"  # 2001
    records = records_of(tmp_path / "over", over)
    assert [len(r.text) for r in records] == [999, 1000] and [r.source.lines for r in records] == [(1, 1), (3, 3)]


def test_blank_lines_between_paragraphs_count_toward_the_bound(tmp_path):
    text = f"{paragraph(998)}\n\n\n{paragraph(998, 'b')}\n"  # 998 + 3 + 998 = 1999: fits
    assert len(records_of(tmp_path / "a", text)) == 1
    text = f"{paragraph(999)}\n\n\n{paragraph(999, 'b')}\n"  # 999 + 3 + 999 = 2001: does not
    assert len(records_of(tmp_path / "b", text)) == 2


def test_packing_is_greedy_in_order(tmp_path):
    text = "\n\n".join([paragraph(900, "a"), paragraph(900, "b"), paragraph(900, "c"), paragraph(100, "d")]) + "\n"
    records = records_of(tmp_path, text)
    assert [r.source.lines for r in records] == [(1, 3), (5, 7)]
    assert [len(r.text) for r in records] == [1802, 1002]


def test_a_part_never_exceeds_2000_characters(tmp_path):
    import random

    rng = random.Random(7)
    paragraphs = [paragraph(rng.randint(1, 700), "x") + "\n" * rng.randint(0, 2) for _ in range(120)]
    records = records_of(tmp_path, "\n\n".join(paragraphs) + "\n")
    assert records and all(1 <= len(r.text) <= 2000 for r in records)
    assert "".join(r.text.replace("\n", "") for r in records) == "".join(p.replace("\n", "") for p in paragraphs)


def test_a_long_paragraph_is_cut_at_line_ends(tmp_path):
    lines = [f"{i:02d}" + "x" * 98 for i in range(30)]  # 100 characters each
    records = records_of(tmp_path, "\n".join(lines) + "\n")
    # 19 lines: 19 * 100 + 18 = 1918; a 20th line would give 2019
    assert [r.source.lines for r in records] == [(1, 19), (20, 30)]
    assert [len(r.text) for r in records] == [1918, 1110]
    assert records[0].text == "\n".join(lines[:19]) and records[1].text == "\n".join(lines[19:])


def test_the_pieces_of_a_cut_paragraph_are_closed(tmp_path):
    lines = ["y" * 100 for _ in range(30)]
    text = "\n".join(lines) + "\n\nnext paragraph\n"
    records = records_of(tmp_path, text)
    assert [r.source.lines for r in records] == [(1, 19), (20, 30), (32, 32)]


def test_a_paragraph_that_does_not_fit_starts_a_new_part_before_a_long_one(tmp_path):
    text = "short\n\n" + "\n".join("z" * 100 for _ in range(30)) + "\n"
    records = records_of(tmp_path, text)
    assert [r.source.lines for r in records] == [(1, 1), (3, 21), (22, 32)]


def test_a_single_over_long_line_is_cut_at_2000_characters(tmp_path):
    line = "".join(chr(97 + (i // 7) % 26) for i in range(4500))
    records = records_of(tmp_path, f"before\n\n{line}\n\nafter\n")
    assert [(len(r.text), r.source.lines) for r in records] == [(6, (1, 1)), (2000, (3, 3)), (2000, (3, 3)), (500, (3, 3)), (5, (5, 5))]
    assert "".join(r.text for r in records[1:4]) == line
    assert all(is_servable(r) for r in records)


def test_an_over_long_line_inside_a_paragraph_flushes_what_came_before(tmp_path):
    long_line = "w" * 2500
    records = records_of(tmp_path, f"first\nsecond\n{long_line}\nlast\n")
    assert [(r.text if len(r.text) < 20 else len(r.text), r.source.lines) for r in records] == [
        ("first\nsecond", (1, 2)), (2000, (3, 3)), (500, (3, 3)), ("last", (4, 4)),
    ]


def test_a_line_of_exactly_2000_characters_is_one_part(tmp_path):
    records = records_of(tmp_path, "q" * 2000 + "\n")
    assert [len(r.text) for r in records] == [2000]
    records = records_of(tmp_path / "b", "q" * 2001 + "\n")
    assert [len(r.text) for r in records] == [2000, 1]


def test_a_whitespace_only_chunk_of_a_long_line_makes_no_record(tmp_path):
    records = records_of(tmp_path, " " * 2000 + "tail\n")
    assert [(r.text, r.source.lines) for r in records] == [("tail", (1, 1))]


def test_pieces_of_a_long_fenced_paragraph_drop_blank_edges(tmp_path):
    body = "\n".join(["c" * 100] * 19) + "\n\n\n" + "\n".join(["d" * 100] * 3)
    records = records_of(tmp_path, f"```\n{body}\n```\n")
    assert all(r.text == r.text.strip("\n") for r in records)
    assert [r.source.lines for r in records] == [(1, 20), (23, 26)]


def test_line_ranges_count_front_matter_lines(tmp_path):
    with_front = records_of(tmp_path / "a", "---\ntitle: T\nkind: note\n---\n# One\n\ntext\n\n## Two\n\nmore\n")
    without = records_of(tmp_path / "b", "# One\n\ntext\n\n## Two\n\nmore\n")
    assert [r.source.lines for r in with_front] == [(5, 7), (9, 11)]
    assert [r.source.lines for r in without] == [(1, 3), (5, 7)]


def test_line_ranges_are_one_based_and_inclusive(tmp_path):
    record = records_of(tmp_path, "a\n")[0]
    assert record.source.lines == (1, 1)
    record = records_of(tmp_path / "b", "\n\na\nb\n\n")[0]
    assert record.source.lines == (3, 4)


# ---- titles and ids


def test_the_metadata_title_comes_first(tmp_path):
    records = records_of(tmp_path, "---\ntitle: Meta\n---\n# Heading\n\ntext\n\n## Other\n\nx\n", "file-name.md")
    assert [r.title for r in records] == ["Meta / Heading", "Meta / Other"]


def test_the_first_heading_is_the_title_without_metadata(tmp_path):
    records = records_of(tmp_path, "intro\n\n# Heading\n\ntext\n\n## Other\n\nx\n", "file-name.md")
    assert [r.title for r in records] == ["Heading", "Heading", "Heading / Other"]


def test_the_file_name_is_the_last_fallback(tmp_path):
    assert records_of(tmp_path / "a", "plain text\n", "dir/file-name.v2.md")[0].title == "file-name.v2"


def test_an_empty_first_heading_falls_back_to_the_file_name(tmp_path):
    records = records_of(tmp_path, "#\n\ntext\n\n## Real\n\nx\n", "fallback.md")
    assert [r.title for r in records] == ["fallback", "fallback / Real"]


def test_the_section_suffix_is_left_out_when_it_equals_the_first_part(tmp_path):
    records = records_of(tmp_path, "---\ntitle: Same\n---\n# Same\n\ntext\n\n# Different\n\nx\n")
    assert [r.title for r in records] == ["Same", "Same / Different"]


def test_every_part_of_a_section_carries_the_section_suffix(tmp_path):
    long_section = "## Wide\n\n" + "\n\n".join("p" * 1500 for _ in range(3)) + "\n"
    records = records_of(tmp_path, "# Top\n\nx\n\n" + long_section)
    assert [r.title for r in records] == ["Top", "Top / Wide", "Top / Wide", "Top / Wide"]


def test_a_title_is_cut_at_300_characters(tmp_path):
    heading = "h" * 250
    records = records_of(tmp_path, f"---\ntitle: {'m' * 100}\n---\n# {heading}\n\ntext\n")
    assert len(records[0].title) == 300 and records[0].title.startswith("m" * 100 + " / hhh")
    only_heading = records_of(tmp_path / "b", f"# {'k' * 500}\n\ntext\n")
    assert len(only_heading[0].title) == 300 and is_servable(only_heading[0])


def test_a_yaml_title_is_kept_whole_up_to_200_characters(tmp_path):
    assert records_of(tmp_path, f"title: {'t' * 200}\nbody: B\n", "a.yaml")[0].title == "t" * 200


def test_record_ids_count_from_one_in_file_order(tmp_path):
    root = make(tmp_path, {"a.md": "# A\n\nx\n\n# B\n\ny\n", "dir/b.md": "# C\n\nz\n", "dir/c.yaml": "- title: T\n  body: B\n- title: U\n  body: V\n"})
    ids = [r.id for r in load(root).records]
    assert ids == ["overlay:a.md#1", "overlay:a.md#2", "overlay:dir/b.md#1", "overlay:dir/c.yaml#1", "overlay:dir/c.yaml#2"]


def test_record_ids_are_unique(tmp_path):
    ids = [r.id for r in load(FIXTURE).records]
    assert len(ids) == len(set(ids))


def test_a_record_cites_its_relative_path_and_nothing_else(tmp_path):
    root = make(tmp_path, {"x/y/z.md": NOTE})
    record = load(root).records[0]
    assert record.source.path == "x/y/z.md" and record.source.upstream == () and str(tmp_path) not in repr(record)


def test_the_metadata_of_a_markdown_file_applies_to_each_of_its_records(tmp_path):
    text = f"---\nkind: postmortem\ncomponent: strimzi\nversion: '1.3.1'\nconditions: [c1, c2]\nrequired_collectors: [{ISR}]\nsymptoms: [{URP}]\n---\n# A\n\nx\n\n# B\n\ny\n"
    records = records_of(tmp_path, text)
    assert len(records) == 2
    for record in records:
        assert (record.kind, record.component, record.version) == ("postmortem", "strimzi", "1.3.1")
        assert record.conditions == ("c1", "c2") and record.required_collectors == (ISR,) and record.symptoms == (URP,)
        assert record.provenance == "org-overlay" and not record.text_truncated


# ---------------------------------------------------------------------------------------------
# the digest


def test_the_digest_is_over_the_sha256_of_each_file_and_its_path(tmp_path):
    files = {"b.md": "# B\n", "a/x.yaml": "title: T\nbody: B\n", "a.md": "# A\n"}
    overlay = load(make(tmp_path, files))
    assert overlay.digest == digest_of(files)
    assert [f.path for f in overlay.files] == ["a.md", "a/x.yaml", "b.md"]  # path order: "a.md" < "a/x.yaml" (".": 46, "/": 47)
    assert all(f.sha256 == hashlib.sha256(files[f.path].encode()).hexdigest() and f.size == len(files[f.path].encode()) for f in overlay.files)


def test_the_digest_does_not_depend_on_the_order_of_creation(tmp_path):
    names = [f"f{i}.md" for i in range(8)]
    one_way = load(make(tmp_path, {n: f"# {n}\n" for n in names}, "forward"))
    other_way = load(make(tmp_path, {n: f"# {n}\n" for n in reversed(names)}, "backward"))
    assert one_way == other_way


def test_the_digest_changes_with_one_byte_or_one_path(tmp_path):
    base = load(make(tmp_path, {"a.md": "# A\n"}, "base"))
    assert load(make(tmp_path, {"a.md": "# A \n"}, "bytes")).digest != base.digest
    assert load(make(tmp_path, {"b.md": "# A\n"}, "path")).digest != base.digest


def test_the_digest_leaves_out_refused_skipped_and_hidden_files(tmp_path):
    root = make(tmp_path, {"a.md": NOTE, "bad.md": "---\nkind: x\n---\n", ".h.md": NOTE, "n.txt": "x", "big.md": "a" * 300000})
    assert load(root).digest == digest_of({"a.md": NOTE})


def test_a_file_that_loads_with_no_record_is_in_the_digest(tmp_path):
    assert one(tmp_path, "empty.md", "").digest == digest_of({"empty.md": ""})


# ---------------------------------------------------------------------------------------------
# no regular expression is slow on hostile input


ADVERSARIAL = {
    "hashes-one-line": lambda: "#" * 200_000,
    "hashes-and-spaces": lambda: ("#" + " ") * 100_000,
    "hash-space-hashes-tail": lambda: "# " + "#" * 100_000 + "x",
    "heading-with-many-blanks": lambda: "# " + " " * 100_000 + "x",
    "backticks-one-line": lambda: "`" * 200_000,
    "backtick-lines": lambda: "\n".join(["`" * 70] * 2800),
    "tildes": lambda: "~" * 200_000,
    "pipes-one-line": lambda: "|" * 200_000,
    "pipes-with-names": lambda: "|a" * 100_000,
    "colons-one-line": lambda: ":" * 200_000,
    "colon-lines": lambda: ":\n" * 100_000,
    "name-colons": lambda: "a:" * 100_000,
    "mixed-long-lines": lambda: "\n".join(("#`|:" * 250) for _ in range(200)),
    "mixed-one-line": lambda: "#`|:" * 50_000,
    "dashes-equals": lambda: "-" * 100_000 + "=" * 100_000,
    "many-fences": lambda: "```\n" * 50_000,
    "flags": lambda: "--a " * 50_000,
}


@pytest.mark.parametrize("case", sorted(ADVERSARIAL))
def test_a_200_kilobyte_hostile_markdown_file_is_handled_quickly(tmp_path, case):
    text = ADVERSARIAL[case]()
    assert len(text.encode()) <= 262144
    root = make(tmp_path, {"hostile.md": text})
    started = time.monotonic()
    overlay = load(root)
    elapsed = time.monotonic() - started
    assert elapsed < 10.0, (case, elapsed)
    assert sum(counters(overlay)) + len(overlay.files) == 1  # it loaded, or it was refused: nothing else


def test_a_hostile_front_matter_and_yaml_file_is_handled_quickly(tmp_path):
    flow = "title: T\nbody: B\nconditions: " + "[" * 30 + "x" + "]" * 30 + "\n"
    big_list = "".join(f"- title: t{i}\n  body: b\n" for i in range(200))
    root = make(tmp_path, {"flow.yaml": flow, "list.yaml": big_list, "fm.md": "---\n" + "a: 1\n" * 1 + "---\n" + "x\n" * 50_000})
    started = time.monotonic()
    load(root)
    assert time.monotonic() - started < 10.0


def test_the_largest_possible_file_of_one_character_headings_is_refused_alone(tmp_path):
    text = "#\n" * 100_000  # far more records than one file may hold
    root = make(tmp_path, {"many.md": text, "good.md": NOTE})
    started = time.monotonic()
    overlay = load(root)
    assert time.monotonic() - started < 10.0
    assert counters(overlay) == (0, 1, 0) and [f.path for f in overlay.files] == ["good.md"]


def test_a_markdown_file_may_hold_500_records_and_501_are_refused_as_malformed(tmp_path):
    def headings(n):
        return "".join(f"# H{i}\n\ntext\n\n" for i in range(n))

    assert len(records_of(tmp_path, headings(500))) == 500
    root = make(tmp_path, {"big.md": headings(501), "good.md": NOTE}, "over")
    overlay = load(root)
    assert counters(overlay) == (0, 1, 0) and [r.id for r in overlay.records] == ["overlay:good.md#1"]
    small = Limits(max_records_per_file=3)
    assert len(records_of(tmp_path, headings(3), limits=small)) == 3
    assert counters(one(tmp_path, "four.md", headings(4), limits=small)) == (0, 1, 0)


def test_the_whole_overlay_record_bound_still_rejects_the_overlay(tmp_path):
    files = {f"f{i}.md": "# A\n\ntext\n\n# B\n\ntext\n" for i in range(3)}
    rejected(make(tmp_path, files, "bound"), "too-many-records", tmp_path, limits=Limits(max_records=5, max_records_per_file=2))
    big = {"big.md": "".join(f"# H{i}\n\ntext\n\n" for i in range(10))}
    rejected(make(tmp_path, big, "bound2"), "too-many-records", tmp_path, limits=Limits(max_records=5, max_records_per_file=500))


# ---- fix round: shapes that used to be served -------------------------------------------------------------------

FIX_ROUND_SECRETS = {
    "properties-space-separator": ("a.md", frag("ssl.keystore.", "pass", "word ", MARKER, "\n")),
    "properties-space-separator-indented": ("a.md", frag("# T\n\n    ssl.key.", "pass", "word\t", MARKER, "\n")),
    "name-ending-in-pass": ("a.yaml", frag("title: T\nbody: B\nDB_", "PASS", ": ", MARKER, "\n")),
    "env-pair-value-first": ("a.md", frag("env:\n  - value: ", MARKER, "\n    name: DB_", "PASS\n")),
    "env-pair-value-first-in-a-fence": ("a.md", frag("```yaml\n- value: ", MARKER, "\n  name: API_", "KEY\n```\n")),
    "properties-after-a-list-dash": ("a.md", frag("# T\n\n- ssl.keystore.", "pass", "word ", MARKER, "\n")),
    "properties-after-a-quote-marker": ("a.md", frag("# T\n\n> ssl.key.", "pass", "word ", MARKER, "\n")),
    "properties-in-backticks": ("a.md", frag("# T\n\n`ssl.key.", "pass", "word ", MARKER, "`\n")),
    "flow-env-pair": ("a.md", frag("env: [{name: API_", "TOKEN, value: ", MARKER, "}]\n")),
    "flow-env-pair-value-first": ("a.yaml", frag("title: T\nbody: B\nenv: [{value: ", MARKER, ", name: API_", "TOKEN}]\n")),
    "env-pair-with-a-comment-between": ("a.md", frag("env:\n  - name: API_", "TOKEN\n    # note\n    value: ", MARKER, "\n")),
    "env-pair-value-first-with-a-key-between": ("a.md", frag("env:\n  - value: ", MARKER, "\n    other: 1\n    name: API_", "TOKEN\n")),
    "value-after-a-fence-opener": ("a.md", frag("# T\n\nthe api", "Key:\n```\n", MARKER, "\n```\n")),
    "value-on-the-next-line": ("a.md", frag("# T\n\nthe api", "Key:\n\n", MARKER, "\n")),
    "value-on-the-next-line-in-a-fence": ("a.md", frag("```\nclient_", "secret:\n", MARKER, "\n```\n")),
}


@pytest.mark.parametrize("case", sorted(FIX_ROUND_SECRETS))
def test_fix_round_secret_shapes_refuse_the_file_as_secret_shaped(tmp_path, case):
    rel, content = FIX_ROUND_SECRETS[case]
    overlay = load(make(tmp_path, {"good.md": NOTE, rel: content}))
    assert counters(overlay) == (1, 0, 0), case
    assert [f.path for f in overlay.files] == ["good.md"]
    assert MARKER not in repr(overlay)


@pytest.mark.parametrize(
    "content",
    [
        "# T\n\nssl.keystore.type JKS is the default.\n",
        "# T\n\nssl.keystore." + "password is the password of the key store.\n",
        "# T\n\n- ssl.keystore." + "password is the password of the key store\n",
        "# T\n\nBefore you rotate the to" + "ken:\n\n- do the first step\n- do the second\n",
        "# T\n\nRotate the to" + "ken:\n\n```bash\nkubectl rotate the thing now\n```\n",
        "# T\n\nenv:\n  - name: API_" + "TOKEN\n  - other: 1\n    value: y\n",
        "# T\n\nThe pass" + "word policy is rotation.\n",
        "# T\n\n```yaml\nvalueFrom:\n  " + "secret" + "KeyRef:\n    name: tls\n    key: tls.crt\n```\n",
        "# T\n\nenv:\n  - value: 1\n  - name: PORT\n",
        "# T\n\nsee ssl.keystore." + "password in the docs\n",
    ],
)
def test_fix_round_near_misses_are_still_served(tmp_path, content):
    assert counters(one(tmp_path, "a.md", content)) == (0, 0, 0)


@pytest.mark.parametrize("char", ["\u200b", "\u200c", "\u200d", "\u2060", "\u202e", "\u2066", "\u00ad", "\ufeff", "\u180e"])
@pytest.mark.parametrize("rel", ["a.md", "a.yaml"])
def test_a_format_character_makes_the_file_malformed(tmp_path, rel, char):
    text = "# T\n\nab" + char + "cd\n" if rel == "a.md" else "title: T\nbody: ab" + char + "cd\n"
    overlay = load(make(tmp_path, {"good.md": NOTE, rel: text}))
    assert counters(overlay) == (0, 1, 0) and [f.path for f in overlay.files] == ["good.md"]


def test_one_leading_byte_order_mark_is_tolerated_and_stripped(tmp_path):
    overlay = one(tmp_path, "a.md", "\ufeff---\ntitle: Front\n---\nbody text\n")
    assert counters(overlay) == (0, 0, 0)
    assert overlay.records[0].title == "Front" and "\ufeff" not in repr(overlay.records)
    assert overlay.records[0].source.lines == (4, 4)
    for name, rel, text, expected in [
        ("y", "b.yaml", "\ufefftitle: T\nbody: B\n", (0, 0, 0)),
        # a second one, or one that is not the first character, is a format character
        ("two", "c.md", "\ufeff\ufeff# T\n\nx\n", (0, 1, 0)),
        ("mid", "d.md", "# T\n\n\ufeffx\n", (0, 1, 0)),
    ]:
        assert counters(load(make(tmp_path, {rel: text}, name=name))) == expected, name


def test_a_file_hard_linked_after_listing_is_an_entry_refusal(tmp_path, monkeypatch):
    root = make(tmp_path, {"good.md": NOTE, "late.md": NOTE})
    real = kb_fs.Root.list_dir

    def link_after_listing(self, rel="", max_entries=None):
        listing = real(self, rel, max_entries)
        if rel == "":
            os.link(root / "late.md", tmp_path / "outside-link.md")
        return listing

    monkeypatch.setattr(kb_fs.Root, "list_dir", link_after_listing)
    overlay = load(root)
    assert counters(overlay) == (0, 0, 1) and [f.path for f in overlay.files] == ["good.md"]


def test_the_bytes_actually_read_count_toward_the_total_bound(tmp_path, monkeypatch):
    root = make(tmp_path, {"a.md": "# A\n\n" + "x" * 300 + "\n", "b.md": "# B\n\n" + "y" * 300 + "\n"})
    real = kb_fs.Root.list_dir

    def understated(self, rel="", max_entries=None):
        return tuple(dataclasses.replace(e, st_size=1) if e.kind == kb_fs.FILE else e for e in real(self, rel, max_entries))

    limits = dataclasses.replace(kb_overlay.DEFAULT_LIMITS, max_total_bytes=400)
    monkeypatch.setattr(kb_fs.Root, "list_dir", understated)
    rejected(root, "too-many-bytes", tmp_path, limits=limits)
