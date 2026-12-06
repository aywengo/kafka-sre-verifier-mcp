"""The read rule: descriptor-relative traversal, no links, bounded reads, errors without paths."""

from __future__ import annotations

import os
import stat

import pytest

from ksre_verifier import kb_fs
from ksre_verifier.kb_fs import KbFsError

from kb_support import hard_timeout


def make_tree(base):
    root = base / "root"
    (root / "a" / "b").mkdir(parents=True)
    (root / "a" / "b" / "leaf.txt").write_bytes(b"leaf")
    (root / "top.txt").write_bytes(b"top")
    (root / "empty.txt").write_bytes(b"")
    return root


def reason_of(fn, *args):
    with pytest.raises(KbFsError) as caught:
        fn(*args)
    return caught.value


def assert_clean(error, base):
    """No path, no chained error, nothing but the reason code."""
    assert str(error) == error.reason and error.reason in kb_fs.REASONS
    assert str(base) not in repr(error) and str(base) not in str(error)
    assert error.__cause__ is None and error.__context__ is None
    assert error.args == (error.reason,)


def test_a_file_below_the_root_is_read(tmp_path):
    root = make_tree(tmp_path)
    with kb_fs.open_root(root) as fs:
        assert fs.read("top.txt", 100) == b"top"
        assert fs.read("a/b/leaf.txt", 100) == b"leaf"
        assert fs.read("empty.txt", 0) == b""


def test_the_root_may_be_reached_through_a_symlink(tmp_path):
    root = make_tree(tmp_path)
    link = tmp_path / "link"
    link.symlink_to(root, target_is_directory=True)
    with kb_fs.open_root(link) as fs:
        assert fs.read("a/b/leaf.txt", 10) == b"leaf"
        assert [e.name for e in fs.list_dir()] == ["a", "empty.txt", "top.txt"]


@pytest.mark.parametrize(
    "path",
    ["", "/top.txt", "a/../top.txt", "a//b", ".", "..", "a/./b", "a/", "a\\b", "C:x", "c:/x", "é.txt", "a\x00b", "a/b/..", "./a"],
)
def test_a_relative_path_must_pass_the_path_rule(tmp_path, path):
    root = make_tree(tmp_path)
    with kb_fs.open_root(root) as fs:
        error = reason_of(fs.read, path, 100)
        assert error.reason == "bad-path"
        assert_clean(error, tmp_path)
    assert not kb_fs.is_relative_path(path)


def test_the_path_rule_accepts_ordinary_paths():
    for path in ("a", "a/b", "facts/fact_frames.kafka.jsonl", ".hidden/x", "a b/c"):
        assert kb_fs.is_relative_path(path)
        assert kb_fs.split_relative(path) == tuple(path.split("/"))
    assert not kb_fs.is_relative_path(None) and not kb_fs.is_relative_path(5)


def test_a_symlink_leaf_is_not_followed(tmp_path):
    root = make_tree(tmp_path)
    (tmp_path / "outside.txt").write_bytes(b"outside")
    (root / "linked.txt").symlink_to(tmp_path / "outside.txt")
    (root / "a" / "inner.txt").symlink_to("b/leaf.txt")
    with kb_fs.open_root(root) as fs:
        for rel in ("linked.txt", "a/inner.txt"):
            error = reason_of(fs.read, rel, 100)
            assert error.reason == "unopenable"
            assert_clean(error, tmp_path)


def test_a_symlink_at_an_intermediate_component_is_not_followed(tmp_path):
    root = make_tree(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "x.txt").write_bytes(b"x")
    (root / "dirlink").symlink_to(outside, target_is_directory=True)
    (root / "a" / "deep").symlink_to(root / "a" / "b", target_is_directory=True)
    with kb_fs.open_root(root) as fs:
        for rel in ("dirlink/x.txt", "a/deep/leaf.txt"):
            error = reason_of(fs.read, rel, 100)
            assert error.reason == "unopenable"
            assert_clean(error, tmp_path)
        error = reason_of(fs.list_dir, "dirlink")
        assert error.reason == "list-failed"
        assert_clean(error, tmp_path)


def test_missing_and_directory_leaves_fail(tmp_path):
    root = make_tree(tmp_path)
    with kb_fs.open_root(root) as fs:
        assert reason_of(fs.read, "nope.txt", 10).reason == "unopenable"
        assert reason_of(fs.read, "a/nope/leaf.txt", 10).reason == "unopenable"
        assert reason_of(fs.read, "top.txt/below", 10).reason == "unopenable"
        assert reason_of(fs.read, "a", 10).reason == "not-regular"
        assert reason_of(fs.read, "a/b", 10).reason == "not-regular"


def test_a_fifo_is_never_waited_for(tmp_path):
    root = make_tree(tmp_path)
    os.mkfifo(root / "pipe")
    with kb_fs.open_root(root) as fs, hard_timeout(20):
        error = reason_of(fs.read, "pipe", 100)
    assert error.reason == "not-regular"
    assert_clean(error, tmp_path)


def test_the_limit_is_inclusive_and_a_larger_file_fails(tmp_path):
    root = make_tree(tmp_path)
    (root / "ten.bin").write_bytes(b"0123456789")
    with kb_fs.open_root(root) as fs:
        assert fs.read("ten.bin", 10) == b"0123456789"
        assert fs.read("ten.bin", 11) == b"0123456789"
        error = reason_of(fs.read, "ten.bin", 9)
        assert error.reason == "too-large"
        assert_clean(error, tmp_path)
        assert reason_of(fs.read, "top.txt", 2).reason == "too-large"
        assert reason_of(fs.read, "empty.txt", -1).reason == "too-large"


def test_a_file_that_grows_past_the_limit_while_it_is_read_fails(tmp_path, monkeypatch):
    """The size from fstat is not trusted: the read itself stops at ``limit + 1`` bytes."""
    root = make_tree(tmp_path)
    (root / "ten.bin").write_bytes(b"0123456789")
    real_fstat = os.fstat

    def lying_fstat(fd):
        info = real_fstat(fd)
        if stat.S_ISREG(info.st_mode):
            return os.stat_result((info.st_mode, info.st_ino, info.st_dev, info.st_nlink, info.st_uid, info.st_gid, 1,
                                   info.st_atime, info.st_mtime, info.st_ctime))
        return info

    monkeypatch.setattr(kb_fs.os, "fstat", lying_fstat)
    with kb_fs.open_root(root) as fs:
        assert reason_of(fs.read, "ten.bin", 9).reason == "too-large"
        assert fs.read("ten.bin", 10) == b"0123456789"


def test_a_file_on_another_device_than_the_root_fails(tmp_path):
    root = make_tree(tmp_path)
    with kb_fs.open_root(root) as fs:
        fs.device = fs.device + 1
        error = reason_of(fs.read, "top.txt", 100)
        assert error.reason == "other-device"
        assert_clean(error, tmp_path)


def test_list_dir_classifies_entries_without_following_links(tmp_path):
    root = make_tree(tmp_path)
    (root / "link-file").symlink_to(root / "top.txt")
    (root / "link-dir").symlink_to(root / "a", target_is_directory=True)
    (root / "dangling").symlink_to(tmp_path / "missing")
    os.link(root / "top.txt", root / "hard.txt")
    os.mkfifo(root / "pipe")
    with kb_fs.open_root(root) as fs:
        entries = {e.name: e for e in fs.list_dir()}
        assert list(e.name for e in fs.list_dir()) == sorted(entries)
        assert {n: e.kind for n, e in entries.items()} == {
            "a": kb_fs.DIRECTORY, "dangling": kb_fs.SYMLINK, "empty.txt": kb_fs.FILE, "hard.txt": kb_fs.FILE,
            "link-dir": kb_fs.SYMLINK, "link-file": kb_fs.SYMLINK, "pipe": kb_fs.OTHER, "top.txt": kb_fs.FILE,
        }
        assert entries["top.txt"].st_nlink == 2 and entries["hard.txt"].st_nlink == 2
        assert entries["empty.txt"].st_nlink == 1 and entries["empty.txt"].st_size == 0
        assert entries["top.txt"].st_size == 3
        assert entries["top.txt"].st_dev == fs.device
        assert [e.name for e in fs.list_dir("a")] == ["b"]
        assert [e.name for e in fs.list_dir("a/b")] == ["leaf.txt"]


def test_list_dir_failures(tmp_path):
    root = make_tree(tmp_path)
    with kb_fs.open_root(root) as fs:
        for rel in ("nope", "top.txt", "a/../a", "/a"):
            error = reason_of(fs.list_dir, rel)
            assert error.reason in ("list-failed", "bad-path")
            assert_clean(error, tmp_path)


def test_an_unlistable_directory_fails(tmp_path, monkeypatch):
    root = make_tree(tmp_path)

    def refuse(fd):
        raise PermissionError(13, "denied", str(tmp_path))

    monkeypatch.setattr(kb_fs.os, "scandir", refuse)
    monkeypatch.setattr(kb_fs.os, "supports_fd", os.supports_fd | {refuse})
    with kb_fs.open_root(root) as fs:
        error = reason_of(fs.list_dir, "a")
    assert error.reason == "list-failed"
    assert_clean(error, tmp_path)


@pytest.mark.parametrize("what", ["missing", "file", "empty", "nul"])
def test_the_root_must_be_an_openable_directory(tmp_path, what):
    (tmp_path / "plain").write_bytes(b"x")
    target = {"missing": tmp_path / "missing", "file": tmp_path / "plain", "empty": "", "nul": str(tmp_path) + "\x00"}[what]
    error = reason_of(kb_fs.open_root, target)
    assert error.reason == "unopenable"
    assert_clean(error, tmp_path)


def test_a_symlink_to_a_file_is_not_a_root(tmp_path):
    (tmp_path / "plain").write_bytes(b"x")
    (tmp_path / "ln").symlink_to(tmp_path / "plain")
    assert reason_of(kb_fs.open_root, tmp_path / "ln").reason == "unopenable"
    assert reason_of(kb_fs.open_root, 5).reason == "unopenable"


def test_a_closed_root_cannot_be_used(tmp_path):
    root = make_tree(tmp_path)
    fs = kb_fs.open_root(root)
    fs.close()
    fs.close()
    assert reason_of(fs.read, "top.txt", 10).reason == "unopenable"
    assert reason_of(fs.list_dir).reason == "unopenable"


def descriptor_count():
    return len(os.listdir("/dev/fd"))


def test_no_descriptor_leaks_on_success_or_failure(tmp_path):
    root = make_tree(tmp_path)
    os.mkfifo(root / "pipe")
    (root / "ln").symlink_to(root / "top.txt")
    before = descriptor_count()
    for _ in range(3):
        with kb_fs.open_root(root) as fs:
            fs.read("a/b/leaf.txt", 10)
            fs.list_dir("a")
            for rel in ("pipe", "ln", "nope", "a", "a/b/leaf.txt/x"):
                with pytest.raises(KbFsError):
                    fs.read(rel, 10)
            with pytest.raises(KbFsError):
                fs.read("top.txt", 1)
            with pytest.raises(KbFsError):
                fs.list_dir("nope")
        with pytest.raises(KbFsError):
            kb_fs.open_root(tmp_path / "missing")
    assert descriptor_count() == before


def test_a_platform_without_the_flags_is_refused(tmp_path, monkeypatch):
    root = make_tree(tmp_path)
    monkeypatch.delattr(os, "O_NOFOLLOW")
    error = reason_of(kb_fs.open_root, root)
    assert error.reason == "platform"
    assert_clean(error, tmp_path)


def test_an_unknown_reason_becomes_a_closed_one():
    assert KbFsError("something else").reason == "read-failed"
    assert str(KbFsError("something else")) == "read-failed"


def test_the_hard_timeout_fires_on_a_blocking_open(tmp_path):
    """Negative control: opening a FIFO for reading without ``O_NONBLOCK`` blocks, and the timeout turns that into a failure."""
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    with pytest.raises(TimeoutError):
        with hard_timeout(0.5):
            os.close(os.open(pipe, os.O_RDONLY))


def test_list_dir_stops_at_the_entry_bound(tmp_path):
    root = tmp_path / "big"
    root.mkdir()
    for index in range(6):
        (root / f"f{index}").write_bytes(b"x")
    with kb_fs.open_root(root) as fs:
        assert len(fs.list_dir("", 6)) == 6  # exactly the bound is fine
        assert len(fs.list_dir("")) == 6  # no bound, as before
        error = reason_of(fs.list_dir, "", 5)
    assert error.reason == "too-many-entries"
    assert_clean(error, tmp_path)


def test_list_dir_reads_no_more_than_one_entry_past_the_bound(tmp_path, monkeypatch):
    root = make_tree(tmp_path)
    seen = []
    real = kb_fs.os.scandir

    class Counting:
        def __init__(self, scan):
            self.scan = scan

        def __enter__(self):
            return self

        def __exit__(self, *exc_info):
            return self.scan.__exit__(*exc_info)

        def __iter__(self):
            for item in self.scan:
                seen.append(item.name)
                yield item

    monkeypatch.setattr(kb_fs.os, "scandir", lambda fd: Counting(real(fd)))
    monkeypatch.setattr(kb_fs.os, "supports_fd", os.supports_fd | {kb_fs.os.scandir})
    with kb_fs.open_root(root) as fs:
        total = len(fs.list_dir(""))
    seen.clear()
    assert total == 3
    with kb_fs.open_root(root) as fs:
        error = reason_of(fs.list_dir, "", 1)
    assert error.reason == "too-many-entries"
    assert len(seen) == 2


def test_single_link_refuses_a_hard_linked_file_and_the_default_reads_it(tmp_path):
    root = make_tree(tmp_path)
    (root / "one.txt").write_bytes(b"data")
    os.link(root / "one.txt", root / "two.txt")
    with kb_fs.open_root(root) as fs:
        assert fs.read("one.txt", 100) == b"data"  # default: unchanged
        assert fs.read("two.txt", 100, single_link=False) == b"data"
        with pytest.raises(KbFsError) as caught:
            fs.read("one.txt", 100, single_link=True)
        error = caught.value
        assert error.reason == "multiple-links"
        assert_clean(error, tmp_path)
        assert fs.read("empty.txt", 100, single_link=True) == b""  # a file with one link reads
