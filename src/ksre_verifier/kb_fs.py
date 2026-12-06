"""The one read rule for the knowledge base: descriptor-relative, link-free, bounded file access.

This is the only module that may call ``os.open``. A root directory is opened once; every path below
it is walked one component at a time with ``dir_fd``, ``O_NOFOLLOW`` on every component, so a symlink
at any level fails in the kernel and there is no check-then-use gap. A leaf is opened without
blocking (a FIFO cannot hang the reader), checked with ``fstat`` (a regular file on the device of the
root, with one hard link when the caller asks) and read for at most ``limit + 1`` bytes. Directories are listed by descriptor and the entries
are classified without following links.

Every failure raises ``KbFsError`` with a code from ``REASONS``. The error carries no path, no errno
text and no chained exception, so nothing about the file system can reach a log line or a response.
"""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from typing import Final

#: The closed set of failure codes.
REASONS: Final = frozenset(
    {
        "platform",  # the platform lacks O_NOFOLLOW, O_DIRECTORY or descriptor-relative calls
        "bad-path",  # the relative path breaks the path rule
        "unopenable",  # open failed: missing, a symlink at a component, no permission, a bad root
        "not-regular",  # the leaf is not a regular file
        "other-device",  # the leaf is on another device than the root
        "multiple-links",  # ``single_link`` was asked for and the opened file has more than one hard link
        "too-large",  # more than ``limit`` bytes
        "read-failed",  # the read failed
        "list-failed",  # the directory cannot be listed
        "too-many-entries",  # the directory holds more entries than the caller's bound
    }
)

#: Entry kinds of ``list_dir``.
FILE: Final = "file"
DIRECTORY: Final = "dir"
SYMLINK: Final = "symlink"
OTHER: Final = "other"

_DRIVE = re.compile(r"[A-Za-z]:")
_CHUNK = 1 << 20


class KbFsError(Exception):
    """A read failed. ``reason`` is one of ``REASONS``; the message is the code and nothing else."""

    def __init__(self, reason: str) -> None:
        if reason not in REASONS:
            reason = "read-failed"
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Entry:
    """One directory entry, classified without following links."""

    name: str
    kind: str
    st_nlink: int
    st_dev: int
    st_size: int


def require_platform() -> None:
    """Raise ``KbFsError('platform')`` unless the descriptor-relative calls are available."""
    ok = (
        hasattr(os, "O_NOFOLLOW")
        and hasattr(os, "O_DIRECTORY")
        and hasattr(os, "O_CLOEXEC")
        and hasattr(os, "O_NONBLOCK")
        and os.open in os.supports_dir_fd
        and os.scandir in os.supports_fd
    )
    if not ok:
        raise KbFsError("platform")


def split_relative(path: str) -> tuple[str, ...]:
    """The components of a relative path, or ``KbFsError('bad-path')``.

    A relative path is a non-empty ASCII string with ``/`` separators and no backslash, no NUL, no
    drive prefix, no leading ``/`` and no empty, ``.`` or ``..`` component.
    """
    if not isinstance(path, str) or not path or not path.isascii():
        raise KbFsError("bad-path")
    if "\\" in path or "\x00" in path or path.startswith("/") or _DRIVE.match(path):
        raise KbFsError("bad-path")
    parts = tuple(path.split("/"))
    if any(part in ("", ".", "..") for part in parts):
        raise KbFsError("bad-path")
    return parts


def is_relative_path(path: object) -> bool:
    """Whether ``path`` passes the relative path rule."""
    try:
        split_relative(path)  # type: ignore[arg-type]
    except KbFsError:
        return False
    return True


def _close(fd: int | None) -> None:
    if fd is not None:
        try:
            os.close(fd)
        except OSError:
            pass


class Root:
    """An open root directory. Use as a context manager or call ``close``."""

    def __init__(self, fd: int, device: int) -> None:
        self._fd: int | None = fd
        self.device = device

    def close(self) -> None:
        _close(self._fd)
        self._fd = None

    def __enter__(self) -> "Root":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def _root_fd(self) -> int:
        if self._fd is None:
            raise KbFsError("unopenable")
        return self._fd

    def _walk_to_directory(self, parts: tuple[str, ...]) -> int:
        """Open the directory ``parts`` below the root, component by component. Caller closes it."""
        current = os.dup(self._root_fd())
        try:
            for part in parts:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=current)
                os.close(current)
                current = nxt
            return current
        except BaseException:
            _close(current)
            raise

    def read(self, rel: str, limit: int, *, single_link: bool = False) -> bytes:
        """The bytes of the regular file ``rel`` below the root; at most ``limit`` bytes.

        With ``single_link`` the opened descriptor must have exactly one hard link (``fstat``), so the check is
        made on the file that is read and not on a directory listing that may be stale.
        """
        parts = split_relative(rel)
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
            raise KbFsError("too-large")
        code = ""
        data = b""
        parent: int | None = None
        leaf: int | None = None
        try:
            parent = self._walk_to_directory(parts[:-1])
            leaf = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
            info = os.fstat(leaf)
            if not stat.S_ISREG(info.st_mode):
                code = "not-regular"
            elif info.st_dev != self.device:
                code = "other-device"
            elif single_link and info.st_nlink != 1:
                code = "multiple-links"
            elif info.st_size > limit:
                code = "too-large"
            else:
                chunks: list[bytes] = []
                total = 0
                while total <= limit:
                    chunk = os.read(leaf, min(_CHUNK, limit + 1 - total))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                if total > limit:
                    code = "too-large"
                else:
                    data = b"".join(chunks)
        except OSError:
            code = "unopenable" if leaf is None else "read-failed"
        finally:
            _close(leaf)
            _close(parent)
        if code:
            raise KbFsError(code)
        return data

    def list_dir(self, rel: str = "", max_entries: int | None = None) -> tuple[Entry, ...]:
        """The entries of the directory ``rel`` (``""`` is the root), sorted by name.

        With ``max_entries`` set, reading stops as soon as one entry more than that has been seen and
        ``KbFsError('too-many-entries')`` is raised: a huge directory is never listed into memory.

        Entries are classified with ``lstat`` semantics: a symlink is reported as ``SYMLINK`` whatever
        it points at, and is never followed. Nothing in the directory is opened.
        """
        parts = split_relative(rel) if rel else ()
        code = ""
        entries: list[Entry] = []
        fd: int | None = None
        try:
            fd = self._walk_to_directory(parts)
            with os.scandir(fd) as scan:
                for item in scan:
                    if max_entries is not None and len(entries) >= max_entries:
                        code = "too-many-entries"
                        break
                    info = item.stat(follow_symlinks=False)
                    mode = info.st_mode
                    if stat.S_ISLNK(mode):
                        kind = SYMLINK
                    elif stat.S_ISREG(mode):
                        kind = FILE
                    elif stat.S_ISDIR(mode):
                        kind = DIRECTORY
                    else:
                        kind = OTHER
                    entries.append(Entry(item.name, kind, info.st_nlink, info.st_dev, info.st_size))
        except OSError:
            code = "list-failed"
        finally:
            _close(fd)
        if code:
            raise KbFsError(code)
        return tuple(sorted(entries, key=lambda entry: entry.name))


def open_root(path: "str | os.PathLike[str]") -> Root:
    """Open the root directory once. The root itself may be reached through a symlink."""
    require_platform()
    fd: int | None = None
    root: Root | None = None
    try:
        text = os.fspath(path)
        if not isinstance(text, str) or not text or "\x00" in text:
            raise ValueError
        fd = os.open(text, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        info = os.fstat(fd)
        if stat.S_ISDIR(info.st_mode):
            root = Root(fd, info.st_dev)
    except (OSError, ValueError, TypeError):
        root = None
    if root is None:
        _close(fd)
        raise KbFsError("unopenable")  # raised outside the except block: no chained error, no path
    return root
