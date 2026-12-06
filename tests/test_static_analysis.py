"""No file under src/ksre_verifier/ may import a network, process or forbidden ontology module."""

from __future__ import annotations

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "src" / "ksre_verifier"

FORBIDDEN_MODULES = {
    "subprocess", "urllib", "http.client", "requests", "httpx",
    "ksre.drift", "ksre.cli", "ksre.validate", "ksre.parity",
    # The knowledge base is read from a verified bundle directory, never from the producing repository.
    "kafka_sre_rag",
}
#: ``importlib`` is banned except these two submodules, which read packaged data and installed metadata.
ALLOWED_IMPORTLIB = {"resources", "metadata"}
#: The only ontology modules product code may import (all read packaged files only).
ALLOWED_KSRE_MODULES = {
    "ksre", "ksre.actions", "ksre.causal", "ksre.ownership", "ksre.verdicts", "ksre.bundle",
    "ksre.schemas", "ksre.config_invariants",
}
FORBIDDEN_CALLS = {
    ("os", "system"), ("os", "popen"), ("os", "execv"), ("os", "spawnv"), ("os", "fork"),
    ("os", "remove"), ("os", "unlink"), ("os", "rmdir"), ("os", "rename"), ("os", "replace"),
    # Write-capable calls: the verifier changes nothing on disk.
    ("os", "write"), ("os", "mkdir"), ("os", "makedirs"), ("os", "symlink"), ("os", "link"), ("os", "chmod"),
    ("os", "chown"), ("os", "utime"), ("os", "truncate"), ("os", "mkfifo"), ("os", "mknod"), ("os", "ftruncate"),
    ("os", "pwrite"), ("os", "pwritev"), ("os", "writev"), ("os", "fchmod"), ("os", "fchown"), ("os", "lchown"),
    ("os", "removedirs"), ("os", "renames"), ("os", "sendfile"),
}
#: Modules that are ``os`` under another name.
OS_MODULES = {"os", "posix"}
#: Calls (by plain or attribute name) that open a file for writing or logging to a file.
FORBIDDEN_CALL_NAMES = {"FileIO", "FileHandler", "RotatingFileHandler", "WatchedFileHandler", "TimedRotatingFileHandler"}
#: Names that ``from os import <name>`` must not bring in (``open`` is checked by its own rule).
FORBIDDEN_OS_NAMES = {attr for module, attr in FORBIDDEN_CALLS if module == "os"} | {"open", "fdopen"}
#: ``os.open`` is allowed in this one module only, and only with flags built from these attributes.
OS_OPEN_FILE = "kb_fs.py"
ALLOWED_OPEN_FLAGS = {"O_RDONLY", "O_NOFOLLOW", "O_CLOEXEC", "O_NONBLOCK", "O_DIRECTORY"}
#: Listening-only modules, permitted solely in the HTTP transport module.
LISTEN_ONLY_MODULES = {"http.server", "socketserver", "socket"}
LISTEN_ONLY_FILE = "http_loopback.py"
FORBIDDEN_ATTRIBUTES = {
    "write_text", "write_bytes", "connect", "connect_ex", "create_connection", "sendto", "urlopen",
    "mkdir", "touch", "unlink", "rename", "symlink_to", "hardlink_to",
}
# ``asyncio`` is deliberately not listed: ``mcp_stdio.py`` runs the stdio MCP server on it.
FORBIDDEN_MODULES_EVERYWHERE = {
    "shutil", "tempfile", "ftplib", "smtplib", "telnetlib", "multiprocessing", "ssl", "poplib", "imaplib", "nntplib", "xmlrpc",
}


def imported_names(tree: ast.AST) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = ("." * node.level) + (node.module or "")
            names.add(base)
            names.update(f"{base}.{alias.name}" for alias in node.names)
    return names


def is_forbidden(name: str, filename: str = "") -> bool:
    banned = FORBIDDEN_MODULES | FORBIDDEN_MODULES_EVERYWHERE
    if filename != LISTEN_ONLY_FILE:
        banned = banned | LISTEN_ONLY_MODULES
    return any(name == bad or name.startswith(bad + ".") for bad in banned)


def test_sources_exist():
    assert len(list(SRC.rglob("*.py"))) >= 15


def test_no_forbidden_imports():
    offenders = []
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        offenders += [f"{path.name}: {n}" for n in imported_names(tree) if is_forbidden(n, path.name)]
    assert offenders == []


def test_no_dynamic_imports_or_process_calls():
    offenders = []
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Attribute) and func.attr in FORBIDDEN_ATTRIBUTES:
                    offenders.append(f"{path.name}: .{func.attr}")
                if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and (func.value.id, func.attr) in FORBIDDEN_CALLS:
                    offenders.append(f"{path.name}: {func.value.id}.{func.attr}")
                if isinstance(func, ast.Name) and func.id in {"__import__", "eval", "exec", "open"}:
                    # open() is judged by ``builtin_open_offenders``; the others are never allowed.
                    if func.id != "open":
                        offenders.append(f"{path.name}: {func.id}")
        offenders += [f"{path.name}: {n}" for n in builtin_open_offenders(tree)]
    assert offenders == []


def test_the_detector_detects():
    tree = ast.parse("import urllib.request\nfrom ksre import drift\nfrom http import client\nimport ksre.cli as c\nfrom ksre.validate import x")
    found = {n for n in imported_names(tree) if is_forbidden(n)}
    assert {"urllib.request", "ksre.drift", "http.client", "ksre.cli", "ksre.validate"} <= found
    assert not any(is_forbidden(n, LISTEN_ONLY_FILE) for n in imported_names(ast.parse("import http.server\nfrom ksre import actions")))


def test_listening_modules_only_in_the_http_transport():
    assert is_forbidden("socket", "mcp_stdio.py") and is_forbidden("http.server", "core.py")
    assert is_forbidden("socketserver", "cli.py")
    assert not is_forbidden("http.server", LISTEN_ONLY_FILE) and not is_forbidden("socket", LISTEN_ONLY_FILE)
    assert is_forbidden("urllib.request", LISTEN_ONLY_FILE) and is_forbidden("http.client", LISTEN_ONLY_FILE)
    assert is_forbidden("subprocess", LISTEN_ONLY_FILE) and is_forbidden("shutil", "core.py")


def test_the_call_detector_detects():
    tree = ast.parse("import os, pathlib\nos.remove('x')\npathlib.Path('x').write_text('y')\nopen('f', 'w')")
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    names = {(c.func.value.id, c.func.attr) for c in calls if isinstance(c.func, ast.Attribute) and isinstance(c.func.value, ast.Name)}
    assert ("os", "remove") in FORBIDDEN_CALLS and ("os", "remove") in names
    assert any(isinstance(c.func, ast.Attribute) and c.func.attr in FORBIDDEN_ATTRIBUTES for c in calls)
    outbound = ast.parse("import socket\nsocket.create_connection(('x', 1))\ns = socket.socket()\ns.connect(('x', 1))")
    found = {c.func.attr for c in ast.walk(outbound) if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute)}
    assert {"create_connection", "connect"} <= found & FORBIDDEN_ATTRIBUTES


def test_product_code_imports_only_the_allowed_ontology_modules():
    found = set()
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        found |= {n for n in imported_names(tree) if n == "ksre" or n.startswith("ksre.")}
    submodules = ALLOWED_KSRE_MODULES - {"ksre"}  # ``from ksre.actions import X`` is recorded as ksre.actions.X
    outside = {n for n in found if n not in ALLOWED_KSRE_MODULES and not any(n.startswith(m + ".") for m in submodules)}
    assert outside == set(), outside
    assert {"ksre.verdicts", "ksre.bundle", "ksre.actions", "ksre.causal", "ksre.ownership"} <= found


def test_importing_the_whole_service_loads_no_forbidden_ontology_module():
    import subprocess
    import sys

    code = (
        "import sys, ksre_verifier.core, ksre_verifier.http_loopback, ksre_verifier.mcp_stdio, ksre_verifier.cli\n"
        "from ksre_verifier.core import Verifier\n"
        "Verifier()\n"
        "bad = [m for m in ('ksre.drift', 'ksre.cli', 'ksre.validate', 'ksre.parity') if m in sys.modules]\n"
        "print(bad)\n"
    )
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=180)
    assert result.returncode == 0 and result.stdout.strip() == "[]", result.stderr[-300:]


def importlib_offenders(tree: ast.AST) -> list[str]:
    """Imports of ``importlib`` other than ``importlib.resources`` and ``importlib.metadata``."""
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top, _, rest = alias.name.partition(".")
                if top == "importlib" and rest.split(".")[0] not in ALLOWED_IMPORTLIB:
                    found.append(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            top, _, rest = node.module.partition(".")
            if top != "importlib":
                continue
            if rest:
                if rest.split(".")[0] not in ALLOWED_IMPORTLIB:
                    found.append(node.module)
            else:
                found += [f"importlib.{a.name}" for a in node.names if a.name not in ALLOWED_IMPORTLIB]
    return found


def _flag_names(node: ast.AST) -> set[str] | None:
    """The ``os.O_*`` attributes of a ``|`` combination of literals, or ``None`` for anything else."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        left, right = _flag_names(node.left), _flag_names(node.right)
        return None if left is None or right is None else left | right
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "os":
        return {node.attr}
    return None


def os_aliases(tree: ast.AST) -> set[str]:
    """Local names that are bound to ``os`` (or ``posix``): ``import os``, ``import os as o``, ``import posix as p``."""
    names = {"os"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.asname or alias.name for alias in node.names if alias.name in OS_MODULES)
    return names


def _is_os_call(node: ast.Call, name: str, aliases: frozenset[str] | set[str] = frozenset({"os"})) -> bool:
    func = node.func
    return isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id in aliases and func.attr == name


def os_open_offenders(tree: ast.AST, filename: str) -> list[str]:
    """``os.open`` outside ``kb_fs.py``, or with flags that are not a ``|`` of the allowed ``os.O_*`` literals."""
    found = []
    aliases = os_aliases(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module in OS_MODULES and any(a.name == "open" for a in node.names):
            found.append("from os import open")
        if not (isinstance(node, ast.Call) and _is_os_call(node, "open", aliases)):
            continue
        if filename != OS_OPEN_FILE:
            found.append("os.open outside " + OS_OPEN_FILE)
            continue
        flags = node.args[1] if len(node.args) > 1 else next((k.value for k in node.keywords if k.arg == "flags"), None)
        names = _flag_names(flags) if flags is not None else None
        if names is None or not names <= ALLOWED_OPEN_FLAGS:
            found.append("os.open with flags that are not allowed literals")
    return found


def _write_mode(node: ast.Call, position: int) -> bool:
    modes = [a.value for a in node.args[position:position + 1] if isinstance(a, ast.Constant)]
    modes += [k.value.value for k in node.keywords if k.arg == "mode" and isinstance(k.value, ast.Constant)]
    return any(set(str(m)) & set("wax+") for m in modes)


def builtin_open_offenders(tree: ast.AST) -> list[str]:
    """A builtin ``open`` call whose mode may write: a mode with ``w``, ``a``, ``x`` or ``+``, or one that is not a
    string constant (a variable, an expression, ``*args`` or ``**kwargs``)."""
    found = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "open"):
            continue
        if any(isinstance(a, ast.Starred) for a in node.args) or any(k.arg is None for k in node.keywords):
            found.append("open with unpacked arguments")
            continue
        mode = node.args[1] if len(node.args) > 1 else next((k.value for k in node.keywords if k.arg == "mode"), None)
        if mode is None:
            continue
        if not (isinstance(mode, ast.Constant) and isinstance(mode.value, str)):
            found.append("open with a mode that is not a string constant")
        elif set(mode.value) & set("wax+"):
            found.append("open for writing")
    return found


def write_offenders(tree: ast.AST) -> list[str]:
    """Write-capable ``os`` calls (also through an alias), ``from os import <write call>``, ``getattr(os, ...)``,
    ``FileIO`` and file log handlers, and ``fdopen`` / ``.open`` in a write mode."""
    found = []
    aliases = os_aliases(tree)
    imported: dict[str, str] = {}  # local name -> the os attribute it was imported as
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module in OS_MODULES:
            found += [f"from os import {a.name}" for a in node.names if a.name in FORBIDDEN_OS_NAMES]
            imported.update({a.asname or a.name: a.name for a in node.names})
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            if func.value.id in aliases and ("os", func.attr) in FORBIDDEN_CALLS:
                found.append(f"os.{func.attr}")
            elif func.value.id not in aliases and (func.value.id, func.attr) in FORBIDDEN_CALLS:
                found.append(f"{func.value.id}.{func.attr}")
        if isinstance(func, ast.Name) and imported.get(func.id) in FORBIDDEN_OS_NAMES - {"open"}:
            found.append(f"{func.id}() from os")
        if isinstance(func, ast.Attribute) and func.attr in FORBIDDEN_ATTRIBUTES:
            found.append(f".{func.attr}")
        if _is_os_call(node, "fdopen", aliases):
            found.append("os.fdopen")  # no module may wrap a descriptor into a file object
        if isinstance(func, ast.Attribute) and func.attr == "open" and not _is_os_call(node, "open", aliases) and _write_mode(node, 0):
            found.append(".open for writing")
        name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else None
        if name in FORBIDDEN_CALL_NAMES:
            found.append(f"{name}")
        if isinstance(func, ast.Name) and func.id == "getattr" and node.args:
            target = node.args[0]
            if isinstance(target, ast.Name) and target.id in aliases:
                found.append("getattr(os, ...)")
    return found


def test_no_kafka_sre_rag_and_no_importlib_beyond_resources_and_metadata():
    offenders = []
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        offenders += [f"{path.name}: {n}" for n in imported_names(tree) if is_forbidden(n, path.name)]
        offenders += [f"{path.name}: {n}" for n in importlib_offenders(tree)]
    assert offenders == []


def test_os_open_is_called_in_one_module_with_allowed_flags_only():
    offenders = []
    used_in = set()
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        offenders += [f"{path.name}: {n}" for n in os_open_offenders(tree, path.name)]
        aliases = os_aliases(tree)
        if any(isinstance(n, ast.Call) and _is_os_call(n, "open", aliases) for n in ast.walk(tree)):
            used_in.add(path.name)
    assert offenders == []
    assert used_in == {OS_OPEN_FILE}


def test_no_write_capable_call_in_product_code():
    offenders = []
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        offenders += [f"{path.name}: {n}" for n in write_offenders(tree)]
    assert offenders == []


def test_the_knowledge_base_import_rules_detect():
    tree = ast.parse("import kafka_sre_rag\nfrom kafka_sre_rag.catalogue import x\nimport kafka_sre_rag.frozen as f")
    assert {n for n in imported_names(tree) if is_forbidden(n)} >= {"kafka_sre_rag", "kafka_sre_rag.catalogue", "kafka_sre_rag.frozen"}
    assert importlib_offenders(ast.parse("import importlib")) == ["importlib"]
    assert importlib_offenders(ast.parse("import importlib.util")) == ["importlib.util"]
    assert importlib_offenders(ast.parse("from importlib import import_module")) == ["importlib.import_module"]
    assert importlib_offenders(ast.parse("from importlib.util import find_spec")) == ["importlib.util"]
    assert importlib_offenders(ast.parse("from importlib import machinery, resources")) == ["importlib.machinery"]
    assert importlib_offenders(ast.parse("from importlib import resources, metadata\nimport importlib.resources\nimport importlib.metadata as m")) == []


def test_the_os_open_rule_detects():
    ok = "import os\nos.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK | os.O_DIRECTORY, dir_fd=d)"
    assert os_open_offenders(ast.parse(ok), OS_OPEN_FILE) == []
    assert os_open_offenders(ast.parse(ok), "core.py") == ["os.open outside kb_fs.py"]
    for bad in (
        "os.open(p, os.O_WRONLY)",
        "os.open(p, os.O_RDONLY | os.O_CREAT)",
        "os.open(p, FLAGS)",
        "os.open(p, os.O_RDONLY | FLAGS)",
        "os.open(p, 0)",
        "os.open(p)",
        "os.open(p, flags=os.O_RDONLY | os.O_TRUNC)",
        "os.open(p, os.O_RDONLY + os.O_NOFOLLOW)",
        "os.open(p, posix.O_RDONLY)",
    ):
        assert os_open_offenders(ast.parse("import os\n" + bad), OS_OPEN_FILE) == ["os.open with flags that are not allowed literals"], bad
    assert os_open_offenders(ast.parse("from os import open\nopen(p, 0)"), OS_OPEN_FILE) == ["from os import open"]
    assert os_open_offenders(ast.parse("import os\nos.open(p, flags=os.O_RDONLY | os.O_NOFOLLOW)"), OS_OPEN_FILE) == []


def test_the_write_call_rule_detects():
    for call in ("write", "mkdir", "makedirs", "symlink", "link", "chmod", "chown", "utime", "truncate", "mkfifo", "mknod", "ftruncate"):
        assert f"os.{call}" in write_offenders(ast.parse(f"import os\nos.{call}(a, b)")), call
        assert write_offenders(ast.parse(f"from os import {call}")) == [f"from os import {call}"], call
    assert write_offenders(ast.parse("import os\nos.fdopen(fd, 'w')")) == ["os.fdopen"]
    assert write_offenders(ast.parse("import os\nos.fdopen(fd)")) == ["os.fdopen"]
    for attr in ("mkdir", "touch", "unlink", "rename", "symlink_to", "hardlink_to"):
        assert write_offenders(ast.parse(f"p.{attr}(x)")) == [f".{attr}"], attr
    for mode in ("'w'", "'a'", "'x'", "'r+'", "'wb'", "mode='w'"):
        assert write_offenders(ast.parse(f"p.open({mode})")) == [".open for writing"], mode
    assert write_offenders(ast.parse("p.open('r')\np.open()\nroot.open(path)\nos.read(fd, 1)\nos.close(fd)\nos.fstat(fd)")) == []
    assert write_offenders(ast.parse("import os\nos.open(p, os.O_RDONLY)")) == []


def test_the_write_call_rule_resolves_aliases_and_the_new_calls():
    for call in ("pwrite", "pwritev", "writev", "fchmod", "fchown", "lchown", "removedirs", "renames", "sendfile"):
        assert f"os.{call}" in write_offenders(ast.parse(f"import os\nos.{call}(a, b)")), call
        assert write_offenders(ast.parse(f"from os import {call}")) == [f"from os import {call}"], call
        assert f"os.{call}" in write_offenders(ast.parse(f"import os as o\no.{call}(a, b)")), call
        assert write_offenders(ast.parse(f"from os import {call} as w\nw(a, b)")) == [f"from os import {call}", "w() from os"], call
    assert write_offenders(ast.parse("import os as o\no.write(1, b'')")) == ["os.write"]
    assert write_offenders(ast.parse("import posix as p\np.write(1, b'')")) == ["os.write"]
    assert write_offenders(ast.parse("from os import write as w\nw(1, b'')")) == ["from os import write", "w() from os"]
    assert write_offenders(ast.parse("import os as o\no.read(1, 1)\no.close(1)\no.fstat(1)")) == []
    assert os_open_offenders(ast.parse("import os as o\no.open(p, o.O_RDONLY)"), "core.py") == ["os.open outside kb_fs.py"]
    assert os_open_offenders(ast.parse("import os as o\no.open(p, o.O_WRONLY)"), OS_OPEN_FILE) == ["os.open with flags that are not allowed literals"]


def test_the_open_mode_rule_detects():
    assert builtin_open_offenders(ast.parse("open(p)\nopen(p, 'r')\nopen(p, 'rb')\nopen(p, mode='rt')")) == []
    for bad, expected in (
        ("open(p, 'w')", "open for writing"),
        ("open(p, mode='a')", "open for writing"),
        ("open(p, 'r+')", "open for writing"),
        ("open(p, mode)", "open with a mode that is not a string constant"),
        ("open(p, mode=m)", "open with a mode that is not a string constant"),
        ("open(p, 'r' + x)", "open with a mode that is not a string constant"),
        ("open(p, MODE)", "open with a mode that is not a string constant"),
        ("open(*args)", "open with unpacked arguments"),
        ("open(p, **kw)", "open with unpacked arguments"),
    ):
        assert builtin_open_offenders(ast.parse(bad)) == [expected], bad


def test_file_handle_constructors_and_getattr_on_os_are_offenders():
    for text in (
        "import io\nio.FileIO(p, 'w')", "from io import FileIO\nFileIO(p)", "import logging\nlogging.FileHandler(p)",
        "from logging.handlers import RotatingFileHandler\nRotatingFileHandler(p)", "FileHandler(p)",
    ):
        assert write_offenders(ast.parse(text)), text
    assert write_offenders(ast.parse("import os\ngetattr(os, 'write')(1, b'')")) == ["getattr(os, ...)"]
    assert write_offenders(ast.parse("import os as o\ngetattr(o, name)")) == ["getattr(os, ...)"]
    assert write_offenders(ast.parse("getattr(result, 'status', None)\nlogging.StreamHandler()")) == []


def test_network_and_tls_modules_are_banned_everywhere_and_asyncio_is_not():
    for name in ("ssl", "ftplib", "smtplib", "poplib", "imaplib", "nntplib", "xmlrpc.client", "telnetlib"):
        assert is_forbidden(name, "core.py") and is_forbidden(name, LISTEN_ONLY_FILE), name
    # ``mcp_stdio.py`` is built on asyncio, so it cannot be banned: stated here so the choice is visible.
    imports = ast.parse((SRC / "mcp_stdio.py").read_text(encoding="utf-8"))
    assert "asyncio" in imported_names(imports)
    assert not is_forbidden("asyncio", "mcp_stdio.py")
