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
#: The only module that may open an outbound connection (to a loopback judge), and what it may use to do so.
OUTBOUND_CLIENT_FILE = "judge_loopback.py"
OUTBOUND_CLIENT_MODULES = {"socket"}
OUTBOUND_CLIENT_ATTRIBUTES = {"connect"}
FORBIDDEN_ATTRIBUTES = {
    "write_text", "write_bytes", "connect", "connect_ex", "create_connection", "sendto", "urlopen",
    "mkdir", "touch", "unlink", "rename", "symlink_to", "hardlink_to",
    # asyncio is importable everywhere, so its connection and datagram openers are banned by name as well
    "open_connection", "open_unix_connection", "sock_connect", "create_unix_connection", "create_datagram_endpoint", "create_unix_server",
}
#: ``asyncio`` and ``anyio`` (and their submodules) are banned in every product file except this one, which runs the stdio MCP server on them.
ASYNC_MODULES = {"asyncio", "anyio"}
ASYNC_FILE = "mcp_stdio.py"
#: In ``ASYNC_FILE`` any reference to one of these names (attribute, import, plain name, string) is an offender.
OPENER_NAMES = {
    "open_connection", "open_unix_connection", "create_connection", "create_unix_connection", "create_datagram_endpoint",
    "sock_connect", "connect_tcp", "connect_unix", "create_udp_socket", "create_connected_udp_socket", "connect_ex", "connect",
}
FORBIDDEN_MODULES_EVERYWHERE = {
    # other ways to a socket, a foreign call or the import machinery, and the HTTP/ASGI client and server stacks
    "_socket", "ctypes", "builtins", "httpcore", "h11", "httpx_sse", "uvicorn", "starlette", "mcp.client",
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
    if filename != ASYNC_FILE:
        banned = banned | ASYNC_MODULES
    if filename not in (LISTEN_ONLY_FILE, OUTBOUND_CLIENT_FILE):
        banned = banned | LISTEN_ONLY_MODULES
    elif filename == OUTBOUND_CLIENT_FILE:
        # The client may use only its own allowlist; the listening modules stay banned for it.
        banned = banned | (LISTEN_ONLY_MODULES - OUTBOUND_CLIENT_MODULES)
    return any(name == bad or name.startswith(bad + ".") for bad in banned)


def opener_references(tree: ast.AST, strings: bool = True) -> list[str]:
    """Every reference to a connection-opening name, however it is spelled: ``x.name``, ``from m import name``, a plain name, a string.

    ``strings=False`` leaves out string constants (the argument of a ``getattr``): outside the stdio transport a
    data table may hold the word ``connect`` (the ``KafkaConnect`` field table of ``manifest_check.py``).
    """
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in OPENER_NAMES:
            found.append(f".{node.attr}")
        elif isinstance(node, ast.Name) and node.id in OPENER_NAMES:
            found.append(node.id)
        elif isinstance(node, ast.alias) and node.name.split(".")[-1] in OPENER_NAMES:
            found.append(node.name)
        elif strings and isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in OPENER_NAMES:
            found.append(repr(node.value))
    return found


def forbidden_attributes(filename: str = "") -> set[str]:
    """The attribute calls banned in ``filename``: the outbound client alone is exempt from its allowlist."""
    if filename == OUTBOUND_CLIENT_FILE:
        return FORBIDDEN_ATTRIBUTES - OUTBOUND_CLIENT_ATTRIBUTES
    return FORBIDDEN_ATTRIBUTES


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
                if isinstance(func, ast.Attribute) and func.attr in forbidden_attributes(path.name):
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


def write_offenders(tree: ast.AST, filename: str = "") -> list[str]:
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
        if isinstance(func, ast.Attribute) and func.attr in forbidden_attributes(filename):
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
        offenders += [f"{path.name}: {n}" for n in write_offenders(tree, path.name)]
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


def test_network_and_tls_modules_are_banned_everywhere():
    for name in ("ssl", "ftplib", "smtplib", "poplib", "imaplib", "nntplib", "xmlrpc.client", "telnetlib"):
        assert is_forbidden(name, "core.py") and is_forbidden(name, LISTEN_ONLY_FILE), name


def test_asyncio_and_anyio_are_banned_in_every_file_but_the_stdio_transport():
    # ``mcp_stdio.py`` is built on them and is the one named exception; everywhere else they, and their submodules, are offenders.
    assert ASYNC_FILE == "mcp_stdio.py" and ASYNC_MODULES == {"asyncio", "anyio"}
    for name in ("asyncio", "asyncio.streams", "anyio", "anyio.to_thread", "anyio.abc"):
        for filename in ("core.py", "cli.py", LISTEN_ONLY_FILE, OUTBOUND_CLIENT_FILE, ""):
            assert is_forbidden(name, filename), (name, filename)
        assert not is_forbidden(name, ASYNC_FILE), name
    assert not is_forbidden("asyncio_like", "core.py") and not is_forbidden("anyiox", "core.py")
    importers = {p.name for p in SRC.rglob("*.py") if {n.split(".")[0] for n in imported_names(ast.parse(p.read_text(encoding="utf-8")))} & ASYNC_MODULES}
    assert importers == {ASYNC_FILE}


def test_the_outbound_client_does_not_import_asyncio_or_anyio():
    names = imported_names(ast.parse((SRC / OUTBOUND_CLIENT_FILE).read_text(encoding="utf-8")))
    assert {n.split(".")[0] for n in names} & ASYNC_MODULES == set()
    assert is_forbidden("asyncio", OUTBOUND_CLIENT_FILE) and is_forbidden("anyio.connect_tcp", OUTBOUND_CLIENT_FILE)


def test_the_stdio_transport_references_no_connection_opening_name():
    assert opener_references(ast.parse((SRC / ASYNC_FILE).read_text(encoding="utf-8"))) == []


def test_no_product_file_but_the_outbound_client_references_a_connection_opening_name():
    # Names, attributes and imports in every file; strings too in the stdio transport, which is built on asyncio.
    # Not applied to the strings of the other files: ``manifest_check.py`` has the table entry ``"connect"`` (a KafkaConnect field).
    offenders = []
    for path in sorted(SRC.rglob("*.py")):
        if path.name == OUTBOUND_CLIENT_FILE:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        offenders += [f"{path.name}: {n}" for n in opener_references(tree, strings=path.name == ASYNC_FILE)]
    assert offenders == []


def test_the_socket_foreign_call_and_client_stack_modules_are_banned_everywhere():
    for name in ("_socket", "ctypes", "ctypes.util", "builtins", "httpcore", "h11", "httpx_sse", "uvicorn", "starlette.routing", "mcp.client.stdio"):
        for filename in ("core.py", ASYNC_FILE, LISTEN_ONLY_FILE, OUTBOUND_CLIENT_FILE, ""):
            assert is_forbidden(name, filename), (name, filename)
    for name in ("mcp.server", "mcp.server.stdio", "mcp.server.lowlevel", "mcp.types"):
        assert not is_forbidden(name, ASYNC_FILE), name
    assert not is_forbidden("mcp.clientele", "core.py") and not is_forbidden("socket", OUTBOUND_CLIENT_FILE)
    assert [n for n in imported_names(ast.parse((SRC / ASYNC_FILE).read_text(encoding="utf-8"))) if is_forbidden(n, ASYNC_FILE)] == []
    assert opener_references(ast.parse("x = 'connect'"), strings=False) == [] and opener_references(ast.parse("x.connect")) == [".connect"]


def test_the_opener_reference_detector_detects_every_evasion_form():
    for source, expected in (
        ("from asyncio import open_connection\nopen_connection(h, p)", {"open_connection"}),
        ("import asyncio\nf = asyncio.open_connection\nf(h, p)", {".open_connection"}),
        ("import asyncio\ngetattr(asyncio, 'open_connection')", {"'open_connection'"}),
        ("import anyio\nawait anyio.connect_tcp(h, p)", {".connect_tcp"}),
        ("import anyio\nanyio.connect_unix(p)", {".connect_unix"}),
        ("from anyio import create_udp_socket as u", {"create_udp_socket"}),
        ("loop.sock_connect(s, a)", {".sock_connect"}),
        ("s.connect_ex(a)", {".connect_ex"}),
        ("s.connect(a)", {".connect"}),
        ("await loop.create_datagram_endpoint(f)", {".create_datagram_endpoint"}),
    ):
        assert expected <= set(opener_references(ast.parse(source))), source
    assert opener_references(ast.parse("import asyncio\nasyncio.get_running_loop()\nx = 'connected'")) == []


def _calls(tree: ast.AST) -> set[str]:
    """Every called attribute or plain name in ``tree``."""
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute):
                found.add(func.attr)
            elif isinstance(func, ast.Name):
                found.add(func.id)
    return found


def test_the_outbound_client_allowlist_is_narrow_and_filename_aware():
    # socket: only the two socket modules; http.client stays banned everywhere (the client is hand-written).
    assert not is_forbidden("socket", OUTBOUND_CLIENT_FILE) and not is_forbidden("socket", LISTEN_ONLY_FILE)
    for name in ("socket", "socketserver", "http.server"):
        assert is_forbidden(name, "core.py") and is_forbidden(name, "mcp_stdio.py"), name
    assert is_forbidden("socketserver", OUTBOUND_CLIENT_FILE) and is_forbidden("http.server", OUTBOUND_CLIENT_FILE)
    assert is_forbidden("http.client", OUTBOUND_CLIENT_FILE) and is_forbidden("http.client", LISTEN_ONLY_FILE)
    assert is_forbidden("http.client", "core.py")
    assert OUTBOUND_CLIENT_MODULES == {"socket"}
    for name in ("urllib", "urllib.request", "requests", "httpx", "ssl", "subprocess", "http.client", "asyncio", "anyio", *FORBIDDEN_MODULES_EVERYWHERE):
        assert is_forbidden(name, OUTBOUND_CLIENT_FILE), name
    # attribute calls: exempt only in the client, and only the allowlisted ones
    assert OUTBOUND_CLIENT_ATTRIBUTES == {"connect"}
    assert "connect" not in forbidden_attributes(OUTBOUND_CLIENT_FILE)
    for name in ("connect", "create_connection", "connect_ex", "sendto", "urlopen"):
        assert name in forbidden_attributes(LISTEN_ONLY_FILE) and name in forbidden_attributes("core.py") and name in forbidden_attributes(), name
    for name in ("create_connection", "connect_ex", "sendto", "urlopen", "write_text", "mkdir"):
        assert name in forbidden_attributes(OUTBOUND_CLIENT_FILE), name
    assert write_offenders(ast.parse("s.connect(a)"), OUTBOUND_CLIENT_FILE) == []
    assert write_offenders(ast.parse("s.connect(a)"), LISTEN_ONLY_FILE) == [".connect"]
    assert write_offenders(ast.parse("s.connect(a)"), "core.py") == [".connect"]
    assert write_offenders(ast.parse("s.connect(a)")) == [".connect"]
    assert write_offenders(ast.parse("socket.create_connection(a)"), OUTBOUND_CLIENT_FILE) == [".create_connection"]
    assert write_offenders(ast.parse("s.sendto(b, a)"), OUTBOUND_CLIENT_FILE) == [".sendto"]
    assert (SRC / OUTBOUND_CLIENT_FILE).exists()


def test_the_outbound_client_has_no_listening_dns_or_side_channel_call():
    tree = ast.parse((SRC / OUTBOUND_CLIENT_FILE).read_text(encoding="utf-8"))
    banned_calls = {"bind", "listen", "accept", "getaddrinfo", "gethostbyname", "gethostbyname_ex", "create_connection", "connect_ex", "sendto", "urlopen", "print", "open"}
    assert _calls(tree) & banned_calls == set()
    banned_imports = {"os", "ssl", "urllib", "logging", "http", "subprocess", "posix"}
    assert {n.split(".")[0] for n in imported_names(tree)} & banned_imports == set()
    assert "connect" in _calls(tree) and "socket" in imported_names(tree)  # the allowlist is really used


def test_the_listening_transport_stays_listen_only():
    tree = ast.parse((SRC / LISTEN_ONLY_FILE).read_text(encoding="utf-8"))
    assert not any(n == "http.client" or n.startswith("http.client.") for n in imported_names(tree))
    assert "connect" not in _calls(tree)
    # the detector detects
    assert "connect" in _calls(ast.parse("import socket\nsocket.socket().connect(('x', 1))"))
    assert "getaddrinfo" in _calls(ast.parse("socket.getaddrinfo(h, 1)"))



# ----------------------------------------------------------------------------------- the judge client import

JUDGE_CLIENT_MODULE = "judge_loopback"
JUDGE_CLIENT_IMPORTER = "cli.py"


def judge_client_imports(tree: ast.AST) -> list[tuple[ast.AST, bool]]:
    """Every import of the judge client module in ``tree``, each with whether it sits inside a function body."""
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}

    def inside_function(node: ast.AST) -> bool:
        while node in parents:
            node = parents[node]
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return True
        return False

    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            hit = any(alias.name.split(".")[-1] == JUDGE_CLIENT_MODULE for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            hit = (node.module or "").split(".")[-1] == JUDGE_CLIENT_MODULE or any(alias.name == JUDGE_CLIENT_MODULE for alias in node.names)
        else:
            continue
        if hit:
            found.append((node, inside_function(node)))
    return found


def test_only_the_command_line_imports_the_judge_client_and_only_inside_a_function():
    importers = {}
    for path in sorted(SRC.rglob("*.py")):
        imports = judge_client_imports(ast.parse(path.read_text(encoding="utf-8"), filename=str(path)))
        if imports:
            importers[path.name] = imports
    assert set(importers) == {JUDGE_CLIENT_IMPORTER}
    assert importers[JUDGE_CLIENT_IMPORTER] and all(inside for _, inside in importers[JUDGE_CLIENT_IMPORTER])
    # the detector detects
    assert [inside for _, inside in judge_client_imports(ast.parse("from .judge_loopback import X\ndef f():\n    from . import judge_loopback\n"))] == [False, True]
    assert [inside for _, inside in judge_client_imports(ast.parse("import ksre_verifier.judge_loopback\nclass C:\n    def m(self):\n        import ksre_verifier.judge_loopback as j\n"))] == [False, True]
    assert judge_client_imports(ast.parse("from .judge import X\nimport json")) == []


def test_the_asyncio_openers_are_banned_everywhere_including_the_outbound_client():
    names = ("open_connection", "open_unix_connection", "sock_connect", "create_unix_connection", "create_datagram_endpoint", "create_unix_server")
    for name in names:
        assert name in FORBIDDEN_ATTRIBUTES
        for filename in ("core.py", "mcp_stdio.py", LISTEN_ONLY_FILE, OUTBOUND_CLIENT_FILE, ""):
            assert name in forbidden_attributes(filename), (name, filename)
        assert write_offenders(ast.parse(f"await asyncio.{name}(a)"), OUTBOUND_CLIENT_FILE) == [f".{name}"]
        assert write_offenders(ast.parse(f"loop.{name}(a)"), "mcp_stdio.py") == [f".{name}"]
    assert {n.split(".")[0] for n in imported_names(ast.parse((SRC / "mcp_stdio.py").read_text(encoding="utf-8")))} >= {"asyncio"}
