"""No file under src/ksre_verifier/ may import a network, process or forbidden ontology module."""

from __future__ import annotations

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "src" / "ksre_verifier"

FORBIDDEN_MODULES = {
    "subprocess", "urllib", "http.client", "requests", "httpx",
    "ksre.drift", "ksre.cli", "ksre.validate", "ksre.config_invariants", "ksre.parity",
}
#: The only ontology modules product code may import (all read packaged files only).
ALLOWED_KSRE_MODULES = {"ksre", "ksre.actions", "ksre.causal", "ksre.ownership", "ksre.verdicts", "ksre.bundle", "ksre.schemas"}
FORBIDDEN_CALLS = {
    ("os", "system"), ("os", "popen"), ("os", "execv"), ("os", "spawnv"), ("os", "fork"),
    ("os", "remove"), ("os", "unlink"), ("os", "rmdir"), ("os", "rename"), ("os", "replace"),
}
#: Listening-only modules, permitted solely in the HTTP transport module.
LISTEN_ONLY_MODULES = {"http.server", "socketserver", "socket"}
LISTEN_ONLY_FILE = "http_loopback.py"
FORBIDDEN_ATTRIBUTES = {"write_text", "write_bytes", "connect", "connect_ex", "create_connection", "sendto", "urlopen"}
FORBIDDEN_MODULES_EVERYWHERE = {"shutil", "tempfile", "ftplib", "smtplib", "telnetlib", "multiprocessing"}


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
                    # open() is only used to read the collectors document; nothing may open a file for writing.
                    if func.id == "open":
                        modes = [a.value for a in node.args[1:2] if isinstance(a, ast.Constant)]
                        modes += [k.value.value for k in node.keywords if k.arg == "mode" and isinstance(k.value, ast.Constant)]
                        if any(set(str(m)) & set("wax+") for m in modes):
                            offenders.append(f"{path.name}: open for writing")
                    else:
                        offenders.append(f"{path.name}: {func.id}")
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
        "bad = [m for m in ('ksre.drift', 'ksre.cli', 'ksre.validate', 'ksre.config_invariants', 'ksre.parity') if m in sys.modules]\n"
        "print(bad)\n"
    )
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=180)
    assert result.returncode == 0 and result.stdout.strip() == "[]", result.stderr[-300:]
