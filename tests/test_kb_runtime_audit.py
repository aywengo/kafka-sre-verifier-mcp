"""Runtime audit of the knowledge base: loading and lookups make no network call and write nothing.

A subprocess installs ``sys.addaudithook`` BEFORE the service is imported, builds the knowledge base from the two
committed fixture directories, runs lookups on both tools and reports every forbidden event. Reading is allowed.
Control runs prove that the hook sees a write-mode open, write flags, a socket connect and the other listed events.
"""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from kb_support import FIXTURE_BUNDLE, ROOT
from transport_harness import _environment

FIXTURE_OVERLAY = ROOT / "tests" / "fixtures" / "kb" / "overlay"

HOOK = r'''
import json, os, sys

WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
EXACT = {
    "socket.connect", "socket.bind", "socket.getaddrinfo", "socket.gethostbyname", "socket.sendto",
    "os.remove", "os.rename", "os.mkdir", "os.rmdir", "os.symlink", "os.link", "os.chmod", "os.chown",
    "os.truncate", "os.system", "os.posix_spawn", "os.fork", "os.forkpty", "os.mkfifo", "os.mknod",
    "os.utime", "os.chflags", "os.lchown", "os.lchmod", "subprocess.Popen", "ctypes.dlopen",
}
PREFIXES = ("shutil.", "os.exec", "os.spawn")
violations = []
reads = [0]


def record(entry):
    violations.append(entry)
    sys.stdout.write("VIOLATION " + json.dumps(entry) + "\n")  # eager: an exec replaces the process image
    sys.stdout.flush()


def writes(mode, flags):
    if isinstance(mode, str) and any(c in mode for c in "wax+"):
        return True
    return isinstance(flags, int) and bool(flags & WRITE_FLAGS)


def hook(event, args):
    if event == "open":
        path, mode, flags = args[0], args[1], args[2]
        if writes(mode, flags):
            record(["open-for-write", mode if isinstance(mode, str) else None, flags if isinstance(flags, int) else None])
        else:
            reads[0] += 1
    elif event in EXACT or event.startswith(PREFIXES):
        record([event])


sys.addaudithook(hook)
'''

LOOKUPS = r'''
import sys
sys.path.insert(0, sys.argv[3])
from ksre_verifier.core import Verifier
from ksre_verifier.kb import KnowledgeBase

from ksre_verifier.kb import load_knowledge_base

kb = KnowledgeBase.from_paths(sys.argv[1], sys.argv[2])
verifier = Verifier(kb=kb)
startup = Verifier(kb=load_knowledge_base(sys.argv[1], sys.argv[2]))  # the CLI's own startup path
A = {"api_version": "1"}
requests = [
    ("lookup_fact_frames", A | {"component": "kafka"}),
    ("lookup_fact_frames", A | {"component": "kafka", "version": "4.3.2", "limit": 2}),
    ("lookup_fact_frames", A | {"symptom": "ksre:symptom/urp-spike"}),
    ("lookup_fact_frames", A | {"component": "kafka", "version": "9.9.9"}),
    ("lookup_kb", A | {"query": "min.insync.replicas"}),
    ("lookup_kb", A | {"query": "under replicated partitions", "limit": 3}),
    ("lookup_kb", A | {"query": "nothing matches zzqq"}),
    ("lookup_kb", A | {"query": "replicas > 3"}),
    ("lookup_kb", A | {"query": "isr", "expected_kb_manifest_sha256": "0" * 64}),
]
verdicts = [verifier.evaluate(tool, arguments)["result"]["verdict"] for tool, arguments in requests]
startup_verdicts = [startup.evaluate(tool, arguments)["result"]["verdict"] for tool, arguments in requests]
report = {
    "verdicts": verdicts,
    "startup_verdicts": startup_verdicts,
    "kafka_sre_rag_imported": "kafka_sre_rag" in sys.modules,
    "violations": violations,
    "reads": reads[0],
}
print(json.dumps(report))
'''


def run_audited(body: str, *arguments: str, cwd: Path | None = None) -> tuple[list[list], dict | None]:
    """Run ``HOOK + body`` in a fresh interpreter (the hook cannot reach this process).

    Returns the violations the hook printed and the final JSON report line, if the body printed one.
    """
    environment = _environment()
    environment["PYTHONDONTWRITEBYTECODE"] = "1"  # the import machinery must not write __pycache__ files
    result = subprocess.run(
        [sys.executable, "-c", HOOK + body, *arguments], capture_output=True, text=True, timeout=180,
        env=environment, stdin=subprocess.DEVNULL, cwd=str(cwd) if cwd else None,
    )
    assert result.returncode == 0, result.stderr[-2000:]
    lines = result.stdout.splitlines()
    violations = [json.loads(line[len("VIOLATION "):]) for line in lines if line.startswith("VIOLATION ")]
    reports = [json.loads(line) for line in lines if line.startswith("{")]
    return violations, (reports[-1] if reports else None)


def test_loading_and_lookups_make_no_network_call_and_no_write():
    violations, report = run_audited(LOOKUPS, str(FIXTURE_BUNDLE), str(FIXTURE_OVERLAY), str(ROOT / "src"))
    assert violations == []
    assert report["violations"] == []
    assert report["verdicts"] == ["pass", "pass", "pass", "repair", "pass", "pass", "repair", "block", "repair"]
    assert report["startup_verdicts"] == report["verdicts"]  # ``load_knowledge_base`` ran under the same hook
    assert report["kafka_sre_rag_imported"] is False
    assert report["reads"] > 20  # the hook was live: every fixture file was opened for reading


CONTROL_PRELUDE = """
import os, shutil, socket, subprocess, sys
target, port = sys.argv[1], int(sys.argv[2])
try:
"""

CONTROLS = {
    "open-write": "open(target, 'w').close()",
    "open-append": "open(target, 'a').close()",
    "open-exclusive": "open(target + '.new', 'x').close()",
    "open-update": "open(target, 'r+').close()",
    "open-binary-write": "open(target, 'wb').close()",
    "os-open-create": "os.close(os.open(target, os.O_WRONLY | os.O_CREAT))",
    "os-open-read-write": "os.close(os.open(target, os.O_RDWR))",
    "os-open-truncate": "os.close(os.open(target, os.O_RDONLY | os.O_TRUNC))",
    "os-open-append": "os.close(os.open(target, os.O_RDONLY | os.O_APPEND))",
    "connect": "socket.create_connection(('127.0.0.1', port), timeout=2)",
    "bind": "s = socket.socket(); s.bind(('127.0.0.1', 0)); s.close()",
    "getaddrinfo": "socket.getaddrinfo('127.0.0.1', port)",
    "remove": "os.remove(target + '.gone')",
    "rename": "os.rename(target, target + '.moved')",
    "mkdir": "os.mkdir(target + '.dir')",
    "rmdir": "os.rmdir(target + '.dir')",
    "symlink": "os.symlink(target, target + '.link')",
    "link": "os.link(target, target + '.hard')",
    "chmod": "os.chmod(target, 0o600)",
    "chown": "os.chown(target, -1, -1)",
    "truncate": "os.truncate(target, 0)",
    "shutil-copy": "shutil.copyfile(target, target + '.copy')",
    "popen": "subprocess.Popen([sys.executable, '-c', 'pass']).wait()",
    "system": "os.system('true')",
    "execv": "os.execv(sys.executable, [sys.executable, '-c', 'pass'])",
    "posix-spawn": "os.waitpid(os.posix_spawn(sys.executable, [sys.executable, '-c', 'pass'], os.environ), 0)",
    "fork": "pid = os.fork()\nif pid == 0:\n    os._exit(0)\nos.waitpid(pid, 0)",
}
EXPECTED_EVENT = {
    "connect": "socket.connect", "bind": "socket.bind", "getaddrinfo": "socket.getaddrinfo", "remove": "os.remove",
    "rename": "os.rename", "mkdir": "os.mkdir", "rmdir": "os.rmdir", "symlink": "os.symlink", "link": "os.link",
    "chmod": "os.chmod", "chown": "os.chown", "truncate": "os.truncate", "shutil-copy": "shutil.copyfile",
    "popen": "subprocess.Popen", "system": "os.system", "execv": "os.exec", "posix-spawn": "os.posix_spawn",
    "fork": "os.fork",
}


def control_body(code: str) -> str:
    return CONTROL_PRELUDE + textwrap.indent(code, "    ") + "\nexcept OSError:\n    pass\n"


def free_port() -> int:
    """A loopback port that nothing listens on (it was bound and released just now)."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@pytest.mark.parametrize("name", sorted(CONTROLS))
def test_the_hook_reports_each_forbidden_event(name, tmp_path):
    target = tmp_path / "control.txt"
    target.write_text("x", encoding="utf-8")
    (tmp_path / "control.txt.dir").mkdir()
    violations, _ = run_audited(control_body(CONTROLS[name]), str(target), str(free_port()), cwd=tmp_path)
    assert violations, f"the audit hook did not report the {name} control"
    if name in EXPECTED_EVENT:
        assert any(v[0].startswith(EXPECTED_EVENT[name]) for v in violations), violations
    else:
        assert violations[0][0] == "open-for-write"


def test_reading_alone_is_not_a_violation(tmp_path):
    target = tmp_path / "control.txt"
    target.write_text("x", encoding="utf-8")
    code = (
        "open(target).read()\nopen(target, 'rb').read()\nos.close(os.open(target, os.O_RDONLY | os.O_NOFOLLOW))\n"
        "list(os.scandir(os.path.dirname(target)))\nprint(json.dumps({'reads': reads[0]}))"
    )
    violations, report = run_audited(control_body(code), str(target), "1", cwd=tmp_path)
    assert violations == [] and report["reads"] >= 3
