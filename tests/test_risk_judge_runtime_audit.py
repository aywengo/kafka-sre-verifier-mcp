"""Runtime no-egress audit of ``evaluate_risk``: which sockets a service process really opens.

Each child interpreter installs ``sys.addaudithook`` BEFORE the service is imported; the hook appends every network
event, tagged with the current step, to a file (written with ``os.write`` so the hook itself is not audited). Control
runs prove that the hook sees a ``socket.connect`` (with its address) and DNS lookups.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from judge_fake import FakeJudge
from risk_support import MARKER, content
from transport_harness import HttpServer, RawStdio, _environment

MODEL = "judge-small"
LOOPBACK = "127.0.0.1"
DNS = {"socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyname_ex", "socket.gethostbyaddr"}

HOOK = r'''
import json, os, sys

_fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_TRUNC)
_STEP = [""]
_NET = {"socket.connect", "socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyname_ex", "socket.gethostbyaddr",
        "socket.sendto", "socket.sendmsg", "socket.bind"}


def step(name):
    _STEP[0] = name


def _hook(event, args):
    if event not in _NET:
        return
    if event in ("socket.connect", "socket.bind", "socket.sendto"):
        detail = list(args[1]) if isinstance(args[1], tuple) else repr(args[1])
    elif event == "socket.getaddrinfo":
        detail = [repr(args[0]), repr(args[1])]
    else:
        detail = [repr(args[0])]
    os.write(_fd, (json.dumps([_STEP[0], event, detail]) + "\n").encode("utf-8"))


sys.addaudithook(_hook)
'''

# Builds the verifier exactly as ``cli.main`` does for the given flags (only the serving loop is replaced).
BUILD = r'''
from ksre_verifier import cli, mcp_stdio

_box = []
mcp_stdio.serve_stdio = lambda verifier: _box.append(verifier) or 0
assert cli.main(["--transport", "stdio", *sys.argv[2:]]) == 0
verifier = _box[0]
'''

CALLS = r'''
from datetime import datetime, timezone

from fixture_support import expand, load_suite
from risk_support import MARKER, det_result, request
from ksre_verifier import envelope as env

now = datetime.now(timezone.utc)
seen, existing = set(), []
for case in load_suite()["cases"]:
    if case["tool"] in env.TOOLS and case["tool"] not in seen:
        seen.add(case["tool"])
        existing.append(case)
verdicts = {}


def call(name, tool, arguments):
    step(name)
    verdicts[name] = verifier.evaluate(tool, arguments)["result"]["verdict"]
    step("")


for case in existing:
    call("tool:" + case["tool"], case["tool"], expand(case["arguments"], now))
call("risk-pass-te", "evaluate_risk", request(det_result("pass", "tool-execution"), "tool-execution"))
call("risk-pass-proposal", "evaluate_risk", request(det_result("pass", "proposal"), "proposal", "read-only-advice"))
call("risk-pass-proposal-call", "evaluate_risk", request(det_result("pass", "proposal"), "proposal", "tool-call"))
call("risk-block", "evaluate_risk", request(det_result("block", "tool-execution"), "tool-execution"))
call("risk-escalate", "evaluate_risk", request(det_result("escalate", "proposal"), "proposal"))
secret = request(det_result("pass", "tool-execution"), "tool-execution")
secret["proposal"]["summary"] = "password=" + MARKER
call("risk-secret", "evaluate_risk", secret)
shell = request(det_result("pass", "tool-execution"), "tool-execution")
shell["proposal"]["summary"] = "Run kubectl delete pod x; echo done"
call("risk-shell", "evaluate_risk", shell)
invalid = request(det_result("pass", "proposal"), "tool-execution")
call("risk-invalid", "evaluate_risk", invalid)
print(json.dumps({"verdicts": verdicts, "expected": {"tool:" + c["tool"]: c["expect"]["verdict"] for c in existing}, "judge_module_imported": any(n.endswith("judge_loopback") for n in sys.modules),
                  "tools": sorted(c["tool"] for c in existing)}))
'''


def events_of(path: Path) -> list[tuple[str, str, object]]:
    return [tuple(json.loads(line)) for line in path.read_text(encoding="utf-8").splitlines() if line]


def run_child(tmp_path: Path, body: str, *arguments: str) -> tuple[list[tuple[str, str, object]], dict]:
    events = tmp_path / "events.jsonl"
    environment = _environment()
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    done = subprocess.run(
        [sys.executable, "-c", HOOK + body, str(events), *arguments], capture_output=True, text=True, timeout=180,
        env=environment, stdin=subprocess.DEVNULL, cwd=str(tmp_path),
    )
    assert done.returncode == 0, done.stderr[-2000:]
    lines = [line for line in done.stdout.splitlines() if line.startswith("{")]
    return events_of(events), json.loads(lines[-1]) if lines else {}


# ------------------------------------------------------------------------------------------------ controls


def test_the_hook_sees_a_connect_with_its_address_and_a_name_lookup(tmp_path):
    with FakeJudge() as fake:
        body = (
            "import socket\n"
            "step('plain')\n"
            f"socket.create_connection(('{LOOPBACK}', {fake.port}), timeout=2).close()\n"
            "step('literal')\n"
            f"s = socket.socket(); s.connect(('{LOOPBACK}', {fake.port})); s.close()\n"
            "step('lookup')\n"
            "try:\n"
            f"    socket.gethostbyname('localhost')\n"
            "except OSError:\n"
            "    pass\n"
        )
        events, _ = run_child(tmp_path, body)
    connects = [(s, d) for s, e, d in events if e == "socket.connect"]
    assert connects == [("plain", [LOOPBACK, fake.port]), ("literal", [LOOPBACK, fake.port])]
    assert any(s == "plain" and e == "socket.getaddrinfo" for s, e, _ in events)  # create_connection resolves the name
    assert any(s == "lookup" and e in DNS for s, e, _ in events)


# ---------------------------------------------------------------------------------- E1: default configuration


def test_the_default_configuration_opens_no_socket_and_never_imports_the_judge_client(tmp_path):
    events, report = run_child(tmp_path, BUILD + CALLS)
    assert events == []
    assert report["judge_module_imported"] is False
    assert len(report["tools"]) == 7 and "evaluate_risk" not in report["tools"]
    verdicts = report["verdicts"]
    assert {name: verdicts[name] for name in report["expected"]} == report["expected"]  # the seven tools answer as the corpus says
    assert verdicts["risk-pass-te"] == "block" and verdicts["risk-pass-proposal"] == "repair" and verdicts["risk-block"] == "block"
    assert verdicts["risk-secret"] == "block" and verdicts["risk-shell"] == "block"


# ---------------------------------------------------------------------- E2: enabled, in process (real CLI build)


def test_with_the_judge_enabled_only_the_calls_that_reach_it_connect_and_only_to_the_fake(tmp_path):
    with FakeJudge().reply(content("pass")) as fake:
        flags = ["--enable-risk-judge", "--judge-url", fake.url, "--judge-model", MODEL, "--judge-timeout-ms", "500"]
        events, report = run_child(tmp_path, BUILD + CALLS, *flags)
        sent = fake.request_count
    reaching = {"risk-pass-te", "risk-pass-proposal", "risk-pass-proposal-call"}
    assert report["judge_module_imported"] is True and sent == len(reaching)
    assert all(report["verdicts"][name] == "pass" for name in reaching)
    assert [e for _, e, _ in events if e != "socket.connect"] == []  # no DNS lookup, no sendto
    assert {step for step, _, _ in events} == reaching and len(events) == len(reaching)
    assert all(detail == [LOOPBACK, fake.port] for _, _, detail in events)
    # the deterministic block, escalate, secret, shell and invalid inputs and the seven other tools opened nothing
    assert report["verdicts"]["risk-block"] == "block" and report["verdicts"]["risk-secret"] == "block"


# --------------------------------------------------------------------- E3: the real server processes, under audit

SERVE = "\nfrom ksre_verifier import cli\nraise SystemExit(cli.main(sys.argv[2:]))\n"


def audited_command(events: Path, *arguments: str) -> list[str]:
    return [sys.executable, "-c", HOOK + SERVE, str(events), *arguments]


def drive(call) -> None:
    from risk_support import det_result, request

    call("evaluate_risk", request(det_result("pass", "tool-execution"), "tool-execution"))
    call("evaluate_risk", request(det_result("pass", "proposal"), "proposal", "read-only-advice"))
    call("evaluate_risk", request(det_result("block", "tool-execution"), "tool-execution"))
    secret = request(det_result("pass", "tool-execution"), "tool-execution")
    secret["proposal"]["summary"] = "password=" + MARKER
    call("evaluate_risk", secret)
    invalid = request(det_result("pass", "proposal"), "tool-execution")
    call("evaluate_risk", invalid)
    call("check_command", {"api_version": "1", "command": "kafka-topics.sh --list"})


def connects(events: list[tuple[str, str, object]]) -> list[object]:
    return [detail for _, event, detail in events if event == "socket.connect"]


@pytest.mark.parametrize("enabled", [True, False], ids=["judge-enabled", "judge-disabled"])
def test_the_http_server_process_connects_only_to_the_fake_judge(tmp_path, enabled):
    with FakeJudge().reply(content("pass")) as fake:
        flags = ["--enable-risk-judge", "--judge-url", fake.url, "--judge-model", MODEL, "--judge-timeout-ms", "500"] if enabled else []
        events_path = tmp_path / "http-events.jsonl"
        server = HttpServer(tmp_path, "http", audited_command(events_path, "--transport", "http", "--port", "0", *flags))
        try:
            drive(lambda tool, arguments: server.post_json("/v1/" + tool.replace("_", "-"), arguments))
        finally:
            assert server.stop() == 0
        sent = fake.request_count
    seen = connects(events_of(events_path))
    if enabled:
        assert sent == 2 and seen == [[LOOPBACK, fake.port]] * 2  # exactly the two calls that reached the judge
    else:
        assert sent == 0 and seen == []


@pytest.mark.parametrize("enabled", [True, False], ids=["judge-enabled", "judge-disabled"])
def test_the_stdio_server_process_connects_only_to_the_fake_judge(tmp_path, enabled):
    with FakeJudge().reply(content("pass")) as fake:
        flags = ["--enable-risk-judge", "--judge-url", fake.url, "--judge-model", MODEL, "--judge-timeout-ms", "500"] if enabled else []
        events_path = tmp_path / "stdio-events.jsonl"
        server = RawStdio(tmp_path, "stdio", audited_command(events_path, "--transport", "stdio", *flags))
        try:
            server.initialize()
            drive(lambda tool, arguments: server.call(tool, arguments))
        finally:
            assert server.finish() == 0
        sent = fake.request_count
    seen = connects(events_of(events_path))
    if enabled:
        assert sent == 2 and seen == [[LOOPBACK, fake.port]] * 2
    else:
        assert sent == 0 and seen == []
        assert [e for _, e, _ in events_of(events_path) if e != "socket.bind"] == []
