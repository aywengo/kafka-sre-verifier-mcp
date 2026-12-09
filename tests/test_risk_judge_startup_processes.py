"""Judge flag validation through the real CLI process (``python -m ksre_verifier``), on both transports."""

from __future__ import annotations

import subprocess

import pytest

from judge_fake import FakeJudge
from risk_support import det_result, request
from transport_harness import HttpServer, RawStdio, _environment, cli_command

USAGE = "usage error: see --help\n"
REFUSAL = "refusing to start: the judge URL must be a plain http loopback URL\n"
GOOD_URL = "http://127.0.0.1:8080/v1"
MODEL = "judge-small"


def transport(name: str) -> list[str]:
    return ["--transport", name] + (["--port", "0"] if name == "http" else [])


def run_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(cli_command(*args), capture_output=True, text=True, timeout=60, env=_environment(), stdin=subprocess.DEVNULL)


@pytest.mark.parametrize("name", ["stdio", "http"])
@pytest.mark.parametrize("url", [
    "http://" + "192.0.2.1:8080/v1", "https://127.0.0.1:8080/v1", "http://user:pw@127.0.0.1:8080/v1", "http://127.0.0.1.example.org/v1",
])
def test_a_rejected_judge_url_exits_2_with_the_static_line_and_is_never_echoed(name, url):
    done = run_cli(*transport(name), "--enable-risk-judge", "--judge-url", url, "--judge-model", MODEL)
    assert done.returncode == 2 and done.stderr == REFUSAL and done.stdout == ""
    for part in ("192.0.2.1", "example.org", "user", "pw@", "https", MODEL):
        assert part not in done.stdout + done.stderr


@pytest.mark.parametrize("name", ["stdio", "http"])
@pytest.mark.parametrize("extra", [
    ["--judge-url", GOOD_URL], ["--judge-model", MODEL], ["--judge-timeout-ms", "500"], ["--judge-url", GOOD_URL, "--judge-model", MODEL],
    ["--enable-risk-judge"], ["--enable-risk-judge", "--judge-url", GOOD_URL], ["--enable-risk-judge", "--judge-model", MODEL],
])
def test_judge_flags_without_the_enable_flag_or_the_enable_flag_alone_are_a_usage_error(name, extra):
    done = run_cli(*transport(name), *extra)
    assert done.returncode == 2 and done.stderr == USAGE and done.stdout == ""


@pytest.mark.parametrize("timeout", ["49", "30001"])
def test_a_judge_timeout_outside_the_range_is_a_usage_error(timeout):
    done = run_cli(*transport("stdio"), "--enable-risk-judge", "--judge-url", GOOD_URL, "--judge-model", MODEL, "--judge-timeout-ms", timeout)
    assert done.returncode == 2 and done.stderr == USAGE and done.stdout == ""


@pytest.mark.parametrize("timeout", ["50", "30000"])
def test_the_range_limits_start_and_stop_cleanly_on_both_transports(timeout, tmp_path):
    with FakeJudge() as fake:
        flags = ["--enable-risk-judge", "--judge-url", fake.url, "--judge-model", MODEL, "--judge-timeout-ms", timeout]
        server = HttpServer(tmp_path, "http", cli_command(*transport("http"), *flags))
        try:
            status, _, raw = server.post_json("/v1/evaluate-risk", request(det_result("block", "tool-execution")))
            assert status == 200 and b'"not-reviewed"' in raw
        finally:
            assert server.stop() == 0
        stdio = RawStdio(tmp_path, "stdio", cli_command(*transport("stdio"), *flags))
        try:
            stdio.initialize()
            reply = stdio.call("evaluate_risk", request(det_result("block", "tool-execution")))
            assert reply["result"]["structuredContent"]["details"]["judge"]["status"] == "not-reviewed"
        finally:
            assert stdio.finish() == 0
        assert fake.request_count == 0  # starting opens no connection
