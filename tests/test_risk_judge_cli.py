"""The command line of the optional risk judge: flag validation, construction, and no import without the flag."""

from __future__ import annotations

import json
import logging
import subprocess
import sys
import threading
import warnings

import pytest

from judge_fake import MODEL, FakeJudge
from risk_support import det_result, request
from transport_harness import _environment
from ksre_verifier import cli

USAGE = "usage error: see --help\n"
REFUSAL = "refusing to start: the judge URL must be a plain http loopback URL\n"
GOOD_URL = "http://127.0.0.1:8080/v1"
ENABLE = ["--enable-risk-judge", "--judge-url", GOOD_URL, "--judge-model", "some-model"]


@pytest.fixture
def served(monkeypatch):
    """Both servers are replaced, so that ``cli.main`` returns after construction; the verifiers it would serve are recorded."""
    from ksre_verifier import http_loopback, mcp_stdio

    seen = []
    monkeypatch.setattr(mcp_stdio, "serve_stdio", lambda verifier: seen.append(verifier) or 0)
    monkeypatch.setattr(http_loopback, "serve_http", lambda verifier, host, port, commit_verified=False: seen.append(verifier) or 0)
    saved = (logging.root.manager.disable, logging.lastResort, list(logging.root.handlers), warnings.filters[:], warnings.showwarning,
             threading.excepthook, sys.unraisablehook)
    yield seen
    logging.disable(saved[0])
    logging.lastResort = saved[1]
    logging.root.handlers[:] = saved[2]
    warnings.filters[:] = saved[3]
    warnings.showwarning = saved[4]
    threading.excepthook = saved[5]
    sys.unraisablehook = saved[6]


def transport(name: str) -> list[str]:
    return ["--transport", name] + (["--port", "0"] if name == "http" else [])


def usage_error(argv, served, capsys) -> None:
    with pytest.raises(SystemExit) as raised:
        cli.main(argv, self_check=lambda: None)
    captured = capsys.readouterr()
    assert raised.value.code == 2 and captured.err == USAGE and captured.out == "" and served == []


@pytest.mark.parametrize("name", ["stdio", "http"])
@pytest.mark.parametrize("extra", [
    ["--judge-url", GOOD_URL], ["--judge-model", "some-model"], ["--judge-timeout-ms", "500"],
    ["--judge-url", GOOD_URL, "--judge-model", "some-model"], ["--judge-url", GOOD_URL, "--judge-model", "some-model", "--judge-timeout-ms", "500"],
    ["--judge-timeout-ms", "abc"], ["--judge-url", ""],
])
def test_a_judge_flag_without_the_enable_flag_is_a_usage_error(name, extra, served, capsys):
    usage_error([*transport(name), *extra], served, capsys)


@pytest.mark.parametrize("name", ["stdio", "http"])
@pytest.mark.parametrize("extra", [
    ["--enable-risk-judge"], ["--enable-risk-judge", "--judge-url", GOOD_URL], ["--enable-risk-judge", "--judge-model", "some-model"],
    ["--enable-risk-judge", "--judge-timeout-ms", "500"], ["--enable-risk-judge", "--judge-model", "some-model", "--judge-timeout-ms", "500"],
    ["--enable-risk-judge", "--judge-url", GOOD_URL, "--judge-timeout-ms", "500"],
])
def test_enabling_without_a_url_or_without_a_model_is_a_usage_error(name, extra, served, capsys):
    usage_error([*transport(name), *extra], served, capsys)


@pytest.mark.parametrize("timeout", ["49", "30001", "0", "-1", "-50", "abc", "", "1.5", "2000ms", "99999999999999999999"])
def test_a_timeout_outside_50_to_30000_is_a_usage_error_that_echoes_nothing(timeout, served, capsys):
    usage_error([*transport("stdio"), *ENABLE, "--judge-timeout-ms", timeout], served, capsys)


@pytest.mark.parametrize("model", ["", " ", "a b", "-x", "x" * 201, "x\ny", "mod;el", "mo$del", "\u00e9"])
def test_a_bad_model_name_is_a_usage_error_that_echoes_nothing(model, served, capsys):
    usage_error([*transport("stdio"), "--enable-risk-judge", "--judge-url", GOOD_URL, "--judge-model", model], served, capsys)


@pytest.mark.parametrize("name", ["stdio", "http"])
@pytest.mark.parametrize("url", [
    "http://" + "192.0.2.1:8080/v1", "https://127.0.0.1:8080/v1", "http://user@127.0.0.1:8080/v1", "http://127.0.0.1.example.org/v1",
    "http://example.org/v1", "http://0.0.0.0:8080/v1", "http://127.0.0.2:8080/v1", "http://[::ffff:127.0.0.1]:8080/v1",
    "ftp://127.0.0.1/v1", "127.0.0.1:8080/v1", "http://127.0.0.1:0/v1", "http://127.0.0.1:99999/v1", "http://127.0.0.1:8080/v1?x=1",
    "http://127.0.0.1:8080/v1#x", "http://127.0.0.1:8080/../v1", "http://127.0.0.1:8080/v1 ", "", "http://",
])
def test_a_rejected_judge_url_exits_2_with_the_static_line_and_the_url_is_never_echoed(name, url, served, capsys):
    code = cli.main([*transport(name), "--enable-risk-judge", "--judge-url", url, "--judge-model", "some-model"], self_check=lambda: None)
    captured = capsys.readouterr()
    assert code == 2 and captured.err == REFUSAL and captured.out == "" and served == []
    for part in ("192.0.2.1", "example.org", "user@", "ftp", "0.0.0.0", "127.0.0.2", "99999", "some-model"):
        assert part not in captured.err


def test_a_non_loopback_listen_host_is_still_refused_first(served, capsys):
    code = cli.main(["--transport", "http", "--host", "192.0.2.1", *ENABLE], self_check=lambda: None)
    assert code == 2 and capsys.readouterr().err == "refusing to start: only loopback addresses are allowed\n" and served == []


@pytest.mark.parametrize("name", ["stdio", "http"])
@pytest.mark.parametrize("timeout,expected", [(None, 2000), ("50", 50), ("30000", 30000), ("750", 750)])
def test_a_valid_configuration_constructs_the_verifier_with_that_judge_and_opens_no_connection(name, timeout, expected, served, capsys):
    with FakeJudge() as fake:
        extra = [] if timeout is None else ["--judge-timeout-ms", timeout]
        argv = [*transport(name), "--enable-risk-judge", "--judge-url", fake.url, "--judge-model", MODEL, *extra]
        assert cli.main(argv, self_check=lambda: None) == 0
        captured = capsys.readouterr()
        (verifier,) = served
        assert (verifier._judge.model, verifier._judge.timeout_ms) == (MODEL, expected)
        assert fake.request_count == 0
    assert captured.out == "" and captured.err == ""  # nothing is logged, in particular not the url or the model
    assert MODEL not in captured.err and str(fake.port) not in captured.err


@pytest.mark.parametrize("url", ["http://localhost:9/v1", "http://[::1]:9/v1", "http://127.0.0.1/v1", "http://127.0.0.1:9"])
def test_the_accepted_loopback_url_forms_start(url, served, capsys):
    assert cli.main([*transport("stdio"), "--enable-risk-judge", "--judge-url", url, "--judge-model", "m"], self_check=lambda: None) == 0
    assert len(served) == 1 and capsys.readouterr().err == ""


@pytest.mark.parametrize("name", ["stdio", "http"])
def test_without_the_flag_the_verifier_has_no_judge(name, served):
    assert cli.main(transport(name), self_check=lambda: None) == 0
    assert served[0]._judge is None


def test_the_evaluate_risk_tool_without_the_flag_is_the_disabled_policy_and_needs_no_judge_module(served):
    assert cli.main(transport("stdio"), self_check=lambda: None) == 0
    envelope = served[0].evaluate("evaluate_risk", request(det_result("pass", "tool-execution")))
    assert envelope["details"]["judge"]["status"] == "not-enabled" and envelope["result"]["verdict"] == "block"


def test_the_judge_client_module_is_not_imported_unless_the_flag_is_given():
    arguments = json.dumps(request(det_result("pass", "proposal"), "proposal"))
    code = (
        "import sys, json\n"
        "import ksre_verifier.cli, ksre_verifier.core, ksre_verifier.http_loopback, ksre_verifier.mcp_stdio\n"
        "from ksre_verifier.core import Verifier\n"
        "verifier = Verifier()\n"
        f"envelope = verifier.evaluate('evaluate_risk', json.loads({arguments!r}))\n"
        "assert envelope['details']['judge']['status'] == 'not-enabled', envelope\n"
        "assert envelope['result']['verdict'] == 'repair'\n"
        "assert not [name for name in sys.modules if name.endswith('judge_loopback')], sorted(sys.modules)\n"
        "print('ok')\n"
    )
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120, env=_environment())
    assert result.returncode == 0 and result.stdout == "ok\n", result.stderr
