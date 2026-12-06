"""Loopback-only rule and command line behaviour, on the real CLI as a subprocess."""

from __future__ import annotations

import json
import signal
import socket
import subprocess
import sys

import pytest

import ksre_verifier
from ksre_verifier import cli
from ksre_verifier.core import Verifier
from ksre_verifier.http_loopback import NonLoopbackHostError, make_server, resolve_loopback_host
from ksre_verifier.ontology import StartupError
from transport_harness import HttpServer, RawStdio, _environment, cli_command, wait_for

NON_LOOPBACK = ["0.0.0.0", "::", "192.0.2.10", "example.org", "", "192.0.2.1", "127.0.0.1 ", "127.0.0.1\n", "2001:db8::1", "localhost.example.org", "::ffff:192.0.2.1", "::ffff:127.0.0.1", "::ffff:7f00:1", "0:0:0:0:0:ffff:127.0.0.1", "::1%lo0", "127.0.0.1%lo0", "[::1]", "127.0.0.1:80"]


def run_cli(*args: str, timeout: float = 90.0, stdin=subprocess.DEVNULL) -> subprocess.CompletedProcess:
    return subprocess.run(cli_command(*args), capture_output=True, timeout=timeout, env=_environment(), stdin=stdin, text=True)


def ipv6_loopback_available() -> bool:
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
            sock.bind(("::1", 0))
        return True
    except OSError:
        return False


# ----------------------------------------------------------------------------- loopback

@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.0.2.10", "example.org"])
def test_cli_refuses_non_loopback_with_static_message(host):
    result = run_cli("--transport", "http", "--host", host, "--port", "0")
    assert result.returncode == 2
    assert result.stdout == ""
    assert result.stderr == "refusing to start: only loopback addresses are allowed\n"
    assert host not in result.stderr


@pytest.mark.parametrize("host", NON_LOOPBACK)
def test_loopback_gate_rejects(host):
    with pytest.raises(NonLoopbackHostError) as excinfo:
        resolve_loopback_host(host)
    assert host not in str(excinfo.value) or host == ""
    with pytest.raises(NonLoopbackHostError):
        make_server(Verifier(), host, 0)


def test_loopback_gate_rejects_non_strings():
    for value in (None, 0, b"127.0.0.1", ["127.0.0.1"]):
        with pytest.raises(NonLoopbackHostError):
            resolve_loopback_host(value)


def test_loopback_gate_accepts_and_normalises():
    assert resolve_loopback_host("127.0.0.1") == "127.0.0.1"
    assert resolve_loopback_host("localhost") == "127.0.0.1"
    assert resolve_loopback_host("::1") == "::1"


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost"])
def test_make_server_binds_loopback(host):
    srv = make_server(Verifier(), host, 0)
    try:
        assert srv.server_address[0] == "127.0.0.1" and srv.server_address[1] > 0
        with socket.create_connection(("127.0.0.1", srv.server_address[1]), timeout=5):
            pass
    finally:
        srv.server_close()


def test_make_server_ipv6_loopback_or_clean_failure():
    if ipv6_loopback_available():
        srv = make_server(Verifier(), "::1", 0)
        try:
            assert srv.server_address[0] == "::1"
        finally:
            srv.server_close()
    else:
        with pytest.raises(OSError):
            make_server(Verifier(), "::1", 0)


@pytest.mark.parametrize("host,expected", [("127.0.0.1", "127.0.0.1"), ("localhost", "127.0.0.1")])
def test_cli_listening_line_reports_the_real_loopback_address(tmp_path, host, expected):
    server = HttpServer(tmp_path, command=cli_command("--transport", "http", "--host", host, "--port", "0"))
    try:
        listening = [line for line in server.log_lines() if line["event"] == "listening"]
        assert len(listening) == 1
        assert listening[0]["host"] == expected and listening[0]["port"] == server.port > 0
        assert set(listening[0]) == {"ts", "level", "event", "transport", "host", "port", "ontology_version", "pin_status", "ontology_commit_verified"}
        assert listening[0]["ontology_commit_verified"] is True  # the environment installs ksre from the pinned commit
        with socket.create_connection((expected, server.port), timeout=5):
            pass
        assert server.request("GET", "/v1/tools")[0] == 200
    finally:
        assert server.stop() == 0


def test_cli_ipv6_loopback_or_clean_static_failure(tmp_path):
    if ipv6_loopback_available():
        server = HttpServer(tmp_path, command=cli_command("--transport", "http", "--host", "::1", "--port", "0"))
        try:
            assert server.host == "::1"
            assert server.request("GET", "/v1/tools", host="[::1]")[0] == 200
        finally:
            assert server.stop() == 0
    else:
        result = run_cli("--transport", "http", "--host", "::1", "--port", "0")
        assert result.returncode == 4 and result.stderr == "cannot bind the listen address\n"


def test_default_host_and_port_are_loopback_8765_or_clean_failure():
    process = subprocess.Popen(cli_command("--transport", "http"), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=_environment(), text=True)
    try:
        assert wait_for(lambda: process.poll() is not None or _can_connect(8765))
        if process.poll() is None:
            assert _can_connect(8765)  # listening on the default loopback port
        else:
            assert process.returncode == 4  # port 8765 is busy on this machine: the static failure path
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
        process.communicate(timeout=45)


def _can_connect(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except OSError:
        return False


def test_port_in_use_is_a_clean_static_failure(tmp_path):
    first = HttpServer(tmp_path, "first")
    try:
        result = run_cli("--transport", "http", "--port", str(first.port))
        assert result.returncode == 4
        assert result.stderr == "cannot bind the listen address\n" and result.stdout == ""
    finally:
        first.stop()


# ----------------------------------------------------------------------------- CLI

def test_version():
    result = run_cli("--version")
    assert result.returncode == 0
    assert result.stdout == f"kafka-sre-verifier-mcp {ksre_verifier.__version__}\n" and result.stderr == ""


def test_transport_is_required():
    result = run_cli()
    assert result.returncode == 2 and result.stdout == "" and result.stderr == "usage error: see --help\n"


@pytest.mark.parametrize("args", [
    ["--transport", "bogus"],
    ["--transport", "http", "--deadline-ms", "49"],
    ["--transport", "http", "--deadline-ms", "30001"],
    ["--transport", "http", "--deadline-ms", "0"],
    ["--transport", "http", "--deadline-ms", "-5"],
    ["--transport", "http", "--deadline-ms", "abc"],
    ["--transport", "http", "--port", "65536"],
    ["--transport", "http", "--port", "-1"],
    ["--transport", "http", "--port", "http"],
    ["--transport", "stdio", "--host", "127.0.0.1"],
    ["--transport", "stdio", "--port", "0"],
    ["--transport", "http", "--allow-non-loopback"],
    ["--transport", "http", "--clock", "2020-01-01"],
    ["--transport", "http", "--inject-fault", "timeout"],
    ["--transp", "http"],
])
def test_usage_errors_exit_2_without_echoing_values(args):
    result = run_cli(*args)
    assert result.returncode == 2
    assert result.stderr == "usage error: see --help\n" and result.stdout == ""


@pytest.mark.parametrize("deadline", ["50", "30000"])
def test_deadline_bounds_are_inclusive(deadline):
    result = run_cli("--transport", "stdio", "--deadline-ms", deadline)  # stdin is /dev/null: immediate EOF
    assert result.returncode == 0 and result.stdout == ""


def test_the_only_flags_are_the_documented_ones():
    options = {opt for opt in cli._parser()._option_string_actions}
    assert options == {"-h", "--help", "--transport", "--host", "--port", "--deadline-ms", "--bundle-dir", "--overlay-dir", "--version",
                       "--enable-risk-judge", "--judge-url", "--judge-model", "--judge-timeout-ms", "--bind-non-loopback", "--allowed-host", "--audit-log"}


def test_http_sigterm_and_sigint_exit_zero(tmp_path):
    for sig, name in ((signal.SIGTERM, "term"), (signal.SIGINT, "int")):
        server = HttpServer(tmp_path, name)
        try:
            assert server.request("GET", "/v1/tools")[0] == 200
        except BaseException:
            server.stop()
            raise
        assert server.stop(sig) == 0
        assert not any(line["level"] == "error" for line in server.log_lines())


def test_stdio_eof_and_signals_exit_zero(tmp_path):
    driver = RawStdio(tmp_path, "eof")
    try:
        driver.initialize()
    except BaseException:
        driver.stop()
        raise
    assert driver.finish() == 0
    for sig, name in ((signal.SIGTERM, "term"), (signal.SIGINT, "int")):
        driver = RawStdio(tmp_path, name)
        try:
            driver.initialize()
            driver.settle()
        except BaseException:
            driver.stop()
            raise
        assert driver.stop(sig) == 0


PROCESS_WAIT_SECONDS = 50  # launcher readiness deadline + grace + margin, plus slack for a slow machine


@pytest.mark.parametrize("transport", ["stdio", "http"])
def test_shutdown_does_not_depend_on_which_thread_receives_the_signal(transport):
    """The signal is delivered to a non-main thread of a fresh server process (``pthread_kill``), deterministically.

    A handler that only the main thread can run never runs when the main thread sits in the event loop's
    selector; the stdio server must wake its loop through the loop's own signal handling.
    """
    from pathlib import Path

    launcher = str(Path(__file__).resolve().parent / "launchers" / "signal_to_thread.py")
    runs = []
    for name in ("SIGTERM", "SIGINT", "SIGTERM", "SIGINT"):
        proc = subprocess.Popen([sys.executable, launcher, transport, name], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=_environment())
        runs.append((name, proc))
    try:
        for name, proc in runs:
            try:
                code = proc.wait(timeout=PROCESS_WAIT_SECONDS)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                code = None
            assert code != 97, f"{transport}: the transport never became ready to receive {name} (launcher readiness deadline)"
            assert code == 0, (f"{transport} did not shut down on {name} delivered to a non-main thread "
                               f"(exit status {code if code is not None else 'none: timed out and was killed'})")
            assert proc.stdout.read() == b""
            assert transport == "http" or proc.stderr.read() == b""
    finally:
        for _, proc in runs:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None:
                    stream.close()


# ----------------------------------------------------------------------------- startup self-check

@pytest.fixture
def restore_process_state():
    import logging
    import threading
    import warnings

    saved = (logging.root.manager.disable, logging.lastResort, list(logging.root.handlers), warnings.filters[:],
             warnings.showwarning, threading.excepthook, sys.unraisablehook)
    yield
    logging.disable(saved[0])
    logging.lastResort = saved[1]
    logging.root.handlers[:] = saved[2]
    warnings.filters[:] = saved[3]
    warnings.showwarning = saved[4]
    threading.excepthook = saved[5]
    sys.unraisablehook = saved[6]


@pytest.mark.parametrize("transport", ["stdio", "http"])
def test_failing_self_check_exits_3_with_one_static_log_line(capsys, restore_process_state, transport):
    marker = "KSRE-SYNTHETIC-SECRET-MARKER-05"

    def failing():
        raise StartupError(f"broken {marker}")

    assert cli.main(["--transport", transport, "--port", "0"] if transport == "http" else ["--transport", transport], self_check=failing) == 3
    captured = capsys.readouterr()
    assert captured.out == ""
    lines = captured.err.splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["event"] == "startup-error" and record["level"] == "error" and record["transport"] == transport
    assert set(record) == {"ts", "level", "event", "transport"}
    assert marker not in captured.err


def test_self_check_failure_in_the_real_process(tmp_path):
    # An installation whose ontology version differs from the pin cannot start: simulate through a launcher-free check.
    code = (
        "import sys\n"
        "from ksre_verifier import cli, ontology\n"
        "def broken(): raise ontology.StartupError('x')\n"
        "sys.exit(cli.main(['--transport','stdio'], self_check=broken))\n"
    )
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=_environment(), stdin=subprocess.DEVNULL, timeout=120)
    assert result.returncode == 3 and result.stdout == ""
    assert len(result.stderr.splitlines()) == 1 and json.loads(result.stderr)["event"] == "startup-error"


# ----------------------------------------------------------------------------- installed ontology commit


def test_a_different_installed_commit_exits_3_with_one_static_line(capsys, restore_process_state, monkeypatch):
    from importlib import metadata

    class Dist:
        def read_text(self, name):
            return '{"vcs_info":{"vcs":"git","commit_id":"' + "1" * 40 + '"}}'

    monkeypatch.setattr(metadata, "distribution", lambda name: Dist())
    assert cli.main(["--transport", "stdio"]) == 3
    captured = capsys.readouterr()
    assert captured.out == ""
    lines = captured.err.splitlines()
    assert len(lines) == 1 and json.loads(lines[0])["event"] == "startup-error"
    assert set(json.loads(lines[0])) == {"ts", "level", "event", "transport"}


def test_an_absent_installed_commit_still_starts_and_is_logged_as_unverified(tmp_path):
    code = (
        "import sys\n"
        "from importlib import metadata\n"
        "real = metadata.distribution\n"
        "class Plain:\n"
        "    def __init__(self, dist): self._d = dist\n"
        "    def read_text(self, name): return None if name == 'direct_url.json' else self._d.read_text(name)\n"
        "    def __getattr__(self, name): return getattr(self._d, name)\n"
        "metadata.distribution = lambda name: Plain(real(name))\n"
        "from ksre_verifier import cli\n"
        "sys.exit(cli.main(['--transport', 'http', '--port', '0']))\n"
    )
    server = HttpServer(tmp_path, command=[sys.executable, "-c", code])
    try:
        listening = [line for line in server.log_lines() if line["event"] == "listening"]
        assert len(listening) == 1 and listening[0]["ontology_commit_verified"] is False
        assert server.request("GET", "/v1/tools")[0] == 200
    finally:
        assert server.stop() == 0
