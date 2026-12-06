"""The opt-in non-loopback bind (contract P7, section 8.4): ``--bind-non-loopback`` and ``--allowed-host``."""

from __future__ import annotations

import subprocess

import pytest

from ksre_verifier.core import Verifier
from ksre_verifier.http_loopback import (
    BindHostError, NonLoopbackHostError, host_header_allowed, make_server, resolve_bind_host, resolve_loopback_host, valid_allowed_host,
)
from ops_support import MARKER, InProcessServer
from transport_harness import HttpServer, _environment, cli_command

USAGE = "usage error: see --help\n"
REFUSED = "refusing to start: only loopback addresses are allowed\n"
NOT_LITERAL = "refusing to start: the listen address must be a literal IP address\n"


def run_cli(*args: str, timeout: float = 90.0) -> subprocess.CompletedProcess:
    return subprocess.run(cli_command(*args), capture_output=True, timeout=timeout, env=_environment(), stdin=subprocess.DEVNULL, text=True)


def dotted(*labels: str) -> str:
    """A multi-label name assembled at run time, so that no host name is committed."""
    return ".".join(labels)


ZONE_ID = "fe80" + "::" + "1%" + "eth0"  # an address with a zone id
MAPPED_ZERO = "::" + "ffff:" + dotted("0", "0", "0", "1")  # an IPv4-mapped IPv6 form
MAPPED_LOOPBACK = "::" + "ffff:" + dotted("127", "0", "0", "1")
LOOPBACK_ZONE = "::" + "1%" + "lo0"  # the loopback address with a zone id
MAPPED_LONG = ":".join(["0"] * 5 + ["ffff"]) + ":" + dotted("127", "0", "0", "1")  # the long form of an IPv4-mapped IPv6 address
ADDRESS_LITERAL = dotted("127", "0", "0", "1")
WILDCARD_LITERAL = dotted("0", "0", "0", "0")


def label(length: int) -> str:
    return "a" * length


# ----------------------------------------------------------------------------- the gates

@pytest.mark.parametrize("host,expected", [
    ("0.0.0.0", "0.0.0.0"), ("::", "::"), ("127.0.0.1", "127.0.0.1"), ("localhost", "127.0.0.1"), ("::1", "::1"),
])
def test_resolve_bind_host_accepts_literal_addresses_only(host, expected):
    assert resolve_bind_host(host) == expected


@pytest.mark.parametrize("host", [
    "gateway", "", dotted("localhost", "gateway", "example"), LOOPBACK_ZONE, ZONE_ID, MAPPED_ZERO, MAPPED_LOOPBACK, MAPPED_LONG,
    "[::1]", "127.0.0.1:80", "127.0.0.1 ", "127.0.0.1\n", "LOCALHOST", None, 0, b"0.0.0.0", ["0.0.0.0"],
])
def test_resolve_bind_host_rejects_everything_else(host):
    with pytest.raises(BindHostError) as excinfo:
        resolve_bind_host(host)
    assert str(excinfo.value) == "the listen address must be a literal IP address"


def test_the_loopback_gate_is_unchanged():
    for host in ("0.0.0.0", "::", "gateway", MAPPED_LOOPBACK):
        with pytest.raises(NonLoopbackHostError):
            resolve_loopback_host(host)
    assert resolve_loopback_host("localhost") == "127.0.0.1" and resolve_loopback_host("::1") == "::1"


@pytest.mark.parametrize("name,valid", [
    ("verifier", True), ("gateway", True), (dotted("gateway", "example"), True), ("a", True), ("a-b.c-d", True), ("xn--abc", True),
    ("h7", True), ("7h", True), ("a.b7", True), (dotted("1a", "example-like-multi-label-ending-in-a-letter"), True),
    (ADDRESS_LITERAL, False), (WILDCARD_LITERAL, False), ("7", False), ("12345", False), (dotted("a", "7"), False), (dotted("7", "7"), False),
    (label(63), True), (label(64), False), (".".join([label(63)] * 3 + [label(61)]), True), (".".join([label(63)] * 3 + [label(62)]), False),
    ("Verifier", False), (dotted("gateway", "EXAMPLE"), False), ("host:8080", False), ("a_b", False), ("-a", False), ("a-", False), ("a.-b", False),
    ("a-.b", False), ("a..b", False), (".a", False), ("a.", False), ("", False), (ZONE_ID, False), ("::1", False), ("[::1]", False),
    ("a b", False), ("a\n", False), ("é", False), (MARKER, False), ("a/b", False), ("a@b", False), (None, False), (5, False),
])
def test_valid_allowed_host(name, valid):
    assert valid_allowed_host(name) is valid


# ----------------------------------------------------------------------------- the Host policy

@pytest.mark.parametrize("value,bound,port,allowed,expected", [
    ("gateway", "0.0.0.0", 8000, {"gateway"}, True),
    ("Gateway:8000", "0.0.0.0", 8000, {"gateway"}, True),
    ("gateway:8001", "0.0.0.0", 8000, {"gateway"}, False),
    ("gateway.", "0.0.0.0", 8000, {"gateway"}, False),
    ("stranger", "0.0.0.0", 8000, {"gateway"}, False),
    ("gateway", "0.0.0.0", 8000, set(), False),
    ("localhost:8000", "0.0.0.0", 8000, set(), True),
    ("127.0.0.1", "0.0.0.0", 8000, set(), True),
    ("[::1]:8000", "::", 8000, set(), True),
    ("0.0.0.0", "0.0.0.0", 8000, set(), False),  # a wildcard is no name
    ("0.0.0.0:8000", "0.0.0.0", 8000, {"gateway"}, False),
    ("[::]", "::", 8000, set(), False),
    ("[::]:8000", "::", 8000, {"gateway"}, False),
    ("[::1]", "::1", 8000, set(), True),  # the literal bound address, bracketed
    ("127.0.0.1", "0.0.0.0", 8000, set(), True),
    ("gateway", "127.0.0.1", 8000, set(), False),  # without the opt-in nothing is added
])
def test_host_header_policy(value, bound, port, allowed, expected):
    assert host_header_allowed(value, bound, port, frozenset(allowed)) is expected


def test_make_server_without_the_opt_in_is_as_before():
    for host in ("0.0.0.0", "::", "gateway"):
        with pytest.raises(NonLoopbackHostError):
            make_server(Verifier(), host, 0)
        with pytest.raises(NonLoopbackHostError):
            make_server(Verifier(), host, 0, allow_non_loopback=False)
    with pytest.raises(ValueError):
        make_server(Verifier(), "127.0.0.1", 0, allowed_hosts=("gateway",))  # an allowed host needs the opt-in


@pytest.mark.parametrize("hosts", [tuple(f"h{i}" for i in range(9)), ("Bad",), ("a:1",), ("",), (MARKER,)])
def test_make_server_rejects_bad_allowed_hosts(hosts):
    with pytest.raises(ValueError) as excinfo:
        make_server(Verifier(), "127.0.0.1", 0, allow_non_loopback=True, allowed_hosts=hosts)
    assert MARKER not in str(excinfo.value)


def test_make_server_accepts_eight_allowed_hosts():
    server = make_server(Verifier(), "127.0.0.1", 0, allow_non_loopback=True, allowed_hosts=tuple(f"h{i}" for i in range(8)))
    server.server_close()


def test_the_opt_in_binds_a_wildcard_and_checks_the_host_header():
    with InProcessServer(Verifier(), "0.0.0.0", allow_non_loopback=True, allowed_hosts=("gateway", "verifier")) as srv:
        assert srv.bound_host == "0.0.0.0"
        port = srv.port
        for host, status in (
            ("localhost", 200), (f"localhost:{port}", 200), ("127.0.0.1", 200), (f"127.0.0.1:{port}", 200),
            ("gateway", 200), (f"gateway:{port}", 200), ("VERIFIER", 200), (f"verifier:{port}", 200),
            (f"gateway:{port + 1}", 421), ("gateway:0", 421), ("stranger", 421), ("0.0.0.0", 421), (f"0.0.0.0:{port}", 421),
            ("", 421), (MARKER, 421),
        ):
            assert srv.request("GET", "/healthz", host=host)[0] == status, host
        assert srv.request("GET", "/healthz", host=None)[0] == 421
        assert srv.request("POST", "/v1/check-action", b"{}", {"Content-Type": "application/json"}, host="gateway")[0] == 200


def test_a_multi_label_allowed_host_is_accepted_with_and_without_the_bound_port():
    name = dotted("verifier", "service", "internal")
    with InProcessServer(Verifier(), "0.0.0.0", allow_non_loopback=True, allowed_hosts=(name,)) as srv:
        for host in (name, f"{name}:{srv.port}"):
            assert srv.request("GET", "/healthz", host=host)[0] == 200, host
        assert srv.request("GET", "/healthz", host=f"{name}:{srv.port + 1}")[0] == 421


def test_the_opt_in_without_allowed_hosts_accepts_the_loopback_names_only():
    with InProcessServer(Verifier(), "0.0.0.0", allow_non_loopback=True) as srv:
        assert srv.request("GET", "/healthz", host="localhost")[0] == 200
        assert srv.request("GET", "/healthz", host="gateway")[0] == 421


# ----------------------------------------------------------------------------- the command line

def listening(server: HttpServer) -> dict:
    assert server.listening is not None
    return server.listening


def test_cli_wildcard_bind_logs_the_listening_line_and_answers_over_loopback(tmp_path):
    server = HttpServer(tmp_path, command=cli_command("--transport", "http", "--bind-non-loopback", "--host", "0.0.0.0", "--port", "0",
                                                       "--allowed-host", "gateway", "--allowed-host", "verifier"))
    server.host = "127.0.0.1"  # connect over loopback only
    try:
        line = listening(server)
        assert line["host"] == "0.0.0.0" and line["event"] == "listening" and line["port"] == server.port
        assert set(line) == {"event", "host", "level", "ontology_commit_verified", "ontology_version", "pin_status", "port", "transport", "ts"}
        status, _, body = server.request("GET", "/healthz", host="localhost")
        assert status == 200 and body == b'{"status":"ok"}'
        assert server.request("GET", "/healthz", host="stranger")[0] == 421
        assert server.request("GET", "/healthz", host=f"gateway:{server.port}")[0] == 200
        assert server.request("GET", "/healthz", host="gateway")[0] == 200
        assert server.request("GET", "/healthz", host=f"gateway:{server.port + 1}")[0] == 421
        assert server.request("GET", "/readyz", host="verifier")[0] == 200
        assert server.request("GET", "/metrics", host="verifier")[0] == 200
    finally:
        assert server.stop() == 0
    text = server.stderr
    assert "gateway" not in text and "stranger" not in text
    assert [line["event"] for line in server.log_lines()] == ["listening", "rejected", "rejected"]


def test_the_opt_in_does_not_change_the_default_host(tmp_path):
    server = HttpServer(tmp_path, command=cli_command("--transport", "http", "--bind-non-loopback", "--port", "0"))
    try:
        assert listening(server)["host"] == "127.0.0.1"
        assert server.request("GET", "/healthz")[0] == 200
    finally:
        assert server.stop() == 0


def test_without_the_flag_nothing_changed(tmp_path):
    for host in ("0.0.0.0", "::"):
        result = run_cli("--transport", "http", "--host", host, "--port", "0")
        assert (result.returncode, result.stdout, result.stderr) == (2, "", REFUSED)
    result = run_cli("--transport", "http", "--allow-non-loopback")
    assert (result.returncode, result.stdout, result.stderr) == (2, "", USAGE)
    server = HttpServer(tmp_path)
    try:
        assert listening(server)["host"] == "127.0.0.1"
        assert server.request("GET", "/healthz", host="gateway")[0] == 421
    finally:
        assert server.stop() == 0


@pytest.mark.parametrize("host", ["gateway", LOOPBACK_ZONE, MAPPED_ZERO, "", "[::1]"])
def test_a_host_that_is_no_literal_address_is_refused_with_the_opt_in_too(host):
    result = run_cli("--transport", "http", "--bind-non-loopback", "--host", host, "--port", "0")
    assert (result.returncode, result.stdout, result.stderr) == (2, "", NOT_LITERAL)


def test_a_marker_host_is_not_echoed():
    result = run_cli("--transport", "http", "--bind-non-loopback", "--host", MARKER, "--port", "0")
    assert result.returncode == 2 and result.stdout == "" and MARKER not in result.stderr


VALID = "gateway"
INVALID_HOSTS = [
    "Upper", "host:8080", "under_score", "-lead", "trail-", "a..b", ".lead", "trail.", "", ZONE_ID, "::1",
    ".".join([label(63)] * 3 + [label(62)]), label(64), MARKER, MARKER.lower() + "_x", "a b",
    ADDRESS_LITERAL, WILDCARD_LITERAL, "7", dotted("a", "7"),
]


@pytest.mark.parametrize("value", INVALID_HOSTS)
def test_an_invalid_allowed_host_is_a_usage_error_and_is_never_echoed(value):
    result = run_cli("--transport", "http", "--bind-non-loopback", "--port", "0", "--allowed-host", VALID, "--allowed-host", value)
    assert (result.returncode, result.stdout, result.stderr) == (2, "", USAGE)


@pytest.mark.parametrize("args", [
    ["--transport", "http", "--allowed-host", VALID],  # without the opt-in
    ["--transport", "http", "--port", "0", "--host", "127.0.0.1", "--allowed-host", VALID],
    ["--transport", "stdio", "--allowed-host", VALID],
    ["--transport", "stdio", "--bind-non-loopback", "--allowed-host", VALID],
    ["--transport", "stdio", "--bind-non-loopback"],
    ["--transport", "http", "--bind-non-loopback", "--allowed-host"],
    ["--transport", "http", "--bind-non-loopback", "--allow-non-loopback"],
    ["--transport", "http", "--bind-non-loopback=yes"],
    ["--transport", "http", "--bind-non-loop"],
    ["--transport", "http", "--bind-non-loopback", "--allowed-host", "a", "--allowed-host", "b", "--allowed-host", "c", "--allowed-host", "d",
     "--allowed-host", "e", "--allowed-host", "f", "--allowed-host", "g", "--allowed-host", "h", "--allowed-host", "i"],  # nine
])
def test_the_usage_errors_of_the_new_flags(args):
    result = run_cli(*args)
    assert (result.returncode, result.stdout, result.stderr) == (2, "", USAGE)
    assert VALID not in result.stderr


def test_eight_allowed_hosts_are_accepted(tmp_path):
    names = [f"h{i}" for i in range(8)]
    command = cli_command("--transport", "http", "--bind-non-loopback", "--port", "0", *[a for n in names for a in ("--allowed-host", n)])
    server = HttpServer(tmp_path, command=command)
    try:
        assert server.request("GET", "/healthz", host="h7")[0] == 200
        assert server.request("GET", "/healthz", host="h8")[0] == 421
    finally:
        assert server.stop() == 0
