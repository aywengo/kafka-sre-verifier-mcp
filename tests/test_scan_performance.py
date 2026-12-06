"""Every string rule of the secret scan and the shell-fragment pattern run in linear time.

Adversarial 256 KiB inputs are built at runtime. The regular expression engine holds the interpreter
lock while it matches, so a quadratic rule would stall every other request and the evaluation
deadline could not fire.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone

import pytest

from fixture_support import base_args
from ksre_verifier import forbidden, secret_scan
from ksre_verifier.core import Verifier

SIZE = 256 * 1024
LIMIT_SECONDS = 1.0


def repeat(unit: str, size: int = SIZE) -> str:
    return unit * (size // len(unit) + 1)


ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
INPUTS = {
    "jwt-prefix-run": repeat("eyJ"),
    "jwt-prefix-dots": repeat("eyJ" + "a" * 8 + "."),
    "jwt-long-segments": "eyJ" + "a" * SIZE + "." + "a" * SIZE,
    "jwt-dash-run": "eyJ" + "-" * SIZE,
    "bearer-repeat": repeat("Bearer "),
    "bearer-spaces": "Bearer" + " " * SIZE,
    "bearer-near-token": repeat("Bearer " + "a" * 15 + " "),
    "basic-repeat": repeat("Basic "),
    "password-repeat": repeat("password "),
    "password-spaces": "password" + " " * SIZE,
    "password-colon-spaces": "password:" + " " * SIZE,
    "dots": repeat("a."),
    "userinfo-scheme-repeat": repeat("://"),
    "userinfo-long-user": "://" + "a" * SIZE,
    "userinfo-colons": "://" + ":" * SIZE,
    "userinfo-pairs": repeat("://a"),
    "userinfo-at-pairs": repeat("ssh://a@"),
    "userinfo-ssh-long-authority": "ssh://a@" + "b" * SIZE,
    "userinfo-query-run": repeat("ssh://a@h?"),
    "userinfo-hash-run": "ssh://a@" + "#" * SIZE,
    "userinfo-at-run": "ssh://a" + "@" * SIZE,
    "userinfo-scheme-run": "a" * SIZE + "://x@",
    "userinfo-scheme-chars": repeat("a+.-") + "://x@",
    "manifest-repeat": repeat("kind: "),
    "manifest-spaces": "kind:" + " " * SIZE,
    "manifest-colon-spaces": "kind" + " " * SIZE,
    "manifest-quotes": repeat("kind\":\"") + "data",
    "manifest-data": "kind: secret" + repeat(" data"),
    "pem-repeat": repeat("PRIVATE KEY----"),
    "pem-dashes": "-" * SIZE,
    "token-class-run": "a" * SIZE,
    "digits-run": "9" * SIZE,
    "whitespace-run": " " * SIZE,
    "newlines": "\n" * SIZE,
    "mixed-class": repeat("aA0_-+/=.~: "),
    "shell-characters": repeat(";&|`$<>"),
    "dollar-run": "$" * SIZE,
    "at-signs": repeat("@a"),
    "unicode": repeat("é中"),
}


@pytest.mark.parametrize("name", INPUTS)
def test_string_rules_are_fast(name):
    text = INPUTS[name]
    assert len(text) >= SIZE
    started = time.perf_counter()
    secret_scan.string_rule(text)
    elapsed = time.perf_counter() - started
    assert elapsed < LIMIT_SECONDS


@pytest.mark.parametrize("name", INPUTS)
def test_every_pattern_is_fast_on_its_own(name):
    text = INPUTS[name]
    patterns = [secret_scan._MANIFEST, secret_scan._PEM, secret_scan._USERINFO, secret_scan._AUTH, secret_scan._JAAS, secret_scan._JWT]
    for pattern in patterns:
        started = time.perf_counter()
        pattern.search(text)
        assert time.perf_counter() - started < LIMIT_SECONDS


@pytest.mark.parametrize("name", INPUTS)
def test_shell_fragment_pattern_is_fast(name):
    started = time.perf_counter()
    forbidden.has_shell_fragment(INPUTS[name])
    assert time.perf_counter() - started < LIMIT_SECONDS


@pytest.mark.parametrize("name", INPUTS)
def test_whole_request_scan_is_fast(name):
    request = {"evidence": [{"observation": INPUTS[name]}], INPUTS[name][:200]: INPUTS[name]}
    started = time.perf_counter()
    secret_scan.scan(request)
    forbidden.shell_fragment_path(request)
    assert time.perf_counter() - started < LIMIT_SECONDS


def test_the_jwt_left_boundary_keeps_real_tokens_detected():
    segment = "a" * 10
    token = "ey" + "J" + segment + "." + segment + "." + segment
    assert secret_scan.string_rule(token) == "jwt-shaped-token"
    assert secret_scan.string_rule("header: " + token) == "jwt-shaped-token"
    assert secret_scan.string_rule("x" + token) is None  # glued to a longer run: not a token start


def test_a_hostile_evidence_value_is_answered_within_the_deadline():
    verifier = Verifier()
    # The request limit is 256 KiB for the whole request, so the hostile value is the largest that fits.
    room = 200_000
    for unit in ("eyJ", "Bearer ", "kind: ", "://a", "password ", "a."):
        hostile = repeat(unit, room)[:room]
        args = base_args(datetime.now(timezone.utc))
        args["evidence"][2]["observation_text"] = hostile
        started = time.perf_counter()
        envelope = verifier.evaluate("check_action", args)
        assert time.perf_counter() - started < 1.5
        assert envelope["result"]["verdict"] == "pass"
