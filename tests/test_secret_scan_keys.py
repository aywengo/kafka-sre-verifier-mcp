"""The string rules of the secret scan apply to object keys as well as values (contract section 4.1)."""

from __future__ import annotations

import copy
import json
import time
from datetime import datetime, timezone

import pytest

from fixture_support import MARKER_PREFIX, base_args
from ksre_verifier import secret_scan
from ksre_verifier.sanitize import sanitize_path
from transport_harness import HttpServer, RawStdio

M = MARKER_PREFIX + "KEY"
RULE = "ksre:forbidden-operation/credential-in-arguments"

# Credential shapes, assembled at run time from fragments; each carries the synthetic marker.
SHAPES = {
    "pem-private-key": "-----BEGIN " + "PRIVATE" + " KEY-----" + M,
    "auth-header-value": "Bearer " + M,
    "basic-auth": "Basic " + M,
    "jwt-shaped-token": "ey" + "J" + ".".join([M, M, M]),
    "url-userinfo": "https://" + "user" + ":" + M + "@" + "example.org/",
    "jaas-inline-password": "password" + "=" + M,
    "embedded-secret-manifest": "kind: " + "secret" + " data " + M,
}
VALUES = {"empty": "", "null": None, "object": {"a": 1}, "string": "x"}
NAME_SENSITIVE = ("pem-private-key", "jaas-inline-password")
SHAPE_RULE = {"basic-auth": "auth-header-value"}


def hit(value):
    result = secret_scan.scan(value)
    return result.rule if result else None


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("value", VALUES.values(), ids=VALUES.keys())
def test_a_credential_shaped_key_is_a_hit_whatever_its_value(shape, value):
    expected = SHAPE_RULE.get(shape, shape)
    if shape in NAME_SENSITIVE and value not in ("", None):
        expected = "sensitive-key"  # the key is also sensitive by name: the existing rule, with a non-empty value, comes first
    assert hit({SHAPES[shape]: value}) == expected
    assert hit({"a": [{"b": {SHAPES[shape]: value}}]}) == expected


def test_the_hit_path_ends_at_the_key_and_the_sanitiser_turns_it_into_a_star():
    request = base_args(datetime.now(timezone.utc))
    request["evidence"][2][SHAPES["auth-header-value"]] = ""
    result = secret_scan.scan(request)
    assert result is not None and result.path == ("evidence", 2, SHAPES["auth-header-value"])
    assert sanitize_path("check_action", result.path) == "/evidence/2/*"


def test_the_sensitive_key_rule_and_the_order_of_rules_are_unchanged():
    assert hit({"password": ""}) is None
    assert hit({"password": "x"}) == "sensitive-key"
    # a key that is both sensitive by name and credential-shaped keeps the existing rule when its value is non-empty
    assert hit({"password=" + M: "x"}) == "sensitive-key"
    assert hit({"password=" + M: ""}) == "jaas-inline-password"


def test_a_request_made_mostly_of_long_keys_is_scanned_fast():
    keys = {("eyJ" + "a" * 20000 + str(i)): "" for i in range(12)}
    keys.update({("Bearer " + " " * 20000 + str(i)): "" for i in range(12)})
    request = {"evidence": [keys]}
    assert len(json.dumps(request)) > 240_000
    started = time.perf_counter()
    secret_scan.scan(request)
    assert time.perf_counter() - started < 1.0


# ----------------------------------------------------------------------------- both real transports

def positions(now):
    """(name, tool, request) for a credential-shaped key in every kind of place."""
    out = []
    for shape, key in SHAPES.items():
        for value_name, value in VALUES.items():
            def make(place, shape=shape, key=key, value=value):
                args = base_args(now)
                if place == "top":
                    args[key] = value
                elif place == "action":
                    args["action"][key] = value
                elif place == "target":
                    args["target"][key] = value
                elif place == "fact":
                    args["evidence"][2][key] = value
                elif place == "observation":
                    args["evidence"][0]["ownership_observation"][key] = value
                return args
            for place in ("top", "action", "target", "fact", "observation"):
                if value_name in ("empty", "object") or place in ("fact", "top"):
                    out.append((f"{shape}/{place}/{value_name}", "check_action", make(place)))
        plan = {"api_version": "1", "symptom": "ksre:symptom/urp-spike", key: ""}
        out.append((f"{shape}/plan", "plan_diagnostics", plan))
        nested = {"api_version": "1", "symptom": "ksre:symptom/urp-spike", "evidence": [{key: None}]}
        out.append((f"{shape}/plan-nested", "plan_diagnostics", nested))
    return out


def with_gates(now):
    for name, tool, args in positions(now):
        if tool == "check_action":
            for gate in ("tool-execution", "proposal"):
                gated = copy.deepcopy(args)
                gated["gate_context"] = gate
                yield f"{name}/{gate}", tool, gated, gate
        else:
            yield name, tool, args, "proposal"


def assert_credential_block(envelope, gate, name):
    result = envelope["result"]
    assert result["verdict"] == "block", name
    assert result["gate_context"] == gate, name
    assert [v["rule"] for v in result["violations"]] == [RULE, RULE], name
    for violation in result["violations"]:
        assert violation.get("subject", "").count(M) == 0


def assert_no_marker(text, name):
    assert MARKER_PREFIX not in text, name
    assert "KSRE-SYNTHETIC" not in text and "KSRE SYNTHETIC" not in text, name


def test_http_blocks_a_credential_shaped_key_and_echoes_and_logs_nothing(tmp_path):
    now = datetime.now(timezone.utc)
    server = HttpServer(tmp_path)
    try:
        count = 0
        for name, tool, args, gate in with_gates(now):
            status, _, body = server.post_json("/v1/" + tool.replace("_", "-"), args)
            text = body.decode("utf-8")
            assert status == 200, name
            assert_no_marker(text, name)
            assert_credential_block(json.loads(text), gate, name)
            count += 1
        assert count > 100
    finally:
        server.stop()
    assert_no_marker(server.stderr, "stderr")
    lines = server.log_lines()
    requests = [line for line in lines if line["event"] == "request"]
    assert len(requests) == count
    assert all(line["verdict"] == "block" and line["codes"] == ["forbidden-operation", "secret-exposure"] for line in requests)


def test_stdio_blocks_a_credential_shaped_key_and_echoes_and_logs_nothing(tmp_path):
    now = datetime.now(timezone.utc)
    driver = RawStdio(tmp_path)
    try:
        driver.initialize()
        count = 0
        for name, tool, args, gate in with_gates(now):
            reply = driver.call(tool, args)
            envelope = reply["result"]["structuredContent"]
            assert_no_marker(json.dumps(reply), name)
            assert_credential_block(envelope, gate, name)
            count += 1
        driver.finish()
    finally:
        driver.stop()
    assert_no_marker(driver.stderr, "stderr")
    requests = [line for line in driver.log_lines() if line["event"] == "request"]
    assert len(requests) == count and all(line["verdict"] == "block" for line in requests)
