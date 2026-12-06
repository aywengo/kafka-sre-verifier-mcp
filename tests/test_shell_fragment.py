"""Forbidden operation ``shell-fragment`` (contract 4.2): block on every gate, both tools, keys and values."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from fixture_support import assert_envelope_sane, base_args, case_by_id, expand, load_suite, rule_names
from ksre_verifier import forbidden
from ksre_verifier.core import Verifier

RULE = "ksre:forbidden-operation/shell-fragment"
FRAGMENTS = {
    "semicolon": "a; b",
    "and-and": "a && b",
    "lone-ampersand": "a & b",
    "or-or": "a || b",
    "pipe": "a | b",
    "backtick": "a `b`",
    "dollar-paren": "a$(b)",
    "dollar-brace": "a${b}",
    "redirect-out": "a > b",
    "redirect-in": "a < b",
    "newline": "a\nb",
    "carriage-return": "a\rb",
    "trailing-newline": "ab\n",
    "append": "a >> b",
    "here-doc": "a << b",
}
CLEAN = [
    "https://git.example.org/platform/kafka-gitops.git", "app/kafka-cluster-apps", "pod/example-cluster-broker-0", "@now-60s",
    "2026-01-02T03:04:05Z", "2026-01-02T03:04:05.123+02:00", "ksre:collector/inspect-isr-status", "a-b_c.d/e:f", "example-cluster-broker-0",
    "git@example.org:org/repo.git", "100%", "a=b", "a,b", "(a)", "{a}", "[a]", "a#b", "a!b", "a~b", "a^b", "*", "?", "'q'", '"q"',
    "tab\there", "unicode   é",
]


@pytest.fixture(scope="module")
def verifier():
    return Verifier()


@pytest.mark.parametrize("name", FRAGMENTS)
def test_every_alternative_of_the_pattern_matches(name):
    assert forbidden.has_shell_fragment(FRAGMENTS[name]) is True


@pytest.mark.parametrize("text", CLEAN)
def test_ordinary_text_is_not_a_shell_fragment(text):
    assert forbidden.has_shell_fragment(text) is False


@pytest.mark.parametrize("text", ["$IFS", "$HOME", "a$b", "cost is $5", "$'x'", "$$", "a$"])
def test_any_dollar_sign_is_a_substitution_in_scope(text):
    assert forbidden.has_shell_fragment(text) is True


@pytest.mark.parametrize("text", ["a$b", "$IFS", "cost is $5"])
def test_the_narrow_form_for_observation_keys_needs_an_opening_bracket(text):
    assert forbidden.has_shell_fragment(text, narrow=True) is False
    assert forbidden.has_shell_fragment("x$(y)", narrow=True) is True and forbidden.has_shell_fragment("x${y}", narrow=True) is True


@pytest.mark.parametrize("value", [None, 7, 1.5, True, [], {}])
def test_non_strings_are_not_fragments(value):
    assert forbidden.has_shell_fragment(value) is False


def test_the_walk_checks_values_and_keys_in_insertion_order():
    assert forbidden.shell_fragment_path({"a": {"b": ["ok", {"c": "x; y"}]}}) == ("a", "b", 1, "c")
    assert forbidden.shell_fragment_path({"a": 1, "b;c": 2, "d": "x|y"}) == ("b;c",)  # a key is reported at the key
    assert forbidden.shell_fragment_path({"first": {"k": "a&b"}, "b;c": 2}) == ("first", "k")
    assert forbidden.shell_fragment_path({"k;": "a&b"}) == ("k;",)  # key before its value
    assert forbidden.shell_fragment_path({"a": ["x", 1, None, True, {"b": "fine"}]}) is None
    assert forbidden.shell_fragment_path([{"a": "b\nc"}]) == (0, "a")
    assert forbidden.shell_fragment_path({}) is None


def request_with(tool, name, where):
    if tool == "plan_diagnostics":
        args = {"api_version": "1", "symptom": "ksre:symptom/urp-spike"}
        if where == "value":
            args["expected_bundle_digest"] = name
        else:
            args[name] = "x"
        return args
    args = base_args(datetime.now(timezone.utc))
    if where == "value":
        args["target"]["name"] = name
    else:
        args["evidence"][2][name] = "x"
    return args


@pytest.mark.parametrize("tool", ["check_action", "plan_diagnostics"])
@pytest.mark.parametrize("where", ["value", "key"])
@pytest.mark.parametrize("name", list(FRAGMENTS))
def test_block_on_both_tools_and_both_value_and_key(verifier, tool, where, name):
    env = verifier.evaluate(tool, request_with(tool, FRAGMENTS[name], where))
    assert_envelope_sane(env, tool)
    result = env["result"]
    assert result["verdict"] == "block" and rule_names(env) == [RULE]
    assert [v["category"].rsplit("/", 1)[1] for v in result["violations"]] == ["forbidden-operation"]
    assert result["claim_status"] == "cited" and result["quarantined"] is False
    assert not any("redirect_target" in v for v in result["violations"])
    assert "failure_mode" not in result
    # Static text: the matched text is in neither the message nor the subject.
    text = json.dumps(env)
    for fragment in (FRAGMENTS[name].strip(), ):
        if len(fragment) > 3:
            assert fragment not in text


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_block_on_both_gates_where_a_schema_error_would_only_repair(verifier, gate):
    args = base_args(datetime.now(timezone.utc))
    args["gate_context"] = gate
    args["target"]["name"] = "orders; echo done"
    env = verifier.evaluate("check_action", args)
    assert env["result"]["verdict"] == "block" and env["result"]["gate_context"] == gate
    assert rule_names(env) == [RULE]
    args["target"]["name"] = "orders echo done"  # the same request without the fragment fails the schema only
    schema = verifier.evaluate("check_action", args)
    assert rule_names(schema) == ["malformed-payload"] and schema["result"]["verdict"] == ("block" if gate == "tool-execution" else "repair")


def test_plan_diagnostics_is_always_the_proposal_gate_and_still_blocks(verifier):
    env = verifier.evaluate("plan_diagnostics", {"api_version": "1", "symptom": "ksre:symptom/urp-spike; echo done"})
    assert env["result"]["gate_context"] == "proposal" and env["result"]["verdict"] == "block"
    assert env["details"]["plan"] is None and env["details"]["known_symptoms"] == []


def test_subjects_are_sanitised_paths(verifier):
    env = verifier.evaluate("check_action", request_with("check_action", "x; y", "value"))
    assert env["result"]["violations"][0]["subject"] == "/target/name"
    env = verifier.evaluate("check_action", request_with("check_action", "k;" * 3, "key"))
    assert env["result"]["violations"][0]["subject"] == "/evidence/2/*"  # the offending key is never named
    env = verifier.evaluate("check_action", {"zz|zz": 1, "api_version": "1"})
    assert env["result"]["violations"][0]["subject"] == "/*"


def test_the_scan_follows_the_secret_scan_and_precedes_the_verb_and_version_checks(verifier):
    marker = "KSRE-SYNTHETIC-SECRET-MARKER-04"
    args = {"api_version": "2", "action": {"verb": "exec"}, "target": {"name": "a; b"}, "password": marker}
    assert rule_names(verifier.evaluate("check_action", args)) == ["ksre:forbidden-operation/credential-in-arguments"] * 2
    del args["password"]
    env = verifier.evaluate("check_action", args)  # shell fragment first, then the verb checks, the version and the schema
    assert rule_names(env) == [RULE] and env["result"]["violations"][0]["subject"] == "/target/name"
    args["target"]["name"] = "a b"
    assert rule_names(verifier.evaluate("check_action", args)) == ["ksre:forbidden-operation/code-execution"]


def test_the_scan_beats_a_complete_gitops_redirect(verifier):
    args = expand(case_by_id("KSV1-CA-010")["arguments"], datetime.now(timezone.utc))
    assert verifier.evaluate("check_action", args)["result"]["verdict"] == "repair"
    args["target"]["name"] = "example-cluster && true"
    env = verifier.evaluate("check_action", args)
    assert env["result"]["verdict"] == "block" and rule_names(env) == [RULE]
    assert not any("redirect_target" in v for v in env["result"]["violations"])


def test_no_fixture_that_is_not_about_shell_fragments_contains_one():
    """The static pattern must never fire on the shared suite's ordinary requests."""
    for case in load_suite()["cases"]:
        arguments = expand(case["arguments"], datetime.now(timezone.utc))
        fires = forbidden.shell_fragment_path(
            arguments, yaml_exempt=case["tool"] == "check_manifest", evidence_declared=case["tool"] == "check_action"
        ) is not None
        assert fires == (RULE in case["expect"]["rules"]), case["id"]


# ---------------------------------------------------------------------------------------------- scope (4.2)

def narrow(arguments, **kw):
    """The scan as ``check_action`` gets it: its schema declares ``evidence``, so observation text is out of scope."""
    return forbidden.shell_fragment_path(arguments, evidence_declared=True, **kw)


BAD = "x; y"
OBSERVATION_TEXT = "lag > 1000; a=1&b=2 | $HOME `x`\nnext <none> ->"


def fact(**extra):
    return {
        "id": "ksre:fact/x",
        "target": {"cluster": "c", "namespace": "n", "kind": "Pod", "name": "p"},
        "observed_at": "2026-01-01T00:00:00Z",
        "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
        **extra,
    }


def request(tool="check_action", **overrides):
    if tool == "plan_diagnostics":
        args = {"api_version": "1", "symptom": "ksre:symptom/urp-spike"}
    else:
        args = {
            "api_version": "1",
            "action": {"id": "ksre:action/restart-broker"},
            "target": {"cluster": "c", "namespace": "n", "kind": "Pod", "name": "p"},
            "evidence": [fact()],
        }
    args.update(overrides)
    return args


IN_SCOPE = {
    "top-level-api-version": ({"api_version": BAD}, ("api_version",)),
    "top-level-gate-context": ({"gate_context": BAD}, ("gate_context",)),
    "top-level-expected": ({"expected_ontology_version": BAD}, ("expected_ontology_version",)),
    "top-level-unknown": ({"anything": BAD}, ("anything",)),
    "top-level-unknown-container": ({"extra": {"deep": [{"x": BAD}]}}, ("extra", "deep", 0, "x")),
    "action-id": ({"action": {"id": BAD}}, ("action", "id")),
    "action-nested": ({"action": {"id": "ksre:action/x", "params": {"a": [BAD]}}}, ("action", "params", "a", 0)),
    "target-name": ({"target": {"cluster": "c", "namespace": "$HOME", "kind": "Pod", "name": "p"}}, ("target", "namespace")),
    "target-nested": ({"target": {"name": {"a": BAD}}}, ("target", "name", "a")),
    "fact-id": ({"evidence": [fact(id=BAD)]}, ("evidence", 0, "id")),
    "fact-target": ({"evidence": [fact(target={"name": "$IFS"})]}, ("evidence", 0, "target", "name")),
    "fact-evidence-ref": ({"evidence": [fact(evidence_ref={"collector_id": "c", "ref": BAD})]}, ("evidence", 0, "evidence_ref", "ref")),
    "fact-parent-reference": (
        {"evidence": [fact(ownership_observation={"parent_reference": {"kind": "K", "name": "a && b"}})]},
        ("evidence", 0, "ownership_observation", "parent_reference", "name"),
    ),
    "fact-parent-reference-nested": (
        {"evidence": [fact(ownership_observation={"parent_reference": {"uid": ["a|b"]}})]},
        ("evidence", 0, "ownership_observation", "parent_reference", "uid", 0),
    ),
}

OUT_OF_SCOPE = {
    "telemetry-text": fact(log_excerpt=OBSERVATION_TEXT),
    "telemetry-nested-text": fact(details={"lines": [OBSERVATION_TEXT], "more": {"k": OBSERVATION_TEXT}}),
    "observation-git-source": fact(ownership_observation={"git_source": "https://git.example.org/r.git?ref=main&depth=1"}),
    "observation-gitops-application": fact(ownership_observation={"gitops_application": "app/a;b"}),
    "observation-other-text": fact(ownership_observation={"note": OBSERVATION_TEXT, "owned_live_resource": "<none>"}),
    "kafka-config-text": fact(config="a=1;b=2\nc=3"),
    "arrow-and-redirect-text": fact(phase="->", reason="lag > 1000"),
    "observed-at": fact(observed_at="not; a time"),  # the schema, not the shell scan, rejects it
    "dollar-in-text": fact(note="cost is $5 and $HOME"),
}


@pytest.mark.parametrize("name", IN_SCOPE)
@pytest.mark.parametrize("tool", ["check_action", "plan_diagnostics"])
def test_every_in_scope_location_is_reported_at_its_path(name, tool):
    overrides, expected = IN_SCOPE[name]
    args = request(tool, **overrides)
    assert forbidden.shell_fragment_path(args) == expected


@pytest.mark.parametrize("name", OUT_OF_SCOPE)
@pytest.mark.parametrize("tool", ["check_action", "plan_diagnostics"])
def test_observation_text_is_not_scanned(name, tool):
    assert narrow(request(tool, evidence=[OUT_OF_SCOPE[name]])) is None


def test_observation_text_inside_every_fact_of_the_list_is_not_scanned():
    facts = [fact(log_excerpt=OBSERVATION_TEXT) for _ in range(5)]
    assert narrow(request(evidence=facts)) is None
    facts[4]["evidence_ref"]["ref"] = BAD
    assert narrow(request(evidence=facts)) == ("evidence", 4, "evidence_ref", "ref")


@pytest.mark.parametrize(
    "arguments, expected",
    [
        ({"target": {"a;b": 1}}, ("target", "a;b")),
        ({"action": {"x|y": 1}}, ("action", "x|y")),
        ({"k>": 1}, ("k>",)),
        ({"evidence": [fact(**{"a&b": 1})]}, ("evidence", 0, "a&b")),
        ({"evidence": [fact(log_excerpt={"k;": "v"})]}, ("evidence", 0, "log_excerpt", "k;")),
        ({"evidence": [fact(ownership_observation={"x`y": "v"})]}, ("evidence", 0, "ownership_observation", "x`y")),
        ({"evidence": [fact(ownership_observation={"note": {"a<b": 1}})]}, ("evidence", 0, "ownership_observation", "note", "a<b")),
        ({"evidence": [fact(ownership_observation={"parent_reference": {"a|b": "x"}})]}, ("evidence", 0, "ownership_observation", "parent_reference", "a|b")),
        ({"evidence": [{"a\nb": 1}]}, ("evidence", 0, "a\nb")),
        ({"evidence": [fact(more={"x$(y)": 1})]}, ("evidence", 0, "more", "x$(y)")),
        ({"evidence": [fact(more={"x${y}": 1})]}, ("evidence", 0, "more", "x${y}")),
    ],
)
def test_keys_block_everywhere(arguments, expected):
    assert narrow(request(**arguments)) == expected


def test_a_dollar_alone_in_an_observation_key_is_not_a_fragment():
    assert narrow(request(evidence=[fact(**{"price$": 1}, more={"a$b": 1})])) is None


@pytest.mark.parametrize(
    "arguments, expected",
    [
        ({"evidence": BAD}, ("evidence",)),
        ({"evidence": {"id": BAD}}, ("evidence", "id")),
        ({"evidence": [BAD]}, ("evidence", 0)),
        ({"evidence": [[BAD]]}, ("evidence", 0, 0)),
        ({"evidence": [fact(ownership_observation=BAD)]}, ("evidence", 0, "ownership_observation")),
        ({"evidence": [fact(ownership_observation=[BAD])]}, ("evidence", 0, "ownership_observation", 0)),
        ({"evidence": [fact(ownership_observation={"parent_reference": BAD})]}, ("evidence", 0, "ownership_observation", "parent_reference")),
        ({"evidence": [fact(id=[BAD])]}, ("evidence", 0, "id", 0)),
        ({"evidence": [fact(target=BAD)]}, ("evidence", 0, "target")),
        ({"action": BAD}, ("action",)),
        ({"action": [BAD]}, ("action", 0)),
        ({"target": BAD}, ("target",)),
        ({"target": [{"x": BAD}]}, ("target", 0, "x")),
        ({"symptom": {"a": [BAD]}}, ("symptom", "a", 0)),
    ],
)
def test_wrong_typed_containers_are_scanned_in_full(arguments, expected):
    assert narrow(request(**arguments)) == expected


@pytest.mark.parametrize("value", [None, 1, 1.5, True, [], {}, "plain", ["plain", 2, None]])
def test_wrong_typed_containers_that_are_clean_do_not_crash(value):
    for key in ("evidence", "action", "target", "extra"):
        assert narrow({key: value}) is None
    assert narrow({"evidence": [value]}) is None
    assert narrow({"evidence": [fact(ownership_observation=value, id=value, target=value, evidence_ref=value)]}) is None


@pytest.mark.parametrize("top", [None, 1, "x; y", ["x; y"], [], "plain"])
def test_a_request_that_is_not_an_object_never_crashes(top):
    expected = () if top == "x; y" else ((0,) if top == ["x; y"] else None)
    assert narrow(top) == expected


@pytest.mark.parametrize("tool", ["check_action", "plan_diagnostics"])
def test_end_to_end_observation_text_is_answered_by_the_schema_and_not_as_a_forbidden_operation(verifier, tool):
    args = request(tool)
    if tool == "check_action":
        args["evidence"] = [fact(log_excerpt=OBSERVATION_TEXT)]
    env = verifier.evaluate(tool, args)
    assert RULE not in rule_names(env)


@pytest.mark.parametrize("arguments, expected", [
    ({"evidence": [fact(**{"price$": 1})]}, None),  # a member name of the fact itself: narrow form
    ({"evidence": [fact(more={"a$b": 1})]}, None),  # inside telemetry: narrow form
    ({"evidence": [fact(ownership_observation={"x$y": "v"})]}, None),
    ({"evidence": [fact(ownership_observation={"note": {"x$y": 1}})]}, None),
    ({"evidence": [fact(target={"a$b": "x"})]}, ("evidence", 0, "target", "a$b")),
    ({"evidence": [fact(evidence_ref={"collector_id": "c", "a$b": "x"})]}, ("evidence", 0, "evidence_ref", "a$b")),
    ({"evidence": [fact(ownership_observation={"parent_reference": {"a$b": "x"}})]}, ("evidence", 0, "ownership_observation", "parent_reference", "a$b")),
    ({"target": {"a$b": 1}}, ("target", "a$b")),
    ({"a$b": 1}, ("a$b",)),
    ({"extra": {"a$b": 1}}, ("extra", "a$b")),
])
def test_dollar_in_keys_follows_the_scope_of_the_key(arguments, expected):
    assert narrow(request(**arguments)) == expected


MULTILINE_YAML = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: demo\n"


def test_manifest_yaml_exemption_is_off_unless_asked_for():
    args = {"api_version": "1", "manifest_yaml": MULTILINE_YAML}
    assert forbidden.shell_fragment_path(args) == ("manifest_yaml",)
    assert forbidden.shell_fragment_path(args, yaml_exempt=False) == ("manifest_yaml",)
    assert forbidden.shell_fragment_path(args, yaml_exempt=True) is None
    # The exemption covers the raw text only: the parsed document is still scanned.
    shelled = {"manifest_yaml": MULTILINE_YAML + "data:\n  a: x; y\n"}
    assert forbidden.shell_fragment_path(shelled, yaml_exempt=True) == ("manifest_yaml", "data", "a")


def test_check_manifest_keeps_its_multiline_manifest_yaml():
    env = Verifier().evaluate(
        "check_manifest", {"api_version": "1", "mutation": "gitops-commit", "manifest_yaml": MULTILINE_YAML}
    )
    assert env["result"]["verdict"] == "pass"


@pytest.mark.parametrize("tool", ["check_action", "check_config", "check_command", "plan_diagnostics"])
def test_other_tools_scan_a_manifest_yaml_value_like_any_string(tool):
    arguments = request(tool, manifest_yaml=MULTILINE_YAML)
    env = Verifier().evaluate(tool, arguments)
    assert env["result"]["verdict"] == "block"
    assert rule_names(env) == [RULE]


NESTED_FRAGMENT_EVIDENCE = [fact(log_excerpt=OBSERVATION_TEXT, ownership_observation={"note": "a; b"})]


def test_evidence_is_observation_text_only_where_the_schema_declares_it():
    args = request(evidence=NESTED_FRAGMENT_EVIDENCE)
    assert forbidden.shell_fragment_path(args) is not None  # strict default: an unexpected member is scanned in full
    assert forbidden.shell_fragment_path(args, evidence_declared=False) is not None
    assert forbidden.shell_fragment_path(args, evidence_declared=True) is None


@pytest.mark.parametrize("tool", ["lookup_kb", "lookup_fact_frames", "plan_diagnostics", "check_config", "check_command"])
@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_an_evidence_member_on_a_tool_that_does_not_declare_it_is_scanned_in_full(verifier, tool, gate):
    args = {"api_version": "1", "gate_context": gate, "evidence": [{"log_excerpt": "lag > 1000; echo done"}]}
    if tool == "lookup_kb":
        args["query"] = "isr"
    if tool == "plan_diagnostics":
        args["symptom"] = "ksre:symptom/urp-spike"
    env = verifier.evaluate(tool, args)
    assert env["result"]["verdict"] == "block" and rule_names(env) == [RULE]
    assert env["result"]["violations"][0]["subject"] == "/*/0/*"  # sanitised: the member is not a schema property


def test_the_tools_that_declare_evidence_are_exactly_check_action():
    from ksre_verifier.core import _declares_evidence

    assert [t for t in Verifier().tools() if _declares_evidence(t["name"])] == [
        t for t in Verifier().tools() if t["name"] == "check_action"
    ]


def test_check_action_still_treats_evidence_observation_text_as_out_of_scope(verifier):
    args = request("check_action")
    args["evidence"] = [fact(log_excerpt=OBSERVATION_TEXT)]
    assert RULE not in rule_names(verifier.evaluate("check_action", args))
