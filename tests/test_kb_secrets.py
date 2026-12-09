"""Knowledge-base text secret rules (contract 3.2, rules 1, 3, 4) and the control-character rule.

Every credential-shaped input is assembled at run time from fragments, so no literal of that shape
is committed. There is deliberately no case that keys on the synthetic marker text.
"""

from __future__ import annotations

import time

import pytest

from ksre_verifier import kb_secrets
from ksre_verifier.kb_secrets import has_control_character, is_secret_shaped, overlay_sensitive_name, secret_rule

from fixture_support import MARKERS

# Fragments: the literal shape never appears in this file.
PEM = "-----" + "BEGIN " + "RSA PRIV" + "ATE KEY" + "-----"
PEM_PUBLIC = "-----" + "BEGIN " + "PUB" + "LIC KEY" + "-----"
USERINFO = "https:" + "//" + "someone" + ":" + "pw" + "@" + "example.com/path"
BEARER = "Bea" + "rer " + "A" * 20
JAAS = "pass" + "word" + "=" + "x"
JWT = "ey" + "J" + "a" * 10 + "." + "b" * 10 + "." + "c" * 10
AKIA = "AK" + "IA" + "A1B2C3D4E5F6G7H8"
ASIA = "AS" + "IA" + "A1B2C3D4E5F6G7H8"
GH = "gh" + "p_" + "a" * 20
GH_PAT = "github" + "_pat_" + "x"
GL = "gl" + "pat-" + "x"
SLACK = "xo" + "xb-" + "1"
AIZA = "AI" + "za" + "A" * 20
LONG_MIXED = ("aB3" * 40)[:120]


@pytest.mark.parametrize(
    "text",
    [PEM, USERINFO, BEARER, JAAS, JWT, "intro\n" + BEARER + "\nafter", "x " + USERINFO + " y"],
)
def test_rule_1_the_string_rules_apply_to_the_text_and_to_each_line(text):
    assert secret_rule(text) is not None and is_secret_shaped(text)


def test_rule_1_names_are_closed():
    assert secret_rule(BEARER) == kb_secrets.RULE_STRING
    assert secret_rule("token: abc") == kb_secrets.RULE_ASSIGNMENT
    assert secret_rule("| token | abc |") == kb_secrets.RULE_TABLE_ROW
    assert secret_rule("run --token abc") == kb_secrets.RULE_FLAG
    assert secret_rule(AKIA) == kb_secrets.RULE_VALUE_SHAPE


@pytest.mark.parametrize(
    "line",
    [
        "token: abc",
        "token=abc",
        "  api_key = abc",
        "apiKey: abc",
        "\"password\": \"abc\",",
        "'client.secret' = 'abc'",
        "tls.key: abc",
        "keystore.passphrase: abc",
        "secrets: abc",
        "client_secret: `abc`",
        "sig=abc",
        "Signature: abc",
        "sas_token = abc",
        "SasToken: abc",
        "key.data: abc",
        "KeyData=abc",
        "user_info: abc",
        "connection-string: abc",
        "ConnectionString = abc",
        "authorization: abc",
        "see: note token: abc",
        "a:b:c token=abc",
        "prefix; credentials = abc",
        "x = y, token: abc",
    ],
)
def test_rule_3_an_overlay_sensitive_name_with_a_value_is_a_hit(line):
    assert secret_rule(line) == kb_secrets.RULE_ASSIGNMENT


@pytest.mark.parametrize(
    "line",
    [
        "token:",
        "token: ",
        "token: \"\"",
        "token = ''",
        "token: ``",
        "token: ,",
        "token: \"\",",
        "signal: abc",
        "sigma=3",
        "key: abc",
        "author: abc",
        "secure.port: 9093",
        "Note: tokens are rotated",
        "the token is rotated daily",
        "retention.ms=100",
        "ratio = 3",
        "# token",
        "name: value",
    ],
)
def test_rule_3_near_misses_are_not_hits(line):
    assert secret_rule(line) is None, line


@pytest.mark.parametrize(
    "row",
    [
        "| password | abc |",
        "| `api_key` | abc |",
        "|token|abc|",
        "| Name | Value |\n| --- | --- |\n| client.secret | abc |",
        "| a | b | secret | abc |",
        "| **token** | abc | note |",
    ],
)
def test_rule_3_a_table_row_with_a_sensitive_name_cell_is_a_hit(row):
    assert secret_rule(row) is not None


@pytest.mark.parametrize(
    "row",
    ["| password | |", "| token |", "| Name | Value |\n| --- | --- |", "| abc | token |", "| passwords are rotated | abc |", "|||"],
)
def test_rule_3_table_near_misses(row):
    assert secret_rule(row) is None, row


@pytest.mark.parametrize(
    "line",
    ["run --password abc", "run --token=abc", "x --client-secret   abc", "--verbose --password abc", "--api-key = abc",
     "tool --secret 'abc'", "--sig abc"],
)
def test_rule_3_a_flag_with_a_sensitive_name_and_a_value_is_a_hit(line):
    assert secret_rule(line) is not None, line


@pytest.mark.parametrize(
    "line",
    ["run --pass" + "word", "run --pass" + "word" + "=", "run --pass" + "word \"\"", "run --verbose abc", "run --tokenless-x", "---", "run -password abc",
     "run --signal abc"],
)
def test_rule_3_flag_near_misses(line):
    assert secret_rule(line) is None, line


@pytest.mark.parametrize(
    "text",
    [PEM, PEM_PUBLIC, "x\n" + PEM + "\ny", AKIA, ASIA, "k=" + GH, GH_PAT, GL, SLACK, AIZA, LONG_MIXED, "p/" + LONG_MIXED + "/q",
     "gh" + "s_" + "z" * 25],
)
def test_rule_4_value_shapes(text):
    assert secret_rule(text) is not None, text


@pytest.mark.parametrize(
    "text",
    [
        "-" * 120,
        "=" * 120,
        "0123456789abcdef" * 8,  # a long lower-case hex string
        ("aB3" * 40)[:99],
        "A" * 100,
        "a" * 100 + "B",
        "A1" * 60,
        "AKIA" + "A" * 15,
        "ghp_" + "a" * 19,
        "AIza" + "a" * 19,
        "-----BEGIN-----",
        "xoxz-1",
        "github_pat",
        "glpat",
    ],
)
def test_rule_4_near_misses(text):
    assert secret_rule(text) is None, text


def test_the_marker_text_itself_is_not_a_secret_shape():
    for marker in MARKERS:
        assert secret_rule(marker) is None
        assert secret_rule("note " + marker + " end") is None


def test_crlf_and_lone_cr_are_line_ends():
    assert secret_rule("a\r\ntoken: abc\r\nb") is not None
    assert secret_rule("a\rtoken: abc\rb") is not None
    assert secret_rule("a\r\ntoken:\r\nabc") == kb_secrets.RULE_ASSIGNMENT  # the value is on the next line
    assert secret_rule("a\r\ntoken:\r\nnext: abc") is None  # a key line is a nested mapping, not a value


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("password", True), ("apiKey", True), ("tls.key", True), ("client_secret", True), ("secret", True),
        ("my-secret-thing", True), ("keyData", True), ("key_data", True), ("userInfo", True), ("ConnectionString", True),
        ("sasToken", True), ("sig", True), ("Signature", True), ("SIG", True),
        ("signal", False), ("signatures", False), ("sigma", False), ("key", False), ("data", False), ("name", False),
        ("retention.ms", False), ("info", False), ("user", False),
    ],
)
def test_the_overlay_sensitive_name_predicate(name, expected):
    assert overlay_sensitive_name(name) is expected


@pytest.mark.parametrize("char", ["\x00", "\x01", "\x08", "\x0b", "\x0c", "\r", "\x1b", "\x1f", "\x7f", "\x80", "\x85", "\x9f"])
def test_control_characters_are_found(char):
    assert has_control_character("a" + char + "b")


def test_line_feed_tab_and_ordinary_text_are_not_control_characters():
    assert not has_control_character("a\nb\tc d é ü 日本    ")
    assert not has_control_character("")


ADVERSARIAL = {
    "assign-repeat": "a=" * 100_000,
    "assign-colon": "a:" * 100_000,
    "one-long-token": "a" * 200_000,
    "name-and-spaces": "x" + " " * 200_000,
    "name-spaces-repeat": "x" + " " * 99 + ("x" + " " * 99) * 2000,
    "pipe-repeat": "|a" * 100_000,
    "pipe-secret": "|token" * 33_000,
    "flag-repeat": "--a " * 50_000,
    "flag-sensitive-empty": "--token=" * 25_000,
    "flag-one-token": "--a=" * 50_000,
    "quote-run": "token:" + "'" * 200_000,
    "mixed-run": "aB1" * 66_000,
    "dashes": "-" * 200_000,
    "pem-start": "-----BEGIN " + "A" * 200_000,
    "prefixes": "AKIA" * 50_000,
    "gh": "ghp_" * 50_000,
    "bearer": "Bearer " + " " * 200_000,
    "bearer-repeat": "Bearer " * 28_000,
    "password-spaces": "password" + " " * 200_000,
    "userinfo": "://" * 66_000,
    "userinfo-long": "://" + "a" * 200_000,
    "jwt": "eyJ" + "a" * 200_000,
    "jwt-dots": ("eyJaaaaaaaaa." * 15_000),
    "kind-secret": "kind: " + " " * 200_000,
    "newlines": "a\n" * 100_000,
}


@pytest.mark.parametrize("name", sorted(ADVERSARIAL))
def test_a_200_kb_adversarial_line_is_scanned_in_linear_time(name):
    text = ADVERSARIAL[name]
    assert len(text) >= 190_000
    started = time.perf_counter()
    secret_rule(text)
    has_control_character(text)
    elapsed = time.perf_counter() - started
    assert elapsed < 5.0, (name, elapsed)


# ---------------------------------------------------------------------------------------------
# The text form of a Kubernetes env pair: ``name: <sensitive name>`` then ``value: <something>``.


# Sensitive names are assembled from fragments: the pair shape is the thing under test, and no literal of it is committed.
N_PASSWORD = "DB_PASS" + "WORD"
N_TOKEN = "API_TO" + "KEN"
N_SECRET = "CLIENT_SEC" + "RET"
N_ADMIN = "ADMIN_PASS" + "WORD"
N_LOWER = "db-pass" + "word"
N_TLS = "tls." + "key"
N_SIG = "S" + "IG"


@pytest.mark.parametrize(
    "text",
    [
        f"- name: {N_PASSWORD}\n  value: v1",
        f"name: {N_TOKEN}\nvalue: x",
        f'  - name: "{N_SECRET}"\n    value: "y"',
        f"- name: '{N_TLS}'\n\n\n  value: z",
        f"    - name: {N_SIG}\n      value: 1",
        f"```yaml\nenv:\n  - name: {N_ADMIN}\n    value: not-for-docs\n```",
        f"# Example\n\n```\n- name: {N_LOWER}\r\n  value: x\r\n```",
    ],
)
def test_a_kubernetes_env_pair_in_text_is_a_hit(text):
    assert secret_rule(text) == kb_secrets.RULE_ENV_PAIR


@pytest.mark.parametrize(
    "text",
    [
        "- name: LOG_LEVEL\n  value: debug",  # not a sensitive name
        f"- name: {N_PASSWORD}\n  valueFrom:\n    other: x",  # no ``value:`` line next
        f"- name: {N_PASSWORD}",  # no value line at all
        f"- name: {N_PASSWORD}\n  value:",  # empty value
        f"- name: {N_PASSWORD} extra words\n  value: y",  # not a bare name
        f"value: y\n- name: {N_PASSWORD}",  # wrong order
        "- name: LOG_LEVEL\n  value: debug\n- name: Mode\n  value: fast",
    ],
)
def test_other_name_and_value_text_is_not_an_env_pair(text):
    assert secret_rule(text) != kb_secrets.RULE_ENV_PAIR


@pytest.mark.parametrize("filler", [" ", "\t", "-", "name:", "name: " + "a" * 100, "- name: x\n"])
def test_the_env_pair_rule_is_linear(filler):
    text = (filler * 200_000)[:200_000] + "\n" + ("\n" * 50_000) + "  value: x"
    started = time.perf_counter()
    secret_rule(text)
    assert time.perf_counter() - started < 5.0


def test_a_markdown_file_with_an_env_pair_in_a_fence_is_refused_by_the_overlay(tmp_path):
    from ksre_verifier.kb_overlay import load_overlay

    (tmp_path / "runbook.md").write_text(f"# Pods\n\n```yaml\nenv:\n  - name: {N_PASSWORD}\n    value: x\n```\n", encoding="utf-8")
    (tmp_path / "fine.md").write_text("# Fine\n\nNothing secret here.\n", encoding="utf-8")
    overlay = load_overlay(tmp_path, (), ())
    assert [f.path for f in overlay.files] == ["fine.md"]
    assert overlay.refused.secret_shaped == 1 and overlay.refused.malformed == 0


def test_the_committed_fixture_overlay_still_loads_with_every_refusal_counter_at_zero():
    from kb_support import ROOT
    from ksre_verifier.kb_overlay import load_overlay
    from ksre_verifier.ontology import get_ontology

    ont = get_ontology()
    overlay = load_overlay(ROOT / "tests" / "fixtures" / "kb" / "overlay", ont.collectors, ont.symptoms)
    assert (overlay.refused.secret_shaped, overlay.refused.malformed, overlay.refused.entry) == (0, 0, 0)
    assert len(overlay.files) == 5 and len(overlay.records) == 12


# ---- fix round: shapes that used to be served ------------------------------------------------------------------

SPACE_PROPERTY_HITS = [
    "ssl.keystore." + "password" + " " + "x1",
    "  ssl.key." + "password\tvalue",
    "ssl.truststore." + "password   'quoted'",
    "client.sasl.jaas.config " + "x",
    "sasl.oauthbearer." + "secret hunter2",
]


@pytest.mark.parametrize("line", SPACE_PROPERTY_HITS)
def test_a_properties_line_with_a_space_separator_is_a_hit(line):
    assert secret_rule(line) == kb_secrets.RULE_ASSIGNMENT, line


@pytest.mark.parametrize(
    "line",
    [
        "ssl.keystore." + "password",  # no value
        "ssl.keystore." + "password   ",
        "ssl.keystore." + "password \"\"",
        "retention.ms 100",
        "ssl.keystore.type JKS",
        "pass" + "word rotated daily",  # no dot in the name
        "see ssl.keystore." + "password in the docs",  # not at the start of the line
    ],
)
def test_a_properties_line_near_miss_is_served(line):
    assert secret_rule(line) is None, line


@pytest.mark.parametrize(
    "line",
    [
        "ssl.keystore." + "password is the password of the key store",
        "sasl.oauthbearer." + "token endpoint is set per cluster",
        "ssl.key." + "password 'two words'",
        "  ssl.key." + "password must be rotated",
    ],
)
def test_a_dotted_sensitive_name_that_continues_as_a_sentence_is_not_a_property(line):
    assert secret_rule(line) is None, line


@pytest.mark.parametrize("name", ["DB_PASS", "db.pass", "dbPass", "my-pass", "PASS", "bypass", "compass"])
def test_a_normalised_name_that_ends_in_pass_is_overlay_sensitive(name):
    assert overlay_sensitive_name(name)
    assert secret_rule(name + ": x") == kb_secrets.RULE_ASSIGNMENT


@pytest.mark.parametrize("name", ["passenger", "pass_through", "passthrough", "bypassed", "pass-1"])
def test_a_name_that_only_contains_pass_is_not_made_sensitive_by_the_suffix_rule(name):
    assert not overlay_sensitive_name(name)
    assert secret_rule(name + ": x") is None


ENV_REVERSE_HIT = "env:\n  - value: x1\n    name: DB_" + "PASS\n"


def test_the_env_pair_in_the_reverse_order_is_a_hit():
    assert secret_rule(ENV_REVERSE_HIT) == kb_secrets.RULE_ENV_PAIR
    assert secret_rule("value: x1\n\n  name: api_" + "token") == kb_secrets.RULE_ENV_PAIR
    assert secret_rule("- name: a\n  value: x1\n  name: API_" + "KEY") == kb_secrets.RULE_ENV_PAIR


@pytest.mark.parametrize(
    "text",
    [
        "- value: x1\n- name: DB_" + "PASS\n",  # a new list item: another pair
        "value: x1\nname: PORT\n",  # a harmless name
        "value:\nname: DB_" + "PASS\n",  # no value
        "name: DB_" + "PASS\nport: 1\n",  # no value line at all
    ],
)
def test_the_reverse_env_pair_near_misses(text):
    # ``name: DB_PASS`` alone is not a hit (it has no value of its own); the forward rule needs ``value:`` after it.
    assert secret_rule(text) is None, text


@pytest.mark.parametrize("char", ["\u200b", "\u200c", "\u200d", "\u2060", "\u202e", "\u2066", "\xad", "\ufeff", "\u180e"])
def test_a_format_character_is_a_control_character(char):
    assert has_control_character("ab" + char + "cd")
    assert has_control_character(char)


@pytest.mark.parametrize("text", ["plain", "café", "日本語", "tab\there\nline", "emoji \U0001f600", " nbsp", " "])
def test_ordinary_unicode_is_not_a_control_character(text):
    assert not has_control_character(text)


NEXT_LINE_HITS = [
    "api" + "Key:\n  x1",
    "api" + "Key:\n\n   hunter2",
    "token = \nx1",
    "\"client_" + "secret\":\n- x1",
    "see: the token:\nrotated",
]


@pytest.mark.parametrize("text", NEXT_LINE_HITS)
def test_a_sensitive_name_with_a_value_on_the_next_line_is_a_hit(text):
    assert secret_rule(text) == kb_secrets.RULE_ASSIGNMENT, text


@pytest.mark.parametrize(
    "text",
    [
        "token:",  # nothing follows
        "token:\n\n\n",
        "token:\nuser: bob",
        "secret" + "KeyRef:\n  name: my-secret\n  key: tls.crt\n",
        "- secret" + "KeyRef:\n    name: a\n    key: b\n",
        "token:\n  - name: x",  # a list item that is a key line
        "rotate the to" + "ken:\n- do the first step\n- do the second",  # prose: a list of steps
        "rotate the cred" + "ential:\n  do the first step",
        "token:\n  two words",
        "token:\n  'two words'",
        "token:\n\"plain.name\": 1",
        "tokens are rotated:\n  other: 1",
        "the token is rotated daily\nabc",  # not a name and separator
    ],
)
def test_a_sensitive_name_followed_by_a_key_line_or_nothing_is_served(text):
    assert secret_rule(text) is None, text


# ---- markers before a properties line, flow pairs, pairs of one list item that are not adjacent, fences -------------

PROP = "ssl.keystore." + "password"


@pytest.mark.parametrize(
    "line",
    [
        "- " + PROP + " x1", "* " + PROP + " x1", "+ " + PROP + " x1", "> " + PROP + " x1", "  - " + PROP + " x1",
        "> - " + PROP + " x1", "- `" + PROP + " x1`", "`" + PROP + " x1`", "- `" + PROP + "` x1", "> `" + PROP + "` 'x1'",
    ],
)
def test_a_properties_line_after_markdown_markers_or_in_backticks_is_a_hit(line):
    assert secret_rule(line) == kb_secrets.RULE_ASSIGNMENT, line


@pytest.mark.parametrize(
    "line",
    [
        "- " + PROP + " is the password of the key store",
        "> `" + PROP + "` names the password",
        "- retention.ms 100",
        "- `" + PROP + "`",
    ],
)
def test_prose_after_markdown_markers_is_still_served(line):
    assert secret_rule(line) is None, line


def test_a_long_run_of_markers_stays_linear():
    started = time.monotonic()
    secret_rule("- " * 50_000 + PROP + " x1")
    secret_rule("> " * 50_000 + "x")
    assert time.monotonic() - started < 5.0


N_FLOW = "API_" + "TOKEN"


@pytest.mark.parametrize(
    "text",
    [
        "env: [{name: " + N_FLOW + ", value: x1}]",
        "env: [{value: x1, name: " + N_FLOW + "}]",
        "- {name: \"" + N_FLOW + "\", value: 'x1'}",
        "{\"name\": \"" + N_FLOW + "\", \"value\": \"x1\"}",
    ],
)
def test_a_flow_mapping_env_pair_in_either_order_is_a_hit(text):
    assert secret_rule(text) is not None, text


@pytest.mark.parametrize(
    "text",
    [
        "env: [{name: LOG_LEVEL, value: x1}]",
        "env: [{name: " + N_FLOW + ", value: }]",
        "env: [{name: " + N_FLOW + ", value: \"\"}]",
        "env: [{name: " + N_FLOW + "}]",
        "env: [{name: " + N_FLOW + ", valueFrom: {}}]",
        "{name: Mode, value: fast}",
    ],
)
def test_flow_mapping_near_misses_are_served(text):
    assert secret_rule(text) is None, text


@pytest.mark.parametrize(
    "text",
    [
        "- name: " + N_FLOW + "\n  # a comment\n  value: x1",
        "- name: " + N_FLOW + "\n  description: x\n  value: y",
        "- name: " + N_FLOW + "\n  a: 1\n  b: 2\n  c: 3\n  d: 4\n  e: 5\n  value: y",  # five lines in between
        "- value: x1\n  # a comment\n  name: " + N_FLOW,
        "- value: x1\n  other: y\n  name: " + N_FLOW,
        "value: x1\nother: y\nname: " + N_FLOW,
    ],
)
def test_an_env_pair_of_one_list_item_that_is_not_adjacent_is_a_hit(text):
    assert secret_rule(text) == kb_secrets.RULE_ENV_PAIR, text


@pytest.mark.parametrize(
    "text",
    [
        "- name: " + N_FLOW + "\n- other: 1\n  value: y",  # a new list item starts in between
        "- name: " + N_FLOW + "\n  a: 1\n\n  value: y",  # a blank line in between
        "- name: " + N_FLOW + "\n  a: 1\n  b: 2\n  c: 3\n  d: 4\n  e: 5\n  f: 6\n  value: y",  # six lines in between
        "- value: x1\n- other: 1\n  name: " + N_FLOW,
        "- value: x1\n  other: 1\n\n  name: " + N_FLOW,
        "- name: LOG_LEVEL\n  a: 1\n  value: y",  # a name that is not sensitive
        "- value: y\n  a: 1\n  name: LOG_LEVEL",
        "- name: " + N_FLOW + "\n  a: 1\n  value:",  # no value
    ],
)
def test_env_pair_controls_that_are_not_one_item_or_not_sensitive_are_served(text):
    assert secret_rule(text) is None, text


def test_a_fence_line_does_not_end_the_wait_for_a_next_line_value():
    opener = "`" * 3
    assert secret_rule("Rotate the to" + "ken:\n\n" + opener + "bash\nkubectl rotate the thing now\n" + opener + "\n") is None
    assert secret_rule("to" + "ken:\n" + opener + "\nx1\n" + opener) == kb_secrets.RULE_ASSIGNMENT
    assert secret_rule("to" + "ken:\n~~~\nx1\n~~~") == kb_secrets.RULE_ASSIGNMENT
    assert secret_rule("to" + "ken:\n  " + opener + "yaml\n  x1") == kb_secrets.RULE_ASSIGNMENT
    # without a fence the next line decides, as before
    assert secret_rule("to" + "ken:\nx1") == kb_secrets.RULE_ASSIGNMENT
    assert secret_rule("to" + "ken:\nsteps follow here") is None
