"""Secret scan (contract 4.1): every rule has a positive case and a near-miss negative case.

Credential-shaped inputs are assembled at runtime from fragments so the literal shape never
appears in a committed file.
"""

from __future__ import annotations

import pytest

from ksre_verifier.secret_scan import is_secret_kind, normalise_key, scan

FAKE = "KSRE-SYNTHETIC-SECRET-MARKER-01"
PEM = "-----" + "BEGIN " + "RSA PRIV" + "ATE KEY" + "-----"
PEM_NEAR = "-----" + "BEGIN " + "PUB" + "LIC KEY" + "-----"
USERINFO = "https:" + "//" + "someone" + ":" + "pw" + "@" + "example.com/path"
BEARER = "Bea" + "rer " + "A" * 20
BASIC = "Ba" + "sic " + "dXNlcjpwYXNzd29yZDEyMw=="
JAAS = "pass" + "word" + "=" + "x"


def hit(value):
    result = scan(value)
    return result.rule if result else None


@pytest.mark.parametrize(
    "key",
    ["password", "Pass-Word", "db_passwd", "pwd", "secret_key", "AWS.Secret.Access.Key", "access-key",
     "private_key", "api-key", "ApiKey", "auth_token", "x.TOKEN.y", "client_secret", "credentials",
     "sasl.jaas.config", "ssl.keystore.password", "truststore.pass", "secret", "Authorization", "pass", "bearer",
     "tls.key", "ca.KEY", "passphrase", "key passphrase", "tls_key", "tls.keys", "TLS:Key", "private key", "secret_value", "Secret-Value", "session.cookie", "Cookie", "auth", "AUTH"],
)
def test_sensitive_key_positive(key):
    assert hit({key: FAKE}) == "sensitive-key"


@pytest.mark.parametrize("key", ["secrets", "keyboard", "key", "passenger", "bear", "authorized", "observed_at", "author", "authority", "cookbook"])
def test_sensitive_key_near_miss_keys(key):
    assert hit({key: FAKE}) is None


@pytest.mark.parametrize("value", [None, False, True, "", {}, []])
def test_sensitive_key_empty_values_are_not_secrets(value):
    assert hit({"password": value}) is None


@pytest.mark.parametrize("value", [0, 1.5, "x", {"v": 1}, [1], {"value": FAKE}])
def test_sensitive_key_non_empty_values_are_secrets(value):
    assert hit({"password": value}) == "sensitive-key"


def test_sensitive_key_path_points_at_the_value():
    result = scan({"evidence": [{"a": 1}, {"password": FAKE}]})
    assert result is not None and result.path == ("evidence", 1, "password")


def test_key_normalisation():
    assert normalise_key("Api-Key_x.Y") == "apikeyxy"


@pytest.mark.parametrize("kind,expected", [
    ("Secret", True), ("secrets", True), ("v1/Secret", True), ("Secret.v1", True), ("SECRETS.core", True),
    ("apps/v1/secret", True), ("SecretStore", False), ("ConfigMap", False), ("", False), (7, False), (None, False),
])
def test_secret_kind_normalisation(kind, expected):
    assert is_secret_kind(kind) is expected


def test_k8s_secret_payload():
    assert hit({"m": {"kind": "secret", "data": {"a": "b"}}}) == "k8s-secret-payload"
    assert hit({"m": {"kind": "Secret", "stringData": "x"}}) == "k8s-secret-payload"
    assert hit({"m": {"kind": "Secret", "data": {}}}) is None
    assert hit({"m": {"kind": "Secret"}}) is None
    assert hit({"m": {"kind": "ConfigMap", "data": {"a": "b"}}}) is None
    assert hit({"target": {"kind": "Secret", "name": "n"}}) is None


@pytest.mark.parametrize("kind", ["v1/Secret", "Secrets", "secrets", "core/v1/Secret", "SECRET", "Secret.v1"])
def test_k8s_secret_payload_with_a_non_canonical_kind(kind):
    assert hit({"m": {"kind": kind, "data": {"a": "b"}}}) == "k8s-secret-payload"
    assert hit({"evidence": [{"x": {"kind": kind, "stringData": "x"}}]}) == "k8s-secret-payload"
    assert hit({"m": {"kind": kind}}) is None
    assert hit({"m": {"kind": kind, "data": {}}}) is None


def test_the_key_rule_never_fires_on_a_field_of_the_wire_contract():
    """Every property name of both input schemas (and the ontology fact shape) is a plain key."""
    import json
    from importlib import resources

    from ksre import schemas as ksre_schemas

    from ksre_verifier.secret_scan import sensitive_key

    def names(node):
        if isinstance(node, dict):
            for key, child in node.items():
                if key == "properties" and isinstance(child, dict):
                    yield from child
                yield from names(child)
        elif isinstance(node, list):
            for child in node:
                yield from names(child)

    found = set()
    for tool in ("check_action", "plan_diagnostics"):
        found |= set(names(json.loads((resources.files("ksre_verifier.schemas") / f"{tool}.input.json").read_text(encoding="utf-8"))))
    found |= set(names(ksre_schemas.load(ksre_schemas.CONDITIONAL_FACT)))
    assert {"evidence_ref", "ownership_observation", "parent_reference", "kafka_cluster", "api_group", "grants_write_authority"} <= found
    assert [name for name in sorted(found) if sensitive_key(name)] == []


def test_k8s_secret_payload_directly_on_a_fact():
    fact = {"target": {"kind": "secrets", "name": "n"}, "stringData": {"a": "b"}}
    assert hit({"evidence": [fact]}) == "k8s-secret-payload"
    other = {"target": {"kind": "Pod", "name": "n"}, "data": {"a": "b"}}
    assert hit({"evidence": [other]}) is None
    empty = {"target": {"kind": "Secret", "name": "n"}, "data": {}}
    assert hit({"evidence": [empty]}) is None


def test_embedded_secret_manifest():
    assert hit({"t": "kind: Secret\ndata:\n  a: b"}) == "embedded-secret-manifest"
    assert hit({"t": '{"kind": "secret", "stringData": {}}'}) == "embedded-secret-manifest"
    assert hit({"t": "kind: Secret"}) is None
    assert hit({"t": "kind: SecretStore\ndata: x"}) is None
    assert hit({"t": "kind: ConfigMap\ndata: x"}) is None


def test_pem_private_key():
    assert hit({"t": "prefix " + PEM + " body"}) == "pem-private-key"
    assert hit({"t": PEM_NEAR}) is None
    assert hit({"t": "PRIVATE KEY"}) is None


def test_url_userinfo():
    assert hit({"u": USERINFO}) == "url-userinfo"


def url(scheme: str, userinfo: str, rest: str = "git.example.org/platform/kafka-gitops.git") -> str:
    return scheme + "://" + userinfo + "@" + rest


@pytest.mark.parametrize("scheme", ["ssh", "SSH", "git+ssh", "Git+SSH"])
def test_url_userinfo_user_without_password_is_fine_for_ssh(scheme):
    assert hit({"u": url(scheme, "git")}) is None
    assert hit({"u": "see " + url(scheme, "git") + " for the source"}) is None


@pytest.mark.parametrize("scheme", ["ssh", "git+ssh"])
def test_url_userinfo_password_is_always_a_hit(scheme):
    assert hit({"u": url(scheme, "git" + ":" + "x")}) == "url-userinfo"
    assert hit({"u": url(scheme, "git" + ":")}) == "url-userinfo"
    assert hit({"u": url(scheme, "git", "git.example.org@more/x")}) == "url-userinfo"  # a second ``@`` in the authority
    assert hit({"u": url(scheme, "git", "git.example.org/x@more")}) is None  # an ``@`` in the path is not userinfo
    assert hit({"u": url(scheme, "git", "git.example.org:secret" + "@other.example.org/x")}) == "url-userinfo"


@pytest.mark.parametrize("scheme", ["https", "http", "git", "ftp", "xssh", "sshx", "ssh+x", "s", "", "ws"])
def test_url_userinfo_user_without_password_is_a_hit_for_other_schemes(scheme):
    assert hit({"u": url(scheme, "git")}) == "url-userinfo"
    assert hit({"u": url(scheme, "a" * 40)}) == "url-userinfo"


def test_url_userinfo_the_scheme_must_be_the_word_before_the_separator():
    assert hit({"u": "ssh " + url("https", "git")}) == "url-userinfo"
    assert hit({"u": url("ssh", "git") + " " + url("https", "git")}) == "url-userinfo"  # the second one decides
    assert hit({"u": url("ssh", "git") + " " + url("git+ssh", "git")}) is None
    assert hit({"u": "a" * 100 + url("ssh", "git")}) == "url-userinfo"  # not the ``ssh`` scheme, only a word ending in it


@pytest.mark.parametrize("value", [
    "https://host?email=a@b.example", "ssh://git@host?x=a@b", "ssh://git@host#a@b", "https://host#f@g", "https://host/p?x=a@b",
    "ssh://git@host:2222/org/repo.git?ref=a@b",
])
def test_url_userinfo_the_authority_ends_at_query_and_fragment(value):
    assert hit({"u": value}) is None


@pytest.mark.parametrize("value", [
    "https://user" + ":" + "pw@host?x", "https://tok@host#f", "https://tok@host?x=1", "ssh://git" + ":" + "pw@host?x",
    "ssh://git@host" + "@x?y", "https://tok@host",
])
def test_url_userinfo_still_a_hit_before_a_query_or_fragment(value):
    assert hit({"u": value}) == "url-userinfo"


@pytest.mark.parametrize("value", ["https://example.org/a@b", "ssh://git.example.org/a@b", "mailto:someone@example.org", "git@example.org:org/repo.git", "a@b"])
def test_url_userinfo_near_misses(value):
    assert hit({"u": value}) is None
    assert hit({"u": "https://example.com/path@x"}) is None
    assert hit({"u": "git@example.com:org/repo"}) is None
    assert hit({"u": "https://example.com:8080/a"}) is None


def test_auth_header_value():
    assert hit({"h": BEARER}) == "auth-header-value"
    assert hit({"h": BASIC}) == "auth-header-value"
    assert hit({"h": BEARER.lower()}) == "auth-header-value"
    assert hit({"h": "Bea" + "rer short"}) is None
    assert hit({"h": "prefix " + BEARER}) == "auth-header-value"
    assert hit({"h": "Authorization: " + BEARER + " and more text"}) == "auth-header-value"
    assert hit({"h": "x-" + BEARER}) == "auth-header-value"
    assert hit({"h": "Not" + BEARER}) is None  # the scheme must start a word
    assert hit({"h": "Bea" + "rer " + "A" * 15}) is None


def test_jaas_inline_password():
    assert hit({"j": "x " + JAAS + " y"}) == "jaas-inline-password"
    assert hit({"j": "pass" + "word="}) is None
    assert hit({"j": "pass" + "word= x"}) == "jaas-inline-password"
    assert hit({"j": "pass" + "word = x"}) == "jaas-inline-password"
    assert hit({"j": "PASS" + "WORD :\tx"}) == "jaas-inline-password"
    assert hit({"j": "pass" + "word: x"}) == "jaas-inline-password"
    assert hit({"j": "pass" + "word ="}) is None
    assert hit({"j": "pass" + "word: "}) is None
    assert hit({"j": "passwords are rotated"}) is None


def test_nested_lists_and_dicts_are_walked():
    assert hit({"a": [[{"b": [{"c": JAAS}]}]]}) == "jaas-inline-password"
    assert hit({"a": [[{"b": [{"c": "fine"}]}]]}) is None


def test_clean_request_has_no_hit():
    from fixture_support import base_args

    assert scan(base_args()) is None


JWT_HEAD = "ey" + "J" + "hbGciOiJub25l"
JWT_BODY = "c3ludGhldGljLXBheWxvYWQ"
JWT_SIG = "c3ludGhldGljLXNpZw"


def test_jwt_shaped_token_value():
    token = ".".join([JWT_HEAD, JWT_BODY, JWT_SIG])
    assert hit({"v": token}) == "jwt-shaped-token"
    assert hit({"v": "prefix " + token + " suffix"}) == "jwt-shaped-token"
    assert hit({"v": [token]}) == "jwt-shaped-token"
    # near misses: first segment not starting with the JSON marker, a short segment, only two segments
    assert hit({"v": ".".join(["xx" + JWT_HEAD[2:], JWT_BODY, JWT_SIG])}) is None
    assert hit({"v": ".".join([JWT_HEAD, JWT_BODY, "short"])}) is None
    assert hit({"v": ".".join([JWT_HEAD, JWT_BODY])}) is None
