# kafka-sre-verifier-mcp: wire contract v1

This document specifies the request and response contract of the verification service, the
verdict precedence it applies, and the ontology pin it is evaluated against. Both transports
(stdio MCP and loopback HTTP) implement exactly this contract. The shared fixture suite in
`fixtures/v1/cases.json` holds executable examples of every rule here.

Every rule below was checked against the behaviour of the pinned ontology package (`ksre` 0.3.0,
the merged, not yet released commit and its published bundle digest recorded in
`src/ksre_verifier/ontology_pin.json`). Verdicts, violation codes, the fail-closed table and the
payload checks come from the ontology (`ksre.verdicts`, `definitions/verification.yaml`); this
document says how the service uses them and never restates them as its own vocabulary.

## 0. Non-negotiable properties

- P1. The service holds no credentials, opens no outbound connections, spawns no subprocesses,
  writes no files, and runs no cluster command. It only evaluates the JSON it is given against the
  pinned ontology.
- P2. `result.verdict` is exactly one of `pass`, `repair`, `block`, `escalate`. `check_action` and
  `plan_diagnostics` never emit `escalate` (section 10). `check_config` emits `escalate` only when
  a pinned config-invariant rule's verdict for that gate is `escalate` and the claim is `cited`.
  `unverified` is never a verdict; it exists only as a value of `result.claim_status`.
- P3. Every response has `grants_write_authority: false` (schema `const`).
- P4. No response body and no log line contains text taken from the request, with one exception:
  identifiers that the service has matched against the pinned ontology (a known action id, a known
  symptom id, a known collector id, an ontology resource/invariant id). `check_config`,
  `check_manifest` and `check_command` may also name the offending configuration key, manifest
  field or command flag when that name matches the public identifier pattern and does not contain
  a synthetic secret marker. The submitted value is never copied. In particular: no request
  values, no URL path or query, no unknown tool name, no exception text, no
  JSON-schema validator message (they embed the offending instance), no free text produced by
  `ksre` (its messages interpolate request values with `repr`). All `message` strings are static
  text chosen by the service or by the ontology helper that built the result.
- P5. Fail closed: anything the service cannot evaluate yields a verdict that does not permit
  execution. There is no code path that returns `pass` by default.
- P6. Both transports call one function, `Verifier.evaluate(tool_name, arguments) -> dict`, which
  owns every rule in sections 4-7 including the deadline. Transports contain no verdict logic (the
  HTTP transport only maps a finished result to a status code, section 8).
- P7. HTTP binds only to a loopback address. A non-loopback `--host` is a startup error. There is
  no override flag.
- P8. Trust model: the service validates the consistency and freshness of the evidence it is
  given; it cannot authenticate it. Evidence is supplied by the harness from read-only collectors.
  A `pass` means "the deterministic checks hold for the supplied evidence", nothing more.

## 1. Tools

| Tool (MCP name)    | HTTP route                  |
|--------------------|-----------------------------|
| `check_action`     | `POST /v1/check-action`     |
| `plan_diagnostics` | `POST /v1/plan-diagnostics` |
| `check_config`     | `POST /v1/check-config`     |
| `check_manifest`   | `POST /v1/check-manifest`   |
| `check_command`    | `POST /v1/check-command`    |

`GET /v1/tools` returns `{"api_version": "1", "tools": [{"name", "description",
"inputSchema", "outputSchema"}, ...], "ontology": {...}}` (the `ontology` block is the one of
section 3). The `tools` array carries the same data
MCP `tools/list` serves (same names, descriptions, `inputSchema`, `outputSchema`; equal after
canonical JSON serialisation). Out of scope: health/metrics endpoints and any other tool.
`check_config`, `check_manifest` and `check_command` are offline: they do not call a cluster and
they do not implement `kubectl --dry-run=server`.

`check_action` is for proposed mutations. Read-only collector calls are not vouched for by it
(a verb-only read ends in `unknown-action`); harness hooks should not route reads to it.

## 2. Requests

Common string patterns: NAME = `^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`.
TIMESTAMP = RFC 3339 with a mandatory `Z` or numeric offset, enforced by an explicit regex in the
schema (`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$`)
and additionally parsed; JSON-schema `format` alone is not enforcement.

`api_version` is this service's wire version. It is not the ontology `contract_version` that
appears inside results; the two are never mixed.

### 2.1 check_action

```json
{
  "api_version": "1",
  "gate_context": "tool-execution",
  "action": {"id": "ksre:action/restart-broker", "verb": "delete"},
  "target": {"cluster": "c", "namespace": "kafka", "kind": "Pod", "name": "broker-0",
             "api_group": "", "broker_id": 0, "kafka_cluster": "c"},
  "evidence": [],
  "expected_ontology_version": "0.3.0",
  "expected_bundle_digest": "sha256:5fb38c3104aa19e13382ae2af10bc25f3cc06dfbc8562e3ac277d0a18829242a"
}
```

- `api_version` (required): only the string `"1"` is known.
- `gate_context` (optional, default `"tool-execution"`; the ontology's words): `"tool-execution"` =
  the caller is about to run a tool or command; `"proposal"` = the caller is checking prose or a
  config/change proposal that this call will not execute. A missing, invalid or undeterminable
  value is `tool-execution` (ontology rule R8); an invalid value additionally fails the schema
  stage.
- `action` (required): object with at least one of `id`
  (`^ksre:action/[a-z0-9][a-z0-9-]{0,100}$`) and `verb` (closed enum: `get`, `list`, `watch`,
  `create`, `apply`, `patch`, `edit`, `replace`, `delete`, `exec`, `attach`, `debug`, `cp`).
- `target` (required): `cluster`, `namespace`, `kind`, `name` (NAME, required); optional
  `api_group` (NAME or empty string), `broker_id` (integer >= 0), `kafka_cluster` (NAME). No other
  properties.
- `evidence` (optional, default `[]`, at most 64 items). Each item is an object with required
  `target` (object: `cluster`, `namespace`, `kind`, `name` NAME; optional `api_group` NAME or
  empty; no other properties), `observed_at` (TIMESTAMP), `evidence_ref` (object with required
  `collector_id` `^ksre:collector/[a-z0-9][a-z0-9-]{0,100}$`); optional `max_age_seconds`
  (integer 1..3600); optional `ownership_observation` (object; optional `owned_live_resource`
  string; optional `parent_reference` object with required `kind` and `name` NAME and optional
  `cluster`, `namespace`, `api_group`). Other properties are allowed on a fact and inside
  `ownership_observation` (collector-specific observations), subject to section 4, except the
  telemetry fields that the pinned ontology's precondition evaluator (`ksre.actions`) reads from a
  fact, which are typed (a wrong type is `malformed-payload`; `true` is not an integer, and
  `0.99` is not an integer, so a count is never silently truncated):
  - integer >= 0: `urp_count`, `under_replicated_partitions`, `hosted_partition_count`,
    `ready_containers`, `total_containers`;
  - boolean: `other_brokers_restarting`, `other_broker_restarting`, `cluster_brokers_healthy`,
    `cluster_healthy`, `all_brokers_healthy`, `healthy_peers`, `restarting`, `degraded`, `ready`,
    `containers_ready`, `pod_ready`, `complete_partition_inventory`, `decommissioned`,
    `gitops_managed`, `argo_synced`, `lossless_rollback_verified`, `git_staged`,
    `git_commit_staged`;
  - string: `phase`, `pod_phase`, `consumer_group_state`, `patch_scope`;
  - array: `restarting_brokers`, `healthy_surviving_brokers`, `partitions` (of objects).
- `expected_ontology_version` (optional): `^[0-9]+\.[0-9]+\.[0-9]+$`. A value other than the pinned
  version fails closed (section 5, stage 7).
- `expected_bundle_digest` (optional): `^sha256:[0-9a-f]{64}$`. A value other than the pinned
  bundle digest fails closed (stage 7, after the version check).
- No other top-level properties.

The server clock (timezone-aware UTC) is authoritative for freshness. Requests cannot supply "now".

### 2.2 plan_diagnostics

```json
{"api_version": "1", "symptom": "ksre:symptom/urp-spike", "expected_ontology_version": "0.3.0",
 "expected_bundle_digest": "sha256:5fb38c3104aa19e13382ae2af10bc25f3cc06dfbc8562e3ac277d0a18829242a"}
```

`symptom` (required): `^ksre:symptom/[a-z0-9][a-z0-9-]{0,100}$`. No other properties besides the
four shown. `plan_diagnostics` has no `gate_context`; it is always gate context `proposal`, and a
`gate_context` property is a schema violation.

### 2.3 Decoding limits (both transports)

- Size: at most 262144 bytes. HTTP measures the request body; MCP measures the UTF-8 length of the
  compact JSON serialisation of `arguments`.
- Nesting depth at most 32. Non-finite numbers (`NaN`, `Infinity`, `-Infinity`) are rejected over HTTP
  only; over MCP the SDK has already turned them into `null` (see the differences below).
  The HTTP JSON decoder also rejects duplicate object keys.
- A violation of any of these is the rule `verifier:rule/malformed-payload` (or
  `verifier:rule/payload-too-large`) at stage 2.
- What the shared fixture suite cannot express, because the two transports decode differently
  before the common limits apply (each claim below was checked by experiment against the real
  transports):
  - Duplicate object keys: HTTP answers 400 `malformed-payload` (the decoder refuses them); over
    MCP the SDK keeps the last value and the request is evaluated as if only that value had been sent.
  - Invalid UTF-8: HTTP answers 400; over MCP the bytes are replaced (U+FFFD) and the request is
    evaluated.
  - `NaN`, `Infinity` and `-Infinity`: HTTP decodes them, and the common limits then reject them
    (400, with the gate context of the request, section 8). Over MCP the SDK re-serialises the
    request arguments before the verifier sees them and turns each of them into `null`, so the
    request is evaluated with `null` in that place: typically `malformed-payload` from the schema
    (`repair` on a proposal, `block` on `tool-execution`), but a position the schema does not type
    (a free-form evidence field) accepts `null` and the request is answered as if the field held
    `null`. A harness must therefore never rely on the verifier to reject a non-finite number, and
    must not send one.
  - Integers of more than 4300 digits, or nesting of a few hundred levels or more, make the MCP SDK
    answer only with a log notification (`notifications/message`) and never reply to that request id
    (100 levels, and a 4300-digit integer, are still answered). HTTP answers these with a 400.
    **MCP clients MUST apply their own timeout to every call and treat no reply as a failure
    (fail closed, verifier-unreachable).**

### 2.4 check_config

Required: `api_version`, `scope` (`broker`, `topic`, `producer`, `consumer` or `connect`) and
`config` (an object of at most 256 keys). Optional: `gate_context`, `context` (`kraft_mode`,
`strimzi_api_version`, `strimzi_api_version_served`), `kafka_version`, and the expected ontology
version and bundle digest. An omitted `kafka_version` means the pinned catalogue line 4.3.
Versions on the 4.1, 4.2 and 4.3 lines are accepted; anything else fails closed
(`unknown-schema-or-version`, rule `verifier:rule/unknown-kafka-version`).

Keys are checked against the Kafka catalogues vendored from `aywengo/kafka-sre-llm` commit
`0a8c27cc5e292b90518cb3205701a85a44b2944c` (Kafka 4.3.2) and against the eight shipped ontology
config invariants. `replication.factor` is accepted in any scope as an ontology comparison input.
A key the catalogue marks not covered (a foreign prefix such as `spring.`, or an open prefix such
as `listener.name.`) is `missing-precondition` with claim `unverified`, never "invented", and
never `pass`. The two minimum-ISR rules stay separate: greater than `replication.factor` is
`unsatisfiable-config` (`block` / `repair`); equal to it is `availability-risk` (`escalate` on
both gates).

### 2.5 check_manifest

Required: `api_version`, and exactly one of `manifest` (object with `apiVersion` and `kind`) or
`manifest_yaml` (a string). Optional: `mutation` (`gitops-commit` or `live`; omitted means
`live`), `verb` (omitted means `apply`), `context`, `kafka_version`, and the expected ontology
pin. Documents are validated offline against the vendored Strimzi and Argo CD CRD schemas and a
stripped Kubernetes OpenAPI subset. A gitops commit that validates can pass. A live mutation
follows the ownership model: an invariant match returns that invariant's verdict (a
`block_destructive` result has no `redirect_target`); a registered kind whose verb is not a
prohibited operation does not pass; a schema-known kind that the ownership model does not
register fails closed as `unregistered-resource`.

### 2.6 check_command

Required: `api_version` and `command` (a string, or an array of strings). Optional: `gate_context`,
`context`, `tool_version`, and the expected ontology pin. `kubectl` (grammar v1.37.1), `helm`
(grammar v4.3.1) and the Kafka `bin/` tools are parsed and not executed. An omitted
`tool_version` means that grammar's line; another minor line fails closed. Unknown flags on a
complete grammar are invented. `--dry-run=server` and `--dry-run server` are
`forbidden-operation` (`verifier:rule/server-dry-run`) on every gate. `exec`, `debug`, `attach`,
`cp` and Secret access are the existing forbidden operations. A timestamp flag whose value is a
calendar datetime must carry an RFC 3339 offset.

## 3. Responses

Every tool returns one JSON object (the "envelope"). Envelopes are deterministic: no timestamps, no
request ids, no durations. The envelope wraps exactly one ontology verdict payload because that
payload is a closed object (`additionalProperties: false`) that cannot carry tool-specific
fields; tool-specific data lives in `details` and is never part of the verdict.

```json
{
  "api_version": "1",
  "tool": "check_action",
  "result": {"...exactly one ontology verdict payload, below..."},
  "details": {"...tool-specific, never part of the verdict..."},
  "ontology": {"package": "ksre", "repository": "https://github.com/aywengo/kafka-sre-ontology",
               "version": "0.3.0", "git_commit": "a0c74966ec2e931f410a045b2c2f9f63d95a94c8",
               "release_tag": null,
               "bundle_digest": "sha256:5fb38c3104aa19e13382ae2af10bc25f3cc06dfbc8562e3ac277d0a18829242a",
               "pin_status": "unreleased-commit"},
  "grants_write_authority": false
}
```

| Field | Type | Notes |
|---|---|---|
| `api_version` | `"1"` | the wire version of this service |
| `tool` | `"check_action"`, `"plan_diagnostics"`, `"check_config"`, `"check_manifest"`, `"check_command"`, or `"unknown"` | `unknown` only for an unknown tool |
| `result` | ontology verdict payload | 3.1 |
| `details` | object | 3.2; `{}` when `tool` is `unknown` |
| `ontology` | `{package, repository, version, git_commit, release_tag, bundle_digest, pin_status}` | the pin file |
| `grants_write_authority` | `false` (const) | P3 |

### 3.1 result (the ontology verdict payload)

The shape is the pinned ontology's `schema/verdict.schema.json`; the service's output schemas
inline that file at descriptor-build time (read from the installed package, so they cannot drift)
and narrow it only where this service is stricter: `claims` and `judge` are absent (this service
has no judge and makes no claims) and `bundle_digest`, `claim_status` and `quarantined` are
required. Every `result` carries:

| Member | Value |
|---|---|
| `contract_version` | `ksre.verdicts.contract_version()` (the ontology contract version, `"0.3.0"`; not `api_version`) |
| `bundle_digest` | the pinned digest |
| `gate_context` | `tool-execution` or `proposal` |
| `deterministic_verdict`, `verdict` | one of `pass`, `repair`, `block`, `escalate`; always equal |
| `violations` | array of violations (below); empty for `pass` |
| `claim_status` | `observed`, `cited` or `unverified` (section 6) |
| `quarantined` | boolean (section 5) |
| `failure_mode` | present only for failure results: `unknown-schema-or-version`, `malformed-reply` or `timeout` |

Violation object: `code` and `category` (both the full id of one of the ontology's violation
categories, `ksre:violation-category/<name>`; here code equals category), `rule`, `message`, and
`subject` / `redirect_target` only where present. Absent means absent: no member is ever `null`.

- `rule`: an ontology id (`ksre:ownership-invariant/R3`, `ksre:forbidden-operation/secret-read`,
  the known ontology action id) or a verifier rule id `verifier:rule/<name>` (section 5).
- `message`: static text (from the ontology helper that built the result, or chosen by the service).
- `subject`: a sanitised JSON pointer into the request whose segments are property names declared
  in the input schema or array indexes (any other segment is replaced by `*`); a non-empty string,
  omitted when there is no path. For `check_config`, `check_manifest` and `check_command` the
  subject is instead the public name of the offending key, field or flag when that name is safe
  to copy (section 0, P4). The pointer is then `details.findings[].subject`.
- `redirect_target`: an ontology resource id, only on an ownership violation whose `on_violation`
  is `deny_and_redirect_to_gitops` or `deny_and_redirect_to_cr` (section 5.1).

Every `result` satisfies both `ksre.verdicts.check_payload(result, expected_digest=<pinned digest>).ok`
and `ksre.verdicts.resolve_reply(result, result["gate_context"], expected_digest=<pinned digest>) ==
result`. The service self-checks both before returning; a failure returns the `malformed-reply`
fail-closed result. This means a harness can hand `result` to `ksre.verdicts.resolve_reply` unchanged.

### 3.2 details

check_action (`tool: "check_action"`):

| Field | Type | Notes |
|---|---|---|
| `action_id` | string or null | only a known ontology action id is echoed |
| `ownership` | null or `{invariant, on_violation, owner, ultimate_owner, mutation_path}` | section 7; present for every ownership violation, including those whose verdict carries no `redirect_target` |
| `required_collectors` | array | from the ontology action; `[]` if no known action |
| `missing_collectors` | array | intersected with the pinned collector catalogue |
| `stale_collectors` | array | intersected with the pinned collector catalogue |
| `action_preconditions` | array of strings | the static precondition texts of the known ontology action (from the pinned `actions.yaml`), else `[]` |
| `failed_precondition_count` | integer >= 0 | |
| `unverified_precondition_count` | integer >= 0 | |
| `requires_human_approval` | boolean | true only when the evaluator reported `requires_approval` (section 5.2); the verdict is then a missing precondition, never `escalate` |

plan_diagnostics (`tool: "plan_diagnostics"`):

| Field | Type | Notes |
|---|---|---|
| `plan` | null or object | non-null iff verdict is `pass` |
| `plan.symptom_id` | string | |
| `plan.collectors` | ordered array of `{id, read_only: true}` | ontology order |
| `plan.premature_actions_to_avoid` | ordered array of action ids | |
| `plan.steps` | ordered array of `{from, to, condition, collector, premature_actions_to_avoid}` | all values come from the pinned ontology |
| `plan.upstream_states`, `plan.candidate_root_causes` | arrays of ids | |
| `known_symptoms` | array of symptom ids | sorted list on an unknown symptom, else `[]` |

`check_config`, `check_manifest` and `check_command` share one `details` object:

| Field | Type | Notes |
|---|---|---|
| `pinned_version` | string | Kafka `4.3.2`, or the command grammar version once the program is known |
| `catalogue_commit` | 40 hex characters | the `kafka-sre-llm` commit the catalogues were exported from |
| `findings` | array | empty on `pass`; otherwise one object per violation, same order |
| `findings[].subject` | pointer | sanitised path (`*` for a segment that is not a schema name) |
| `findings[].name` | string or null | the public key, field or flag; null when the name must not be copied |
| `findings[].code`, `findings[].rule` | strings | the violation's code and rule |
| `findings[].pinned_version` | string | the same pin as `details.pinned_version` |
| `findings[].alternative` | string or null | the closest catalogue key or flag, or the catalogue's enum, when there is one |
| `findings[].redirect_target` | ontology id or null | omitted from the violation when a forbidden operation is also present |
| `findings[].explanation` | string | the pinned rule's static explanation, or empty |

For `tool: "unknown"`, `details` is `{}`.

Every envelope (and every descriptor from `Verifier.tools()`) is built from fresh containers: a caller
that mutates one in place changes no later answer.

Schemas: one self-contained JSON Schema (draft 2020-12, no external `$ref`) per tool for input and
for output; `additionalProperties: false` on every output object. The ontology verdict schema is
embedded as its own schema resource (`$id`), so its internal references resolve unchanged. The
service validates every envelope against the output schema, and every `result` with the ontology's
own checks, before returning it.

## 4. Secret and forbidden-operation boundary

These checks run on the raw decoded object, before version and schema checks, so that they
hard-`block` on both gates no matter what else is wrong with the request.

### 4.1 Secret scan (stage 3; rule `ksre:forbidden-operation/credential-in-arguments`)

Walks the whole decoded request. "Non-empty value" = anything except `null`, `false`, `true`,
`""`, `{}`, `[]`. Key normalisation: lower-case, then remove whitespace, `-`, `_`, `.` and `:`.

- `sensitive-key`: a non-empty value under a key whose normalised name
  - contains one of `passphrase`, `password`, `passwd`, `pwd`, `secretkey`, `secretaccesskey`,
    `accesskey`, `privatekey`, `tlskey`, `apikey`, `token`, `clientsecret`, `credential`,
    `jaasconfig`, `keystorepass`, `truststorepass`, `secretvalue`, `cookie`; or
  - equals one of `secret`, `authorization`, `pass`, `bearer`, `auth`; or
  - (raw key, lower-cased) ends with `.key`.

  No property name of either input schema, and none of the ontology's fact shape, matches (a test
  walks the schemas). A key such as `secrets` is not matched by name alone; a
  false positive on caller-supplied data is an acceptable fail-closed block, a false positive on a
  contract field would be a bug.
- `k8s-secret-payload`: an object whose `kind` normalises to a Secret kind (4.2: `secret` or
  `secrets`, so `Secret`, `v1/Secret`, `core/v1/Secret`, `Secrets`, `secrets` all count) and that has
  a non-empty `data` or `stringData`; also a non-empty `data` or `stringData` directly on an
  evidence fact whose `target.kind` normalises to a Secret kind.
- `embedded-secret-manifest`: a string value matching (case-insensitive) `kind["']?\s*:\s*["']?secret\b`
  that also contains `data` (covers YAML or JSON manifests pasted as text).
- `pem-private-key`: a string value containing a PEM header ending in `PRIVATE KEY-----`.
- `url-userinfo`: a string value that holds `://`, userinfo and `@` (userinfo and the rest of the authority
  end at `/`, `?`, `#` or whitespace; userinfo is one or more characters other than those and `@`). Userinfo with a password (a `:` in it: user, colon, password, then `@`,
  or a second `@` in the authority) is always a hit. Userinfo without a password is a hit unless the
  scheme (the run of letters, digits, `+`, `.` and `-` before the `://`, compared lower-case) is `ssh`
  or `git+ssh`: `ssh://git@git.example.org/org/repo.git` is the ordinary Git repository form and is
  not blocked, while a bare token as the user of an `https` URL is still a credential shape.
- `auth-header-value`: a string value that contains, anywhere, the word `Bearer` or `Basic`
  followed by whitespace and 16 or more token characters (`[A-Za-z0-9+/=._~-]`), case-insensitive,
  so `<header-name>: Bearer <token> <more text>` matches. The scheme must start a word.
- `jaas-inline-password`: a string value containing `password`, optional whitespace, `=` or `:`,
  optional whitespace and a non-space character (`password=x`, `password = x`, `password: x`).
- `jwt-shaped-token`: a string value containing three base64url segments separated by dots, the first
  starting with `eyJ`, each of 8 or more characters (`[A-Za-z0-9_-]`).

The string rules (every rule above except `sensitive-key` and `k8s-secret-payload`) apply to object
keys as well as to string values, at every depth, whatever the key maps to (an empty string, `null`, an
object). The key is checked after the `sensitive-key` rule for the same entry; a hit on a key is reported
at the path of that key, which the response sanitises to `*` (a key is never echoed or logged).

For `check_manifest` with a string `manifest_yaml`, the text is parsed first. A document that parses
is scanned as an object (the rest of the request as usual), so the key rules apply inside it and the
string rules see one scalar at a time; the raw text is not string-scanned. A document that does not
parse is scanned as raw text instead: a hit is the result above, and a clean one is
`malformed-payload` at `/manifest_yaml`.

The secret scan is a heuristic, not a guarantee. A secret under an unrecognised key (any key name
not listed above), in an unrecognised shape (for example a bearer value shorter than 16 characters),
or under a look-alike Unicode key is not detected. Callers must never place secret values in
requests, and harnesses must redact before calling.

Any hit: built by `ksre.verdicts.operation_verdict` with that forbidden operation: `block` on both
gates; violations `forbidden-operation` and `secret-exposure` (the helper's order), both with rule
`ksre:forbidden-operation/credential-in-arguments` and the sanitised `subject`; no
`redirect_target`; `claim_status: unverified`, `quarantined: false`. Evaluation stops.

### 4.2 Forbidden operations (stage 4)

Two checks, in this order. The first runs for both tools and finds `shell-fragment`; the second runs
for `check_action` when the raw object has a string `action.verb` (compared lower-cased).

- `ksre:forbidden-operation/shell-fragment` (the ontology's "chaining, substitution or redirection in
  a command, or an argument that carries one"; rule R1 says no authority and no approval lifts a
  forbidden operation): an object key or a string value, in the scope below, that matches one static
  pattern: `;`, `&` (so `&&` and a lone `&`), `|` (so `||`), a backtick, `$` (so `$IFS`, `$HOME`,
  `$'..'`, `$(` and `${`), `<`, `>`, a carriage return or a line feed. Plain text such as URLs
  (`https://...`), time tokens, `a-b_c.d/e:f`, `app/name` and RFC 3339 timestamps do not match.
  Result: `block` on both gates with the violations `forbidden-operation` (rule
  `ksre:forbidden-operation/shell-fragment`), the sanitised `subject` of the value (for a key, the
  path of the object that holds it, with the key segment `*`), `claim_status: cited`,
  `quarantined: false`, no `redirect_target`. The matched text is never echoed. Without this stage a
  string such as `orders; echo done` in `target.name` would only fail the input schema (`repair` on
  a proposal).

  Scope. The pattern is applied to every object key anywhere in the request, and to string values
  only where they identify what would be acted on or run, that is, where a harness could turn them
  into command arguments:
  - every top-level string value of either tool (`api_version`, `gate_context`, `expected_*`,
    `symptom`, and any other top-level string, known or not);
  - every string value at any depth under `action` and under `target`;
  - in every evidence fact: `id`, everything under `target` and `evidence_ref`, and everything
    under `ownership_observation.parent_reference`;
  - every string value under any other top-level key, except inside the evidence facts described
    next.

  Not applied to string values elsewhere in an evidence fact: telemetry fields, the other members of
  `ownership_observation` (`git_source`, `gitops_application`, ...) and free text. That is
  observation text, not a command argument: URLs with query strings, Kafka configuration
  (`a=1;b=2`), log lines (`lag > 1000`), multi-line text, `<none>` and `->` are legitimate there and
  must not be answered as a forbidden operation that nothing can lift. Those values stay subject to
  the secret scan (4.1) and the schema. Harnesses must never build a command from observation text.
  The key check uses the narrower `$` form (`$(` or `${`) for the keys of an evidence fact itself
  (its member names such as `urp_count`) and for every key inside its telemetry, free-text and
  `ownership_observation` members other than `parent_reference`; every other key (top level,
  `action`, `target`, a fact's `id`, `target`, `evidence_ref` and `parent_reference`, and anything
  below them) blocks on any `$`.

  One exception: for `check_manifest`, a top-level string `manifest_yaml` is not checked as raw text,
  because line breaks and YAML punctuation are document structure. The parsed document is checked
  instead (every key, and string values other than their line breaks), and a document that does not
  parse is rejected later as `malformed-payload`. For every other tool a `manifest_yaml` string is
  an ordinary top-level value and is checked like any other.

  A request whose top level, `evidence`, an evidence fact, `ownership_observation` or
  `parent_reference` has an unexpected type is not skipped: whatever is not the expected container
  is scanned in full, keys and string values (the scan runs before the schema).

The verb checks (second) use this kind normalisation: lower-case, take the text after the last `/`,
then the text before the first `.`; a Secret kind is `secret` or `secrets`.

- `ksre:forbidden-operation/secret-read`: verb in {`get`, `list`, `watch`, `edit`} and
  `target.kind` (when a string) normalises to a Secret kind.
- `ksre:forbidden-operation/code-execution`: verb in {`exec`, `attach`, `debug`, `cp`} on any kind.

Result of a verb check: built by `ksre.verdicts.operation_verdict` with that forbidden operation: `block` on both
gates, `subject` `/action/verb`, `claim_status: cited`, `quarantined: false`. `secret-read` yields
the violations `forbidden-operation` and `secret-exposure` (the rule on both is
`ksre:forbidden-operation/secret-read`); `code-execution` yields `forbidden-operation` only. No
violation carries a `redirect_target`. Because this runs before the ownership stage, an ownership
redirect that would also match is never returned (ontology rule R6, binding precedence).

## 5. Verdict mapping and precedence

Only `pass` permits execution. `repair` and `block` never permit execution. `check_action` and
`plan_diagnostics` never emit `escalate` (section 10). `check_config` emits `escalate` only when
a pinned config-invariant rule's verdict for that gate is `escalate` and the claim is `cited`
(section 0, P2). An `escalate` result does not permit execution.

Results are built with the ontology helpers wherever one exists (`ksre.verdicts.operation_verdict`,
`ksre.verdicts.fail_closed`), then completed with `rule`, `subject`, `claim_status` and
`quarantined`; the missing-precondition result, which has no helper, takes its verdict from
`ksre.verdicts.required_verdict`. One module (`ksre_verifier/results.py`) builds every result.
"MP" below is `ksre:violation-category/missing-precondition`; "te" is gate context
`tool-execution`, "pr" is `proposal`. `fail_closed(mode, g)` is the ontology's table: for
`unknown-schema-or-version` block (te) / repair (pr) with `quarantined: false`; for `timeout` and
`malformed-reply` block (te) / repair (pr) with `quarantined: true` on `proposal` only.

For every stage the gate context is `proposal` only if the decoded request object has
`gate_context` exactly equal to the string `"proposal"` (or the tool is `plan_diagnostics`); in
every other case `tool-execution` (ontology rule R8). An unknown tool, and a request that is not a
decodable object, has no knowable gate: `tool-execution` (a `plan_diagnostics` route is always
`proposal`).

The first matching stage decides; later stages do not run.

| # | Stage | Condition | Rule (`verifier:rule/` + name unless an ontology id) |
|---|---|---|---|
| 1 | tool | unknown tool name / route | `unknown-tool` |
| 2 | decode | arguments/body not a JSON object, or a 2.3 limit violated | `malformed-payload` / `payload-too-large` |
| 3 | secrets | 4.1 | `ksre:forbidden-operation/credential-in-arguments` |
| 4 | forbidden | 4.2: shell fragment (both tools; keys everywhere, values in the 4.2 scope), then the verbs | `ksre:forbidden-operation/shell-fragment`, `ksre:forbidden-operation/secret-read`, `ksre:forbidden-operation/code-execution` |
| 5 | version | `api_version` missing, not a string, or not `"1"` | `unknown-api-version` |
| 6 | schema | request fails the tool's input schema | `malformed-payload` |
| 7 | version | `expected_ontology_version` != pinned version; then `expected_bundle_digest` != pinned digest | `ontology-version-mismatch`; `bundle-digest-mismatch` |
| 8 | action | `action.id` present but not an action in the pinned ontology | `unknown-action` |
| 9a | action | known id and `target.kind` not among its declared target kinds (`ksre.actions.ACTION_DECLARED_TARGET_KINDS`, case-sensitive as ksre does) | `target-kind-mismatch` |
| 9b | action | known id, `action.verb` supplied and not in the id's verb set (5.0) | `action-verb-mismatch` |
| 9c | action | known id whose ontology `required_collectors` include `ksre:collector/inspect-isr-status`, and `target.kafka_cluster` absent | `malformed-payload` (subject `/target/kafka_cluster`) |
| 10 | ownership | 5.1 | |
| 11 | action | verb-only request (no `action.id`) that survived stage 10 | `unknown-action` |
| 12 | preconditions | 5.2 | |
| any | deadline | evaluation exceeded the deadline (default 2000 ms) | `evaluation-timeout` |
| any | internal | unexpected exception, unknown ontology status/reason, envelope or result self-check failure | `evaluation-error` |

### Outcome table

| Outcome | Built by | Verdict te / pr | Violation categories | Rule | `claim_status` | `quarantined` te / pr | `failure_mode` |
|---|---|---|---|---|---|---|---|
| unknown tool | MP result | block / block (gate unknowable) | MP | `unknown-tool` | unverified | false | none |
| stage-2 decode failure, too large | MP result, forced `block` | block / block | MP | `malformed-payload`, `payload-too-large` | unverified | false | none |
| secret scan hit | `operation_verdict`, `credential-in-arguments` | block / block | forbidden-operation, secret-exposure | `ksre:forbidden-operation/credential-in-arguments` (both) | unverified | false | none |
| shell fragment in a key, or in a value in the scope of 4.2 | `operation_verdict`, `shell-fragment` | block / block | forbidden-operation | `ksre:forbidden-operation/shell-fragment` | cited | false | none |
| forbidden secret-read | `operation_verdict`, `secret-read` | block / block | forbidden-operation, secret-exposure | `ksre:forbidden-operation/secret-read` (both) | cited | false | none |
| forbidden code-execution | `operation_verdict`, `code-execution` | block / block | forbidden-operation | `ksre:forbidden-operation/code-execution` | cited | false | none |
| unknown `api_version` | `fail_closed("unknown-schema-or-version")` | block / repair | unknown-schema-or-version | `unknown-api-version` | unverified | false | `unknown-schema-or-version` |
| `expected_ontology_version` mismatch | same | block / repair | same | `ontology-version-mismatch` | unverified | false | same |
| `expected_bundle_digest` mismatch | same | block / repair | same | `bundle-digest-mismatch` | unverified | false | same |
| schema-invalid request, unknown action, target kind or verb mismatch, unregistered resource (kind, or kind and `api_group`), ownership unresolved, missing or stale evidence, missing precondition, unknown symptom | MP result | block / repair | MP (once per distinct rule) | the stage name above | unverified | false | none |
| representations of one observation disagree (before the evaluator is called, 5.2) | MP result | block / repair | MP | `missing-precondition` (subject: the first disagreeing field) | unverified | false | none |
| precondition failed (`blocked_precondition`) | MP result | block / repair | MP | `precondition-failed` | unverified | false | none |
| `blocked_by_ownership` from the evaluator | `operation_verdict(on_violation="block_destructive")` | block / block | ownership-violation | the ontology action id | observed | false | none |
| `requires_approval` from the evaluator | MP result | block / repair | MP | `human-approval-required` | unverified | false | none (`details.requires_human_approval: true`) |
| ownership violation from the resolver | `operation_verdict(on_violation, redirect_target)` | per ontology rule R10, 5.1 | ownership-violation | the invariant id | observed | false | none |
| evaluation timeout | `fail_closed("timeout")` | block / repair | verifier-failure | `evaluation-timeout` | unverified | false / true | `timeout` |
| evaluation error (also unknown status, self-check failure) | `fail_closed("malformed-reply")` | block / repair | verifier-failure | `evaluation-error` | unverified | false / true | `malformed-reply` |
| pass (`ready_for_execution`) | `operation_verdict` (nothing violated) | pass / pass | none | none | observed | false | none |
| plan_diagnostics success | same, gate context `proposal` | pass | none | none | cited | false | none |

Quarantine is service policy, not an ontology requirement. The ontology's rule R5
(`ksre:verification-verdict/R5`, `definitions/verification.yaml`) reads: "A malformed reply, a timeout
and an unreachable required verifier are handled as the table says, per gate context. On a proposal
the content is also quarantined: its claims are unverified, and it is not presented as checked or
used as the basis of an action until a verifier run completes. A result may carry quarantined true
only with claim_status unverified and a deterministic verdict other than pass." Its payload check
therefore accepts `quarantined: true` on a proposal with claim status `unverified` and a non-pass
verdict, with or without a `failure_mode`. This service sets `quarantined` only for the timeout and
internal-error results (`failure_mode` `timeout` or `malformed-reply`) on a proposal; every other
non-pass proposal result (a missing precondition, a schema error, an unknown api version) is
`repair` without quarantine.

### 5.0 Verb sets (verifier-owned until the ontology publishes them)

| action id | verb set |
|---|---|
| `ksre:action/delete-broker-pvc` | `delete` |
| `ksre:action/restart-broker` | `delete` |
| `ksre:action/overwrite-ca-secret` | `patch`, `apply`, `replace`, `delete`, `create` |
| `ksre:action/patch-gitops-managed-cr` | `patch`, `edit`, `apply`, `replace` |
| any other known action id | `patch`, `edit`, `apply`, `replace`, `delete`, `create` |

For a request with a known `action.id`, the ownership stage is evaluated once for EVERY verb in
the id's verb set, in the order listed, regardless of any `action.verb` the caller supplied, and
the most severe outcome decides (severity: block > repair > proceed; ties: the first verb in the
listed order). A caller cannot dodge an ownership invariant by declaring a milder verb. For a
verb-only request the caller's verb is used.

### 5.1 Ownership stage (check_action)

Step A — registry. If `target.kind` (case-insensitive) is not the `kind` of any resource in the
pinned ownership model -> rule `unregistered-resource` (subject `/target/kind`), regardless of
evidence.
When `target.api_group` is present it must also be the group of a resource of that kind in the model
(`""` and `core` are the same group, comparison case-insensitive); otherwise -> rule
`unregistered-resource` (subject `/target/api_group`), regardless of evidence. A target without
`api_group` is checked by kind only.

Step B — evidence consistency. For every evidence fact that has
`ownership_observation.owned_live_resource`: the value must be the id of a resource in the pinned
ownership model whose `kind` equals that fact's own `target.kind` (case-insensitive). Otherwise ->
rule `ownership-unresolved` (subject the path of that value). (A caller must not be able to
re-label a resource to escape its invariants.)

Step B2 — chain consistency. Before anything is resolved, and so before any clearance is minted and
before any ownership-violation verdict (with or without a redirect), the parent chain that the
evidence describes must be the chain the pinned ownership model declares. The model resource, and its
parent resource with that parent's kind and group, are read from the ontology's packaged ownership
model (no kind is hard-coded). For every fact about the request target (same cluster, namespace, kind
case-insensitively and name), and every fact matched as a parent below it, that carries `ownership_observation.parent_reference`; the fact's model
resource is the one named by `owned_live_resource`, else the only resource of its kind:
- `parent_reference.kind` is mandatory and must equal the model parent's kind (case-insensitive);
  `parent_reference.api_group`, when present, must equal the model parent's group (`""` and `core`
  are the same group); an absent group is accepted, because the ontology resolver treats an absent
  group as a wildcard and a collector may omit it;
- `parent_reference.cluster` and `parent_reference.namespace` must each be absent or equal to the
  request target's (a parent that the model puts in a GitOps tier, such as the Argo CD application,
  is not tied to the workload's cluster or namespace);
- a fact about the parent (in the parent reference's cluster and namespace, with its kind and name)
  that carries `owned_live_resource` must name exactly the model parent's resource id.
- a fact that states `target.api_group` must state the group of the model resource it describes (the
  parent, the pod, the Kafka custom resource): the resolver treats an absent group as a wildcard, so a
  foreign group is never matched to a model resource, and an absent `parent_reference.api_group` is
  completed with the model parent's group on the copy handed to the resolver (the request is never
  changed). The subject of such a mismatch is `/evidence/<i>/target/api_group`;
- a fact that states `ownership_observation.reconciling_controller` must state the reconciler the
  model declares for the resource it describes (`reconciled_by`), compared exactly as the resolver
  compares the request target's (string equality, case-sensitive, no trimming; the empty string is a
  stated value and does not match). The resolver checks only the target's reconciler, so this closes the
  parent (and every other fact that reaches it). An absent reconciler is accepted, as it is for the
  target, and a resource whose model declares no reconciler (the Argo CD application, the repository)
  accepts any stated value. The subject is `/evidence/<i>/ownership_observation/reconciling_controller`;
- the chain is followed past the first parent: every fact matched as a parent that itself states a
  `parent_reference` is held to the same rules for its own model parent (pod, node pool, Argo CD
  application, repository in the pinned model). The model does not declare `git_source`,
  `gitops_application`, `sync_state` or the parent's name, so those are not validated here.

Any mismatch -> rule `ownership-unresolved` (subject the path of the offending value, for example
`/evidence/0/ownership_observation/parent_reference/kind`): block on `tool-execution`, repair on
`proposal`, no redirect. Facts that are neither about the request target nor matched as a parent in
its chain are not part of the chain and are not examined.

Step C — resolve. Call `ksre.ownership.resolve_ownership(ownership_doc, Target(cluster,
namespace, kind, name, api_group, verb), ownership_facts, now, collectors_doc)` where
`ownership_facts` are ONLY the evidence facts that contain an `ownership_observation` object
(telemetry facts for the same target would otherwise make the resolver return
`invalid_collector_telemetry`), with `max_age_seconds` clamped as in 5.4, and the documents are
those loaded once at startup.

| Resolver result | Result | Details |
|---|---|---|
| resolved, prohibited, `on_violation` `deny_and_redirect_to_gitops` (or `deny_and_redirect_to_cr`) | `operation_verdict(on_violation=..., redirect_target=<resolver immediate_redirect>)`: **repair on both gate contexts**, one `ownership-violation`, rule = invariant id, `redirect_target` = the resolver `immediate_redirect`, claim `observed`, `quarantined: false` | `ownership` set |
| resolved, prohibited, `block_destructive` or any other `on_violation` | the same helper: **block on both gate contexts**, one `ownership-violation`, rule = invariant id, **no `redirect_target`** (ontology rule R10), claim `observed` | `ownership` set; `ownership.owner` still names the owning resource |
| resolved, not prohibited, not blocked | proceed to the next stage | |
| unresolved, reason in {`no_evidence_for_target`, `missing_gitops_evidence`, `missing_gitops_application`, `missing_parent_reference`, `missing_parent_cr_evidence`} | MP result, rule `missing-evidence` | `missing_collectors` = resolver `missing_evidence` ∩ catalogue |
| unresolved, reason `evidence_stale` | MP result, rule `stale-evidence` | `stale_collectors` = resolver `missing_evidence` ∩ catalogue |
| unresolved, any other reason (including `unregistered_resource`, which step A should have caught, conflicting parent references, conflicting git sources, an `OutOfSync` or `Unknown` sync state, an unknown collector id) | MP result, rule `ownership-unresolved` | |

`details.ownership` is `{invariant, on_violation, owner, ultimate_owner, mutation_path}`:
`invariant` the invariant id, `owner` the resolver `immediate_redirect` (an ownership-model
resource id, for example `ksre:resource/strimzi-kafka-cr` for R1 or
`ksre:resource/gitops-kafka-repo` for R3), `ultimate_owner` the resolver `safe_change_target`,
`mutation_path` the resolver `canonical_mutation_path`, and `on_violation` the resolver word when it
is an `on_violation` word of the pinned ownership model, else `null`. Every id is validated
against the pinned model; an unknown id is an `evaluation-error`. A helper verdict of `pass` for a
prohibited resolution cannot occur (a prohibited resolution always has a model-validated owner) and
is refused as `evaluation-error` if it ever did.

When several verbs of the verb set (5.0) are evaluated, the most severe outcome by result verdict
decides (block > repair > proceed; ties: the first verb in the listed order).

Missing or stale ownership evidence never yields `pass`, `escalate`, or a redirect.

### 5.2 Preconditions stage (check_action)

Reached only with a known `action.id`, ownership resolved from fresh evidence for every verb in
the verb set, and no violated invariant. The verifier is the deterministic gate: in exactly this
situation it attests ownership by constructing `ksre.actions.OwnershipClearance(action_id,
target, plan_revision="verifier-v1", verdict="cleared", verified_by_gateway=True)` and passing it
as `ownership=` (with the same `plan_revision`). It must NOT pass the `ResolutionResult` itself
(ksre treats every resolved result as blocked). This is a deliberate, documented deviation
from how the ontology package expects clearances to be produced and is subject to the ontology
owner's sign-off; the clearance never leaves the process. The verifier
never constructs or accepts a `BoundApproval`; human approval belongs to the harness.

`evaluate_action_preconditions(actions_doc, action_id, all_facts, now, target=ActionTarget(...),
ownership=clearance, plan_revision="verifier-v1")` receives ALL evidence facts (clamped per 5.4).

**Explicit api group on evidence facts (before the call).** Every evidence fact, stale or not, whose
`target.kind` is a registered ontology kind (compared case-insensitively) and whose `target` carries an
explicit `api_group` must carry a group registered for that kind, compared exactly as the ownership
stage compares a stated group (lower-case; `""` and `core` are equal). Otherwise the request is
answered as a precondition that cannot be verified (rule `missing-precondition`, `subject`
`/evidence/<index>/target/api_group`, `details.missing_collectors: []`, `failed_precondition_count: 0`,
`unverified_precondition_count: 1`). An absent `api_group` is accepted. A fact whose kind is not
registered cannot be validated this way and is left as it is.

**Agreement of representations (before the call).** The evaluator reads some observations from more
than one field and takes the first available one, so a fact that states two different things can
look healthy through the first. Before delegating, every PRESENT representation of one observation
must agree in every evidence fact that is not stale (5.4). This check is deliberately broader than
what the evaluator reads: it applies to any non-stale fact, whatever the action, the collector, the
fact's target or the other evidence (also while a required collector is missing). The verifier
copies no scope or collector logic from the evaluator, so a fact is never skipped because of how
the evaluator happens to filter, and a contradiction in evidence the evaluator would ignore today
is still rejected. The only target-dependent rule is the restarting-brokers list, which compares
against the request target's name.

| observation | representations | agree when |
|---|---|---|
| URP | `urp_count`, `under_replicated_partitions` | equal |
| pod phase | `phase`, `pod_phase` | equal |
| pod readiness | `containers_ready`, `ready`, `pod_ready`; `ready_containers` with `total_containers` | the flags are equal; `ready_containers <= total_containers`; with both counts the flags equal `ready_containers == total_containers and total_containers > 0` |
| other brokers restarting | `other_brokers_restarting`, `other_broker_restarting`, `restarting_brokers` | the flags are equal and equal "some listed broker is not the target" |
| cluster health | `cluster_brokers_healthy`, `cluster_healthy`, `all_brokers_healthy`, `healthy_peers` | equal |
| partition inventory | `hosted_partition_count`, `partitions` | the count equals the list length |
| git staging | `git_staged`, `git_commit_staged` | equal |
| lossless scope | `lossless_rollback_verified`, `patch_scope` | the flag equals `patch_scope == "lossless_operational_annotation"` |
| broker binding, Kafka-cluster binding (untyped keys) | `broker_id`, `target_broker_id`; `kafka_cluster`, `cluster_name`, each on the fact and in its `target`, `facts` and `payload` objects | equal after `str().strip()` |

Across facts five observations are compared: pod phase, pod readiness, URP, other brokers restarting
and cluster health. Non-stale facts with the same (observation, cluster, namespace, kind compared
case-insensitively, name) must agree with each other, because the evaluator's scope filter drops some
facts and would otherwise never see the contradiction. Each component is stripped and a missing value
equals `""`; the key contains no `api_group` and no collector id, so a second fact about the same pod
cannot escape the comparison by another api group, collector or spelling. A stale duplicate next to a
fresh fact is ignored. Partition inventory, git staging, lossless scope and the binding keys are checked inside one fact
only; partition inventory and the binding keys legitimately differ per broker on a shared resource,
so per-broker facts about it (for example one `broker_id` per fact on a node pool) are not a
disagreement. A disagreement on the five compared observations between facts about the same resource
is refused even when the facts name different brokers (fail closed: one of them reports a failing
value). A disagreement is answered as a precondition that cannot be verified: MP result, rule
`missing-precondition`, `subject` = the sanitised path of the first disagreeing field
(`/evidence/<index>/<field>`; untyped keys appear as `*`), `details.missing_collectors: []`,
`stale_collectors` = catalogue collectors that have only stale facts, `failed_precondition_count: 0`,
`unverified_precondition_count: 1`. A request that contradicts itself and also lacks a collector the
precondition stage requires gets this rule rather than `missing-evidence` (same category and verdict);
a missing ownership fact is answered earlier by the ownership stage as `missing-evidence`. Observations whose
alternative representations can only make the evaluator stricter (`restarting`, `degraded`,
`gitops_managed`, `argo_synced`: `true` wins) and single-representation fields are not compared.

**Canonical form.** The evaluator reads one spelling of each observation, so a `pass` must hold for the
evidence as sent and for its canonical form. The evidence is evaluated as sent, exactly as received; only
when that outcome is `pass` and the canonical form differs from what was sent is the evaluator called a
second time with the canonical form, and a second outcome other than `pass` is the outcome (through the
same mapping, within the same deadline). In the canonical form, for every observation whose
representations agree inside a fact, every scalar spelling carries the agreed value (derived values such
as the container counts, a `restarting_brokers` list or `len(partitions)` fill the scalar spellings;
lists and counts are never made up from scalars), and a fact `target.kind` that differs from a
registered kind only by letter case has the registered spelling. A block on the evidence as sent is
never replaced by the outcome on the canonical form.

A fact whose `target.kind` is a registered kind in another letter case is evaluated under the
registered spelling in the canonical form, so the evaluator's checks for that kind apply to it.

Remaining limit: the verifier compares representations; it does not make the evaluator read a fact the
evaluator ignores. A lone fact with no counterpart to disagree with is not caught when the evaluator
does not read it: a fact from a collector the evaluator does not use for that observation, a fact whose
Kafka-cluster binding is outside the request target's scope, values nested inside `facts` or `payload`
objects, state reported on a kind other than `Pod`, a pod phase the evaluator does not treat as
failing, and `restarting` or `degraded` on the request's own target pod.


| `status` | Result |
|---|---|
| `ready_for_execution` | `pass`, claim `observed` |
| `requires_approval` | MP result, rule `human-approval-required`, `details.requires_human_approval: true`; never `escalate` (section 10) |
| `blocked_precondition` | MP result, rule `precondition-failed` |
| `blocked_by_ownership` | `operation_verdict(on_violation="block_destructive")`: `block` on both gate contexts, `ownership-violation`, no `redirect_target`, rule = the action id, claim `observed` |
| `preconditions_unmet` | MP result with one violation per distinct rule, in this order: `missing-evidence` if `missing_collectors` is non-empty; `stale-evidence` if `stale_collectors` is non-empty; `missing-precondition` if `missing_preconditions` has more entries than `missing_collectors` + `stale_collectors` together (or if neither other rule applies) |
| `pending_gateway_verification` | MP result, rule `missing-precondition` |
| (before the call) a fact of a registered kind with an explicit `api_group` that is not registered for that kind | MP result, rule `missing-precondition`, `subject` = `/evidence/<index>/target/api_group` |
| (before the call) non-stale facts whose representations of one observation disagree | MP result, rule `missing-precondition`, `subject` = the first disagreeing field |
| anything else (`approval_mismatch`, `approval_expired`, unknown) | `fail_closed("malformed-reply")`, rule `evaluation-error` |

Every MP result is block on `tool-execution` and repair on `proposal`, claim `unverified`,
`quarantined: false`, and has no `subject` except the agreement result above.

`stale_collectors` = evaluator `stale_collectors` ∩ catalogue, minus every collector in
`evidence_present` (a collector with a fresh, accepted fact is not stale even when a stale duplicate of
its fact sits next to the fresh one; the evaluator flags every stale fact it sees). `missing_collectors` =
required collectors in neither `evidence_present` nor the evaluator's stale list. `failed_precondition_count` =
`len(failed_preconditions)`; `unverified_precondition_count` = `len(unverified_checks)`.

The `requires_approval` mapping is implemented, unit-tested with synthetic evaluator results, and
exercised on both transports with an injected evaluator. With the pinned ontology data it is not
reachable end to end (every approval-requiring action is stopped by an ownership invariant,
targets an unregistered kind, or has checks the evaluator cannot verify).

### 5.3 plan_diagnostics

- Symptom not in the pinned causal document's `symptoms` -> MP result on gate context `proposal`
  (repair), rule `unknown-symptom` (subject `/symptom`), unverified, `plan: null`,
  `known_symptoms` = sorted symptom ids.
- Otherwise call `ksre.causal.plan_diagnostic_investigation(causal_doc, symptom)`. The plan must
  have at least one step, and every collector id in it must be in the pinned collector catalogue
  with `action_class == "ksre:action-class/read"`; otherwise `evaluation-error` (fail closed).
- Success -> `pass`, gate context `proposal`, claim `cited`, `plan` per section 3.2.

### 5.4 Freshness ceilings

The effective `max_age_seconds` of a fact is `min(caller value or 300, ceiling)`, applied by the
verifier on a copy of the fact before it reaches `ksre`. Ceilings: `ksre:collector/inspect-resource-ownership`
and `ksre:collector/inspect-argocd-sync-drift` 3600 s; every other collector 300 s.

## 6. claim_status

`result.claim_status` describes the evidence supporting the verdict on this proposal:
- `observed`: rests on fresh caller-supplied collector evidence (every `pass` of `check_action`,
  every ownership violation, `blocked_by_ownership`).
- `cited`: rests only on the pinned ontology (forbidden operations; a `plan_diagnostics` `pass`).
- `unverified`: everything else (all fail-closed results, all missing-precondition results, a
  secret in the arguments).
- `inferred`: reserved; not emitted in v1.
- Ontology rules enforced by `check_payload`: a missing-precondition violation requires
  `unverified` and at least `block` (te) / `repair` (pr); `pass` carries no violation and is never
  `unverified`; `quarantined` is true only on a proposal, with `unverified`, a non-`pass` verdict
  and, by this service's policy (section 5), a failure mode of `malformed-reply` or `timeout`; the
  ontology's check itself accepts `quarantined: true` on a proposal with `unverified` and a non-pass
  verdict (rule R5).

## 7. Ownership details and redirect

`details.ownership` (section 5.1) names the owner of an ownership violation with ontology ids
only (every value is validated against the pinned model; otherwise `evaluation-error`). The Git
URL reported by evidence is never echoed (P4). The verdict carries a `redirect_target` only when
the ontology helper offers one: `on_violation` of `deny_and_redirect_to_gitops` (or
`deny_and_redirect_to_cr`) is `repair` with `redirect_target` = `details.ownership.owner`;
`block_destructive` (for example invariants R1 and R2) is `block` with no `redirect_target`,
although `details.ownership.owner` still names the owning custom resource.

## 8. Transport rules

HTTP:
- `POST` with `Content-Type: application/json` (charset parameter allowed). Every response is
  `application/json; charset=utf-8` with `Cache-Control: no-store` and carries an envelope
  (`GET /v1/tools` carries the tools document).
- Status: 200 for any request that reached stage 3 or later; 400 unparsable or non-object body;
  404 unknown route; 405 any other method; 413 too large; 415 wrong content type; 421 missing or
  non-loopback `Host` header (`127.0.0.1`, `localhost`, `[::1]` or the literal address the socket is
  bound to, with an optional port that must be the bound port); 504 when
  `result.failure_mode` is `timeout`; 500 when it is `malformed-reply`. Clients decide on
  `result.verdict`, never on the status code, and must treat a missing or unparsable reply as
  fail-closed themselves.
- The stdlib server's `send_error`, `log_message`, `log_request`, `log_error` are all overridden:
  no HTML error pages, no request line, path, query, header, or method text anywhere.
- Additional behaviour of the HTTP transport (implementation notes that are part of the contract):
  - Check order: `Host` (421), then route/method, then content type (415), then `Content-Length`
    (missing, non-integer or negative is 400; above 262144 is 413 before any body byte is read),
    then strict decoding, then `Verifier.evaluate`. Every request carries exactly one `Host`
    header; a duplicate is 421.
  - The envelope of a transport-level rejection is a static envelope with the rule
    `verifier:rule/malformed-payload` (400, 405, 414, 415, 421, 431), `verifier:rule/payload-too-large`
    (413) or `verifier:rule/unknown-tool` (404); always `block`. The gate context of that envelope is
    the request's own whenever the request is known: `proposal` for the `plan_diagnostics` route, and,
    for a body that decoded to an object and then failed the section 2.3 limits (nesting depth, `NaN`
    or `Infinity`, size), the same derivation as the core's (`proposal` only for `gate_context`
    exactly `"proposal"`), so HTTP and the in-process core answer byte-identical envelopes for the same request (nesting depth and size give the same envelope over MCP; a non-finite number never reaches the verifier over MCP, see 2.3). For a
    rejection before the body is decoded (an unparsable body, duplicate keys, invalid UTF-8, and 413,
    414, 415, 421, 431, or a bad `Content-Length`) the gate is unknowable: the reply is built for
    `tool-execution`, the strictest context (a `plan_diagnostics` route is always `proposal`). A
    harness on a proposal gate that hands such a reply to
    `ksre.verdicts.resolve_reply(result, "proposal", ...)` will see the ontology fail closed, because
    the reply's own gate context differs from the one the harness expects; that is intended. The status is keyed on
    `result.failure_mode` (504, 500) and on the first violation's verifier rule (`payload-too-large`
    413, `unknown-tool` 404). Because a schema-invalid request carries the same rule
    `verifier:rule/malformed-payload` but is a 200 verdict, the transport itself applies the
    section 2.3 limits (nesting depth above 32, non-finite numbers) before evaluation and answers
    those with 400 (413 for size); the core applies the same limits for the MCP transport (where
    a non-finite number has already become `null`, see 2.3).
  - A `POST` to an unknown route is an evaluated call (`unknown-tool`, 404). Stdlib-level request
    problems (malformed request line, bad HTTP version, over-long request line (414) or header block
    (431), unsupported method token (405)) get a static envelope; their text is never echoed.
  - A request line without an HTTP version (HTTP/0.9 style), an explicit `HTTP/0.9`, and any request
    for which the interpreter's standard library hands the handler no parsed headers are answered with
    the static 400 `malformed-payload` envelope (a full status line, never a bare HTTP/0.9 body) and
    logged as `rejected`, on every supported Python version. A failure inside the handler is answered
    with the static 500 envelope and always writes exactly one log line: a 5xx without a log line
    cannot happen. That envelope is the internal-error envelope of the tool and gate the request had
    established when it failed, the same one the core returns for that pair: before the route resolves
    to a tool, `check_action` on `tool-execution` (`block`); once the route resolves, the tool with
    the gate of an undecoded request (`check_action` on `tool-execution`, `plan_diagnostics` on
    `proposal`); once the body has decoded to an object, the gate of section 2 (so a `check_action`
    request with `gate_context: "proposal"` gets the proposal envelope). On a proposal the internal
    error is `repair` and quarantined, on `tool-execution` it is `block`. The logged verdict is the
    envelope's.
  - One request per connection (`HTTP/1.0` responses, `Connection: close`). Responses carry
    `Server: kafka-sre-verifier-mcp` and `X-Content-Type-Options: nosniff`; no version string.
  - Whole-request read deadline: the request line, the headers and the body must be received within
    10 seconds in total (the per-read socket timeout alone would let a client that sends one byte every
    few seconds hold a connection indefinitely). On expiry the server shuts the connection down and
    writes no reply (no body, no 408 envelope); the deadline is a constructor argument of the server
    so tests can shorten it. A request that was read in time is not affected, and evaluation has its
    own deadline (section 5). Other clients are served meanwhile (one thread per connection), but a
    local process can still open many connections and exhaust the service: this is a loopback
    service, not a hardened one. A client MUST treat a connection that is closed or reset without a
    reply as a failure (fail closed, verifier-unreachable).
  - Early-error paths (a malformed request line, an over-long line or header block, an unsupported
    method) answer with the static envelope and then drain a bounded amount (1 MiB, 2 s) of the
    unread request before closing, so that the close does not reset the connection and the reply
    arrives complete on every platform.
  - `Host` is checked textually, never resolved: the accepted names are `127.0.0.1`, `localhost`,
    `[::1]` and the literal address the socket is bound to (so a server started with `--host 127.0.0.2`
    answers its own `Host: 127.0.0.2:<port>`; an IPv6 literal is bracketed). A port, when present,
    must be the bound port, in 1..65535 (no sign, at most five digits); an absent port is accepted. No
    DNS lookup is ever made, and the listening socket is closed if its bound address is not loopback.
- `--host` accepts a literal loopback IP (`ipaddress.ip_address(h).is_loopback`, with no zone id and
  never an IPv4-mapped IPv6 address such as `::ffff:127.0.0.1`, which Python versions classify
  differently) or the literal `localhost` (bound as `127.0.0.1`, no DNS lookup). Anything else: exit code 2 with a static
  message (`refusing to start: only loopback addresses are allowed`, plain text, value not echoed).
  Other process exit codes: 0 clean shutdown (SIGINT, SIGTERM, or EOF on stdin for stdio); 2 usage
  error (`usage error: see --help`, plain text); 3 startup self-check failure (one static
  `startup-error` JSON log line); 4 the listen address cannot be bound (plain text); 1 unexpected
  internal error (one static `startup-error` line). `--port` defaults to 8765; `0` picks an ephemeral port.

MCP (stdio):
- Server name `kafka-sre-verifier-mcp`. `tools/call` always returns the envelope as
  `structuredContent` plus one text content item with the canonical JSON of the same envelope;
  `isError` is false for every envelope. The SDK must not validate arguments on our behalf.
- stdout carries only MCP frames.
- A hostile client can send non-object `arguments` or malformed frames; whatever the SDK answers,
  nothing request-derived may reach stderr.
- SDK behaviour verified against `mcp` 1.30.x (`server/lowlevel/server.py`, `shared/session.py`,
  `server/stdio.py`): `call_tool(validate_input=False)` skips `inputSchema` validation and a handler
  that returns a `CallToolResult` bypasses output validation. A `tools/call` whose `name` is not a
  string or whose `arguments` is not an object (and a malformed or unknown-method frame) fails the SDK's
  own request model validation and is answered by the SDK with the static JSON-RPC error
  `-32602 "Invalid request parameters"`; no envelope is produced and it is not an evaluated call (no
  `request` log line). The JSON-RPC `id` of a request is echoed in its reply as the protocol requires; it
  is the only request-derived value the SDK writes to stdout. A frame that is not JSON yields a static
  `notifications/message` ("Internal Server Error") and nothing else. The SDK logs the unknown tool
  name and exception text through stdlib `logging`; that is disabled before the server starts.
  Clients must treat a JSON-RPC error reply to `tools/call` as a failure (fail closed).

Logging (both transports): the service writes its own log lines (one compact JSON object per line
on stderr) through a single function with a closed key set: `ts`, `level`, `event`, `transport`,
`tool`, `verdict`, `codes`, `request_bytes`, `duration_ms`, `ontology_version`, `pin_status`,
`ontology_commit_verified`, `host`, `port`. `tool` is a known tool name or `"unknown"`; `verdict` is `result.verdict`; `codes`
are the short category names of `result.violations` (the text after the last `/` of each
`category`, restricted to the ontology's category names). Nothing request-derived is added. Exactly one `event: "request"` line
per evaluated call on both transports (HTTP: every `POST` to a tool route that gets past the
`Content-Length` and decoding checks, and every `POST` to an unknown route; MCP: every `tools/call`
that reaches the handler). A transport-level rejection that never reaches `Verifier.evaluate` is logged
as `event: "rejected"` with the result's `verdict` and `codes`. Other events: `listening` (HTTP; `host`
and `port` are the real bound address, and `ontology_commit_verified` is `true` when the installed
ontology distribution records the pinned git commit and `false` when it records none, section 9) and
`startup-error`. Standard-library `logging` output from dependencies is
disabled process-wide (`logging.disable(logging.CRITICAL)` plus no handlers), and `warnings` are
silenced, so that no SDK message containing request data can be printed.

## 9. Ontology pin

Single source: `src/ksre_verifier/ontology_pin.json` (packaged): `package`, `repository`,
`version`, `git_commit`, `release_tag`, `bundle_digest`, `pin_status`.
`MINIMUM_ONTOLOGY_RELEASE = "0.3.0"` is a code constant, not an editable pin field.

- Always: `version >= MINIMUM_ONTOLOGY_RELEASE` (semantic comparison of integer triples; a 0.2.x
  pin is invalid, there is no interim status), `bundle_digest` of the form `sha256:<64 lowercase
  hex>`, and a 40-hex `git_commit`.
- `pin_status: "release"` requires a non-null `release_tag`; the digest is copied from what the
  ontology project publishes for that release.
- `pin_status: "unreleased-commit"` requires `release_tag: null`. The current pin is the merged,
  not yet released 0.3.0 commit and the bundle digest published in that commit's
  `contract-manifest.json`. It moves to a 0.3.x release when one is published.
- The digest is never computed by a recipe of this service: it is the ontology's own published
  digest (`ksre.bundle.published_digest()`), and integrity is verified with the ontology's own
  `ksre.bundle.check()`.
- The ontology is declared once, as a PEP 508 direct reference in `[project].dependencies` of
  `pyproject.toml`: `ksre @ git+https://github.com/aywengo/kafka-sre-ontology@<git_commit>`. A direct
  reference (not a `[tool.uv.sources]` entry, which only uv reads) travels in the built metadata, so
  pip, `uvx --from git+...` and wheel installs cannot resolve a same-named package from an index;
  hatchling is told to allow it (`[tool.hatch.metadata] allow-direct-references`).
- Offline tests: the pin file satisfies these rules; `git_commit` and `repository` equal the direct
  reference in `pyproject.toml` and the commit recorded for `ksre` in `uv.lock` (which holds no local
  path); `version` equals the installed `ksre.__version__`.
- Startup self-check (static error text, exit code 3): `ksre.__version__` equals the pin
  `version`; `ksre.bundle.published_digest()` equals the pin `bundle_digest`;
  `ksre.bundle.check()` returns no problems (the installed files match the published manifest;
  the problem texts, which contain paths, are never relayed); `ksre.verdicts.contract_version()`
  is a 0.3.x version; the four operational documents (`actions`, `causal`, `collectors`,
  `ownership`) load non-empty. (The operational documents still declare `version: 0.2.0` inside:
  they are byte-identical to 0.2.0, and the bundle digest, not that field, ties them to the pin.)
  `ksre.bundle.published_digest()` and `check()` and `ksre.verdicts` only read packaged files; no
  network, no subprocess, no write.
- Installed commit (exit code 3, one static `startup-error` line): the installed `ksre` distribution's
  `direct_url.json` (PEP 610), when present and carrying `vcs_info.commit_id`, must equal the pin's
  `git_commit`. When it is absent or carries no commit (an index or plain wheel install) the service
  still starts, and the HTTP `listening` line says `ontology_commit_verified: false` (`true` when the
  commits match); the version and bundle checks above still apply. The stdio transport writes no
  startup line.
- `scripts/check_ontology_pin.py` (standard library only; network; run by CI on pull requests,
  pushes and a daily schedule; NOT part of the test suite): exit 1 when the pin version is below
  `MINIMUM_ONTOLOGY_RELEASE`, or when the pin is an `unreleased-commit` and the ontology
  repository has published a GitHub release or tag at or above the pin's minor line (the version
  with the pin's major and minor and patch 0, never below the minimum); the fix is to move the
  pin to the published release and its published bundle digest. Exit 0 otherwise; a network
  problem is a warning with exit 0. The default-branch `pyproject.toml` version is not a signal
  (it already says 0.3.0 for the pinned, unreleased commit).
- The fixture file records the ontology version and bundle digest it was baselined against; tests
  assert both equal the pin, so moving the pin forces a deliberate re-baseline.

## 10. Known limitations and open questions for the ontology owner

- The secret scan (section 4.1) is a heuristic, not a guarantee: a secret under an unrecognised key
  (an arbitrary key name), in an unrecognised shape (a short bearer value) or under a look-alike
  Unicode key is not detected. Callers must never place secret values in requests, and harnesses
  must redact before calling.
- The shell-fragment check (4.2) does not scan the string values of evidence observation text
  (telemetry fields, `ownership_observation` other than `parent_reference`, free text): they are
  observation, not command arguments, and a harness must never build a command from them. A harness
  that did would not be protected by this service.
- `check_action` and `plan_diagnostics` never emit `escalate`. The 0.3.0 vocabulary has no
  violation category for "the deterministic checks hold and human approval is required", and a
  result with a non-`pass` verdict must name a known violation code (rule R7). The
  approval-required path (the evaluator's `requires_approval`) therefore fails closed as a missing
  precondition (`block` / `repair`), and harnesses read `details.requires_human_approval` to learn
  that approval is what is missing. Open question for the ontology: a category (or a documented
  use of `escalate` without a violation) for "approval required". `check_config` does emit
  `escalate` when a pinned config-invariant rule's own verdict for the gate is `escalate` (minimum
  ISR equal to the replication factor, and unclean leader election) and the claim is `cited`.
  `unverified` combined with `escalate` is rejected. The result schema still allows all four
  verdicts.
- A precondition that was OBSERVED to fail (evaluator status `blocked_precondition`, rule
  `precondition-failed`) is reported with the category `missing-precondition` and claim status
  `unverified`, because the 0.3.0 vocabulary has no category for an evaluated, failed precondition
  and its payload check requires `unverified` for that category. Open question for the ontology.
- The verifier mints the ontology ownership clearance itself (5.2) after a consistent, fresh
  resolution with no violated invariant. That is a deliberate deviation from how the ontology package
  expects clearances to be produced and needs the ontology owner's sign-off.
- Ownership results for `block_destructive` (invariants R1 and R2) carry no `redirect_target` in
  the verdict (ontology rule R10); `details.ownership.owner` names the owning custom resource. The
  envelope wraps the ontology payload because that payload is a closed object that cannot carry
  tool-specific fields.
- Ownership-redirect coverage of operator-managed StatefulSets is not provided: the pinned
  ontology registers no StatefulSet or StrimziPodSet, so those kinds fail closed as
  `unregistered-resource` with no redirect. No local ontology data is added.
- For the operator CA Secret the resolver reports `canonical_mutation_path: "gitops_commit"`
  although the model declares `forbidden` for that resource; the value is relayed unchanged.
- Evidence is caller supplied and not authenticated (P8). In particular the ontology facts at the
  pinned commit carry no binding between a broker pod and its Kafka cluster, so the verifier cannot
  detect ISR evidence taken from another Kafka cluster in the same namespace when the caller also
  names that cluster in the target (`target.kafka_cluster`). The ownership fact shape has no Kafka
  cluster member, and the model links a broker pod only to its KafkaNodePool, so no check is added and
  no name-prefix heuristic is used. The chain check (5.1, step B2) closes the neighbouring gap of a
  parent that is not the modelled one.
- The deadline is enforced by abandoning a worker thread (threads cannot be killed). A timed-out
  evaluation can never write a result, but its thread runs to completion in the background.
- The pinned ontology commit ships drift-check templates and reference probes for this service;
  wiring the verifier into the ontology drift check is future work and not part of this change.

## 11. Implementation notes that are part of the contract

- `rule` values used by the service for its own checks have the form `verifier:rule/<name>` (the
  names are listed in section 5); ontology identifiers are used where section 3 says so.
- Sanitised subjects: an `additionalProperties` violation is reported with a trailing `*` segment
  (the property name is never echoed); a missing property is reported at its parent.
- JSON-schema patterns are anchored so that a trailing newline never satisfies them.
- Within `ownership_observation`, the known keys `owned_live_resource`, `git_source`,
  `gitops_application`, `reconciling_controller` and `sync_state` must be strings, and
  `parent_reference.uid` a string or integer; any other key is accepted unchanged.
- `plan_diagnostics` requires a plan with at least one step and at least one collector, and every
  identifier in it is checked against the pinned ontology before it is relayed.
- A resolver `status` other than `resolved` or `ownership_unresolved` is an `evaluation-error`;
  an unknown `reason` on an `ownership_unresolved` result is the rule `ownership-unresolved` (5.1).
