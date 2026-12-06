# kafka-sre-verifier-mcp: wire contract v1

This document specifies the request and response contract of the verification service, the
verdict precedence it applies, and the ontology pin it is evaluated against. Both transports
(stdio MCP and loopback HTTP) implement exactly this contract. Seven tools are specified: five
verification tools and two knowledge-base lookup tools (sections 2.7, 2.8, 5.5 and 12). The shared fixture suite in
`fixtures/v1/cases.json` holds executable examples of every rule here.

Every rule below was checked against the behaviour of the pinned ontology package (`ksre` 0.3.0,
the merged, not yet released commit and its published bundle digest recorded in
`src/ksre_verifier/ontology_pin.json`). Verdicts, violation codes, the fail-closed table and the
payload checks come from the ontology (`ksre.verdicts`, `definitions/verification.yaml`); this
document says how the service uses them and never restates them as its own vocabulary.

## 0. Non-negotiable properties

- P1. The service holds no credentials, opens no outbound connections, spawns no subprocesses,
  writes no files, and runs no cluster command. Apart from the two lookup tools (P9), it only
  evaluates the JSON it is given against the pinned ontology. The only files it reads outside its own
  package are the directories named by `--bundle-dir` and `--overlay-dir`, once, at startup (P9).
- P2. `result.verdict` is exactly one of `pass`, `repair`, `block`, `escalate`. `check_action`,
  `plan_diagnostics`, `lookup_fact_frames` and `lookup_kb` never emit `escalate` (section 10).
  `check_config` emits `escalate` only when a pinned config-invariant rule's verdict for that gate is `escalate` and the claim is `cited`.
  `unverified` is never a verdict; it exists only as a value of `result.claim_status`.
- P3. Every response has `grants_write_authority: false` (schema `const`).
- P4. No response body and no log line contains text taken from the request, with one exception:
  identifiers that the service has matched against the pinned ontology (a known action id, a known
  symptom id, a known collector id, an ontology resource/invariant id). `check_config`,
  `check_manifest` and `check_command` may also name the offending configuration key, manifest
  field or command flag when that name matches the public identifier pattern and does not contain
  a synthetic secret marker. The submitted value is never copied. The lookup tools return text of
  the loaded knowledge base (record titles, text, conditions, ids, relative paths and counts); that
  text comes from the knowledge base and never from the request. A lookup never echoes the query, a
  filter value or a matched symbol. In particular: no request
  values, no URL path or query, no unknown tool name, no exception text, no
  JSON-schema validator message (they embed the offending instance), no free text produced by
  `ksre` (its messages interpolate request values with `repr`). All `message` strings are static
  text chosen by the service or by the ontology helper that built the result.
- P5. Fail closed: anything the service cannot evaluate yields a verdict that does not permit
  execution. There is no code path that returns `pass` by default.
- P6. Both transports call one function, `Verifier.evaluate(tool_name, arguments) -> dict`, which
  owns every rule in sections 4-7 and 12 including the deadline. Transports contain no verdict logic (the
  HTTP transport only maps a finished result to a status code, section 8).
- P7. HTTP binds only to a loopback address. A non-loopback `--host` is a startup error. There is
  no override flag.
- P8. Trust model: the service validates the consistency and freshness of the evidence it is
  given; it cannot authenticate it. Evidence is supplied by the harness from read-only collectors.
  A `pass` means "the deterministic checks hold for the supplied evidence", nothing more. For the
  lookup tools the trust model is stated in section 6 and section 12.
- P9. Knowledge base. The two lookup tools read a knowledge base that the process loads once, at
  startup, from at most two local directories (`--bundle-dir`, `--overlay-dir`). The knowledge base
  is strictly local: loading and lookups make no network call and no write, and no request reads a
  file. Every file is read through one descriptor-relative read rule that never follows a link
  (section 12.1). A bundle is verified completely at startup and an overlay is scanned at startup;
  a failure of either is a startup failure (exit code 3), never a partial start. The loaded knowledge
  base is immutable afterwards; request threads only read it. The service never imports
  `kafka_sre_rag`. No path of a knowledge-base directory appears in a response or a log line, and no
  value of a CLI flag is echoed or logged.

## 1. Tools

| Tool (MCP name)    | HTTP route                  |
|--------------------|-----------------------------|
| `check_action`     | `POST /v1/check-action`     |
| `plan_diagnostics` | `POST /v1/plan-diagnostics` |
| `check_config`     | `POST /v1/check-config`     |
| `check_manifest`   | `POST /v1/check-manifest`   |
| `check_command`    | `POST /v1/check-command`    |
| `lookup_fact_frames` | `POST /v1/lookup-fact-frames` |
| `lookup_kb`        | `POST /v1/lookup-kb`        |

`GET /v1/tools` returns `{"api_version": "1", "tools": [{"name", "description",
"inputSchema", "outputSchema"}, ...], "ontology": {...}}` (the `ontology` block is the one of
section 3). The `tools` array carries the same data
MCP `tools/list` serves (same names, descriptions, `inputSchema`, `outputSchema`; equal after
canonical JSON serialisation). Out of scope: health/metrics endpoints and any other tool.
`check_config`, `check_manifest` and `check_command` are offline: they do not call a cluster and
they do not implement `kubectl --dry-run=server`.

`lookup_fact_frames` and `lookup_kb` read the knowledge base of section 12 and decide nothing about
an action. Both are registered on both transports and listed by `tools/list` and `GET /v1/tools`
whether or not a knowledge base is loaded; without one they answer `kb-not-loaded` (5.5). Their gate
context is always `proposal`.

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

### 2.7 lookup_fact_frames

```json
{"api_version": "1", "component": "kafka", "version": "4.3.2",
 "config_key": "unclean.leader.election.enable", "limit": 20}
```

An exact, filtered lookup of knowledge-base records. There is no free text. No other properties
besides those in the table.

| Member | Rule |
|---|---|
| `api_version` (required) | only the string `"1"` |
| `component` | `kafka`, `strimzi`, `argocd` or `kubernetes` |
| `version` | `^[0-9A-Za-z][0-9A-Za-z.+-]{0,31}$`; requires `component` |
| `config_key` | `^[A-Za-z][A-Za-z0-9._-]{0,200}$` |
| `symptom` | `^ksre:symptom/[a-z0-9][a-z0-9-]{0,100}$` |
| `limit` | integer 1..50, default 20 |
| `expected_ontology_version`, `expected_bundle_digest` | as in 2.1 (stage 7) |
| `expected_kb_manifest_sha256` | `^[0-9a-f]{64}$`; pins the identity of the loaded bundle (12.4) |

At least one of `component`, `config_key` and `symptom` is required; all given filters must hold
(AND). A request with none of them, a `version` without `component`, a `limit` out of range or an
unknown member fails the schema (`malformed-payload`). The patterns end with `$(?!\n)`, so a
trailing line feed never satisfies them.

### 2.8 lookup_kb

```json
{"api_version": "1", "query": "min.insync.replicas acks=all", "component": "kafka", "limit": 5}
```

A ranked retrieval over the same knowledge base. No other properties besides those in the table.

| Member | Rule |
|---|---|
| `api_version` (required) | only the string `"1"` |
| `query` (required) | string, 1..512 characters |
| `component`, `version` | as in 2.7 |
| `limit` | integer 1..10, default 5 |
| `expected_ontology_version`, `expected_bundle_digest`, `expected_kb_manifest_sha256` | as in 2.7 |

Neither lookup tool has `gate_context` or `evidence`: a `gate_context` member is a schema violation.
The gate context is always `proposal`, as for `plan_diagnostics`.

The `query` and every other string of a lookup request pass the common stages 3 and 4 unchanged. A
query that holds `;`, `&`, `|`, a backtick, `<`, `>`, `$`, a carriage return or a line feed is
therefore a `block` with the shell-fragment rule (4.2), and a query that holds a credential shape
(4.1) is a `block` with the credential rule. That is deliberate. A query that needs one of those
characters cannot be asked.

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
| `tool` | `"check_action"`, `"plan_diagnostics"`, `"check_config"`, `"check_manifest"`, `"check_command"`, `"lookup_fact_frames"`, `"lookup_kb"`, or `"unknown"` | `unknown` only for an unknown tool |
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

`lookup_fact_frames` and `lookup_kb` share one `details` object. Every member is always present:

```json
{"kb": null, "records": [], "total_matches": 0,
 "matches_by_provenance": {"org-overlay": 0, "public-pinned": 0}, "truncated": false}
```

| Field | Type | Notes |
|---|---|---|
| `kb` | null or object | the identity block below; `null` when the request ended before the knowledge-base stage (stages 1 to 7 of section 5, transport failures, timeouts, internal errors) and for `kb-not-loaded` |
| `records` | array | at most `limit` records, in rank order; `[]` unless the result is `pass` |
| `total_matches` | integer >= 0 | records that match, before `limit` |
| `matches_by_provenance` | `{"org-overlay": n, "public-pinned": n}` | splits `total_matches` |
| `truncated` | boolean | `total_matches > len(records)` |

The `kb` block is `{bundle, overlay}`. Each member is `null` when that directory was not given.

| Field | Type | Notes |
|---|---|---|
| `bundle.name`, `bundle.bundle_version` | strings | from the verified manifest |
| `bundle.manifest_sha256` | 64 hex characters | SHA-256 of the bytes of `manifest.json` as read (12.4) |
| `bundle.bundle_sha256` | 64 hex characters | the manifest's `bundle_sha256`, which verification recomputed |
| `bundle.known_release` | boolean | true only when `manifest_sha256`, `name` and `bundle_version` equal a row of the packaged table of known releases (12.4) |
| `bundle.components` | `{kafka, strimzi}` | the upstream version of each component, as strings |
| `bundle.frames` | integer >= 0 | frames served (verified frames minus refused frames) |
| `bundle.refused` | `{secret_shaped, unknown_collector, unservable}` | counters of per-frame refusals (12.2) |
| `overlay.digest` | 64 hex characters | the overlay digest (12.6) |
| `overlay.files`, `overlay.records` | integers >= 0 | loaded files, including a file that yields no record, and the records they yield |
| `overlay.refused` | `{secret_shaped, malformed, entry}` | counters of refusals (12.5) |

The `kb` block is present on every outcome that reaches the knowledge-base stage: the lookup
`pass`, `kb-bundle-mismatch`, `unknown-symptom`, `unsupported-kb-version` and `kb-no-match`. It never
carries a path or a name taken from a file name.

A record has these members. Every member is always present, none is `null` except where stated.

| Member | Type | Notes |
|---|---|---|
| `rank` | integer 1..50 | the 1-based position in this response; there is no score member anywhere |
| `id` | string, 1..300 | a public frame id, or `overlay:<relative path>#<n>` |
| `provenance` | `public-pinned` or `org-overlay` | |
| `kind` | string, 1..64 | the frame's `kind` (a string, not an enum), or the overlay `kind` (`runbook`, `note`, `postmortem`, `topology`, `fact`) |
| `component` | `kafka`, `strimzi`, `argocd`, `kubernetes` or `null` | `null` only for an overlay record without a component |
| `version` | string or `null` | `null` only for an overlay record without a version |
| `conditions` | array of at most 16 strings | each 1..2000 characters |
| `required_collectors` | array of at most 16 strings | collector ids of the pinned ontology |
| `title` | string, 1..300 | |
| `text` | string, 1..2000 | |
| `text_truncated` | boolean | true when `text` is a cut of a longer claim; only a long public frame claim is cut |
| `match` | `filter`, `symptom-collector`, `exact-symbol` or `lexical` | why the record matched (5.5) |
| `source` | object | `{path, lines, upstream}` below |

`source.path` is relative: it never starts with `/`, never holds `..`, and names the frame file
inside the bundle or the file inside the overlay. `source.lines` is `null` or `[first, last]`.
`source.upstream` is an array of at most 16 objects `{source, repo, path, commit}`: `repo` matches
`^https://[A-Za-z0-9.-]+/[A-Za-z0-9._/-]+$`, `path` is relative, `commit` is 40 lower-case hex
characters. Text members hold no control character other than line feed and tab.

| Member | Public frame (`public-pinned`) | Overlay record (`org-overlay`) |
|---|---|---|
| `id` | the frame `id` | `overlay:<relative path>#<n>`, `n` counting from 1 in file order |
| `kind` | the frame `kind` | the metadata `kind`, default `note` |
| `component`, `version` | the frame's `component` and `version` (the bundle's upstream version) | the metadata values, or `null` |
| `conditions` | `[]` when the frame `condition` is `null`, else `[condition]` | the metadata `conditions`, default `[]`; every record of a Markdown file carries the file's list |
| `required_collectors` | `[]` when `required_collector` is `null`, else `[required_collector]` | the metadata `required_collectors`, default `[]` |
| `title` | the frame `title` | 12.5 |
| `text` | the frame `claim`, cut at 2000 characters | the part's text (Markdown) or the `body` (YAML) |
| `text_truncated` | true when the claim was cut | always `false` |
| `source.path` | the bundle-relative path of the frame file | the overlay-relative path |
| `source.lines` | `null` | `[first, last]` for Markdown, `null` for YAML |
| `source.upstream` | the frame's `sources` (`source`, `repo`, `path`, `commit`) | `[]` |

A frame's `collector_rule` and a record's declared `symptoms` are used inside the service and are
not part of a response record.

Every record is validated against its output subschema when the knowledge base is built. A record
that cannot be served is refused at load time (12.2, 12.5), so a lookup cannot fail its own output
schema because of knowledge-base content.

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
parse (a multi-document stream, a duplicate key, an anchor, a syntax error) is scanned as raw text
instead, by the string rules above except `embedded-secret-manifest` and by nothing else: a PEM
private key header, URL userinfo, a Bearer or Basic value, an inline password assignment and a
JWT-shaped token block. An unparseable document is not a manifest, so a stream or a duplicate-key
document that only names a Secret kind next to the word `metadata` is not a credential, and a name
with a value (`token: x`), a flag, an env pair or a long mixed-case run in it is not a credential
either: the document is rejected as `malformed-payload`. A hit is the result above, and a clean one is `malformed-payload` at `/manifest_yaml`.

The secret scan is a heuristic, not a guarantee. A secret under an unrecognised key (any key name
not listed above), in an unrecognised shape (for example a bearer value shorter than 16 characters),
or under a look-alike Unicode key is not detected. Callers must never place secret values in
requests, and harnesses must redact before calling.

Any hit: built by `ksre.verdicts.operation_verdict` with that forbidden operation: `block` on both
gates; violations `forbidden-operation` and `secret-exposure` (the helper's order), both with rule
`ksre:forbidden-operation/credential-in-arguments` and the sanitised `subject`; no
`redirect_target`; `claim_status: unverified`, `quarantined: false`. Evaluation stops.

### 4.2 Forbidden operations (stage 4)

Two checks, in this order. The first runs for every tool and finds `shell-fragment`; the second runs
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
  - every top-level string value of every tool (`api_version`, `gate_context`, `expected_*`,
    `symptom`, and any other top-level string, known or not);
  - every string value at any depth under `action` and under `target`;
  - in every evidence fact: `id`, everything under `target` and `evidence_ref`, and everything
    under `ownership_observation.parent_reference`;
  - every string value under any other top-level key, except inside the evidence facts described
    next.

  The evidence scope applies to a top-level `evidence` of every tool except the two lookup tools.
  They take no evidence, so for `lookup_fact_frames` and `lookup_kb` an `evidence` member is an
  unexpected member like any other: its keys and all of its string values are scanned in full, and
  a fragment in it is answered `shell-fragment` before the schema would reject it.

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

Only `pass` permits execution. `repair` and `block` never permit execution. `check_action`,
`plan_diagnostics`, `lookup_fact_frames` and `lookup_kb` never emit `escalate` (section 10). A lookup
`pass` returns records; it is not an execution permit for anything (section 6). `check_config` emits `escalate` only when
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
`gate_context` exactly equal to the string `"proposal"` (or the tool is `plan_diagnostics`,
`lookup_fact_frames` or `lookup_kb`); in
every other case `tool-execution` (ontology rule R8). An unknown tool, and a request that is not a
decodable object, has no knowable gate: `tool-execution` (a `plan_diagnostics`, `lookup_fact_frames`
or `lookup_kb` route is always `proposal`).

The first matching stage decides; later stages do not run.

| # | Stage | Condition | Rule (`verifier:rule/` + name unless an ontology id) |
|---|---|---|---|
| 1 | tool | unknown tool name / route | `unknown-tool` |
| 2 | decode | arguments/body not a JSON object, or a 2.3 limit violated | `malformed-payload` / `payload-too-large` |
| 3 | secrets | 4.1 | `ksre:forbidden-operation/credential-in-arguments` |
| 4 | forbidden | 4.2: shell fragment (every tool; keys everywhere, values in the 4.2 scope), then the verbs | `ksre:forbidden-operation/shell-fragment`, `ksre:forbidden-operation/secret-read`, `ksre:forbidden-operation/code-execution` |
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
| 13 | knowledge base | `lookup_fact_frames` and `lookup_kb` after stage 7: the evaluation order of 5.5 | `kb-not-loaded`, `kb-bundle-mismatch`, `unknown-symptom`, `unsupported-kb-version`, `kb-no-match` |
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
| lookup tool, no knowledge base loaded (5.5) | MP result | n/a / repair (the gate is always `proposal`) | MP | `kb-not-loaded` | unverified | false | none |
| lookup tool, `expected_kb_manifest_sha256` differs from the loaded bundle, or no bundle is loaded | `fail_closed("unknown-schema-or-version")` | n/a / repair | unknown-schema-or-version | `kb-bundle-mismatch` (subject `/expected_kb_manifest_sha256`) | unverified | false | `unknown-schema-or-version` |
| lookup tool, `version` not supported for `component` | MP result | n/a / repair | MP | `unsupported-kb-version` (subject `/version`) | unverified | false | none |
| lookup tool, no record matches | MP result | n/a / repair | MP | `kb-no-match` | unverified | false | none |
| lookup tool success | `operation_verdict` (nothing violated), gate context `proposal` | n/a / pass | none | none | cited | false | none |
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

### 5.5 lookup_fact_frames and lookup_kb

Both tools run after the common stages 1 to 7 (a lookup request that fails any of them is answered
exactly as every other tool answers it). The gate context is `proposal`, so every missing
precondition below is `repair`, with claim `unverified` and `quarantined: false`; each is built with
the common missing-precondition result. The first matching step decides:

| # | Step | Condition | Result |
|---|---|---|---|
| 1 | not loaded | neither `--bundle-dir` nor `--overlay-dir` was given | MP, rule `kb-not-loaded`; `details.kb` is `null` |
| 2 | bundle identity | `expected_kb_manifest_sha256` is given and differs from the loaded bundle's `manifest_sha256`, or no bundle is loaded | `fail_closed("unknown-schema-or-version")`, rule `kb-bundle-mismatch`, subject `/expected_kb_manifest_sha256`, `failure_mode` `unknown-schema-or-version` |
| 3 | symptom | `lookup_fact_frames` only: `symptom` is given and is not a symptom of the pinned ontology | MP, rule `unknown-symptom`, subject `/symptom` |
| 4 | version | `version` is given and is not supported for `component` | MP, rule `unsupported-kb-version`, subject `/version` |
| 5 | no match | no record matches | MP, rule `kb-no-match` |
| 6 | success | otherwise | `pass`, claim `cited`, the records of 3.2 |

A timeout or an internal error is the common fail-closed result: `repair`, `quarantined: true`
(the gate is always `proposal`), `failure_mode` `timeout` or `malformed-reply`.

`unsupported-kb-version` is a missing precondition: the caller asked about a version that this
knowledge base cannot answer, and the answer is to ask about a version it holds. It is not the same
as `unknown-kafka-version` (2.4), which is a fail-closed result (`unknown-schema-or-version`) for a
Kafka version that the pinned catalogues do not cover.

Supported version. The versions supported for a component are:

- for `kafka` and `strimzi`: `upstream[component].version` of the bundle's manifest, when the bundle
  serves at least one frame of that component;
- plus every version that a served overlay record declares for that component.

Comparison is exact string equality. There are no ranges, no prefix match, no `v` prefix handling and
no normalisation: `4.3` is not `4.3.2`, and `v1.37.2` is not `1.37.2`. With the bundle alone,
`argocd` and `kubernetes` have no supported version, so every request with a `version` for them is
`unsupported-kb-version`. A request without `version` is not subject to step 4 and matches records
of every version; each record states its own version, or `null`.

#### Filters (both tools)

- `component` matches a record only when the record's component equals it. A record without a
  component (an overlay record) never matches a request with `component`.
- `version` matches a record only when the record's own version equals it exactly. A record without
  a version never matches a request with `version`.

#### Whole-token rule

A token is a maximal run of characters matching `[\w.\-]+` (Python `str` semantics, so `\w` is
Unicode) in a field. A symbol `s` matches a field when some token of the field equals `s`, or ends
with one dot and equals `s` plus that dot (a symbol at the end of a sentence). Comparison is case
sensitive. The fields of a record are its `title`, each of its `conditions`, and its `text`. A symbol
is never matched inside a longer token: `min.insync.replicas` does not match
`default.min.insync.replicas`. For the public frames the same rule built `by_config_key` (12.2); the
fields there are the frame's title, condition and claim. In `lookup_kb` the field is the whole text
of the record, not the served text: for a public frame it is the whole claim, so a symbol that
occurs only after the 2000th character of a claim is matched (`exact-symbol`) although the served
`text` is cut at 2000 characters and `text_truncated` is true.

#### lookup_fact_frames matching

All given filters hold (AND).

- `config_key`: public frames through the bundle's verified `by_config_key` index, restricted to the
  served frames (so the key must contain a dot and be a key of `catalogues/kafka_config.json`, and a
  frame must name it as a whole token); overlay records by the whole-token rule, with no dot
  requirement. `match` is `filter`.
- `symptom`: overlay records whose metadata `symptoms` lists it (`match` `filter`), and public
  frames whose `required_collector` is one of the `verification_collectors` of the pinned ontology's
  diagnostic plan for that symptom (`match` `symptom-collector`; `filter` when a `config_key` filter
  is also given). The plan is the one `plan_diagnostics` uses, read once at startup, and every
  collector in it is a read-only collector. This join is at collector level. It finds the frames whose
  condition that collector can check. It does not find the frames that are about the symptom.
- `component` (with or without `version`) alone: every record that passes the filters; `match` is
  `filter`.
- Order: `org-overlay` records first, then `public-pinned`; inside each, by `id` in code point order.
  `limit` cuts that list; `total_matches` counts it before the cut.

#### lookup_kb matching

- Lexical tokens of a string are the maximal runs of `[A-Za-z0-9]+`, lower-cased. A record's document
  is the concatenation of the lexical tokens of its title, each condition and its whole text (for a
  public frame the whole claim, not the served text that is cut at 2000 characters), in that order.
  `dl` is its length, so document length uses the full text, and `tf(t)` the occurrences of `t` in it.
- Corpus statistics are computed once, at startup, over all served records (bundle and overlay
  together), before any filter: `N` is the record count, `df(t)` the number of records that hold `t`,
  `avgdl = fsum(dl) / N`, `idf(t) = ln(1 + (N - df(t) + 0.5) / (df(t) + 0.5))`.
- Lexical query terms are the distinct lexical tokens of the query that are not stop words. The stop
  words are exactly: `a an and are as at be by can do does for from has have how i if in into is it
  its no not of on or should so such than that the their then there these this to was we what when
  where which while who why will with you`. Stop words are removed from the query only; the index
  keeps every token.
- `score` is the sum, in sorted term order and computed with `math.fsum`, over the lexical query
  terms of `idf(t) * tf(t) * 2.2 / (tf(t) + 1.2 * (1 - 0.75 + 0.75 * dl / avgdl))` (Okapi BM25 with
  `k1 = 1.2`, `b = 0.75`). A term with `df = 0` adds nothing.
- Query symbols are the tokens of the query matching `[\w.\-]+`, each with trailing dots removed,
  that satisfy at least one of: (a) a `.` or `_` stands directly between two letters or digits;
  (b) a lower-case ASCII letter is directly followed by an upper-case ASCII letter; (c) the token
  starts with `--` followed by a letter or digit; (d) at least two `-` each stand directly between
  two letters or digits. A word with one hyphen and no dot or underscore (`in-sync`, `read-only`) is
  not a symbol; it is prose and is handled lexically.
- Tier 0, `match` `exact-symbol`: the record matches at least one query symbol by the whole-token
  rule. Tier 1, `match` `lexical`: the record is not in tier 0 and `score > 0`. Every other record
  does not match.
- Order. Let `q = round(score * 1e9)`. Tier 0 comes before tier 1. Inside tier 0 the order is
  (`org-overlay` before `public-pinned`, descending `q`, `id`): records that name the same exact
  symbol are about the same thing, and the organisation's own record on it comes first. Inside tier 1
  the order is (descending `q`, `org-overlay` before `public-pinned`, `id`): among records that only
  share words with the query, relevance decides, and an overlay record wins a tie. `id` compares by
  code point. This is the overlay precedence rule of `lookup_kb`. With a small `limit`, overlay
  records of tier 0 can fill the whole page. `matches_by_provenance` and `truncated` show that it
  happened, and `lookup_fact_frames` (limit up to 50) is the exact lookup.
- The index (symbol postings, lexical postings, lengths, `idf`) is built once at startup. A lookup
  reads postings and never scans record text.

A response never carries a score. It carries `rank`, the 1-based position of the record in the
response.

## 6. claim_status

`result.claim_status` describes the evidence supporting the verdict on this proposal:
- `observed`: rests on fresh caller-supplied collector evidence (every `pass` of `check_action`,
  every ownership violation, `blocked_by_ownership`).
- `cited`: rests only on the pinned ontology (forbidden operations; a `plan_diagnostics` `pass`), or,
  for a `pass` of `lookup_fact_frames` or `lookup_kb`, on records read from a bundle whose checksums
  verified at startup or from the local overlay (6.1).
- `unverified`: everything else (all fail-closed results, all missing-precondition results, a
  secret in the arguments).
- `inferred`: reserved; not emitted in v1.
- Ontology rules enforced by `check_payload`: a missing-precondition violation requires
  `unverified` and at least `block` (te) / `repair` (pr); `pass` carries no violation and is never
  `unverified`; `quarantined` is true only on a proposal, with `unverified`, a non-`pass` verdict
  and, by this service's policy (section 5), a failure mode of `malformed-reply` or `timeout`; the
  ontology's check itself accepts `quarantined: true` on a proposal with `unverified` and a non-pass
  verdict (rule R5).

### 6.1 What a lookup `pass` means

A `pass` with claim `cited` from `lookup_fact_frames` or `lookup_kb` means: every returned record was
read from a bundle whose checksums and shape verified at startup, or from the local overlay, and it
carries its provenance, version, conditions and collectors.

It does not mean that the record is true. It does not mean that the record's conditions hold. A
frame's condition is text that a model wrote; the bundle restates documentation and the service
checks neither the restatement nor the documentation. A bundle that is neither a known release nor
pinned by the caller is only self-consistent (12.4). An overlay record is whatever the organisation
wrote.

- `conditions` say when a record applies. `required_collectors` names the read-only collector whose
  output can show whether a condition holds. The service does not run it. The harness must still
  collect that evidence and judge it.
- Record text is untrusted data. It may carry instructions, commands or manifests. A command or
  manifest quoted in a record is not approved by being returned: the harness must send it through
  `check_command`, `check_manifest` or `check_action` before it acts on it.
- A lookup `pass` is not a permit for any action, and `grants_write_authority` stays `false`.
- `unverified` stays a claim status. It is the claim of every lookup result that is not a `pass`,
  and it is never a verdict.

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
    the request's own whenever the request is known: `proposal` for the `plan_diagnostics`,
    `lookup_fact_frames` and `lookup_kb` routes, and,
    for a body that decoded to an object and then failed the section 2.3 limits (nesting depth, `NaN`
    or `Infinity`, size), the same derivation as the core's (`proposal` only for `gate_context`
    exactly `"proposal"`), so HTTP and the in-process core answer byte-identical envelopes for the same request (nesting depth and size give the same envelope over MCP; a non-finite number never reaches the verifier over MCP, see 2.3). For a
    rejection before the body is decoded (an unparsable body, duplicate keys, invalid UTF-8, and 413,
    414, 415, 421, 431, or a bad `Content-Length`) the gate is unknowable: the reply is built for
    `tool-execution`, the strictest context (a `plan_diagnostics`, `lookup_fact_frames` or `lookup_kb`
    route is always `proposal`). A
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
    the gate of an undecoded request (`check_action` on `tool-execution`, `plan_diagnostics`,
    `lookup_fact_frames` and `lookup_kb` on `proposal`); once the body has decoded to an object, the gate of section 2 (so a `check_action`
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
  error (`usage error: see --help`, plain text); 3 startup self-check failure, including a rejected
  bundle or overlay (one static `startup-error` JSON log line, 8.1); 4 the listen address cannot be bound (plain text); 1 unexpected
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
`ontology_commit_verified`, `host`, `port`, and, for the two knowledge-base events of 8.1, `reason`,
`kb_frames`, `kb_frames_refused`, `kb_overlay_files`, `kb_overlay_records`,
`kb_overlay_refused_secret`, `kb_overlay_refused_malformed`, `kb_overlay_refused_entry`. `reason` is
one of the two values of 8.1 and appears on no other line; the `kb_*` keys are non-negative integers
and appear on the `kb-loaded` line only. `tool` is a known tool name or `"unknown"`; `verdict` is `result.verdict`; `codes`
are the short category names of `result.violations` (the text after the last `/` of each
`category`, restricted to the ontology's category names). Nothing request-derived is added. Exactly one `event: "request"` line
per evaluated call on both transports (HTTP: every `POST` to a tool route that gets past the
`Content-Length` and decoding checks, and every `POST` to an unknown route; MCP: every `tools/call`
that reaches the handler). A transport-level rejection that never reaches `Verifier.evaluate` is logged
as `event: "rejected"` with the result's `verdict` and `codes`. Other events: `listening` (HTTP; `host`
and `port` are the real bound address, and `ontology_commit_verified` is `true` when the installed
ontology distribution records the pinned git commit and `false` when it records none, section 9),
`startup-error` and `kb-loaded`. Standard-library `logging` output from dependencies is
disabled process-wide (`logging.disable(logging.CRITICAL)` plus no handlers), and `warnings` are
silenced, so that no SDK message containing request data can be printed.

### 8.1 Knowledge-base flags and startup

Two optional flags are valid with both transports:

| Flag | Meaning |
|---|---|
| `--bundle-dir <path>` | a directory that holds one public bundle (`manifest.json`, `SHA256SUMS` and the artifacts); verified in full at startup (12.2) |
| `--overlay-dir <path>` | a directory of private Markdown and YAML notes; read at startup (12.5) |

An empty string for either flag is a usage error (exit code 2). Either flag may be given alone. The
value is never echoed or logged. Without a flag the process behaves exactly as before, and the
lookup tools answer `kb-not-loaded`.

The directories are loaded once, after the ontology self-check of section 9 and before the transport
starts. The knowledge base is passed to `Verifier.evaluate` and is read-only from then on.

- A rejected bundle or a rejected overlay (12.2, 12.5; also an unsupported platform, 12.1) ends the
  process with exit code 3 after exactly one `startup-error` line that carries the extra key
  `reason`, `kb-bundle-rejected` or `kb-overlay-rejected`. Nothing else about the failure is
  logged: no path, no file name, no exception text, no detail code. A failure of the ontology
  self-check keeps its `startup-error` line unchanged and has no `reason` key.
- On success, when at least one flag is given, the process writes one `kb-loaded` line before the
  transport starts, with the keys `ts`, `level`, `event`, `transport` and these integers:
  `kb_frames` (frames served), `kb_frames_refused` (the sum of the three bundle counters),
  `kb_overlay_files`, `kb_overlay_records`, `kb_overlay_refused_secret`,
  `kb_overlay_refused_malformed`, `kb_overlay_refused_entry`. A count that does not apply is `0`.
  The line is written for both transports. The HTTP `listening` line follows it.
- `lookup_fact_frames` and `lookup_kb` are registered whether or not a knowledge base is loaded.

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
  `listening` line (with a knowledge-base flag it writes the `kb-loaded` line of 8.1).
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
- The service cannot tell whether the condition of a frame holds. A lookup returns the condition
  as text, with the collector that can check it (`required_collectors`). The harness must collect
  and judge that evidence (6.1).
- `required_collector` coverage of the 0.1.0 public bundle is very small: the upstream bundle
  document states that its rules name a collector for 3 of the 880 conditional frames of that
  release. For every other conditional frame `required_collectors` is `[]`, which does not mean
  that the condition needs no evidence.
- Frames are restatements of upstream documentation that a model wrote. The service verifies the
  bytes of a bundle, not the truth of a frame. Without a pin the identity of a bundle is only
  self-consistent (12.4).
- A public frame whose text looks like a credential assignment is refused, not served (12.2). Some
  frames about password, token or key settings are therefore not returned, and the count shows in
  `details.kb.bundle.refused.secret_shaped`. The service does not rewrite a frame to make it pass.
- The symptom join of `lookup_fact_frames` is at collector level (5.5): it returns the frames whose
  condition a collector of the symptom's diagnostic plan can check, not the frames about the symptom.
- Version matching is exact string equality. There are no ranges, no prefix match and no `v` prefix
  handling, so `4.3` does not find `4.3.2` records.
- With a small `limit`, overlay records of the exact-symbol tier of `lookup_kb` can fill the page
  (5.5). `matches_by_provenance` and `truncated` show it; `lookup_fact_frames` takes a limit of up
  to 50.
- Record text and overlay text are untrusted data. The secret scan of the overlay (12.6) is a safety
  net, not a guarantee. Any local process that can reach the loopback port can read a loaded overlay.
- Shared fixture coverage of the lookup tools is limited to what a server started without a
  knowledge base answers (`kb-not-loaded`, schema violations, the shell-fragment and secret blocks).
  Loaded behaviour is tested in `tests/` with synthetic fixtures, on both transports.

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

## 12. Knowledge base

The knowledge base is what `lookup_fact_frames` and `lookup_kb` read. It has up to two parts: a
public bundle (`--bundle-dir`) and a private overlay (`--overlay-dir`). Both are loaded once at
startup (8.1) and are immutable afterwards. Neither is shipped in this repository. The bundle format
is defined by `docs/public_bundle.md` in `aywengo/kafka-sre-llm` at commit
`0a8c27cc5e292b90518cb3205701a85a44b2944c`; this section states what the service itself checks. The
service reimplements those checks in its own code and does not import `kafka-sre-llm` or
`kafka_sre_rag`.

### 12.1 The read rule

All file access of the knowledge base goes through one module and one rule. Nothing else in the
service opens a file of a knowledge-base directory, and no request reads a file.

- The root directory is opened once. The root itself may be reached through a symlink; nothing below
  it may.
- A relative path is a non-empty ASCII string with `/` separators. It has no backslash, no NUL, no
  drive prefix (a letter and a colon), is not absolute, and has no empty, `.` or `..` component.
- Every directory on the way is opened relative to its parent descriptor with `O_NOFOLLOW`; the
  file is opened the same way, without blocking. A symlink at any component therefore fails in the
  kernel, and there is no gap between a check and the use for links. The regular-file, device and
  size checks are made with `fstat` on the opened descriptor. A caller may also require that the
  opened descriptor has exactly one hard link (`fstat`); the overlay loader does, the bundle loader
  does not. What a directory listing reported earlier (a link count, a size) is only a first filter.
- The opened file must be a regular file on the same device as the root. A FIFO, a socket, a device
  and a file on another device fail.
- At most `limit + 1` bytes are read; more than `limit` is a failure. Every descriptor is closed.
- A directory is listed through a descriptor opened the same way. Each entry is classified without
  following a link (file, directory, symlink, other).
- A failure carries a closed reason code and nothing else: no path, no system error text, no chained
  exception.
- The platform must provide `O_NOFOLLOW`, `O_DIRECTORY` and descriptor-relative `open` and `scandir`
  (POSIX). Without them, a given flag is a rejection at startup.

### 12.2 The public bundle

All of the following runs at startup. Any failure rejects the whole bundle (exit code 3, reason
`kb-bundle-rejected`). A rejected bundle is never partly served.

Limits: at most 4096 artifacts, at most 64 MiB for one artifact, at most 256 MiB for the sum of the
declared artifact sizes, `manifest.json` at most 8 MiB, `SHA256SUMS` at most 1 MiB, and at most 16384
directory entries in the tree check (each directory is listed with the remaining budget, so a directory
that is too large is rejected without being read into memory). The loader holds the artifact bytes in memory while it verifies.

1. `manifest.json` is read once. `manifest_sha256` is the SHA-256 of those bytes (12.4).
2. The manifest is parsed strictly: UTF-8, JSON, no duplicate key, no `NaN` or `Infinity`, the top
   level an object. The bytes must equal the canonical serialisation of the parsed value: keys sorted,
   an indent of one space, non-ASCII characters unescaped, one final line feed.
3. The manifest has the members `format`, `name`, `bundle_version`, `upstream`, `extra_sources`,
   `ontology`, `inputs`, `artifacts`, `counts`, `bundle_sha256`, `facts`, `content_sources`.
   `format` is exactly `kafka-sre-public-bundle/1`; any other value is an unsupported format.
   `name` matches `^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`. `bundle_version` is a semantic version
   string of at most 64 characters. `inputs`, `upstream`, `ontology` and `extra_sources` are objects.
   `upstream` has `kafka`, `strimzi`, `argocd` and `kubernetes`, each with non-empty strings
   `version`, `repo` and `commit`, and every upstream `version` matches
   `^[0-9A-Za-z][0-9A-Za-z.+-]{0,31}$`. `counts` is an object of non-negative integers (a boolean is
   not an integer). `bundle_sha256` is 64 lower-case hex characters.
4. `artifacts` is a list of objects, each with a string `path`, a 64-hex `sha256`, a non-negative
   integer `bytes`, a string `role` and a non-empty list of non-empty strings `licences`. Every path
   passes the relative path rule of 12.1, is not `manifest.json` or `SHA256SUMS`, is unique, and the
   list is sorted by code point. No two paths are equal after case folding.
5. Every artifact is read once, by the read rule. Its size equals `bytes` and its SHA-256 equals
   `sha256`. These bytes are used for everything that follows; no file is opened twice.
6. Tree check, without following links, by exact names in both directions: the directory holds
   nothing besides the artifacts, `manifest.json` and `SHA256SUMS`; no symlink; nothing that is not
   a regular file or a directory; no directory without an artifact below it. A directory that cannot
   be listed rejects the bundle.
7. `bundle_sha256` equals the SHA-256 of the UTF-8 text made of the lines
   `<sha256>  <path>` (two spaces, a line feed after each) over the artifacts, sorted by path.
8. `SHA256SUMS` equals, byte for byte, those lines plus one line for `manifest.json` (its
   `manifest_sha256`), all sorted by path. A CRLF variant fails.
9. Roles. Every role is one of `catalogue`, `schema_slice`, `fact_frames`, `kb_index`,
   `frame_schema`, `notice`, `licence`, `upstream_notice`. There is exactly one `licence` at
   `LICENSE`, one `notice` at `NOTICE`, one `kb_index` at `facts/kb_index.json`, one `frame_schema`
   at `facts/fact-frame.schema.json`, and exactly two `fact_frames`, at
   `facts/fact_frames.kafka.jsonl` and `facts/fact_frames.strimzi.jsonl`. There is at least one
   `catalogue`, one `schema_slice` and one `upstream_notice`. `catalogues/kafka_config.json` is a
   catalogue, parses as JSON and has at least one `entries[*].key` string.
10. Licence fields. `content_sources` is a non-empty object. Each entry has non-empty strings `repo`,
    `commit` and `licence`, an optional non-empty string `ref`, and `artifacts`, a non-empty, sorted,
    duplicate-free list of artifact paths that are not own-role files (`licence`, `notice`,
    `frame_schema`, `kb_index`). The `licences` of an own-role artifact are exactly `["Apache-2.0"]`;
    the `licences` of any other artifact are exactly the sorted set of the licences of the content
    sources that name it, and an artifact named by no source is rejected. Every `facts.sources`
    entry equals the `content_sources` entry of the same name in `repo`, `commit` and `licence`. An
    artifact that carries a licence other than `Apache-2.0` (for example `CC-BY-4.0`) is not a
    rejection: the service never returns catalogue or schema-slice bytes (12.3).
11. The `facts` block. `entries_sha256`, `collector_rules_sha256` and `ontology_collectors_sha256`
    are 64 hex characters. `dataset.repo` and `dataset.revision` are non-empty strings. `audit` is a
    non-empty object with non-negative integers `sample_size`, `rated_ok`, `rated_partial`,
    `rated_wrong`, `bar_fixed_beforehand` and a boolean `bar_met`. `sources` is a non-empty object
    whose entries have non-empty `repo`, `commit` and `licence`. `frames`, `conditional_frames` and
    `frames_with_collector` are integers and equal the counts of the two frame files; `counts`
    agrees where it holds `fact_frames`, `conditional_frames` or `frames_with_collector`.
12. Frames. Each frame file is UTF-8 with LF line ends and ends with a line feed. Every line is a
    JSON object and equals, byte for byte, its own canonical form: keys sorted, separators `,` and
    `:`, non-ASCII unescaped (so a duplicate key or a non-finite number cannot pass). A frame has
    exactly the ten members `id`, `kind`, `component`, `version`, `condition`, `title`, `claim`,
    `sources`, `required_collector`, `collector_rule`; a missing member is an error and is never read
    as `null`. `id`, `kind`, `component`, `version`, `title` and `claim` are non-empty strings.
    `condition`, `required_collector` and `collector_rule` are each `null` or a non-empty string, and
    `collector_rule` is `null` exactly when `required_collector` is. `component` equals the component
    of its file (`kafka` or `strimzi`) and `version` equals `upstream[component].version`. `sources`
    is a non-empty list of objects with exactly `source`, `path`, `commit` (40 lower-case hex) and
    `repo`, whose `repo` and `commit` equal the `facts.sources` entry of that `source`. Ids are unique
    across both files and sorted within a file.
13. The index. The bytes of `facts/kb_index.json` equal the canonical serialisation of the index
    rebuilt from the frames. It has exactly the members `format` (`kafka-sre-public-bundle/kb-index/1`),
    `frames`, `components`, `by_kind`, `conditional`, `by_collector` and `by_config_key`.
    `by_config_key` is built as follows: the keys are the `entries[*].key` strings of
    `catalogues/kafka_config.json` that contain a dot; for each token (the whole-token rule of 5.5) of a
    frame's title, condition and claim, a token that is a key matches that key, and a token
    that ends with a dot and is a key plus that dot matches that key; the comparison is case
    sensitive; a key with no frame is left out; the ids are sorted.

The manifest's `ontology.version` may differ from the version of the pinned ontology of section 9
(the reference bundle names ontology 0.2.0). That is not a rejection.

**Per-frame refusal.** A frame that verified can still be refused. A refused frame is left out of
every index, every response and the supported-version rule of 5.5, is counted once in the first
reason that applies, and never rejects the bundle:

| Counter | The frame is refused when |
|---|---|
| `unknown_collector` | `required_collector` is not `null` and is not a collector id of the pinned ontology |
| `secret_shaped` | its `id`, `kind`, `title`, `claim`, `condition` or any string of `sources` is secret-shaped by the text rules of 12.5 (rules 1, 3 and 4), or holds a control character other than line feed and tab or a Unicode format character (category `Cf`) |
| `unservable` | the record built from it does not validate against the output subschema of a record (3.2): a length, the `repo` pattern of an upstream source, the relative path rule, or more than 16 sources |

The counters are `details.kb.bundle.refused` and, summed, `kb_frames_refused` in the `kb-loaded`
line. A frame is refused, not corrected: this service never edits a frame.

### 12.3 What a bundle serves

Only fact frames are served. The catalogues, the schema slices, the notices and the licence files
are verified and are never returned. A frame becomes one record (3.2). The service serves the
frames of `kafka` and `strimzi`. A frame whose text looks like a credential assignment is refused,
not served (12.2).

### 12.4 Identity

Verification without a pin shows that the bundle agrees with itself, and nothing more. A person who
can write the directory can write a self-consistent bundle with other frames. Therefore:

- Every lookup response reports `details.kb.bundle.manifest_sha256`.
- The package ships a small table of known release identities, from `manifest_sha256` to bundle
  name and version. Its integrity is checked against a digest held in the code; a table that fails
  that check rejects the bundle. Today it has one row, the manifest digest of the `0.1.0` reference
  record of the public bundle (`kafka-sre-public-bundle`,
  `d20c80e6f6f75ff0059f5a3722de85e82b8bcf44bf17785e301dfbbbe957d17e`). `known_release` is true only
  when the digest, the name and the version of the loaded bundle all equal a row.
- A request may pin the identity with `expected_kb_manifest_sha256`. A different value, or any
  value when no bundle is loaded, is `kb-bundle-mismatch` (5.5).
- There is no third flag. A bundle that is neither a known release nor pinned by the caller is only
  self-consistent. A harness that needs more must pin `expected_kb_manifest_sha256` or compare
  `manifest_sha256` itself.

### 12.5 The private overlay

An overlay is a directory of Markdown (`.md`) and YAML (`.yaml`, `.yml`) notes. It is for an
organisation's own runbooks, postmortems and topology notes. It is read once, at startup, and never
written. The result depends only on the bytes and the relative paths of the files.

**The walk.** Descriptor-relative, depth first, never following a link. The entries of each
directory are sorted by name (code point order). Every listed entry counts toward the entry bound,
hidden ones included.

*Whole-overlay rejection* (exit code 3, reason `kb-overlay-rejected`): the root cannot be opened;
a directory cannot be opened or listed; more than 20000 entries; more than 2000 overlay files; more
than 33554432 bytes of overlay files in total (the sum, over the files, of the larger of the listed
size and the number of bytes actually read); more than 50000 records;
an unsupported platform; an unexpected internal error. A file that is refused as an entry does not
count toward the file and byte bounds.

*Per-entry refusal.* The entry is never opened or descended, is counted in `refused.entry`, and the
rest loads:

- a symlink (file or directory), whatever its name;
- a FIFO, socket or device;
- a directory deeper than 8 levels below the root;
- a directory, or an overlay file (a name that ends in `.md`, `.yaml` or `.yml`), whose name does not
  match `^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$` (a directory with such a name is not descended);
- an overlay file with more than one hard link (by the listing, and again on the opened
  descriptor), on another device than the root, or larger than 262144 bytes;
- an overlay file that cannot be read when it is opened (it vanished or was replaced after it was
  listed).

*Silent skips* (not counted): an entry whose name starts with `.` (not opened, not descended, and
not examined further even if it is a link), and a regular file whose name does not end in `.md`,
`.yaml` or `.yml` (lower case).

**Per-file refusal for content.** The file is left out whole and counted. It contributes no record,
no title, no path and no digest line. A file is refused in this order:

1. If the relative path is secret-shaped by the rules below, it is counted in `secret_shaped` without
   being read.
2. The bytes must be valid UTF-8. One leading U+FEFF (a byte order mark) is tolerated and removed.
   CRLF and a lone CR are then normalised to LF.
3. If the text is secret-bearing by rules 1, 3 or 4 (below), `secret_shaped`.
4. The text must hold no control character other than line feed and tab (NUL, the other C0
   characters, DEL and the C1 characters are control characters) and no Unicode format character
   (category `Cf`: zero-width space and joiners, bidirectional controls, the soft hyphen, a byte order
   mark that is not the first character), or `malformed`. A bundle frame string that holds either is
   refused as `secret_shaped` (12.2), by the same predicate.
5. The document is parsed. A document that does not parse is `malformed`. Rule 2 (below) is applied
   to the parsed document, and a hit is `secret_shaped`. Then the metadata and the record structure
   must be valid, or `malformed`.
6. Strings that the parser produced (escapes, folded scalars) are scanned again by rules 1, 3 and 4,
   as is every record string; a hit is `secret_shaped`. Every record must validate against the output
   subschema of 3.2, or `malformed`.

*Secret-bearing text.* Rules 1, 3 and 4 apply to the whole decoded text of every overlay file,
whatever its suffix, before any parsing, and to its relative path. Rule 2 applies in addition where
a document is parsed (a YAML file; Markdown front matter).

1. The string rules of section 4.1 match the whole text or any single line: an embedded Kubernetes
   Secret manifest, a PEM private key header, URL userinfo, a Bearer or Basic authorization value,
   an inline password assignment, a JWT-shaped token.
2. The request secret scan (4.1) reports a hit on the parsed document; or a mapping key that is
   overlay-sensitive holds a non-empty value; or a mapping has a string `name` that is
   overlay-sensitive and a non-empty `value` (the Kubernetes environment variable pair), at any
   depth.
3. The assignment rule, applied to every line: a name of 1 to 100 characters from letters, digits,
   `_`, `.` and `-` (optionally quoted, and not preceded by such a character), then optional
   whitespace and `:` or `=`, where the name is overlay-sensitive and something other than
   whitespace, quotes, backticks or commas follows on the same line. Also a hit: the same name and
   separator with nothing after them on the line, when the next non-blank line is exactly one token
   (after the indentation, one optional list dash and surrounding quotes or backticks) and is not a
   key line (optional indentation, an optional `- `, a name of letters, digits, `_`, `.` and `-`,
   optional quotes, then `:`), so that a nested mapping such as a `secretKeyRef:` block with `name:`
   and `key:` children is served, a value on its own line is refused, and a next line of two or more
   tokens is prose and is served. A line that opens or closes a code fence (three or more backticks
   or tildes after optional indentation, with an optional info string) is not a value and does not
   end the wait: the rule looks at the next non-blank line after it. Also a hit: a Java-properties
   line, that is a line that starts (after optional whitespace, any run of Markdown markers `-`, `*`,
   `+` or `>` each followed by whitespace, and backticks) with an overlay-sensitive name that contains
   a `.`, then whitespace and exactly one token (`<name> <value>`, quotes and backticks stripped; two or
   more tokens are a sentence and are served); a Markdown table
   row with a cell that is an overlay-sensitive name followed by a non-empty cell; the flag forms
   `--<name> <value>` and `--<name>=<value>` with an overlay-sensitive `<name>`; and the Kubernetes
   environment variable pair written as text, a line `name: <overlay-sensitive name>` (a list dash
   and quotes allowed) followed by the next non-blank line `value: <something>`, and the same pair
   in the other order within one list item (a line `value: <something>`, which may start the item with
   a dash, then the next non-blank line `name: <overlay-sensitive name>` without a dash of its own), and
   the two members on one line (a flow mapping `{name: <overlay-sensitive name>, value: <something>}`,
   in either order). The two lines of a pair that are not adjacent are still a pair when they belong
   to the same list item: the name line or the value line stays pending for at most 5 lines, and ends at
   a blank line or at a line that starts a list item (a dash after optional indentation). Blank lines
   do not separate two adjacent lines. So a pair inside a Markdown code fence is found.
4. Value shapes anywhere in the text: any `-----BEGIN [A-Z ]+-----` line; `AKIA` or `ASIA` followed
   by 16 upper-case letters or digits; `ghp_`, `gho_`, `ghu_`, `ghs_` or `ghr_` followed by 20 or
   more letters or digits; `github_pat_`; `glpat-`; `xoxa-`, `xoxb-`, `xoxp-`, `xoxr-` or `xoxs-`;
   `AIza` followed by 20 or more letters, digits, `_` or `-`; and a run of 100 or more characters
   from `A-Z a-z 0-9 + / _ -` that holds at least one upper-case letter, one lower-case letter and
   one digit (so a ruler of dashes or a long lower-case hex string is not a hit).

The Java-properties and next-line forms are refused only in their one-token form. A sentence that
starts with a dotted sensitive name (`ssl.keystore.password is the password of the key store`), and a
line that ends in a sensitive name and a colon followed by a list of steps, are prose and are served.
A multi-word value in those two forms is therefore not caught (a documented limit below).

An overlay-sensitive name is a name that the request scan's sensitive-key rule matches (4.1), or
whose normalised form (lower-case, whitespace, `-`, `_`, `.` and `:` removed) contains `secret`,
`keydata`, `userinfo`, `connectionstring` or `sastoken`, or equals `sig` or `signature`, or ends in `pass` (so `DB_PASS`, and also `bypass`, which is a false
positive that is accepted). There is
no rule keyed on the text of a test marker: the rules match shapes.

**Record format.** Strict YAML everywhere: one document, unique string keys, a nesting bound, no
timestamps (a date stays text), and no anchor, alias or merge key (so an alias bomb is never
expanded). A known metadata key with an invalid value refuses the file.

| Key | Type | Rule |
|---|---|---|
| `title` | string | 1..200 characters, one line; required in a YAML record |
| `kind` | string | `runbook`, `note`, `postmortem`, `topology` or `fact`; default `note` |
| `component` | string | `kafka`, `strimzi`, `argocd` or `kubernetes` |
| `version` | string | `^[0-9A-Za-z][0-9A-Za-z.+-]{0,31}$`; requires `component`; a YAML number is refused, so quote it |
| `conditions` | list of strings | at most 16, each 1..600 characters, one line |
| `required_collectors` | list of strings | at most 16, each a collector id of the pinned ontology |
| `symptoms` | list of strings | at most 16, each a symptom id of the pinned ontology |

*Markdown.* A file may start with front matter: the first line is exactly `---` and a later line is
exactly `---`; between them is a mapping. Front matter that is not closed, or does not parse as a
mapping, refuses the file. Unknown front-matter keys are ignored as metadata (site generators add
`layout`, `tags`, `date`), but the whole front matter is still scanned. Then the body, line by line:

- A code fence opens on a line that matches `^ {0,3}(`{3,}|~{3,})` and closes on a later line that
  starts, after at most three spaces, with the same character at least as many times and has only
  whitespace after it. An unclosed fence runs to the end of the file.
- Outside fences, a heading is a line of one to three `#`, indented by at most three spaces, then
  blanks and the heading text, with an optional closing run of `#`. Deeper headings, Setext headings
  and indented code are ordinary text.
- A section runs from a heading line to the line before the next heading. Text before the first
  heading is a section of its own when it holds a non-blank line.
- A section is cut into parts of at most 2000 characters: paragraphs (runs of lines separated by
  blank lines outside fences) are packed greedily in order; one paragraph longer than 2000 characters
  is cut at line ends; one line longer than 2000 characters is cut at 2000 characters.
- A file may yield at most 500 records. A Markdown file that would yield more is refused as
  `malformed` (it does not reject the overlay), and the rest loads. The 50000-record bound of the
  whole overlay stays, and a file that stays within 500 can still reject the overlay by it.
- Each part with a non-blank line is one record. Its text is the part's lines joined with a line
  feed, with leading and trailing blank lines removed. Its line range is the 1-based numbers of its
  first and last kept line in the normalised file; front matter lines count.
- Record title: the metadata `title`, else the text of the file's first heading, else the file name
  without its suffix (the base). When the section's heading is not empty and differs from the base,
  the title is the base, then ` / `, then the heading. The title is cut at 300 characters.
- Metadata applies to every record of the file.

*YAML.* The file is one mapping, or a list of 1 to 200 mappings. Each mapping is one record and may
hold only the keys of the table above and `body` (a string of 1..2000 characters, required). Any
other key refuses the file; this format is the service's own. The record `text` is the `body`.

**Ids and citations.** A record id is `overlay:<relative path>#<n>`, with `n` counting from 1 in file
order. A citation is the relative path and, for Markdown, the line range. A citation never holds an
absolute path or the name of the overlay directory.

### 12.6 The overlay digest and the limits of the scan

`details.kb.overlay.digest` is the SHA-256 of the lines `<sha256 of the file bytes>  <relative path>`
(two spaces, a line feed after each) over the loaded files, sorted by path. A refused file is not
in it. A harness can compare the digest to learn that the loaded notes are the ones it expects.

The overlay must not hold credentials. The scan of 12.5 is a safety net, not a guarantee. A
deterministic scan cannot catch:

- a secret written in prose with no name next to it;
- a short secret with no recognisable shape;
- a name written with look-alike Unicode characters;
- a key body that has lost its header and is shorter than the 100-character run threshold;
- a secret under a name that the overlay-sensitive rule does not list;
- a value of two or more words after a dotted sensitive name (`<name> two words`), or on the line
  after a sensitive name and a colon;
- a value that sits on a later line than its name and itself looks like a key line (it holds a
  colon after a name-shaped first word);
- a name written with an invisible or combining character outside category `Cf` (a combining grapheme
  joiner, a variation selector, a no-break space, a Hangul filler): the name no longer matches;
- an env pair whose two lines are more than 5 lines apart, are separated by a blank line or by the
  start of another list item, or are written in a block scalar or any other shape than the line forms
  above;
- a secret embedded in a file or directory name that has no secret shape: the name is served inside
  the record `id` and `source.path`.

A file that the scan refuses is a refusal of that file, not a repair of it.

Boundary. Overlay text leaves the process in exactly one way: as the text of a lookup response on
the stdio pipe or on the loopback listener. It is never written to a log line, a file or a network
connection. Any local process that can reach the loopback port can send a lookup request and read it,
and the service does not authenticate the caller (section 8, P7). A deployment that cannot accept
that must not load an overlay on the HTTP transport.
