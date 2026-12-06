# Audit record v1

`--audit-log` makes the service write one structured audit record to stderr for every verification call. This page
specifies the record, the guard that protects it and how it lines up with the local harness audit record. The record is a
second, closed line shape on the stream that already carries the log lines of contract section 8; it is not a log line.

## What a record is and is not

A record says that a decision was made, with which closed words, and a hash of what was asked. It never says what was
asked. No command, no argument, no manifest, no evidence, no free text of the request or of a passed-through
`evaluate_risk` result, no message, no subject, no path, no judge rationale and no secret reaches a record. Every string
in a record is one of:

- a word from a closed list (a tool name, a verdict, a claim status, a gate context, a judge status, a transport),
- an id the service matched against pinned data or against a closed set it owns (an ontology violation code, a verifier rule id),
- a SHA-256 hash,
- a version or a timestamp.

The only trace of a request is `request_hash`. The service does not authenticate the caller (P8), so a record is evidence of
what the service answered, not of who asked.

## The flag and which calls write a record

`--audit-log` is a boolean flag, valid with both transports, off by default. Off, nothing changes: the stderr stream is
exactly what contract section 8 describes. On, exactly one record is written for every verification call, with no sampling.
A verification call is the same set the metrics count (contract 8.3):

- HTTP: every call answered by `Verifier.evaluate` (the `request` log event, a `POST` to an unknown route included) and every
  decoded-body limit rejection (contract 2.3, the `rejected` event of a body that decoded to an object and broke a limit).
- stdio: every `tools/call` that reaches the handler. The two transports write a record for the same calls, except where they
  decode a request differently (contract 2.3, for example duplicate keys, invalid UTF-8 and nesting of a few hundred levels) and for an
  oversize body: over HTTP a body whose `Content-Length` exceeds 262144 bytes is rejected unread (there is no decoded body, so no
  audit record, and it is counted as a transport rejection), while over stdio the same oversize arguments reach the core, which
  evaluates them and so writes a record.

No record is written for the other transport rejections (a bad `Host`, a wrong method, an undecodable body, a body that is
not an object, a wrong content type, a missing or oversized `Content-Length`), for `GET /v1/tools`, or for `GET /healthz`,
`/readyz` and `/metrics`. A record is written after the log line of the same call. The audit path never raises and a failure
in it (a closed stderr, a bug) is silent: it cannot change the answer of a call. Nothing is written to a file; the stream is
stderr, so a read-only root file system keeps working and a container runtime or a log agent collects the records.

## The stream

A record is one compact JSON object on one line of stderr. Log lines and audit lines share the stream, the lock and the
single writer module (`logging_setup`). A line is told apart by one rule: every log line carries `event` and no audit line
ever does; a record is recognised by `schema_version`.

## The record

One JSON object per line, keys in exactly this order (they are not sorted), ASCII only. Schema version 1.

| Key | Value |
| --- | --- |
| `schema_version` | `1` |
| `timestamp` | UTC, ISO 8601 with milliseconds and `Z` |
| `source` | `null` (a local hook source is not known to the service) |
| `tool` | one of the eight tool names, or `unknown` |
| `request_kind` | `null` |
| `request_hash` | `sha256:` and 64 lower-case hex digits, or `null` |
| `environment` | `null` (the service has no environment name) |
| `environment_matched` | `null` |
| `collectors` | `[]` |
| `gate` | `context` (`tool-execution` or `proposal`) and `action`, `action_class`, `trust`, `ownership`, `redirect_invariant`, all `null` |
| `verifier` | `called` (`true`), `tool` (as the top-level `tool`), `verdict` (`result.verdict`), `deterministic_verdict` (`result.deterministic_verdict`), `claim_status` (`observed`, `cited`, `unverified` or `null`), `codes` and `rules` (lists of at most 12 ids), `failure_mode` (`unknown-schema-or-version`, `malformed-reply`, `timeout` or `null`) |
| `judge` | `enabled`, `called` (booleans), `status` (one of the nine `details.judge.status` words, or `null`), `verdict` (`pass`, `warn`, `escalate` or `null`). For every tool but `evaluate_risk`: `{"enabled":false,"called":false,"status":null,"verdict":null}` |
| `ontology` | `version` and `bundle_digest` of the pin (contract section 9) |
| `verifier_commit` | `null` (the service does not know its commit; nothing reads `.git` or the environment) |
| `verifier_version` | the package version |
| `transport` | `http` or `stdio` |
| `final_verdict` | `result.verdict`: `pass`, `repair`, `block` or `escalate` |
| `operator` | `decision`: `null` |
| `withheld` | the names of the fields whose value failed its check (dotted for nested ones, each name once), `[]` normally |

`gate.context` is the gate context of the result. The five harness members of `gate` are `null` because the service makes
no gate decision of its own. `verifier.deterministic_verdict` differs from `final_verdict` exactly when the judge changed the
answer (a judge escalation of a deterministic `pass`).

### How each value is derived

The record is built from the finished envelope, never from the request, and each value is re-derived and checked, as the log
line is. A value that fails its check becomes `null` (or is dropped from its list) and its field name is added to `withheld`.

- Closed words (`tool`, verdicts, `claim_status`, `gate.context`, `failure_mode`, the judge words): kept only when a member of
  the closed list. An absent optional member (`claim_status`, `failure_mode`, a judge verdict) is `null` and is not named.
- `verifier.failure_mode` can hold only the three words of the schema: `unknown-schema-or-version`, `malformed-reply` and
  `timeout`. Any other word in a passed-through `evaluate_risk` result, including the ontology word `verifier-unreachable`, is
  written as `null` and `verifier.failure_mode` is named in `withheld`.
- `verifier.codes`: the distinct `violations[].code` values, in order, kept only when they are members of
  `ksre.verdicts.known_violation_codes()`, a closed set of the pinned ontology.
- `verifier.rules`: the distinct `violations[].rule` values, in order. For `evaluate_risk` the result is the caller's
  `deterministic_result` passed through (P4), so a rule is kept only when it is a member of a closed set the service owns: the
  `verifier:rule/` ids of its own messages and the rule ids it emits itself (the secret-scan and forbidden-operation ids). For
  the other tools the result was built by the service from pinned data, so a rule is kept when it matches a strict id pattern
  (`prefix:segment/segment`), is at most 120 characters and carries no synthetic marker.
- A list longer than 12 is cut to 12 and its field is named in `withheld`.
- `ontology` is read from the pin, `verifier_version` from the package, `transport` from the transport that wrote the record.

For an `evaluate_risk` result that carries an ontology id the service does not itself emit as a rule (for example an ownership
invariant of a `check_action` result that was passed through), the rule is dropped and `verifier.rules` is named in `withheld`.
That is the cost of never copying a caller string.

### request_hash

`sha256:` and the 64 lower-case hex digits of the SHA-256 of the UTF-8 bytes of one string, built as follows. The value is
`{"arguments": <the decoded arguments object>, "tool": <the tool name>}`, serialised as Python's
`json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` serialises it:

- keys sorted (object keys are compared as the decoded strings, by code point), at every level;
- separators `,` and `:` with no whitespace;
- non-ASCII characters kept as themselves (UTF-8 bytes), not written as `\uXXXX` escapes; the other escapes are those of Python's `json`;
- numbers rendered as Python's `json` renders the decoded value: an integer as its digits, a float with Python's shortest `repr`,
  so a float that came from `1.0` or `1e1` is written `1.0` and `10.0` (an integral float keeps `.0`), and `1e22` is written `1e+22`;
  a non-finite float is rendered with the tokens `NaN`, `Infinity` and `-Infinity` (over HTTP the limit check rejects such a
  call, but a record is still written and its hash covers these tokens).

A producer in another language reproduces the hash only if it renders numbers the same way. A serialiser that writes `10` for the
decoded `1e1` gets a different hash for a body that holds such a number; bodies with only strings, booleans, `null` and integers
do not depend on this. The same decoded arguments give the same hash on both transports; a request the transports decode differently (section 2.3 of
the contract, for example a non-finite number, which stdio receives as `null`) hashes differently. The value is `null` when the tool is `unknown` or when
there is no decoded arguments object (a `POST` to an unknown route). If hashing fails for any reason the value is `null` and
`request_hash` is named in `withheld`. The hash is not a secret-safe digest of a low-entropy request: a caller who can guess a
request can confirm the guess.

The local harness record hashes its own request form, so the two `request_hash` values have the same shape (`sha256:` and 64 hex
digits) but are not promised to be equal for the same call.

## The minimal record

If the guard trips, or no record could be built, this is written instead, with exactly these four keys:

```json
{"schema_version":1,"timestamp":"2026-12-06T10:00:00.123Z","request_hash":"sha256:...","withheld":["record"]}
```

`request_hash` is the checked hash (a well-formed `sha256:` value) or `null`; if even building a record fails it is `null`.
The minimal record can contain none of the strings the guard looks for, by construction.

## The guard

Last, before a line is written, the serialised line is checked once more. The minimal record is written instead when the line

- contains a synthetic marker (`SYNTHETIC-SECRET-MARKER`, in any case, or the repository's own `KSRE-SYNTHETIC`) or a PEM header (`-----BEGIN `),
- holds, in any string of the record, anything the service's own secret rules flag: a bearer or JWT token, URL user-info, a password or token assignment, a Kubernetes Secret payload (`secret_scan`, contract 4.1, and the text rules of `kb_secrets`),
- or is longer than 8192 bytes.

### What the guard does and does not promise

It promises that a record containing any of those shapes is never written, whatever the per-field checks did, so a future
mistake in a per-field check cannot put such a string on the stream. It does not promise that a string the secret rules do not
recognise is safe: the protection that matters is that no caller string is ever copied into a record at all. The
closed vocabularies are the primary defence and the guard is the second. The service's secret rules are a safety net, not a
guarantee (contract 12.6).

## The schema

`src/ksre_verifier/schemas/audit_record.v1.schema.json` is the JSON Schema (draft 2020-12, `$id` `urn:ksre-verifier:audit-record:v1`)
of a line: the full record or the minimal record (`oneOf`), closed objects, an enum for every closed word and the hash
pattern. It is part of the wheel and is returned by `ksre_verifier.schemas.load_audit_schema()`. The members the service
leaves `null` but a downstream system may know (`source`, `request_kind`, `environment`, `environment_matched`, `collectors`,
the five harness members of `gate`, `operator.decision`, `verifier_commit`) accept both `null` and the value of the harness
record and are not required, so a gateway or a harness can enrich a record without a second schema.

## Alignment with the local harness audit record v1

The record uses the names and the meaning of the audit record of the local harness, so that one reader handles both. The
reference is the public repository `aywengo/kafka-sre-harness-local`, files `docs/audit.md` and `src/audit.mjs` at commit
`802056dd969ea7d8351f68c6c49479b26a39b627`. The harness record describes a gate on a developer machine; this record describes
one answer of the verification service.

| Key | Relation | Reason |
| --- | --- | --- |
| `schema_version`, `timestamp`, `ontology`, `withheld` | same name and meaning | the shared core of the cloud audit event |
| `request_hash` | same name and shape, not promised equal | the same `sha256:` form, but each record hashes its own request form (see `request_hash`); correlate with the hash of the same producer |
| `verifier.called`, `verifier.claim_status`, `verifier.codes`, `verifier.rules`, `verifier.failure_mode`, `judge` | same name and meaning | the service is the verifier |
| `verifier.tool` | same name and meaning, different closed words | the eight service tools, not the harness verifier tool names |
| `tool` | same name, different closed words | the eight service tools or `unknown`, not `gate`, `triage`, `health`, `tick` or `propose` |
| `final_verdict` | same name, different closed words | `pass`, `repair`, `block` or `escalate`, the service verdicts, not the five gate words |
| `verifier.verdict` | same name and meaning | `result.verdict` |
| `source`, `request_kind`, `environment`, `environment_matched`, `collectors`, `verifier_commit` | present but always `null` or empty here | the service sees no hook, no environment name and no collector run, and does not know its commit |
| `gate.action`, `gate.action_class`, `gate.trust`, `gate.ownership`, `gate.redirect_invariant`, `operator.decision` | present but always `null` here | the service takes no gate decision and sees no operator |
| `gate.context` | added here | the gate context of the call (`tool-execution` or `proposal`) |
| `verifier.deterministic_verdict` | added here | `evaluate_risk` can change the verdict; both are recorded |
| `verifier_version` | added here | the version of the service that answered |
| `transport` | added here | `http` or `stdio` |
| `event` | omitted here | the service log lines carry `event`; an audit record never does, and a record is recognised by `schema_version` |

The harness keeps a local file per month. This record is a line on stderr. The planned cloud audit schema named in the
harness documentation (a timestamp, a request hash, the tool, the bundle and ontology versions, the matched rules and the
final verdict) is covered by `timestamp`, `request_hash`, `tool`, `ontology`, `verifier.rules` and `final_verdict`.

## OpenTelemetry compatibility (a mapping only)

The service links no OpenTelemetry SDK and the bytes of a record do not change. A collector that reads container stderr can
turn one record into one OpenTelemetry log record:

| Log record field | From |
| --- | --- |
| `Timestamp` | `timestamp` |
| `SeverityNumber`, `SeverityText` | `INFO` (9) for a full record; `WARN` (13) for the minimal record or a record whose `withheld` is not empty |
| `Body` | the record itself (or the value of `final_verdict`) |
| `Attributes` | one attribute per leaf key of the record, under the fixed prefix `ksre.audit.` and with the dotted path of the key (`ksre.audit.verifier.verdict`, `ksre.audit.judge.status`, `ksre.audit.ontology.version`); a list becomes an array attribute; `null` leaves no attribute |
| Resource `service.name` | `kafka-sre-verifier-mcp` |
| Resource `service.version` | `verifier_version` |

The line itself is the log record body in JSON form, so a collector needs no parser beyond JSON and the rule that a record has
`schema_version` and no `event`.
