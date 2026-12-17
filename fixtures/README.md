# Shared fixture suite

`fixtures/v1/cases.json` is the executable specification of wire contract v1
(`docs/contract-v1.md`). It is plain JSON, every request is fully expanded inline (no references
between cases, no generation at test time), and the same file is shipped inside the wheel as
`ksre_verifier/fixtures/v1/cases.json`. Test runners and harness hooks in other repositories run
this exact file against either transport; a runner in any language needs only the time-token rule.

## Format

```json
{
  "suite": "ksre-verifier-fixtures",
  "api_version": "1",
  "ontology_version": "0.4.0",
  "bundle_digest": "sha256:df2764d9596b00a80bcd1347d3dcd929ff0ae953e5c356889e0a408fcee91232",
  "time_tokens": "...",
  "cases": [
    {
      "id": "KSV1-CA-001",
      "title": "short human title",
      "tool": "check_action",
      "arguments": {},
      "expect": {
        "verdict": "pass",
        "violation_codes": [],
        "rules": [],
        "claim_status": "observed",
        "quarantined": false,
        "failure_mode": null,
        "redirect_target": null
      }
    }
  ]
}
```

- `tool` is the MCP tool name. The HTTP route is `/v1/` plus the tool name with `_` replaced by
  `-` (`check_action` is `POST /v1/check-action`). The service tools are `check_action`,
  `plan_diagnostics`, `check_config`, `check_manifest`, `check_command`, `lookup_fact_frames` and
  `lookup_kb`. A case whose tool is not one of the service tools
  (for example `check_everything`) expects the unknown-tool envelope, whose `tool` is `unknown`.
- A request carries `api_version` and, for `check_action`, an optional `gate_context`
  (`"tool-execution"` by default, or `"proposal"`). `plan_diagnostics`, `lookup_fact_frames` and `lookup_kb` are always proposals and
  take no `gate_context`.
- The envelope is `{api_version, tool, result, details, ontology, grants_write_authority}`;
  `result` is exactly one ontology verdict payload (`ksre.verdicts`, ontology 0.4.0). Every
  `expect` key below is compared with `result` unless stated otherwise.
- `expect.verdict` (required): compared with BOTH `result.verdict` and `result.deterministic_verdict`.
- `expect.violation_codes` (required): the exact ordered list of full violation ids
  (`result.violations[*].code`, which equal `.category`).
- `expect.rules` (required): the exact ordered list of `result.violations[*].rule`.
- `expect.claim_status` and `expect.quarantined` (required): `result.claim_status`, `result.quarantined`.
- `expect.failure_mode` (required): the string `result.failure_mode`, or `null` when the member is absent.
- `expect.redirect_target` (required for `check_action` cases): the single `redirect_target`
  found in `result.violations`, or `null` when there is none.
- Optional `expect.ownership_owner`: `details.ownership.owner`.
- Optional `expect.plan`: `{"collectors": [ordered ids], "premature_actions_to_avoid": [ordered
  ids]}` for a passing `plan_diagnostics` case, compared with `details.plan`; `null` means
  `details.plan` must be `null`.
- Optional `expect.missing_collectors` and `expect.stale_collectors`: exact ordered lists
  (`details.*`). Optional `expect.known_symptoms`: exact sorted list (`details.known_symptoms`).
- A runner must fail on an `expect` key it does not understand, so that an assertion is never
  silently skipped.
- Every `result` of the suite can be handed unchanged to the ontology's own harness-side rule:
  `ksre.verdicts.resolve_reply(result, gate_context, expected_digest=<bundle_digest>)` returns it
  equal to itself, and `ksre.verdicts.check_payload(result, expected_digest=<bundle_digest>).ok`
  is true. Runners assert both for every case.
- `ontology_version` and `bundle_digest` record the ontology the suite was baselined against. Tests
  assert both equal the pin, so moving the pin forces a deliberate re-baseline.

## Time-token rule

A string value exactly matching `^@now([+-][0-9]+)s$` is replaced, at send time, by the RFC 3339
UTC timestamp (seconds precision, `Z` suffix) of the current time plus the signed offset in
seconds. `@now-60s` is "one minute ago". Only whole string values are replaced; nothing else in
the file is generated.

## Stable-id rule

A case id (`KSV1-<group>-<number>`, group `CA`, `FC`, `SEC`, `PD`, `CC`, `MF`, `CM`, `FF` or `KB`) is stable
forever: never renumber, never reuse. New cases get new ids. Retired ids are never reused;
`KSV1-FC-021` is retired. Ids are unique and match `^KSV1-(CA|FC|SEC|PD|CC|MF|CM|FF|KB)-[0-9]{3}$`.

## Synthetic secret markers

Cases in the `SEC` group carry obviously fake markers of the form
`KSRE-SYNTHETIC-SECRET-MARKER-<nn>`. They match no real credential format. A runner must assert
that no marker (as written, lower-cased, or base64-encoded) occurs anywhere in the response; case
`KSV1-SEC-002` stores the base64 text of its marker, and `KSV1-SEC-010` uses the spaced form
`KSRE SYNTHETIC SECRET MARKER 10`.

The file never contains a credential-shaped literal (a PEM header, a `Bearer` value, a URL with
user information, `password=` without spaces), because that shape is also what secret scanners look
for. `SEC` cases use only shapes that the service's rules match and scanners do not: key names
(`password`, `passphrase`, `tls_key`), a Secret manifest object with a non-canonical kind
(`v1/Secret`), a `Basic` authorization value inside a longer string, and a password assignment with
spaces. The unit tests assemble the other shapes at run time from fragments.
The string rules apply to object keys as well as values: `KSV1-SEC-020` to `KSV1-SEC-022` carry a credential-shaped key with an empty value.

## Knowledge-base lookup cases

Groups `FF` (`lookup_fact_frames`) and `KB` (`lookup_kb`) run against a server started with no
knowledge-base flags, as every runner starts it. They therefore pin what such a server answers: a
valid request is a `repair` with the missing precondition `verifier:rule/kb-not-loaded` (the
`expected_kb_manifest_sha256` check comes after it), a malformed request is `malformed-payload`, an
unknown `api_version` fails closed, and a `lookup_kb` query holding a shell fragment (`>`, `;`, ...)
is a `block` that is `cited`. The `SEC` cases `KSV1-SEC-029` to `KSV1-SEC-031` carry markers in a
`lookup_kb` query and in a `lookup_fact_frames` request.

## Not in the shared suite

Cases that depend on a transport or an injected evaluator are tested separately: unparsable HTTP
bodies, duplicate keys, wrong method or content type, oversize bodies, `Host` header checks,
malformed MCP frames, `timeout` and `malformed-reply` failure results, and an evaluator that reports `requires_approval` (the `approval-required` escalate, which the pinned ontology data cannot reach end to end). The equality of `expected_bundle_digest` / `expected_ontology_version` with the pin is tested outside this file, with the pin values read at test time.
Lookups against a loaded bundle or overlay need local directories, so they are tested in `tests/` on both transports with synthetic fixtures.
The shared suite has 276 cases and none for `evaluate_risk`, because its judge-dependent outcomes need a scripted judge; they are covered by the repository's own tests.
