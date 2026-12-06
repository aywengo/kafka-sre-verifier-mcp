# kafka-sre-verifier-mcp

Stateless **Model Context Protocol (MCP) + loopback HTTP** verification service for Kafka / Strimzi / Kubernetes / GitOps SRE AI agents.

## Why this repository exists

Fine-tuned open-weight LLMs improve SRE reasoning, but weights alone cannot guarantee version-exact configuration truth or prevent harmful operational advice. Trust must be enforced deterministically by the harness.

`kafka-sre-verifier-mcp` is the shared, transport-neutral verification boundary between:

- [`aywengo/kafka-sre-ontology`](https://github.com/aywengo/kafka-sre-ontology) — safety definitions, operational ownership, preconditions, and causal diagnostic models
- [`aywengo/kafka-sre-llm`](https://github.com/aywengo/kafka-sre-llm) — fine-tuned models, compiled version-pinned config catalogues, and conditional fact-frame bundles
- [`aywengo/kafka-sre-harness-local`](https://github.com/aywengo/kafka-sre-harness-local) — local on-call harness (Pi, Claude Code, Node.js CLI, write gate)
- Future cloud / multi-user harnesses — consuming the exact same stateless service over HTTP/MCP inside Kubernetes

## Core principles

1. **Deterministic checks block; probabilistic models propose (and optionally flag).**
2. **Read-only and stateless by design:** checks proposed actions, diagnostic plans, Kafka configuration, manifests and commands against the pinned ontology and the evidence it is handed — never mutates clusters, never reads Kubernetes Secrets, holds no credentials, and never runs a cluster command.
3. **Dual exposure (agent tool + mandatory harness gate):** exposed over stdio MCP so the agent can self-check and repair, and over loopback HTTP so harness hooks enforce the exact same checks even if the model skips tool calls.
4. **Local-first, cloud-ready (design goal):** runs on a single machine with no network access today; a versioned offline knowledge bundle, a local overlay for organization runbooks and a container deployment are planned, not implemented.

## Status

The first deliverable is implemented: a deterministic core, wire contract v1, two transports (stdio MCP and loopback HTTP) that return identical results, a shared fixture suite, and CI. The ontology dependency is pinned to the merged, not yet released `kafka-sre-ontology` 0.3.0 commit (see [Ontology pin](#ontology-pin)). See the [open issues](https://github.com/aywengo/kafka-sre-verifier-mcp/issues) for what follows.

## Run it

Requires Python 3.11+ and `uv`.

```sh
# HTTP, loopback only (default 127.0.0.1:8765)
uvx --from git+https://github.com/aywengo/kafka-sre-verifier-mcp kafka-sre-verifier-mcp --transport http

# stdio MCP server (started by an MCP client)
uvx --from git+https://github.com/aywengo/kafka-sre-verifier-mcp kafka-sre-verifier-mcp --transport stdio

# from a clone
uv run kafka-sre-verifier-mcp --transport http --port 8765
```

`ksre` is not published on PyPI. It is declared once, as a direct reference pinned to a full commit (`ksre @ git+https://github.com/aywengo/kafka-sre-ontology@<commit>` in `pyproject.toml`), so pip, `uvx` and wheel installs cannot resolve a same-named package from an index. At start the service also checks that the installed `ksre` distribution was built from the pinned commit (exit code 3 on a mismatch).

`uvx --from git+...` resolves `mcp` and every other transitive dependency afresh, within the bounds in `pyproject.toml`; it does not use `uv.lock`. For the exact locked versions, clone the repository and run `uv sync --locked`, then `uv run kafka-sre-verifier-mcp --transport http` (or `--transport stdio`).

Options: `--transport {stdio,http}` (required), `--host` (http only; default `127.0.0.1`), `--port` (http only; default `8765`, `0` picks a free port), `--deadline-ms` (default `2000`, range 50..30000), `--version`. There are no other flags. On start the HTTP server writes one `listening` line with the real bound address to stderr:

```json
{"event":"listening","host":"127.0.0.1","level":"info","ontology_version":"0.3.0","pin_status":"unreleased-commit","port":8765,"transport":"http","ts":"2026-12-06T00:52:13.344Z"}
```

Minimal MCP client configuration for the stdio form (the JSON layout used by most MCP clients; adjust to your client):

```json
{
  "mcpServers": {
    "kafka-sre-verifier": {
      "command": "uv",
      "args": ["run", "--project", "/path/to/kafka-sre-verifier-mcp", "kafka-sre-verifier-mcp", "--transport", "stdio"]
    }
  }
}
```

### Example

```sh
curl -sS -X POST http://127.0.0.1:8765/v1/check-action \
  -H 'Content-Type: application/json' \
  -d '{
    "api_version": "1",
    "gate_context": "tool-execution",
    "action": {"id": "ksre:action/restart-broker", "verb": "delete"},
    "target": {"cluster": "example-cluster", "namespace": "kafka", "kind": "Pod",
               "name": "example-broker-0", "api_group": "", "broker_id": 0, "kafka_cluster": "example"},
    "evidence": []
  }'
```

The request carries no evidence, so the service cannot attest ownership of the broker pod and answers `block` on a tool-execution gate (a missing precondition; the same request as a `"proposal"` is `repair`). The real body is one line of canonical JSON with sorted keys; abbreviated here:

```json
{
  "api_version": "1",
  "tool": "check_action",
  "result": {
    "contract_version": "0.3.0",
    "bundle_digest": "sha256:5fb38c3104aa19e13382ae2af10bc25f3cc06dfbc8562e3ac277d0a18829242a",
    "gate_context": "tool-execution",
    "deterministic_verdict": "block",
    "verdict": "block",
    "violations": [
      {"code": "ksre:violation-category/missing-precondition",
       "category": "ksre:violation-category/missing-precondition",
       "rule": "verifier:rule/missing-evidence",
       "message": "Required collector evidence is missing."}
    ],
    "claim_status": "unverified",
    "quarantined": false
  },
  "details": {
    "action_id": "ksre:action/restart-broker",
    "ownership": null,
    "missing_collectors": ["ksre:collector/inspect-resource-ownership"],
    "requires_human_approval": false,
    "...": "..."
  },
  "ontology": {"package": "ksre", "version": "0.3.0", "pin_status": "unreleased-commit", "...": "..."},
  "grants_write_authority": false
}
```

`result` is exactly one ontology verdict payload (`ksre.verdicts`, ontology 0.3.0); a harness can hand it unchanged to `ksre.verdicts.resolve_reply(result, gate_context, expected_digest=...)`. The envelope wraps it because that payload is a closed object that cannot carry the tool-specific `details`.

## Tools

| Tool (MCP name)    | HTTP route                  | Purpose |
|--------------------|-----------------------------|---------|
| `check_action`     | `POST /v1/check-action`     | Check a proposed mutation: forbidden operations, control-loop ownership, action preconditions, using the evidence in the request. |
| `plan_diagnostics` | `POST /v1/plan-diagnostics` | Ordered read-only collectors and premature actions to avoid for a known symptom. |
| `check_config`     | `POST /v1/check-config`     | Check a broker, topic, producer, consumer or Kafka Connect configuration against the pinned catalogues and ontology config invariants. |
| `check_manifest`   | `POST /v1/check-manifest`   | Check a Kubernetes, Strimzi or Argo CD manifest offline against pinned schemas, catalogues and the ownership model. |
| `check_command`    | `POST /v1/check-command`    | Parse a kubectl, helm or Kafka admin command. The command is never executed. Server dry-run is rejected. |

`GET /v1/tools` returns the same tool names, descriptions, `inputSchema` and `outputSchema` as MCP `tools/list`. Every tool returns one JSON object (the "envelope") with the ontology verdict payload in `result`. `check_action` is for proposed mutations; do not route read-only collector calls to it. The full request and response contract is in [`docs/contract-v1.md`](docs/contract-v1.md).

## Verdicts

`result.verdict` is one of the ontology's four values. Clients decide on `result.verdict`, never on the HTTP status code. `unverified` is never a verdict; it is a `result.claim_status`.

| Verdict | Meaning | Execution allowed? |
|---|---|---|
| `pass` | The deterministic checks hold for the supplied evidence. | Yes |
| `repair` | A check could not be established on a proposal, or an ownership violation has a redirect (`deny_and_redirect_to_gitops`): fix and re-check. | No |
| `block` | Forbidden, credential-bearing, ownership-violating (`block_destructive`), failing a precondition, or a precondition that cannot be established while about to execute. | No; do not retry unchanged |
| `escalate` | A pinned config rule whose own verdict is `escalate` (minimum ISR equal to the replication factor, unclean leader election), with claim `cited`. `check_action` and `plan_diagnostics` never emit it (see [Known gaps](#known-gaps)). | No |

Every response has `grants_write_authority: false`: a verdict is advice for the harness gate, never authority to write.

## Fail closed

Anything the service cannot evaluate yields a verdict that does not permit execution; no path returns `pass` by default. The gate context is `gate_context` in the request (`"tool-execution"` by default, `"proposal"`); anything missing or invalid is `tool-execution`.

| Situation | `gate_context: "tool-execution"` | `gate_context: "proposal"` |
|---|---|---|
| Unknown `api_version`, ontology version or bundle digest mismatch (`failure_mode: unknown-schema-or-version`) | `block` | `repair` |
| Schema violation, unknown action, missing or stale ownership/precondition evidence, approval required (a missing precondition) | `block` | `repair` |
| Evaluation deadline exceeded (`timeout`), internal error (`malformed-reply`) | `block` | `repair`, `quarantined: true` |
| Credential-like material in the request, forbidden operation, unknown tool, undecodable or oversized payload | `block` | `block` |

HTTP answers a `failure_mode` of `timeout` with status 504 and `malformed-reply` with 500; a client must also treat a missing or unparsable reply as a failure. Precedence, rules and every outcome are in [`docs/contract-v1.md`](docs/contract-v1.md).

## Security boundary

- The secret scan is a heuristic, not a guarantee; never place secret values in requests, and redact before calling (see Known gaps).
- Zero mutation, zero secrets: the service holds no credentials, opens no outbound connections, spawns no subprocesses, writes no files and runs no cluster command. It evaluates only the JSON it is given against the pinned ontology. After the unknown-tool and decoding-limit checks (size, nesting, and, over HTTP, finite numbers), which come first, requests containing credential-like material or a shell fragment (chaining, substitution, redirection, a line break) in an object key or in a value that identifies what would be acted on (top-level values, `action`, `target`, evidence fact ids and references, parent references; not evidence observation text) are blocked on every gate before the schema, the ontology and the evidence are evaluated, and no request text is ever echoed in a response or a log line (over stdio, the JSON-RPC `id` of a request is echoed in its reply, as the protocol requires).
- Trust model: the service validates the consistency and freshness of the evidence it is given; it cannot authenticate that evidence. The harness collects it from read-only collectors. A `pass` means "the deterministic checks hold for the supplied evidence", nothing more.
- Loopback only: HTTP binds to a loopback address (`127.0.0.1`, `::1`, or `localhost`, which is bound as `127.0.0.1`). Any other `--host` exits with code 2. There is no override. Requests whose `Host` header is not a loopback name (or the bound address) on the bound port are refused with 421. The whole request must arrive within 10 seconds or the connection is closed without a reply; a local process can still exhaust the service, so a client must treat no reply as a failure (fail closed). A rejection that happens before the body is decoded is built for `tool-execution` because the gate is unknowable; a harness on a proposal gate that passes such a reply to `resolve_reply` will see the ontology fail closed.
- Transport differences the shared suite cannot express: over HTTP duplicate JSON keys and invalid UTF-8 are 400; over MCP the SDK keeps the last duplicate and replaces invalid bytes, and then evaluates the request; `NaN`, `Infinity` and `-Infinity` are 400 over HTTP, while over MCP the SDK turns them into `null` before the verifier sees them and the request is evaluated with `null` (usually `malformed-payload`, but a free-form evidence field accepts it). Integers of more than 4300 digits or nesting of a few hundred levels make the MCP SDK answer only with a log notification and never reply to that request id: MCP clients must apply their own timeout and treat no reply as a failure.
- Logs: one compact JSON object per line on stderr with a closed set of keys (verdict, codes, sizes, timings; never request content). stdout carries only MCP frames in stdio mode.

## Ontology pin

The service verifies against `kafka-sre-ontology`, pinned to a full commit SHA in the direct reference in `pyproject.toml` and recorded in [`src/ksre_verifier/ontology_pin.json`](src/ksre_verifier/ontology_pin.json) together with the ontology's published bundle digest. The pin is the merged, not yet released 0.3.0 commit (`pin_status: "unreleased-commit"`; the ontology has published no release or tag yet), and at startup the service verifies the installed files with the ontology's own bundle check (`ksre.bundle.published_digest()` equals the pinned digest and `ksre.bundle.check()` reports no differences). The pin moves to a 0.3.x release (with its release tag and published digest) when one is published; from then on `scripts/check_ontology_pin.py`, which runs in CI (pull requests, pushes, daily), fails until it does. It only warns when GitHub is unreachable. A 0.2.x pin is no longer valid. GitHub disables scheduled workflows after 60 days without repository activity, so the daily pin check is a convenience, not a guarantee; it also runs on every pull request and push.

## Shared fixture suite

[`fixtures/v1/cases.json`](fixtures/v1/cases.json) holds 197 executable cases with stable ids (`KSV1-CA-*`, `KSV1-FC-*`, `KSV1-SEC-*`, `KSV1-PD-*`, `KSV1-CC-*`, `KSV1-MF-*`, `KSV1-CM-*`), request arguments and expected results (verdict, ordered violation codes and rules, claim status, quarantine, failure mode, redirect target). Evidence timestamps use a `@now-60s` style token expanded at send time. The same file ships in the wheel as `ksre_verifier/fixtures/v1/cases.json`; harness hooks and other repositories can run it against either transport. Format and rules: [`fixtures/README.md`](fixtures/README.md).

## Development

```sh
uv sync --locked && uv run pytest -ra
```

The suite is offline and starts the real stdio and HTTP servers as subprocesses; every fixture case is run through both transports and the envelopes must be identical. A skipped or xfailed test fails the run.

## Known gaps

Full list, with the open questions for the ontology owner, in [`docs/contract-v1.md`](docs/contract-v1.md) section 10. In short:

- The secret scan is a heuristic, not a guarantee: a secret under an unrecognised key (an arbitrary key name), in an unrecognised shape (a short bearer value) or under a look-alike Unicode key is not detected. Callers must never place secret values in requests, and harnesses must redact before calling.
- The shell-fragment check does not scan the string values of evidence observation text (telemetry, `ownership_observation` other than `parent_reference`, free text): that is observation, not a command argument, and harnesses must never build a command from it.
- `check_action` and `plan_diagnostics` never emit `escalate`: the 0.3.0 vocabulary has no violation category for "checks hold, human approval required" and a non-pass verdict must name a known code, so the approval-required path fails closed as a missing precondition; harnesses read `details.requires_human_approval`. `check_config` does emit `escalate` when a pinned config rule's own verdict is `escalate` and the claim is `cited`.
- A precondition that was observed to fail is reported with the category `missing-precondition` and claim status `unverified`, because the 0.3.0 vocabulary has no category for an evaluated, failed precondition and its payload check requires `unverified` for that category.
- The verifier mints the ontology ownership clearance itself, after a consistent, fresh resolution with no violated invariant.
- Evidence is caller supplied and not authenticated: the ontology facts at the pinned commit carry no binding between a broker pod and its Kafka cluster, so the verifier cannot detect ISR evidence taken from another Kafka cluster in the same namespace when the caller also names that cluster in the target.
- Ownership results for `block_destructive` (R1, R2) carry no `redirect_target` in the verdict (ontology rule R10); `details.ownership.owner` names the owning custom resource.
- Operator-managed StatefulSets and StrimziPodSets are not registered in the ontology ownership model and fail closed as `unregistered-resource`.
- The pinned ontology commit ships drift-check templates and reference probes for this service; wiring the verifier into the ontology drift check is future work and not part of this change.
- The deadline abandons a worker thread rather than killing it; over stdio, `tools/call` with non-object `arguments` is answered by the MCP SDK with a JSON-RPC error rather than an envelope.

## Out of scope

Health and metrics endpoints; harness hooks; any write or cluster access. `kubectl --dry-run=server` is not implemented.

## License

Apache License 2.0. See [`LICENSE`](LICENSE).
