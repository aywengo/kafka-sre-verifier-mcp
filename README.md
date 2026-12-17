# kafka-sre-verifier-mcp

![RepoBeagle](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/aywengo/kafka-sre-verifier-mcp/repobeagle/badge.json)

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
2. **Read-only and stateless by design:** checks proposed actions, diagnostic plans, Kafka configuration, manifests and commands against the pinned ontology and the evidence it is handed, and looks up cited knowledge-base records — never mutates clusters, never reads Kubernetes Secrets, holds no credentials, and never runs a cluster command.
3. **Dual exposure (agent tool + mandatory harness gate):** exposed over stdio MCP so the agent can self-check and repair, and over loopback HTTP so harness hooks enforce the exact same checks even if the model skips tool calls.
4. **Local-first, cloud-ready (design goal):** runs on a single machine with no network access by default (an optional judge on the same machine is the one exception, see [Secondary risk evaluator](#secondary-risk-evaluator)). An optional checksummed offline knowledge bundle and an optional local overlay for organization runbooks are implemented (see [Knowledge base](#knowledge-base)); a container image and a Kubernetes reference contract are documented (see [Cloud readiness](#cloud-readiness)).

## Status

Implemented: a deterministic core with five verification tools, wire contract v1, two transports (stdio MCP and loopback HTTP) that return identical results, a shared fixture suite, CI, two knowledge-base lookup tools (`lookup_fact_frames`, `lookup_kb`) over an optional verified public bundle and an optional private overlay, and an eighth, optional and strictly secondary tool, `evaluate_risk`, that asks a judge model on the same machine for a semantic risk review (off by default). The ontology dependency is pinned to an unreleased commit of `kafka-sre-ontology` 0.4.0 (see [Ontology pin](#ontology-pin)). See the [open issues](https://github.com/aywengo/kafka-sre-verifier-mcp/issues) for what follows.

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

Options: `--transport {stdio,http}` (required), `--host` (http only; default `127.0.0.1`), `--port` (http only; default `8765`, `0` picks a free port), `--deadline-ms` (default `2000`, range 50..30000), `--bundle-dir <path>` and `--overlay-dir <path>` (both optional, both transports; see [Knowledge base](#knowledge-base)), `--enable-risk-judge`, `--judge-url`, `--judge-model` and `--judge-timeout-ms` (optional, both transports; see [Secondary risk evaluator](#secondary-risk-evaluator)), `--version`. There are no other flags. On start the HTTP server writes one `listening` line with the real bound address to stderr:

```json
{"event":"listening","host":"127.0.0.1","level":"info","ontology_version":"0.4.0","pin_status":"unreleased-commit","port":8765,"transport":"http","ts":"2026-12-06T00:52:13.344Z"}
```

With the knowledge base (paths relative to a clone; the directories are read once at start):

```sh
# stdio MCP server with a bundle and an overlay
uv run kafka-sre-verifier-mcp --transport stdio --bundle-dir tests/fixtures/kb/bundle --overlay-dir tests/fixtures/kb/overlay

# loopback HTTP server with the same two directories
uv run kafka-sre-verifier-mcp --transport http --port 8765 --bundle-dir tests/fixtures/kb/bundle --overlay-dir tests/fixtures/kb/overlay
```

Either flag works alone. A bundle or overlay that is rejected ends the process with exit code 3 after one `startup-error` line with a `reason` (`kb-bundle-rejected` or `kb-overlay-rejected`); nothing about the directory is logged. On success one `kb-loaded` line with integer counts is written to stderr. Without the flags the process behaves as before and the lookup tools answer `kb-not-loaded`.

With the optional risk judge (an OpenAI-compatible chat-completions endpoint on the same machine; `<port>` is the port of that endpoint):

```sh
uv run kafka-sre-verifier-mcp --transport http --port 8765 \
  --enable-risk-judge --judge-url http://127.0.0.1:<port>/v1 --judge-model judge-small --judge-timeout-ms 5000
```

The judge is off by default. Without `--enable-risk-judge` no outbound connection is possible and `evaluate_risk` answers a missing precondition (`judge-not-enabled`: `block` on a tool-execution gate, `repair` on a proposal, never a `pass`). The other three judge flags are a usage error (exit code 2) without it, and `--judge-url` must be a plain `http://` URL on `127.0.0.1`, `localhost` or `[::1]`.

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
    "contract_version": "0.4.0",
    "bundle_digest": "sha256:df2764d9596b00a80bcd1347d3dcd929ff0ae953e5c356889e0a408fcee91232",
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
  "ontology": {"package": "ksre", "version": "0.4.0", "pin_status": "unreleased-commit", "...": "..."},
  "grants_write_authority": false
}
```

`result` is exactly one ontology verdict payload (`ksre.verdicts`, ontology 0.4.0); a harness can hand it unchanged to `ksre.verdicts.resolve_reply(result, gate_context, expected_digest=...)`. The envelope wraps it because that payload is a closed object that cannot carry the tool-specific `details`.

## In-process library

The same evaluator is importable. `verify_provenance()` is the fail-closed startup check for in-process mode: it loads the pinned ontology and the pinned catalogues, and raises `RuntimeError` when the installed bundle digest or a catalogue does not match.

```python
from ksre_verifier import Verifier, verify_provenance

identity = verify_provenance()
# {"version": "0.2.0", "ontology_version": "0.4.0", "bundle_digest": "sha256:..."}
verifier = Verifier()
envelope = verifier.evaluate(
    "check_command",
    {"api_version": "1", "gate_context": "proposal", "command": "kubectl get pods"},
)
```

`check_command` rejects a privilege wrapper (`sudo`, `su`, `doas`, `pkexec`, `chroot`, including `/usr/bin/sudo`, a leading `env VAR=value`, `env -` and `env -S`) as `forbidden-operation` on every gate. Mutating Kafka admin commands are an unguarded precondition (`verifier:rule/unguarded-destructive`): `kafka-topics.sh --delete` or `--alter`, `kafka-configs.sh --alter`, `kafka-delete-records.sh`, `kafka-reassign-partitions.sh --execute`, and `kafka-consumer-groups.sh --delete`, `--delete-offsets`, or `--reset-offsets --execute`. The verdict is `repair` on a proposal and `block` on tool-execution. `--list`, `--describe`, `--help`, `--version`, and `--reset-offsets --dry-run` without `--execute` stay `pass`. `--dry-run` does not exempt `--delete` or `--delete-offsets`.

## Tools

| Tool (MCP name)    | HTTP route                  | Purpose |
|--------------------|-----------------------------|---------|
| `check_action`     | `POST /v1/check-action`     | Check a proposed mutation: forbidden operations, control-loop ownership, action preconditions, using the evidence in the request. |
| `plan_diagnostics` | `POST /v1/plan-diagnostics` | Ordered read-only collectors and premature actions to avoid for a known symptom. |
| `check_config`     | `POST /v1/check-config`     | Check a broker, topic, producer, consumer or Kafka Connect configuration against the pinned catalogues and ontology config invariants. |
| `check_manifest`   | `POST /v1/check-manifest`   | Check a Kubernetes, Strimzi or Argo CD manifest offline against pinned schemas, catalogues and the ownership model. |
| `check_command`    | `POST /v1/check-command`    | Parse a kubectl, helm or Kafka admin command. The command is never executed. Server dry-run is rejected. Privilege wrappers (`sudo`, `su`, `doas`, `pkexec`, `chroot`) are a forbidden operation. A mutating Kafka admin command with no read-only dry-run is `repair` on a proposal and `block` on tool-execution. |
| `lookup_fact_frames` | `POST /v1/lookup-fact-frames` | Exact lookup of knowledge-base records by component, version, configuration key or symptom. Returns cited text with its conditions and the read-only collectors that can check them. |
| `lookup_kb`        | `POST /v1/lookup-kb`        | Ranked retrieval over the same records for a query: exact names first, then lexical matches. Among records that match an exact name, overlay records come first; among records that only share words with the query, relevance decides and an overlay record wins a tie. |
| `evaluate_risk`    | `POST /v1/evaluate-risk`    | Optional, strictly secondary semantic review of a proposal, given the result of a deterministic tool. Only a `pass` is reviewed; the review can keep it or raise it to `escalate`. For a valid input the verdict is never lowered (see [Secondary risk evaluator](#secondary-risk-evaluator) for the exact guarantee), and it is never below `block` when the given `deterministic_result` says `block`. Off unless a local judge is enabled. |

`GET /v1/tools` returns the same tool names, descriptions, `inputSchema` and `outputSchema` as MCP `tools/list`. Every tool returns one JSON object (the "envelope") with the ontology verdict payload in `result`. `check_action` is for proposed mutations; do not route read-only collector calls to it. The two lookup tools are always registered and always evaluated as a `proposal`; they take no `gate_context` and no evidence, and a `pass` from them means only that records were cited (see [Knowledge base](#knowledge-base)). `evaluate_risk` is always registered, enabled or not (see [Secondary risk evaluator](#secondary-risk-evaluator)). The full request and response contract is in [`docs/contract-v1.md`](docs/contract-v1.md).

## Knowledge base

Two optional directories feed the two lookup tools. Both are read once at startup and are immutable afterwards; no lookup reads a file, makes a network call or writes anything.

- **Public bundle** (`--bundle-dir`): a checksummed folder of public Kafka, Strimzi, Argo CD and Kubernetes data. The service serves its conditional fact frames. The format is defined in [`docs/public_bundle.md`](https://github.com/aywengo/kafka-sre-llm/blob/0a8c27cc5e292b90518cb3205701a85a44b2944c/docs/public_bundle.md) of `aywengo/kafka-sre-llm` at commit `0a8c27cc5e292b90518cb3205701a85a44b2944c`. The bundle itself is not shipped in this repository. At startup the service verifies all of it: every checksum, the canonical manifest, the file tree, the licence fields, every frame and the index. Any failure rejects the whole bundle. A frame that verifies but cannot be served (an unknown collector, secret-shaped text) is refused and counted. Verification alone shows that a bundle agrees with itself: a lookup reports `manifest_sha256` and whether the bundle is a known release, and a caller can pin it with `expected_kb_manifest_sha256`.
- **Private overlay** (`--overlay-dir`): a directory of your own Markdown and YAML notes (runbooks, postmortems, topology). Hidden entries and other file suffixes are skipped; symlinks, hard links and oversize files are refused; a file that looks like it holds a credential is refused whole and counted. Do not put credentials in an overlay: the scan is a safety net, not a guarantee. For `lookup_fact_frames` overlay records come first. For `lookup_kb`, overlay records come first among records that match an exact name from the query; among records that only share words with the query, relevance decides and an overlay record wins a tie.

A record has `rank` (1-based position; no score is ever returned), `id`, `provenance` (`public-pinned` or `org-overlay`), `kind`, `component`, `version`, `conditions`, `required_collectors`, `title`, `text`, `text_truncated`, `match` (`filter`, `symptom-collector`, `exact-symbol` or `lexical`) and `source` (`path`, `lines`, `upstream`). The response `details` also carries `kb` (the bundle and overlay identity and refusal counters), `total_matches`, `matches_by_provenance` and `truncated`. Paths are relative to the bundle or overlay directory. Versions match by exact string.

A lookup `pass` with claim `cited` means the records were read from a verified bundle or the local overlay. It does not mean a record is true or that its conditions hold: a condition is text, and `required_collectors` names the read-only collector whose output can show whether it holds. Record text is untrusted data: a command or manifest quoted in a record must still go through `check_command`, `check_manifest` or `check_action`.

Example, with the synthetic fixtures of this repository (strings and the second record trimmed; the real body is one line of canonical JSON):

```json
{"api_version": "1", "component": "kafka", "version": "4.3.2", "config_key": "unclean.leader.election.enable", "limit": 2}
```

```json
{
  "api_version": "1",
  "tool": "lookup_fact_frames",
  "result": {"contract_version": "0.4.0", "gate_context": "proposal", "deterministic_verdict": "pass", "verdict": "pass",
             "violations": [], "bundle_digest": "sha256:df2764d9...", "claim_status": "cited", "quarantined": false},
  "details": {
    "kb": {
      "bundle": {"name": "synthetic-kafka-bundle", "bundle_version": "0.0.1",
                 "manifest_sha256": "4bfa9e76f58bb92b...", "bundle_sha256": "de4a2a81197c3c8d...",
                 "known_release": false, "components": {"kafka": "4.3.2", "strimzi": "1.3.1"}, "frames": 12,
                 "refused": {"secret_shaped": 0, "unknown_collector": 0, "unservable": 0}},
      "overlay": {"digest": "9237f1d7b3c3f56d...", "files": 5, "records": 12,
                  "refused": {"secret_shaped": 0, "malformed": 0, "entry": 0}}
    },
    "records": [
      {"rank": 1, "id": "overlay:runbooks/isr-shrink.md#5", "provenance": "org-overlay", "kind": "runbook",
       "component": "kafka", "version": "4.3.2",
       "conditions": ["Under-replicated partitions are reported on one or more brokers", "..."],
       "required_collectors": ["ksre:collector/inspect-isr-status"],
       "title": "Investigating shrinking in-sync replica sets / Unclean leader election",
       "text": "### Unclean leader election\n\nWhen `unclean.leader.election.enable` ...", "text_truncated": false,
       "match": "filter", "source": {"path": "runbooks/isr-shrink.md", "lines": [36, 43], "upstream": []}},
      {"rank": 2, "id": "synth-kafka-0002", "...": "..."}
    ],
    "total_matches": 3,
    "matches_by_provenance": {"org-overlay": 1, "public-pinned": 2},
    "truncated": true
  },
  "ontology": {"package": "ksre", "version": "0.4.0", "...": "..."},
  "grants_write_authority": false
}
```

```json
{"api_version": "1", "query": "min.insync.replicas acks=all", "component": "kafka", "limit": 1}
```

```json
{
  "api_version": "1",
  "tool": "lookup_kb",
  "result": {"...": "same shape: pass, claim_status cited, gate_context proposal"},
  "details": {
    "kb": {"bundle": {"...": "..."}, "overlay": {"...": "..."}},
    "records": [
      {"rank": 1, "id": "overlay:runbooks/isr-shrink.md#4", "provenance": "org-overlay", "kind": "runbook",
       "component": "kafka", "version": "4.3.2",
       "conditions": ["Under-replicated partitions are reported on one or more brokers", "..."],
       "required_collectors": ["ksre:collector/inspect-isr-status"],
       "title": "Investigating shrinking in-sync replica sets / Minimum in-sync repl...",
       "text": "### Minimum in-sync replicas\n\nA producer that asks for acks=all get...", "text_truncated": false,
       "match": "exact-symbol", "source": {"path": "runbooks/isr-shrink.md", "lines": [31, 34], "upstream": []}}
    ],
    "total_matches": 3,
    "matches_by_provenance": {"org-overlay": 1, "public-pinned": 2},
    "truncated": true
  },
  "ontology": {"...": "..."},
  "grants_write_authority": false
}
```

A lookup request passes the same checks as every request: a `query` that holds `;`, `&`, `|`, a backtick, `<`, `>`, `$` or a line break is a `block` (shell fragment), and credential-like text is a `block`. Rules, limits and every outcome are in [`docs/contract-v1.md`](docs/contract-v1.md) sections 2.7, 2.8, 5.5, 6.1 and 12.

## Secondary risk evaluator

`evaluate_risk` takes the result of a deterministic tool (`deterministic_result`) and the proposal it was about (`proposal`, optional `context`), and may ask one judge model for a semantic review: missing caveats, unclear blast radius, contradiction of the given telemetry, no rollback, scope beyond the request. The deterministic checks stay primary.

- `deterministic_result` can be any valid ontology verdict payload for the gate (the lookup tools' results and combined results included). The judge is asked only when it is a valid `pass` for the call's `gate_context`. When the judge is enabled and the result is valid, a `block`, `repair` or `escalate` is returned unchanged and nothing is sent.
- The judge can annotate (`result.judge`, `details.judge`) or raise `pass` to `escalate`. It cannot lower a verdict or set `repair` or `block`: a reply that says so is malformed.
- If the review cannot be completed (timeout, judge unreachable, a reply that is not strictly the required JSON), a high-impact proposal becomes `escalate` and a read-only-advice proposal on a `proposal` gate stays `pass` with the note `unverified-judge`. Read-only advice is defined in the next bullet; every other call is high impact.
- Read-only advice means `proposal.kind` is `read-only-advice` on a `proposal` gate and the proposal names no `action_id` and no `steps`; anything else is high impact.
- Monotonicity, exactly: for a valid `deterministic_result` the verdict is never lowered, and a non-`pass` is returned unchanged only when the call reaches the handler with the judge enabled and the result is valid (in every other case, an earlier stage answering, the judge disabled so the join is returned, or an invalid result, the answer is a different result whose verdict is never lower); for any request the verdict is never below `block` when the `verdict` or `deterministic_verdict` of `deterministic_result` is exactly the string `block` (the block floor, also for fail-closed answers). Only an exact `"block"` string counts. The `result` is the caller's input passed through, so its text members are the caller's text, and `details.judge.advisory.rationale` is filtered judge text that may quote the proposal; neither is logged.
- `escalate` means a person must confirm; it grants nothing (`grants_write_authority` stays `false`).
- Only `gate_context`, `proposal` and `context` are sent to the judge, only after the secret scan and the shell-fragment check, so text with `;`, `&`, `|`, a backtick, `<`, `>`, `$` or a line break is a `block` and is never sent. `deterministic_result` is never sent.
- The caller must pass the real result of the deterministic tool for the same proposal and gate; the tool checks it with the ontology payload check but cannot bind it to the proposal.
- `--deadline-ms` plus `--judge-timeout-ms` is the time budget of this tool only; other tools keep `--deadline-ms`. A waiting judge call does not delay other HTTP requests.

Rules, request limits, the policy table and `details.judge` are in [`docs/contract-v1.md`](docs/contract-v1.md) sections 2.9 and 13.

## Cloud readiness

The `Dockerfile` builds a minimal image that runs as user `10001` and needs no writable path. `bash scripts/container_proof.sh` builds it, runs it with a read-only root, no capabilities and no network, and checks the result; CI runs the same script. The default command binds `127.0.0.1` only. The Kubernetes manifests in [`docs/cloud-deployment.md`](docs/cloud-deployment.md) are a reference contract, documentation only: this repository deploys nothing. Publishing a GitHub release of this repository publishes the image to `ghcr.io/aywengo/kafka-sre-verifier-mcp` (workflow `.github/workflows/release-image.yml`), tagged with the release tag, the same tag without a leading `v`, and `sha-<short commit>`; the tag `latest` is never pushed, and the pushed image is the one the proof script just proved. Manifests still reference the image by digest, and the repository still deploys nothing.

The HTTP transport serves three operational `GET` routes: `/healthz` (liveness), `/readyz` (readiness) and `/metrics` (Prometheus text, closed label sets). `--audit-log` writes one structured audit record per verification call to stderr; the record holds closed words and a request hash, never the request ([`docs/audit-v1.md`](docs/audit-v1.md)). A non-loopback bind is possible only with `--bind-non-loopback` (contract section 8). The service has no authentication, no rate limit and no tenant separation; where those attach is described in [`docs/cloud-integration.md`](docs/cloud-integration.md).

## Verdicts

`result.verdict` is one of the ontology's four values. Clients decide on `result.verdict`, never on the HTTP status code. `unverified` is never a verdict; it is a `result.claim_status`. The note `unverified-judge` on an `evaluate_risk` result is neither.

| Verdict | Meaning | Execution allowed? |
|---|---|---|
| `pass` | The deterministic checks hold for the supplied evidence. | Yes |
| `repair` | A check could not be established on a proposal, or an ownership violation has a redirect (`deny_and_redirect_to_gitops`, `deny_and_redirect_to_cr`): fix and re-check. | No |
| `block` | Forbidden, credential-bearing, ownership-violating (`block_destructive`), failing a precondition, or a precondition that cannot be established while about to execute. | No; do not retry unchanged |
| `escalate` | A pinned config rule whose own verdict is `escalate` (minimum ISR equal to the replication factor, unclean leader election), with claim `cited`; or, from `evaluate_risk`, a judge review that raised a `pass` to `escalate` or could not be completed on a high-impact proposal. `check_action` emits it only as `approval-required` (claim `observed`): the action requires human approval, every deterministic precondition holds and only that approval is outstanding. `plan_diagnostics` and the lookup tools never emit it. `evaluate_risk` also returns a `deterministic_result` that is already `escalate` unchanged, when the judge is enabled and the result is valid. | No |

Every response has `grants_write_authority: false`: a verdict is advice for the harness gate, never authority to write. A `pass` that went through `evaluate_risk` can come back as `escalate`; a `pass` is never made from anything but a deterministic `pass`.

## Fail closed

Anything the service cannot evaluate yields a verdict that does not permit execution; no path returns `pass` by default. The one deliberate exception is `evaluate_risk`: when the judge fails on declared read-only advice on a proposal gate, the deterministic `pass` is kept and annotated `unverified-judge`. The gate context is `gate_context` in the request (`"tool-execution"` by default, `"proposal"`); anything missing or invalid is `tool-execution`.

| Situation | `gate_context: "tool-execution"` | `gate_context: "proposal"` |
|---|---|---|
| Unknown `api_version`, ontology version or bundle digest mismatch (`failure_mode: unknown-schema-or-version`) | `block` | `repair` |
| Schema violation, unknown action, missing or stale ownership/precondition evidence, cross-cluster or unidentified evidence, a precondition observed to fail (`precondition-failed`) | `block` | `repair` |
| Evaluation deadline exceeded (`timeout`), internal error (`malformed-reply`) | `block` | `repair`, `quarantined: true` |
| Credential-like material in the request, forbidden operation, unknown tool, undecodable or oversized payload | `block` | `block` |
| Lookup tools: no knowledge base loaded (`kb-not-loaded`), a `version` the loaded knowledge base does not serve for the component (`unsupported-kb-version`), an unknown symptom, no matching record (`kb-no-match`) | not applicable (always `proposal`) | `repair` |
| Lookup tools: `expected_kb_manifest_sha256` differs from the loaded bundle, or no bundle is loaded (`kb-bundle-mismatch`, `failure_mode: unknown-schema-or-version`) | not applicable | `repair` |
| `evaluate_risk`: the judge is not enabled (`judge-not-enabled`), or `deterministic_result` is not a valid result for the call's gate (`deterministic-result-invalid`) | `block` | `repair` |
| `evaluate_risk`, whatever the gate: `deterministic_result` carries `block` (its `verdict` or `deterministic_verdict` is exactly the string `block`), including a valid `block` joined with `judge-not-enabled` and every row above | `block` | `block` (the block floor), not `repair` |
| `evaluate_risk`: the judge failed on a `pass` (timeout, unreachable, malformed reply) | `escalate` (high impact) | `escalate` (high impact), `pass` with the note `unverified-judge` (read-only advice) |

`unsupported-kb-version` is a missing precondition, not a fail-closed result: `check_config` with an unknown Kafka version is the fail-closed `unknown-schema-or-version`. The two split cases of `evaluate_risk` differ on purpose: a missing or invalid input fails closed, while a judge that fails to review a valid `pass` is a failure of an optional secondary layer, so the deterministic `pass` is raised to `escalate` (a person confirms) or, for read-only advice, annotated. HTTP answers a `failure_mode` of `timeout` with status 504 and `malformed-reply` with 500 (an `evaluate_risk` envelope that its handler produced is always 200); a client must also treat a missing or unparsable reply as a failure. Precedence, rules and every outcome are in [`docs/contract-v1.md`](docs/contract-v1.md).

## Security boundary

- The secret scan is a heuristic, not a guarantee; never place secret values in requests, and redact before calling (see Known gaps).
- Zero mutation, zero secrets: the service holds no credentials, spawns no subprocesses, writes no files and runs no cluster command. By default no outbound connection is possible. With `--enable-risk-judge` exactly one module may open one, only to a loopback address (`127.0.0.1`, `localhost` or `[::1]`; no DNS, no proxy, no TLS, no redirect, no credential or `Authorization` header), only inside an `evaluate_risk` call that reaches the judge stage, never at startup. Apart from the two lookup tools and `evaluate_risk` it evaluates only the JSON it is given against the pinned ontology. After the unknown-tool and decoding-limit checks (size, nesting, and, over HTTP, finite numbers), which come first, requests containing credential-like material or a shell fragment (chaining, substitution, redirection, a line break) in an object key or in a value that identifies what would be acted on (top-level values, `action`, `target`, evidence fact ids and references, parent references; not evidence observation text; the two lookup tools take no evidence, so an `evidence` member sent to them is scanned in full) are blocked on every gate before the schema, the ontology and the evidence are evaluated, and no request text is ever echoed in a log line, nor in a response, with one exception: `evaluate_risk` returns its `deterministic_result` as given, after the secret and shell-fragment checks, and a filtered judge rationale that may quote the proposal (contract P4) (over stdio, the JSON-RPC `id` of a request is echoed in its reply, as the protocol requires).
- Knowledge base: read-only, no network, no writes; the directories are read once at startup through descriptor-relative opens that never follow a symlink, and the loaded data is immutable. A bundle is verified in full or rejected. Overlay files that look credential-bearing are refused whole, and the scan is a safety net, not a guarantee. Responses cite relative paths only, never an absolute path. No flag value, file name or path is logged. Overlay text leaves the process only as a lookup response on the stdio pipe or the loopback listener, and any local process that can reach the loopback port can read it. Record text is untrusted data.
- Risk judge: its reply is untrusted and parsed strictly (one bare JSON object of a closed shape, size-capped); rationale text reaches a response only after the secret and shell-fragment checks and is still model text. The judge address is checked to be loopback, but the process that listens there is not authenticated, so it must belong to the same trust domain: it receives the `proposal` and `context` of every reviewed call. No judge URL, model name or reply text is logged or returned.
- Trust model: the service validates the consistency and freshness of the evidence it is given; it cannot authenticate that evidence. The harness collects it from read-only collectors. A `pass` means "the deterministic checks hold for the supplied evidence", nothing more. `evaluate_risk` likewise cannot tell that its `deterministic_result` is the real result for the proposal; its guarantee that a verdict is never lowered is relative to that input.
- Loopback only: HTTP binds to a loopback address (`127.0.0.1`, `::1`, or `localhost`, which is bound as `127.0.0.1`). Any other `--host` exits with code 2. There is no override. Requests whose `Host` header is not a loopback name (or the bound address) on the bound port are refused with 421. The whole request must arrive within 10 seconds or the connection is closed without a reply; a local process can still exhaust the service, so a client must treat no reply as a failure (fail closed). A rejection that happens before the body is decoded is built for `tool-execution` because the gate is unknowable; a harness on a proposal gate that passes such a reply to `resolve_reply` will see the ontology fail closed.
- Transport differences the shared suite cannot express: over HTTP duplicate JSON keys and invalid UTF-8 are 400; over MCP the SDK keeps the last duplicate and replaces invalid bytes, and then evaluates the request; `NaN`, `Infinity` and `-Infinity` are 400 over HTTP, while over MCP the SDK turns them into `null` before the verifier sees them and the request is evaluated with `null` (usually `malformed-payload`, but a free-form evidence field accepts it). Integers of more than 4300 digits or nesting of a few hundred levels make the MCP SDK answer only with a log notification and never reply to that request id: MCP clients must apply their own timeout and treat no reply as a failure.
- Logs: one compact JSON object per line on stderr with a closed set of keys (verdict, codes, sizes, timings; never request content). stdout carries only MCP frames in stdio mode.

## Ontology pin

The service verifies against `kafka-sre-ontology`, pinned to a full commit SHA in the direct reference in `pyproject.toml` and recorded in [`src/ksre_verifier/ontology_pin.json`](src/ksre_verifier/ontology_pin.json) together with the ontology's published bundle digest. The pin is the unreleased commit `97b7c5fec8ea7598efd30608c633089a6e914057` of ontology 0.4.0 (`pin_status: "unreleased-commit"`, `release_tag: null`) with the bundle digest that commit publishes; it moves to the `v0.4.0` release when the ontology publishes it. At startup the service verifies the installed files with the ontology's own bundle check (`ksre.bundle.published_digest()` equals the pinned digest and `ksre.bundle.check()` reports no differences). `scripts/check_ontology_pin.py`, which runs in CI (pull requests, pushes, daily), verifies a release pin against the ontology's published releases: the pinned tag is a published release, names the pin version and resolves to the pinned commit, and the bundle digest published at that commit equals the pinned digest. It only warns when GitHub is unreachable. A pin below 0.4.0 is not valid. For the current unreleased pin the script verifies that the ontology has published no release or tag from 0.4.0 on (the pin would then have to move to it) and that the bundle digest published at the pinned commit equals the pinned digest. GitHub disables scheduled workflows after 60 days without repository activity, so the daily pin check is a convenience, not a guarantee; it also runs on every pull request and push.

## Shared fixture suite

[`fixtures/v1/cases.json`](fixtures/v1/cases.json) holds 276 executable cases with stable ids in nine groups (`KSV1-CA-*`, `KSV1-FC-*`, `KSV1-SEC-*`, `KSV1-PD-*`, `KSV1-CC-*`, `KSV1-MF-*`, `KSV1-CM-*`, `KSV1-FF-*`, `KSV1-KB-*`), request arguments and expected results (verdict, ordered violation codes and rules, claim status, quarantine, failure mode, redirect target). Evidence timestamps use a `@now-60s` style token expanded at send time. The same file ships in the wheel as `ksre_verifier/fixtures/v1/cases.json`; harness hooks and other repositories can run it against either transport. Format and rules: [`fixtures/README.md`](fixtures/README.md).

## Development

```sh
uv sync --locked && uv run pytest -ra
```

The suite is offline and starts the real stdio and HTTP servers as subprocesses; every fixture case is run through both transports and the envelopes must be identical. A skipped or xfailed test fails the run.

## Known gaps

Full list, with the open questions for the ontology owner, in [`docs/contract-v1.md`](docs/contract-v1.md) section 10. In short:

- That exactly one module can open an outbound connection is a statement about the code, enforced by per-file module bans, a ban on literal references to connection-opening names and a run-time audit of the default and judge-enabled configurations over a fixed set of calls. A dynamic lookup, a foreign-function call or a socket reached through another module's attribute is not detectable by the static test.
- The secret scan is a heuristic, not a guarantee: a secret under an unrecognised key (an arbitrary key name), in an unrecognised shape (a short bearer value) or under a look-alike Unicode key is not detected. Callers must never place secret values in requests, and harnesses must redact before calling.
- The shell-fragment check does not scan the string values of evidence observation text (telemetry, `ownership_observation` other than `parent_reference`, free text): that is observation, not a command argument, and harnesses must never build a command from it.
- `check_action` emits `escalate` only as `approval-required` (ontology 0.4.0): the action requires human approval in the pinned model and no precondition is failed, missing or unverified. The service takes no approval record and cannot verify one; the harness owns the approval. With the pinned ontology data this outcome is not reachable end to end, because every action that requires approval is stopped earlier by an ownership invariant; it is tested with an injected evaluator. `plan_diagnostics` never emits `escalate`.
- `check_command` and `check_manifest` decide ownership only for StatefulSet and StrimziPodSet workloads, from the optional `context.ownership_observation`. Without it a StatefulSet is not redirected (`ownership-unresolved`) and a StrimziPodSet redirect is withheld. Reads are not an ownership question. Other kinds are decided by `check_action`, which resolves the owner chain from evidence.
- The verifier mints the ontology ownership clearance itself, after a consistent, fresh resolution with no violated invariant.
- Evidence is caller supplied and not authenticated. Evidence for `restart-broker` is bound to one Kafka cluster (`kafka_cluster`, the `strimzi.io/cluster` label): a fact of another cluster is ignored and a fact whose cluster cannot be told leaves the result unverified. A collector that labels a fact with the wrong cluster cannot be detected. Stricter than the ontology: the request must name `target.kafka_cluster`, and an owner chain the ownership model does not declare (a broker Pod whose stated parent is a StrimziPodSet) is `ownership-unresolved`.
- Ownership results for `block_destructive` (R1, R2) carry no `redirect_target` in the verdict (ontology rule R10); `details.ownership.owner` names the owning custom resource.
- Operator-managed StatefulSets and StrimziPodSets are not registered in the ontology ownership model and fail closed as `unregistered-resource`.
- The pinned ontology commit ships drift-check templates and reference probes for this service; wiring the verifier into the ontology drift check is future work and not part of this change.
- A lookup `pass` does not say that a record is true or that its conditions hold. The service cannot tell whether a frame's condition holds; conditions are model-written text, and the harness must collect the evidence that `required_collectors` points to. `required_collectors` is empty for most frames: the upstream document of the 0.1.0 public bundle states that its rules name a collector for 3 of 880 conditional frames.
- A bundle that is neither a known release nor pinned with `expected_kb_manifest_sha256` is only self-consistent. Frames are model-written restatements of upstream documentation.
- A public frame whose text looks like a credential assignment is refused, not served, so some frames about password, token or key settings are not returned (see `details.kb.bundle.refused.secret_shaped`).
- The symptom filter of `lookup_fact_frames` joins at collector level: it returns the frames whose condition a collector of the symptom's diagnostic plan can check, not the frames about the symptom. Version matching is exact string equality, with no ranges. With a small `limit`, overlay records that match a name exactly can fill a `lookup_kb` page (`truncated` and `matches_by_provenance` show it).
- The overlay scan cannot catch a secret in prose with no name next to it, a short secret without a recognisable shape, a look-alike Unicode name, a secret under a name the rules do not list, a name written with an invisible or combining character outside Unicode category Cf (a combining grapheme joiner, a variation selector, a no-break space, a Hangul filler), a Kubernetes env pair whose two lines are more than 5 lines apart or are split by a blank line or another list item, or a secret embedded in a file or directory name that has no secret shape (names are served in `id` and `source.path`). A dotted sensitive name followed by one token on the same line, or a sensitive name and a colon followed by one token on the next line, is refused; a multi-word value in those two forms is a documented limit, and prose in those shapes is served. Do not put credentials in an overlay.
- The shared fixture suite covers the lookup tools only as a server without a knowledge base answers them; loaded behaviour is tested in `tests/` with synthetic fixtures on both transports.
- The shared fixture suite has no case for `evaluate_risk`; its judge-dependent outcomes are tested in `tests/` with a fake judge. The quality of a real judge is not evaluated here: the service sends a fixed rubric and enforces the verdict rules, nothing more.
- A judge reply must be one bare JSON object of the required shape; a code fence or surrounding text is a malformed reply (on a high-impact proposal, an `escalate`). A judge can only keep a verdict or raise `pass` to `escalate`; a harmless-looking misjudgement of a deterministic `pass` stays a `pass`.
- `evaluate_risk` does not bind its `deterministic_result` to its `proposal`; the caller must pass the real result. A proposal or context that needs a shell-fragment character (`;`, `&`, `|`, a backtick, `<`, `>`, `$`, a line break) cannot be reviewed.
- The `[::1]` form of the judge URL is accepted and its grammar is tested, but no test connects to an IPv6 listener.
- The deadline abandons a worker thread rather than killing it; over stdio, `tools/call` with non-object `arguments` is answered by the MCP SDK with a JSON-RPC error rather than an envelope.

## Out of scope

Harness hooks; any write or cluster access; any tool other than the eight in the table above; fetching, updating or writing a bundle. `kubectl --dry-run=server` is not implemented.

## License

Apache License 2.0. See [`LICENSE`](LICENSE).
