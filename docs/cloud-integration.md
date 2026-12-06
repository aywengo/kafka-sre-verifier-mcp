# Multi-tenant and access-control hook points

This is a contract document, not an implementation. It says where a multi-tenant or role-based deployment attaches to `kafka-sre-verifier-mcp`, and what stays outside the service.

The service has **no authentication, no user store, no tenant runtime and makes no authorization decision**, and this contract adds none. The service never echoes or logs a credential or a header (contract P4). A verdict is not an authorization: every response has `grants_write_authority: false` (P3).

The reference container and Kubernetes manifests are in [`cloud-deployment.md`](cloud-deployment.md). The audit record is in [`audit-v1.md`](audit-v1.md). The wire contract is [`contract-v1.md`](contract-v1.md). Names here are placeholders: `verifier` is the service and `gateway` is the component in front of it.

Each section below says what stays outside the service, what the service offers at the boundary, and what the outside component must do.

## 1. API gateway authentication

**Outside the service.** TLS termination, caller authentication, caller authorization, rate limiting and quotas. The gateway is the only ingress peer allowed by the reference network policy.

**At the boundary.** The service is plain HTTP. It ignores `Authorization` and every other header except `Host`, `Content-Type` and `Content-Length`. It accepts a request whose `Host` is one of the names it was started with (`--allowed-host`, the bound address, and the loopback names) and refuses any other with 421. The gateway therefore needs no header the service reads, and a credential sent to the service by mistake is not echoed, not logged and not used.

**The outside component must:**

- authenticate and authorize the caller before it forwards anything;
- forward with `Host` set to an allowed host (for the reference manifests, `verifier`, with or without the port `8765`);
- strip credentials it does not need to pass on;
- not treat a verdict as an authorization. A `pass` means the deterministic checks hold for the evidence supplied (P8). It does not mean the caller may act.

## 2. Per-environment trust profiles

**Outside the service.** Which environments exist and what each is trusted to do. Trust profiles live in the harness or gateway configuration, never in this service.

**At the boundary.** The service has no environment name. The audit record carries `environment: null`, and the service never invents one. The caller picks the gate context (`tool-execution` or `proposal`) on every call, and the service answers for that context.

**The outside component must:** apply its own trust profile to the verdict it receives. An operator who needs hard isolation between environments runs one deployment of the service per environment. The service holds no state and needs no storage, so that costs one more Deployment, Service and network policy from `cloud-deployment.md`.

## 3. GitOps pull-request webhook validation

**Outside the service.** The webhook receiver. It validates the provider signature and the repository allow-list, and it holds the webhook secret.

**At the boundary.** The checking tools: `check_manifest`, `check_config` and `check_command`. The receiver calls them on the `proposal` gate with the changed content.

**The outside component must:**

- validate the signature and the repository allow-list before it extracts any content;
- send only the changed content to the service, and never forward the webhook secret or the provider's headers (the service does not read them, and a secret in a request body is a `block` by the secret scan, which is a heuristic and not a guarantee);
- report the verdict back to the pull request itself.

The service does not know about repositories, branches or pull requests.

## 4. Shared organization knowledge sync

**Outside the service.** Producing, verifying and publishing the knowledge bundle and the overlay, and populating the read-only volumes.

**At the boundary.** The existing read-only load: `--bundle-dir` and `--overlay-dir` (contract section 12). The service reads each directory once, at startup, through one descriptor-relative read rule that never follows a link (12.1), and never writes. The loaded knowledge base is immutable afterwards (P9).

**The outside component must:**

- publish a verified bundle and the overlay to a volume that is mounted read-only;
- roll out a new bundle by restarting pods. A running pod does not reload.

To check a rollout, `/readyz` reports the loaded knowledge base as `ok` or `not-configured`, and the loaded identity is in `details.kb` of a tool answer (contract section 12.4). Compare that identity with the one that was published. `/readyz` does not re-read the directories.

## 5. Runtime containment

**Outside the service.** Enforcing the container settings and the network policy.

**At the boundary.** The image runs as numeric user `10001` with no write access to its root and needs no capability, no network egress and no service account token. These are properties of the service (P1, P9), proven by `scripts/container_proof.sh`.

**The outside component must:** apply the `SecurityContext` and the deny-egress `NetworkPolicy` of [`cloud-deployment.md`](cloud-deployment.md), sections 3, 5 and 6, or an equivalent. The service cannot enforce its own containment.

## 6. Audit correlation

**Outside the service.** Log collection, retention, and any tenant, user or environment attribute.

**At the boundary.** With `--audit-log`, every verification call leaves one record on stderr (`audit-v1.md`). A record holds closed words and a hash, never the request. A record is recognised by its `schema_version` key. The service log lines on the same stream carry `event` instead.

**The outside component must:**

- add tenant and environment attributes in its own pipeline, for example from the container or pod it read the line from. The service never adds them;
- join a gateway record to a verifier record on `request_hash`. The hash is computed from the tool name and the decoded arguments, so a gateway that reproduces the exact rule of `audit-v1.md` gets the same value for the same call without carrying the request. Bodies that hold a non-integer number or an integral-float number (`1.0`, `1e1`) are where implementations differ, because the rule renders numbers as Python's `json` does; a gateway that cannot reproduce that should correlate by its own request id, recorded next to the verifier's `request_hash` in its pipeline;
- not expect a record for a call the service did not evaluate. A rejected request (for example a bad `Host`) and the operational `GET` routes write no audit record.

## What a multi-tenant deployment must not assume

- The service does not authenticate. Anyone who can reach its port can call it.
- The service does not rate-limit. A caller that can reach it can exhaust it (contract section 8).
- The service does not separate tenants. Every caller sees the same ontology, the same knowledge base and the same behaviour, and the audit stream does not name a tenant.
- A `pass` is not permission. It says that the deterministic checks hold for the evidence supplied, and the evidence is not authenticated (P8).
- A secret scan is a heuristic. Callers must not place secret values in requests (contract section 4.1).
- The network policy in `cloud-deployment.md` is only as strong as the network plugin that enforces it.
