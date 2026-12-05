# kafka-sre-verifier-mcp

Stateless **Model Context Protocol (MCP) + loopback HTTP** verification and knowledge service for Kafka / Strimzi / Kubernetes / GitOps SRE AI agents.

## Why this repository exists

Fine-tuned open-weight LLMs improve SRE reasoning, but weights alone cannot guarantee version-exact configuration truth or prevent harmful operational advice. Trust must be enforced deterministically by the harness.

`kafka-sre-verifier-mcp` is the shared, transport-neutral verification boundary between:

- [`aywengo/kafka-sre-ontology`](https://github.com/aywengo/kafka-sre-ontology) — safety definitions, operational ownership, preconditions, and causal diagnostic models
- [`aywengo/kafka-sre-llm`](https://github.com/aywengo/kafka-sre-llm) — fine-tuned models, compiled version-pinned config catalogues, and conditional fact-frame bundles
- [`aywengo/kafka-sre-harness-local`](https://github.com/aywengo/kafka-sre-harness-local) — local on-call harness (Pi, Claude Code, Node.js CLI, write gate)
- Future cloud / multi-user harnesses — consuming the exact same stateless service over HTTP/MCP inside Kubernetes

## Core principles

1. **Deterministic checks block; probabilistic models propose (and optionally flag).**
2. **Read-only and stateless by design:** validates configs, manifests, commands, and action plans against pinned catalogues, JSON/OpenAPI schemas, and ontology invariants—never mutates clusters or reads Kubernetes Secrets.
3. **Dual exposure (agent tool + mandatory harness gate):** exposed over stdio MCP so the agent can self-check and repair, and over loopback HTTP so harness hooks enforce the exact same checks even if the model skips tool calls.
4. **Local-first, cloud-ready:** runs on a single machine with an offline versioned knowledge bundle plus an optional local/private overlay for organization runbooks; deploys unmodified as a container in Kubernetes later.

## Status

Roadmap planning phase. See the [open issues](https://github.com/aywengo/kafka-sre-verifier-mcp/issues) for the phased implementation plan.

## License

Apache License 2.0. See [`LICENSE`](LICENSE).
