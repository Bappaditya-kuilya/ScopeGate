# Security Policy

**Status (preview):** ScopeGate is a preview / partial implementation. Do **not** treat this repository as production-hardened or security-audited.

## Reporting a vulnerability (factual posture)

- **Do not** open a public issue with exploit details or sensitive reproduction data.
- **Private reporting channel:** not yet finalized/TBD. If you have access to a private maintainer contact or repository-private channel, report there with: affected component/commit, impact, reproduction steps, and any suggested mitigation. Avoid sharing secrets or personal data.
- **Acknowledgement/SLA/disclosure timeline:** not established yet (pre-release). We will coordinate in good faith when a report is received through an available private channel.
- **Supported releases/patch policy:** none yet (pre-release; no supported release line).

## Current security posture (important)

- **Not production-ready / no sign-off:** SHA-256 hash-chaining is the gateway default (unkeyed/unsigned, tamper-evident only), no live enforce-mode proof, no S1/S2 runtime validation, no hosted demo, no release hardening sign-off.
- **Implemented in this preview:** `/v1/*` admin routes require `Authorization: Bearer <SCOPEGATE_ADMIN_TOKEN>` (only its SHA-256 digest is stored) and the gateway refuses to bind a non-loopback address without a token; MCP derives the policy principal only from a verified signed Biscuit token (encoded tokens only; unsigned JSON token objects are rejected) or falls back to `anonymous`; store policy bodies are parsed as typed JSON with deny precedence; approvals require an `args_hash` binding, resolution requires a resolver distinct from the requester, and MCP rejects unbound approvals; empty policy rules deny-all; Compose binds the gateway to host loopback and defaults audit hashing to SHA-256.
- **Known gaps/blockers:** Cedar policy engine/YAML compile-load is not wired into gateway evaluation; full `rmcp` front↔pool↔upstream runtime; gateway live-path credential injection/scrubbing integration and production secret broker/adapters; durable append-before-return audit proof and persisted verification across all paths; restart-safe approvals/state and durable requester identity for four-eyes checks across restarts; full attenuation enforcement and enforced rate-limit/budget/taint propagation/egress controls; Postgres audit-tail serialization; production observability schemas.

For factual limits, see [`README.md`](README.md) and [`SECURITY.md`](SECURITY.md).
