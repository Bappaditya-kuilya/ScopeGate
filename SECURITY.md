# Security Policy

**Status (preview):** ScopeGate is a preview / partial implementation. Do **not** treat this repository as production-hardened or security-audited.

## Reporting a vulnerability

- **Preferred private channel:** use GitHub private vulnerability reporting for this repository: <https://github.com/Bappaditya-kuilya/ScopeGate/security/advisories/new>. This opens a private draft security advisory visible only to you and the maintainers.
- **Alternative contact:** email the maintainer at <bappadityakuilya@gmail.com> if GitHub private reporting is unavailable.
- **Do not** open a public issue, pull request, or discussion with exploit details, proof-of-concept code, or sensitive reproduction data. Public reports should only say that a vulnerability exists and point to `SECURITY.md`.
- Include: affected component and commit/version, impact, reproduction steps, any suggested mitigation, and whether you plan to publish research. Avoid sharing secrets or personal data.

### What to expect

- We aim to acknowledge a private report within 3 business days and complete initial triage within 7 business days.
- Triage and fix timing depend on severity and maintainer availability; there is no bug bounty or guaranteed disclosure date.
- We will coordinate disclosure with the reporter and publish a GitHub security advisory when a fix is available. Credit is given on request.

## Supported versions

ScopeGate is pre-release preview software. No released version is currently security-supported, and there are no backport or long-term-support guarantees. Security fixes target the latest `main`. The current preview tag is `v0.2.0`; use it or a later preview instead of `v0.1.0`.

## Current security posture (important)

- **Not production-ready / no sign-off:** SHA-256 hash-chaining is the gateway default (unkeyed/unsigned, tamper-evident only); there is no production hardening sign-off, live enforce-mode proof, S1/S2 production validation, hosted demo, or signed release supply chain yet.
- **Implemented in this preview:**
  - `/v1/*` and `/metrics` require an admin bearer token (`SCOPEGATE_ADMIN_TOKEN` or labeled `[[gateway.admin_credentials]]`; only SHA-256 digests are configured), admin listeners default to loopback, and the gateway refuses a non-loopback bind without a token. Approval resolution trusts only the authenticated admin credential label.
  - MCP derives the policy principal only from a verified signed Biscuit token (encoded tokens only; unsigned JSON token objects are rejected) or falls back to `anonymous`; token scopes use `action[:resource-glob]`, issued/attenuated tokens carry distinct revocation ids, and `max_calls` is enforced at dispatch.
  - Store policy bodies are parsed as typed JSON with deny precedence; empty rule sets deny-all; taint and egress controls fail closed.
  - Approvals bind to `args_hash`, reject unbound calls, enforce a resolver distinct from the requester, and reject re-resolution of terminal approvals.
  - Offline token revocations persist idempotently and are audited; the pre-publication security fixes are covered by regression tests.
- A private repository advisory (GHSA-v63c-9v84-g5jp) covers the `v0.1.0` authentication/authorization issues fixed in `v0.2.0`.
- **Known gaps / blockers:**
  - Cedar is an optional adapter, not yet the single decision source with a starter policy pack; live `tools/list` proof and full `rmcp` front↔pool↔upstream execution remain incomplete.
  - Transport-edge secret injection/output scrubbing and keyed audit chains need end-to-end proof across every path; durable append-before-return audit guarantees are not complete.
  - Postgres audit-tail serialization is not validated end-to-end; HA/multi-node, TLS termination, fuzzing duration, load numbers, and signed release artifacts/SBOM/provenance are not complete.
  - The `v0.1.0` tag predates the current security fixes; use `main` for preview evaluation only.

For factual limits, see [`README.md`](README.md) and [`docs/QUICKSTART.md`](docs/QUICKSTART.md).
