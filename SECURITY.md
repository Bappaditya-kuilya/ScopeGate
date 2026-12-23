# Security Policy

**Status (pre-beta preview):** ScopeGate is pre-beta preview software. Do **not** treat this repository as production-hardened, externally audited, or security-signed-off.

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

ScopeGate is pre-release preview software. No released version is currently security-supported, and there are no backport or long-term-support guarantees. Security fixes target the latest `main`.

The current preview tag is `v0.2.0`; `main` carries the `v0.5.0-beta.1` beta candidate, with the version bumped and the non-publishing release validation passed on `main`. The annotated `v0.5.0-beta.1` tag has not been cut yet. Use `v0.2.0` or a later `main` commit for local preview evaluation only; do not use `v0.1.0`, which predates the `v0.2.0` security fixes.

## Current security posture (important)

- **Not production-ready / no sign-off:** There is no production hardening sign-off, external security review, live enforce-mode independent validation, hosted demo, or published hardened release supply chain yet. `v0.2.0` is a preview tag; no hardened release artifacts are published yet. The post-`v0.2.0` release workflow is configured for four native binary targets, CycloneDX SBOMs, keyless Sigstore checksum signatures, GitHub artifact provenance attestations, and native-arch multi-arch GHCR image builds, but it has not yet been validated by a published beta tag; do not describe it or its outputs as production-ready.
- **Audit hashing:** The default audit algorithm is unkeyed SHA-256 hash-chaining (tamper-evident only, not a cryptographic authorship signature). Optional `audit_algorithm = "hmac-sha256"` with runtime `audit_key` (config/env, never persisted in the store) stores per-entry HMAC-SHA256 signatures; `/v1/audit/verify` verifies keyed chains and fails closed on tamper, unsigned entries, or wrong key. On covered MCP and mutating admin API paths, audit append failures fail closed before success is returned.
- **Implemented and covered by repository tests:**
  - `/v1/*` and `/metrics` require an admin bearer token (`SCOPEGATE_ADMIN_TOKEN` or labeled `[[gateway.admin_credentials]]`; only SHA-256 digests are configured). Admin listeners default to loopback, and the gateway refuses a non-loopback bind without a token. Approval resolution trusts only the authenticated admin credential label.
  - MCP derives the policy principal only from a verified signed Biscuit token (encoded tokens only; unsigned JSON token objects and untrusted headers/params are rejected) or falls back to `anonymous`. Tokens are issued/attenuated offline via `scopegatectl` using the client-held root private key; the gateway accepts only the configured root public key. Scopes use `action[:resource-glob]`; revocation ids are unique; `max_calls` is enforced at dispatch.
  - MCP grants come from one compiled Cedar policy set at startup: built-in starter pack (`initialize`, `ping`, `tools/list`, `tools/call gateway.health`) merged with `cedar_policy`/`cedar_policy_path` and validated `[[rule]]` entries; both Cedar sources set is rejected. Unknown/malformed policy fails closed. Store-backed policy bodies are typed JSON and can veto (forbid) but cannot grant. `tools/list` is filtered to Cedar-permitted tools for the verified principal.
  - Approvals bind to `args_hash`, reject unbound calls, require a resolver distinct from the requester, reject re-resolution of terminal approvals, and persist durable fields on SQLite WAL. A concurrency test proves exactly one terminal resolution wins.
  - Credential broker refs resolve at the transport edge and are injected into upstream requests; resolved values and canary markers are scrubbed/redacted from agent-visible output, with fail-closed behavior on scrub errors for covered paths.
  - Request guards: 30 s request timeout, 1 MiB default max body, optional concurrency limit (unlimited unless configured), and poison-safe request-path mutex handling covered by a regression test.
  - Config/policy/token/JSON-RPC parser fuzz smoke targets exist and are run by `scripts/fuzz_smoke.sh`.
- **Security advisory:** A private repository advisory (`GHSA-v63c-9v84-g5jp`) covers the `v0.1.0` authentication/authorization issues fixed in `v0.2.0`.
- **Known gaps / blockers:**
  - No security sign-off or independent audit. Native TLS is not built into the gateway binary (terminate at a reverse proxy; ADR-014).
  - Postgres support is optional/experimental and env-gated; advisory-lock tail tests are not a production validation. Multi-node/HA/S2, hosted demo, OAuth/SSO, and tenancy are not supported or signed off.
  - `[[rule]]` resource globs (`*`/`?`) compile as exact literal matches under Cedar 4.15; use exact resources or a Cedar policy.
  - Secret scrubbing is heuristic (resolved values plus known secret marker patterns), not a guarantee against encoded, transformed, or semantic exfiltration. Postgres/Redis paths are not part of the default local gate.
  - Audit append-before-return and keyed verification are proven on covered MCP/mutating admin API paths; they are not proven for every lifecycle, background, or future path.
  - Fuzzing evidence is a short smoke run, not a long fuzz campaign. The load baseline is a 30 s loopback smoke run with `target_met: false`, not production capacity or a hot-path proof.
  - Release workflow hardening (native four-target build matrix, CycloneDX SBOMs, keyless Sigstore checksum signing, GitHub artifact provenance attestations, native-arch multi-arch GHCR images) is implemented in the beta path, but its final `workflow_dispatch`/tag validation and the `v0.5.0-beta.1` release remain pending; no hardened beta artifacts are published yet. Compatibility CI builds and smoke-tests the CLI on Linux/macOS x86_64/aarch64; it is not a full cross-platform runtime/security validation.

For factual limits, see [`README.md`](README.md), [`docs/QUICKSTART.md`](docs/QUICKSTART.md), and [`docs/RELEASE.md`](docs/RELEASE.md).
