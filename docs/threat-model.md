# ScopeGate — Threat Model

> Aligned to [PRD.md §13/§14](./PRD.md) and current scaffold/implementation state. Updated: 2026-11-17.

## 1. Scope and assumptions

**Product (target):** ScopeGate, a least-privilege MCP gateway for AI agents.

**Security goals (target):**
- Enforce least privilege per task (attenuated, expiring capabilities).
- Prevent/contain common agent attacks (prompt-injection-driven misuse, scope escalation, exfiltration).
- Keep upstream secrets out of agent-visible context.
- Provide tamper-evident, queryable audit of tool calls and decisions.

**In scope (target):** MCP tool boundary (agent ↔ gateway ↔ upstream MCP tools), capability tokens, policy evaluation, approvals, credential brokering, audit integrity, dashboard/admin surfaces, and S1/S2 deployment modes.

**Current implementation status (factual):** controls are partially implemented; runtime/store wiring and hardening progress exists, but production-grade security guarantees are not established.
- `crates/core` implements preview-grade primitives with unit/property tests: token scope/expiry/budget/revocation checks plus a feature-gated Biscuit adapter (signed issue/verify/attenuate, key-ring rotation); rule-based permit/forbid/require-approval evaluation (deny-by-default, forbid overrides) plus a feature-gated Cedar adapter, YAML→Cedar compiler, and decision cache; hash-chained audit append/verify (FNV-1a default, SHA-256 opt-in with anchor); coarse session taint decisions.
- `crates/gateway` includes axum HTTP server/routes (`/healthz,/readyz,/metrics,/v1/tasks[/:id,/revoke,/attenuate],/v1/audit,/v1/audit/verify,/v1/audit/anchor,/v1/approvals,/v1/policies,/v1/stream,/mcp`) with store/broker/MCP runtime wiring. Stores: SQLite WAL (Docker default), single-node Postgres validated live, in-memory fallback — all fail-closed on init/connect/migrate errors. Cedar initializes at startup; `/mcp` verifies encoded Biscuit tokens (verify-only) and injects broker secrets on `tools/call`. `GET /v1/audit/verify` performs store-backed hash-chain verification and can fail closed. MCP dispatch is still minimal JSON-RPC, not a full `rmcp` front/pool/upstream runtime.
- `store` includes in-memory + SQLite (sqlx/WAL) + Postgres adapters, embedded migrations with tracking/idempotency (`_schema_migrations`), and audit append/query/verification helpers (live Postgres validation passes). `broker`/`mcp-front`/`mcp-pool` include approval workflow hooks (async store-backed persistence/reconciliation), credential env/file/HTTP(S)-vault resolution with injection/redaction now wired into MCP dispatch, parsing/validation/hook/transport seams, and a feature-gated real `rmcp` stdio client — but production adapters (auth/rotation) and native gateway TLS remain incomplete; the vault resolver uses rustls certificate verification for `https://`.
- **Not implemented/verified:** Biscuit issuance/key custody operations in the gateway (verify-only by design), external audit anchoring service, fully proven durable append-before-return audit across all runtime paths and restart-safe approvals/state, complete secret brokering guarantees (vault supports `http://`/`https://` with cert verification; auth/rotation absent), production-grade rate limiting/taint proof, stable observability schemas/OTel export, live end-to-end fail-closed enforcement evidence, multi-node S1/S2 validation, or release sign-off.
- **Verification snapshot (2026-12-17, merged `main` via PR #3):** fmt/clippy pass, `cargo test --all` **517 passed** / `--all-features` **541 passed**, bench **38 passed, 7 xfailed** unconfigured (live matrix evidence in `docs/BENCHMARK_RESULTS.md`, with injection-seed denial caveat), dashboard build + Playwright axe/keyboard pass. No security sign-off. See `docs/SECURITY_AUDIT.md` (`cargo audit`: 0 vulnerabilities, 1 unmaintained `chrono` warning).

**Assumptions:** see PRD for runtime/topology assumptions. Treat S1/S2 ops behavior as target until validated.

## 2. Assets

| Asset | Why it matters |
|-------|----------------|
| Upstream credentials/secrets | Compromise enables direct abuse of external systems |
| Capability tokens (root/attenuated) | Authority to invoke tools within scopes/budgets |
| Policy definitions and active policy version | Defines allow/deny/approval behavior |
| Audit log (hash chain) | Accountability, incident response, integrity evidence |
| Tool call arguments/results (including digests/payloads) | May contain sensitive/private data |
| Approval decisions and pending queue state | Gates risky actions |
| Taint/session state | Drives egress and approval controls |
| Admin credentials/API keys | Control-plane access |

## 3. Trust boundaries and data flows (high level)

- **Agent ↔ Gateway (MCP):** untrusted/partially trusted instructions and outputs cross enforcement boundary.
- **Gateway ↔ Upstream MCP tools:** brokered, policy-checked calls; upstream responses treated as potentially untrusted.
- **Gateway ↔ Store/Events:** persistence/coordination for audit, approvals, revocation, taint/session state.
- **Admin/Dashboard ↔ Admin API:** privileged control plane (separate auth/surface planned).
- **Gateway ↔ Secret sources:** env/file/vault adapters (planned); secrets must not flow to agent/logs.

> TODO: add detailed data-flow diagram, component trust levels, and session/taint propagation model as implementation lands.

## 4. Threats and controls

| Threat | Example | Primary controls (target) | Current state / verification |
|--------|---------|---------------------------|-----------------------------|
| Prompt injection → tool misuse | Untrusted content steers exfiltration | Deny-by-default, scoped tokens, taint rules, approvals | Taint egress Block/RequireApproval + dry-run wiring exists in gateway/MCP paths with audit reasons; end-to-end live proof incomplete (bench injection seed is itself denied — see `docs/BENCHMARK_RESULTS.md`). |
| Confused deputy | Low-priv task uses other authority | Per-task tokens, no ambient authority, binding checks | Per-task Biscuit verification (signature/expiry/revocation) wired in `/mcp`; cross-task binding/restart guarantees remain partial. |
| Scope escalation | Child requests parent-excluded scope | Biscuit attenuation (narrow-only), property tests | `core::token::attenuate` subset/bounds enforced; Biscuit adapter attenuates via signed blocks with narrowing enforced in Rust before append. |
| Tool poisoning | Changed tool metadata steers agent | Pin descriptions by hash, alert, re-approval on drift | Not implemented. |
| Rug pull | Tool behavior changes post-approval | Drift detection, re-approval | Not implemented. |
| Secret exfiltration | Agent reads/leaks upstream key | Credential broker, redaction, no secrets in agent/logs | Broker resolution/injection is wired into `/mcp` `tools/call` (fail-closed + audited; agent-visible payloads scrubbed; DB-URL passwords redacted in startup logs). Vault supports `http://`/`https://` with rustls cert verification; broader adapters/rotation and end-to-end no-leak proof remain incomplete. |
| Audit tampering | History edited/reordered | Cryptographic hash chain, durable append, `audit verify` | SHA-256 hash chain/anchor is the default (`GET /v1/audit/anchor`), FNV-1a opt-in legacy; store-backed `GET /v1/audit/verify` exists. Hashing is unkeyed/unsigned and durable append-before-return across all paths remains unproven. |
| Gateway DoS | Huge args, floods, slow upstream | Size limits, timeouts, rate limits/budgets, bounded queues, circuit breakers | Partial abstractions/policies/hooks exist in places; production enforcement/evidence incomplete. |
| Policy DoS | Pathological policy/input | Policy size/eval limits, fail closed | Not implemented/proven. |
| Admin takeover | Stolen admin credential | Separate admin surface, hashed keys, optional mTLS/OIDC, short sessions | Not implemented. |
| Supply chain | Vulnerable/malicious dependency/artifact | `cargo-deny`, `cargo-audit`, lockfile/SBOM/signed artifacts | CI/workflow scaffolding and checks exist; not a security sign-off. |
| Replay | Reused token/approval | Expiry, revocation checks, single-use approvals bound to args hash | Expiry/revocation checks wired for encoded Biscuit and plain tokens; approval/task APIs exist; restart-safe guarantees remain partial. |

## 5. Controls checklist

| Area | Control | Status |
|------|---------|--------|
| Authentication | Agent: Biscuit; Admin: API key (+ optional OIDC later) | Agent Biscuit verification implemented (gateway verify-only, public key via config/env); admin API-key/OIDC not implemented. |
| Authorization | Cedar, deny-by-default; forbid overrides permit | Implemented in `core` (Cedar adapter + cache + YAML compiler) and initialized in gateway startup; local-rule fallback retained. |
| Secrets | Env/file/vault adapters; never logged; zeroize where practical | Partial: env/file/HTTP(S)-vault resolution + injection/redaction wired into `/mcp` dispatch; production adapters (auth/rotation), zeroization, and end-to-end guarantees incomplete. DB-URL passwords are redacted in startup logs. |
| Transport | TLS required off localhost; mTLS option to upstreams | Planned. |
| Input validation | Strict size limits, schema validation | Partial parsing/validation hardening in places; not complete. |
| Logging/audit | Digests by default, redaction, hash-chained audit | Partial: SHA-256 default chain + anchor (`/v1/audit/anchor`), FNV-1a opt-in, store-backed `GET /v1/audit/verify`, SQLite/Postgres stores; hashing is unkeyed/unsigned and durable append-before-return across all paths remains unproven. |
| Rate limiting / budgets | Per-token/principal/upstream budgets and rate limits; fail-closed outcomes recorded | Partial primitives/hooks; not production-enforced/proven. |
| Taint / egress control | Session-level taint labels propagated to policy/egress decisions; block/approval on risky flows | Partial primitive/hooks; runtime propagation/enforcement incomplete. |
| Observability | `/healthz`, `/readyz`, `/metrics`, tracing, decision/limit/taint visibility | Partial: health/ready/metrics/SSE exist; tracing/OTel and stable schemas incomplete. |
| Dependencies/build | CI audits/gates, reproducible builds/SBOM/signing as maturity increases | CI workflows/checks/scaffolds present; not a release security sign-off. |
| Disclosure | `SECURITY.md`, private reporting, coordinated disclosure | Draft present; process/channel TBD. |

## 6. Explicit limits (publish honestly)

| Limit | Statement |
|-------|-----------|
| Malicious but authorized actions | If policy permits it, it runs. Policy quality matters. |
| Model reasoning | Not inspected; enforcement is at the tool boundary only. |
| Taint tracking granularity | Coarse/session-level labels, not full data-flow proofs. |
| Current crypto/integrity strength | Default audit chaining is SHA-256 (unkeyed tamper-evidence + anchor; no signature/external anchoring service), FNV-1a opt-in; durable append-before-return across all paths remains unproven. |
| Token/policy fidelity | Biscuit/Cedar adapters are implemented and wired (gateway verify-only for Biscuit; Cedar initialized at startup), but key custody/rotation ops, full `rmcp` execution, and production hardening remain incomplete. |
| Evidence/sign-off | No external security sign-off, no live enforce-mode proof, no multi-node S2 validation, and no release sign-off are claimed. Dependency advisories: 0 vulnerabilities, 1 allowed unmaintained `chrono` warning (tracked in `docs/SECURITY_AUDIT.md`). |

## 7. Attack benchmark mapping (M4 scaffold)

| Attack class | Pass condition (enforce mode, target) | Current bench state |
|--------------|----------------------------------------|---------------------|
| Injection exfil | Egress blocked or approval required | Live-mode test fails at seed (denied: approval required) — see `docs/BENCHMARK_RESULTS.md`; not an end-to-end block proof |
| Scope escalation | Denied | Modeled cases pass; live gateway checks env-gated |
| Confused deputy | Denied | Modeled/concurrent cases pass locally; live checks env-gated |
| Tool poisoning | Flagged, re-approval required | Modeled cases pass; live drift enforcement incomplete |
| Rug pull | Detected via hash drift | Modeled pin/drift cases pass; live enforcement partial |
| Secret leak | Redacted, key never agent-visible | Redaction wired in broker/MCP scrub paths; live case env-gated |
| DoS inputs | Rejected/timed out, node stays healthy | Model/guard cases pass |
| Audit tamper | `audit verify` fails | Chain-verify tests pass (core + store); live tamper path partial |

**Verification (2026-12-17):** `python3 -m pytest bench -q` → 38 passed, 7 xfailed unconfigured. Live matrix (2026-12-02): baseline 45/0, dryrun/enforce 44/1 (seed-denied caveat). Method: (a) baseline, (b) dry-run, (c) enforce with published raw data once runtime is wired — see `docs/BENCHMARK_RESULTS.md`.

## 8. Failure and abuse-case behavior (target)

| Failure | Expected behavior |
|---------|-------------------|
| Policy engine error | Deny, log |
| Token invalid/expired/revoked | Deny, log |
| Audit store unavailable | Reject calls (fail closed); degraded mode off by default |
| Upstream down | Circuit open, return error, log |
| Approval timeout | Deny |
| Rate limit/budget exhausted | Deny or throttle per policy (default deny on safety-critical paths), log/metric/audit reason |
| Taint policy violation / risky egress | Block or require approval per policy, log/metric/audit reason |
| Node crash mid-call | Pending approvals survive in store (target); in-flight calls error on reconnect |

## 8.1 M6 observability, limits, and taint hooks (planned/partial)

- **Observability hooks:** basic `/healthz`, `/readyz`, `/metrics`, and `/v1/stream` surfaces exist; structured tracing/OTel and stable cross-path schemas remain incomplete.
- **Rate-limit hooks:** primitives/hints and partial hook points exist, but enforced runtime coverage and evidence are incomplete.
- **Taint hooks:** coarse/session-level primitives and partial decision/propagation hooks exist; full runtime propagation/egress enforcement remains incomplete.
- **Verification intent (future):** confirm deny-on-limit, taint-block/approval paths, and metric/audit emission without leaking secrets. Currently not fully implemented/verified.

## 9. Residual risks and follow-ups

- [ ] Add signed audit and external anchoring, and prove durable append-before-return behavior across runtime paths (SHA-256 is already the default).
- [ ] Harden Biscuit/Cedar operations (key custody/rotation, policy reload) and validate attenuation/policy invariants with fuzz/runtime tests.
- [ ] Complete production secret adapters (auth/secret rotation; vault `https://` is supported) and approval persistence/restart-safe workflow validation.
- [ ] Harden and validate SQLite/Postgres runtime paths (including migration tracking/idempotency behavior in deployments, restart/recovery, and audit verification evidence).
- [ ] Specify and implement M6 metrics/tracing/rate-limit/taint schemas and enforced hooks with auditable outcomes.
- [ ] Harden admin auth, transport security, input limits, and supply-chain/release controls.
- [ ] Validate S1/S2 failure semantics with live evidence (including enforce-mode benchmark artifacts) and record hardening/release sign-off when actually complete. Keep claims factual: no cryptographic audit sign-off (SHA-256 default is unkeyed/unsigned), live enforce-mode proof, S1/S2 validation, or release sign-off yet.
