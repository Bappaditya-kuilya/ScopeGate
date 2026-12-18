# ScopeGate — Architecture

> Living architecture doc aligned to current scaffold/implementation state. Source intent: [PRD.md](./PRD.md). **Iteration:** merged to `main` via PR #3 (2026-12-17) with production preparation (distroless images, Compose, security audit). This doc describes the current wiring honestly; target-vs-current gaps are called out explicitly.

## 1. Overview

**Target (one line):** least-privilege gateway for AI agents enforcing scoped/expiring capabilities, approvals for risky calls, credential brokering, and tamper-evident audit at the MCP tool boundary.

**Target flow:** Agent/MCP client → MCP Server Front → AuthN (Biscuit) → Policy (Cedar) → Taint check → [Approval?] → Credential Broker → MCP Client Pool → Upstream MCP tools, with durable audit on the path.

## 1.1 Current scaffold / implementation state (factual)

- **Rust workspace:** `crates/core`, `crates/gateway`, `crates/mcp-front`, `crates/mcp-pool`, `crates/broker`, `crates/store`, `crates/cli` (operator client).
- **`core` primitives (implemented, preview-grade):** token scope attenuation (`child ⊆ parent`), expiry/budget narrowing, revocation-ID checks, feature-gated Biscuit adapter (issue/verify/attenuate, key-ring rotation, precise error mapping); policy `Permit/Forbid/RequireApproval` with deny-by-default, `Forbid` overrides, feature-gated Cedar adapter, YAML→Cedar compiler, and bounded decision cache; hash-chained audit append/verify (FNV-1a default, SHA-256 opt-in with chain anchor); coarse/session-level taint decisions. Unit/property tests exist.
- **Gateway runtime (partial):** axum-based HTTP server and binary wiring exist (`crates/gateway/src/main.rs`, `server.rs`, `api.rs`, `mcp.rs`, `state.rs`). Config loading supports store wiring: in-memory fallback, SQLite (WAL/sqlx) default in Docker, Postgres single-node validated, all fail-closed on init/connect/migrate errors. Cedar engine + decision cache initialize at startup (`prepare_runtime_hooks`); credential broker configures from `[gateway.broker]`; binary has a `--healthcheck` mode for distroless probes. Exposed routes include `/healthz`, `/readyz`, `/metrics`, `/v1/tasks` (GET/POST), `/v1/tasks/:id` (GET), `/v1/tasks/:id/revoke` (POST), `/v1/tasks/:id/attenuate` (POST), `/v1/audit` (GET/POST), `/v1/audit/verify` (GET), `/v1/audit/anchor` (GET, SHA-256 mode), `/v1/approvals` (GET/POST), `/v1/approvals/:id` (GET), `/v1/approvals/:id/resolve` (POST), `/v1/policies` (GET/POST), `/v1/stream` (SSE), `/mcp` (POST JSON-RPC dispatch wrapper; non-POST returns fail-closed).
- **Gateway API/MCP behavior (as implemented):** task create/list/get/revoke and policy/approval/audit query handlers are wired to store-backed paths where available; `GET /v1/audit/verify` performs store-backed hash-chain verification and can fail closed on unavailable store/invalid chain per config. MCP dispatch is minimal (`initialize`, `ping`, `tools/list`, local `gateway.health` tool, and pool-forwarding abstractions when configured) with policy/approval/audit checks in the MCP path; it is **not** a full `rmcp` runtime or complete upstream MCP execution/proxy.
- **Store/runtime persistence progress:** `store` provides traits/models, in-memory backend, SQLite (sqlx/WAL) and Postgres adapters with embedded migrations tracked idempotently via `_schema_migrations` in `apply_migrations`, plus audit append/query/verify helpers. Live Postgres validation passes (`scripts/validate_postgres.sh`: connect → migrate → re-migrate → audit chain → restart continuity; Compose `--profile s2` gateway boots against Postgres). Durable append-before-return and restart-safe guarantees across *all* paths are still not fully proven end-to-end.
- **MCP front/pool/broker progress:** `mcp-front` bridges `initialize`/`tools/call` through real `rmcp::model` types (fail-closed for unsupported methods) with async stdio/HTTP transports; `mcp-pool` includes transport/server config modeling, forwarding/dispatch and connection/session abstractions with health/circuit/retry/timeout/concurrency policy types, a feature-gated real `rmcp` stdio client, and async/runtime seams; `broker` includes approval queue/service primitives (timeout-deny, idempotent resolve, pause/resume signals, fail-closed persistence + store-backed reconciliation hooks) and secret resolution/injection/redaction/scrubbing (env/file/HTTP(S)-vault resolvers, resolving broker, request/response scrub targets). Gateway integration: lifecycle approval/token/budget/taint hooks and Cedar evaluation are wired; broker secret resolution/injection runs in the `/mcp` `tools/call` dispatch path before upstream forwarding (fail-closed on injection failure, audited). The vault resolver supports `http://` and `https://` with rustls certificate verification; production secret adapters (auth/rotation, KMS) and native gateway TLS remain absent, and end-to-end guarantees remain incomplete.
- **Tooling/interfaces:** `bench/` (pytest harness; unconfigured baseline 38 passed, 7 xfailed; configured local sqlite+stdio demo clean-gateway/data-dir capture 45 passed, 0 xfailed (env-gated tests pass configured), evidence only, not sign-off), `dashboard/` (Vite+React+TS scaffold with typed API client/SSE integration points, build-verified), `sdk/python` & `sdk/ts` (HTTP clients toward current gateway APIs including audit verify/query and MCP dispatch surfaces), `scripts/`, `e2e/`, `docker/` (cargo-oriented runs and SQLite store env/config conveniences), `policies/examples/`, CI workflows.
- **Latest verification snapshot (2026-12-17, merged `main` via PR #3):** `cargo fmt --all --check` pass; `cargo clippy --all-targets --all-features -- -D warnings` pass; `cargo test --all` **517 passed**, `cargo test --all --all-features` **541 passed**; bench unconfigured baseline **38 passed, 7 xfailed**; dashboard build + Playwright axe/keyboard pass; Docker images build and Compose stacks (default + S2 Postgres) verified healthy; live Postgres validation passes. Earlier configured-gateway captures (2026-11-21, see `e2e/FINAL_S1_EVIDENCE.md`) remain historical evidence only. Still incomplete: full `rmcp` server front/streamable HTTP, native gateway TLS serving (TLS terminates at a reverse proxy), multi-node S2/HA, OTel export, release sign-off (see `docs/SECURITY_AUDIT.md`; `cargo audit` reports 0 vulnerabilities, 1 unmaintained `chrono` warning).

## 2. High-level architecture (target)

```
                         ┌────────────────────────── ScopeGate node (Rust) ───────────────────────────┐
 Agent / MCP client ───► │ MCP Server Front ─► AuthN (Biscuit verify) ─► Policy (Cedar) ─► Taint check │
 (Claude, Cursor,        │        │                                              │                      │
  custom)                │        │                          require-approval ◄──┤                      │
                         │        │                                  │           │ allow                │
                         │        │                         Approval Service     ▼                      │
                         │        │                         (pause/resume)   Credential Broker          │
                         │        │                                  │           │                      │
                         │        ▼                                  ▼           ▼                      │
                         │   Audit Writer ◄──────────────────────────┴──── MCP Client Pool ──► Upstream │
                         │   (hash chain)                                                      MCP tools│
                         └───────┬──────────────────────────────────────┬──────────────────────────────┘
                                 ▼                                      ▼
                          Store (SQLite → Postgres)             Events (in-proc → Redis streams)
                                 │                                      │
                                 └──────────► Admin API ◄───────────────┘
                                                  │
                                       Dashboard (React) · CLI · OTel/Prometheus
```

The same target flow as a Mermaid diagram (renders on GitHub):

```mermaid
flowchart LR
    A["Agent / MCP client"] --> F["MCP Server Front"]
    F --> T["AuthN (Biscuit)"]
    T --> P["Policy (Cedar)"]
    P --> Taint["Taint check"]
    Taint -->|allow| BR["Credential Broker"]
    Taint -->|require approval| AP["Approval Service (pause/resume)"]
    AP -->|approved| BR
    BR --> Pool["MCP Client Pool"]
    Pool --> UP["Upstream MCP tools"]
    F --> Aud["Audit Writer (hash chain)"]
    Pool --> Aud
    AP --> ST[("Store: SQLite to Postgres")]
    T --> ST
    Aud --> ST
    ST --> API["Admin API"]
    API --> UI["Dashboard / CLI / SDKs / Ops"]
```

## 3. Components (target) and scaffold mapping

| Target component | Responsibility (target) | Current state |
|------------------|-------------------------|---------------|
| **MCP Server Front / gateway HTTP** | Accept agent/admin connections, parse/dispatch, expose ops | `gateway` exposes axum routes (`/healthz,/readyz,/metrics,/v1/tasks[/:id,/revoke],/v1/audit,/v1/audit/verify,/v1/approvals,/v1/policies,/v1/stream,/mcp`); `mcp-front` provides parsing/validation/hook/transport abstractions. `/mcp` is minimal dispatch (not full `rmcp` front/proxy). |
| **AuthN** | Verify Biscuit token signature, expiry, attenuation chain, revocation/budgets | `crates/core::token` pure model + feature-gated Biscuit adapter (offline verify, attenuation, key-ring rotation). Gateway `/mcp` verifies encoded Biscuit tokens against a configured root **public** key (verify-only; plain-JSON path retained for preview/tests) and checks revocations from config/store. Key custody/rotation operations are not included. |
| **Policy** | Cedar evaluation over (principal, action, resource, context) | `crates/core::policy` in-memory evaluator + feature-gated Cedar adapter + YAML→Cedar compiler + bounded decision cache. Gateway initializes the Cedar engine at startup when a policy source/path is configured and falls back to local rules otherwise; MCP + lifecycle paths evaluate through it. |
| **Taint tracker** | Track session labels and drive egress/approval decisions | `crates/core::taint` coarse decisions + tests; propagation/enforcement hooks across full runtime incomplete. |
| **Approval Service** | Hold pending calls, notify, resolve (timeout = deny) | Approval APIs/broker queue semantics exist; broker has sync/async persistence bridge hooks/adapters and gateway `/v1/approvals` handling. Restart-safe workflow/persistence guarantees not proven end-to-end. |
| **Credential Broker** | Resolve secret refs, inject at call boundary, redact in logs/results | Env/file/HTTP(S)-vault resolvers + resolving broker + redaction/scrubbing exist and are wired into `/mcp` `tools/call` (resolve → inject into upstream payload → scrub agent-visible result; fail-closed + audited on injection failure). Vault resolver supports `https://` with rustls cert verification; no auth/rotation adapters or native gateway TLS. |
| **MCP Client Pool** | Persistent upstream connections, health checks, circuit breaker | Transport/server config, forwarding/dispatch/session abstractions, policy types, and async/runtime seams exist; gateway can configure/dispatch via pool abstractions. No full `rmcp` upstream runtime/integration. |
| **Audit Writer** | Append hash-chained event durably before returning result | Hash-chain primitives + store append/query/verify exist (including `GET /v1/audit/verify` and SHA-256 `GET /v1/audit/anchor`). Default algorithm is SHA-256 (unkeyed, no external anchor service); FNV-1a remains opt-in for legacy. Durable append-before-return across all paths remains unproven end-to-end. |
| **Store** | Persist upstreams, policies, tasks, approvals, audit log | Trait + in-memory + SQLite (sqlx/WAL, Docker default) + Postgres adapters with migration tracking/idempotency. Single-node Postgres validated live (migrations, audit chain, restart continuity); production durability/multi-node guarantees unproven. |
| **Events** | Approval/SSE/live propagation | `/v1/stream` SSE and internal event plumbing exist in gateway; durability/cross-node semantics not implemented. |
| **Admin/API surfaces** | Task/policy/approval/audit management | Task create/list/get/revoke, audit query/verify, approvals, and policies endpoints are exposed in gateway; contracts/behavior may evolve. |
| **Operator CLI / TUI** | Local inspection and approval resolution | `crates/cli` provides `scopegatectl` one-shot commands and a btop/abtop-style ratatui dashboard over the v1 API; **client only**, links no gateway internals and cannot bypass a fail-closed check. |
| **Dashboard** | Timeline, policies, approvals, token/task views, audit, benchmark | Vite+React+TS app (Hiregram Dark Prestige; glass components + SVG icons) with live API/SSE client and mock fallback; build + Playwright axe/keyboard verified locally. No hosted demo. |
| **Ops surfaces** | Health/readiness/metrics/tracing | `/healthz,/readyz,/metrics` implemented (Prometheus counters/histogram, tracing spans on hot paths). OTel export and production observability incomplete. |

## 4. Target design details (current alignment)

### 4.1 Capability tokens
- **Target:** Biscuit tokens with attenuation, expiry, call budgets, offline verification, revocation IDs, key rotation (`kid`).
- **Current:** pure-Rust model in `core::token` enforces invariants/narrowing; feature-gated Biscuit adapter provides signed issue/verify/attenuate with key-ring rotation. Gateway verifies encoded tokens (public key only); issuance key custody is operator responsibility.

### 4.2 Policy model
- **Target:** Cedar-based (principal, action, resource, context) with deny-by-default, forbid-overrides-permit, approval-required outcomes; YAML scopes compile to Cedar.
- **Current:** in-memory `Rule` evaluation plus Cedar adapter, YAML→Cedar compiler, and decision cache in `core::policy`; gateway initializes Cedar at startup when configured and falls back to local rules otherwise.

### 4.3 Data model
- **Target (v1):** `upstreams`, `policies`, `tasks`, `approvals`, `audit_log` (hash-chained, append-oriented), digests by default.
- **Current:** store models/traits and in-memory/SQLite-backed records and audit chain helpers exist for core entities; schema/migration/runtime coverage is partial.

### 4.4 APIs / surfaces (current vs planned)
- **MCP:** `/mcp` implemented as minimal JSON-RPC dispatch with fail-closed behavior on unsupported/denied paths; not full `rmcp` runtime/proxy.
- **Admin/API (current):** `/v1/tasks` (GET/POST), `/v1/tasks/:id` (GET), `/v1/tasks/:id/revoke` (POST), `/v1/audit` (GET/POST), `/v1/audit/verify` (GET), `/v1/approvals` (GET/POST), `/v1/approvals/:id` (GET), `/v1/approvals/:id/resolve` (POST), `/v1/policies` (GET/POST), `/v1/stream` (SSE).
- **Admin/API (planned/evolving):** task attenuation is implemented (`POST /v1/tasks/:id/attenuate`, fail-closed without a configured key); richer approval workflows/endpoints, policy lifecycle/versioning contracts, and stable schemas remain evolving.
- **Ops:** `/healthz`, `/readyz`, `/metrics` implemented (scaffold-level metrics/schemas).

### 4.5 Request lifecycle (target)
1. Receive MCP `tools/call` with task token.
2. Verify token (signature, expiry, revocation).
3. Check budgets/rate limits (**M6 hook**, planned/hardened).
4. Evaluate policy (scopes, taint, args).
5. Approval gate if required (timeout = deny).
6. Taint/egress enforcement (**M6 hook wiring**, planned/hardened).
7. Broker injects upstream secret.
8. Forward via pooled upstream client.
9. Redact result, update taint labels.
10. Append durable hash-chained audit entry, then return result.

**Current implementation notes:** gateway and MCP paths run the staged lifecycle with wired authn (encoded Biscuit verify or preview plain tokens), Cedar/local policy + cache, taint/rate hooks, approvals, broker injection on `tools/call`, upstream dispatch (stdio/HTTP seams), redaction, and audit append/verify — but do not yet provide a fully proven production fail-closed lifecycle across every authn/policy/secret/upstream/runtime path (see `docs/STATUS.md` honestly-remaining gaps).

## 4.6 M6 observability, rate limits, and taint hooks (planned/partial)

- **Observability:** `/healthz`, `/readyz`, `/metrics`, and `/v1/stream` exist; tracing/OTel, stable reason-coded schemas, and production coverage remain incomplete.
- **Rate limits / budgets:** primitives/hints and hooks exist in parts of the codebase, but enforced runtime coverage and evidence are incomplete.
- **Taint hooks:** core taint primitives and partial propagation/decision hooks exist; full runtime propagation/egress enforcement remains incomplete.
- **Placement intent:** steps 3/4/6/10 in lifecycle to ensure fail-closed, observable decisions without leaking secrets.

## 5. Scalability / deployment plan

| Stage | Topology | Notes |
|-------|----------|-------|
| **S1** | Single binary, SQLite WAL, in-process events | Default/dev target; optional SQLite store wiring/config and migration tracking progress exist. No runtime validation/sign-off. |
| **S2** | N stateless nodes, Postgres, Redis streams | HA/multi-node target; shared approvals/audit/events. Not implemented/validated. |
| **S3** | Sharded/async audit pipeline (future) | High sustained audit rates. |

**Current state:** production Compose ships distroless gateway + static dashboard images (default SQLite WAL; `--profile s2` Postgres/Redis). Single-node Postgres gateway validated live; multi-node HA/Redis-stream semantics and release sign-off are not complete.

## 6. Failure behavior (target, partially modeled)

| Failure | Target behavior | Current note |
|---------|-----------------|--------------|
| Policy engine error | Deny, log | Cedar adapter fails closed (`Forbid`) on parse/eval errors; local evaluator is deny-by-default. |
| Token invalid/expired/revoked | Deny, log | Encoded Biscuit tokens are signature/expiry/revocation-verified in `/mcp` (fail-closed); plain-JSON preview path retained. |
| Audit store unavailable | Reject calls (fail closed) | Fail-closed intent present in gateway/store paths in places (including durable-store init/connect/migrate and audit verify/query behavior), but end-to-end append-before-return guarantees are not fully proven. |
| Upstream down | Circuit open, return error, log | Pool abstractions/policy types exist; full upstream/runtime behavior incomplete. |
| Approval timeout | Deny | Timeout-deny semantics modeled in broker; restart-safe workflow guarantees incomplete. |
| Rate limit/budget exhausted | Deny/throttle per policy, observable | Partial hooks/primitives; enforced runtime coverage incomplete. |
| Taint policy violation / risky egress | Block or require approval, observable | Core primitives and partial hooks exist; runtime enforcement incomplete. |

## 7. Tech stack (planned/current)

| Layer | Target choice | Current state |
|-------|---------------|---------------|
| Language/runtime | Rust, tokio | Rust workspace implemented; async/runtime integration is partial. |
| HTTP | axum + tower | axum server/routes implemented in gateway (tower ecosystem partial). |
| MCP | `rmcp` | Not implemented; gateway/front/pool use custom/minimal dispatch and seam abstractions. |
| Tokens | `biscuit-auth` | Placeholder token model in `core`. |
| Policy | `cedar-policy` | Placeholder/in-memory evaluation in `core` plus minimal config/store policy checks. |
| Storage | SQLite (WAL) → Postgres via `sqlx` | In-memory + SQLite (sqlx/WAL) adapter/migrations/idempotency tracking progress + Postgres scaffolding; optional gateway SQLite wiring exists. |
| Events | tokio broadcast → Redis streams | In-process broadcast/SSE plumbing exists; Redis/cross-node not implemented. |
| Observability | `tracing`, OpenTelemetry, Prometheus | Basic health/ready/metrics/SSE implemented; tracing/OTel/schemas incomplete. |
| Dashboard | Vite + React + TypeScript | Scaffold with typed API client/SSE integration points; build verified, live E2E unverified. |
| Bench/SDKs | Python pytest harness, Python/TS SDKs | Bench harness active (unconfigured 38p/7xf; configured clean-gateway/data-dir capture 45p/0x with env-gated tests passing when configured, not sign-off); SDKs provide HTTP clients toward current gateway APIs/MCP surfaces. |

## 8. Repository layout (current)

- `crates/{core,gateway,mcp-front,mcp-pool,broker,store,cli}` — Rust workspace crates (primitives/runtime scaffolding, partial integrations, and the `scopegatectl` client)
- `docs/` — PRD, architecture, threat model, runbook, STATUS, ADRs, migration map
- `policies/examples/`, `scopegate.toml.example` — config/policy examples/scaffolds
- `bench/` — Python pytest attack/behavior harness
- `dashboard/` — Vite+React+TS UI scaffold
- `sdk/python`, `sdk/ts` — SDK clients oriented toward current APIs
- `docker/`, `scripts/`, `e2e/` — compose/build/run/check/demo scaffolds and SQLite-oriented dev conveniences
- `.github/workflows/` — CI workflows
- `reference/`, `graphify-out/`, `REPO_GRAPH.md` — legacy/reference/migration artifacts

## 8.1 Operator CLI (`scopegatectl`)

`crates/cli` is a thin client over the documented v1 HTTP API. It deliberately links no gateway internals, so it cannot bypass a fail-closed check. Its only mutating operation is approval resolution via `POST /v1/approvals/:id/resolve`.

```mermaid
flowchart LR
    C["scopegatectl<br/>CLI / TUI"] --> G["gateway v1 API"]
    G --> H["/healthz /readyz /metrics"]
    G --> T["/v1/tasks"]
    G --> A["/v1/approvals<br/>list + resolve"]
    G --> L["/v1/audit<br/>list + verify"]
    G --> P["/v1/policies"]
    C -. "Prometheus text" .-> M["traffic sparklines<br/>in the TUI"]
    H -.-> M
```

One-shot commands: `status`, `tasks`, `approvals list|resolve`, `audit list|verify`, `policies`. The TUI adds a live header, readiness/audit-chain gauges, colour-coded tables, themes (`btop`, `amber`, `mono`) and Vim-style `j/k` navigation. See [`crates/cli/README.md`](../crates/cli/README.md) for the full command and key reference.

The CLI is preview tooling against a preview gateway: it is **not** an enforcement surface and produces **no security or sign-off evidence**.

## 9. Open decisions / remaining gaps

- [ ] Real integrations: Biscuit, Cedar (+ schema/compile/load), full `rmcp` front/pool/upstream runtime, production secret adapters.
- [ ] End-to-end fail-closed wiring across authn/policy/taint/approval/broker/pool/upstream/audit, including durable append-before-return and restart-safe state.
- [ ] Signed audit and external anchoring, plus verified durable audit evidence/export paths (SHA-256 hashing is already the default).
- [ ] Harden SQLite/Postgres runtime usage across all live paths; validate S1/S2 behavior (including approvals/revocations/state recovery).
- [ ] Stable M6 contracts: tracing/OTel, metrics schemas, enforced rate-limit/budget/taint hooks with auditable outcomes.
- [ ] Bench/dashboard/SDK live integration and enforce-mode/runtime evidence (including reproducible unconfigured 38p/7xf and configured clean-gateway/data-dir 45p/0x context, env-gating, and environment).
- [ ] Hosted demo, hardening/sign-off, and versioned release artifacts. No cryptographic audit sign-off (SHA-256 default is unkeyed/unsigned), live enforce-mode proof, S1/S2 validation, or release sign-off claimed.
