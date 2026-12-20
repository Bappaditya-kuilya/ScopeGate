# ScopeGate — Runbook

> Operational skeleton aligned to current scaffold state and PRD intent. **Iteration:** M0/M6/M7/M8 prep loop (2026-11-17).
> **Important:** many interfaces/behaviors below are **planned** (not implemented). Default safety intent is **fail closed** on audit store/policy/token errors.
> **Blockers:** do not claim operational readiness. Current verified baseline (merged `main`, 2026-12-17, PR #3): fmt/clippy pass, `cargo test --all` 517 passed / `--all-features` 541 passed, bench 38p/7xf unconfigured (live matrix evidence in `docs/BENCHMARK_RESULTS.md`), dashboard build + Playwright axe/keyboard pass, Docker/Compose stacks healthy including single-node Postgres. Gateway supports SQLite (Docker default) and Postgres stores via config/env (`[gateway].store_backend`/`database_url`, `GATEWAY_STORE_BACKEND`/`GATEWAY_DATABASE_URL` etc.) with fail-closed init/connect/migrate errors. Implemented HTTP surfaces include ops, tasks (list/create/get/revoke/attenuate), approvals (list/get/create/resolve), audit query/verify/anchor, policies, stream, and MCP dispatch (limited methods/tools; broker injection wired); behavior depends on store/runtime wiring and remains preview-grade — see `docs/SECURITY_AUDIT.md` (`cargo audit`: 0 vulnerabilities, 1 unmaintained `chrono` warning) and `docs/STATUS.md`.

## 1. Service overview

- **Service:** ScopeGate (least-privilege MCP gateway for AI agents)
- **Primary interfaces (planned):** MCP endpoint (`/mcp`), Admin API (`/v1/*`), Ops (`/healthz`, `/readyz`, `/metrics`)
- **Current runtime reality:** Rust gateway with wired lifecycle enforcement on key paths: encoded-Biscuit verification (verify-only), Cedar engine + decision cache initialized at startup (local-rule fallback), taint/rate hooks, approvals, broker secret injection into upstream `tools/call`, redaction, and audit append/verify. Stores: SQLite WAL (Docker default) and single-node Postgres validated; in-memory fallback for bare binaries. Still preview-grade: `/mcp` is minimal JSON-RPC dispatch (not a full `rmcp` front), vault supports `http://`/`https://` with rustls cert verification, durable append-before-return is not proven across all paths. Do not treat as production-operable.
- **Key dependencies (target):** store, events, upstream MCP servers, secret sources
  - **S1:** SQLite WAL + in-process events (single node)
  - **S2 (target, not implemented as HA):** shared Postgres store across nodes; T14b SSE fan-out is an implemented opt-in via `GATEWAY_REDIS_URL` (Redis pub/sub, live-proven ``e2e/logs/20261218T150211Z-redis-sse-fanout/``; unset/down ⇒ node-local events); Redis streams/HA/degraded-mode and T14c atomic counters still not implemented / need design (see §2.2; T14a/T14b/T14c). Single-node Postgres is validated, incl. T13 parity + backup/restore drill (see §7).

## 2. Deployment modes and ops notes

### 2.1 S1 — single binary / single node (default, target)

- **Store:** SQLite WAL, local volume. Single writer path for audit; avoid concurrent writers to same DB file.
- **Events/approvals:** in-process (tokio broadcast) in target design; no cross-node delivery.
- **Topology:** one instance (no horizontal scale/LB). Suitable for local dev/demo/small-team validation.
- **Safety intent:** fail closed on audit/store/policy/token errors; audit durability/integrity are safety-critical.
- **Current state:** documented in Docker/compose skeletons; optional SQLite store wiring exists, but S1 runtime path **not fully implemented/validated**.
- **Evidence capture (dev/local, best-effort):** `./e2e/capture_live_evidence.sh` (or `E2E_SQLITE=1 E2E_API_FLOW=1 E2E_MCP_FLOW=1 E2E_BENCH_LIVE=1 E2E_BENCH_MODES=all ./e2e/demo_flow.sh`) can start a managed sqlite gateway flow, exercise tasks/approvals/audit query+verify/MCP checks, and capture per-mode bench artifacts (`baseline|dryrun|enforce`) plus `evidence-manifest.json` when a live gateway is available. Treat outputs as environment-dependent evidence; not S1 validation/sign-off. See `e2e/README.md`.

### 2.2 S2 — stateless nodes behind load balancer (HA, target)

- **Store:** Postgres for upstreams/policies/tasks/approvals/audit. Single-node Postgres validated incl. T13 parity + backup/restore drill (evidence `e2e/logs/20261218T143004Z-postgres-drill/`).
- **Events:** SSE/dashboard events are node-local in-process broadcast by default. T14b adds opt-in fan-out via `GATEWAY_REDIS_URL` (Redis pub/sub, origin-deduped; implemented, live-proven ``e2e/logs/20261218T150211Z-redis-sse-fanout/``) for SSE events only — observability, not enforcement. When `GATEWAY_REDIS_URL` is unset, the gateway uses in-process events only; if Redis is set but unreachable/down, it warns and local SSE continues. No replay/durability: events published while a node/Redis is down are not redelivered. Approvals/revocations propagate via Postgres poll at `prepare_runtime_hooks` (not via Redis).
- **Topology:** N nodes behind LB is target only; no HA failover designed or validated (T14c, needs design).
- **State:** rate/budget snapshots merge-on-load/persist over the shared Postgres store (T14a, done): sequential cross-node visibility is exact; concurrent increments are bounded-loss (max-merge, bounded undercount — accepted risk).
- **Current state:** Postgres adapter + migrations validated single-node live (`scripts/validate_postgres.sh` passes; Compose `--profile s2` gateway boots against Postgres healthy). Redis SSE fan-out (T14b) is opt-in via `GATEWAY_REDIS_URL` (implemented, live-proven; unset/down ⇒ node-local events with a warning logged, observability only); multi-node HA semantics are **not implemented**. There is no designed degraded mode for store outages: a store outage is fail-closed startup bail + 503s (`fail_closed` knob). Atomic cross-node counters, approval-eviction protocol, concurrent audit-tail contention, and HA failover are T14c (needs design).

### 2.3 Docker / compose (skeleton/prep)

- **Files:** `docker/compose.yml`, `docker/Dockerfile.gateway` (distroless), `docker/Dockerfile.dashboard` (nginx-unprivileged), `docker/scopegate.toml` (secure-by-default template)
- **Compose behavior (current):** gateway image builds the real release binary (`cargo build --locked --release -p gateway`, build fails if the binary is missing — no placeholder) and runs non-root on distroless with a built-in `--healthcheck`; dashboard serves the static Vite build via nginx. Postgres/Redis run only under `--profile s2` (Redis is used for optional SSE fan-out only when `GATEWAY_REDIS_URL` is set, e.g. `redis://redis:6379`; unset by default, gateway does not require it). Verified healthy 2026-12-17 (default + S2 stacks).
- **Config/secrets:** mount config read-only; inject secrets via env/file/vault adapter refs when implemented (never commit raw secrets).
- **Ports:** gateway exposed on `8080`, dashboard on `3000`.
- **Bring-up:** `docker compose -f docker/compose.yml up --build`
- **Caveat:** gateway HTTP routes exist in code, but runtime behavior/endpoints may be limited depending on image/build and missing integrations; treat probes and flows as evidence-gathering, not readiness proof.

### 2.4 Configuration and preflight (planned)

- **Config:** `scopegate.toml` + environment overrides (see `scopegate.toml.example`; schema/loader not finalized).
- **Policies:** example policies under `policies/examples/` are illustrative only.
- **Preflight (planned):** config/policy checks before rollout; pin policy versions and keep rollback artifact/version ready.

#### Gateway config knobs (`[gateway]`)

Current real knobs (from `scopegate.toml.example`; env aliases accepted):

| Knob | Meaning | Status |
|------|---------|--------|
| `egress_policy` | `require_approval_on_conflict` (default/fail-closed) \| `block_on_conflict` | Present in example config; runtime wiring partial |
| `listen_addr` | HTTP listen address, default `127.0.0.1:8080` (env `GATEWAY_ADDR`) | Implemented |
| `store_backend` / `store_database_url` | `memory` \| `sqlite_wal` \| `sqlite` \| `postgres` + DB URL | Optional SQLite wired; guarantees unproven |
| `fail_closed` | Fail closed on audit/store/policy/token errors | `true` default; intent present, end-to-end unproven |
| `persist_audit_events`, `sync_revocations_from_store`, `use_approval_store`, `enable_rate_limit_state` | Runtime hooks/limits | Preview toggles, conservative defaults |

Additional implemented knobs (env names shown; TOML keys accepted where noted):

| Knob | Intended meaning | Status |
|------|------------------|--------|
| `dry_run` (`GATEWAY_DRY_RUN`) | Log what would be blocked without blocking (PRD F13) | Implemented; default `false` (enforce). Non-policy errors (audit append, malformed input, store errors) still fail closed |
| `audit_algorithm` (`GATEWAY_AUDIT_ALGORITHM`) | Hash-chain algorithm selection | Implemented; `sha256` default (tamper-evident), `fnv` opt-in legacy non-cryptographic (see docs/SECURITY_AUDIT.md) |
| `biscuit_root_public_key` (`GATEWAY_BISCUIT_ROOT_PUBLIC_KEY`) | Biscuit root verification key (public only; gateway is verify-only) | Implemented for encoded-token verification; plain-JSON token path retained for tests/preview |

See `scopegate.toml.example` for the full example. Mount config read-only in Docker; inject secrets via env/file (never commit raw secrets).

### 2.5 Operator CLI (`scopegatectl`)

A local client for a running gateway lives in `crates/cli/`. It links no gateway internals and can only change state through the documented approval-resolution endpoint.

```bash
cargo build -p scopegate-ctl
./target/debug/scopegatectl status
./target/debug/scopegatectl tasks
./target/debug/scopegatectl approvals list --status pending
./target/debug/scopegatectl approvals resolve <id> approve   # or deny / timeout
./target/debug/scopegatectl audit list --limit 10
./target/debug/scopegatectl audit verify
./target/debug/scopegatectl policies
./target/debug/scopegatectl tui
```

Options: `--url` / `SCOPEGATE_URL` (default `http://127.0.0.1:8080`) and `--token` / `SCOPEGATE_TOKEN`. The TUI is a btop/abtop-style dashboard with readiness/audit-chain gauges and traffic sparklines from `/metrics` (raw Prometheus text); keys: `Tab`/`←→` views, `j`/`k`/`↑↓` select, `r` refresh, `a`/`d`/`x` resolve, `t` theme, `q` quit. It requires an interactive terminal; one-shot commands do not.

**Ops caveat:** CLI output is a live read of preview surfaces. It is not validation, enforce-mode evidence, or a sign-off artifact. A failing `audit verify` should be handled as a fail-closed integrity signal, not silently retried away.

### 2.6 Start / stop the gateway

**Local (cargo, SQLite S1 preview):**

```bash
# Start (Terminal 1)
./scripts/run_sqlite_demo.sh
# or manually:
# GATEWAY_STORE_BACKEND=sqlite_wal GATEWAY_DATABASE_URL=sqlite://./.scopegate/scopegate.db cargo run -p gateway

# Verify
curl -fsS http://127.0.0.1:8080/healthz

# Stop
Ctrl+C   # in the gateway terminal
```

State: `.scopegate/scopegate.db` (SQLite WAL) by default; in-memory store is the fallback default.

**Docker (compose, preview):**

```bash
# Start
docker compose -f docker/compose.yml up --build
# gateway → http://localhost:8080, dashboard → http://localhost:3000

# Stop
docker compose -f docker/compose.yml down
```

Mounts `docker/scopegate.toml` read-only (secure-by-default: permits nothing until rules/Cedar are configured) and persists SQLite state in the `gateway-data` volume. Postgres + Redis run only under `--profile s2`; Redis is used for optional SSE fan-out only when `GATEWAY_REDIS_URL` is set (e.g. `redis://redis:6379`), otherwise SSE is node-local in-process. If Redis is set but down, the gateway warns and local SSE continues (observability only; no replay/durability).

**Stop safety:** the gateway is single-node by default (S1); stop before any config/store change, restart after. No graceful-drain or multi-node shutdown is implemented yet.

## 3. Health, readiness, and rollback notes (partial)

| Endpoint | Purpose | Current behavior (factual) | Ops note |
|----------|---------|----------------------------|----------|
| `/healthz` | Liveness | Implemented in gateway HTTP server (`server.rs`/`api.rs`) | Use as basic liveness probe; does not prove full enforcement/runtime correctness. |
| `/readyz` | Readiness | Implemented with store/broker readiness checks in current wiring; may return unavailable/fail-closed reasons | Gate traffic on 200/ready semantics when meaningful; readiness criteria will evolve with durable deps. |
| `/metrics` | Prometheus scrape | Implemented (Prometheus text exposition from in-process metrics) | Metrics set/schemas are limited/scaffold-level; do not assume production coverage. |

#### 3.1 Admin API endpoints (`/v1/*`)

| Endpoint | Methods | Purpose | Current status |
|----------|---------|---------|----------------|
| `/v1/tasks` | GET, POST | List / mint task capability tokens | Wired to store-backed paths where available |
| `/v1/tasks/:id` | GET | Get a task | Implemented |
| `/v1/tasks/:id/revoke` | POST | Revoke a task | Implemented |
| `/v1/approvals` | GET, POST | List / create approvals | Implemented; timeout = deny |
| `/v1/approvals/:id` | GET | Get an approval | Implemented |
| `/v1/approvals/:id/resolve` | POST | Approve / deny / timeout an approval (only mutating CLI op) | Implemented via broker |
| `/v1/audit` | GET, POST | Query / append audit events | Query + store-backed append |
| `/v1/audit/verify` | GET | Verify the store-backed hash chain | Implemented; fails closed on unavailable/invalid chain |
| `/v1/policies` | GET, POST | Manage policy versions | Implemented (minimal) |
| `/v1/stream` | GET | SSE live events for the dashboard | Implemented |

Contracts/behavior may evolve; treat as preview surfaces, not stable APIs.

#### 3.2 MCP endpoint (`/mcp`)

Agents connect here with a task token in the `Authorization` header. Implemented as minimal JSON-RPC dispatch (`initialize`, `ping`, `tools/list`, local `gateway.health` tool, pool-forwarding abstractions when configured) with fail-closed behavior on unsupported/denied paths. **Not** a full `rmcp` runtime or complete upstream MCP execution/proxy.

**Rollback/release-gate intent (PRD-aligned, future):** health check fails twice, deny-rate anomaly vs baseline, or audit verify fails. Treat audit integrity failures as high severity and preserve evidence.

**Rollback/release-gate intent (PRD-aligned, future):** health check fails twice, deny-rate anomaly vs baseline, or audit verify fails.
- **Audit integrity failure:** high-severity incident; preserve evidence and fail closed if integrity cannot be assured.
- **Audit store unavailable:** expected default reject calls (fail closed). Restore durability before resuming traffic.

## 4. Common operations (target procedures)

### 4.1 Policy management (planned)
- Validate/check policies in CI/runtime tooling when available.
- Roll out pinned policy versions; support rollback to previous active version.
- Use dry-run/preview before tightening/loosening enforcement.

### 4.2 Task/token operations (planned)
- Mint root task token, attenuate child tokens, revoke task/subtree.
- Verify attenuation, expiry, budget, and revocation propagation (especially across restarts/S1→S2 migration).
- **Current core primitive:** in-memory token attenuation/expiry/budget/revocation checks exist in `crates/core` (non-Biscuit, unintegrated).

### 4.3 Approvals (planned)
- Monitor pending approval queue (age/volume). Timeout behavior = **deny**.
- Resolve approvals idempotently via Admin API/UI.
- **S1 target:** node-local/in-process unless persisted; restart may error in-flight calls.
- **S2 current:** approvals/revocations propagate via Postgres poll at `prepare_runtime_hooks`; SSE/dashboard events are node-local in-process broadcast by default, with T14b opt-in Redis pub/sub fan-out for SSE only when `GATEWAY_REDIS_URL` is set (origin-deduped, observability only, live-proven; unset/down ⇒ node-local events, warning logged; no replay/durability).
- **Current primitive:** broker approval status models timeout-as-deny; no approval service/persistence.

### 4.4 Audit (planned/current)
- Query/export audit records; correlate by audit seq/trace IDs.
- `GET /v1/audit/verify` is available for store-backed hash-chain verification (fails closed on unavailable store or invalid chain per config/fail-closed behavior).
- Audit append should be durable before returning tool results in normal path.
- **Current primitives/state:** `core::audit` FNV-1a hash-chain append/verify (non-cryptographic, in core) plus `store` hash-chained audit append/verify for in-memory and SQLite-backed stores; optional SQLite gateway wiring exists, but end-to-end durable append-before-return guarantees and persisted/runtime verification evidence are not fully proven.

## 5. Monitoring and alerts (M6 planned)

**Signals (target):**
- Metrics: calls by decision, decision latency, approvals pending, upstream errors, audit lag/write failures, circuit state, rate-limit/taint outcomes.
- Traces: per-call spans (verify, policy, approval wait, broker/pool/upstream, audit).
- Logs: structured JSON with correlation IDs (e.g. audit seq/trace).

**Suggested alerts (target):** deny-rate spike vs baseline, audit write failures, approval queue age threshold, audit chain verification failure, sustained readiness failures.

> No metrics/tracing/alerts are implemented yet.

## 6. Incident response (target guidance)

### 6.1 Audit integrity failure (`audit verify` fails)
1. Treat as high-severity integrity incident; stop relying on affected segment.
2. Preserve evidence (logs, DB snapshots/backups, chain-head anchors if published).
3. Fail closed if integrity cannot be assured per policy/config.
4. Escalate per security process; rotate credentials/tokens if compromise suspected.

### 6.2 Deny-rate anomaly / suspected attack
1. Inspect decision reasons, task IDs, tool targets, taint/approval patterns (when available).
2. Revoke affected task trees if needed.
3. Tighten policy or use dry-run analysis without weakening safety controls.
4. Capture benchmark/forensic artifacts and follow up.

### 6.3 Audit store unavailable
- **Target:** reject calls (fail closed). Restore store durability before resuming traffic.
- **S1 checks (future):** filesystem/volume, WAL/locks, disk-full.
- **S2 checks (future):** Postgres availability/migrations/lag/pool saturation. No designed degraded mode exists: a store outage is fail-closed startup bail + 503s. Redis is used only for optional SSE fan-out when `GATEWAY_REDIS_URL` is set (approvals/revocations still propagate via Postgres, not Redis); if Redis is down the gateway warns and local SSE continues, so check Redis/`GATEWAY_REDIS_URL` only for missing cross-node dashboard events, not for enforcement symptoms.

### 6.4 Node crash / restart during in-flight calls
- In-flight calls may error on reconnect.
- Pending approvals should survive in persistent store (target); verify queue/state after restart.
- In S2, drain/shift traffic and only serve after readiness is healthy.

## 7. Backup, restore, and rollback (target)

- **Policy rollback:** redeploy previous artifact and/or roll back active policy version (when implemented).
- **S1 backups:** consistent snapshot/copy of SQLite DB + WAL; verify restore and audit-chain verification on restored data.
- **S2 backups:** Postgres backups/PITR per platform policy; include schema/version compatibility checks. Single-node Postgres is validated incl. T13 parity + a backup/restore drill (scripted in `scripts/postgres_backup_restore_drill.sh`; evidence `e2e/logs/20261218T143004Z-postgres-drill/`). PITR and multi-node restore are not validated.
- **Restore verification:** health/readiness, audit verify, and minimal policy/approval smoke flow before reopening traffic.

## 8. Release operations / CI notes

- **Versioning (planned):** SemVer (e.g. `v0.1.0` initial tag).
- **Release gates (planned):** CI green, benchmark passes, fresh-machine compose test, security/audit checks clean.
- **Current CI:** `.github/workflows/rust-ci.yml` runs fmt, clippy (`-D warnings`), tests (default + all-features); `cargo-audit`/`cargo-deny` steps are best-effort (`continue-on-error`, skipped if tools absent) — run them locally per `docs/SECURITY_AUDIT.md` (advisories currently fail by design). Scaffold checks run bench baseline, dashboard build, and SDK typechecks.
- **Verification note (2026-12-17):** fmt pass / clippy pass / tests 517 default + 541 all-features pass, bench 38p/7xf unconfigured, dashboard build + Playwright pass. Use `scripts/check_rust_toolchain.sh` (and `CHECK_RUST_RUN=1` when appropriate) to capture reproducible CI-parity evidence.
- **E2E/scripts:** `./e2e/demo_flow.sh` and `scripts/*` run real cargo/gateway/bench-oriented steps where possible and capture logs; failures may still occur due to incomplete runtime behavior/integrations.

## 9. Known gaps (operational)

- Gateway HTTP/admin/MCP-dispatch routes exist with wired enforcement on key paths (Biscuit verify, Cedar, taint, approvals, broker injection), but full `rmcp` front/pool upstream execution, production secret adapters (auth/secret rotation; vault `https://` is supported), and durability/append-before-return guarantees across all paths remain unproven. Single-node Postgres is validated incl. T13 parity + backup/restore drill (`e2e/logs/20261218T143004Z-postgres-drill/`); multi-node S2 is not — SSE/dashboard events are node-local by default; T14b Redis pub/sub fan-out is opt-in via `GATEWAY_REDIS_URL` (origin-deduped, observability only, live-proven; unset/down ⇒ node-local events with a warning, no replay/durability), and there is no designed degraded mode (store outage = fail-closed startup bail + 503s).
- S1 validation is partial (evidence artifacts exist; no sign-off bundle); single-node Postgres backup/restore drill is executed with evidence in `e2e/logs/20261218T143004Z-postgres-drill/` (script `scripts/postgres_backup_restore_drill.sh`; see also `crates/store/migrations/README.md`), but multi-node S2/shared-state HA is not validated. T14 is split: T14a rate/budget snapshot merge over the shared Postgres store (done; sequential-exact, concurrent bounded undercount — accepted risk), T14b Redis pub/sub SSE fan-out via `GATEWAY_REDIS_URL` (implemented opt-in, live-proven ``e2e/logs/20261218T150211Z-redis-sse-fanout/``; origin-deduped, observability only, never enforcement; unset/down ⇒ node-local events, warning logged; no replay/durability), T14c atomic cross-node counters/approval-eviction/audit-tail contention/HA failover/degraded-mode (needs design; no designed degraded mode today). No alerting or on-call/escalation process finalized.
- Config/policy schemas and runtime loaders are not finalized/validated; observability/rate-limit/taint controls need hardening and evidence.
- **Accepted risk — mutation/audit non-atomic:** task revoke / approval resolve / policy upsert commit the mutation before the audit append; an append failure with `fail_closed=true` returns 503 without rolling back the mutation, while `fail_closed=false` falls through to success. Detect with `GET /v1/audit/verify`.

## 10. References

- [PRD](./PRD.md)
- [Architecture](./architecture.md)
- [Threat model](./threat-model.md)
- [Status](./STATUS.md)
- [ADRs](./adr/README.md)
