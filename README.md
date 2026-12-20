# ScopeGate

Least-privilege MCP gateway for AI agents (Rust workspace). **S1 preview core merged to `main` (PR #3); not production-ready and no security/release sign-off.** The `v0.1.0` tag and published release artifacts are still pending — see [`docs/RELEASE.md`](docs/RELEASE.md).

> **Verification (merged `main`, 2026-12-17):** `cargo fmt --all --check` and `cargo clippy --all-targets --all-features -- -D warnings` **green**; `cargo test --all` **517 passed** and `cargo test --all --all-features` **541 passed** (CI green on PR #3). Bench baseline **38 passed, 7 xfailed** unconfigured; live matrix evidence (baseline 45/0, dryrun/enforce 44/1 with the injection seed denied at the policy gate) in [`docs/BENCHMARK_RESULTS.md`](docs/BENCHMARK_RESULTS.md) — evidence only, not an enforced-block claim. Dashboard `npm run build` **green**; Playwright axe WCAG 2.1 AA + keyboard tests **pass** locally. Docker images build; default Compose stack and `--profile s2` (gateway+Postgres) stacks verified healthy.
>
> **Security gate:** `cargo audit` reports **0 vulnerabilities** (1 unmaintained-crate warning: `chrono`, no fix available; `sqlx` 0.9 cleared `libsqlite3-sys`/`rsa`, `biscuit-auth` 7 cleared `curve25519-dalek`, `rmcp` 3.15 cleared both `rmcp` advisories) — details in [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md). `cargo deny` licenses/bans/sources/advisories pass, and both run as blocking steps in the required `rust` CI check. Do not treat this preview as production-ready (no security sign-off yet).
>
> **Historical evidence:** captured sqlite+stdio proof/restart artifacts under [`e2e/logs/`](e2e/logs/) (index: [`e2e/FINAL_S1_EVIDENCE.md`](e2e/FINAL_S1_EVIDENCE.md)). Runtime endpoint evidence only; not S1/S2 validation or sign-off.

## Architecture at a glance

**Target design** — least privilege enforced at the MCP tool boundary (`docs/architecture.md:7-24`):

```mermaid
flowchart LR
    A["Agent / MCP client"] --> F["MCP Server Front"]
    F --> T["AuthN<br/>Biscuit"]
    T --> P["Policy<br/>Cedar"]
    P --> Taint["Taint check"]
    Taint -->|allow| BR["Credential Broker"]
    Taint -->|require approval| AP["Approval Service<br/>pause / resume"]
    AP -->|approved| BR
    BR --> Pool["MCP Client Pool"]
    Pool --> UP["Upstream MCP tools"]
    F --> Aud["Audit Writer<br/>hash chain"]
    Pool --> Aud
    AP --> ST[("Store<br/>SQLite to Postgres")]
    T --> ST
    Aud --> ST
    ST --> API["Admin API"]
    API --> UI["Dashboard / SDKs / Ops"]
```

**Current implementation** — partial wiring; the diagram shows what is actually reachable today (`docs/architecture.md:11-20`):

```mermaid
flowchart LR
    Client["CLI / SDK / Dashboard"] --> GW["gateway (axum :8080)"]
    GW --> R["/v1/* admin API"]
    GW --> M["/mcp dispatch + broker injection"]
    GW --> E["/v1/stream SSE"]
    R --> L["lifecycle.rs (8 stages)"]
    M --> G["fail-closed gates<br/>Biscuit verify · Cedar · taint · approvals"]
    L --> Core["core primitives<br/>token / policy / taint / audit / rate"]
    G --> Core
    G --> Br["broker<br/>approvals + secret injection/redaction"]
    G --> Pool["mcp-pool<br/>stdio / http / rmcp seams"]
    L --> ST[("Store trait")]
    G --> ST
    ST --> Mem[("in-memory")]
    ST --> Sqlite[("SQLite WAL (Docker default)")]
    ST --> Pg[("Postgres (single-node validated)")]
```

**Target request lifecycle** — audit is appended before the result returns (`docs/architecture.md:83-95`); that guarantee is not proven end-to-end across all runtime paths (`docs/STATUS.md:30-35`):

```mermaid
sequenceDiagram
    participant Agent
    participant GW as gateway /mcp
    participant Core as core primitives
    participant Broker
    participant Store
    participant Upstream as upstream MCP tool
    Agent->>GW: tools/call + task token
    GW->>Core: verify token, rate/budget, taint, policy
    Core-->>GW: allow / require approval / deny
    alt require approval
        GW->>Broker: pause; wait for resolution
        Broker-->>GW: approved / denied / timeout (= deny)
    end
    GW->>Broker: inject secret; scrub agent-visible result
    GW->>Upstream: forward via pool
    Upstream-->>GW: result
    GW->>Store: append hash-chained audit (before return)
    Store-->>GW: persisted
    GW-->>Agent: redacted result
    Note over GW,Store: Fail-closed intent; durable append-before-return and crypto audit are not proven end-to-end.
```

## Quickstart (local S1-style preview)

**Prereqs:** Rust toolchain (`rust-toolchain.toml`), Python 3, Node/npm, optional `curl`.

```bash
# 1) Baseline checks
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all
cargo test --all --all-features
python3 -m pytest bench -q              # 38 passed, 7 xfailed unconfigured (see docs/BENCHMARK_RESULTS.md)
python3 -m py_compile sdk/python/src/scopegate_sdk/__init__.py
cd dashboard && npm ci && npm run build && cd ..

# 2) Run HTTP gateway with SQLite (preview)
./scripts/run_sqlite_demo.sh
# or: cargo build -p gateway && GATEWAY_STORE_BACKEND=sqlite_wal SCOPEGATE_DATABASE_URL=sqlite:///./.scopegate/scopegate.db cargo run -p gateway

# 3) Basic probes (separate shell)
curl -s http://127.0.0.1:8080/healthz
curl -s http://127.0.0.1:8080/readyz
curl -s http://127.0.0.1:8080/metrics | head

# 4) MCP stdio mode (preview)
# GATEWAY_CONFIG=./scopegate.toml.example cargo run -p gateway -- --stdio

# 5) Docker (production-style images; see docs/QUICKSTART.md + docs/RELEASE.md)
docker compose -f docker/compose.yml up --build
# gateway → http://localhost:8080, dashboard → http://localhost:3000
# S2 profile (gateway + Postgres): add --profile s2 and set GATEWAY_STORE_BACKEND=postgres + GATEWAY_DATABASE_URL + POSTGRES_PASSWORD
```

Config/examples: `scopegate.toml.example` (local demo), `docker/scopegate.toml` (production image, secure-by-default), `policies/examples/`. Dashboard: `VITE_API_BASE_URL=http://127.0.0.1:8080` (`dashboard/.env.example`), `npm run dev` (live API/SSE with fallback). SDKs: `sdk/python`, `sdk/ts` (preview HTTP/MCP clients). Full walkthrough: [`docs/QUICKSTART.md`](docs/QUICKSTART.md).

## Operator CLI — `scopegatectl`

A small client for a running gateway (`crates/cli/`). It talks only to the documented v1 HTTP API and links no gateway internals, so it cannot bypass a fail-closed check. Full usage: [`crates/cli/README.md`](crates/cli/README.md).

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

Global options: `--url` / `SCOPEGATE_URL` (default `http://127.0.0.1:8080`) and `--token` / `SCOPEGATE_TOKEN`.

`scopegatectl tui` is a btop/abtop-style full-screen dashboard: live header, readiness and audit-chain gauges, traffic sparklines from the gateway's Prometheus counters, colour-coded tables, and three themes. Keys: `Tab`/`←→` switch views, `j`/`k`/`↑↓` select, `r` refresh, `a`/`d`/`x` resolve the selected approval, `t` cycle theme, `q` quit. It requires an interactive terminal; the one-shot commands work anywhere.

The only state the CLI changes is an approval resolution through `POST /v1/approvals/:id/resolve`. Treat its output as preview tooling against a preview gateway — not a security or sign-off surface.

## Demo & evidence commands

```bash
# Managed sqlite API/MCP/bench evidence capture (best-effort)
./e2e/capture_live_evidence.sh
# E2E_LOG_DIR=./e2e/logs/s1-evidence SCOPEGATE_CONFIG=./scopegate.toml.example ./e2e/capture_live_evidence.sh
# E2E_SQLITE=1 E2E_API_FLOW=1 E2E_MCP_FLOW=1 E2E_BENCH_LIVE=1 E2E_BENCH_MODES=all ./e2e/demo_flow.sh

# Sqlite+stdio live + restart evidence helper (captures phase1/phase2 artifacts)
./scripts/run_sqlite_stdio_restart_evidence.sh
```

Typical artifacts: `evidence-manifest.json` / `manifest.json`, API/MCP request-response/meta, gateway logs, audit verify probes, optional bench outputs under `E2E_LOG_DIR/bench/<mode>/`. Treat all artifacts as **evidence, not validation/sign-off**. See [`e2e/README.md`](e2e/README.md), [`docs/runbook.md`](docs/runbook.md).

## Status snapshot (preview)

- **Workspace:** `crates/{core,gateway,mcp-front,mcp-pool,broker,store,cli}`. Axum gateway exposes ops/admin/MCP-dispatch routes (`/healthz`, `/readyz`, `/metrics`, `/v1/tasks*` incl. `/:id/attenuate`, `/v1/approvals*`, `/v1/audit*` incl. `/anchor`, `/v1/policies`, `/v1/stream`, `/mcp`) with fail-closed behavior on key paths; `/mcp` dispatch is minimal JSON-RPC (not a full `rmcp` server front), with Biscuit verification, Cedar policy (initialized at startup + decision cache), taint checks, approvals, and broker secret injection wired in.
- **Store:** SQLite WAL is the Docker default (URL needs `?mode=rwc` to create); Postgres adapter validated single-node (migrations, audit chain, restart continuity via `scripts/validate_postgres.sh`); in-memory remains the bare-binary fallback. Durable append-before-return across *all* paths is still not proven end-to-end.
- **Bench/SDKs/dashboard:** 38p/7xf unconfigured baseline; live matrix evidence in [`docs/BENCHMARK_RESULTS.md`](docs/BENCHMARK_RESULTS.md) (enforce mode denies at the policy gate; injection seed-denial caveat documented). Dashboard (Hiregram Dark Prestige + glass components + SVG icons) builds and passes Playwright axe/keyboard checks locally. SDK static checks pass in CI.
- **Operator CLI:** `crates/cli` (`scopegatectl`) provides one-shot inspection/approval commands and a btop/abtop-style TUI over the v1 API; client only, no gateway enforcement logic.
- **Source of truth:** [`docs/STATUS.md`](docs/STATUS.md), [`docs/architecture.md`](docs/architecture.md), [`docs/RELEASE.md`](docs/RELEASE.md), [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md).

## Remaining gaps & limitations

- **No sign-off / production readiness:** no security sign-off, no hosted demo, no published release artifacts yet (tag `v0.1.0` exists on the snapshot; publishing images/binaries/checksums is pending — see [`docs/RELEASE.md`](docs/RELEASE.md)). `cargo audit` reports 0 vulnerabilities (1 unmaintained warning: `chrono`) — see [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md). All reachable advisories are cleared (`sqlx` 0.9, `biscuit-auth` 7, `rmcp` 3.15); TLS termination and external sign-off remain open.
- **Durability/restart not fully proven:** captured restart evidence is a persistence signal only; restart-safe approvals/state across all scenarios, append-before-return audit across all runtime paths, and production store behavior remain unverified end-to-end.
- **Capability gaps (current source):** taint propagation, cross-task isolation, tool pinning/drift, and secret redaction are wired with tests, but live end-to-end enforcement proof is incomplete (see bench caveat above); manifest/schema pinning and approval workflows remain preview-grade.
- **Incomplete runtime/security integrations:** Biscuit verification/attenuation and Cedar evaluation are wired (gateway is verify-only; key custody/rotation ops are out of scope), but full `rmcp` front↔pool↔upstream execution/streamable HTTP, production vault/KMS adapters with auth/secret rotation (the resolver now supports `https://` with rustls cert verification; invalid URLs, request failures, and untrusted certs fail closed), native gateway TLS serving (TLS terminates at a reverse proxy), multi-node Postgres/Redis S2/HA and load sign-off, and OTel export remain incomplete. Cryptographic audit is the default (`sha256`); explicit `audit_algorithm=fnv` stays available for legacy compatibility.
- **Non-goals (preview):** not an agent framework/LLM planner, not prompt-injection classification, not upstream MCP hosting, not multi-tenant SaaS/billing, not OS sandbox replacement, not broad non-MCP protocol support.

## Documentation

- [`docs/STATUS.md`](docs/STATUS.md) — implementation & verification snapshot
- [`docs/QUICKSTART.md`](docs/QUICKSTART.md) — 5-minute quickstart (local + Docker)
- [`docs/RELEASE.md`](docs/RELEASE.md) — v0.1.0 release plan, artifacts, tag strategy
- [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md) — dependency audit + reachability (0 remaining vulnerabilities)
- [`docs/BENCHMARK_RESULTS.md`](docs/BENCHMARK_RESULTS.md) — bench/load evidence snapshots (not sign-off)
- [`docs/architecture.md`](docs/architecture.md) — component mapping & gaps
- [`docs/runbook.md`](docs/runbook.md) — ops/evidence notes (preview)
- [`crates/cli/README.md`](crates/cli/README.md) — `scopegatectl` CLI/TUI usage
- [`docs/PRD.md`](docs/PRD.md) — target design (aspirational; drift applies)
- [`docs/threat-model.md`](docs/threat-model.md), [`docs/RELEASE_READINESS.md`](docs/RELEASE_READINESS.md), [`docs/migration.md`](docs/migration.md), [`docs/MIGRATION_MAP.md`](docs/MIGRATION_MAP.md)
- [`CONTRIBUTING.md`](CONTRIBUTING.md), [`SECURITY.md`](SECURITY.md)

## License

MIT — see [`LICENSE`](LICENSE).
