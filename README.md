# ScopeGate

Least-privilege MCP gateway for AI agents (Rust workspace). **Preview core merged to `main`; not production-ready and no security/release sign-off.**

ScopeGate sits between AI agents and upstream MCP tools. It verifies Biscuit capability tokens, evaluates Cedar policy, runs taint checks, enforces approvals, injects/redacts secrets through a credential broker, and appends hash-chained audit entries before returning results.

> **Status:** Preview. See `SECURITY.md` — do not treat this repository as production-hardened or security-audited. Enforcement, durable audit, and S2/HA are incomplete.

## Quickstart

### Prerequisites

- Rust toolchain (see `rust-toolchain.toml`)
- Python 3 + `pytest` (attack bench)
- Node + npm (dashboard; optional)
- Docker + Docker Compose (optional; one-container demo)

### 1. Build

```bash
cargo build -p gateway --release
cargo build -p scopegate-ctl --release
```

Binary: `target/release/gateway`, `target/release/scopegatectl`.

### 2. Run the gateway (local, SQLite preview)

```bash
./scripts/run_sqlite_demo.sh
```

Gateway: `http://127.0.0.1:8080`. Stop with `Ctrl+C`.

Manual equivalent:

```bash
GATEWAY_STORE_BACKEND=sqlite_wal \
GATEWAY_DATABASE_URL=sqlite://./.scopegate/scopegate.db \
cargo run -p gateway
```

### 3. Verify it's up

```bash
curl -s http://127.0.0.1:8080/healthz
curl -s http://127.0.0.1:8080/readyz
curl -s http://127.0.0.1:8080/metrics | head
```

### 4. Operator CLI (`scopegatectl`)

```bash
./target/debug/scopegatectl status
./target/debug/scopegatectl tasks
./target/debug/scopegatectl policies
./target/debug/scopegatectl audit list --limit 10
./target/debug/scopegatectl audit verify
./target/debug/scopegatectl tui   # interactive terminal; q to quit
```

Global flags: `--url` / `SCOPEGATE_URL` (default `http://127.0.0.1:8080`) and `--token` / `SCOPEGATE_TOKEN`. The CLI is a client only — it talks to the v1 HTTP API.

### 5. Docker (optional)

```bash
docker compose -f docker/compose.yml up --build
# gateway → http://localhost:8080  dashboard → http://localhost:3000
docker compose -f docker/compose.yml down
```

Mounts `docker/scopegate.toml` read-only (secure-by-default: permits nothing until rules/Cedar are configured). Postgres + Redis run only under `--profile s2`.

## What's in the box

- `crates/gateway` — Axum HTTP/MCP-dispatch server (`/healthz`, `/readyz`, `/metrics`, `/v1/*`, `/mcp`)
- `crates/core` — Biscuit tokens, Cedar policy, taint, audit, rate-limit primitives
- `crates/broker` — credential broker (upstream secrets injected at call time, never exposed to the agent)
- `crates/store` — SQLite WAL (default), Postgres, in-memory store adapters
- `crates/mcp-pool` / `crates/mcp-front` — MCP client pool and dispatch front
- `crates/cli` — `scopegatectl` operator CLI with one-shot commands and ratatui TUI
- `dashboard/` — Vite + React + TypeScript dashboard (timeline, approvals, tasks, policies)
- `sdk/python` / `sdk/ts` — preview HTTP/MCP clients
- `docker/` — distroless gateway image, nginx-unprivileged dashboard image, production Compose

## Local checks

```bash
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all --all-features
```

Dashboard:

```bash
cd dashboard && npm ci && npm run build && cd ..
```

Attack bench:

```bash
python3 -m pytest bench -q
```

## Documentation

- [`docs/QUICKSTART.md`](docs/QUICKSTART.md) — 5-minute quickstart (local + Docker)
- [`docs/RELEASE.md`](docs/RELEASE.md) — release plan, artifacts, tag strategy
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — how to contribute
- [`SECURITY.md`](SECURITY.md) — security policy and reporting
- [`crates/cli/README.md`](crates/cli/README.md) — `scopegatectl` CLI/TUI usage
- [`sdk/python/README.md`](sdk/python/README.md) — Python SDK
- [`sdk/ts/README.md`](sdk/ts/README.md) — TypeScript SDK

## License

MIT — see [`LICENSE`](LICENSE).
