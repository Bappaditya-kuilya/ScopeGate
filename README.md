# ScopeGate

Least-privilege MCP gateway for AI agents (Rust workspace). **Preview core merged to `main`; not production-ready and no security/release sign-off.**

ScopeGate sits between AI agents and upstream MCP tools. It verifies signed Biscuit task tokens (when configured), evaluates typed permit/forbid policy rules from config or the active store policy, runs taint checks, enforces four-eyes approvals, injects/redacts secrets at the transport edge through a credential broker, and appends hash-chained audit entries before returning results.

Tokens are issued offline via `scopegatectl token issue` (the gateway holds the root **public** key only, never the private key). The default audit chain is SHA-256 hash-chained (tamper-evidence only); an HMAC keyed variant is available via config.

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
export SCOPEGATE_ADMIN_TOKEN="$(openssl rand -hex 32)"
export SCOPEGATE_TOKEN="$SCOPEGATE_ADMIN_TOKEN"   # used by scopegatectl
./scripts/run_sqlite_demo.sh
```

Gateway agent plane: `http://127.0.0.1:8080`; admin plane: `http://127.0.0.1:8081`. Stop with `Ctrl+C`. `/v1/*` and `/metrics` on the admin plane require `Authorization: Bearer $SCOPEGATE_ADMIN_TOKEN`; without a configured token they return 503, and the gateway refuses to start on a non-loopback address without a token.

Manual equivalent:

```bash
GATEWAY_STORE_BACKEND=sqlite_wal \
GATEWAY_DATABASE_URL=sqlite://./.scopegate/scopegate.db \
SCOPEGATE_ADMIN_TOKEN=<token> \
cargo run -p gateway
```

### 3. Verify it's up

```bash
curl -s http://127.0.0.1:8080/healthz
curl -s http://127.0.0.1:8080/readyz
curl -s -H "Authorization: Bearer $SCOPEGATE_ADMIN_TOKEN" http://127.0.0.1:8081/metrics | head
```

### 4. Operator CLI (`scopegatectl`)

```bash
./target/release/scopegatectl status
./target/release/scopegatectl tasks
./target/release/scopegatectl policies
./target/release/scopegatectl audit list --limit 10
./target/release/scopegatectl audit verify
./target/release/scopegatectl tui   # interactive terminal; q to quit
```

Global flags: `--url` / `SCOPEGATE_URL` (default `http://127.0.0.1:8081`, the admin plane) and `--token` / `SCOPEGATE_TOKEN` (the admin bearer token from `SCOPEGATE_ADMIN_TOKEN`). The CLI is a client only — it talks to the v1 HTTP API.

### 5. Docker (optional)

```bash
export SCOPEGATE_ADMIN_TOKEN="$(openssl rand -hex 32)"   # required for /v1/* and container bind
docker compose -f docker/compose.yml up --build
# gateway agent → http://127.0.0.1:8080  admin → http://127.0.0.1:8081  dashboard → http://localhost:3000
docker compose -f docker/compose.yml down
```

Mounts `docker/scopegate.toml` read-only (secure-by-default: permits nothing until rules are configured). The gateway host port is bound to `127.0.0.1` only; put a TLS reverse proxy in front for remote access. Postgres + Redis run only under `--profile s2`. The compose default audit hash algorithm is `sha256`. The dashboard image is a static preview: its `/v1/*` calls now need an `Authorization: Bearer` header, so use an auth-injecting reverse proxy (tokens are deliberately not baked into the dashboard image).

## What's in the box

- `crates/gateway` — Axum HTTP/MCP-dispatch server (`/healthz`, `/readyz`, `/metrics`, `/v1/*`, `/mcp`); agent plane on `:8080`, admin plane on `:8081` (loopback default; `/v1/*` and `/metrics` require the admin bearer token)
- `crates/core` — Biscuit tokens, typed policy rules, taint, audit, rate-limit primitives; Cedar policy engine adapter (compiled when `cedar_policy` config is set)
- `crates/broker` — credential broker (upstream secrets injected at call time, never exposed to the agent)
- `crates/store` — SQLite WAL (default), Postgres, in-memory store adapters; migration 005 adds durable approval four-eyes fields
- `crates/mcp-pool` / `crates/mcp-front` — MCP client pool and dispatch front
- `crates/cli` — `scopegatectl` operator CLI: `status`, `tui`, `tasks`, `approvals`, `audit`, `policies`, `init`, `doctor`, `demo`, `token issue/attenuate/revoke/inspect`
- `dashboard/` — Vite + React + TypeScript dashboard (timeline, approvals, tasks, policies); static preview, CSP headers
- `sdk/python` / `sdk/ts` — preview HTTP/MCP clients
- `docker/` — distroless gateway image, nginx-unprivileged dashboard image, production Compose (gateway host port bound to `127.0.0.1` only)
- `fuzz/` — parser fuzz targets (JSON-RPC, token, policy) run via `scripts/fuzz_smoke.sh`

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

Load smoke baseline (end-to-end loopback; not a G3/production performance sign-off):

```bash
bash scripts/run_load_test.sh
```

See [`bench/LOAD_TEST.md`](bench/LOAD_TEST.md) for the recorded baseline numbers, environment, and non-goals.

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
