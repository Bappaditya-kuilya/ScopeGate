# ScopeGate — 5-minute quickstart (preview)

> ScopeGate is a **preview**, not production-ready. There is **no security sign-off** and no release artifacts. Cedar runtime evaluation, `rmcp` upstream execution, durable audit across every path, and S2/HA remain incomplete. Use for local evaluation only.

## Prerequisites

- Rust toolchain (see `rust-toolchain.toml`): `rustc` + `cargo`
- Python 3 + `pytest` (attack bench)
- Node + npm (dashboard build; optional for the gateway quickstart)
- Docker + Docker Compose (optional; one-container quickstart)
- `curl` (probes below)

## 1. Build

```bash
cargo build -p gateway --release
```

Binary: `target/release/gateway` (debug: `cargo build -p gateway` → `target/debug/gateway`).

## 2. Run the gateway (local, SQLite S1 preview)

Terminal 1:

```bash
export SCOPEGATE_ADMIN_TOKEN="$(openssl rand -hex 32)"
export SCOPEGATE_TOKEN="$SCOPEGATE_ADMIN_TOKEN"
./scripts/run_sqlite_demo.sh
```

This starts the agent plane on `http://127.0.0.1:8080` (MCP + health) and the loopback admin plane on `http://127.0.0.1:8081` (`/v1/*` + `/metrics`), with SQLite WAL at `.scopegate/scopegate.db` and a generated stdio demo upstream. Stop with `Ctrl+C`. `/v1/*` and `/metrics` require `Authorization: Bearer $SCOPEGATE_ADMIN_TOKEN`.

Manual equivalent:

```bash
GATEWAY_STORE_BACKEND=sqlite_wal \
GATEWAY_DATABASE_URL=sqlite://./.scopegate/scopegate.db \
SCOPEGATE_ADMIN_TOKEN=<token> \
cargo run -p gateway
```

## 3. Verify it's up (Terminal 2)

```bash
curl -s http://127.0.0.1:8080/healthz
curl -s http://127.0.0.1:8080/readyz
curl -s -H "Authorization: Bearer $SCOPEGATE_ADMIN_TOKEN" http://127.0.0.1:8081/metrics | head
```

## 4. Operator CLI (`scopegatectl`)

```bash
cargo build -p scopegate-ctl
./target/debug/scopegatectl status
./target/debug/scopegatectl tasks
./target/debug/scopegatectl policies
./target/debug/scopegatectl audit list --limit 10
./target/debug/scopegatectl audit verify
./target/debug/scopegatectl tui        # interactive terminal only; q to quit
```

Global flags: `--url` / `SCOPEGATE_URL` (default `http://127.0.0.1:8081`, the admin plane) and `--token` / `SCOPEGATE_TOKEN` (admin bearer token). The CLI is a client only — it talks to the v1 HTTP API and cannot bypass a fail-closed check.

## 5. Docker quickstart (optional)

```bash
export SCOPEGATE_ADMIN_TOKEN="$(openssl rand -hex 32)"
export SCOPEGATE_TOKEN="$SCOPEGATE_ADMIN_TOKEN"
docker compose -f docker/compose.yml up --build
# gateway agent → http://127.0.0.1:8080  admin → http://127.0.0.1:8081  dashboard → http://localhost:3000
docker compose -f docker/compose.yml down
```

Mounts `docker/scopegate.toml` read-only (secure-by-default: permits nothing until rules are configured); persists SQLite state in the `gateway-data` volume. The gateway agent port (`8080`) and admin port (`8081`) are published on host loopback only and require `SCOPEGATE_ADMIN_TOKEN` (the gateway refuses a non-loopback bind without it). Postgres + Redis run only under `--profile s2`. The dashboard is a static preview without the admin token; route its `/v1/*` calls through an auth-injecting proxy.

## 6. First blocked attack (under 5 minutes)

With the gateway running (step 2):

```bash
# Attempt an out-of-scope tool call through the MCP endpoint
curl -s -X POST http://127.0.0.1:8080/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"demo.forbidden","arguments":{}}}'

# Confirm the denial is audited
./target/debug/scopegatectl audit list --limit 5
./target/debug/scopegatectl audit verify
```

Expect: the out-of-scope call is denied (fail-closed) and an audit entry records the decision. The Python attack bench (`bench/`) covers more classes (injection exfil, scope escalation, confused deputy, tool poisoning, rug pull, secret leak, DoS, audit tamper): `python3 -m pytest bench -q` (unconfigured gateway checks are explicitly marked xfailed).

## Honest scope

- Preview only. No hosted demo URL, no signed release artifacts, no security sign-off.
