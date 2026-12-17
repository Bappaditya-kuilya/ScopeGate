# ScopeGate — 5-minute quickstart (v0.1.0 preview)

> ScopeGate is a **preview**, not production-ready. There is **no security sign-off** and no release artifacts. Enforcement, Biscuit/Cedar/`rmcp` runtime, durable audit, and S2/HA are incomplete. Use for local evaluation only. See docs/STATUS.md, docs/architecture.md, docs/runbook.md.

## Prerequisites

- Rust toolchain (see `rust-toolchain.toml`): `rustc` + `cargo`
- Python 3 + `pytest` (attack bench)
- Node + npm (dashboard build; optional for the gateway quickstart)
- Docker + Docker Compose (optional; one-container quickstart)
- `curl` (probes below)

## 1. Build

```bash
cd /teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent
cargo build -p gateway --release
```

Binary: `target/release/gateway` (debug: `cargo build -p gateway` → `target/debug/gateway`).

## 2. Run the gateway (local, SQLite S1 preview)

Terminal 1:

```bash
./scripts/run_sqlite_demo.sh
```

This starts the gateway on `http://127.0.0.1:8080` with SQLite WAL at `.scopegate/scopegate.db` and a generated stdio demo upstream. Stop with `Ctrl+C`.

Manual equivalent:

```bash
GATEWAY_STORE_BACKEND=sqlite_wal \
GATEWAY_DATABASE_URL=sqlite://./.scopegate/scopegate.db \
cargo run -p gateway
```

## 3. Verify it's up (Terminal 2)

```bash
curl -s http://127.0.0.1:8080/healthz
curl -s http://127.0.0.1:8080/readyz
curl -s http://127.0.0.1:8080/metrics | head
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

Global flags: `--url` / `SCOPEGATE_URL` (default `http://127.0.0.1:8080`) and `--token` / `SCOPEGATE_TOKEN`. The CLI is a client only — it talks to the v1 HTTP API and cannot bypass a fail-closed check.

## 5. Docker quickstart (optional)

```bash
docker compose -f docker/compose.yml up --build
# gateway → http://localhost:8080  dashboard → http://localhost:3000
docker compose -f docker/compose.yml down
```

Mounts `docker/scopegate.toml` read-only (secure-by-default: permits nothing until rules/Cedar are configured); persists SQLite state in the `gateway-data` volume. Postgres + Redis run only under `--profile s2`.

## 6. First blocked attack (under 5 minutes)

With the gateway running (step 2):

```bash
# Attempt an out-of-scope tool call through the MCP endpoint
curl -s -X POST http://127.0.0.1:8080/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"demo.echo","arguments":{"text":"hello"}}}'

# Confirm the denial is audited
./target/debug/scopegatectl audit list --limit 5
./target/debug/scopegatectl audit verify
```

Expect: the out-of-scope call is denied (fail-closed) and an audit entry records the decision. The Python attack bench (`bench/`) covers more classes (injection exfil, scope escalation, confused deputy, tool poisoning, rug pull, secret leak, DoS, audit tamper): `python3 -m pytest bench -q` (38 passed, 7 xfailed unconfigured on the current preview).

## Honest scope

- Preview only. No hosted demo URL, no signed release artifacts, no security sign-off.
- Source of truth: docs/STATUS.md, docs/architecture.md, docs/runbook.md, docs/PRD.md.
