# ScopeGate — 5-minute quickstart (pre-beta preview)

> ScopeGate is a **pre-beta preview**, not production-ready. There is **no security sign-off**. `v0.2.0` is the latest preview tag; no signed/release-hardened artifacts are published yet, and `main` carries unreleased beta-path work. Use for local evaluation only.

## Prerequisites

- Rust toolchain (see `rust-toolchain.toml`): `rustc` + `cargo`
- Python 3 + `pytest` (attack bench)
- Node + npm (dashboard build; optional for the gateway quickstart)
- Docker + Docker Compose (optional; one-container local demo)
- `curl` (probes below)

## 1. Build

```bash
cargo build --release -p gateway
cargo build --release -p scopegate-ctl
```

Binaries: `target/release/gateway`, `target/release/scopegatectl`.

## 2. Run the gateway (local, SQLite demo)

Terminal 1:

```bash
export SCOPEGATE_ADMIN_TOKEN="$(openssl rand -hex 32)"
export SCOPEGATE_TOKEN="$SCOPEGATE_ADMIN_TOKEN"
./scripts/run_sqlite_demo.sh
```

This starts the agent plane on `http://127.0.0.1:8080` (MCP + health) and the loopback admin plane on `http://127.0.0.1:8081` (`/v1/*` + `/metrics`), with SQLite WAL at `.scopegate/scopegate.db` and a generated stdio demo upstream. Stop with `Ctrl+C`. `/v1/*` and `/metrics` require `Authorization: Bearer $SCOPEGATE_ADMIN_TOKEN`; missing configuration fails closed with 503, and the gateway refuses a non-loopback bind without a token.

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
./target/release/scopegatectl status
./target/release/scopegatectl tasks
./target/release/scopegatectl policies
./target/release/scopegatectl audit list --limit 10
./target/release/scopegatectl audit verify
./target/release/scopegatectl tui        # interactive terminal only; q to quit
```

Global flags: `--url` / `SCOPEGATE_URL` (default `http://127.0.0.1:8081`, the admin plane) and `--token` / `SCOPEGATE_TOKEN` (admin bearer token). The CLI is a client only — it talks to the v1 HTTP API and cannot bypass a fail-closed check.

## 5. Docker quickstart (optional)

```bash
export SCOPEGATE_ADMIN_TOKEN="$(openssl rand -hex 32)"
docker compose -f docker/compose.yml up --build
# gateway agent → http://127.0.0.1:8080  admin → http://127.0.0.1:8081  dashboard → http://localhost:3000
docker compose -f docker/compose.yml down
```

Mounts `docker/scopegate.toml` read-only; persists SQLite state in the `gateway-data` volume. The built-in Cedar starter pack permits only `initialize`, `ping`, `tools/list`, and `tools/call gateway.health`; no upstream tool is permitted until an operator adds explicit least-privilege rules. Both gateway host ports (`8080` agent, `8081` admin) are published on host loopback only; the admin plane requires `SCOPEGATE_ADMIN_TOKEN`. Postgres + Redis run only under the experimental, unvalidated `--profile s2`. The dashboard is a static preview without the admin token; route its `/v1/*` calls through an auth-injecting proxy.

## 6. First blocked attack (under 5 minutes)

With the gateway running (step 2):

```bash
# Attempt an out-of-scope tool call through the MCP endpoint
curl -s -X POST http://127.0.0.1:8080/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"demo.forbidden","arguments":{}}}'

# Confirm the denial is audited
./target/release/scopegatectl audit list --limit 5
./target/release/scopegatectl audit verify
```

Expect: the out-of-scope call is denied (fail-closed) and an audit entry records the decision. The Python attack bench (`bench/`) covers more classes (injection exfil, scope escalation, confused deputy, tool poisoning, rug pull, secret leak, DoS, audit tamper): `python3 -m pytest bench -q` (unconfigured gateway checks are explicitly marked xfailed). For managed live-gateway evidence run `./bench/ci_artifacts.sh matrix`; for the loopback load smoke baseline see [`bench/LOAD_TEST.md`](../bench/LOAD_TEST.md).

## Honest scope

- Pre-beta preview only: no hosted demo URL, no security sign-off, and no published hardened signed release supply chain yet (`v0.2.0` is a tag-only preview).
- Native TLS is terminated at a reverse proxy, not in the gateway binary. Postgres/S2/HA remain experimental and unvalidated.
- MCP grants come from one compiled Cedar policy set (starter pack + Cedar config + `[[rule]]` entries); store policy can veto but cannot grant, and `[[rule]]` resource globs currently compile as exact literals.
- Keyed audit (`hmac-sha256` with runtime `audit_key`) and canary secret scrubbing are tested on covered paths; this is not an external security audit or a DLP guarantee. See [`SECURITY.md`](../SECURITY.md).
