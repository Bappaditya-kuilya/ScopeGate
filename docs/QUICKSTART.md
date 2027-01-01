# ScopeGate — quickstart (pre-beta preview)

> ScopeGate is a **pre-beta preview**, not production-ready. There is **no security sign-off**. `v0.2.0` is the latest preview tag; `v0.5.0-beta.1` is published as a beta prerelease (signed checksums, SBOMs, provenance attestations, multi-arch container images). Use for local evaluation only.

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

A cold release build compiles the workspace and can take several minutes (measured ~8.5 min in the Phase 5 stranger-test sandbox); incremental builds are much faster. Binaries: `target/release/gateway`, `target/release/scopegatectl`.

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

In a new terminal, set `SCOPEGATE_TOKEN` to the same admin token you generated in Terminal 1 (the CLI reads the admin token from `SCOPEGATE_TOKEN`, not `SCOPEGATE_ADMIN_TOKEN`):

```bash
export SCOPEGATE_TOKEN='<paste-admin-token-from-terminal-1>'
curl -s http://127.0.0.1:8080/healthz
curl -s http://127.0.0.1:8080/readyz
curl -s -H "Authorization: Bearer $SCOPEGATE_TOKEN" http://127.0.0.1:8081/metrics | head
```

Without the bearer token, `/v1/*` and `/metrics` return `401` (or `503` if no admin credential is configured); public `/healthz` and `/readyz` still work.

To connect the dashboard to this gateway and verify live data, see
[Connect to a local gateway](../dashboard/README.md#connect-to-a-local-gateway).

## 4. Operator CLI (`scopegatectl`)

```bash
./target/release/scopegatectl status
./target/release/scopegatectl tasks
./target/release/scopegatectl policies        # fresh demo store: prints "no active policy (fail-closed)" and exits 1 (expected)
./target/release/scopegatectl audit list --limit 10
./target/release/scopegatectl audit verify
./target/release/scopegatectl tui        # interactive terminal only; q to quit
```

Global flags: `--url` / `SCOPEGATE_URL` (default `http://127.0.0.1:8081`, the admin plane) and `--token` / `SCOPEGATE_TOKEN` (admin bearer token; reused by Terminal 2 commands below). The CLI is a client only — it talks to the v1 HTTP API and cannot bypass a fail-closed check. `scopegatectl status` works without a token for health/readiness but reports metrics unavailable (HTTP 401) until a token is set.

## 5. Docker quickstart (optional)

```bash
export SCOPEGATE_ADMIN_TOKEN="$(openssl rand -hex 32)"
docker compose -f docker/compose.yml up --build
# gateway agent → http://127.0.0.1:8080  admin → http://127.0.0.1:8081  dashboard → http://localhost:3000
docker compose -f docker/compose.yml down
```

Mounts `docker/scopegate.toml` read-only; persists SQLite state in the `gateway-data` volume. The built-in Cedar starter pack permits only `initialize`, `ping`, `tools/list`; no upstream tool is permitted until an operator adds explicit least-privilege rules. Both gateway host ports (`8080` agent, `8081` admin) are published on host loopback only; the admin plane requires `SCOPEGATE_ADMIN_TOKEN`. Postgres + Redis run only under the experimental, unvalidated `--profile s2`. The dashboard is a static preview without the admin token; route its `/v1/*` calls through an auth-injecting proxy.

## 6. First blocked attack

With the gateway running (step 2) and `SCOPEGATE_TOKEN` exported in Terminal 2 (step 3):

```bash
# Attempt an out-of-scope tool call through the MCP endpoint
curl -s -X POST http://127.0.0.1:8080/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"demo.forbidden","arguments":{}}}'

# Confirm the denial is audited
./target/release/scopegatectl audit list --limit 5
./target/release/scopegatectl audit verify
```

Expect: HTTP 403 with a fail-closed JSON-RPC denial, an audit entry recording `tools/call deny`, and `audit verify` reporting `ok=true`. The Python attack bench (`bench/`) covers more classes (injection exfil, scope escalation, confused deputy, tool poisoning, rug pull, secret leak, DoS, audit tamper): `python3 -m pytest bench -q` (unconfigured gateway checks are explicitly marked xfailed). For managed live-gateway evidence run `./bench/ci_artifacts.sh matrix`; for the loopback load smoke baseline see [`bench/LOAD_TEST.md`](../bench/LOAD_TEST.md).

## Honest scope

- Pre-beta preview only: no hosted demo URL, no security sign-off, and no production release (`v0.2.0` is a tag-only preview; `v0.5.0-beta.1` is a pre-beta prerelease tag whose signed artifacts are published via the hardened release workflow; still not production-ready).
- Native TLS is terminated at a reverse proxy, not in the gateway binary. Postgres/S2/HA remain experimental and unvalidated.
- MCP grants come from one compiled Cedar policy set (starter pack + Cedar config + `[[rule]]` entries); store policy can veto but cannot grant, and `[[rule]]` resource globs currently compile as exact literals.
- Keyed audit (`hmac-sha256` with runtime `audit_key`) and canary secret scrubbing are tested on covered paths; this is not an external security audit or a DLP guarantee. See [`SECURITY.md`](../SECURITY.md).
