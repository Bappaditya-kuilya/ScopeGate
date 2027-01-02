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

## Troubleshooting

### `503` `admin token not configured (fail-closed)` on `/v1/*` or `/metrics`

- **Symptom:** Calling `/v1/*` or `/metrics` on `http://127.0.0.1:8081` returns HTTP `503` with `{"error":"admin token not configured (fail-closed)","fail_closed":true}`.
- **Cause:** No admin credential (`SCOPEGATE_ADMIN_TOKEN`, `admin_token_sha256`, or `[[gateway.admin_credentials]]`) was configured before starting the gateway.
- **Fix:** Stop the existing gateway first (e.g., `Ctrl+C` in Terminal 1 — relaunching while the old ports are still occupied leaves the old token-less gateway serving), then export `SCOPEGATE_ADMIN_TOKEN` before restarting and reuse it as `SCOPEGATE_TOKEN` in Terminal 2:

```bash
export SCOPEGATE_ADMIN_TOKEN="$(openssl rand -hex 32)"
export SCOPEGATE_TOKEN="$SCOPEGATE_ADMIN_TOKEN"
./scripts/run_sqlite_demo.sh
```

### `401` `authorization required (fail-closed)` or `invalid admin token (fail-closed)`

- **Symptom:** Calling `/v1/*` or `/metrics` returns HTTP `401` with `{"error":"authorization required (fail-closed)","fail_closed":true}` or `{"error":"invalid admin token (fail-closed)","fail_closed":true}`. `scopegatectl status` still shows health/readiness but reports metrics unavailable (HTTP `401`).
- **Cause:** The `Authorization: Bearer <token>` header is missing or does not match the gateway's configured admin token. Most commonly, `SCOPEGATE_TOKEN` was not exported in Terminal 2 (the CLI reads `SCOPEGATE_TOKEN`, not `SCOPEGATE_ADMIN_TOKEN`), or the value differs from Terminal 1.
- **Fix:** Export the exact `SCOPEGATE_ADMIN_TOKEN` value from Terminal 1 as `SCOPEGATE_TOKEN` in Terminal 2 (or pass `--token`), then retry:

```bash
export SCOPEGATE_TOKEN='<paste-admin-token-from-terminal-1>'
curl -s -H "Authorization: Bearer $SCOPEGATE_TOKEN" http://127.0.0.1:8081/metrics | head
./target/release/scopegatectl status
```

### Gateway refuses to bind to a non-loopback address without an admin token

- **Symptom:** The gateway exits on startup with: `refusing to bind admin HTTP API to non-loopback address <addr> without SCOPEGATE_ADMIN_TOKEN (fail-closed)`.
- **Cause:** `GATEWAY_ADMIN_ADDR` (or `admin_listen_addr` in TOML) is set to a non-loopback address (for example `0.0.0.0:8081`) while `admin_token_sha256` is unset. The startup guard (`crates/gateway/src/main.rs:313`) checks only `state.config.admin_token_sha256.is_some()` and fails closed to avoid exposing `/v1/*` unauthenticated — so `[[gateway.admin_credentials]]` alone does not satisfy the non-loopback guard.
- **Fix:** Keep the admin listener on loopback (default `127.0.0.1:8081`, which also preserves labeled `[[gateway.admin_credentials]]`), or set `SCOPEGATE_ADMIN_TOKEN` before starting the gateway. Note that setting `SCOPEGATE_ADMIN_TOKEN` clears any configured `[[gateway.admin_credentials]]` (`crates/gateway/src/config.rs:634-635`).

> **Plain-HTTP caveat:** The gateway serves plain HTTP (no native TLS), so binding non-loopback exposes the admin bearer token on the wire. Only use Option B on a trusted network or behind a TLS-terminating reverse proxy — see [`RELEASE.md`](RELEASE.md) and [`ADR-014`](adr/ADR-014-tls-termination.md).

```bash
# Option A: keep the admin listener on loopback (preserves labeled [[gateway.admin_credentials]])
GATEWAY_ADMIN_ADDR=127.0.0.1:8081 ./scripts/run_sqlite_demo.sh

# Option B: set an admin token when binding non-loopback (clears [[gateway.admin_credentials]]; trusted network or TLS proxy only)
export SCOPEGATE_ADMIN_TOKEN="$(openssl rand -hex 32)"
GATEWAY_ADMIN_ADDR=0.0.0.0:8081 ./scripts/run_sqlite_demo.sh
```

### Port already in use (`8080` or `8081`)

- **Symptom:** The current `serve_split` wrapper (`crates/gateway/src/server.rs:333-341`) discards the inner `TcpListener::bind` error and waits on the other listener. If only **one** port (`8080` or `8081`) is already in use, the process stays up serving the other listener with no bind error logged; if **both** ports are occupied, it logs startup (`starting gateway HTTP server`) and immediately exits with code `0` and no bind error.
- **Cause:** Another process — often a previous gateway run — is still listening on `8080` or `8081`.
- **Fix:** Identify and stop the existing listener, or override the ports with `GATEWAY_ADDR` and `GATEWAY_ADMIN_ADDR` (or `listen_addr` / `admin_listen_addr` in TOML). When changing the admin port, pass `--url` or set `SCOPEGATE_URL` for `scopegatectl`:

```bash
# Find what is holding the port (Linux / macOS)
ss -ltnp | grep -E ':(8080|8081)\b'
# or: lsof -i :8080 -i :8081

# Or run on alternate ports (reuse your existing token, or copy this one to Terminal 2)
export SCOPEGATE_ADMIN_TOKEN="$(openssl rand -hex 32)"
export SCOPEGATE_TOKEN="$SCOPEGATE_ADMIN_TOKEN"
GATEWAY_ADDR=127.0.0.1:18080 GATEWAY_ADMIN_ADDR=127.0.0.1:18081 ./scripts/run_sqlite_demo.sh

# Terminal 2: paste/reuse the same token and point scopegatectl at the alternate admin port
export SCOPEGATE_TOKEN='<paste-admin-token-from-terminal-1>'
SCOPEGATE_URL=http://127.0.0.1:18081 ./target/release/scopegatectl status
```

### `no active policy (fail-closed)` on `scopegatectl policies`

- **Symptom:** `./target/release/scopegatectl policies` prints `scopegatectl: no active policy (fail-closed)` and exits with code `1` (HTTP `404` from `GET /v1/policies`).
- **Cause:** Expected on a fresh demo SQLite store — no store-level policy document has been uploaded yet. The gateway still enforces its compiled Cedar policy set (including the demo config's `[[rule]]` entries).
- **Fix:** Confirm the gateway is healthy with `./target/release/scopegatectl status` and `curl -s http://127.0.0.1:8080/readyz`. No action is required for the quickstart unless you want to upload a store-level policy via `POST /v1/policies` on `http://127.0.0.1:8081`.

### `404` when calling `/metrics` or `/v1/*` on the agent listener (`8080`)

- **Symptom:** Requests to `/metrics` or `/v1/*` on port `8080` return HTTP `404` (`not found (fail-closed): /v1/...` for `/v1/*`, empty `404` for `/metrics`).
- **Cause:** ScopeGate separates listeners: the agent listener (`8080`) serves only `/healthz`, `/readyz`, and `/mcp`, while the admin listener (`8081`) serves `/v1/*` and `/metrics` (plus `/healthz` and `/readyz`).
- **Fix:** Send `/v1/*` and `/metrics` requests to the admin listener on port `8081` with your bearer token, and keep `/mcp` requests on port `8080`:

```bash
curl -s -H "Authorization: Bearer $SCOPEGATE_TOKEN" http://127.0.0.1:8081/metrics | head
curl -s -H "Authorization: Bearer $SCOPEGATE_TOKEN" http://127.0.0.1:8081/v1/tasks
```

## Honest scope

- Pre-beta preview only: no hosted demo URL, no security sign-off, and no production release (`v0.2.0` is a tag-only preview; `v0.5.0-beta.1` is a pre-beta prerelease tag whose signed artifacts are published via the hardened release workflow; still not production-ready).
- Native TLS is terminated at a reverse proxy, not in the gateway binary. Postgres/S2/HA remain experimental and unvalidated.
- MCP grants come from one compiled Cedar policy set (starter pack + Cedar config + `[[rule]]` entries); store policy can veto but cannot grant, and `[[rule]]` resource globs currently compile as exact literals.
- Keyed audit (`hmac-sha256` with runtime `audit_key`) and canary secret scrubbing are tested on covered paths; this is not an external security audit or a DLP guarantee. See [`SECURITY.md`](../SECURITY.md).
