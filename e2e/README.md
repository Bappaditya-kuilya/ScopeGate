# ScopeGate E2E / Demo Evidence Harness

Best-effort local harness for exercising real gateway commands and capturing logs/artifacts. Scripts in this directory run real cargo/gateway binaries when available and fail or record clearly when prerequisites/runtime surfaces are missing.

## Current state (factual, 2026-12-23)

- **Local gate:** `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --all --all-features`, `cargo audit`, and `cargo deny check` pass on the recorded Phase 4 commit; `rust` is a required CI check.
- **Attack bench matrix:** recorded managed SQLite+stdio gateway results (2026-12-23): `baseline` **47 passed, 0 xfailed**, `dryrun` **45 passed, 2 xfailed** (audit-only dry-run policy denials explicitly xfailed), `enforce` **47 passed, 0 xfailed**. With the current 48-test collection, expected next counts are baseline/enforce **48 passed, 0 xfailed** and dryrun **46 passed, 2 xfailed**; these are not yet verified by regenerated artifacts. Unconfigured baseline is **39 passed, 9 xfailed**. See `../bench/artifacts/bench-matrix-report.md` and `../bench/README.md`.
- **Load smoke baseline:** 30 s loopback/25 concurrency recorded in `../bench/LOAD_TEST.md` (`target_met: false`; not production capacity or G3 hot-path proof).
- **Gateway/runtime:** `crates/gateway` is an Axum HTTP/MCP-dispatch server with split listeners: agent `127.0.0.1:8080` (`/healthz`, `/readyz`, `/mcp`) and admin `127.0.0.1:8081` (`/v1/tasks`, `/v1/approvals`, `/v1/policies`, `/v1/audit`, `/v1/audit/verify`, `/v1/stream`, `/metrics`; admin bearer auth required or fail-closed 503). MCP policy is one compiled Cedar policy set (starter safe-surface pack + Cedar config/`[[rule]]` entries), with filtered `tools/list`; store policy can veto but not grant. Signed Biscuit verification, approvals bound to `args_hash`, transport-edge secret injection/canary scrubbing, 30 s timeout, 1 MiB body cap, and optional concurrency limits are wired. Stdio upstreams are proxied per request; `mcp-pool` has an optional `rmcp` stdio client tested under `--all-features`.
- **Audit chain:** SHA-256 hash-chain is the default (unkeyed tamper-evidence only); optional HMAC-SHA256 signing persists per-entry `signature` columns (migration 006) and verifies fail-closed on tamper/unsigned/wrong-key entries. Append-before-return fail-closed behavior is tested on covered MCP and mutating admin API paths, not every lifecycle path.
- **Known gaps:** no security sign-off; native TLS deferred to reverse proxy (ADR-014); Postgres/S2 experimental/env-gated; secret scrubbing is heuristic; release workflow signing/provenance hardening complete, `v0.5.0-beta.1` published as beta prerelease.

## Intended demo flow

1. **Toolchain and quality preflight** — `../scripts/check_rust_toolchain.sh` (optionally `CHECK_RUST_RUN=1`), plus the Rust gate commands in `CONTRIBUTING.md`.
2. **Build gateway** — `../scripts/build_gateway.sh` runs `cargo build -p gateway` and reports the binary path.
3. **Run gateway / managed API flow (optional)**
   - Foreground attempt: `../scripts/run_gateway.sh` via `E2E_RUN_GATEWAY=1`.
   - Managed API flow: `E2E_API_FLOW=1` starts a gateway in the background, waits for readiness, exercises HTTP/MCP endpoints, captures artifacts, then stops it. Set `SCOPEGATE_ADMIN_TOKEN` so admin flows use a valid bearer token; missing admin auth returns fail-closed 503.
4. **Run bench** — `../scripts/run_bench.sh [baseline|dryrun|enforce]` or `./bench/ci_artifacts.sh matrix` for fresh managed gateways.
5. **Verify audit chain** — `../scripts/verify_audit_chain.sh` runs audit-related Rust tests as a unit proxy and optionally probes runtime `GET /v1/audit/verify`.
6. **Release checks** — `../scripts/release_checklist.sh` and `../scripts/RELEASE_CHECKLIST.md`.

## `capture_live_evidence.sh`

Starts a real local SQLite gateway with one real stdio upstream demo (`e2e/stdio_demo_mcp_server.py`), exercises allow/deny/approval HTTP/MCP flows and audit query/verify, runs bench modes against the managed gateway when available, and captures structured artifacts.

```bash
./e2e/capture_live_evidence.sh
# custom output dir
E2E_LOG_DIR=./e2e/logs/s1-evidence ./e2e/capture_live_evidence.sh
```

Key outputs: `evidence-manifest.json`, `demo_flow.*.log`, `api_flow/` (generated config, per-request HTTP/MCP req/resp/meta including allow/deny/approval evidence, managed gateway log/pid/summary, runtime audit-verify probes), and `bench/<mode>/` per mode (`bench-junit.xml`, `bench-summary.json`, `bench-report.md`, `bench-readme-table.md`, `bench-latency.json`, `bench-ci-env.json`). Baseline bench without a gateway remains 39 passed/9 xfailed; a configured clean-gateway/data-dir live capture runs the same live-gated cases with evidence (the recorded 2026-12-23 managed matrix counts above).

## `demo_flow.sh`

Orchestrates the steps above, writes timestamped logs to `e2e/logs/` (or `E2E_LOG_DIR`), supports env overrides for config/bind/mode/run behavior, and continues to later evidence steps after early runtime failures unless `E2E_STRICT=1`. It can run `/mcp` JSON-RPC captures (`initialize`/`tools/list`/`tools/call`) and bench modes against the managed gateway (`E2E_BENCH_MODES`, `E2E_BENCH_LIVE`) and write `evidence-manifest.json`.

**This is an evidence harness, not proof of complete security guarantees or release sign-off.**

### Common overrides

- `SCOPEGATE_CONFIG` (default: `scopegate.toml.example`; demo-specific rules are permissive, do not use as secure default)
- `SCOPEGATE_BIND_ADDR` (default `127.0.0.1:8080`)
- `SCOPEGATE_ADMIN_TOKEN` (required for admin endpoints and live admin probes)
- `SCOPEGATE_BENCH_MODE` or arg to `run_bench.sh` (`baseline|dryrun|enforce`)
- `E2E_RUN_GATEWAY=1` to attempt a foreground gateway run
- `E2E_STRICT=1` to stop on first failing step
- `E2E_LOG_DIR` to choose the gitignored log output directory
- `E2E_SQLITE=1` to run gateway steps with `sqlite_wal` and a DB under `E2E_LOG_DIR/scopegate-e2e.db`
- `SCOPEGATE_STORE_BACKEND` / `GATEWAY_STORE_BACKEND` and `SCOPEGATE_DATABASE_URL` / `GATEWAY_DATABASE_URL` for store selection/URL
- `E2E_API_FLOW=1` to start a managed background gateway and exercise HTTP API/MCP flows
- `E2E_API_BASE_URL` (default `http://$SCOPEGATE_BIND_ADDR`)
- `E2E_API_READY_TIMEOUT_SECONDS` (default `60`)
- `E2E_API_ARTIFACT_DIR` (default `$E2E_LOG_DIR/api_flow`)
- `E2E_MCP_FLOW=1` to include best-effort MCP JSON-RPC captures (default `1`)
- `E2E_BENCH_LIVE=1` to run bench modes against the live managed gateway before shutdown (default `1` when API flow is used)
- `E2E_BENCH_MODES` (e.g. `baseline,dryrun,enforce` or `all`; default `$SCOPEGATE_BENCH_MODE`)
- `E2E_BENCH_ARTIFACT_ROOT` (default `$E2E_LOG_DIR/bench`)
- `E2E_EVIDENCE_MANIFEST` (default `$E2E_LOG_DIR/evidence-manifest.json`)

### API/MCP flow coverage

When enabled and `cargo`+`curl` are available, `demo_flow.sh` generates a live runtime config (SQLite + stdio upstream demo), starts a managed gateway, and captures artifacts under `E2E_API_ARTIFACT_DIR` (or `$E2E_LOG_DIR/api_flow`): `generated-scopegate-live.toml`, response JSON, `.meta` files, stderr files, `gateway.pid`, `summary.txt`, `api_flow.log`, and `runtime_audit_verify.*`.

Exercised flows (best-effort, runtime-dependent): `/healthz`, `/readyz`, `POST/GET /v1/tasks` (+ get/revoke), `POST /v1/approvals` create/resolve, `POST|GET /v1/audit` query, `GET /v1/audit/verify`, MCP JSON-RPC over `/mcp` (`initialize`, `tools/list`, `tools/call gateway.health`), and stdio upstream demo evidence via `demo.echo`:

- **allow:** permitted `tools/call demo.echo` forwarded to stdio upstream
- **deny:** unpermitted `tools/call demo.forbidden` denied fail-closed by policy
- **approval:** pending approval denies; approved approval allows matching gated call
- post-action audit query/verify evidence

If the managed gateway is ready and `E2E_BENCH_LIVE=1`, bench modes run against `E2E_API_BASE_URL` before shutdown and per-mode artifacts are captured under `E2E_BENCH_ARTIFACT_ROOT/<mode>/` via `bench/ci_artifacts.sh`.

## Related docs

- `../bench/README.md`, `../bench/METHODOLOGY.md`, `../bench/LOAD_TEST.md`
- `../docs/QUICKSTART.md`, `../SECURITY.md`, `../docs/RELEASE.md`
