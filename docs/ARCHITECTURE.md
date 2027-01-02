# ScopeGate architecture guide for contributors

ScopeGate is a least-privilege MCP gateway for AI agents. It sits between AI agents and upstream MCP tools and enforces policy, verifies identity, brokers credentials, records audit trails, and controls tool dispatch.

This document maps each request flow to actual code paths. It is written for contributors — no modules are invented; every path references a real file.

## Current maturity

Pre-beta/beta preview (`v0.5.0-beta.1` prerelease published, not production-ready, not externally security-audited, not security-signed-off). Do not treat this guide as a production security reference.

## 1. How a request enters the gateway

The gateway runs two Axum listeners on `crates/gateway/src/server.rs`:

- Agent plane `:8080` — `/healthz`, `/readyz`, `/mcp` (`agent_router`, server.rs:187).
- Admin plane `:8081` — `/v1/*`, `/metrics`, public health (`admin_router`, server.rs:218).

Entry point: `crates/gateway/src/main.rs:186` (`async_main`) loads config, connects/migrates the store, builds `AppState` fail-closed, configures the MCP runtime, enforces admin bearer auth for non-loopback binds, then serves split agents/admin (`serve_split`, server.rs:328) or stdio mode (`serve_stdio`, main.rs:321).

Config is parsed in `crates/gateway/src/config.rs` (strict `deny_unknown_fields` via `crates/core/src/config_schema.rs:15`). Middleware applies request timeout (`timeout_middleware`, server.rs:139), body limit (`body_limit_middleware`, server.rs:149), and optional concurrency limits (`concurrency_middleware`, server.rs:167).

## 2. Identity and token verification

MCP principals come only from verified signed Biscuit tokens, or fall back to `anonymous`.

- `crates/gateway/src/mcp.rs:649` `principal_from_verified_token` — `token:<revocation_id>` or `anonymous`.
- `crates/gateway/src/mcp.rs:659` `parse_token_verified` — requires base64-encoded token in `params.token`, root public key configured, rejects unsigned JSON token objects and untrusted headers/params.
- `crates/gateway/src/mcp.rs:963` `validate_token_auth` — revocation check, scope `action[:resource-glob]` enforcement, principal assignment.
- `crates/core/src/token.rs:1046` `BiscuitTokenEngine` — `verifier` (1069), `issue` (1086), `verify` (1108), `verify_with_store` (1150).
- `crates/cli/src/commands.rs:125` `token_issue` through `token_inspect` (:254) — `scopegatectl token issue/attenuate/revoke/inspect` (offline issuance; root private key client-side).
- Admin bearer auth: `crates/gateway/src/server.rs:52` `admin_auth_middleware` — SHA-256 token hash, constant-time compare, 503 without configured credentials, 401 otherwise; admin listeners default to loopback and refuse non-loopback bind without a token (`enforce_admin_token_for_bind` call, main.rs:310).

## 3. How Cedar evaluates permissions

Cedar is the single compiled MCP decision source at startup.

- `crates/gateway/src/state.rs:1503` `STARTER_CEDAR_POLICY` — permits only `initialize`, `ping`, `tools/list` (`is_exempt_method`, mcp.rs:624, exempts only those three). `tools/call gateway.health` is NOT starter-pack permitted; tests at `crates/gateway/src/main.rs:343-356` assert it is denied with empty rules.
- `crates/gateway/src/state.rs:1518` `initialize_cedar_engine` — starter pack merged with `cedar_policy`/`cedar_policy_path` and validated `[[rule]]` entries; both Cedar sources set is rejected; unknown/malformed policy fails closed; single `PolicySet` with version-hashed decision cache.
- `crates/core/src/policy.rs:998` `CedarPolicyEngine` — `compile` (1009), `evaluate` (1039), fail-closed `Forbid` on errors; `rule_to_cedar_policy` (1497).
- `crates/gateway/src/mcp.rs:475` `policy_allows_mcp` — store-backed policy bodies veto (forbid) only, cannot grant.
- `crates/gateway/src/mcp.rs:509` `filter_visible_tools` — `tools/list` filtered to Cedar-permitted tools for the verified principal.
- `crates/gateway/src/mcp.rs:1854` `cedar.evaluate(&preq)` — Cedar `PolicyRequest` → `state.cedar_engine()`; deny/require-approval handling.

Store-backed `[[rule]]` resource globs (`*`/`?`) compile as exact literal resource matches under Cedar 4.15 — use exact resources or a Cedar policy.

## 4. How the gateway dispatches MCP requests

- `crates/gateway/src/mcp.rs:1241` `handle_mcp_request_async_with_context` — parse hints, taint checks, persisted taint, tool pins, rate tracker, upstream dispatch, routing, taint snapshot, scrubbing + audit.
- `crates/gateway/src/state.rs:1585` `dispatch_mcp_via_pool`.
- `crates/mcp-pool/src/runtime.rs:408` `AsyncMcpPool` — `dispatch` (636), `dispatch_front` (736); `RmcpClientSession` (768) behind optional `rmcp` feature; `RmcpStdioConnectionManager` (885).
- `crates/mcp-pool/src/lib.rs` — `TransportKind`, `UpstreamServerConfig`, `McpPool`, `StdioProcessSession`.
- `crates/mcp-front/src/lib.rs` — standalone JSON-RPC/MCP front library (parser, registry, stdio/HTTP transport). **Not wired into the gateway runtime** — gateway implements its own `/mcp`.

Upstream forwarding is stdio; circuit breaker/retry/timeout/concurrency policies apply.

## 5. How the credential broker works

- `crates/gateway/src/mcp.rs`: `resolve_secret_via_broker` resolves secret references (fail-closed when the broker is unavailable); `upstream_payload` strips gateway-internal `params` (`token`, `hints`, `approval_id`, `args_hash`, `taint_labels`, `task_id`, `principal`, `operation`, `now`, `secret`) before every upstream dispatch; `inject_secret_into_upstream_payload` resolves `params.secret` (e.g. `env:MY_SECRET`) and injects the raw credential into `params.arguments.secret`, the key where MCP tools read arguments (fail-closed on a non-object `arguments`); `scrub_secret_value`, `redact_secret_markers`, `scrub_agent_visible_payload`, and `scrub_secret_value_json` scrub resolved values from agent-visible output; `extract_upstream_result_with_secrets` and `scrub_resolved_secrets` redact them from upstream error details before those are persisted as an audit reason.
- `crates/gateway/src/state.rs:53-94` `GatewaySecretResolver` — `env:`, `file:`, `vault:` secret schemes.
- `crates/broker/src/lib.rs:52` `SecretResolver`; resolvers: `StaticSecretResolver` (63), `EnvSecretResolver` (97), `FileSecretResolver` (125), `SchemeResolvingSecretResolver` (156), `HttpVaultSecretResolver` (183).
- `crates/broker/src/lib.rs:413` `RedactionPolicy`; `:476` `SecretScrubber`.
- `crates/broker/src/lib.rs:2489` `ResolvingCredentialBroker`; `:2521` `inject_resolved_into`.
- Resolved credential values and canary markers are scrubbed/redacted from agent-visible output; scrub errors fail closed on covered paths.

## 6. How audit records are written

- `crates/gateway/src/mcp.rs:280` `append_mcp_audit` — builds `AuditEntry`, seals entries, calls `store.append_audit_event`.
- `crates/gateway/src/state.rs:837` `seal_audit_entries` — chain `seq`/`prev_hash`/`hash` via `Sha256Hasher`; HMAC `sign_entry_with`; `persist_audit_log` (state.rs:865).
- `crates/core/src/audit.rs:14` `AuditEntry`; `:465` `append_entry`; `:972` `verify_sha256_chain`; `:1297` `verify_keyed_chain_with`.
- `crates/gateway/src/api.rs:1153` `handle_v1_audit_verify` — keyed HMAC chain + store hash chain verification.
- Default algorithm: unkeyed SHA-256 hash-chaining (tamper-evidence only). Optional `audit_algorithm = "hmac-sha256"` with runtime `audit_key` (never persisted in store).
- On covered MCP and mutating admin API paths, audit append failures fail closed before success is returned. Not proven for every lifecycle/background path.

### Example: verify a keyed audit chain locally

Configure `audit_algorithm = "hmac-sha256"` in config and pass the runtime `GATEWAY_AUDIT_KEY` (hex or base64) via environment variable so the key is never written to disk:

```bash
export SCOPEGATE_ADMIN_TOKEN="$(openssl rand -hex 32)"
export GATEWAY_AUDIT_KEY="$(openssl rand -hex 32)"

cat > /tmp/scopegate-keyed.toml <<EOF
[gateway]
listen_addr = "127.0.0.1:8080"
admin_listen_addr = "127.0.0.1:8081"
store_backend = "sqlite_wal"
database_url = "sqlite:///tmp/scopegate-keyed.db?mode=rwc"
fail_closed = true
audit_algorithm = "hmac-sha256"
EOF

# Terminal 1: start the gateway (print $SCOPEGATE_ADMIN_TOKEN if you need to copy it to Terminal 2)
SCOPEGATE_CONFIG=/tmp/scopegate-keyed.toml cargo run -p gateway
```

In a second terminal, export `SCOPEGATE_TOKEN` from Terminal 1, send an MCP request to record an audit event, and verify the keyed chain via `scopegatectl` (against the admin plane):

```bash
export SCOPEGATE_TOKEN='<paste-admin-token-from-terminal-1>'

# Record an audited MCP denial
curl -s -X POST http://127.0.0.1:8080/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"demo.forbidden","arguments":{}}}'

# Verify both HMAC signatures and the store-backed hash chain
SCOPEGATE_URL=http://127.0.0.1:8081 cargo run -p scopegate-ctl -- audit verify
# Expected output:
# ok=true checked_events=1 first_bad_seq=None
```

## 7. How approvals work

Four-eyes approvals bound to `args_hash`.

- `crates/gateway/src/mcp.rs:548` `load_approval_for_mcp` / `validate_approval_context` (mcp.rs:561) — approved status, tool/action match, `args_hash` equality.
- `crates/gateway/src/api.rs:1331` `handle_v1_approvals` — create/resolve using `AdminIdentity` label; four-eyes enforcement.
- `crates/gateway/src/api.rs:1594` `handle_v1_approvals_list`; `:1676` `handle_v1_approval_get`; `:1693` `handle_v1_approval_resolve`.
- `crates/broker/src/lib.rs:568` `ApprovalRequest`/`ApprovalRecord`/`ApprovalEvent`; `:1061` `StoreBackedAsyncApprovalPersistence`; `:1267` `ApprovalQueue` — `resolve_with_meta` (1449), `resolve_idempotent` (1534), `resolve_async` (1878); `:2079` `ApprovalBrokerService`.
- Approvals bind to `args_hash`, reject unbound calls, require a resolver distinct from the requester, reject re-resolution of terminal approvals; durable fields persist on SQLite WAL; concurrency test proves exactly one terminal resolution wins.

## 8. How storage and adapters interact

- `crates/store/src/lib.rs:395-472` `Store` trait — audit append/query/verify, approvals, tasks, policies, revocations, taint snapshots, tool pins, rate-limit snapshot CAS.
- `crates/store/src/lib.rs:682` `InMemoryStore`; `:732` impl; `:750` batch append.
- `crates/store/src/sqlite.rs:20` `SqliteStore` (default, WAL); `:155` Store impl; `:160` `append_audit_event`.
- `crates/store/src/postgres.rs:26` `PostgresStore` - run by the pg-tests CI job on every PR (Postgres 16); release-gate run still pending; advisory-lock tail (`pg_advisory_xact_lock`, key `0x534F5047`); not production-validated.
- `crates/store/src/migrations.rs:37` `sqlite_migrations` — embedded migrations 001-006; SQL under `crates/store/migrations/{sqlite,postgres}/`.
- `crates/store/src/durable.rs:17` `AuditAppendPlan`.

## Where to start as a contributor

| Area | Crates / files |
|---|---|
| Gateway runtime | `crates/gateway/src/` (server, mcp, state, config, lifecycle, api) |
| Core primitives | `crates/core/src/` (token, policy, audit, taint, config_schema) |
| Credential broker | `crates/broker/src/lib.rs` |
| Storage | `crates/store/src/` (lib, sqlite, postgres, migrations) |
| MCP pool/dispatch | `crates/mcp-pool/src/` (lib, runtime) |
| MCP front (standalone) | `crates/mcp-front/src/lib.rs` — not wired into gateway runtime |
| CLI/TUI | `crates/cli/src/` (main, tui, commands, model) |
| Dashboard | `dashboard/src/` |
| SDKs | `sdk/python/`, `sdk/ts/` |
| Bench/fuzz/e2e | `bench/`, `fuzz/`, `e2e/` |
| CI/workflows | `.github/workflows/` |

Local checks: `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --all --all-features`, `cargo audit`, `cargo deny check`; dashboard `npm ci && npm run build`; bench `python3 -m pytest bench -q`; fuzz `bash scripts/fuzz_smoke.sh`.
