# ADR-013: Keyed audit, append-before-return sealing, transport-edge secrets + canary scrub

Date: 2026-12-22
Status: Proposed (awaiting review)
Supersedes: none (adds to P0-8/P0-9/P0-10 scope)

## Context

Phase 1 made Cedar the single MCP policy decision source. Phase 2 hardens the audit and secret surfaces:

1. **Keyed audit:** Core already has `HmacSha256Hasher`, `sign_entry_with`, and `verify_keyed_chain_with` (behind `sha2` feature, `crates/core/src/audit.rs:95/1289/1297`) plus tests, but they are **not wired** end-to-end: there is no `audit_key` config, `audit_hasher` never returns the keyed hasher, entries are not signed, and `/v1/audit/verify` never uses `verify_keyed_chain_with`. The store (`AuditEvent`, `crates/store/src/lib.rs:133`) has no `signature` field, so signatures cannot durably persist.
2. **Append-before-return:** Core has `stage`/`append_staged` (fail-closed). Gateway `handle_and_persist_audit` (`state.rs:1693`) persists before returning but does not seal entries with a keyed signature before return.
3. **Transport-edge secrets:** `resolve_secret_via_broker` (`mcp.rs:72`) injects before upstream dispatch (`mcp.rs:2032`) and `scrub_secret_value_json` (`mcp.rs:106`) redacts agent-visible output (`mcp.rs:2189`). Canary scrub tests exist (`mcp.rs:5078`, `5123`). This largely exists; Phase 2 enforces it end-to-end and records scrub decisions in audit (never the secret itself).

The store assigns `seq`/`prev_hash`/`hash` in `append_audit_events` (`store/src/durable.rs:33`, `sqlite.rs:172`, `postgres.rs:162`), so a durable keyed signature must be computed over the final store-assigned entry (`seq`, `prev_hash`, hash) and persisted alongside it.

## Decision

Implement end-to-end keyed audit + sealed append-before-return + enforced transport-edge secret scrub with canary proof.

### 1. Config: audit key material (`config_schema.rs`, `config.rs`)

- `FileConfig.gateway.audit_key: Option<String>` and `GatewayConfig.audit_key: Option<String>`.
- Env: `SCOPEGATE_AUDIT_KEY` / `GATEWAY_AUDIT_KEY` (hex or base64; gateway stores decoded `Vec<u8>` internally, never plaintext in config struct beyond the raw env value — the raw value is held in memory only for the process lifetime).
- Validation (fail-closed startup): if `audit_algorithm == "hmac-sha256"` then `audit_key` must be present and non-empty; `audit_algorithm` must be one of `sha256`/`fnv1a64`/`hmac-sha256` (unknown → config error).
- `audit_hasher(config)` returns `HmacSha256Hasher` when algorithm is `hmac-sha256` (requires `sha2` feature; error at startup if not compiled).
- Add `audit_keyed_hasher(config) -> Option<(HmacSha256Hasher, Vec<u8>)>` returning hasher + decoded key when keyed.

### 2. Durable signature column (`store`)

- Add `signature: Option<Vec<u8>>` to `store::AuditEvent` (`lib.rs:133`), `#[serde(default, skip_serializing_if = "Option::is_none")]`.
- `to_store_audit_event` (`lifecycle.rs:131`) carries `entry.signature`.
- `AuditAppendPlan::materialize` preserves `signature` (it already keeps the whole `event`, overriding only seq/prev_hash/hash).
- `row_to_audit` (sqlite + postgres) reads `signature` via `try_get(...).ok().flatten()` (missing column → None, for existing DBs).
- `append_audit_events` INSERT (sqlite + postgres) binds `signature`; `verify_audit_chain` SELECT includes `signature`.
- Migrations: add `signature BLOB` (sqlite) / `signature BYTEA` (postgres) to the v1 `CREATE TABLE IF NOT EXISTS audit_events` for fresh DBs. Version-6 migrations (`ALTER TABLE audit_events ADD COLUMN signature ...`) for existing DBs at v5 (postgres uses `IF NOT EXISTS`; sqlite runs once via migration tracking). Update `embedded_migrations_present` test `len()==5` → `6`.
- `compute_audit_hash` does NOT include signature (correct: signature signs the payload).

### 3. Gateway seals entries before return (`state.rs`, `mcp.rs`, `api.rs`)

- `handle_and_persist_audit` (`state.rs:1693`): after `handle_with_audit_log` produces `audit_log` (new entries with core-computed ts/fields but seq=0/hash=None — core leaves seq/hash unset), and before `persist_audit_log`, if keyed configured, seal each entry: query store head for prev_hash/next_seq (via `query_audit` last event), assign core 0-based seq, compute hash via `compute_audit_hash`, sign canonical payload with keyed hasher, set `entry.signature`. Then `persist_audit_log` stores the sealed entries (signature carried through `to_store_audit_event`).
  - Seal happens BEFORE the response outcome is returned → true append-before-return. If sealing or persist fails → fail-closed deny (existing behavior).
- `append_mcp_audit` (`mcp.rs:276`): sealed via the same path (it calls store append directly); refactor to route through the sealing helper so MCP audit entries are keyed too.
- `v1_audit_verify` (`api.rs:1145`): when keyed configured, reconstruct `AuditEntry` from store events (including `signature`) and call `verify_keyed_chain_with`; else existing `verify_chain`/anchor behavior. Fail closed on missing/invalid signature.
- `v1_audit_anchor` includes `signature` in reconstructed entries.

### 4. Transport-edge secrets + canary scrub (`mcp.rs`, `broker`)

- Secret injection (`resolve_secret_via_broker` before upstream) and output scrubbing (`scrub_agent_visible_payload`) already exist. Phase 2 adds:
  - Audit records `secret_scrubbed` obligation/decision when a secret is redacted (never the secret value).
  - Enforced scrub: no opt-out path that returns resolved secrets to the agent.
  - Canary test: inject a canary secret (`TEST_CANARY_SECRET` / fixed canary), call a tool through upstream, assert agent-visible output contains `[REDACTED]` not the canary, and audit records the denial/scrub decision without the canary.

### 5. Tests (red first)

- `crates/core/tests/keyed_audit.rs`: sign + verify keyed chain; verify rejects unsigned/tampered entries; `verify_keyed_chain_with` fail-closed.
- `crates/store/tests/`: signature round-trip through sqlite append/query/verify (signature stored and read back).
- `crates/gateway/tests/keyed_audit.rs`: end-to-end — configure `audit_algorithm=hmac-sha256` + `audit_key`, issue MCP calls, `/v1/audit/verify` returns ok; tamper → fail-closed; without key → fnv/sha256 unchanged.
- `crates/gateway/tests/`: canary scrub end-to-end (inject canary → output redacted → audit records decision without canary).
- Config validation tests: hmac-sha256 without key → config error; unknown algorithm → error.

### 6. Gate

`cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --all --all-features` (postgres live tests env-gated and not run in gate), plus new keyed-audit/canary tests. Re-run quickstart blocked-attack probe.

## Consequences

- Keyed audit signatures are durably stored and verified; tampering is detected fail-closed.
- `hmac-sha256` requires the `sha2` feature (gateway compiles with it) and a configured key; misconfiguration fails closed at startup.
- Store `signature` column added to both backends; existing DBs at v5 get it via version-6 migration (reads degrade gracefully to None if absent).
- Postgres remains experimental/off-by-default; keyed audit verified primarily via sqlite (default store).
- No new dependencies (`hmac`, `sha2` already optional dependencies of core).

## Open item

Migration execution path: `sqlite.rs` unit tests call `connect()`+`migrate()` against real temp DBs (lines 1342, 1648, 1775). Version-6 `ALTER TABLE ... ADD COLUMN signature` runs once per fresh DB. Validated against sqlite syntax; no `IF NOT EXISTS` for sqlite ADD COLUMN, but migration tracking ensures single execution.

---

Review requested: confirm this spec, then I will create branch `p2-1-keyed-audit-secrets`, write red tests, implement, gate, and PR/merge into protected `main`.
