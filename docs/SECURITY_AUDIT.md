# ScopeGate — Security Audit (v0.1.0 preparation)

> Date: 2026-12-17. Scope: Rust workspace (`core`, `gateway`, `broker`, `store`, `mcp-front`, `mcp-pool`, `cli`) at branch `feat/prd-m0-m4`. This is a preparation audit for the first public preview tag, **not a security sign-off** and not a penetration test.

## Tools and method

- `cargo audit` 0.23.0 (installed locally for this pass) against `Cargo.lock`.
- `cargo deny` 0.22.3 with the new repo-root `deny.toml` (licenses/bans/sources).
- Manual code review of secret handling in `crates/gateway/src/config.rs`, `crates/gateway/src/mcp.rs`, `crates/broker/src/lib.rs`, and `crates/store/src/sqlite.rs`.
- Tracked-file secret scan (`git ls-files` + pattern grep). Matches were confined to test fixtures, redaction logic, the ignored dashboard bundle, and the legacy `reference/` Python tests; no private-key material was identified in tracked Rust source.

## Dependency updates applied in this pass

Lockfile patches first, then the `sqlx` major upgrade (v1 work, on `develop`):

| Package | Change | Advisories addressed |
|---------|--------|----------------------|
| `serde_json` | 1.0.154 → 1.0.157 | RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659 |
| `url` | 2.5.8 → 2.5.9 | RUSTSEC-2026-0592 |
| `serde`, `serde_core`, `serde_derive` | 1.0.229 (yanked) → 1.0.230 | Yanked-version warnings cleared |
| `pin-project-lite` | 0.2.17 (yanked) → 0.2.19 | Yanked-version warning cleared |
| `sqlx` (workspace) | 0.8.6 → 0.9.1; `libsqlite3-sys` 0.30.1 → 0.40.0 | RUSTSEC-2026-0459 cleared; `rsa` RUSTSEC-2023-0071 left the lockfile. Dynamic-SQL sites now use `sqlx::AssertSqlSafe` (audited: static fragments + binds only). Live Postgres validation re-passed on 0.9. |
| `biscuit-auth` (workspace) | 5.0.0 → 7.0.0; `ed25519-dalek` 2.2.0 → 3.0.0; `curve25519-dalek` 4.1.3 → 5.1.0 | RUSTSEC-2026-0620 cleared (patched ≥ 5.1.0). Wire-compatible both directions (5.x tokens verify on 7.x and vice versa). `proc-macro-error` warning left the lockfile. |
| `rmcp` (workspace) | 0.8.5 → 3.15.0 (features unchanged: `client`, `server`, `transport-io`) | RUSTSEC-2026-0189 and RUSTSEC-2026-0462 cleared (patched ≥ 1.4.0 / ≥ 3.9.0). `*RequestParam`→`*RequestParams` renames, `Content`→`ContentBlock`, `#[non_exhaustive]` builders in `mcp-front`; `mcp-pool` stdio client `().serve((stdout, stdin))` unchanged. Live env-gated stdio handshake re-passed. Unmaintained `paste` warning left the lockfile (now `pastey`). |

Initial audit: **9 vulnerabilities, 7 warnings**. Final audit (after sqlx 0.9 + biscuit-auth 7 + rmcp 3): **0 vulnerabilities, 1 warning**.

## Final `cargo audit` result

Exit code 0. **No vulnerabilities remain.** Remaining finding is a warning only:

| Crate | Version | Advisory | Reachable in default gateway binary? | Notes / upgrade path |
|-------|---------|----------|----------------------------------------|----------------------|
| `chrono` | 0.4.45 | RUSTSEC-2026-0543 (unmaintained) | Yes (transitive) | No fixed upgrade available; tracked for replacement when a maintained alternative is adopted. |

Warnings (no fixed upgrade available): `chrono` (RUSTSEC-2026-0543) only. (`proc-macro-error` cleared by biscuit-auth 7; `paste` cleared by rmcp 3.)

## `cargo deny` result

Configuration: new repo-root `deny.toml` (explicit license allowlist, bans warn on multiple versions/wildcards, unknown registries/gits denied).

- `cargo deny check licenses bans sources` — **pass** (after adding `Unicode-3.0` and `CDLA-Permissive-2.0` to the allowlist).
- `cargo deny check advisories` — **pass** (0 vulnerabilities; `chrono` unmaintained warning allowed). No advisory ignores were added to `deny.toml` (ignores still zero). Both commands also run as blocking CI steps in the required `rust` check.

## Controls verified in code

- **Fail-closed defaults:** `GatewayConfig::default()` sets `fail_closed = true`, `require_token_scope_for_action = true`, `dry_run = false`; the production Docker template (`docker/scopegate.toml`) keeps these and permits nothing until an operator adds real rules.
- **Gateway holds no Biscuit private key:** `parse_biscuit_public_key` accepts only a public key (hex/base64). `PrivateKey::new()` (biscuit-auth 7; formerly `KeyPair::new()`) appears only in tests (`config.rs`, `token.rs`, `api.rs`, `mcp.rs` test helpers).
- **No secret logging found:** grep for tracing/println of secrets in `gateway`/`broker`/`store` returned no matches. Resolved secrets are redacted (`Debug` prints `[REDACTED]`), and agent-visible MCP payloads are scrubbed (`scrub_agent_visible_payload`, `SecretScrubber`). Startup logs redact database-URL passwords (`redact_url_password` in `crates/gateway/src/main.rs`, unit-tested) — found and fixed during the S2 Compose smoke test, where the Postgres URL was initially logged verbatim.
- **Broker injection boundary:** secrets are resolved by reference (`env:`/`file:`/`vault:`) and injected only into the upstream `tools/call` payload in `mcp.rs`; missing/unresolvable secrets fail closed with an audit event.
- **Container hardening:** gateway image is distroless, non-root (numeric UID 65534), Compose runs it `read_only` with `cap_drop: ALL` and `no-new-privileges`.

## Release gate

**v0.1.0 must remain labelled preview, not production-ready, until at least the reachable majors are resolved or explicitly risk-accepted:**

1. ~~Evaluate `sqlx` 0.8 → 0.9~~ — **done** (0.9.1; `libsqlite3-sys` 0.40.0; live Postgres re-validated).
2. ~~Evaluate `biscuit-auth` 5 → 7 / `ed25519-dalek` 3~~ — **done** (7.0.0; `curve25519-dalek` 5.1.0 clears RUSTSEC-2026-0620; token wire format compatible both directions, verified empirically).
3. ~~Migrate `rmcp` 0.8 → 3.x~~ — **done** (3.15.0; `mcp-front` model port + `mcp-pool` stdio client renames; live handshake re-validated).
4. Add TLS termination guidance (reverse proxy) — the gateway itself serves plaintext HTTP; TLS/mTLS remain operator responsibilities.
5. ~~Wire `cargo audit` / `cargo deny check` as required CI steps~~ — **done**: both run as blocking steps (fast-fail, before compile) in the `rust` CI job, which is a required status check on `main` and `develop`. Tools installed via `taiki-e/install-action` with pinned versions (`cargo-audit@0.23.0`, `cargo-deny@0.22.3`, `fallback: none`). `deny.toml` ignores remain zero.

## Gaps not covered by this audit

- No penetration test, fuzzing run, or external security review was performed.
- Dashboard npm dependencies were out of scope for `cargo audit`; run `npm audit` separately before any hosted demo.
- Production vault/KMS adapters (auth, secret rotation) are not implemented; the vault resolver supports `http://` and `https://` with rustls certificate verification, redirects disabled, and fails closed on request failure, invalid URL, or untrusted certificate.
- S2 (Postgres + Redis multi-node, HA/degraded mode) is scaffold-only and was not validated against live infrastructure here.
- **Accepted risk — mutation/audit non-atomic:** On task revoke, approval resolve, and policy upsert, the mutation commits before the audit event is appended; the two are not atomic. With `fail_closed=true`, an append failure returns 503 but the mutation is not rolled back; with `fail_closed=false`, the request falls through to success. Detect with `GET /v1/audit/verify`.
- MCP dispatch enforces approval args-hash binding against the client-supplied hash, but creation-time canonical argument binding is not proven, so replay protection is partial; full `rmcp` front/pool/upstream, streamable HTTP, and deep result-schema validation remain incomplete.
