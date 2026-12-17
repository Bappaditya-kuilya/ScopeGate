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

Initial audit: **9 vulnerabilities, 7 warnings**. Final audit (after sqlx 0.9 + biscuit-auth 7): **2 vulnerabilities, 2 warnings**.

## Final `cargo audit` result

Exit code 1 (vulnerabilities remain). Remaining findings:

| Crate | Version | Advisory | Reachable in default gateway binary? | Notes / upgrade path |
|-------|---------|----------|----------------------------------------|----------------------|
| `rmcp` | 0.8.5 | RUSTSEC-2026-0189 (DNS rebinding, Streamable HTTP server) | No — `cargo tree -p gateway -i rmcp` has no match for the default gateway build | Present via `mcp-front` (always depends on `rmcp`) and the optional `mcp-pool` `rmcp` feature. Patched in `rmcp` ≥ 1.4.0. |
| `rmcp` | 0.8.5 | RUSTSEC-2026-0462 (unbounded response buffering, Streamable HTTP client) | No — same as above | Patched in `rmcp` ≥ 3.9.0 (latest 3.15.x). Major upgrade (`0.8` → `3.x`) changes APIs in `mcp-front`/`mcp-pool`; schedule as its own migration. |

Warnings (no fixed upgrade available): `chrono` (RUSTSEC-2026-0543), `paste` (RUSTSEC-2024-0436) — both unmaintained. (`proc-macro-error` warning cleared by the biscuit-auth 7 upgrade.)

## `cargo deny` result

Configuration: new repo-root `deny.toml` (explicit license allowlist, bans warn on multiple versions/wildcards, unknown registries/gits denied).

- `cargo deny check licenses bans sources` — **pass** (after adding `Unicode-3.0` and `CDLA-Permissive-2.0` to the allowlist).
- `cargo deny check advisories` — **fail** with the same 2 remaining vulnerabilities above. No advisory ignores were added to `deny.toml`; the failures are intentional release-gate signals, not noise to suppress.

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
3. Migrate `rmcp` 0.8 → 3.x for the `mcp-front`/pool surfaces (not in the default gateway binary today).
4. Add TLS termination guidance (reverse proxy) — the gateway itself serves plaintext HTTP; TLS/mTLS remain operator responsibilities.
5. Wire `cargo audit` / `cargo deny check` as required (not best-effort) CI steps once the remaining advisories are cleared; keep `deny.toml` ignores at zero until then.

## Gaps not covered by this audit

- No penetration test, fuzzing run, or external security review was performed.
- Dashboard npm dependencies were out of scope for `cargo audit`; run `npm audit` separately before any hosted demo.
- Production vault/KMS adapters (TLS, auth, rotation) are not implemented; the vault resolver is plaintext HTTP only and fails closed on `https://`.
- S2 (Postgres + Redis multi-node, HA/degraded mode) is scaffold-only and was not validated against live infrastructure here.
