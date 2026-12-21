# ScopeGate Master Execution Plan

> **For agentic workers:** Orchestrator-managed, 20-lane execution. Every lane must produce evidence (`VERIFIED` by command/test or `READ` with `path:line`). No claim without a test. Do not edit before recon output is synthesized.

**Goal:** Move ScopeGate from preview `v0.1.0` toward an honest, hardened `v0.2` secure-core preview, then beta/v1.0 gates, without overstating security.

**Architecture:** Rust workspace (`core`, `gateway`, `broker`, `store`, `mcp-front`, `mcp-pool`, `cli`), SQLite single-node v1 default, optional Postgres profile, HTTP `/mcp` agent plane and `/v1/*` admin plane, hash-chained audit, Biscuit capability tokens, Cedar policy, approval gate, dashboard.

**Tech Stack:** Rust 1.94+, axum 0.7, tokio, sqlx 0.9, biscuit-auth 7, cedar-policy 4, rmcp 3, SQLite WAL, Docker Compose, Vite/React/TypeScript, Python pytest bench.

**Spec:** User-supplied ScopeGate Master Plan (Parts A–G) + current repo at commit `9b0d7d5`.

## Global Constraints

- Work on `main` only; no force-push, no history rewrite, no branch/remote deletion.
- Never mention outside inspiration sources in files, commits, or PRs.
- Do not use `sed` to edit files. Use exact-string edits/write only.
- Preserve working behavior; no test deletion/skipping/suppression to get green.
- Auth applies to `/v1/*`; public `/healthz`, `/readyz`; `/mcp` enforces its own token rules. `/metrics` decision must be explicit.
- Never set a principal from request body/unverified headers.
- Keep docs honest: preview until gates pass.
- Gate every implementation slice: targeted tests, then `cargo fmt --all --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --all --all-features`.
- Commit small atomic slices; no AI/tool co-author trailers.

## Current Verified Baseline (session start)

- Repo directory: `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent`; `main` at `9b0d7d5`, pushed to `origin`.
- Prior session gate: 625 tests passed; not rerun yet this session.
- P0 fixes already present: `/v1/*` admin bearer auth + startup non-loopback guard, typed store policy with deny precedence, principal from verified token, signed token parser (unsigned object rejected), approval `args_hash` + distinct resolver in memory, deny-all empty policy, compose loopback + sha256 default.
- Recon needed on current commit: Cedar wiring claim, token issuance path, durable approvals, keyed audit, Postgres tail lock, secrets/broker live path, `tools/list` filtering, request limits/panics, TLS stack, bench realism, dashboard CSP/auth, docs/security contact, release/fuzz/load.

## 20 Lanes

| Lane | Focus | Primary files | First deliverable | Wave |
|---|---|---|---|---|
| L01 | Auth/route surface + `/metrics` | `crates/gateway/src/server.rs` | Route enumeration test + auth gap list | Recon -> W1 |
| L02 | Split agent/admin listeners | `server.rs`, `main.rs`, `config.rs` | Feasibility + minimal config/API plan | Recon -> W2 |
| L03 | HTTP limits + lock panics (F-11/F-13) | `server.rs`, lock call-sites | Timeout/body/concurrency layers + poison-safe locks | Recon -> W1 |
| L04 | Cedar truth + policy engine (F-07) | `state.rs`, `lifecycle.rs`, `mcp.rs`, core | Prove runtime wiring; tests decide result | Recon -> W2 |
| L05 | Token issuance/keygen CLI (F-18) | `crates/core`, `crates/cli`, `config.rs` | `init` / `token issue` offline signing | Recon -> W1/W2 |
| L06 | Attenuation/revocation/budget | `core` token, `gateway/mcp.rs`, CLI | Child cannot exceed parent; revoke/budget tests | Recon -> W2 |
| L07 | `tools/list` policy filter (F-19) | `mcp.rs`, `lifecycle.rs` | Filtered list regression test | Recon -> W2 |
| L08 | Approval durability/four-eyes (F-04) | `api.rs`, store migrations, schema | Persisted requester/resolver, single-use/TTL | Recon -> W2/W3 |
| L09 | Keyed audit + checkpoints (F-10) | `core/audit.rs`, store, config, CLI | HMAC chain tamper test + verify/export | Recon -> W2/W3 |
| L10 | Postgres tail serialization | `store`, audit, CI scripts | Advisory lock used; env-gated test proof | Recon -> W3 |
| L11 | Broker live path + scubbing (F-20) | `broker`, `mcp.rs`, `state.rs` | Inject env/header not params; canary scrub test | Recon -> W3 |
| L12 | Single TLS stack (F-12) | `crates/mcp-front/Cargo.toml`, `Cargo.lock` | rustls-only build without libssl-dev | Recon -> W1 |
| L13 | Real-gateway attack bench (F-17) | `bench/` | Bench drives gateway process; missing classes | Recon -> W3 |
| L14 | Dashboard auth/CSP/design (F-14) | `dashboard/`, `docker/nginx.conf` | No baked token; CSP; console UX | Recon -> W4 |
| L15 | Docs/security/repo cleanup (F-16/F-21/F-22/F-23) | `SECURITY.md`, docs, `reference/`, artifacts | Honest quickstart, contact, stale paths gone | Recon -> W1 |
| L16 | Release engineering | `.github/`, `scripts/`, `docker/` | CI gates, signed release plan, SBOM, scope | Recon -> W4 |
| L17 | Fuzz + load | new `fuzz/`, scripts | Parser fuzz targets + load harness | Recon -> W4 |
| L18 | Onboarding `doctor`/`demo` (G9) | `crates/cli`, scripts, docs | Unsafe config rejected; 5-min blocked demo | Recon -> W4 |
| L19 | Test integrity + regression map | tests, full gate | Full gate baseline + missing regression map | Recon -> W1/W4 |
| L20 | Independent verification/review | whole repo | Final gate + reviewer sign-off checklist | Recon -> W5 |

## Execution Waves

- **Wave 1 (DONE, committed def3629):** L12 single rustls stack (reqwest default-features=false, openssl/native-tls/hyper-tls removed from lock), L03 30s request timeout + poison-safe mutex locks, L01 route-enumeration auth test, L15 deny.toml dead reference, L19 env-gated skips now `#[ignore]` (10 pg + 1 rmcp, honest counts), L06 token forgery fix (narrow across all SG blocks) + server-side `now` + test, L07 `tools/list` per-tool policy filter + test, L19 full gate green (fmt/clippy/test, 615 executed + 11 ignored, 0 failed).
- **Wave 2 (next):** L05 `init`/`token issue` CLI (offline signing), L04 Cedar on MCP path + prove Cedar flips decision, L06 budget enforcement + revocation durability, L08 durable approvals (requester/resolver/single-use/TTL), L09 keyed audit (HMAC), L02 agent/admin listener split.
- **Wave 2:** L04/Cedar truth + L07 tools filter + L06 attenuation (serialize owners on `mcp.rs`), L08 approval durable, L09 keyed audit, L02 listeners.
- **Wave 3:** L10 Postgres tail lock, L11 broker edge injection/scrub, L13 real-gateway bench.
- **Wave 4:** L14 dashboard/CSP, L16 release/CI, L17 fuzz/load, L18 onboarding, docs truth pass.
- **Wave 5:** L20 full gate, diff review, honest README/CHANGELOG/VERSION label (`v0.2` preview only if gates green).

## Review Focus (must have tests)

1. New route added without auth -> route-enumeration test fails unless explicitly public.
2. `tools/list` leaks tool names not permitted by policy -> filtered-list test.
3. Token minted/attenuated offline exceeds parent TTL/budget/scope -> attenuation test.
4. Approval replayed/changed args/self-resolved/restart loses requester -> integrity tests.
5. Audit row edited and unkeyed hash recomputed -> keyed verification fails.
6. Secret injected into agent-visible params/output/audit -> canary test.
7. Slow client / poisoned lock crashes request path -> 503/timeout test, no panic.
8. Empty/malformed policy config reverts to permit -> fail-closed tests.

## Verification Gate

```bash
cd /teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all --all-features
```

Plus lane-specific tests and real process probe for bench/compose. Record exact output in `/tmp/opencode/verification/`.
