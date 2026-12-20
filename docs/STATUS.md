# ScopeGate — Status

> Factual status snapshot (2026-11-21; branch updates 2026-12-02 and 2026-12-17). Not a release sign-off.

## Merged to `main` — 2026-12-17 (PR #3)

- `feat/prd-m0-m4` merged to `main` as PR #3 (merge commit `ba22938`); all CI checks green (rust, bench, dashboard, sdk). One CI-only fix landed with it: quote-free Rust CI step name (YAML `: ` parse error).
- Production preparation on `main`: distroless gateway image, nginx-unprivileged dashboard image, production Compose (default + `--profile s2`), security audit (`docs/SECURITY_AUDIT.md`), benchmark evidence (`docs/BENCHMARK_RESULTS.md`), quickstart/release docs.
- Tag `v0.1.0` created on the snapshot; published release artifacts pending (see `docs/RELEASE.md`). Active development continues on `develop` (fast-forwarded to this snapshot, branch-protected alongside `main`).

## Branch update — 2026-12-17 (`feat/prd-m0-m4`, production preparation)

- **Release prep:** distroless gateway image + nginx-unprivileged dashboard image build; production Compose (default SQLite stack healthy; `--profile s2` gateway+Postgres healthy, verified 2026-12-17). See `docs/RELEASE.md`, `docs/QUICKSTART.md`, `docs/BENCHMARK_RESULTS.md`.
- **Security audit:** `cargo audit` initial 9 vulnerabilities → **0 remain** after lockfile patches (`serde_json`, `url`, `serde*`, `pin-project-lite`), the `sqlx` 0.9 upgrade (cleared `libsqlite3-sys`/`rsa`), the `biscuit-auth` 7 upgrade (cleared `curve25519-dalek`), and the `rmcp` 3.15 upgrade (cleared both `rmcp` advisories). One unmaintained warning remains (`chrono`, no fix available). `cargo deny` licenses/bans/sources/advisories all pass. See `docs/SECURITY_AUDIT.md`. **v0.1.0 remains preview, not production sign-off.**
- **Postgres:** live validation passes (`scripts/validate_postgres.sh`: connect → migrate → re-migrate → audit chain → restart continuity). Fixed a real migration-splitter bug (semicolons in SQL comments) found by the live test.
- **Load baseline:** `scripts/run_load_test.sh` end-to-end loopback (10s, concurrency 10): 19,123 requests, 0% errors, p50 3.348 ms / p99 11.056 ms — above the PRD G3 hot-path target as an HTTP measurement; not hot-path evidence.
- **Runtime wiring now live (supersedes 2026-12-02 \"still not done\" where noted):** Cedar engine initialized at startup + decision cache; encoded-Biscuit verification in `/mcp`; credential-broker injection into upstream `tools/call`; dry-run gating across lifecycle/MCP denial paths; SHA-256 audit anchor available by default (`sha256` is now the default algorithm). Still incomplete: full `rmcp` server front (gateway dispatch is minimal JSON-RPC), production vault/TLS, multi-node S2/HA, OTel export, hosted demo, signed release artifacts.
- **Dashboard:** Hiregram Dark Prestige redesign with glass components and SVG icons; Playwright axe WCAG 2.1 AA + keyboard tests pass locally (not yet in CI).

## Branch update — 2026-12-19 (`develop`, T10–T17 loop)

- **Merged to `main`: no** (PR #3 state above is still the `main` baseline; `develop` carries the T10–T17 slices).
- **CI green on `develop` @ `4fcd809`:** Rust CI [50490721630](https://github.com/Bappaditya-kuilya/ScopeGate/actions/runs/50490721630) success; Scaffold checks [50490721585](https://github.com/Bappaditya-kuilya/ScopeGate/actions/runs/50490721585) success including new `enforce` job (artifact `bench-enforce-artifacts`).
- **Done this loop:** T10 rate-snapshot version guard; T11 scoped audit fail-closed injections; T12 MCP args-hash binding + shape/fail-closed edges; T13 Postgres parity (10 live tests) + backup/restore/rollback drill; T14a shared-store rate merge + approval eviction; T14b Redis SSE fan-out (live-proven); T15 load/failure/restart drills (5/5 PASS, `e2e/logs/20261219T125052Z-t15/`); T17 per-mode enforce matrix (baseline/enforce 45/45, dryrun 44+1 precise xfail) + CI enforce job. T14c design doc: `docs/design/t14c-ha-degraded.md` (§6A degraded-observable step 1 + §3 approval-eviction step 2 + §4 audit-tail batch/lock step 3 + §2 rate CAS step 4 implemented + unit-tested 2026-12-20; HA drill deferred to Checkpoint F multi-node). T16 review packet prepared: `docs/security-review-packet.md` (no sign-off). T18 artifact script: `scripts/build_release.sh` (nothing published).
- **Still open for v1:** T14c implementation (CAS counters, degraded-observable mode, HA drills), T16 independent sign-off (external), T18 hosted demo + published artifacts (external), PR `develop`→`main` + tag. Full `rmcp` front, OTel export, native gateway TLS remain incomplete (TLS = reverse proxy).

## Branch update — 2026-12-02 (`feat/prd-m0-m4`)

- **Toolchain:** Rust 1.100.0 locally; `cargo fmt --all --check` and `cargo clippy --all-targets --all-features -- -D warnings` pass.
- **Tests:** `cargo test --all` **440 passed, 0 failed**; `cargo test --all --all-features` **478 passed, 0 failed**.
- **CI:** runs both default-feature and all-feature test suites (`biscuit`, `cedar`, `rmcp` included), plus blocking `cargo audit` and `cargo deny check advisories licenses bans sources` steps (pinned tool versions, fast-fail before compile) inside the required `rust` check.
- **Dashboard:** `npm ci && npm run build` passes; Timeline adds non-color decision badges, keyboard-accessible detail drawer, and filter empty states. Playwright+axe spec is an opt-in scaffold (not installed in CI).
- **Bench:** unconfigured **38 passed, 7 xfailed**; report now includes PRD §14 pass conditions as targets.
- **Docs:** added `docs/PRD.md` and ADRs `0006`–`0011`.
- **Scaffolds added:** explicit SHA-256 audit chain/anchor helpers (now the default algorithm as of 2026-12-17); HTTP (plaintext-only) vault secret resolver; Postgres migration statement splitting fix.
- **Still not done (2026-12-02 snapshot; partly superseded 2026-12-17):** Biscuit/Cedar runtime wiring, full `rmcp` front/pool, broker injection in the live path, production vault/TLS, decision cache, S2/HA/load, OTel, hosted demo, release artifacts, security sign-off. Superseded in part: Biscuit verify + Cedar init + decision cache + broker injection + dry-run are now wired (see 2026-12-17 update); full `rmcp` front, vault/TLS, multi-node S2/HA, OTel export, hosted demo, signed artifacts, and sign-off remain open.

## Baseline snapshot (2026-11-21, historical)

- **`cargo fmt --all --check`:** pass
- **`cargo clippy --all-targets -- -D warnings`:** pass
- **`cargo test --all`:** pass
- **Bench (`bench/` pytest harness):** **38 passed, 7 xfailed** unconfigured; configured clean-gateway local sqlite+stdio capture **45 passed, 0 xfailed** (`e2e/logs/phase3a-t6-live-bench-20261121T170500Z/`, clean gateway/data dir, commit `30bdcfc`, evidence only — not enforce-mode sign-off). 4 capability + 3 live-gateway integration tests pass when configured but remain env-gated in unconfigured runs.
- **Dashboard build:** pass (`cd dashboard && npm run build`)
- **SDK checks:** pass — Python `py_compile` (`sdk/python/src/scopegate_sdk/__init__.py`), TypeScript `tsc -p tsconfig.json --noEmit` (`sdk/ts`)
- **Operator CLI (2026-11-26):** `crates/cli` adds `scopegatectl` (one-shot commands + ratatui TUI over the v1 API); `cargo test -p scopegate-ctl` 13 passed, fmt/clippy green, live smoke against the sqlite demo gateway passed. Client only; preview tooling, not a sign-off surface.

## Captured S1 proof artifacts

- **Consolidated index:** [`e2e/FINAL_S1_EVIDENCE.md`](../e2e/FINAL_S1_EVIDENCE.md) (artifact paths, proved outcomes, gaps).
- **`e2e/logs/phase3a-t6-live-bench-20261121T170500Z/`** (configured live bench, 2026-11-21, commit `30bdcfc`, clean `/tmp/scopegate-t6-clean`): clean local sqlite_wal+stdio demo gateway; `bench -q` **45 passed, 0 xfailed, 0 failed** (exit 0). Includes 4 capability env-gated tests and 3 live-gateway integration tests passing when configured. **Evidence only; not enforce-mode sign-off/release bundle.**
- **`e2e/logs/phase2c-live-bench-20261121T160243Z/`** (configured live bench, 2026-11-21, commit `d12c9ee`): clean local sqlite_wal+stdio demo gateway; `bench -q` **44 passed, 1 xfailed, 0 failed**; pre-dates confused-deputy live wiring. Same-instance rerun contamination caveat. **Evidence only.**
- **`e2e/logs/task1-verify-20261121T150439Z/`** (quick verification capture, 2026-11-21): `demo_flow` **RC=0**, `api_flow`+`restart_persistence` completed, audit verify OK, bench baseline 38p/7x. Confirms `gateway_help_probe` soft-fail (124) is non-blocking. **Evidence only.**
- **`e2e/logs/proof-s1-source-20261120T194149Z/`** (`evidence-manifest.json`, `scopegate.e2e_evidence_manifest.v1`, commit `2e16912`, UTC `2026-11-20T19:46:31Z`, `store_backend=sqlite_wal`): captured sqlite-backed source-runtime/API-flow evidence. `demo_flow.summary.log` records `FAILURES: gateway_help_probe:124`. Bench in this artifact: baseline 38p/7x. **Evidence only; not S1 sign-off.**
- **`e2e/logs/proof-s1-source-restart-20261120T201236Z/`**: restart-persistence capture (same sqlite_wal DB/config), pre-restart S1 flow + post-restart audit verify/continuity and task-state continuity. **Evidence only.**

## Checkpoint C status (factual snapshot, 2026-11-21)

- **Green:** fmt/clippy/test-all pass, bench 38p/7xf unconfigured; configured clean-gateway sqlite+stdio capture 44p/1xf (evidence only).
- **Capability status:** taint/rug-pull/secret-redaction handler/store enforced with Rust tests and live-gated bench assertions passing when configured; cross-task isolation has concurrent router-level Rust proof (global `AppState` mutex removed, per-subsystem locks, 20 mixed-request integration test); confused-deputy live concurrent HTTP bench wired/env-gated (passes configured, xfails unconfigured).
- **Restart/durability:** rate/budget snapshot hardening done (`persist_rate_limit_state`, dirty persist, sync API/MCP persist coverage, fail-closed load/persist, newer-schema version guard); accepted risk documented: one full global row upsert per dirty persist (no batching/checkpoint), no integrity signature, config-drift applied as-is. Full append-before-return/crypto audit guarantees across all runtime paths unproven.
- **Not done (2026-11-21 snapshot):** S2/HA/load, Biscuit/Cedar/full rmcp/secret broker guarantees, security sign-off, enforce-mode/release bundle, v0.1.0 artifacts. (Superseded in part 2026-12-17: single-node Postgres validated + load baseline exist; guarantees/sign-off/artifacts still open — see top update.)

## Honest remaining gaps

- **Bench/evidence:** unconfigured 38p/7x; configured clean-capture 45p/0x evidence-only (`phase3a-t6-live-bench-20261121T170500Z`). 4 capability + 3 live-gateway integration tests env-gated in unconfigured runs; pass configured. No enforce-mode/live release bundle.
- **Durability/audit:** append-before-return/crypto audit guarantees across all runtime paths/scenarios unproven. Rate/budget snapshot accepted risk: one global row upsert per dirty persist, version guard rejects newer schemas, no integrity signature, config-drift as-is. Restart-safe proof across all scenarios incomplete.
- **S2/HA/load:** single-node Postgres validated (`scripts/validate_postgres.sh` passes live); multi-node HA/Redis streams and load sign-off not implemented. Load baseline recorded in `docs/BENCHMARK_RESULTS.md` (end-to-end HTTP, G3 target not met by that measurement).
- **Security/release:** no Biscuit/Cedar/full rmcp/secret broker hardening sign-off; `cargo audit` clean (0 vulnerabilities) after the `sqlx` 0.9 + `biscuit-auth` 7 + `rmcp` 3.15 upgrades (see `docs/SECURITY_AUDIT.md`); tag `v0.1.0` exists, published artifacts/checksums pending.
