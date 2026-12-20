# ScopeGate v1 — Handover Context

_Last updated: 2026-12-20 (UTC). Branch: `develop` HEAD (see `git log`). Authoring agent: Kisuke._

## Where this is

- Repo: `/teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent`
- Remote: `https://github.com/Bappaditya-kuilya/Multi-tool_Orchestrator_Agent.git` (ScopeGate)
- Branches: `develop` is the active branch (16 commits ahead of `main`, pushed). `main` is at PR #3 merge (`ec1e434` / PR state in `docs/STATUS.md`).
- No PR opened `develop` → `main`. No new tag. Do **not** merge/tag without required CI green + review.
- Unrelated old file: `/teamspace/studios/this_studio/context.md` is studio-cleanup notes, not this project.

## What is done (this loop, factual)

CI on `develop` @ `4fcd809` is green (push):
- Rust CI: https://github.com/Bappaditya-kuilya/ScopeGate/actions/runs/50490721630 (success)
- Scaffold checks: https://github.com/Bappaditya-kuilya/ScopeGate/actions/runs/50490721585 (success, includes `enforce` job; artifact `bench-enforce-artifacts`)

Commits (newest first):
- `e1444a3` docs: T17 CI-verified; T16 review packet and T18 release script prep
- `4fcd809` feat(v1): T17 enforce matrix per-mode gateways and CI job; T14c design doc
- `7d25678` feat(v1): T15 load/failure/restart drills with live evidence
- `bc6b94a` feat(v1): T14b Redis pub/sub SSE fan-out (opt-in, live-proven)
- `5cd76bb` feat(v1): T14a shared-store rate merge and approval eviction
- `1884235` feat(v1): T13 Postgres parity suite and live backup/restore/rollback drill
- `2ba8e34` feat(v1): T12 MCP enforcement hardening (args-hash binding, shape checks, fail-closed edges)
- `9ef2991` feat(v1): T11 scoped audit fail-closed proof and doc honesty
- `d73b4e4` feat(v1): T10 rate snapshot version guard and accepted-risk note
- `254034e` feat(v1): vault https via ureq and gateway vault dedup; default audit sha256

Delivered / evidenced:
- **T10** `[x]` — rate-limit snapshot `version` guard (`RATE_LIMIT_SNAPSHOT_VERSION=1`); newer schema rejected fail-closed; legacy no-version accepted as 0. (`crates/core/src/rate_limit.rs`, `crates/gateway/src/state.rs`)
- **T11** `[x]` — scoped audit fail-closed injection tests for task revoke / approval resolve / policy upsert; mutation+audit remains non-atomic (accepted risk, documented). (`crates/gateway/tests/audit_api_paths.rs`, docs)
- **T12** `[x]` — MCP dispatch: approval `args_hash` binding enforced; minimal upstream result-shape checks; unknown explicit upstream on tools/list fails closed; mcp-pool error-first + null-result reject; front empty envelope fail-closed. Full rmcp/streamable HTTP/deep schema/canonical creation-time binding still out of scope. (`crates/gateway/src/mcp.rs`)
- **T13** `[x]` — Postgres parity suite (10 live tests) + live backup/restore/rollback drill. Evidence: `e2e/logs/20261218T143004Z-postgres-drill/manifest.json`.
- **T14a** `[x]` — shared-store rate-limit merge-on-load/persist (max-merge); stale local pending approvals evicted when store resolves them. Concurrent stale-base increments may undercount by delta (accepted risk; errs toward max). (`crates/gateway/src/state.rs`, `crates/core/src/rate_limit.rs`)
- **T14b** `[x]` — Redis pub/sub SSE fan-out opt-in (`GATEWAY_REDIS_URL`), hand-rolled RESP, origin-deduped, observability only; no Redis => node-local SSE + warn. Live proof: `e2e/logs/20261218T150211Z-redis-sse-fanout/manifest.json`.
- **T15** `[x]` — single-node load/failure/restart drills, 5/5 PASS. Evidence: `e2e/logs/20261219T125052Z-t15/manifest.json` (PG SIGKILL restart continuity, PG outage fail-closed + recovery, Redis kill fallback, PG-backed load p50 3.54ms / 0% errors, backup/restore rerun). G3 hot-path not measured; HA/degraded not covered.
- **T17** `[x]` — bench matrix runs a separate managed gateway per mode with fresh port/data-dir and `GATEWAY_DRY_RUN` toggled; local two-run proof identical (baseline 45/45, enforce 45/45, dryrun 44 + 1 precise xfail). CI `enforce` job added to `.github/workflows/scaffold-checks.yml`. Evidence: `e2e/logs/20261219T130315Z-t17-enforce/manifest.json`.
- **T14c design** — `docs/design/t14c-ha-degraded.md`. **Step 1 (§6A degraded-observable) implemented 2026-12-20:** `NodeMode` (Starting/Healthy/Degraded) + health poller (`health_poll_interval_secs`, default 5s, 0=off), cached-mode `/readyz` (`degraded_audit_unavailable` / `mode` field; Starting keeps legacy live probe), degraded gates on task create/revoke/attenuate/approval/policy mutations, 2s-bounded `store_healthy`, `scopegate_node_mode*` metrics. Live drill2 PASS: PG kill → degraded 503 + mutation 503/non-persist, PG restore → healthy without gateway restart (same PID/starttime). Evidence: `e2e/logs/20261220T171629Z-t15/manifest.json`. **Step 2 (§3 approval eviction) implemented 2026-12-20:** poll-before-dispatch exact-status replay (`broker apply_replayed_status` — terminal-only, store-wins, silent same-status no-op, no persistence hook) + periodic `approval_poll_interval_secs` poller (default 10s, `Delay` on missed ticks, gated on `use_approval_store`). Covered by broker `apply_replayed*` ×4, cross-node double-resolve XOR test, poller convergence test, mcp Denied/Expired/Approved two-node tests. **Step 3 (§4 audit tail batch/lock) implemented 2026-12-20:** new `Store::append_audit_events` batch method (default loops single-entry; postgres/sqlite/inmemory override with true single-txn/single-lock batch), postgres `LOCK TABLE audit_events IN EXCLUSIVE MODE` → narrow `pg_advisory_xact_lock` on fixed tail key, `persist_audit_log` now calls the batch (one txn/lock, all-or-nothing) and the per-persist full `verify_audit_chain` is dropped (chain verify moved to `GET /v1/audit/verify` + periodic schedule). Covered by store batch contiguity tests ×2 and gateway `persist_audit_log` batch contiguity test. **Step 4 (§2 rate CAS) implemented 2026-12-20:** migration 004 adds `version` column to `rate_limit_snapshots` (sqlite+postgres, registered in `crates/store/src/migrations.rs`), `RateLimitSnapshotRecord.version`, trait `save_rate_limit_snapshot_cas` (conditional `version = version + 1` UPDATE + first-write INSERT, atomic per backend), gateway `persist_rate_limit_snapshot_to_store` does bounded (3) CAS retry with re-read/re-merge on conflict then fail-closed. Covered by gateway persist CAS contiguity test + migration tests updated to 4 versions. Step 5 (HA contract/drill) is multi-node by design (§5) and deferred to Checkpoint F; not single-node claimable.
- **T16 prep** (no sign-off) — `docs/security-review-packet.md`.
- **T18 prep** (not published) — `scripts/build_release.sh` (builds versioned bins + SHA256SUMS + manifest; `--dry-run` supported).

Latest local verification recorded in session context before this handover: `cargo test --all --all-features` 580 passed / 0 failed; `cargo clippy --all-targets --all-features -- -D warnings` clean; `cargo fmt --all --check` clean; `cargo audit` 0 vulns (1 allowed warning: `chrono` unmaintained).

## What is left (real v1 blockers)

Open tasks (`tasks/todo.md`):
- **T14c** `[ ]` Atomic counters / HA / degraded-mode design **and implementation**. Design doc exists (`docs/design/t14c-ha-degraded.md`); code not started. Ship order from doc: degraded-observable mode -> poll-before-dispatch approval eviction -> audit batch/lock -> rate CAS -> HA contract/drill.
- **T15 follow-up**: T15 single-node drills are done; multi-node/HA/degraded drills are still missing (Checkpoint F).
- **T16** `[ ]` Security hardening + independent review/sign-off. Packet ready; **external reviewer sign-off required** (cannot be claimed by agent).
- **T18** `[ ]` Hosted demo + v0.1.0 artifacts/checksums. Script ready; **external hosting/publish action required**.
- **Checkpoint F** `[ ]` Multi-node/shared-state evidence + backup/restore/rollback/HA/degraded-mode drills pass with artifacts.
- **Checkpoint G** `[ ]` Reproducible CI green; enforce-mode bundle captured; security sign-off recorded; hosted demo proof; v0.1.0 artifacts/checksums published.

Also open (product/ops, not falsely "done"):
- Open PR `develop` -> `main`, get required checks green, merge (no force-push), then tag release on `main`.
- Full `rmcp` front + streamable HTTP (current MCP dispatch is minimal JSON-RPC).
- OTel export.
- Native gateway TLS serving (reverse proxy only today).
- G3 hot-path latency measurement (load script is end-to-end HTTP, not policy+token hot path).

## Known accepted risks / caveats (do not paper over)

- Mutation + audit append is non-atomic on task revoke / approval resolve / policy upsert (503 on append failure; mutation not rolled back). Detect via `GET /v1/audit/verify`.
- Approval-create emits no audit event (pinned by test).
- `fail_closed=false` can fall through on audit append failure in scoped paths (documented; see `docs/SECURITY_AUDIT.md` / packet).
- Rate-limit snapshot: one full global row per dirty persist; no integrity signature; config drift applied as-is. Concurrent cross-node stale-base increments may undercount by delta.
- Audit anchor is unkeyed SHA-256 hash chain (no external signature/anchoring).
- Native gateway TLS is absent (reverse proxy only); broker vault resolver uses HTTPS via `ureq`+rustls (different surface).
- T14b Redis SSE fan-out is observability-only; no replay/durability.
- v0.1.0 remains preview until independent sign-off + published artifacts.

## How to verify quickly

```bash
cd /teamspace/studios/this_studio/Multi-tool_Orchestrator_Agent
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all --all-features
# live drills (needs docker: postgres:15-alpine, redis:7-alpine)
./scripts/t15_drills.sh
./scripts/postgres_backup_restore_drill.sh
# bench matrix (managed gateways)
python3 -m bench.matrix --modes baseline,dryrun,enforce
```

## Suggested next move (smallest honest)

1. ~~T14c step 1 (§6A degraded-observable)~~ — done 2026-12-20, live drill2-proven.
2. ~~T14c step 2 (§3 approval eviction)~~ — done 2026-12-20, unit-tested.
3. ~~T14c step 3 (§4 audit tail batch/lock)~~ — done 2026-12-20, unit-tested.
4. ~~T14c step 4 (§2 rate CAS)~~ — done 2026-12-20, unit-tested.
5. T14c step 5 (HA drill) deferred to Checkpoint F (multi-node) — not single-node claimable.
6. Open PR `develop` -> `main` only when CI is green and evidence/docs are synced; handle T16/T18 external actions with owner.
