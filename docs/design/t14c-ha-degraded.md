# T14c — HA, atomic counters, approval eviction, audit contention, degraded mode (design, proposed)

## Status

Proposed; §6A degraded-observable step 1 + §3 approval-eviction step 2 + §4 audit-tail batch/lock step 3 + §2 rate CAS step 4 implemented + unit-tested 2026-12-20; HA drill (§5) not implemented, deferred to Checkpoint F (multi-node). Scope: `tasks/todo.md` T14c (`tasks/todo.md:111-115`): "Atomic counters / HA / degraded-mode
design … design doc + drills; degraded mode fail-closed/observable."

No code, migration, drill, or two-node load evidence in this document is complete. Where this text says "recommended", that is a
proposal for owner review, not a shipped behavior. Existing behavior is cited to source and described as current state only (see
§1).

Style and honesty rules follow the ADRs: "Accepted (target intent; partial scaffold integration, not production- verified)"
(`docs/adr/0008-rmcp.md:3-5`) and "Out of scope" / "Gaps" sections in `docs/adr/0008-rmcp.md:28,55-57` and `docs/adr/0009-sqlx-
storage.md:29,55-57`.

## 0. Frozen invariants

These do not change in any T14c option below. Each is already stated in the PRD or ADR-0009; T14c must preserve them, not
renegotiate them.

1. **Append-before-return, fail-closed.** "Durability | Audit write committed before call result returned" (`docs/PRD.md:83`), and
   §8.6: "Audit store unavailable | Reject calls (fail closed)" (`docs/PRD.md:204`). ADR-0009 repeats the force: "Audit must be
   appended before the call result is returned" (`docs/adr/0009-sqlx- storage.md:18`). Any option that returns a result before a
   committed audit append breaks this invariant and is rejected in §6 on that ground alone.
2. **Hot path touches no database; audit is the only synchronous persistence.** "Hot path touches no database | Biscuit verify +
   cached policy decision only" and "Audit write is the only synchronous persistence" (`docs/PRD.md:191-192`); "the hot path
   touches no database; the audit write is the only synchronous persistence (§8.5)" (`docs/adr/0009-sqlx-storage.md:17`). ADR-0009
   Decision carries the same rules forward (`docs/adr/0009-sqlx-storage.md:27`). The one recognized exception already in the tree
   is approval-gated dispatch, which reads the store record for a bound approval before acting (see §1, row 2 note). T14c may poll
   approvals off the hot path (periodic) and at the existing approval check; it must not add a store read or write to every policy
   decision.
3. **Store is the source of truth; memory is a disposable cache.** Taint state is "snapshot in store, hydrate on miss" and "Sticky
   sessions not required" (`docs/PRD.md:193`); ADR-0009: "taint state snapshotted to the store for resume rather than requiring
   sticky sessions" (`docs/adr/0009-sqlx-storage.md:27`). The same rule is applied here to rate counters and pending approvals: a
   node's in-memory copy may be dropped, rehydrated from the store, or discarded after a crash without changing the outcome.
   "Stateless nodes; fail closed on policy or token error" (`docs/PRD.md:82`) is read in this sense, not as "nodes hold no cache".
4. **SQLite/Postgres parity.** Both backends go through the same `sqlx` surface and one Postgres-compatible schema
   (`docs/adr/0009-sqlx-storage.md:13,25-26`). PRD §8.5 stages S1 (one binary, SQLite WAL) before S2 (Postgres, HA)
   (`docs/PRD.md:183-184`). Every T14c store change must land in both backends and be tested on both; a Postgres-only mechanism is
   not done.

Anything in §§2–6 that cannot satisfy all four is marked rejected, however attractive it is operationally.

## 1. Current-state gap table

Evidence verified by reading the cited lines on 2026-12-19. "Gap" is stated against the invariants in §0.

| # | Area | Current behavior (evidence) | Gap for T14c |
|---|------|-----------------------------|--------------|
| 1 | Rate-limit snapshot storage | One global JSON row. Record has only `snapshot_json` + `updated_at`, no row version (`crates/store/src/lib.rs:334-339`). Load merges (`crates/gateway/src/state.rs:893-897`); persist load-merge-then-save (`crates/gateway/src/state.rs:937-974`). Save is a blind upsert: Postgres `INSERT … ON CONFLICT(id) DO UPDATE SET snapshot_json=EXCLUDED…` (`crates/store/src/postgres.rs:1159-1171`), SQLite the same shape (`crates/store/src/sqlite.rs:1183-1195`). | Load-merge-save is not atomic: two nodes can both load version N, merge locally, and the later blind save overwrites the earlier — the "concurrent undercount" the code itself accepts (`crates/gateway/src/state.rs:895-896,935-936`). No CAS, so "stale node cannot regress" holds only sequentially. |
| 2 | Approval eviction | Eviction of a stale local pending entry happens only inside rehydration (`crates/gateway/src/state.rs:777-850`), called from `prepare_runtime_hooks` (`crates/gateway/src/state.rs:991-1007`) and therefore at startup and on task-create-style hook prep. Eviction uses `resolve` because "ApprovalQueue has no remove/delete API, so eviction uses `resolve` to a terminal status" (`crates/gateway/src/state.rs:791-793`), and store `Expired` is folded into local `Denied` (`crates/gateway/src/state.rs:835-841`) — lossy. | A node that never re-prepares hooks keeps a locally-pending approval that another node resolved, until its next `prepare_runtime_hooks` (or process restart). Exact terminal status (`Expired` vs `Denied`) is lost in the local view. Note: MCP dispatch already reads the store record for a bound approval — `load_approval_for_mcp` (`crates/gateway/src/mcp.rs:343-354`), checked in `validate_approval_context` (`crates/gateway/src/mcp.rs:367-374`) — so the unsafe surface is the in-memory queue/dashboard view and non-MCP paths, not that one check. T14c must not regress that check. |
| 3 | Audit tail contention | Postgres append takes `LOCK TABLE audit_events IN EXCLUSIVE MODE` then reads head then inserts (`crates/store/src/postgres.rs:145-208`, lock at `:157`); SQLite uses `BEGIN IMMEDIATE` (`crates/store/src/sqlite.rs:157-236`, `:167`). Separately, every `persist_audit_log` call re-verifies the whole chain (`crates/gateway/src/state.rs:723-758`, verify at `:741`); each backend's `verify_audit_chain` selects all rows `ORDER BY seq ASC` (`crates/store/src/postgres.rs:268-280`; `crates/store/src/sqlite.rs:303-315`). | Correct but serializing: one table lock per append across all nodes, plus an O(chain) full scan per persist. This is the §8.5 S2 limit ("Postgres write rate for audit", `docs/PRD.md:184`) made concrete. It is safe today; it will not scale past a single writer without batching or a narrower lock. |
| 4 | HA failover | Assumed stateless, undocumented. PRD G7: "Stateless nodes behind a load balancer, documented load test" (`docs/PRD.md:42`); runbook: "N nodes behind LB is target only; no HA failover designed or validated (T14c)" (`docs/runbook.md:31`) and "multi-node HA semantics are **not implemented**" (`docs/runbook.md:33`). | No contract states who owns enforcement between nodes, what RPO/RTO is promised, or what happens to an in-flight approval when its node dies. Operators cannot tell guaranteed behavior from hope. |
| 5 | Degraded mode | Emergent, not designed. Startup bails fail-closed on hook prep failure (`crates/gateway/src/main.rs:264-267`). `/readyz` returns 503 `store_unavailable` when the store check fails (`crates/gateway/src/api.rs:476-502`); `/healthz` is unconditional `ok` (`crates/gateway/src/api.rs:470-474`). `store_healthy()` is only pulled by readyz (`crates/gateway/src/state.rs:1059-1064`). Rate paths silently no-op: multiple `return Ok(false)` branches when disabled, no store, empty snapshot, or no tracker (`crates/gateway/src/state.rs:862-875,913-927`). Runbook agrees: "no designed degraded mode today (store outage = fail-closed startup bail + 503s)" (`docs/runbook.md:33`). | Fail-closed is preserved, but nothing distinguishes Starting / Healthy / Degraded; readyz cannot say *why* beyond `store_unavailable`; a node that loses the store mid-run is discovered only by the next request or probe, not by a poller; and the silent `Ok(false)` paths make "is rate state durable?" unanswerable from logs/metrics. PRD §8.6 already anticipates a configurable degraded mode "off by default" (`docs/PRD.md:204`) — that sentence is currently unimplemented. |

Adjacent, already done and not re-decided here: T14a merge-on-load/persist wrote the accepted-risk wording now in
`crates/gateway/src/state.rs:893-912`; T14b Redis SSE fan-out is observability-only (runbook `docs/runbook.md:30`). T14c builds on
both, replaces neither.

## 2. Atomic cross-node rate counters

### Option A: CAS-guarded global snapshot (recommended)

Keep the single JSON snapshot row, but guard the write with compare-and-swap.

- Add a monotonic `version` column to `rate_limit_snapshots` (additive migration; both backends). The row version is distinct from
  the JSON payload's `RATE_LIMIT_SNAPSHOT_VERSION` schema guard already checked at load
  (`crates/gateway/src/state.rs:881-887,947-953`) — that guard rejects *newer-schema* payloads; the column version detects
  *concurrent* writers.
- New store method `save_rate_limit_snapshot_cas(record, expected_version)` → `Ok(new_version)` or `Conflict` (mirroring existing
  conflict mapping). SQL shape: `UPDATE … SET snapshot_json=$2, version=version+1 WHERE id='global' AND version=$expected`; zero
  rows affected = conflict. First insert uses version 0→1. SQLite and Postgres spellings differ (placeholders, `RETURNING`) but the
  semantics must match (§0.4).
- Persist loop, bounded: load (row + version) → merge local into stored → CAS save. On conflict, reload and re-merge and retry, up
  to a bounded retry count (recommended 3, §10 owner to confirm). On exhaustion, fail closed exactly as today's save errors do
  ("rate limit snapshot save failed (fail-closed)", `crates/gateway/src/state.rs:971-974`): deny the outcome, do not return a
  result on unpersisted counters.
- This tightens T14a's accepted risk (§1 row 1) from "bounded undercount on concurrent increments" to "exact after retry; fail-
  closed after bound". It keeps one global row, one JSON payload, and no new datastore.
- Accepted cost: one load + one CAS write per dirty persist, same as today plus a version check. No hot-path change: the in-memory
  tracker still decides; persistence stays after the decision, before return (already the shape at
  `crates/gateway/src/state.rs:1418-1440`).

### Option B: normalized atomic counters / Redis INCR (rejected for v1.1)

- **Pros:** truly atomic increments; no merge, no retry.
- **Cons:** every check-or-increment becomes a synchronous store/Redis round-trip on the enforcement path — violates §0.2; creates
  a second source of truth beside the snapshot the tracker restores from; Redis-as-enforcement contradicts the T14b decision that
  Redis is observability only (`docs/runbook.md:30`) and adds a new failure mode to the fail-closed path; normalized per-key rows
  reopen migration, vacuum, and config-drift semantics T10 deliberately left "as-is" documented.
- **Why not:** rejected. Revisit only if measured CAS conflict rates (see drill) make retries the bottleneck, with a fresh
  invariant review.

### Drill (proposed, not run)

Two gateway processes, one Postgres store, `persist_rate_limit_state` on. Drive concurrent increments from both nodes against one
limit (interleaved, then truly simultaneous via barrier start). Pass conditions: final stored count equals total accepted increments
(no undercount after retries); forced-conflict injection past the retry bound yields a denied (fail-closed) response, never a silent
allow; conflict/retry metrics (§9) increment. Mirror the same scenario on SQLite single-process to prove parity of the CAS
semantics, noting SQLite serializes writers by `BEGIN IMMEDIATE`.

## 3. Approval eviction

### Option A: poll-before-dispatch + periodic watermark poll (recommended)

Two cheap polls, no push channel, exact statuses preserved.

- **Poll-before-dispatch (already half present).** Keep and generalize the existing store read at bound-approval validation
  (`crates/gateway/src/mcp.rs:343-374`): before a locally-queued approval is acted on, read the store record (`get_approval`,
  `crates/store/src/lib.rs:402`) and replay its exact status locally — `Approved`, `Denied`, `Expired` as stored, not folded.
  "Exact status replay" means the local queue records the terminal status the store holds, so dashboard/audit readers stop seeing
  `Denied` for an approval that actually expired. This replaces the lossy fold at `crates/gateway/src/state.rs:835-841` for the
  eviction path (the fold stays only where a queue API genuinely cannot represent the status — flagged in code review, not
  silently).
- **Periodic watermark poll.** A background task per node polls the store for approvals resolved since a watermark (timestamp/seq
  cursor) and evicts/replays them into the local queue, replacing today's only- on-`prepare_runtime_hooks` eviction
  (`crates/gateway/src/state.rs:991-1007`). Rehydration keeps its current restart role (§1 row 2); the poller covers the running-
  node case. Poll cadence is a config knob (§9); cadence value is an open decision (§10), not picked here.
- **Concurrent double-resolve.** Two nodes resolve the same id simultaneously: store `resolve_approval` remains the single arbiter
  (first writer wins; the loser replays the stored status). Pollers on both nodes then converge to that stored status. A replay of
  the *same* terminal status is idempotent success; a replay of a *different* terminal status returns the stored one, never
  overwrites it. This preserves the idempotent-resolve semantics the broker already documents (PRD: "Timeout = deny. Idempotent
  resolve", `docs/PRD.md:119`) and must be covered by a dedicated concurrent test, not assumed.

### Option B: push via Redis pub/sub or Postgres NOTIFY (rejected for v1.1)

- **Pros:** eviction latency near zero; no polling load.
- **Cons:** push is at-most-once unless paired with a poll anyway (a node asleep or partitioned during NOTIFY misses it), so the
  poller cannot be removed — push becomes an optimization on top of Option A, not a replacement; adds a second enforcement-adjacent
  channel whose loss mode (Redis down ⇒ silently stale queues) is harder to reason about than "poll failed ⇒ degraded, still fail-
  closed at dispatch"; NOTIFY payload and table-lock interactions need their own load proof.
- **Why not:** rejected for v1.1. If the poller ships and eviction latency is measured to matter, push can be layered later with
  the poller kept as the correctness backstop.

### Drill (proposed, not run)

Node A creates a pending approval; node B (holding the same local pending entry via rehydration) is not restarted. Resolve on the
store via node A. Pass conditions: (a) node B's next dispatch through that approval fails closed with the store's exact status,
before any poll tick; (b) node B's local queue shows the exact terminal status after the next poll; (c) concurrent resolve from both
nodes — one `Approved`, one `Denied` — yields exactly one stored winner, both nodes converge to it, no overwritten or resurrected
pending entry; (d) `Expired` replays as `Expired`.

## 4. Audit tail contention

### Option A: advisory lock / head row + batch append, drop per-persist full verify (recommended)

- **Narrow the lock.** Replace whole-table `LOCK TABLE … EXCLUSIVE` (`crates/store/src/postgres.rs:157`) with a single-row head
  lock or `pg_advisory_xact_lock` on a fixed key held for the append transaction: read head (seq, hash) → materialize → insert →
  commit, otherwise unchanged. This serializes only tail allocation, not table readers, and is the smallest change that preserves
  chain order. SQLite keeps `BEGIN IMMEDIATE` (`crates/store/src/sqlite.rs:167`) — parity in outcome, not in mechanism (§0.4). Any
  unique-seq conflict still surfaces as `StoreError::Conflict` (existing mapping, `crates/store/src/postgres.rs:192-199`) and fails
  closed.
- **Batch append.** `persist_audit_log` already loops entries (`crates/gateway/src/state.rs:728-739`); extend so one persist batch
  is one transaction under one lock acquisition, allocating consecutive seqs in-memory from the head read. Append-before-return is
  preserved at batch granularity: the call returns only after the batch commits (§0.1).
- **Drop the per-persist full verify.** Remove the unconditional whole-chain verify after each persist
  (`crates/gateway/src/state.rs:740-756`, backed by full scans at `crates/store/src/postgres.rs:272-280` /
  `crates/store/src/sqlite.rs:307-315`). Verify instead: (i) on the `GET /v1/audit/verify` path (existing, `docs/PRD.md:173`), (ii)
  on a periodic background schedule, and (iii) a cheap per-append invariant — the appended entry's `prev_hash` equals the head hash
  read under lock, which the head-lock design already guarantees structurally. A failed periodic verify flips the node to Degraded
  (§6) and fails closed; it does not retroactively un-return committed results. Honest trade-off: today a tampered *earlier* row is
  caught at the next persist; under Option A it is caught at the next scheduled/endpoint verify. That detection-lag change must be
  stated in the runbook, not buried.
- **Why this is safe enough:** tamper-evidence (PRD G5, `docs/PRD.md:40`) depends on the chain being verifiable, not on verifying
  after every append; the per-append full scan buys latency of detection, not integrity, at O(chain) cost per call.

### Option B: sharded audit chains (deferred)

Per-task-hash shards with independent chains, async pipeline to object storage. This is PRD stage S3 verbatim (`docs/PRD.md:185`)
and is deferred to S3. It changes the verification model (per-shard heads, cross-shard ordering proof) and the query surface; it is
not needed to fix today's single-writer serialization and must not be smuggled into v1.1.

### Drill (proposed, not run)

Four writer processes against one Postgres store, 500 appends each (2,000 total), mixed with concurrent `verify_audit_chain` calls.
Pass conditions: 2,000 committed rows, seqs 1..2000 contiguous with no gaps/duplicates, chain verifies clean afterwards, no append
returned success before commit (kill a writer mid-batch ⇒ its batch is all- or-nothing), p99 append latency and lock-wait recorded
and published as measured actuals (§9 metrics) — not compared against the PRD latency targets, which exclude audit
(`docs/PRD.md:80`).

## 5. HA failover

### Option A: active-active stateless nodes, infrastructure delegated (recommended)

- **Contract.** Nodes are interchangeable behind a load balancer; any node may serve any request; durable state lives only in the
  shared store (approvals, audit, rate snapshot per §§2–3; taint snapshots per existing hydrate-on-miss, `docs/PRD.md:193`). No
  sticky sessions, no node-local truth (§0.3). Readiness is the LB's signal: a node below joins rotation only after startup
  rehydration succeeds (existing fail-closed startup, `crates/gateway/src/main.rs:264-284`).
- **RPO = 0 for committed work.** Anything acknowledged — audit appended, approval resolved, rate snapshot CAS-saved — is in the
  store and survives node loss because the store outlives nodes (§0.1, §0.3). Uncommitted in-flight work has no guarantee and must
  fail visibly, never silently succeed on a recovering node.
- **RTO is measured, not promised.** No numeric RTO is claimed here. The drill below produces the number; the runbook publishes the
  measured value with method. Any future numeric RTO target is an owner decision (§10).
- **Delegated to infrastructure.** Load balancing, process supervision, node replacement, and Postgres HA/replication are the
  platform's job; the gateway's job is to be safe to kill at any point and to come back consistent. This matches PRD stage S2 ("N
  stateless nodes, Postgres, Redis streams for approvals and SSE", `docs/PRD.md:184`) for the store half; Redis streams remain
  observability-only per T14b (§1 note).

### Option B: leader election / fencing token (rejected)

- **Why not:** a leader/fencing design buys single-writer simplicity for the audit tail by assuming the lock problem away, at the
  cost of election machinery, split-brain handling, and a new liveness dependency on the critical path. §§2–4 make writers safe
  concurrently without a leader; adding one would also contradict the "stateless nodes" availability statement (`docs/PRD.md:82`)
  as an operational requirement (any node must be promotable by simply starting it). Revisit only if §4's drill shows advisory-lock
  contention is the dominant cost despite batching.

### Drill (proposed, not run)

Two nodes, one Postgres store, LB in front (or direct port switching in the harness). Create an approval on node A, leave it
pending, then `kill -9` node A mid-approval (no graceful shutdown, no drain hook firing). Pass conditions: store holds the pending
approval intact; node B serves the approval queue and can resolve it exactly once (§3); a call dispatched through node B after
resolution behaves per stored status; audit chain verifies with no gap across the kill; node A restarted later rehydrates
(approvals, rate CAS version, revocations) and does not resurrect the resolved approval or regress counters; time from kill to node-
B-successful- resolve is recorded as the measured RTO evidence. Repeat with the kill landing mid-audit-append: the affected call
must fail closed, with either the full batch committed or none of it (§4).

## 6. Degraded mode

### Option A: degraded-observable, still fail-closed (recommended)

"Degraded" names an observable state, not a relaxation of enforcement. PRD §8.6 already defines the intent: configurable degraded
mode, off by default, store-unavailable ⇒ reject (`docs/PRD.md:204`). This option implements the observability half and keeps the
default exactly there.

- **Mode enum** per node: `Starting → Healthy ⇄ Degraded`. `Starting` until startup rehydration completes (today's bail path,
  `crates/gateway/src/main.rs:264-267`, becomes a state rather than only a crash — process stays up, readiness 503, so supervisors
  can distinguish "booting" from "dead"). `Healthy` = store reachable, last periodic audit verify ok, rate persistence succeeding.
  `Degraded` = store unreachable, audit append failing, or periodic verify failed.
- **Health poller.** A background task probes `health_check` (existing store method behind `store_healthy()`,
  `crates/gateway/src/state.rs:1059-1064`) on a cadence, plus the §4 periodic chain verify. The poller owns mode transitions;
  individual request paths stop being the discovery mechanism (today readyz is the only caller, §1 row 5). Poller failure handling
  is fail-closed: a failed probe moves toward `Degraded`, never toward `Healthy`.
- **`/readyz` semantics.** Healthy ⇒ 200 `ready:true` (today's shape, `crates/gateway/src/api.rs:481-485`). Degraded ⇒ 503 with
  reason `degraded_audit_unavailable` when the cause is audit/store persistence (new precise reason; `store_unavailable` retained
  for the never-connected case), `fail_closed:true` as today (`crates/gateway/src/api.rs:492-500`). `/healthz` stays unconditional
  liveness (`crates/gateway/src/api.rs:470-474`) — liveness must not flap with the store. In `Degraded`, enforcement is unchanged:
  audit-required calls reject (§0.1), rate-persist failures deny, approvals are not dispatchable on stale local state (§3 poll-
  before-dispatch fails closed when the store read fails). Degraded is *observable*, never permissive.
- **Auto-rehydrate on recovery.** When the poller observes the store healthy again, the node runs the existing rehydration suite —
  revocations sync, rate snapshot load, pending approvals (`prepare_runtime_hooks`, `crates/gateway/src/state.rs:991-1007`) — and
  only then flips to `Healthy`. Recovery is therefore a rejoin, not a flag flip: a node that missed resolutions during the outage
  converges before serving. Failed rehydration keeps it `Degraded` (and `Starting`-like for readiness).
- **Fix the silent paths.** The `Ok(false)` rate branches (`crates/gateway/src/state.rs:862-875,913-927`) distinguish "disabled by
  config", "no store configured", "nothing stored yet", and "tracker not configured" in logs/metrics (§9) instead of one silent
  false. None of these become errors — operators who disabled persistence opted out — but "enabled + store expected + not
  persisting" must be loud. Config combinations that today silently no-op while the operator believes durability is on are treated
  as misconfiguration surfaced at startup (`Starting` → refuse `Healthy`), following the existing hooks-require-store failures
  (`crates/gateway/src/state.rs:995-1004`).

### Option B: buffered fail-open audit (rejected)

Buffer audit entries locally (or serve calls) while the store is down, flush on recovery, return results meanwhile.

- **Why not:** rejected on §0.1 directly. It returns results for calls whose audit append has not committed, breaking append-
  before-return and PRD G5/Durability (`docs/PRD.md:40,83`). A local buffer also becomes a second, node-local source of truth
  (§0.3) with its own loss modes: kill -9 (§5 drill) would destroy exactly the entries that prove what ran. "Configurable degraded
  mode off by default" (`docs/PRD.md:204`) is not a license to default it on, and this design proposes it stay off — permanently
  for audit (§10 asks the owner to confirm that reading).

### Drill (proposed, not run)

Single node + Postgres. (a) Kill Postgres mid-run: node flips `Degraded` within one poll cadence, `/readyz` 503
`degraded_audit_unavailable`, `/healthz` stays 200, audit-required calls reject fail-closed, no result returned whose append did not
commit. (b) Restore Postgres: node auto-rehydrates and flips `Healthy` without restart; approvals resolved "by the other node"
during the outage are reflected; rate counters converge via CAS reload. (c) Corrupt one audit row's hash, wait for the periodic
verify: node degrades and stays degraded until the chain is repaired/rotated by an operator action — recovery must not auto-heal
integrity failures. (d) Startup with store down: node reports `Starting`, readyz 503, and becomes `Healthy` on store arrival without
process restart (this is a behavior *change* from today's startup bail, `crates/gateway/src/main.rs:264-267`; the bail remains the
outcome if the operator configures fail-fast startup — §10).

## 7. Ship order (ponytail)

Smallest correctness wins first; each step is independently shippable and reversible, and no step needs the next to be safe.

1. **Degraded-observable (§6)** — mode enum, poller, readyz reasons, silent-path logging. Pure observability over today's fail-
   closed behavior; zero enforcement change; unblocks operating every later step.
2. **Poll-before-dispatch + watermark poll (§3)** — exact-status replay in the local queue. Store reads already exist on the MCP
   approval path; this generalizes eviction beyond `prepare_runtime_hooks`.
3. **Audit batch + advisory lock, drop per-persist verify (§4)** — lock narrowing and batching land together (batch without the
   narrower lock still serializes on the table lock); verify moves to endpoint + periodic, which step 1's poller then owns.
4. **Rate CAS (§2)** — additive migration + `save_cas` + bounded retry. Depends on nothing above, but sequenced after them because
   its drill needs the §5/§6 harness and because conflict metrics ride on step 1.
5. **HA contract docs + drills (§5)** — runbook topology/RPO statement and the kill-node drill suite, publishing measured behavior.
   Docs last is deliberate: the contract must describe measured behavior, not hopes.

## 8. Explicitly NOT building for v1.1

- Normalized per-key atomic counter tables, or Redis `INCR`-as-enforcement (§2 Option B).
- Redis pub/sub or Postgres `NOTIFY` push for approval eviction (§3 Option B).
- Sharded audit chains or async audit pipeline to object storage — PRD S3 (`docs/PRD.md:185`), §4 Option B.
- Leader election, fencing tokens, or any single-writer coordinator (§5 Option B).
- Buffered fail-open audit / serving calls while the store is down (§6 Option B).
- Multi-region replication, cross-region approval/rate semantics, or Postgres HA topology design (delegated, §5 Option A).
- Sticky sessions or any node-local source of truth (§0.3).
- Integrity *signing* of the rate snapshot or audit chain beyond the existing hash chain — a crypto-signing decision belongs with
  T16 security review (`tasks/todo.md:127-131`), not this design.
- New numeric latency/throughput/RTO *targets*. Drills publish measured actuals with method, per PRD §6.2's "measure; publish
  actuals" (`docs/PRD.md:81`); targets are owner decisions (§10).

## 9. Config/env + metrics (proposed names; not yet implemented)

Existing knobs referenced below: `persist_rate_limit_state` (`crates/gateway/src/config.rs:62-65`, default true `:99-109`) and the
hooks-require-store failures (`crates/gateway/src/state.rs:995-1004`). Everything marked *(new)* is a proposal; no env var in this
table exists until implemented and proven.

| Feature | Config / env *(new unless noted)* | Default (proposed) | Metrics (Prometheus) *(new)* |
|---------|-----------------------------------|--------------------|------------------------------|
| Rate CAS (§2) | `SCOPEGATE_RATE_SNAPSHOT_CAS_RETRIES` | 3 *(recommended, §10)* | `scopegate_rate_snapshot_cas_conflicts_total`, `scopegate_rate_snapshot_cas_retries_total`, `scopegate_rate_snapshot_persist_failures_total` |
| Approval poll (§3) | `SCOPEGATE_APPROVAL_POLL_INTERVAL_SECS` | *(undecided, §10)* | `scopegate_approval_evictions_total{status}`, `scopegate_approval_poll_lag_seconds`, `scopegate_approval_poll_failures_total` |
| Audit tail (§4) | `SCOPEGATE_AUDIT_BATCH_MAX`, `SCOPEGATE_AUDIT_VERIFY_INTERVAL_SECS` | *(undecided, §10)* | `scopegate_audit_append_latency_ms` (histogram), `scopegate_audit_lock_wait_ms`, `scopegate_audit_verify_failures_total`, plus existing `scopegate_audit_lag` (`crates/gateway/src/state.rs:199`) |
| Degraded (§6) | `SCOPEGATE_HEALTH_POLL_INTERVAL_SECS`, `SCOPEGATE_FAIL_FAST_STARTUP` (existing bail behavior toggle) | *(undecided, §10)* | `scopegate_node_mode` (gauge: 0=Starting 1=Healthy 2=Degraded), `scopegate_mode_transitions_total{to}`, `scopegate_degraded_rejections_total{reason}` |

Metric naming follows existing `scopegate_*` exposition (`crates/gateway/src/state.rs:184-202`); final names/order are set at
implementation review, not here.

## 10. Open decisions for owner (unresolved)

Nothing below is silently picked. Recommendations already made above are marked *(recommended)*; everything else is open.

1. **Numeric bounds.** Rate-CAS retry bound (3 proposed in §2); approval poll interval; health poll interval; audit batch max size;
   audit periodic-verify interval; any lock-wait timeout. Each trades load vs. staleness/latency; needs a number only after §2–§4
   drills produce measurements, or an explicit owner pick of "ship with X, tune later".
2. **Degraded default.** Confirm the reading of PRD §8.6 (`docs/PRD.md:204`): degraded = observable reporting, enforcement stays
   fail-closed, and the fail-open variant (§6 Option B) is permanently out for audit. Also confirm whether fail-fast startup
   (today's bail, `crates/gateway/src/main.rs:264-267`) remains the default vs. the `Starting`-state behavior in §6(a/d), and
   whether that is operator-configurable at all in v1.1.
3. **`node_id` stamping.** Whether audit rows, approval resolutions, and rate-snapshot writes should stamp an originating `node_id`
   (and its source: config, env, hostname, generated-at-boot). Stamping helps the §5 postmortems and the §3 double-resolve audit
   trail, but adds a column decision to both backends and a spoofing question (is `node_id` identity or decoration?). Undecided:
   format, required-vs-optional, and whether it joins the hash chain or sits beside it.
4. **Exact-status replay surface.** Whether downgrading the lossy `Expired→Denied` fold (`crates/gateway/src/state.rs:837-839`) is
   safe for every consumer of the local queue (dashboard filters, audit reasons) or whether the fold must remain at some boundary —
   needs a consumer audit at implementation time.
5. **RTO target.** §5 proposes measuring RTO and publishing actuals. A numeric target, if any, is an owner/SRE decision after the
   drill, not a design input.

## 11. Acceptance mapping to `tasks/todo.md` T14c

T14c acceptance (`tasks/todo.md:111-115`): "design doc + drills; degraded mode fail-closed/observable", verified by "env-gated
integration/drill artifacts". Mapping — this document satisfies the *design doc* half only; no drill has been run for T14c (T15's
single-node drills explicitly leave HA/degraded to T14c, `tasks/todo.md:116`).

| Todo clause | Addressed by | Future verification artifact |
|-------------|--------------|------------------------------|
| "Atomic cross-node rate counters" | §2 Option A (CAS-guarded snapshot); §1 row 1 | Two-node/one-store drill (§2) on Postgres + SQLite parity check; CAS conflict metrics |
| "Approval-eviction protocol" | §3 Option A (poll-before-dispatch + watermark, exact replay, double-resolve rule) | Cross-node eviction + concurrent double-resolve drill (§3) |
| "Concurrent audit-tail contention" | §4 Option A (advisory/head lock, batch append, verify relocation) | 4 writers × 500 drill (§4) with contiguity proof |
| "HA failover" | §5 Option A (active-active contract, RPO=0 committed, RTO measured) | `kill -9` mid-approval drill (§5) with measured RTO |
| "Designed degraded mode (today: fail-closed startup/503 only)" | §6 Option A (mode enum, poller, `degraded_audit_unavailable`, auto-rehydrate, silent-path fixes) | Store kill/restore + tamper drills (§6) |
| "Degraded mode fail-closed/observable" | §0.1 + §6: degraded never relaxes enforcement (§6 Option B rejected on invariant) | Drill assertions: fail-closed rejections + mode/readzyz evidence |
| "design doc + drills" (`tasks/todo.md:113`) | This file (doc); §§2–6 drill specs (drills) | Env-gated drill artifacts under `e2e/logs/…` with manifests, per T15 precedent (`tasks/todo.md:116`) |

Exit condition for T14c as a task (not met by this doc alone): §7 steps 1–5 implemented in order, each drill above executed env-
gated with captured artifacts, runbook/RELEASE_READINESS updated to measured claims, and §10 decisions recorded by the owner. Until
then, status remains "Proposed; implementation not started" — multi-node HA and designed degraded mode remain undone, exactly as
`docs/runbook.md:31-33` states today.

## References

- [PRD §6.2, §8.5, §8.6](../PRD.md)
- [ADR-0008: rmcp](./adr/0008-rmcp.md)
- [ADR-0009: SQLite to Postgres storage via SQLx](./adr/0009-sqlx-storage.md)
- [Runbook §2.2](../runbook.md)
- [tasks/todo.md T14c](../../tasks/todo.md)
