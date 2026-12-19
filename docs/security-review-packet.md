# ScopeGate: Security Review Packet (T16 Preparation)

Status: Prepared for independent security review. No sign-off recorded yet.

Prepares T16 (`tasks/todo.md:127-131`): collect existing evidence and known gaps for an independent reviewer. Records no findings, verdict, or sign-off. Sources: `docs/SECURITY_AUDIT.md`, `docs/threat-model.md`, `docs/RELEASE_READINESS.md`, `docs/STATUS.md`. Every path below existed on disk at preparation time.

How to use this packet:

- Start from the threat model, then check each claim against its artifact.
- Treat dated docs as snapshots; the newest dated statement wins where docs conflict.
- Record findings only in the sign-off block process (section 5), with evidence paths.
- Do not edit the evidence index to match a preferred outcome.
- Release v0.1.0 stays labelled preview until a reviewer signs off elsewhere.

## 1. Scope

### In scope

| Component | Position | Source |
|---|---|---|
| Biscuit tokens | Verify-only in gateway; gateway holds no private key; private-key construction only in test helpers | `docs/SECURITY_AUDIT.md:48`, `docs/threat-model.md:19-21` |
| Cedar policy | Initialized at startup, decision cache, deny-by-default, forbid overrides permit, local-rule fallback retained | `docs/threat-model.md:71`, `docs/STATUS.md:17` |
| Broker / vault | Secrets resolved by reference (`env:`/`file:`/`vault:`), injected only into upstream `tools/call`; vault supports http/https via rustls, redirects disabled, fail-closed; production auth/rotation absent | `docs/SECURITY_AUDIT.md:50,67`, `docs/threat-model.md:72` |
| Audit log | SHA-256 hash chain default, anchor at `GET /v1/audit/anchor`; FNV-1a opt-in legacy; hashing unkeyed/unsigned | `docs/threat-model.md:59,75,89` |
| MCP dispatch | Minimal JSON-RPC, not full `rmcp` front/pool/upstream; streamable HTTP and deep result-schema validation incomplete | `docs/threat-model.md:19`, `docs/SECURITY_AUDIT.md:70` |
| Stores | SQLite WAL (Docker default), single-node Postgres, in-memory fallback; fail-closed on init/connect/migrate where documented | `docs/threat-model.md:19-20`, `docs/runbook.md:5` |
| Gateway config | Defaults `fail_closed=true`, `require_token_scope_for_action=true`, `dry_run=false`; template permits nothing until operator adds rules | `docs/SECURITY_AUDIT.md:47`, `crates/gateway/src/config.rs:175`, `docker/scopegate.toml` |

### Out of scope

- Biscuit issuance, key custody, rotation in gateway: verify-only by design (`docs/threat-model.md:21`).
- Dashboard npm deps and Python/TypeScript SDKs: outside `cargo audit`; run `npm audit` separately before hosted demo (`docs/SECURITY_AUDIT.md:66`).
- Native gateway TLS/mTLS: absent; gateway serves plaintext HTTP, TLS termination is operator reverse-proxy duty (`docs/SECURITY_AUDIT.md:60`).
- External audit anchoring service and crypto signing: not implemented (`docs/threat-model.md:89,130`).
- Multi-node HA / designed degraded mode (T14c): undesigned, see section 3.
- Penetration test / fuzzing: none performed (`docs/SECURITY_AUDIT.md:65`).

## 2. Evidence index

| Claim | Artifact | Recorded result |
|---|---|---|
| T13 Postgres parity + backup/restore/rollback drill | `e2e/logs/20261218T143004Z-postgres-drill/manifest.json` | 10 parity tests passed; drill PASS; audit chain PASS source/restored/rollback |
| T13 drill output / test source / script | `e2e/logs/20261218T143004Z-postgres-drill/backup_restore_drill.out`, `crates/store/tests/postgres_live.rs`, `scripts/postgres_backup_restore_drill.sh`, `scripts/validate_postgres.sh` | Validate script skipped in capture: requires `SCOPEGATE_PG_URL` |
| T14a rate/budget snapshot merge, shared Postgres | `crates/gateway/src/state.rs:1936` (`rate_limit_cross_node_visibility_via_merge`) | Sequential-exact; concurrent bounded undercount accepted (`docs/RELEASE_READINESS.md:14`) |
| T14b Redis SSE fan-out (observability only) | `e2e/logs/20261218T150211Z-redis-sse-fanout/manifest.json`, `e2e/logs/20261218T150211Z-redis-sse-fanout/redis_live_test.out` | 10 passed incl. two-bus real-Redis test; opt-in via `GATEWAY_REDIS_URL`; unset/down = node-local SSE |
| T15 load/failure drills (single-node) | `e2e/logs/20261219T125052Z-t15/manifest.json` | 5 drills PASS: PG SIGKILL restart continuity, PG outage fail-closed + recovery, Redis-kill SSE fallback, PG load, backup/restore rerun; p50 3.54 ms / p99 61.33 ms recorded there |
| T17 enforce-mode bundle | `e2e/logs/20261219T130315Z-t17-enforce/manifest.json`, `e2e/logs/20261219T130315Z-t17-enforce/matrix-summary.json`, `e2e/logs/20261219T130315Z-t17-enforce/matrix-report.md` | Baseline 45/0, dryrun 44/1 expected xfail, enforce 45/0; two local runs identical |
| Dependency audit result | `docs/SECURITY_AUDIT.md:26-36`, `Cargo.lock` | `cargo audit` 0.23.0, exit 0; 0 vulnerabilities, 1 unmaintained `chrono` warning |
| Dependency policy | `deny.toml`, `docs/SECURITY_AUDIT.md:40-43` | `cargo deny check` pass; advisory ignores zero |
| Audit/deny as blocking CI | `.github/workflows/rust-ci.yml:25-37` | Pinned tools, `fallback: none`, fast-fail before compile |
| Threat model / release status | `docs/threat-model.md`, `docs/RELEASE_READINESS.md:7,14-15`, `docs/STATUS.md:14,17,62` | S1 partial, S2 single-node partial, M8 not met; v0.1.0 preview, not sign-off |
| T14c design status | `docs/design/t14c-ha-degraded.md`, `tasks/todo.md:111-115` | Design exploration exists; T14c open |

Caveats recorded in the artifacts themselves:

- T13, T14b, T17 captures note changes were uncommitted at capture time.
- T13 capture: validate script skipped, requires `SCOPEGATE_PG_URL`.
- T17 manifest: GitHub CI enforce proof recorded separately after push.
- T15/T17 manifests: latency is end-to-end HTTP harness timing, not PRD G3 hot-path.
- T15 manifest: Redis-down SSE event loss accepted, no replay; rollback is restore of pre-change dump only, no down-migrations exist.
- T17 manifest: dryrun xfail is expected audit-only behaviour, not a pass.
- `docs/RELEASE_READINESS.md:14` records T14a concurrent bounded undercount as accepted risk; reviewer may re-triage it.

## 3. Known gaps / accepted risks

From repo docs; this packet adds no new risk acceptance. Reviewer may dispute any item.

1. **Mutation/audit non-atomic.** Task revoke, approval resolve, policy upsert commit before audit append. `docs/SECURITY_AUDIT.md:69`
2. **`fail_closed=false` fall-through.** With true: append failure returns 503, mutation not rolled back. With false: request falls through to success. Detect via `GET /v1/audit/verify`. `docs/SECURITY_AUDIT.md:69`; default true at `crates/gateway/src/config.rs:175`.
3. **Approval-create emits no audit event.** No audit append of approval-create kind; test asserts current behaviour. `crates/gateway/tests/audit_api_paths.rs:332,356`, `tasks/todo.md:34`
4. **No crypto signing / external anchor.** SHA-256 unkeyed tamper-evidence + anchor only; durable append-before-return unproven across all paths. `docs/threat-model.md:59,89-91,130`
5. **Native gateway TLS absent.** Plaintext HTTP; reverse proxy is operator duty. `docs/SECURITY_AUDIT.md:60`
6. **T14c HA/degraded undesigned.** Atomic cross-node counters, approval-eviction protocol, audit-tail contention, HA failover, degraded mode open. Today: fail-closed startup bail + 503s. `tasks/todo.md:111-115`, `docs/RELEASE_READINESS.md:14`
7. **G3 hot-path unmeasured.** Load drills are loopback HTTP, not hot-path evidence. `docs/STATUS.md:16`, T15 manifest notes in `e2e/logs/20261219T125052Z-t15/manifest.json`
8. **Approval replay binding partial.** Args-hash checked against client-supplied hash; creation-time canonical binding unproven. `docs/SECURITY_AUDIT.md:70`

## 4. Reviewer checklist (questions, not findings)

Answer from code and artifacts, cite evidence paths per finding.
Suggested focus only; reviewer may add areas. No answer below is
a finding, and no finding is pre-judged.

### Auth bypass

- Can unsigned, expired, revoked, or wrong-key Biscuit reach `tools/call` enforcement? Any gateway path that signs/attenuates or trusts unverified claims?
- Cedar: does deny-by-default hold on empty/failed/erroring policy? When does local-rule fallback engage, can it widen access?
- Cross-task/cross-principal binding on every task/approval/policy route, or only some?

### Fail-open paths

- List every `fail_closed=false` branch that turns deny/503 into success. Which routes?
- Audit append failure after committed mutation: caller sees what, state persists what?
- Store outage, policy error, vault failure, upstream timeout, dry-run: deny, 503, or fall-through, per path? Any dry-run leak into error shapes/audit?

### Audit integrity

- Store-write attacker rewrites unkeyed SHA-256 history: does verify always fail? Anchor proves what, to whom?
- Append-before-return per path incl. MCP deny branches and approval-create: which paths append nothing?
- Chain across restart, concurrent appenders, PG rollback-restore (T13/T15 drills): gaps?

### Secret handling

- Trace one secret env/file/vault → upstream payload → agent-visible response. Where can it surface: logs, errors, SSE, audit?
- Redaction (Debug, payload scrub, DB-URL password, `docs/SECURITY_AUDIT.md:49`) on error/startup-failure paths too?
- Vault redirects/cert/fail-closed on every path? Production-shaped `http://` vault config risk? Args-hash canonical at creation or only client-supplied at dispatch?

### Supply chain

- CI pins + fast-fail (`.github/workflows/rust-ci.yml:25-37`): can a workflow edit weaken it unreviewed? `deny.toml` zero-ignore change control?
- `chrono` RUSTSEC-2026-0543 reachable in default binary (`docs/SECURITY_AUDIT.md:32-36`): tracking adequate?
- Dashboard/SDK deps outside `cargo audit`: what covers them pre-demo? Artifacts signed/checksummed, or T18 pending (`tasks/todo.md:137-141`)?
### Deployment

- Images/Compose match hardening claims (distroless, non-root, read-only, cap_drop) at `docs/SECURITY_AUDIT.md:51`?
- Plaintext gateway behind proxy: guidance enforced anywhere (`docker/scopegate.toml`), or operator honour only?
- Redis-down node-local SSE mistaken for enforcement-grade sharing by operators?
- T14c undesigned: is fail-closed startup bail + 503s the honest degraded-mode story today?

## 5. Sign-off block

Complete only after independent review. Leave blank until then. Do not backdate. Link external report; no secrets here.

- Reviewer name:
- Organisation / independence statement:
- Date (UTC):
- Commit reviewed:
- Scope reviewed:
- Verdict (approve / approve with conditions / reject):
- Findings (IDs, severities):
- Findings triaged (accepted / fixed / risk-accepted by whom):
- Conditions / follow-ups before release:
- External review report path or URL:
- Signature:

## 6. References

`docs/SECURITY_AUDIT.md`, `docs/threat-model.md`, `docs/RELEASE_READINESS.md`, `docs/STATUS.md`, `tasks/todo.md` (T16 :127-131), `docs/design/t14c-ha-degraded.md`, `deny.toml`, `.github/workflows/rust-ci.yml`
