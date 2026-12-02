# ADR-0009: SQLite to Postgres storage via SQLx

## Status

Accepted (target intent; SQLite scaffold in use, Postgres path not validated)

## Date

2026-12-02

## Context

PRD §9 selects SQLite (WAL) as the starting store with Postgres as the upgrade path, both through `sqlx`. PRD §8.3 defines a v1 schema written in Postgres-compatible SQL. PRD §8.5 stages the topology: S1 is one binary with SQLite WAL and in-process events; S2 moves to Postgres and Redis streams; S3 shards audit.

Forces:
- Zero setup for a first run and a clean upgrade later, per the §9 rationale.
- The hot path touches no database; the audit write is the only synchronous persistence (§8.5).
- Audit must be appended before the call result is returned, with a configurable durability mode (§8.3, §8.6).
- S2/HA/load work is listed as not done in `docs/STATUS.md`.

## Decision

Use `sqlx` for the store crate, with SQLite WAL as the default backend and Postgres as the staged upgrade.

- `crates/store` exposes a default `sqlite-sqlx` feature and an optional `postgres-sqlx` feature; `sqlx` is declared once in the workspace with both drivers.
- Keep schema and queries Postgres-compatible so the S2 move does not rewrite the data model.
- Hold to the §8.5 rules: no database read on the hot path, audit write as the only synchronous persistence, and taint state snapshotted to the store for resume rather than requiring sticky sessions.

Out of scope: a validated Postgres deployment, two-node load evidence, and any claim that S2 or HA works.

## Alternatives considered

PRD §9 records no rejected storage option in its `Rejected` column for this row. The rejection below comes from the staging rationale in §8.5, not from a recorded table entry.

### Option A: Postgres only from v1
- **Pros:** one backend to operate.
- **Cons:** breaks the zero-setup start and the S1 single-binary default.
- **Why not:** PRD §8.5 places Postgres at S2, when more than one node or HA is needed.

### Option B: SQLite WAL first, Postgres via the same SQL surface (chosen)
- **Pros:** zero-setup default with a defined upgrade path and one schema.
- **Cons:** two backends to keep compatible; migration and durability behavior must hold for both.
- **Why chosen:** matches PRD §9 rationale and the S1/S2 staging plan.

## Consequences

### Positive
- A first run needs no external database.
- One SQL surface keeps the upgrade path narrow.

### Negative / trade-offs
- Backend parity has to be maintained by testing both drivers.
- The no-DB hot path and audit durability rules are design constraints, not measured guarantees in this preview.

### Gaps
- No validated Postgres runtime, two-node load test, or HA evidence. S2 is an M8 item in PRD §19.
- Append-before-return and durability-mode behavior are not proven across all runtime paths (`docs/STATUS.md`).

### Follow-ups
- [ ] Validate the `postgres-sqlx` backend and the migration path from the S1 SQLite schema.
- [ ] Run the S2 two-node load test and publish the audit write-rate limit.
- [ ] Prove the hot path does no database read and that audit writes commit before results return.

## References

- [PRD §8.3, §8.5 and §9](../PRD.md)
- [Status](../STATUS.md)
- [Runbook](../runbook.md)
