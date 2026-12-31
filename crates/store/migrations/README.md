# Store migrations (M7/M8)

Embedded, up-only SQL migrations for `crates/store` (`SqliteStore` and `PostgresStore`). All files are embedded via `include_str!` and registered in [`crates/store/src/migrations.rs`](../src/migrations.rs).

## Layout

Both `sqlite/` and `postgres/` define the same six versioned migrations:

| Version | File | Purpose |
| --- | --- | --- |
| `1` | `001_init.sql` | Baseline tables: `policies`, `tasks`, `approvals`, `audit_events`, `revocations`, `taint_snapshots` |
| `2` | `002_tool_pins.sql` | Adds `tool_pins` (`PRIMARY KEY (upstream_id, tool_name)`) for MCP `tools/list` drift detection |
| `3` | `003_rate_limit_snapshots.sql` | Adds `rate_limit_snapshots` for restart-safe rate/budget counter persistence |
| `4` | `004_rate_limit_snapshot_cas.sql` | Adds `version INTEGER NOT NULL DEFAULT 1` to `rate_limit_snapshots` for optimistic CAS writes |
| `5` | `005_approvals_durability.sql` | Adds `requested_by TEXT NOT NULL DEFAULT ''`, `expires_at TEXT NULL`, and `used_at TEXT NULL` to `approvals` for four-eyes durability |
| `6` | `006_keyed_audit_signature.sql` | Adds nullable `signature` (`BLOB` on SQLite, `BYTEA` on Postgres) to `audit_events` for HMAC-SHA256 audit entries |

> Note: the header comment in both `005_approvals_durability.sql` files mentions making `resolver` `NOT NULL`, but the SQL only adds `requested_by`, `expires_at`, and `used_at`.

## SQLite vs. Postgres differences

- **Types:** `001_init.sql` uses `INTEGER` vs. `BIGINT` (`policies.version`, `tasks.budget`, `audit_events.seq`), `INTEGER` (`0`/`1`) vs. `BOOLEAN` (`FALSE`/`TRUE`) (`policies.active`, `tasks.revoked`), and `BLOB` vs. `BYTEA` (`audit_events.prev_hash`, `audit_events.hash`). `002_tool_pins.sql` uses `INTEGER DEFAULT 1` vs. `BOOLEAN DEFAULT TRUE` for `approved`. `004_rate_limit_snapshot_cas.sql` uses `INTEGER` on both. `006_keyed_audit_signature.sql` uses `BLOB NULL` on SQLite and `BYTEA NULL` (with `ADD COLUMN IF NOT EXISTS`) on Postgres.
- **Execution:** `apply_migrations(backend, database_url)` tracks applied rows in `_schema_migrations` (`version INTEGER PRIMARY KEY` with `strftime('%Y-%m-%dT%H:%M:%fZ','now')` on SQLite; `version BIGINT PRIMARY KEY` with `now()::text` on Postgres).
- **Transactions and statement splitting:** SQLite executes each migration script inside `BEGIN IMMEDIATE`/`COMMIT`. Postgres splits each script on `;` outside comments and quotes via `split_sql_statements` and runs statements one at a time inside `BEGIN`/`COMMIT`, because `sqlx` prepared statements accept a single statement on Postgres.
- **Concurrent runners:** duplicate-row inserts (`UNIQUE` on SQLite, SQLSTATE `23505` on Postgres) are treated as idempotent.

## Applying locally

Migrations are up-only (no down-migrations) and run through `apply_migrations` in `crates/store/src/migrations.rs`. The runner is feature-gated behind `sqlite-sqlx` and `postgres-sqlx`.

### Tests

```bash
# Metadata validation + embedded SQL checks (no DB required)
cargo test -p store migrations

# SQLite apply + idempotency tests (in-memory shared cache)
cargo test -p store --features sqlite-sqlx migrations

# WARNING: Use a dedicated, disposable Postgres database only.
# reset_schema drops store tables and their data with CASCADE before tests.
SCOPEGATE_PG_URL=postgres://localhost/scopegate_disposable cargo test -p store --features postgres-sqlx --test postgres_live -- --ignored --test-threads=1
```

### Inspecting applied versions

SQLite:

```bash
sqlite3 /path/to/scopegate.db "SELECT version, name, applied_at FROM _schema_migrations ORDER BY version;"
```

Postgres:

```bash
psql "$SCOPEGATE_PG_URL" -c "SELECT version, name, applied_at FROM _schema_migrations ORDER BY version;"
```

### Applying manually to a scratch DB

If you want to load the SQL files directly without the Rust runner, apply them in numeric order (`001` through `006`):

```bash
# SQLite
for f in crates/store/migrations/sqlite/*.sql; do
  sqlite3 -bail /tmp/scopegate-dev.db < "$f" || exit 1
done

# Postgres: create a fresh, disposable database first.
SCRATCH_PG_URL=postgres://localhost/scopegate_scratch
for f in crates/store/migrations/postgres/*.sql; do
  psql "$SCRATCH_PG_URL" -v ON_ERROR_STOP=1 -f "$f" || exit 1
done
```

Manual execution does not populate `_schema_migrations`; use `apply_migrations` for databases managed by ScopeGate.

## Notes

- `approvals.status` is stored as text (`pending|approved|denied|expired`) matching serde.
- `taint_snapshots.labels_json` stores label arrays as JSON text; adapters should validate/round-trip.
- `audit_events.prev_hash`/`hash` are binary blobs; hash material matches `store::compute_audit_hash`.
- Append-before-return for `audit_events` must run inside a transaction: assign/lock sequence, compute `prev_hash`/`hash`, insert, then return the committed event.
- Audit persistence/integrity errors fail closed when `StoreConfig::fail_closed_on_audit_error` is `true` (the default).
- Future migrations should be additive and sequentially versioned (`007_*`, etc.) to stay compatible with `validate_migrations` and in-flight audit chain verification.

## Drill commands

Executable drill: `scripts/postgres_backup_restore_drill.sh` (repo root). It uses
`docker exec` into a Postgres container for `pg_dump`/`psql`/`pg_isready` (no host
`psql`/`pg_dump` required; starts a container when `SCOPEGATE_PG_URL` is unset or
unreachable), runs the `postgres_live` tests to create schema+data, dumps to
`/tmp/opencode`, restores into scratch databases, and verifies counts, migration
versions (currently hard-coded to `1,2,3` in the script — not yet updated for
`4`–`6`), and audit-chain continuity. The drill is scripted, but proof requires
a captured run (the script's summary block: commit, UTC timestamp, image, counts,
chain result, dump sha256) — do not treat the manual scaffold commands below as
verified procedures until such a run is captured.

### Prerequisites

- `SCOPEGATE_PG_URL` set to a live Postgres connection string.
- `psql` / `pg_dump` / `pg_restore` client tooling installed.

### Backup (before migrating)

```bash
pg_dump "$SCOPEGATE_PG_URL" \
  > /tmp/opencode/store_backup_$(date +%F_%H%M%S).sql
```

Backups are artifacts, not repo files — do not commit `*.sql` dumps under
`crates/store/migrations/`.

### Restore (from a SQL backup)

```bash
psql "$SCOPEGATE_PG_URL" -v ON_ERROR_STOP=1 -f /tmp/opencode/store_backup_<timestamp>.sql
```

### Rollback (after a bad migration)

No down-migrations exist in `migrations/postgres/` (additive schema only).
Rollback options, in order of preference:

1. Restore the pre-migration backup (see Restore above).
2. Point the application at a restored/rebuilt database and re-run migrations
   from the `_schema_migrations` baseline.
3. Manually reverse the offending migration's DDL and delete its row from
   `_schema_migrations` — destructive, last resort.

Inspect applied migrations:

```bash
psql "$SCOPEGATE_PG_URL" \
  -c "SELECT version, name, applied_at FROM _schema_migrations ORDER BY version;"
```

`apply_migrations` is restart-safe/idempotent via `_schema_migrations`
(`crates/store/src/migrations.rs`); re-running it is not a rollback.

### Verify

```bash
psql "$SCOPEGATE_PG_URL" -c "SELECT COUNT(*) FROM audit_events;"
psql "$SCOPEGATE_PG_URL" -c "SELECT COUNT(*) FROM _schema_migrations;"
```

`COUNT(*)` alone is not sufficient verification. The drill script
(`scripts/postgres_backup_restore_drill.sh`) also checks migration versions
(currently expecting `1,2,3`) and runs an audit-chain continuity SQL check on
the restored DB: `seq` contiguous 1..N and each row's `prev_hash` equals the prior
row's `hash` (single query returning PASS/FAIL; see `CHAIN_SQL` in the script).