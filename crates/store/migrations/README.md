# Store migrations (M7/M8)

Schema placeholders aligned with `crates/store` domain models and the in-memory reference behavior.

## Layout

- `sqlite/001_init.sql` — SQLite/WAL baseline schema
- `postgres/001_init.sql` — PostgreSQL baseline schema

## Apply (planned)

Adapters are stubs today (`SqliteStore`, `PostgresStore`). When wiring `sqlx`:

1. Enable the commented `sqlx` dependency in `crates/store/Cargo.toml` (or workspace).
2. Run migrations at startup before serving traffic:
   - SQLite: `sqlx::migrate!("migrations/sqlite")` (or explicit path) after opening a WAL pool.
   - Postgres: `sqlx::migrate!("migrations/postgres")`.
3. Set SQLite pragmas for WAL + durability (`journal_mode=WAL`, `synchronous=NORMAL|FULL` per policy).
4. Enforce **append-before-return** for `audit_events` inside a transaction: assign/lock sequence, compute `prev_hash`/`hash`, insert, then return the committed event.
5. Fail closed on audit persistence/integrity errors when `StoreConfig::fail_closed_on_audit_error` is true.

## Notes

- `approvals.status` is stored as text (`pending|approved|denied|expired`) matching serde.
- `taint_snapshots.labels_json` stores label arrays as JSON text; adapters should validate/round-trip.
- `audit_events.prev_hash`/`hash` are binary blobs; hash material matches `store::compute_audit_hash`.
- Future migrations should be additive/versioned (`002_*`, etc.) and keep compatibility with in-flight audit chain verification.

## Drill commands (SCAFFOLD — not validated here)

The commands below are Postgres backup/restore/rollback drills for M8. They are
**SCAFFOLD only**: no live PostgreSQL is available in this repo, they have not
been executed, and S2 (PRD §8.5) is NOT implemented. Do not treat them as
verified procedures.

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