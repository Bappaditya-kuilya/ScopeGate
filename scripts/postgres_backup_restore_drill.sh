#!/usr/bin/env bash
# scripts/postgres_backup_restore_drill.sh
#
# ScopeGate Postgres backup / restore / rollback drill (M8, PRD §8.5 S2).
#
# Exercises the only rollback path that exists for Postgres: restore a
# pre-change pg_dump into a scratch database. There are no down-migrations
# in crates/store/migrations/postgres/ (additive/up-only schema), so
# rollback = point the app at a database restored from the pre-migration
# backup. Re-running apply_migrations is restart-safe/idempotent, but it is
# NOT a rollback.
#
# Hosts without psql/pg_dump are supported: pg_dump/psql/pg_isready run via
# `docker exec` into a Postgres container whenever the target Postgres is
# containerized (the normal path, mirroring scripts/validate_postgres.sh).
# Only when SCOPEGATE_PG_URL points at a reachable Postgres that is not in a
# discoverable container do we fall back to an ephemeral `docker run` client
# (--network host), or to host psql/pg_dump if docker is unavailable.
#
# Environment (mirrors scripts/validate_postgres.sh):
#   SCOPEGATE_PG_URL            optional Postgres URL. If set and reachable,
#                               it is used; otherwise a container is started.
#                               If neither is available, print SKIP, exit 0.
#   SCOPEGATE_PG_CONTAINER_NAME (default scopegate-pg-drill)
#   SCOPEGATE_PG_IMAGE          (default postgres:16-alpine)
#   SCOPEGATE_PG_HOST_PORT      host port when starting a container (default 54334)
#
# Flow:
#   1. Ensure Postgres reachable (start drill container if needed).
#   2. Fresh source DB + run the full postgres_live test binary, capture its
#      exit status. The binary's tests reset the shared DB per test (final
#      state is nondeterministic), so the drill source DB is then seeded
#      deterministically by re-running the audit-continuity test alone
#      (creates schema, versions 1,2,3, and a valid 2-event audit chain).
#   3. pg_dump the source DB to a temp file under /tmp/opencode (DUMPS ARE
#      NEVER COMMITTED to the repo).
#   4. Restore into scratch DB scopegate_restore_check (ON_ERROR_STOP=1).
#   5. Verify restored DB: audit_events/_schema_migrations counts match the
#      source, migration versions are exactly 1,2,3, and the audit chain is
#      continuous (seq contiguous 1..N, each prev_hash = prior hash).
#   6. Rollback demonstration: drop the first scratch DB, restore the same
#      pre-change dump into a second scratch DB, and re-verify counts /
#      versions / chain (idempotent-migrate state check via counts).
#   7. Print a summary block (commit, UTC timestamp, image, counts, chain
#      result, dump sha256) for capture as drill evidence. A scripted drill
#      is not proof: proof is a captured summary from an actual run.
#
# Exits 0 on success (or SKIP when no Postgres/docker is available),
# non-zero on any test or verification failure.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PG_URL_INPUT="${SCOPEGATE_PG_URL:-}"
CONTAINER="${SCOPEGATE_PG_CONTAINER_NAME:-scopegate-pg-drill}"
IMAGE="${SCOPEGATE_PG_IMAGE:-postgres:16-alpine}"
HOST_PORT="${SCOPEGATE_PG_HOST_PORT:-54334}"

SRC_DB="scopegate_drill_src"
RESTORE_DB="scopegate_restore_check"
ROLLBACK_DB="scopegate_rollback_check"

# Connection parts for the source server (user/pass/host/port). Filled in by
# pg_parse_url or retargeted at the container we start.
URL_USER="postgres"
URL_PASS=""
URL_HOST=""
URL_PORT="5432"
URL_DB="scopegate"

EXEC_MODE=""          # exec | client | host
EXEC_CONTAINER=""
started_by_us=false
DUMP_FILE=""

log() { echo "[postgres_backup_restore_drill] $*"; }
fail() { echo "[postgres_backup_restore_drill] ERROR: $*" >&2; exit 1; }

# ---- URL parsing (extends pg_parse_host_port in validate_postgres.sh) -------
pg_parse_url() {
  URL_USER="postgres"; URL_PASS=""; URL_HOST=""; URL_PORT="5432"; URL_DB="scopegate"
  local url="$1" userinfo=""
  if [[ "$url" =~ ^postgres(ql)?://([^@/]+@)?([^:/]+)(:([0-9]+))?/([^?]+) ]]; then
    userinfo="${BASH_REMATCH[2]:-}"
    userinfo="${userinfo%@}"
    if [[ -n "$userinfo" ]]; then
      URL_USER="${userinfo%%:*}"
      if [[ "$userinfo" == *:* ]]; then URL_PASS="${userinfo#*:}"; fi
    fi
    URL_HOST="${BASH_REMATCH[3]}"
    if [[ -n "${BASH_REMATCH[5]:-}" ]]; then URL_PORT="${BASH_REMATCH[5]}"; fi
    URL_DB="${BASH_REMATCH[6]%%/*}"
  elif [[ "$url" =~ ^postgres(ql)?://([^@]*@)?([^:/]+):([0-9]+)/ ]]; then
    URL_HOST="${BASH_REMATCH[3]}"
    URL_PORT="${BASH_REMATCH[4]}"
  elif [[ "$url" =~ ^postgres(ql)?://([^@]*@)?([^:/]+)/ ]]; then
    URL_HOST="${BASH_REMATCH[3]}"
  fi
}

url_for_db() {
  local db="$1" userinfo="$URL_USER"
  if [[ -n "$URL_PASS" ]]; then userinfo="${URL_USER}:${URL_PASS}"; fi
  printf 'postgres://%s@%s:%s/%s' "$userinfo" "$URL_HOST" "$URL_PORT" "$db"
}

pg_port_open() {
  local host="$1" port="$2"
  (echo >/dev/tcp/"$host"/"$port") >/dev/null 2>&1
}

docker_ok() {
  command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1
}

# ---- pg client primitives (exec into container is the normal path) ----------
pg_psql_query() { # <db> <sql>
  local db="$1" sql="$2"
  case "$EXEC_MODE" in
    exec)
      docker exec -e PGPASSWORD="$URL_PASS" "$EXEC_CONTAINER" \
        psql -X -U "$URL_USER" -d "$db" -v ON_ERROR_STOP=1 -t -A -c "$sql" ;;
    client)
      docker run --rm --network host -e PGPASSWORD="$URL_PASS" "$IMAGE" \
        psql -X -h "$URL_HOST" -p "$URL_PORT" -U "$URL_USER" -d "$db" \
        -v ON_ERROR_STOP=1 -t -A -c "$sql" ;;
    host)
      psql -X "$(url_for_db "$db")" -v ON_ERROR_STOP=1 -t -A -c "$sql" ;;
    *) fail "internal: no pg client mode selected" ;;
  esac
}

pg_createdb() { # <db>
  local db="$1"
  case "$EXEC_MODE" in
    exec)
      docker exec -e PGPASSWORD="$URL_PASS" "$EXEC_CONTAINER" \
        createdb -U "$URL_USER" "$db" ;;
    client)
      docker run --rm --network host -e PGPASSWORD="$URL_PASS" "$IMAGE" \
        createdb -h "$URL_HOST" -p "$URL_PORT" -U "$URL_USER" "$db" ;;
    host)
      createdb "$(url_for_db "$db")" ;;
    *) fail "internal: no pg client mode selected" ;;
  esac
}

pg_dropdb() { # <db> — names are script constants ([a-z0-9_]+ only)
  pg_psql_query "postgres" "DROP DATABASE IF EXISTS $1 WITH (FORCE)" >/dev/null
}

pg_dump_to() { # <db> <outfile>
  local db="$1" out="$2"
  case "$EXEC_MODE" in
    exec)
      docker exec -e PGPASSWORD="$URL_PASS" "$EXEC_CONTAINER" \
        pg_dump -U "$URL_USER" -d "$db" --no-owner --no-privileges > "$out" ;;
    client)
      docker run --rm --network host -e PGPASSWORD="$URL_PASS" "$IMAGE" \
        pg_dump -h "$URL_HOST" -p "$URL_PORT" -U "$URL_USER" -d "$db" \
        --no-owner --no-privileges > "$out" ;;
    host)
      pg_dump "$(url_for_db "$db")" --no-owner --no-privileges > "$out" ;;
    *) fail "internal: no pg client mode selected" ;;
  esac
}

pg_restore_from() { # <db> <infile>
  local db="$1" in="$2"
  case "$EXEC_MODE" in
    exec)
      docker exec -i -e PGPASSWORD="$URL_PASS" "$EXEC_CONTAINER" \
        psql -X -U "$URL_USER" -d "$db" -v ON_ERROR_STOP=1 < "$in" ;;
    client)
      docker run --rm -i --network host -e PGPASSWORD="$URL_PASS" "$IMAGE" \
        psql -X -h "$URL_HOST" -p "$URL_PORT" -U "$URL_USER" -d "$db" \
        -v ON_ERROR_STOP=1 < "$in" ;;
    host)
      psql -X "$(url_for_db "$db")" -v ON_ERROR_STOP=1 < "$in" ;;
    *) fail "internal: no pg client mode selected" ;;
  esac
}

scalar_query() { # <db> <sql> — single-token result, whitespace stripped
  local out
  out="$(pg_psql_query "$1" "$2")"
  printf '%s' "$out" | tr -d '[:space:]'
}

# ---- cleanup (scratch DBs always; container only if we started it) ----------
cleanup() {
  if [[ -n "${DUMP_FILE:-}" ]]; then
    rm -f -- "$DUMP_FILE" || log "warning: could not remove dump file $DUMP_FILE."
  fi
  if [[ -n "${EXEC_MODE:-}" ]]; then
    pg_dropdb "$RESTORE_DB" >/dev/null 2>&1 || true
    pg_dropdb "$ROLLBACK_DB" >/dev/null 2>&1 || true
    pg_dropdb "$SRC_DB" >/dev/null 2>&1 || true
  fi
  if [[ "${started_by_us:-false}" == true ]]; then
    log "stopping container $CONTAINER."
    docker stop "$CONTAINER" >/dev/null 2>&1 || true
  fi
}
trap 'rc=$?; cleanup; exit "$rc"' EXIT

# ---- 1. Ensure Postgres reachable --------------------------------------------
start_drill_container() {
  local existing="" existing_image=""
  existing="$(docker ps -aq -f "name=^${CONTAINER}$" 2>/dev/null || true)"
  if [[ -n "$existing" ]]; then
    existing_image="$(docker inspect -f '{{.Config.Image}}' "$CONTAINER" 2>/dev/null || true)"
    if [[ "$existing_image" != "$IMAGE" ]]; then
      log "ERROR: existing container $CONTAINER uses image '$existing_image', not '$IMAGE'."
      log "Remove it yourself (docker rm $CONTAINER) or set SCOPEGATE_PG_CONTAINER_NAME/SCOPEGATE_PG_IMAGE to match; refusing to run the drill against the wrong Postgres version."
      exit 1
    fi
    if [[ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null)" != "true" ]]; then
      docker start "$CONTAINER" >/dev/null 2>&1 || true
      started_by_us=true
    fi
  else
    docker run -d --name "$CONTAINER" \
      -p "${HOST_PORT}:5432" \
      -e POSTGRES_PASSWORD=scopegate \
      -e POSTGRES_DB=scopegate \
      "$IMAGE" >/dev/null
    started_by_us=true
  fi
  local i
  for i in $(seq 1 30); do
    if docker exec "$CONTAINER" pg_isready -U postgres >/dev/null 2>&1; then
      log "container Postgres ready."
      return 0
    fi
    sleep 1
  done
  log "ERROR: container Postgres did not become ready." >&2
  docker logs "$CONTAINER" >&2 2>&1 || true
  exit 1
}

use_started_container() {
  EXEC_MODE="exec"
  EXEC_CONTAINER="$CONTAINER"
  URL_USER="postgres"; URL_PASS="scopegate"
  URL_HOST="127.0.0.1"; URL_PORT="$HOST_PORT"; URL_DB="scopegate"
}

discover_exec_container() {
  # Prefer the container publishing the URL's port, then our drill container.
  local cand=""
  if docker_ok; then
    cand="$(docker ps --filter "publish=${URL_PORT}" --format '{{.Names}}' 2>/dev/null | head -n 1 || true)"
    cand="${cand#/}"
    if [[ -z "$cand" ]] \
      && [[ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null)" == "true" ]]; then
      cand="$CONTAINER"
    fi
  fi
  printf '%s' "$cand"
}

if [[ -n "$PG_URL_INPUT" ]]; then
  pg_parse_url "$PG_URL_INPUT"
  if [[ -n "$URL_HOST" && -n "$URL_PORT" ]] && pg_port_open "$URL_HOST" "$URL_PORT"; then
    log "existing Postgres reachable at $URL_HOST:$URL_PORT (db $URL_DB)."
    EXEC_CONTAINER="$(discover_exec_container)"
    if [[ -n "$EXEC_CONTAINER" ]]; then
      EXEC_MODE="exec"
      log "using docker exec into container $EXEC_CONTAINER for pg_dump/psql."
    elif docker_ok; then
      EXEC_MODE="client"
      log "Postgres is reachable but not in a discoverable container; using ephemeral docker client."
    elif command -v psql >/dev/null 2>&1 && command -v pg_dump >/dev/null 2>&1; then
      EXEC_MODE="host"
      log "docker unavailable; using host psql/pg_dump."
    else
      fail "SCOPEGATE_PG_URL reachable but no docker and no host psql/pg_dump to run the drill."
    fi
  elif docker_ok; then
    log "no Postgres answering at ${URL_HOST:-?}:${URL_PORT:-?}; starting container $CONTAINER ($IMAGE) on $HOST_PORT:5432."
    start_drill_container
    use_started_container
  else
    fail "SCOPEGATE_PG_URL set but Postgres not reachable, and docker is unavailable."
  fi
elif docker_ok; then
  log "no SCOPEGATE_PG_URL set; starting container $CONTAINER ($IMAGE) on $HOST_PORT:5432."
  start_drill_container
  use_started_container
else
  log "SKIP: neither SCOPEGATE_PG_URL nor docker is available; Postgres drill skipped."
  exit 0
fi

# Fresh source DB so the live test's first-migrate assertion always holds
# and re-runs of this drill are repeatable.
pg_dropdb "$SRC_DB"
pg_createdb "$SRC_DB"
export SCOPEGATE_PG_URL="$(url_for_db "$SRC_DB")"
log "source DB $SRC_DB at $URL_HOST:$URL_PORT (SCOPEGATE_PG_URL db retargeted, password not printed)."

# ---- 2. Run postgres_live tests against the source DB (creates schema+data) --
if ! command -v cargo >/dev/null 2>&1; then
  log "ERROR: cargo not found. Run scripts/check_rust_toolchain.sh." >&2
  exit 127
fi

# Run the full postgres_live test binary. (The name-filter form
# `cargo test -p store --all-features postgres_live` can match zero tests —
# the single test fn is named pg_live_* — so select the binary explicitly.)
log "Running: cargo test -p store --all-features --test postgres_live"
if ! cargo test -p store --all-features --test postgres_live; then
  fail "postgres_live tests failed (exit non-zero); drill aborted before backup."
fi

# 2b. Seed the drill source DB deterministically. The full binary resets the
# shared DB in every test's setup, and its tamper test intentionally leaves a
# broken chain behind, so the DB state after step 2 is nondeterministic.
# Recreate the source DB and run only the audit-continuity test against it:
# that leaves versions 1,2,3 plus a valid 2-event chain (seq 1..2) to dump.
log "reseeding source DB via audit-continuity test alone."
pg_dropdb "$SRC_DB"
pg_createdb "$SRC_DB"
export SCOPEGATE_PG_URL="$(url_for_db "$SRC_DB")"
if ! cargo test -p store --all-features --test postgres_live pg_live_connect_migrate_remigrate_audit_and_restart_continuity; then
  fail "seed audit-continuity test failed (exit non-zero); drill aborted before backup."
fi

# ---- verification helper ------------------------------------------------------
V_AUDIT=""; V_MIG=""; V_VERSIONS=""; V_CHAIN=""
CHAIN_SQL="WITH ordered AS (
  SELECT seq, prev_hash, hash,
         LAG(hash) OVER (ORDER BY seq) AS expected_prev,
         ROW_NUMBER() OVER (ORDER BY seq) AS rn
  FROM audit_events
), checks AS (
  SELECT COUNT(*) AS n,
         COUNT(*) FILTER (WHERE seq <> rn) AS seq_bad,
         COUNT(*) FILTER (WHERE NOT (prev_hash IS NOT DISTINCT FROM expected_prev)) AS link_bad
  FROM ordered
)
SELECT CASE WHEN n > 0 AND seq_bad = 0 AND link_bad = 0 THEN 'PASS' ELSE 'FAIL' END FROM checks"

verify_db() { # <db> <label> — sets V_*; exits non-zero on versions/chain failure
  local db="$1" label="$2"
  V_AUDIT="$(scalar_query "$db" "SELECT COUNT(*) FROM audit_events")"
  V_MIG="$(scalar_query "$db" "SELECT COUNT(*) FROM _schema_migrations")"
  V_VERSIONS="$(scalar_query "$db" "SELECT COALESCE(string_agg(version::text, ',' ORDER BY version), '') FROM _schema_migrations")"
  V_CHAIN="$(scalar_query "$db" "$CHAIN_SQL")"
  log "[$label] audit_events=$V_AUDIT _schema_migrations=$V_MIG versions=$V_VERSIONS chain=$V_CHAIN"
  if [[ "$V_VERSIONS" != "1,2,3" ]]; then
    fail "[$label] migration versions must be exactly 1,2,3, got '${V_VERSIONS}'."
  fi
  if [[ "$V_CHAIN" != "PASS" ]]; then
    fail "[$label] audit chain continuity check FAILED (seq contiguous 1..N + prev_hash linkage)."
  fi
}

verify_db "$SRC_DB" "source"
SRC_AUDIT="$V_AUDIT"; SRC_MIG="$V_MIG"; SRC_CHAIN="$V_CHAIN"

# ---- 3. pg_dump source to temp file under /tmp/opencode (never committed) ----
mkdir -p /tmp/opencode
DUMP_FILE="/tmp/opencode/scopegate_pg_backup_$(date -u +%Y%m%dT%H%M%SZ)_$$.sql"
log "dumping $SRC_DB -> $DUMP_FILE"
pg_dump_to "$SRC_DB" "$DUMP_FILE"
[[ -s "$DUMP_FILE" ]] || fail "dump file $DUMP_FILE is empty."
if command -v sha256sum >/dev/null 2>&1; then
  DUMP_SHA256="$(sha256sum "$DUMP_FILE" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  DUMP_SHA256="$(shasum -a 256 "$DUMP_FILE" | awk '{print $1}')"
else
  DUMP_SHA256="unavailable"
fi

# ---- 4+5. Restore into scratch DB and verify against source -------------------
log "restoring dump into scratch DB $RESTORE_DB"
pg_dropdb "$RESTORE_DB"
pg_createdb "$RESTORE_DB"
pg_restore_from "$RESTORE_DB" "$DUMP_FILE"
verify_db "$RESTORE_DB" "restored"
RST_AUDIT="$V_AUDIT"; RST_MIG="$V_MIG"
if [[ "$RST_AUDIT" != "$SRC_AUDIT" || "$RST_MIG" != "$SRC_MIG" ]]; then
  fail "restored counts mismatch: source audit=$SRC_AUDIT mig=$SRC_MIG vs restored audit=$RST_AUDIT mig=$RST_MIG."
fi

# ---- 6. Rollback demonstration -------------------------------------------------
# Rollback path (only one that exists): drop the bad DB and restore the
# pre-change dump again. No down-migrations exist; re-running migrations is
# idempotent but is not a rollback. Demonstrate by restoring the same dump
# into a second scratch DB and re-checking counts/versions/chain.
log "rollback demo: dropping $RESTORE_DB and restoring same dump into $ROLLBACK_DB"
pg_dropdb "$RESTORE_DB"
pg_createdb "$ROLLBACK_DB"
pg_restore_from "$ROLLBACK_DB" "$DUMP_FILE"
verify_db "$ROLLBACK_DB" "rollback-restored"
RB_AUDIT="$V_AUDIT"; RB_MIG="$V_MIG"
if [[ "$RB_AUDIT" != "$SRC_AUDIT" || "$RB_MIG" != "$SRC_MIG" ]]; then
  fail "rollback-restored counts mismatch: source audit=$SRC_AUDIT mig=$SRC_MIG vs rollback audit=$RB_AUDIT mig=$RB_MIG."
fi

# ---- 7. Summary block (capture this as drill evidence) -------------------------
COMMIT="$(git rev-parse --short HEAD 2>/dev/null || printf 'unknown')"
log "=== Postgres backup/restore/rollback drill summary ==="
log "commit: $COMMIT"
log "timestamp_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
log "image: $IMAGE"
log "container: $CONTAINER (exec_mode=$EXEC_MODE started_by_us=$started_by_us)"
log "source_db: $SRC_DB restored_db: $RESTORE_DB rollback_db: $ROLLBACK_DB"
log "dump_file: $DUMP_FILE"
log "dump_cleanup: removed on exit"
log "dump_sha256: $DUMP_SHA256"
log "audit_events: source=$SRC_AUDIT restored=$RST_AUDIT rollback=$RB_AUDIT"
log "_schema_migrations: source=$SRC_MIG restored=$RST_MIG rollback=$RB_MIG versions=$V_VERSIONS"
log "audit_chain: source=$SRC_CHAIN restored=PASS rollback=PASS"
log "result: PASS"
