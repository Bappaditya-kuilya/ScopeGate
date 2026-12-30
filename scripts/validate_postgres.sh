#!/usr/bin/env bash
# scripts/validate_postgres.sh
#
# ScopeGate Postgres validation (PRD §8.5 S2, §17 M8 scaffold).
#
# Validates the Postgres store adapter against a live PostgreSQL: runs
# `cargo test -p store --all-features`, then the #[ignore]d live tests in
# crates/store/tests/postgres_live.rs explicitly (--ignored) with the same
# non-zero-pass guard as the PR/release `pg-tests` CI jobs, so a run that
# silently executes zero live tests fails instead of looking green.
# The live tests cover:
#   * connect + apply migrations (apply_migrations) on a fresh DB
#   * idempotent re-migrate (second run applies nothing)
#   * health check (SELECT 1)
#   * audit chain append + verify + query (hash chain against Postgres)
#   * restart continuity (fresh store handle sees committed data)
#
# Environment:
#   SCOPEGATE_PG_URL        postgres URL to validate.
#                           Unset => graceful skip, exit 0 (no Postgres available).
#   SCOPEGATE_PG_CONTAINER_NAME   (default scopegate-pg-validate)
#   SCOPEGATE_PG_IMAGE            (default postgres:16)
#   SCOPEGATE_PG_HOST_PORT        host port used when we start a container (default 54333)
#   SCOPEGATE_PG_ALLOW_DESTRUCTIVE  set to 1 to allow the live tests against a
#                                 pre-existing database/container. The live tests
#                                 reset the ScopeGate schema (DROP ... CASCADE),
#                                 so never point this at data you want to keep.
#                                 Not required for a fresh container this script
#                                 creates itself (disposable by construction).
#
# Usage (same check the PR `pg-tests` job in .github/workflows/rust-ci.yml
# runs against a postgres:16 service):
#   SCOPEGATE_PG_URL=postgres://scopegate:scopegate@127.0.0.1:54333/scopegate \
#     bash scripts/validate_postgres.sh
# If nothing answers at that host:port and Docker is available, the script
# starts a throwaway container from SCOPEGATE_PG_IMAGE (default postgres:16,
# matching release/compose) on SCOPEGATE_PG_HOST_PORT and stops it afterwards.
#
# Exits 0 on success or graceful skip, non-zero on validation failure.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PG_URL="${SCOPEGATE_PG_URL:-}"
CONTAINER="${SCOPEGATE_PG_CONTAINER_NAME:-scopegate-pg-validate}"
IMAGE="${SCOPEGATE_PG_IMAGE:-postgres:16}"
HOST_PORT="${SCOPEGATE_PG_HOST_PORT:-54333}"

log() { echo "[validate_postgres] $*"; }

# ---- 1. No Postgres configured => graceful skip ---------------------------
if [[ -z "$PG_URL" ]]; then
  log "SCOPEGATE_PG_URL is not set; no Postgres configured."
  log "SKIP: graceful no-op. Live Postgres validation requires SCOPEGATE_PG_URL."
  log "      (store Postgres adapter unit coverage is still exercised by"
  log "       'cargo test -p store --all-features' when run with the feature.)"
  exit 0
fi

log "SCOPEGATE_PG_URL=$PG_URL"
log "Migrations: crates/store/migrations/postgres/{001_init,002_tool_pins,003_rate_limit_snapshots}.sql"

# ---- 2. Ensure a Postgres is reachable (use existing or start one) --------
pg_parse_host_port() {
  # postgres[ql]://[user:pass@]host:port/db  (port defaults to 5432)
  pg_host="" pg_port=""
  if [[ "$1" =~ ^postgres(ql)?://([^@]*@)?([^:/]+):([0-9]+)/ ]]; then
    pg_host="${BASH_REMATCH[3]}"
    pg_port="${BASH_REMATCH[4]}"
  elif [[ "$1" =~ ^postgres(ql)?://([^@]*@)?([^:/]+)/ ]]; then
    pg_host="${BASH_REMATCH[3]}"
    pg_port="5432"
  fi
}

pg_port_open() {
  local host="$1" port="$2"
  (echo >/dev/tcp/"$host"/"$port") >/dev/null 2>&1
}

pg_parse_host_port "$PG_URL"

started_by_us=false
reused_existing=false
cleanup_container() {
  if [[ "$started_by_us" == true ]]; then
    log "stopping container $CONTAINER."
    docker stop "$CONTAINER" >/dev/null 2>&1 || true
  fi
}
trap cleanup_container EXIT
if [[ -z "$pg_host" || -z "$pg_port" ]]; then
  # Unparsed/socket URLs may still reach a real database, so destructive tests need consent.
  reused_existing=true
  log "WARN: could not parse host:port from SCOPEGATE_PG_URL; assuming an existing Postgres is reachable."
elif pg_port_open "$pg_host" "$pg_port"; then
  reused_existing=true
  log "existing Postgres reachable at $pg_host:$pg_port."
elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  log "no Postgres answering at $pg_host:$pg_port; starting container $CONTAINER ($IMAGE) on $HOST_PORT:5432."
  existing="$(docker ps -aq -f "name=^${CONTAINER}$" 2>/dev/null || true)"
  if [[ -n "$existing" ]]; then
    existing_image="$(docker inspect -f '{{.Config.Image}}' "$CONTAINER" 2>/dev/null || true)"
    if [[ "$existing_image" != "$IMAGE" ]]; then
      log "ERROR: existing container $CONTAINER uses image '$existing_image', not '$IMAGE'." >&2
      log "Remove it yourself (docker rm $CONTAINER) or set SCOPEGATE_PG_CONTAINER_NAME/SCOPEGATE_PG_IMAGE to match; refusing to validate against the wrong Postgres version." >&2
      exit 1
    fi
    reused_existing=true
    docker start "$CONTAINER" >/dev/null 2>&1 || true
  else
    docker run -d --name "$CONTAINER" \
      -p "${HOST_PORT}:5432" \
      -e POSTGRES_PASSWORD=scopegate \
      -e POSTGRES_DB=scopegate \
      "$IMAGE" >/dev/null
  fi
  for i in $(seq 1 30); do
    if docker exec "$CONTAINER" pg_isready -U postgres >/dev/null 2>&1; then
      log "container Postgres ready."
      started_by_us=true
      break
    fi
    sleep 1
  done
  if [[ "$started_by_us" != true ]]; then
    log "ERROR: container Postgres did not become ready." >&2
    docker logs "$CONTAINER" >&2 2>&1 || true
    exit 1
  fi
  # Retarget to the container we started when the user URL pointed at localhost.
  if [[ "$pg_host" == "127.0.0.1" || "$pg_host" == "localhost" ]]; then
    export SCOPEGATE_PG_URL="postgres://postgres:scopegate@127.0.0.1:${HOST_PORT}/scopegate"
    PG_URL="$SCOPEGATE_PG_URL"
    log "retargeted SCOPEGATE_PG_URL to started container: $PG_URL"
  fi
else
  log "ERROR: SCOPEGATE_PG_URL set but Postgres not reachable at ${pg_host}:${pg_port}, and docker is unavailable." >&2
  exit 1
fi

# ---- 2b. Destructive-test consent for pre-existing databases -------------
# The live tests reset the ScopeGate schema (DROP ... CASCADE). A fresh
# container created above is disposable; anything pre-existing is not.
if [[ "$reused_existing" == true && "${SCOPEGATE_PG_ALLOW_DESTRUCTIVE:-}" != "1" ]]; then
  log "ERROR: live tests reset the ScopeGate schema (destructive) and this run would use a pre-existing database/container." >&2
  log "Re-run with SCOPEGATE_PG_ALLOW_DESTRUCTIVE=1 only if that database is disposable." >&2
  exit 1
fi

# ---- 3. Run store test suite (postgres-sqlx feature + live PG tests) ------
if ! command -v cargo >/dev/null 2>&1; then
  log "ERROR: cargo not found. Run scripts/check_rust_toolchain.sh." >&2
  exit 127
fi

log "Running: cargo test -p store --all-features"
cargo test -p store --all-features

log "Running live Postgres tests: cargo test -p store --test postgres_live --features postgres-sqlx -- --ignored --test-threads=1"
# Live tests are #[ignore]d; without --ignored this validation would pass
# running zero of them. The guard below (copied from the CI pg-tests jobs)
# additionally fails the script if zero live tests pass.
pg_log="$(mktemp)"
trap 'rm -f "$pg_log"; cleanup_container' EXIT
cargo test -p store --test postgres_live --features postgres-sqlx -- --ignored --test-threads=1 2>&1 | tee "$pg_log"
grep -Eq 'test result: ok\. [1-9][0-9]* passed; 0 failed; 0 ignored' "$pg_log"
log "Postgres tests executed (non-zero pass count, zero ignored)."

log "Postgres validation complete."
