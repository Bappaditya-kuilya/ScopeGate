#!/usr/bin/env bash
set -euo pipefail

# Helper to run bench against a locally started ScopeGate gateway (live/enforce evidence).
# Usage:
#   SCOPEGATE_GATEWAY_URL=http://localhost:8080 ./bench/run_local_gateway.sh [baseline|dryrun|enforce|matrix]
#   ./bench/run_local_gateway.sh matrix [--modes baseline,dryrun,enforce] [--gateway-port PORT]
#   (managed per-mode gateways by default; --keep-gateway is rejected by matrix.py)
# Env:
#   SCOPEGATE_GATEWAY_URL   - gateway base URL (required for live integration evidence)
#   SCOPEGATE_BENCH_MODE    - fallback mode when arg omitted (single-mode)
#   BENCH_OUT_DIR           - artifact output dir (default: bench/artifacts)
#   BENCH_MATRIX_MODES      - comma-separated modes for matrix (default: baseline,dryrun,enforce)
#   BENCH_MATRIX_PORT       - gateway port for matrix (0 = auto, default: 0)
#
# To start a local gateway (from repo root), typical options:
#   ./scripts/run_gateway.sh
#   cargo run -p gateway
#   SCOPEGATE_CONFIG=./scopegate.toml.example SCOPEGATE_BIND_ADDR=127.0.0.1:8080 ./scripts/run_gateway.sh
# Then run this script in another shell with SCOPEGATE_GATEWAY_URL set (e.g. http://127.0.0.1:8080).
# For matrix mode, the script can also start the gateway automatically via scripts/run_sqlite_demo.sh.

CMD="${1:-${SCOPEGATE_BENCH_MODE:-enforce}}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${BENCH_OUT_DIR:-$ROOT/bench/artifacts}"
mkdir -p "$OUT_DIR"

echo "== bench local-gateway run =="
echo "cmd=$CMD gateway_url=${SCOPEGATE_GATEWAY_URL:-<unset>} out_dir=$OUT_DIR"

if [[ "$CMD" == "matrix" ]]; then
  shift
  MATRIX_ARGS=("$@")
  # Ensure matrix artifacts land under OUT_DIR/matrix so the consolidated copy below finds them
  # (matrix.py defaults to bench/artifacts/matrix, which breaks custom BENCH_OUT_DIR).
  MATRIX_ARGS=(--out-dir "$OUT_DIR/matrix" "${MATRIX_ARGS[@]}")
  if [[ -z "${BENCH_MATRIX_MODES:-}" ]]; then
    MATRIX_ARGS=(--modes baseline,dryrun,enforce "${MATRIX_ARGS[@]}")
  fi
  if [[ -n "${BENCH_MATRIX_PORT:-}" ]]; then
    MATRIX_ARGS=(--gateway-port "$BENCH_MATRIX_PORT" "${MATRIX_ARGS[@]}")
  fi
  if [[ -n "${BENCH_MATRIX_KEEP_GATEWAY:-}" ]]; then
    MATRIX_ARGS=(--keep-gateway "${MATRIX_ARGS[@]}")
  fi
  # If SCOPEGATE_GATEWAY_URL is set, use it; otherwise let matrix.py start the gateway
  if [[ -n "${SCOPEGATE_GATEWAY_URL:-}" ]]; then
    MATRIX_ARGS=(--no-gateway --allow-external-gateway "${MATRIX_ARGS[@]}")
  fi
  set +e
  python3 bench/matrix.py "${MATRIX_ARGS[@]}"
  MATRIX_RC=$?
  set -e

  # Copy consolidated matrix artifacts to main OUT_DIR for convenience
  MATRIX_OUT_DIR="${BENCH_OUT_DIR:-$ROOT/bench/artifacts}/matrix"
  if [[ -d "$MATRIX_OUT_DIR" ]]; then
    cp -f "$MATRIX_OUT_DIR"/matrix-report.md "$OUT_DIR/bench-matrix-report.md" 2>/dev/null || true
    cp -f "$MATRIX_OUT_DIR"/matrix-summary.json "$OUT_DIR/bench-matrix-summary.json" 2>/dev/null || true
    for m in baseline dryrun enforce; do
      if [[ -f "$MATRIX_OUT_DIR/$m/bench-readme-table.md" ]]; then
        cp -f "$MATRIX_OUT_DIR/$m/bench-readme-table.md" "$OUT_DIR/bench-readme-table-$m.md" 2>/dev/null || true
      fi
    done
    echo "Consolidated matrix artifacts copied to $OUT_DIR"
  fi

  exit $MATRIX_RC
fi

# Single mode run (backward compatible)
MODE="$CMD"

if [[ -z "${SCOPEGATE_GATEWAY_URL:-}" ]]; then
  echo "WARN: SCOPEGATE_GATEWAY_URL not set; live cases will xfail and no live enforcement evidence will be collected." >&2
  echo "      Start gateway locally (e.g. ./scripts/run_gateway.sh or 'cargo run -p gateway') and export SCOPEGATE_GATEWAY_URL." >&2
fi

cd "$ROOT"
# Live-only evidence run (captures live junit; non-blocking to allow full artifact/report generation).
set +e
python3 -m pytest bench -q -m live --bench-mode "$MODE" --junitxml "$OUT_DIR/bench-live-junit.xml"
LIVE_RC=$?
set -e

# Full suite run with instrumented latency export for CI artifacts.
BENCH_LATENCY_OUT="$OUT_DIR/bench-latency.json" python3 -m pytest bench -q --bench-mode "$MODE" --junitxml "$OUT_DIR/bench-junit.xml"
SUITE_RC=$?

python3 bench/report.py \
  --junitxml "$OUT_DIR/bench-junit.xml" \
  --latency-json "$OUT_DIR/bench-latency.json" \
  --json "$OUT_DIR/bench-summary.json" \
  --md "$OUT_DIR/bench-report.md" \
  --bench-mode "$MODE" \
  --gateway-url "${SCOPEGATE_GATEWAY_URL:-}" \
  --max-failures 0 --max-errors 0 --max-xpassed 0 \
  --format ci || true
python3 bench/report.py \
  --junitxml "$OUT_DIR/bench-junit.xml" \
  --bench-mode "$MODE" \
  --gateway-url "${SCOPEGATE_GATEWAY_URL:-}" \
  --format readme-table > "$OUT_DIR/bench-readme-table.md" || true

python3 - "$OUT_DIR/bench-env.json" "$MODE" "${SCOPEGATE_GATEWAY_URL:-}" "$LIVE_RC" "$SUITE_RC" "$ROOT" <<'PY'
import json, os, platform, subprocess, sys
from datetime import datetime, timezone

out, mode, gw_url, live_rc, suite_rc, root = sys.argv[1:7]
sys.path.insert(0, os.path.join(root, "bench"))
ctx = {
    "mode": mode,
    "gateway_url": gw_url or None,
    "gateway_configured": bool(gw_url),
    "live_pytest_rc": int(live_rc),
    "suite_pytest_rc": int(suite_rc),
    "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "cwd": os.getcwd(),
    "python": sys.version.split()[0],
    "platform": platform.platform(),
}
try:
    ctx["commit"] = subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD"], text=True).strip()
    ctx["commit_short"] = subprocess.check_output(["git", "-C", root, "rev-parse", "--short", "HEAD"], text=True).strip()
except Exception:
    ctx["commit"] = None
    ctx["commit_short"] = None
try:
    from harness import gateway_env_summary
    g = gateway_env_summary(gw_url)
    ctx.update(g)
    ctx["mode"] = mode  # explicit run mode
except Exception as e:
    ctx["gateway_env_error"] = str(e)
ctx["expected_baseline"] = "non-live baseline: 38 passed, 9 xfailed; live-configured runs may pass reachable/enforced live integration cases"
with open(out, "w", encoding="utf-8") as f:
    json.dump(ctx, f, indent=2, sort_keys=True)
    f.write("\n")
PY

echo "artifacts: $OUT_DIR"
ls -1 "$OUT_DIR"
exit $SUITE_RC
