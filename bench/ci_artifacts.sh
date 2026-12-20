#!/usr/bin/env bash
set -euo pipefail

# CI helper: run bench and emit standard artifacts (junit/json/md/latency/readme-table/env).
# Can also run the full matrix (baseline/dryrun/enforce) against a local gateway.
# Usage: ./bench/ci_artifacts.sh [baseline|dryrun|enforce|matrix]
#        ./bench/ci_artifacts.sh matrix [--modes baseline,dryrun,enforce] [--no-gateway] [--allow-external-gateway]
#        (--keep-gateway is rejected by matrix.py for managed per-mode gateways)
# Env:
#   BENCH_OUT_DIR         - artifact output dir (default: bench/artifacts)
#   SCOPEGATE_GATEWAY_URL - optional live gateway URL (included in env artifact)
#   BENCH_MATRIX_MODES    - comma-separated modes for matrix (default: baseline,dryrun,enforce)
#   BENCH_MATRIX_PORT     - gateway port for matrix (0 = auto, default: 0)
CMD="${1:-${SCOPEGATE_BENCH_MODE:-baseline}}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${BENCH_OUT_DIR:-$ROOT/bench/artifacts}"
mkdir -p "$OUT_DIR"

cd "$ROOT"

run_single_mode() {
  local MODE="$1"
  local MODE_OUT_DIR="${2:-$OUT_DIR}"
  mkdir -p "$MODE_OUT_DIR"

  set +e
  BENCH_LATENCY_OUT="$MODE_OUT_DIR/bench-latency.json" python3 -m pytest bench -q --bench-mode "$MODE" --junitxml "$MODE_OUT_DIR/bench-junit.xml"
  PYTEST_RC=$?
  set -e

  set +e
  python3 bench/report.py \
    --junitxml "$MODE_OUT_DIR/bench-junit.xml" \
    --latency-json "$MODE_OUT_DIR/bench-latency.json" \
    --json "$MODE_OUT_DIR/bench-summary.json" \
    --md "$MODE_OUT_DIR/bench-report.md" \
    --bench-mode "$MODE" \
    --gateway-url "${SCOPEGATE_GATEWAY_URL:-}" \
    --max-failures 0 --max-errors 0 --max-xpassed 0 \
    --format ci
  REPORT_RC=$?
  set -e
  python3 bench/report.py \
    --junitxml "$MODE_OUT_DIR/bench-junit.xml" \
    --bench-mode "$MODE" \
    --gateway-url "${SCOPEGATE_GATEWAY_URL:-}" \
    --format readme-table > "$MODE_OUT_DIR/bench-readme-table.md" || true

  python3 - "$MODE_OUT_DIR/bench-env.json" "$MODE" "${SCOPEGATE_GATEWAY_URL:-}" "$PYTEST_RC" "$REPORT_RC" "$ROOT" <<'PY'
import json, os, platform, subprocess, sys
from datetime import datetime, timezone

out, mode, gw_url, pytest_rc, report_rc, root = sys.argv[1:7]
sys.path.insert(0, os.path.join(root, "bench"))
ctx = {
    "mode": mode,
    "gateway_url": gw_url or None,
    "gateway_configured": bool(gw_url),
    "pytest_rc": int(pytest_rc),
    "report_rc": int(report_rc),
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
    ctx["mode"] = mode
except Exception as e:
    ctx["gateway_env_error"] = str(e)
ctx["expected_baseline"] = "non-live baseline: 38 passed, 7 xfailed; live-configured runs may pass reachable/enforced live integration cases"
with open(out, "w", encoding="utf-8") as f:
    json.dump(ctx, f, indent=2, sort_keys=True)
    f.write("\n")
PY

  echo "CI artifacts for mode=$MODE written to $MODE_OUT_DIR"
  ls -1 "$MODE_OUT_DIR"

  if [[ $PYTEST_RC -ne 0 ]]; then return $PYTEST_RC; fi
  return $REPORT_RC
}

if [[ "$CMD" == "matrix" ]]; then
  shift
  MATRIX_ARGS=("$@")
  # Ensure matrix artifacts land under OUT_DIR/matrix so the consolidated copy below finds them
  # (matrix.py defaults to bench/artifacts/matrix, which breaks custom BENCH_OUT_DIR).
  MATRIX_ARGS=(--out-dir "$OUT_DIR/matrix" "${MATRIX_ARGS[@]}")
  # Default modes if not overridden by env
  if [[ -z "${BENCH_MATRIX_MODES:-}" ]]; then
    MATRIX_ARGS=(--modes baseline,dryrun,enforce "${MATRIX_ARGS[@]}")
  fi
  if [[ -n "${BENCH_MATRIX_PORT:-}" ]]; then
    MATRIX_ARGS=(--gateway-port "$BENCH_MATRIX_PORT" "${MATRIX_ARGS[@]}")
  fi
  if [[ -n "${BENCH_MATRIX_NO_GATEWAY:-}" ]]; then
    MATRIX_ARGS=(--no-gateway "${MATRIX_ARGS[@]}")
  fi
  if [[ -n "${BENCH_MATRIX_KEEP_GATEWAY:-}" ]]; then
    MATRIX_ARGS=(--keep-gateway "${MATRIX_ARGS[@]}")
  fi
  # Artifacts must be copied even when the matrix fails: disable errexit
  # around the matrix run, capture its rc, and propagate it at the end.
  set +e
  python3 bench/matrix.py "${MATRIX_ARGS[@]}"
  MATRIX_RC=$?
  set -e
  if [[ $MATRIX_RC -ne 0 ]]; then
    echo "matrix.py failed with rc=$MATRIX_RC; copying artifacts anyway" >&2
  fi

  # Copy consolidated matrix artifacts to main OUT_DIR for CI upload convenience
  MATRIX_OUT_DIR="${BENCH_OUT_DIR:-$ROOT/bench/artifacts}/matrix"
  if [[ -d "$MATRIX_OUT_DIR" ]]; then
    cp -f "$MATRIX_OUT_DIR"/matrix-report.md "$OUT_DIR/bench-matrix-report.md" 2>/dev/null || true
    cp -f "$MATRIX_OUT_DIR"/matrix-summary.json "$OUT_DIR/bench-matrix-summary.json" 2>/dev/null || true
    # Also copy individual mode readme tables with prefix
    for m in baseline dryrun enforce; do
      if [[ -f "$MATRIX_OUT_DIR/$m/bench-readme-table.md" ]]; then
        cp -f "$MATRIX_OUT_DIR/$m/bench-readme-table.md" "$OUT_DIR/bench-readme-table-$m.md" 2>/dev/null || true
      fi
    done
    echo "Consolidated matrix artifacts copied to $OUT_DIR"
  fi

  exit $MATRIX_RC
else
  # Single mode run (backward compatible)
  run_single_mode "$CMD"
  exit $?
fi
