#!/usr/bin/env bash
# scripts/run_load_test.sh
#
# ScopeGate load test (PRD §8.5 S2 prep, §17 M8 scaffold; PRD G3 latency target).
#
# - Starts the gateway: `cargo run -p gateway --release`
# - Drives concurrent requests against /healthz (GET) and /mcp (POST JSON-RPC)
#   using a Python stdlib concurrent driver (oha/wrk not installed in this env).
# - Records p50/p99 latency (ms) and error rate per endpoint.
# - Writes bench/artifacts/load_test_<utc>.json and prints a summary.
#
# Target (PRD G3): p50 added latency <= 2 ms, p99 <= 10 ms.
#   NOTE: this is an end-to-end HTTP round-trip measurement (curl/urllib over
#   loopback), so it includes transport + gateway overhead beyond the G3
#   hot-path (policy + token check) measurement. Treat actuals as a baseline,
#   not as proof the G3 hot-path target is met.
#
# Environment:
#   SCOPEGATE_GATEWAY_URL   gateway base URL. If unset, a free loopback port is
#                           chosen and GATEWAY_ADDR is set accordingly.
#   LOAD_TEST_DURATION_S    test duration in seconds (default 30)
#   LOAD_TEST_CONCURRENCY   concurrent worker threads (default 25)
#   LOAD_TEST_HEALTHZ_SHARE fraction of requests sent to /healthz (default 0.7)
#   LOAD_TEST_MCP_SHARE     fraction sent to /mcp (default 0.3)
#
# Unless GATEWAY_CONFIG/SCOPEGATE_CONFIG is already set, the script writes a
# temporary fail-closed benchmark config (in-memory store) that permits
# anonymous tools/call on gateway.health, and starts the gateway with free
# agent/admin loopback ports. The temp config is removed on exit.
#
# Exits 0 when the run completes (result JSON always written); non-zero if the
# gateway cannot be started or the driver cannot run.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

ARTIFACT_DIR="bench/artifacts"
mkdir -p "$ARTIFACT_DIR"

GATEWAY_URL="${SCOPEGATE_GATEWAY_URL:-}"
DURATION_S="${LOAD_TEST_DURATION_S:-30}"
CONCURRENCY="${LOAD_TEST_CONCURRENCY:-25}"
HEALTHZ_SHARE="${LOAD_TEST_HEALTHZ_SHARE:-0.7}"
MCP_SHARE="${LOAD_TEST_MCP_SHARE:-0.3}"

TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ 2>/dev/null || date +%Y%m%dT%H%M%SZ)"
ARTIFACT="bench/artifacts/load_test_${TIMESTAMP}.json"

log() { echo "[run_load_test] $*"; }

pick_free_port() {
  "$PY_BIN" - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

if ! command -v cargo >/dev/null 2>&1; then
  log "ERROR: cargo not found." >&2
  exit 127
fi
if ! command -v python3 >/dev/null 2>&1 && ! command -v python >/dev/null 2>&1; then
  log "ERROR: python3/python not found (needed for the load driver)." >&2
  exit 127
fi
PY_BIN="python3"
command -v python3 >/dev/null 2>&1 || PY_BIN="python"

# Resolve loopback ports. Keep explicit GATEWAY_ADDR/GATEWAY_URL overrides.
if [[ -z "${GATEWAY_ADDR:-}" && -n "$GATEWAY_URL" ]]; then
  GATEWAY_ADDR="$("$PY_BIN" - "$GATEWAY_URL" <<'PY'
import sys
from urllib.parse import urlparse
u = urlparse(sys.argv[1])
print(f"{u.hostname or '127.0.0.1'}:{u.port or 8080}")
PY
)"
  export GATEWAY_ADDR
fi
if [[ -z "${GATEWAY_ADDR:-}" ]]; then
  AGENT_PORT="$(pick_free_port)"
  export GATEWAY_ADDR="127.0.0.1:${AGENT_PORT}"
fi
if [[ -z "$GATEWAY_URL" ]]; then
  GATEWAY_URL="http://${GATEWAY_ADDR}"
fi
if [[ -z "${GATEWAY_ADMIN_ADDR:-}" ]]; then
  while :; do
    ADMIN_PORT="$(pick_free_port)"
    [[ "127.0.0.1:${ADMIN_PORT}" != "$GATEWAY_ADDR" ]] && break
  done
  export GATEWAY_ADMIN_ADDR="127.0.0.1:${ADMIN_PORT}"
fi

# ---- 0. Benchmark config (unless caller supplies one) ----------------------
CONFIG_TMP=""
CONFIG_NOTE="caller-supplied GATEWAY_CONFIG"
if [[ -z "${GATEWAY_CONFIG:-}" && -z "${SCOPEGATE_CONFIG:-}" ]]; then
  CONFIG_TMP="$(mktemp)"
  cat > "$CONFIG_TMP" <<'TOML'
[gateway]
fail_closed = true
require_token_scope_for_action = false
egress_policy = "require_approval_on_conflict"
store_backend = "memory"
persist_audit_events = false
sync_revocations_from_store = false
use_approval_store = false
enable_rate_limit_state = true

[mcp]
mode = "http"

[[rule]]
principal = "anonymous"
action = "tools/call"
resource = "gateway.health"
decision = "permit"
TOML
  export GATEWAY_CONFIG="$CONFIG_TMP"
  export SCOPEGATE_CONFIG="$CONFIG_TMP"
  CONFIG_NOTE="generated benchmark config (in-memory store, anonymous tools/call gateway.health permit)"
fi

# ---- 1. Start the gateway (release) ---------------------------------------
log "Starting gateway: cargo run -p gateway --release (url=$GATEWAY_URL, addr=$GATEWAY_ADDR)"

GW_LOG="$(mktemp)"
cargo run -p gateway --release >"$GW_LOG" 2>&1 &
GW_PID=$!
cleanup() {
  if [[ -n "${GW_PID:-}" ]] && kill -0 "$GW_PID" 2>/dev/null; then
    log "stopping gateway (pid $GW_PID)."
    kill "$GW_PID" 2>/dev/null || true
    wait "$GW_PID" 2>/dev/null || true
  fi
  rm -f "$GW_LOG"
  if [[ -n "${CONFIG_TMP:-}" ]]; then
    rm -f "$CONFIG_TMP"
  fi
}
trap cleanup EXIT

# Wait for /healthz to answer.
HEALTHZ_HOST="${GATEWAY_URL#http://}"
HEALTHZ_HOST="${HEALTHZ_HOST#https://}"
for i in $(seq 1 180); do
  if ! kill -0 "$GW_PID" 2>/dev/null; then
    log "ERROR: gateway process exited during startup." >&2
    echo "---- gateway log ----" >&2
    cat "$GW_LOG" >&2 || true
    echo "-------------------" >&2
    exit 1
  fi
  if curl -fsS -o /dev/null "${GATEWAY_URL%/}/healthz" 2>/dev/null; then
    log "gateway is up (/healthz answered)."
    break
  fi
  if [[ "$i" -eq 180 ]]; then
    log "ERROR: gateway did not become healthy within ~3 minutes." >&2
    echo "---- gateway log ----" >&2
    cat "$GW_LOG" >&2 || true
    echo "-------------------" >&2
    exit 1
  fi
  sleep 1
done

# ---- 2. Run the concurrent load driver ------------------------------------
log "Running load test: duration=${DURATION_S}s concurrency=$CONCURRENCY healthz_share=$HEALTHZ_SHARE mcp_share=$MCP_SHARE"
GIT_COMMIT="$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)"
if [[ -n "$(git -C "$ROOT" status --porcelain --untracked-files=no 2>/dev/null)" ]]; then
  GIT_DIRTY="true"
else
  GIT_DIRTY="false"
fi
RUSTC_VERSION="$(rustc --version 2>/dev/null || echo unknown)"

"$PY_BIN" - "$GATEWAY_URL" "$DURATION_S" "$CONCURRENCY" "$HEALTHZ_SHARE" "$MCP_SHARE" "$ARTIFACT" "$GIT_COMMIT" "$GIT_DIRTY" "$CONFIG_NOTE" "$RUSTC_VERSION" <<'PY'
import json
import os
import platform
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED

gateway_url = sys.argv[1]
duration_s = float(sys.argv[2])
concurrency = int(sys.argv[3])
healthz_share = float(sys.argv[4])
mcp_share = float(sys.argv[5])
artifact_path = sys.argv[6]
git_commit = sys.argv[7]
git_dirty = sys.argv[8] == "true"
config_note = sys.argv[9]
rustc_version = sys.argv[10]

if abs((healthz_share + mcp_share) - 1.0) > 1e-9:
    mcp_share = 1.0 - healthz_share

endpoints = [
    ("healthz", "GET", None, gateway_url.rstrip("/") + "/healthz"),
    (
        "mcp",
        "POST",
        b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"gateway.health","arguments":{}}}',
        gateway_url.rstrip("/") + "/mcp",
    ),
]

results = []  # list of dicts: endpoint, status, latency_ms, error, fail_closed
wall_start = time.time()
start = time.monotonic()
end_time = start + duration_s


def percentile(sorted_vals, p):
    if not sorted_vals:
        return 0.0
    n = len(sorted_vals)
    # nearest-rank percentile
    import math
    k = max(1, min(n, math.ceil(p / 100.0 * n)))
    return sorted_vals[k - 1]


def fetch(endpoint, method, payload, url):
    t0 = time.monotonic()
    status = None
    error = None
    fail_closed = None
    body = b""
    try:
        req = urllib.request.Request(url, data=payload, method=method,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            status = resp.getcode()
            body = resp.read()
    except urllib.error.HTTPError as e:
        status = e.code
        try:
            body = e.read()
        except Exception:
            body = b""
        error = "http_%d" % status
    except Exception as e:
        error = type(e).__name__
    latency_ms = (time.monotonic() - t0) * 1000.0
    if body:
        try:
            obj = json.loads(body)
            if isinstance(obj, dict) and "fail_closed" in obj:
                fail_closed = bool(obj.get("fail_closed"))
        except Exception:
            pass
    return {
        "endpoint": endpoint,
        "status": status,
        "latency_ms": latency_ms,
        "error": error,
        "fail_closed": fail_closed,
    }


with ThreadPoolExecutor(max_workers=concurrency) as pool:
    futures = {}
    next_idx = 0
    while time.monotonic() < end_time or futures:
        # Submit new work while within duration and under concurrency.
        while time.monotonic() < end_time and len(futures) < concurrency:
            use_healthz = (next_idx % 10) < int(round(healthz_share * 10))
            ep, method, payload, url = endpoints[0] if use_healthz else endpoints[1]
            fut = pool.submit(fetch, ep, method, payload, url)
            futures[fut] = ep
            next_idx += 1
        if not futures:
            break
        done, _ = wait(
            futures, timeout=0.5,
            return_when=FIRST_COMPLETED,
        )
        for fut in done:
            ep = futures.pop(fut)
            try:
                results.append(fut.result())
            except Exception as e:  # pragma: no cover - defensive
                results.append({"endpoint": ep, "status": None, "latency_ms": 0.0,
                                "error": str(e), "fail_closed": None})

# ---- 3. Aggregate ----------------------------------------------------------
def aggregate(rows):
    lats = sorted([r["latency_ms"] for r in rows])
    errors = [r for r in rows if r["error"] is not None or (r["status"] is not None and r["status"] >= 400)]
    fc = [r for r in rows if r.get("fail_closed") is True]
    return {
        "count": len(rows),
        "error_count": len(errors),
        "error_rate": (len(errors) / len(rows)) if rows else 0.0,
        "fail_closed_count": len(fc),
        "p50_ms": percentile(lats, 50),
        "p99_ms": percentile(lats, 99),
        "min_ms": lats[0] if lats else 0.0,
        "max_ms": lats[-1] if lats else 0.0,
        "avg_ms": (sum(lats) / len(lats)) if lats else 0.0,
    }

by_endpoint = {}
for ep, _, _, _ in endpoints:
    rows = [r for r in results if r["endpoint"] == ep]
    by_endpoint[ep] = aggregate(rows)

all_lats = sorted([r["latency_ms"] for r in results])
all_errors = [r for r in results if r["error"] is not None or (r["status"] is not None and r["status"] >= 400)]
overall = {
    "count": len(results),
    "error_count": len(all_errors),
    "error_rate": (len(all_errors) / len(results)) if results else 0.0,
    "p50_ms": percentile(all_lats, 50),
    "p99_ms": percentile(all_lats, 99),
    "min_ms": all_lats[0] if all_lats else 0.0,
    "max_ms": all_lats[-1] if all_lats else 0.0,
    "avg_ms": (sum(all_lats) / len(all_lats)) if all_lats else 0.0,
}

target_p50_ms = 2.0
target_p99_ms = 10.0
target_met = (overall["p50_ms"] <= target_p50_ms) and (overall["p99_ms"] <= target_p99_ms)

report = {
    "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(wall_start)),
    "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time())),
    "duration_s": duration_s,
    "concurrency": concurrency,
    "gateway_url": gateway_url,
    "gateway_binary": "cargo run -p gateway --release",
    "gateway_commit": git_commit,
    "working_tree_dirty": git_dirty,
    "gateway_config": config_note,
    "rustc": rustc_version,
    "host": {
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "cpu_count": os.cpu_count(),
    },
    "target": {"p50_ms": target_p50_ms, "p99_ms": target_p99_ms, "note": "PRD G3 added-latency target; this run is end-to-end HTTP over loopback"},
    "target_met": target_met,
    "overall": overall,
    "by_endpoint": by_endpoint,
    "notes": [
        "driver: Python stdlib urllib + ThreadPoolExecutor (oha/wrk not installed)",
        "latency is end-to-end loopback HTTP round-trip, not isolated G3 hot-path overhead",
        "error = HTTP status >= 400 or connection/request error",
        "/mcp sends tools/call gateway.health permitted for anonymous by the generated benchmark config (parse + Cedar policy + audit path, in-memory store)",
        "p50/p99: nearest-rank percentile over per-request latencies",
    ],
}

with open(artifact_path, "w") as f:
    json.dump(report, f, indent=2)
    f.write("\n")

print(json.dumps({
    "artifact": artifact_path,
    "count": overall["count"],
    "error_rate": round(overall["error_rate"], 4),
    "p50_ms": round(overall["p50_ms"], 3),
    "p99_ms": round(overall["p99_ms"], 3),
    "target_met": target_met,
    "by_endpoint": {k: {"count": v["count"], "error_rate": round(v["error_rate"], 4),
                        "p50_ms": round(v["p50_ms"], 3), "p99_ms": round(v["p99_ms"], 3)}
                    for k, v in by_endpoint.items()},
}, indent=2))
PY
