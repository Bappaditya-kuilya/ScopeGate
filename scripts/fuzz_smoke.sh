#!/usr/bin/env bash
# fuzz_smoke.sh - Run ScopeGate fuzz targets without cargo-fuzz nightly.
#
# Runs the six fuzz bins (jsonrpc, token, policy, yaml, config, resp) as release binaries with
# deterministic + randomized smoke inputs. Each bin exits non-zero if a panic
# or missed expectation is detected. Suitable for stable CI and local smoke testing.
# For bounded nightly coverage-guided campaigns, use scripts/fuzz_campaign.sh instead.
#
# Usage: ./scripts/fuzz_smoke.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "[fuzz_smoke] building fuzz targets (release) ..."
cargo build --release --locked --manifest-path fuzz/Cargo.toml

BIN_DIR="fuzz/target/release"
FAIL=0

run_bin() {
  local name="$1"
  local bin="$BIN_DIR/$name"
  if [[ ! -x "$bin" ]]; then
    echo "[fuzz_smoke] ERROR: binary not found: $bin" >&2
    FAIL=1
    return
  fi
  echo "[fuzz_smoke] running $name ..."
  if ! "$bin"; then
    echo "[fuzz_smoke] FAIL: $name exited non-zero" >&2
    FAIL=1
  else
    echo "[fuzz_smoke] ok: $name"
  fi
}

run_bin fuzz_jsonrpc
run_bin fuzz_token
run_bin fuzz_policy
run_bin fuzz_yaml
run_bin fuzz_config
run_bin fuzz_resp

if [[ "$FAIL" -ne 0 ]]; then
  echo "[fuzz_smoke] FAILURES DETECTED" >&2
  exit 1
fi
echo "[fuzz_smoke] all fuzz targets passed"
