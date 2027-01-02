#!/usr/bin/env bash
# fuzz_campaign.sh - Run bounded, coverage-guided campaigns for the parser targets.
#
# The stable smoke runner remains scripts/fuzz_smoke.sh. This script uses the
# optional `campaign` feature and cargo-fuzz/libFuzzer, which require nightly Rust.
#
# Usage:
#   bash scripts/fuzz_campaign.sh [target ...]
#   FUZZ_SEED_BASE64=<base64> bash scripts/fuzz_campaign.sh <one-target>
#
# Environment:
#   FUZZ_DURATION_SECONDS  Per-target runtime bound (default: 360; maximum: 3600).
#   FUZZ_SEED_BASE64       Optional non-empty input to replay once instead of fuzzing.
#   CARGO_BIN              Cargo executable (default: cargo).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FUZZ_DIR="${FUZZ_DIR:-$ROOT/fuzz}"
CORPUS_DIR="${FUZZ_CORPUS_DIR:-$FUZZ_DIR/corpus}"
SEED_DIR="${FUZZ_SEED_DIR:-$FUZZ_DIR/seed_corpus}"
ARTIFACT_DIR="${FUZZ_ARTIFACT_DIR:-$FUZZ_DIR/artifacts}"
INJECTED_DIR="${FUZZ_INJECTED_DIR:-$FUZZ_DIR/injected}"
DURATION_SECONDS="${FUZZ_DURATION_SECONDS:-360}"
CARGO_BIN="${CARGO_BIN:-cargo}"
MAX_LEN="${FUZZ_MAX_LEN:-4096}"

ALL_TARGETS=(fuzz_jsonrpc fuzz_token fuzz_policy fuzz_yaml fuzz_config fuzz_resp)
TARGETS=("${ALL_TARGETS[@]}")
if [[ "$#" -gt 0 ]]; then
  TARGETS=("$@")
fi

is_known_target() {
  local candidate="$1" known
  for known in "${ALL_TARGETS[@]}"; do
    [[ "$candidate" == "$known" ]] && return 0
  done
  return 1
}

for target in "${TARGETS[@]}"; do
  if ! is_known_target "$target"; then
    echo "[fuzz_campaign] unknown target: $target" >&2
    echo "[fuzz_campaign] expected one of: ${ALL_TARGETS[*]}" >&2
    exit 2
  fi
done

if [[ ! "$DURATION_SECONDS" =~ ^[1-9][0-9]{0,3}$ ]] || ((10#$DURATION_SECONDS > 3600)); then
  echo "[fuzz_campaign] FUZZ_DURATION_SECONDS must be an integer from 1 to 3600" >&2
  exit 2
fi
if [[ ! "$MAX_LEN" =~ ^[1-9][0-9]*$ ]]; then
  echo "[fuzz_campaign] FUZZ_MAX_LEN must be a positive integer" >&2
  exit 2
fi

SEED_FILE=""
if [[ -n "${FUZZ_SEED_BASE64:-}" ]]; then
  if [[ "${#TARGETS[@]}" -ne 1 ]]; then
    echo "[fuzz_campaign] seed replay requires exactly one target" >&2
    exit 2
  fi
  if [[ "${#FUZZ_SEED_BASE64}" -gt 1400000 ]]; then
    echo "[fuzz_campaign] seed is too large (maximum encoded size: 1400000 bytes)" >&2
    exit 2
  fi
  mkdir -p "$INJECTED_DIR"
  SEED_FILE="$INJECTED_DIR/${TARGETS[0]}-seed"
  if ! printf '%s' "$FUZZ_SEED_BASE64" | python3 -c '
import base64
import sys

encoded = "".join(sys.stdin.read().split())
try:
    data = base64.b64decode(encoded, validate=True)
except Exception as error:
    raise SystemExit(f"invalid base64 seed: {error}")
if not data:
    raise SystemExit("seed must not be empty")
if len(data) > 1024 * 1024:
    raise SystemExit("seed must not exceed 1 MiB")
sys.stdout.buffer.write(data)
' >"$SEED_FILE"; then
    echo "[fuzz_campaign] could not decode FUZZ_SEED_BASE64" >&2
    exit 2
  fi
fi

prepare_corpus() {
  local target="$1"
  mkdir -p "$CORPUS_DIR/$target" "$ARTIFACT_DIR/$target"
  # Artifacts are generated output; do not let an earlier local crash fail a new run.
  find "$ARTIFACT_DIR/$target" -maxdepth 1 -type f -delete
  if [[ -d "$SEED_DIR/$target" ]]; then
    cp -R "$SEED_DIR/$target/." "$CORPUS_DIR/$target/"
  fi
  case "$target" in
    fuzz_yaml)
      cp "$ROOT/policies/examples/allow-readonly.yaml" \
        "$CORPUS_DIR/$target/bundled-allow-readonly.yaml"
      ;;
    fuzz_config)
      cp "$ROOT/scopegate.toml.example" "$CORPUS_DIR/$target/bundled-example.toml"
      ;;
  esac
}

build_args=(fuzz build --fuzz-dir "$FUZZ_DIR" --features campaign)
if [[ "${#TARGETS[@]}" -eq 1 ]]; then
  build_args+=("${TARGETS[0]}")
fi
echo "[fuzz_campaign] building cargo-fuzz targets (nightly Rust required) ..."
"$CARGO_BIN" "${build_args[@]}"

FAIL=0
FAIL_STATUS=1

record_failure() {
  local status="$1"
  if [[ "$FAIL" -eq 0 && "$status" -ne 0 ]]; then
    FAIL_STATUS="$status"
  fi
  FAIL=1
}

for target in "${TARGETS[@]}"; do
  prepare_corpus "$target"
  echo "[fuzz_campaign] running $target ..."

  run_args=("-max_len=$MAX_LEN" "-timeout=10" "-rss_limit_mb=2048" "-artifact_prefix=$ARTIFACT_DIR/$target/")
  if [[ -n "$SEED_FILE" ]]; then
    run_args+=("-runs=1")
  else
    run_args+=("-max_total_time=$DURATION_SECONDS")
  fi

  set +e
  if [[ -n "$SEED_FILE" ]]; then
    # A file corpus argument makes cargo-fuzz replay just the supplied input.
    "$CARGO_BIN" fuzz run --fuzz-dir "$FUZZ_DIR" --features campaign \
      "$target" "$SEED_FILE" -- "${run_args[@]}"
  else
    "$CARGO_BIN" fuzz run --fuzz-dir "$FUZZ_DIR" --features campaign \
      "$target" "$CORPUS_DIR/$target" -- "${run_args[@]}"
  fi
  status=$?
  set -e

  if [[ -n "$SEED_FILE" ]]; then
    # Detect libFuzzer output before adding the injected input itself as an artifact.
    crash_artifact="$(find "$ARTIFACT_DIR/$target" -type f -print -quit)"
    if [[ -n "$crash_artifact" && "$status" -ne 0 ]]; then
      echo "[fuzz_campaign] injected seed crashed as expected (artifact: $crash_artifact); failing for triage" >&2
    elif [[ -n "$crash_artifact" ]]; then
      echo "[fuzz_campaign] seed replay failed: runner exited zero despite crash artifact: $crash_artifact" >&2
    elif [[ "$status" -ne 0 ]]; then
      echo "[fuzz_campaign] seed replay failed: runner exited with status $status without crash evidence" >&2
    else
      echo "[fuzz_campaign] seed replay failed: injected seed did not trigger a crash" >&2
    fi
    # Keep the negative-test input even when libFuzzer does not write an artifact.
    cp "$SEED_FILE" "$ARTIFACT_DIR/$target/injected-seed"
    # This mode is intentionally a negative test: the workflow must go red.
    record_failure "$status"
  elif [[ "$status" -ne 0 ]]; then
    echo "[fuzz_campaign] ERROR: $target exited with status $status" >&2
    record_failure "$status"
  elif find "$ARTIFACT_DIR/$target" -type f -print -quit | grep -q .; then
    echo "[fuzz_campaign] ERROR: $target produced a crash artifact despite exiting zero" >&2
    record_failure 0
  else
    echo "[fuzz_campaign] ok: $target"
  fi
done

if [[ "$FAIL" -ne 0 ]]; then
  echo "[fuzz_campaign] FAILURES DETECTED; inspect uploaded crash artifacts" >&2
  exit "$FAIL_STATUS"
fi
echo "[fuzz_campaign] all fuzz targets passed"
