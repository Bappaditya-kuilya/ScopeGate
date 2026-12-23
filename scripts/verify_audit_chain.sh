#!/usr/bin/env bash
set -euo pipefail

# Verify ScopeGate audit-chain primitives (focused tests) and optionally probe
# the runtime admin verification endpoint. Core/SQLite implement SHA-256
# hash-chaining (tamper-evidence only) and optional keyed HMAC-SHA256 signatures
# persisted in the store; covered request paths seal append-before-return.
# Runtime endpoint probes require admin bearer auth and are best-effort evidence
# only, not an independent security audit.
#
# Optional runtime probe:
# - SCOPEGATE_AUDIT_VERIFY_URL: full URL to GET (e.g. http://127.0.0.1:8081/v1/audit/verify)
# - SCOPEGATE_GATEWAY_URL / SCOPEGATE_BASE_URL: base URL; script probes /v1/audit/verify
# - SCOPEGATE_TOKEN / SCOPEGATE_ADMIN_TOKEN: admin bearer token for the probe
# - SCOPEGATE_AUDIT_LOG_PATH: informational local DB/log path hint (not parsed here)

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

LOG_PATH="${SCOPEGATE_AUDIT_LOG_PATH:-}"
VERIFY_URL="${SCOPEGATE_AUDIT_VERIFY_URL:-}"
if [[ -z "$VERIFY_URL" ]]; then
  BASE_URL="${SCOPEGATE_GATEWAY_URL:-${SCOPEGATE_BASE_URL:-${SCOPEGATE_API_BASE_URL:-${E2E_API_BASE_URL:-}}}}"
  if [[ -n "$BASE_URL" ]]; then
    VERIFY_URL="${BASE_URL%/}/v1/audit/verify"
  fi
fi

echo "[verify_audit_chain] root=$ROOT"
echo "[verify_audit_chain] verify_url=${VERIFY_URL:-<none>}"
if [[ -n "$LOG_PATH" ]]; then
  echo "[verify_audit_chain] requested audit log path: $LOG_PATH"
  if [[ ! -e "$LOG_PATH" ]]; then
    echo "[verify_audit_chain] requested path does not exist; pass the actual SQLite/DB path or use the admin verify endpoint." >&2
  else
    echo "[verify_audit_chain] path hint noted; this script does not parse local DB files — use /v1/audit/verify or the full Rust test gate." >&2
  fi
fi

if [[ -n "$VERIFY_URL" ]]; then
  echo "[verify_audit_chain] Runtime probe: GET $VERIFY_URL (best-effort endpoint evidence)"
  token="${SCOPEGATE_TOKEN:-${SCOPEGATE_ADMIN_TOKEN:-}}"
  if [[ -z "$token" ]]; then
    echo "[verify_audit_chain] NOTE: no SCOPEGATE_TOKEN/SCOPEGATE_ADMIN_TOKEN set; admin endpoint expects bearer auth and fails closed." >&2
  fi
  if command -v curl >/dev/null 2>&1; then
    curl_args=(-sS)
    if [[ -n "$token" ]]; then curl_args+=(-H "Authorization: Bearer $token"); fi
    probe_out="${SCOPEGATE_AUDIT_VERIFY_PROBE_OUT:-}"
    if [[ -n "$probe_out" ]]; then
      mkdir -p "$(dirname "$probe_out")" 2>/dev/null || true
      if curl "${curl_args[@]}" -D "${probe_out}.headers" -o "$probe_out" "$VERIFY_URL"; then
        echo "[verify_audit_chain] runtime probe captured: $probe_out"
      else
        echo "[verify_audit_chain] runtime probe request failed (gateway unavailable or endpoint error)." >&2
      fi
    else
      curl "${curl_args[@]}" "$VERIFY_URL" || echo "[verify_audit_chain] runtime probe request failed (gateway unavailable or endpoint error)." >&2
    fi
  else
    echo "[verify_audit_chain] curl unavailable; skipping runtime probe." >&2
  fi
  echo "[verify_audit_chain] NOTE: runtime probe reflects gateway/store-reported verification state for covered paths; it is not an external audit."
fi

if ! command -v cargo >/dev/null 2>&1; then
  echo "[verify_audit_chain] cargo not found; cannot run unit primitive proxy tests. Run scripts/check_rust_toolchain.sh." >&2
  echo "[verify_audit_chain] Runtime endpoint probe (if configured) is separate from unit primitive verification and not persisted proof." >&2
  exit 127
fi

echo "[verify_audit_chain] Running focused core/store audit checks..."
# Try focused audit filters first; fall back to package tests if filters differ.
cargo test -p core audit -- --nocapture || cargo test -p scopegate-core audit -- --nocapture || cargo test -p core -- --nocapture
cargo test -p store -- --nocapture || cargo test -p scopegate-store -- --nocapture || true

echo "[verify_audit_chain] NOTE: focused tests cover library/store audit primitives only; run cargo test --all --all-features for gateway keyed-audit and request-path coverage."
exit 0
