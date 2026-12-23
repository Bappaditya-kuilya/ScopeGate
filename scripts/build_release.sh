#!/usr/bin/env bash
set -euo pipefail

# Build ScopeGate release artifacts (single host target): build workspace
# binaries, copy them into dist/<version>/ with versioned names, and emit
# SHA256SUMS plus release-manifest.json. This script does NOT build Docker
# images or a multi-target bundle; CI assembles targets/SBOMs with
# scripts/release_bundle.py. No tagging or publishing happens here. See
# docs/RELEASE.md and scripts/release_checklist.sh.
#
# Usage: scripts/build_release.sh [VERSION] [--allow-dirty] [--dry-run]
#                                [--out-dir DIR]
#   VERSION      Release version. Default: `git describe --tags --always`
#                (leading "v" stripped), falling back to the Cargo workspace
#                version from Cargo.toml [workspace.package].
#   --allow-dirty  Build even when `git status --porcelain` is non-empty.
#   --dry-run    Print the plan only; skip the dirty-tree check and the build.
#   --out-dir    Output directory (env OUT_DIR also honored).
#                Default: dist/<version>/ (gitignored via "dist/" in .gitignore).

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

usage() {
  cat <<'EOF'
Usage: scripts/build_release.sh [VERSION] [--allow-dirty] [--dry-run] [--out-dir DIR]
  VERSION       Release version. Default: git describe --tags --always
                (leading "v" stripped), falling back to the Cargo workspace
                version in Cargo.toml [workspace.package].
  --allow-dirty Build even when git status --porcelain is non-empty.
  --dry-run     Print the plan only; skip dirty check, build, and writes.
  --out-dir DIR Output directory (env OUT_DIR honored). Default:
                dist/<version>/ (gitignored via "dist/" in .gitignore).
EOF
}

VERSION_ARG=""
ALLOW_DIRTY=0
DRY_RUN=0
OUT_DIR_ARG="${OUT_DIR:-}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --allow-dirty) ALLOW_DIRTY=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --out-dir)
      if [[ $# -lt 2 ]]; then
        echo "[build_release] ERROR: --out-dir requires an argument" >&2
        exit 2
      fi
      OUT_DIR_ARG="$2"; shift 2 ;;
    --out-dir=*) OUT_DIR_ARG="${1#*=}"; shift ;;
    -h|--help) usage; exit 0 ;;
    --)
      shift
      if [[ $# -gt 0 && -z "$VERSION_ARG" ]]; then
        VERSION_ARG="$1"; shift
      fi ;;
    -*)
      echo "[build_release] ERROR: unknown option: $1 (see --help)" >&2
      exit 2 ;;
    *)
      if [[ -n "$VERSION_ARG" ]]; then
        echo "[build_release] ERROR: unexpected extra argument: $1" >&2
        exit 2
      fi
      VERSION_ARG="$1"; shift ;;
  esac
done

# --- Version ---------------------------------------------------------------
workspace_version() {
  # Cargo workspace version: Cargo.toml [workspace.package] version.
  awk '
    /^\[workspace\.package\]/ { in_section = 1; next }
    /^\[/ { in_section = 0 }
    in_section && /^version[[:space:]]*=/ {
      line = $0
      sub(/^[^"]*"/, "", line); sub(/".*$/, "", line)
      print line; exit
    }
  ' "$ROOT/Cargo.toml"
}

if [[ -n "$VERSION_ARG" ]]; then
  VERSION="$VERSION_ARG"
else
  VERSION="$(git describe --tags --always 2>/dev/null || true)"
  if [[ -z "$VERSION" ]]; then
    VERSION="$(workspace_version)"
  fi
fi
# Normalize a leading "v" (e.g. tag v0.1.0 -> 0.1.0).
if [[ "$VERSION" =~ ^v[0-9] ]]; then
  VERSION="${VERSION:1}"
fi
if [[ -z "$VERSION" || ! "$VERSION" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ ]]; then
  echo "[build_release] ERROR: could not determine a valid VERSION (got '${VERSION}')" >&2
  exit 1
fi

# --- Target / output dir ----------------------------------------------------
TARGET="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p' || true)"
TARGET="${TARGET:-unknown}"

if [[ -z "$OUT_DIR_ARG" ]]; then
  OUT_DIR_ABS="$ROOT/dist/${VERSION}"
elif [[ "$OUT_DIR_ARG" == /* ]]; then
  OUT_DIR_ABS="$OUT_DIR_ARG"
else
  OUT_DIR_ABS="$ROOT/$OUT_DIR_ARG"
fi

# Binaries (exact [[bin]] names): gateway = crates/gateway/Cargo.toml,
# scopegatectl = crates/cli/Cargo.toml (package scopegate-ctl).
GATEWAY_BIN="gateway"
CLI_BIN="scopegatectl"
GATEWAY_DEST="scopegate-gateway-${VERSION}-${TARGET}"
CLI_DEST="scopegatectl-${VERSION}-${TARGET}"

COMMIT_FULL="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
COMMIT_SHORT="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"

if [[ "$DRY_RUN" -eq 1 ]]; then
  cat <<EOF
[build_release] dry-run: plan only (no dirty-tree check, no cargo build, no writes)
  version:        $VERSION
  target:         $TARGET
  out_dir:        $OUT_DIR_ABS
  commit:         $COMMIT_FULL ($COMMIT_SHORT)
  allow-dirty:    $ALLOW_DIRTY
  would run:      cargo build --release --locked -p gateway -p scopegate-ctl
  would copy:     target/release/$GATEWAY_BIN -> $OUT_DIR_ABS/$GATEWAY_DEST
  would copy:     target/release/$CLI_BIN -> $OUT_DIR_ABS/$CLI_DEST
  would write:    $OUT_DIR_ABS/SHA256SUMS (computed with python3)
  would write:    $OUT_DIR_ABS/release-manifest.json
  docker:         not built here (release workflow builds multi-arch images)
  publish/tag:    none (no uploads, no git tag)
EOF
  exit 0
fi

# --- Preconditions ----------------------------------------------------------
for tool in cargo rustc python3 git; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "[build_release] ERROR: required tool not found: $tool" >&2
    echo "[build_release] Hint: run scripts/check_rust_toolchain.sh (and scripts/install_rust_toolchain.sh if needed)." >&2
    exit 127
  fi
done
if [[ "$TARGET" == "unknown" ]]; then
  echo "[build_release] ERROR: could not determine host target from 'rustc -vV'" >&2
  exit 1
fi

if [[ "$ALLOW_DIRTY" -ne 1 ]]; then
  DIRTY="$(git status --porcelain || true)"
  if [[ -n "$DIRTY" ]]; then
    echo "[build_release] ERROR: refusing to build from a dirty tree:" >&2
    echo "$DIRTY" >&2
    echo "[build_release] Commit/stash these changes, or re-run with --allow-dirty." >&2
    exit 1
  fi
fi

# --- Build + stage artifacts -------------------------------------------------
echo "[build_release] version=$VERSION target=$TARGET commit=$COMMIT_FULL"
echo "[build_release] building: cargo build --release --locked -p gateway -p scopegate-ctl"
cargo build --release --locked -p gateway -p scopegate-ctl

mkdir -p "$OUT_DIR_ABS"
for pair in "$GATEWAY_BIN:$GATEWAY_DEST" "$CLI_BIN:$CLI_DEST"; do
  src_name="${pair%%:*}"
  dest_name="${pair#*:}"
  src="$ROOT/target/release/$src_name"
  if [[ ! -x "$src" ]]; then
    echo "[build_release] ERROR: expected binary not found/executable: $src" >&2
    exit 1
  fi
  echo "[build_release] copy: $src -> $OUT_DIR_ABS/$dest_name"
  install -m 0755 "$src" "$OUT_DIR_ABS/$dest_name"
done

ARTIFACT_NAMES=("$GATEWAY_DEST" "$CLI_DEST")

# --- Checksums (cross-platform: macOS has no sha256sum) ----------------------
echo "[build_release] writing: $OUT_DIR_ABS/SHA256SUMS"
python3 - "$OUT_DIR_ABS" "${ARTIFACT_NAMES[@]}" <<'PY'
import hashlib
import os
import sys

out_dir = sys.argv[1]
names = sys.argv[2:]
lines = []
for name in sorted(names):
    path = os.path.join(out_dir, name)
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    lines.append(f"{digest.hexdigest()}  {name}\n")
with open(os.path.join(out_dir, "SHA256SUMS"), "w", encoding="utf-8") as fh:
    fh.writelines(lines)
PY

# --- Manifest ------------------------------------------------------------------
BUILT_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
RUSTC_VERSION="$(rustc --version 2>/dev/null || echo unknown)"
echo "[build_release] writing: $OUT_DIR_ABS/release-manifest.json"
python3 - "$OUT_DIR_ABS" "$VERSION" "$COMMIT_FULL" "$COMMIT_SHORT" \
  "$BUILT_UTC" "$RUSTC_VERSION" "$TARGET" "${ARTIFACT_NAMES[@]}" <<'PY'
import hashlib
import json
import os
import sys

out_dir, version, commit_full, commit_short, built_utc, rustc_version, target = sys.argv[1:8]
names = sys.argv[8:]

artifacts = []
for name in names:
    path = os.path.join(out_dir, name)
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    artifacts.append(
        {"name": name, "sha256": digest.hexdigest(), "size": os.path.getsize(path)}
    )

manifest = {
    "version": version,
    "commit": {"full": commit_full, "short": commit_short},
    "built_utc": built_utc,
    "rustc_version": rustc_version,
    "target": target,
    "artifacts": artifacts,
}
with open(os.path.join(out_dir, "release-manifest.json"), "w", encoding="utf-8") as fh:
    json.dump(manifest, fh, indent=2)
    fh.write("\n")
PY

# --- Summary -------------------------------------------------------------------
echo "[build_release] done. No Docker build, tagging, or upload performed."
echo "[build_release] summary:"
echo "  version:  $VERSION"
echo "  target:   $TARGET"
echo "  commit:   $COMMIT_FULL ($COMMIT_SHORT)"
echo "  built:    $BUILT_UTC"
echo "  rustc:    $RUSTC_VERSION"
echo "  out_dir:  $OUT_DIR_ABS"
echo "  tree:"
find "$OUT_DIR_ABS" -maxdepth 1 -type f -print | sort | sed 's/^/    /'
echo "  SHA256SUMS:"
sed 's/^/    /' "$OUT_DIR_ABS/SHA256SUMS"
