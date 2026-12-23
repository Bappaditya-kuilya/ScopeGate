#!/usr/bin/env bash
set -euo pipefail

# Printable release checklist (v0.2.0 preview history; v0.5.0-beta.1 candidate gate).
# This script only prints the checklist; it does not claim checks pass.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

cat <<'EOF'
ScopeGate release checklist (v0.2.0 preview history; v0.5.0-beta.1 candidate — not production sign-off)
=========================================================================================================

Quality and evidence gates (run fresh on candidate commit; record SHA + outputs)
- [ ] cargo fmt --all -- --check
- [ ] cargo clippy --all-targets --all-features -- -D warnings
- [ ] cargo test --all --all-features
- [ ] cargo audit
- [ ] cargo deny check
- [ ] Dashboard build: (cd dashboard && npm ci && npm run build)
- [ ] Attack bench unconfigured: python3 -m pytest bench -q (expected 38 passed, 9 xfailed)
- [ ] Managed matrix: BENCH_OUT_DIR=bench/artifacts bash bench/ci_artifacts.sh matrix
      (expected fresh artifacts: baseline/enforce 47 passed/0 xfailed; dryrun 45 passed/2 xfailed)
- [ ] Fuzz smoke: bash scripts/fuzz_smoke.sh (3 targets)
- [ ] Load smoke baseline: bash scripts/run_load_test.sh (30 s loopback; target_met=false; not G3/production proof)

Docs, security, and clean-clone proof
- [ ] Clean-clone stranger test following README.md / docs/QUICKSTART.md from a fresh clone; record build/runtime elapsed evidence (cold build takes several minutes)
- [ ] CHANGELOG.md + docs/RELEASE.md + README.md + SECURITY.md + VERSION + Cargo/Docker tags match candidate; say beta/preview, never production
- [ ] GitHub private vulnerability reporting enabled and linked in SECURITY.md; advisories handled privately first
- [ ] Protected main requires PR + linear history + conversation resolution + rust/bench/dashboard/sdk/compat checks

Release hardening before beta tag (Phase 6/7)
- [ ] Non-publishing workflow_dispatch release validation passed on protected main (4 native binary targets, SBOMs, bundle verification, keyless checksum signature + verification, provenance attestation + verification, amd64/arm64 container builds)
- [ ] Tag workflow builds multi-arch GHCR images + signed artifacts + provenance/attestations; no fallback/placeholder signing
- [ ] SBOM generation, checksum/signature verification, and combined release-manifest.json verified from tag workflow
- [ ] Compatibility matrix (Linux/macOS x86_64+aarch64 build + CLI smoke) and install docs verified

Tag (only after all above gates pass)
- [ ] cargo build --release -p gateway -p scopegate-ctl
- [ ] Docker preview smoke: docker compose -f docker/compose.yml up --build
- [ ] Tag on protected main: git tag -a v0.5.0-beta.1 -m "ScopeGate v0.5.0-beta.1 — beta preview (not production-ready)"
- [ ] Push tag: git push origin v0.5.0-beta.1
- [ ] Verify prerelease workflow artifacts (signed multi-arch images, checksums, manifest, SBOM, provenance)

Still not claimed (beta limits)
- [ ] No security sign-off, external audit, hosted demo, HA/S2 production validation, or native TLS (reverse proxy via ADR-014)
- [ ] Postgres/S2 optional/experimental; [[rule]] globs compile exact literal; store veto-only
- [ ] Secret scrubbing heuristic; fuzz smoke only; load baseline not production capacity

v0.2.0 is the historical preview tag (no published artifacts; its signing path was a placeholder and has since been replaced in the beta-path workflow); do not relabel it beta or production.
See docs/RELEASE.md and scripts/RELEASE_CHECKLIST.md for details.
EOF
