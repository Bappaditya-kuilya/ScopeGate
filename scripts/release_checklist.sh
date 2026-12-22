#!/usr/bin/env bash
set -euo pipefail

# Printable v0.2.0 preview release checklist. Does not claim checks pass.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

cat <<'EOF'
ScopeGate release checklist (v0.2.0 Secure-Core Preview — not production sign-off)
====================================================================================

Quality gates (run fresh, record commit SHA + outputs)
- [ ] cargo fmt --all -- --check
- [ ] cargo clippy --all-targets --all-features -- -D warnings
- [ ] cargo test --all --all-features
- [ ] cargo audit
- [ ] cargo deny check
- [ ] Dashboard build (optional for gateway quickstart): (cd dashboard && npm ci && npm run build)
- [ ] Attack bench: python3 -m pytest bench -q (xfails are expected without a live gateway)

Preview release evidence
- [ ] Clean-clone stranger test following docs/QUICKSTART.md (under 5 minutes)
- [ ] Private GitHub security advisory for v0.1.0 issues fixed in v0.2.0 published
- [ ] CHANGELOG.md + docs/RELEASE.md + VERSION all say 0.2.0 / preview
- [ ] GitHub private vulnerability reporting enabled and linked in SECURITY.md
- [ ] Protected main requires PR + linear history + conversation resolution + status checks

Build and tag
- [ ] cargo build --release -p gateway -p scopegate-ctl
- [ ] Docker preview smoke: docker compose -f docker/compose.yml up --build
- [ ] Tag on protected main: git tag -a v0.2.0 -m "ScopeGate v0.2.0 — Secure-Core Preview"
- [ ] Push tag: git push origin v0.2.0
- [ ] Verify prerelease workflow artifacts (binaries, SHA256SUMS, manifest, SBOM)

Still deferred to beta (do not claim as shipped)
- [ ] Cedar single decision source + starter policy pack + live tools/list filtering
- [ ] Keyed audit proof, hidden secrets at transport edge with canary scrub, append-before-return audit
- [ ] TLS/timeout/body/concurrency hardening, no request-path panics
- [ ] Real-gateway bench, 1-hour fuzz, load numbers, dependency gates
- [ ] Signed release provenance, multi-arch images, compatibility matrix, beta docs/claims

See docs/RELEASE.md and scripts/RELEASE_CHECKLIST.md for details.
EOF
