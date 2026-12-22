# ScopeGate — Release v0.2.0 (Secure-Core Preview)

> **Preview only:** not production-ready and no security/release sign-off. Use on localhost or a trusted network only. `v0.2.0` is the Phase 0 secure-core preview; the beta release line remains `v0.5.0-beta.1` after the beta exit gates pass.

## Version

**0.2.0**. Workspace version in `Cargo.toml` is `0.2.0`; `crates/cli` (`scopegate-ctl`), `VERSION`, and the preview Docker tags are aligned.

## What is included in this preview

- Shared strict config schema (`FileConfig`) used by gateway load, `scopegatectl init`, and `scopegatectl doctor`.
- Offline token issuance/attenuation key resolution (`--key` > `SCOPEGATE_ROOT_KEY` > config `root_key_path` > `./.scopegate/root.key`).
- Scope grammar `action[:resource-glob]` with known MCP action validation and conservative attenuation; legacy exact scopes still match.
- Unique token/child revocation ids; offline token revocations persist idempotently through the admin API and audit log.
- Labeled admin credentials (`[[gateway.admin_credentials]]`); approval resolution trusts only the authenticated credential label, ignores body `principal`, enforces four-eyes, and returns 409 on terminal re-resolution.
- Taint/policy false-positive fix so a second call within a 2-call token is allowed after benign untrusted-content taint; `max_calls` is enforced at dispatch.
- Admin auth on `/v1/*` and `/metrics` (fail-closed 503 without a configured credential), loopback admin listener default (`:8081`), public health probes on both listeners.
- Quickstart/CLI/Docker docs aligned to split agent `:8080` / admin `:8081` listeners; internal not public execution plans removed from the tracked tree.
- Real private vulnerability reporting channel in `SECURITY.md` (GitHub Security Advisories), maintainer contact, template routing, and CODEOWNERS coverage.

This release is still **partial wiring** for production guarantees. Cedar is an optional adapter (not yet the single decision source with a starter policy pack); full `rmcp` upstream execution, transport-edge secret injection/scrubbing end-to-end proof, durable append-before-return audit across every path, Postgres tail serialization, and signed supply-chain artifacts remain beta work.

## Build and verify from source

Requires the Rust toolchain in `rust-toolchain.toml`.

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all --all-features
cargo audit
cargo deny check
cargo build --release -p gateway
cargo build --release -p scopegate-ctl
```

Artifacts:

- `target/release/gateway` — published by the release workflow as `scopegate-gateway-0.2.0-<target>`
- `target/release/scopegatectl` — published as `scopegatectl-0.2.0-<target>`

## Docker preview

```bash
docker compose -f docker/compose.yml up --build
```

- Agent plane: `http://127.0.0.1:8080` (`/healthz`, `/readyz`, `/mcp`)
- Admin plane: `http://127.0.0.1:8081` (`/v1/*`, `/metrics`; requires `SCOPEGATE_ADMIN_TOKEN`)
- Dashboard: `http://localhost:3000` (static preview; no baked admin token)
- State: SQLite WAL volume at `/data`; config from `docker/scopegate.toml` (deny-all until rules are configured)
- S2 profile (`--profile s2`): Postgres + Redis scaffolding, not validated for production

## Preview artifacts and limits

- Tag `v0.2.0` triggers the release workflow, which builds release binaries, emits `SHA256SUMS` + `release-manifest.json`, generates a best-effort CycloneDX SBOM, and publishes a **prerelease** GitHub release.
- Release signing/provenance is not yet production-grade in this preview; beta release engineering will replace the placeholder signing path and validate multi-arch image provenance.
- No hosted demo, SSO/OAuth, HA/multi-tenant support, or security sign-off is included.
- Security advisory: a private repository advisory (GHSA-v63c-9v84-g5jp) has been opened for the `v0.1.0` authentication/authorization issues fixed in `v0.2.0`; see `SECURITY.md` for the private reporting channel.
- Upgrade from `v0.1.0`: back up the SQLite DB before upgrading. `v0.1.0` predates the Phase 0 security fixes; use `v0.2.0` or later for preview evaluation.

## Tag and release

`v0.2.0` is an annotated tag on protected `main`; do not tag a feature branch.

```bash
git tag -a v0.2.0 -m "ScopeGate v0.2.0 — Secure-Core Preview (Phase 0; preview only)"
git push origin v0.2.0
```

Record the stranger-test evidence and advisory link in the release notes. Broader launch announcement is deferred until `v0.5.0-beta.1` beta gates are green.
