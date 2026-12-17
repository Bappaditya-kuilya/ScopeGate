# ScopeGate — Release v0.1.0

> S1 preview release. Preview, not production-ready; no security/release sign-off. See docs/RELEASE_READINESS.md and docs/STATUS.md for the evidence snapshot and open gaps.

## Version

**0.1.0** (SemVer; first public tag per PRD §17, M7 milestone per PRD §19). Workspace version in Cargo.toml is `0.1.0`; `crates/cli` (`scopegate-ctl`) is also `0.1.0`.

## What is included (S1 preview core)

- Biscuit capability tokens (attenuation, expiry, call budget) — `crates/core`
- Cedar policy engine (allow / deny / require-approval) — `crates/core`
- Hash-chained audit log, queryable and exportable (`GET /v1/audit`, `GET /v1/audit/verify`) — `crates/core`
- Credential broker (upstream secrets injected at call time, never exposed to the agent) — `crates/broker`
- Dry-run mode (log what would be blocked without blocking) — PRD F13
- Operator CLI `scopegate-ctl` (one-shot commands + ratatui TUI over the v1 HTTP API) — `crates/cli`
- Dashboard (Vite + React + TypeScript: timeline, approvals, tasks, policies) — `dashboard/`
- Gateway HTTP/MCP-dispatch server (`/healthz`, `/readyz`, `/metrics`, `/v1/*`, `/mcp`) — `crates/gateway`
- Docker images (`docker/Dockerfile.gateway`, distroless; `docker/Dockerfile.dashboard`, nginx-unprivileged) and production compose (`docker/compose.yml`, SQLite default with `s2` profile for Postgres/Redis)

Current implementation is partial wiring; runtime enforcement (full Biscuit/Cedar/`rmcp` execution, durable append-before-return audit, fail-closed across all paths) is not proven end-to-end. Do not treat this as a production or security sign-off.

## Build from source

Requires the Rust toolchain in `rust-toolchain.toml`.

```bash
cargo build --release -p gateway
cargo build --release -p scopegate-ctl
```

Artifacts:

- `target/release/gateway` — publish as `scopegate-gateway-v0.1.0` (rename at release time)
- `target/release/scopegatectl` — publish as `scopegatectl-v0.1.0`

Run `cargo test --all` before release (must be green).

## Build the Docker image

```bash
docker build -f docker/Dockerfile.gateway -t scopegate-gateway:v0.1.0 .
```

The gateway image is a multi-stage distroless build with no placeholder fallback: the build fails if the `gateway` binary is not produced. It runs as UID 65534, stores SQLite state under `/data`, and health-checks via the binary's own `--healthcheck` mode (`GET /healthz`). Smoke-check with `docker run --rm -p 8080:8080 scopegate-gateway:v0.1.0` and `curl http://127.0.0.1:8080/healthz`.

Verified 2026-12-17 (local Docker): `scopegate-gateway:v0.1.0` and `scopegate-dashboard:v0.1.0` build; default Compose stack reaches healthy (gateway `/healthz` OK, dashboard HTTP 200); `--profile s2` stack boots the gateway against Postgres (`store=postgres`, healthy). See `docs/SECURITY_AUDIT.md` for the dependency-audit gate (3 advisories remain after the `sqlx` 0.9 upgrade: `curve25519-dalek` via Biscuit + `rmcp` ×2 not in the default gateway binary; v0.1.0 is a preview, not a production sign-off).

## Run with docker compose

```bash
docker compose -f docker/compose.yml up --build
```

- Gateway: `http://localhost:8080` (HTTP API, MCP dispatch, ops endpoints)
- Dashboard: `http://localhost:3000`
- State: SQLite WAL volume at `/data` (mounted `gateway-data`), config from `docker/scopegate.toml` (secure-by-default: permits nothing until rules/Cedar are configured)
- S2 profile (`--profile s2`): Postgres + Redis for multi-node work (scaffold; see docs/SECURITY_AUDIT.md)

Single-node SQLite is the default preview topology, not production proof.

## Checksums

No pre-built release binaries are committed in this snapshot (`target/` is gitignored), so there are no publishable checksums yet. Release-mode host builds were verified locally on 2026-12-17 (`cargo build --release -p gateway -p scopegate-ctl`); their SHA-256 hashes are ephemeral to that build machine and are intentionally not recorded here — generate them from the actual release artifacts at publish time.

At release time, generate checksums from the built artifacts:

```bash
sha256sum scopegate-gateway-* > scopegate-gateway-v0.1.0-sha256.txt
```

The checksums file is attached to the GitHub release and linked from the release notes. Verify downloads with:

```bash
sha256sum -c scopegate-gateway-v0.1.0-sha256.txt
```

## Upgrade path

- v0.1.0 is the first public tag; there is no prior release to upgrade from.
- Rollback: redeploy the previous image tag (PRD §17); policy versions are rollbackable in the UI.
- Config: `scopegate.toml` plus env overrides (`GATEWAY_*` / `SCOPEGATE_*`); validate with `scopegate config check` when implemented.
- State: back up the SQLite DB (`data/scopegate.db` by default) before any upgrade; S2 (Postgres) migrations come later.

## Git tag strategy — decision

**`v0.1.0` is tagged on `main` after the `feat/prd-m0-m4` PR is merged.** Do not tag `v0.1.0` on the feature branch.

Rationale: `v0.1.0` is the first public/stable tag (PRD §17). The current branch `feat/prd-m0-m4` is an unmerged feature branch; tagging it `v0.1.0` would conflate a pre-release with the stable public tag.

If a pre-release is needed before the merge, tag the feature branch `v0.1.0-pre.1` (or similar) and reserve `v0.1.0` for `main`.

Release commands (require network/auth — do not run without it; not executed as part of this task):

```bash
git tag v0.1.0 && git push origin v0.1.0
gh release create v0.1.0 ...
```

Attach to the release: `scopegate-gateway-v0.1.0`, `scopegatectl-v0.1.0`, the Docker image reference, and `scopegate-gateway-v0.1.0-sha256.txt`.

## Release artifacts checklist

- [ ] `scopegate-gateway-v0.1.0` binary (`cargo build --release -p gateway`)
- [ ] `scopegatectl-v0.1.0` binary (`cargo build --release -p scopegate-ctl`)
- [ ] Docker image `scopegate-gateway:v0.1.0` (push to registry, e.g. GHCR)
- [ ] `scopegate-gateway-v0.1.0-sha256.txt` checksums (`sha256sum scopegate-gateway-*`)
- [ ] Release notes (this document)
- [ ] Git tag `v0.1.0` on `main` + GitHub release (`gh release create v0.1.0 ...`)

## Gaps (not part of this release)

- No actual git tag or GitHub release was created (requires network/auth; commands documented above).
- No CI/CD pipeline for automated releases (CI runs fmt/clippy/test/audit; release is manual per scripts/RELEASE_CHECKLIST.md).
- No published checksums yet: generate them from the actual release artifacts at publish time (local verification builds succeeded 2026-12-17; hashes are ephemeral and intentionally not recorded here).
- S2 (Postgres + Redis), hosted demo, load test, and security sign-off are not in v0.1.0.
