# ScopeGate — Release Notes and Beta Path

> **Pre-beta preview:** not production-ready and no security/release sign-off. Use on localhost or a trusted network only, with TLS terminated at a reverse proxy if external access is needed. `v0.2.0` is the latest preview tag; `main` carries unreleased beta-path work and the next planned tag is `v0.5.0-beta.1` only after all beta gates pass.

## Current `main` (pre-beta; next tag pending)

Unreleased work since `v0.2.0` is on protected `main` and is covered by the local/CI gates:

- Cedar is the single MCP policy decision source: the gateway compiles one policy set at startup from the built-in starter safe-surface pack plus optional `cedar_policy`/`cedar_policy_path` and validated `[[rule]]` entries (both Cedar sources set is rejected). Store-backed policy can veto (forbid) but cannot grant; `tools/list` is filtered to Cedar-permitted tools for the verified principal. `[[rule]]` resource globs compile as exact literal matches under Cedar 4.15.
- Token issuance/attenuation stays offline via `scopegatectl` with the private root key kept client-side; the gateway accepts the configured root public key only. Signed Biscuit verification, revocation ids, and `max_calls` enforcement remain in place.
- Optional keyed audit (`audit_algorithm = "hmac-sha256"` plus runtime `audit_key`, not stored in the database) persists per-entry `signature` columns via migration 006; `/v1/audit/verify` verifies keyed chains and fails closed on tamper/unsigned/wrong-key entries. Covered MCP and mutating admin API paths seal audit append-before-return and fail closed when append fails.
- Transport-edge credential broker injection and canary/secret-marker scrubbing for agent-visible output, with tests for marker/JSON canary redaction.
- Durable four-eyes approvals bound to `args_hash` (migration 005): resolver distinct from requester, terminal re-resolution rejected, concurrent resolution exactly-one-winner test, SQLite restart persistence tests.
- Split listeners: agent `127.0.0.1:8080` (`/healthz`, `/readyz`, `/mcp`) and admin `127.0.0.1:8081` (`/v1/*`, `/metrics` requiring bearer admin auth or fail-closed 503); non-loopback admin bind refused without a token. Request guards: 30 s timeout, 1 MiB default max body, optional concurrency limit (unlimited unless configured), poison-safe request-path locks.
- Regression/evidence tooling: attack bench managed matrix (fresh SQLite+stdio gateway per mode on free loopback ports; baseline/enforce 47 passed/0 xfailed, dryrun 45 passed/2 xfailed audit-only dry-run denials), refreshed matrix artifacts, parser fuzz smoke (`scripts/fuzz_smoke.sh`), G3-style loopback load smoke baseline (`target_met: false`; see `bench/LOAD_TEST.md`), and CI `cargo audit` + `cargo deny check` steps.
- Optional Postgres adapter includes advisory-lock audit-tail serialization and migrations 005/006, but live Postgres tests remain env-gated and S2/HA are not validated for production.

**Remaining beta gates:** native TLS is deliberately deferred to a reverse proxy (ADR-014). Release workflow multi-arch images, signed provenance/attestations, SBOM hardening, compatibility checks, final clean-clone stranger test, and the `v0.5.0-beta.1` annotated tag on protected `main` remain pending.

## Version

Workspace version in `Cargo.toml`, `crates/cli/Cargo.toml`, and `VERSION` is currently `0.2.0` (the preview tag version). The beta version bump and tag will be made only after the release gates pass; do not label `v0.2.0` or current `main` as beta or production.

## Build and verify from source

Requires the Rust toolchain in `rust-toolchain.toml` and Python 3 for the bench.

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all --all-features
cargo audit
cargo deny check
cargo build --release -p gateway
cargo build --release -p scopegate-ctl
```

Additional evidence commands:

```bash
python3 -m pip install -r bench/requirements.txt
python3 -m pytest bench -q          # unconfigured baseline: 38 passed, 9 xfailed
./bench/ci_artifacts.sh matrix
bash scripts/fuzz_smoke.sh
bash scripts/run_load_test.sh
```

Artifacts on current `main`:

- `target/release/gateway` — built by `scripts/build_release.sh` as `scopegate-gateway-<version>-<target>`
- `target/release/scopegatectl` — built as `scopegatectl-<version>-<target>`

## Local Docker preview

```bash
export SCOPEGATE_ADMIN_TOKEN="$(openssl rand -hex 32)"
docker compose -f docker/compose.yml up --build
```

- Agent plane: `http://127.0.0.1:8080` (`/healthz`, `/readyz`, `/mcp`)
- Admin plane: `http://127.0.0.1:8081` (`/v1/*`, `/metrics`; requires `SCOPEGATE_ADMIN_TOKEN`)
- Dashboard: `http://localhost:3000` (static preview; no baked admin token; use an auth-injecting TLS proxy for `/v1/*`)
- State: SQLite WAL volume at `/data`; config from `docker/scopegate.toml`. Beyond the built-in starter pack (`initialize`, `ping`, `tools/list`, `tools/call gateway.health`), no upstream tool is permitted until explicit least-privilege rules are configured.
- `--profile s2` (Postgres + Redis): experimental scaffolding, not validated for production.

## `v0.2.0` — Secure-Core Preview (historical, tagged 2026-12-22)

At the `v0.2.0` tag the release was a preview only: not production-ready, no security sign-off. Its historical contents included:

- Shared strict config schema (`FileConfig`) used by gateway load, `scopegatectl init`, and `scopegatectl doctor`.
- Offline token issuance/attenuation key resolution (`--key` > `SCOPEGATE_ROOT_KEY` > config `root_key_path` > `./.scopegate/root.key`).
- Scope grammar `action[:resource-glob]` with known MCP action validation and conservative attenuation.
- Unique token/child revocation ids; offline revocations persisted idempotently and audited.
- Labeled admin credentials (`[[gateway.admin_credentials]]`); approval resolution trusts only the authenticated credential label, ignores body `principal`, enforces four-eyes, and returns 409 on terminal re-resolution.
- Admin auth on `/v1/*` and `/metrics` with fail-closed 503 without a configured credential, loopback admin listener default (`:8081`), and public health probes.
- Private vulnerability reporting channel in `SECURITY.md` and advisory `GHSA-v63c-9v84-g5jp` for `v0.1.0` authentication/authorization issues.

At that tag Cedar was still an optional adapter rather than the single decision source; the post-tag work listed above addresses that and the audit/secret/limits gaps but has not yet been beta-tagged. No release artifacts were published for `v0.2.0`; the tag workflow still contains a placeholder signing path that must be hardened before the beta release. Use `v0.2.0` or later `main` for local preview evaluation only; do not use `v0.1.0`.

## Tag and release

`v0.2.0` is an annotated tag on protected `main`; do not tag a feature branch. The next candidate tag, `v0.5.0-beta.1`, must only be cut on protected `main` after the release workflow is hardened (multi-arch images, signed provenance/SBOM), all beta gates and the clean-clone stranger test pass on the release commit, and the release notes record evidence and remaining limits. Record stranger-test evidence and advisory links in release notes; keep hosted launch announcements deferred until the beta gates are green.
