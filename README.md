<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/banner-dark.svg">
    <img src="assets/brand/banner-light.svg" alt="ScopeGate — Least-privilege MCP gateway for AI agents">
  </picture>
</h1>

Least-privilege MCP gateway for AI agents (Rust workspace). **Pre-beta preview: `v0.5.0-beta.1` is published as a prerelease tag (binaries, SBOMs, provenance attestations, multi-arch container images). Not production-ready and no security or release sign-off.**

ScopeGate sits between AI agents and upstream MCP tools. MCP policy decisions are evaluated by a single compiled Cedar policy set at startup: a built-in starter pack (protocol handshake/list only: `initialize`, `ping`, `tools/list`) merged with configured Cedar policy and validated `[[rule]]` entries. Store-backed policy bodies can veto (forbid) but cannot grant. `tools/list` is filtered per principal. The gateway verifies signed Biscuit tokens when a root public key is configured, enforces taint/egress rules and four-eyes approvals bound to `args_hash`, injects resolved credentials at the transport edge while scrubbing canary markers from agent-visible output, and appends sealed hash-chained audit entries on covered request paths before returning (fail-closed if the audit append fails).

Tokens are issued offline via `scopegatectl token issue`; the private root key stays client-side and the gateway is configured with the root **public** key only. The default audit chain is unkeyed SHA-256 (tamper-evidence only). Optional `audit_algorithm = "hmac-sha256"` with an `audit_key` stores per-entry HMAC signatures; the key is supplied to the gateway at runtime and is not persisted in the store.

> **Status:** Pre-beta preview. See [`SECURITY.md`](SECURITY.md) — do not treat this repository as production-hardened or security-audited. Native TLS, security sign-off, HA/S2 validation, hosted demo, and production readiness remain incomplete; the v0.5.0-beta.1 prerelease includes signed release artifacts.

## Quickstart

### Prerequisites

- Rust toolchain (see `rust-toolchain.toml`)
- Python 3 + `pytest` (attack bench)
- Node + npm (dashboard; optional)
- Docker + Docker Compose (optional; local demo)

### 1. Build

```bash
cargo build --release -p gateway
cargo build --release -p scopegate-ctl
```

Binaries: `target/release/gateway`, `target/release/scopegatectl`.

### 2. Run the gateway (local, SQLite demo)

```bash
export SCOPEGATE_ADMIN_TOKEN="$(openssl rand -hex 32)"
export SCOPEGATE_TOKEN="$SCOPEGATE_ADMIN_TOKEN"   # used by scopegatectl
./scripts/run_sqlite_demo.sh
```

Gateway agent plane: `http://127.0.0.1:8080`; admin plane: `http://127.0.0.1:8081`. Stop with `Ctrl+C`. `/v1/*` and `/metrics` on the admin plane require `Authorization: Bearer $SCOPEGATE_ADMIN_TOKEN`; without a configured token they return 503, and the gateway refuses to start on a non-loopback address without a token.

Manual equivalent:

```bash
GATEWAY_STORE_BACKEND=sqlite_wal \
GATEWAY_DATABASE_URL=sqlite://./.scopegate/scopegate.db \
SCOPEGATE_ADMIN_TOKEN=<token> \
cargo run -p gateway
```

### 3. Verify it's up

```bash
curl -s http://127.0.0.1:8080/healthz
curl -s http://127.0.0.1:8080/readyz
curl -s -H "Authorization: Bearer $SCOPEGATE_ADMIN_TOKEN" http://127.0.0.1:8081/metrics | head
```

### 4. Operator CLI (`scopegatectl`)

```bash
./target/release/scopegatectl status
./target/release/scopegatectl tasks
./target/release/scopegatectl policies   # empty store: prints "no active policy (fail-closed)" and exits 1
./target/release/scopegatectl audit list --limit 10
./target/release/scopegatectl audit verify
./target/release/scopegatectl tui   # interactive terminal; q to quit
```

Global flags: `--url` / `SCOPEGATE_URL` (default `http://127.0.0.1:8081`, the admin plane) and `--token` / `SCOPEGATE_TOKEN` (set it to the admin token from `SCOPEGATE_ADMIN_TOKEN`; in a new terminal export `SCOPEGATE_TOKEN` explicitly). The CLI is a client only — it talks to the v1 HTTP API.

### 5. Docker (optional)

```bash
export SCOPEGATE_ADMIN_TOKEN="$(openssl rand -hex 32)"   # required for /v1/* and container bind
docker compose -f docker/compose.yml up --build
# gateway agent → http://127.0.0.1:8080  admin → http://127.0.0.1:8081  dashboard → http://localhost:3000
docker compose -f docker/compose.yml down
```

Mounts `docker/scopegate.toml` read-only. Beyond the built-in starter pack (`initialize`, `ping`, `tools/list`), no upstream tool is permitted until an operator configures explicit rules. The gateway host ports are bound to `127.0.0.1` only; put a TLS reverse proxy in front for remote access (ADR-014). Postgres + Redis run only under the experimental, unvalidated `--profile s2`. The compose default audit hash algorithm is `sha256`. The dashboard image is a static preview: its `/v1/*` calls need an `Authorization: Bearer` header, so use an auth-injecting reverse proxy (admin tokens are deliberately not baked into the dashboard image).

## What's in the box

- `crates/gateway` — Axum HTTP/MCP-dispatch server (`/healthz`, `/readyz`, `/metrics`, `/v1/*`, `/mcp`); split agent `:8080` / admin `:8081` listeners (loopback default); request timeout, body-size and concurrency limits; helper CLI (`init`, `doctor`, `demo`, `token issue/attenuate/revoke/inspect`)
- `crates/core` — Biscuit tokens, Cedar policy engine and starter policy pack, typed `[[rule]]` compilation, taint, audit (unkeyed SHA-256 and keyed HMAC-SHA256), rate-limit primitives
- `crates/broker` — credential broker (resolves secrets and injects them at the upstream transport edge with redaction metadata)
- `crates/store` — SQLite WAL (default), experimental optional Postgres, and in-memory adapters; migrations 005 (durable approval four-eyes fields) and 006 (keyed audit `signature`)
- `crates/mcp-pool` / `crates/mcp-front` — MCP client pool and dispatch front; stdio upstream forwarding plus `mcp-pool`'s `rmcp` stdio client behind the optional `rmcp` feature (exercised by `--all-features` tests)
- `crates/cli` — `scopegatectl` operator CLI/TUI: status, tasks, approvals, audit, policies, token issue/attenuate/revoke/inspect
- `dashboard/` — Vite + React + TypeScript preview dashboard with mock fallback and CSP headers
- `sdk/python` / `sdk/ts` — thin preview HTTP/MCP clients
- `docker/` — distroless gateway image, nginx-unprivileged dashboard image, loopback-bound preview Compose
- `fuzz/` — parser fuzz targets (JSON-RPC, token, policy, YAML scopes, gateway config, Redis RESP) run via `scripts/fuzz_smoke.sh`
- `bench/` — pytest attack bench, managed live-gateway matrix, and recorded loopback load baseline

## Local checks

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all --all-features
cargo audit
cargo deny check
```

Dashboard:

```bash
cd dashboard && npm ci && npm run build && cd ..
```

Attack bench and managed matrix:

```bash
python3 -m pip install -r bench/requirements.txt
python3 -m pytest bench -q          # unconfigured baseline: 39 passed, 9 xfailed
./bench/ci_artifacts.sh matrix     # expected next matrix: baseline/enforce 48 passed, 0 xfailed; dryrun 46 passed, 2 xfailed (not yet verified)
```

Fuzz smoke (six parser targets, short smoke run — not a long fuzz campaign):

```bash
bash scripts/fuzz_smoke.sh
```

Load smoke baseline (30 s loopback, `target_met: false`, not a production capacity or G3 proof):

```bash
bash scripts/run_load_test.sh
```

See [`bench/LOAD_TEST.md`](bench/LOAD_TEST.md) for the recorded numbers, environment, and non-goals.

## Known beta-path limits

- No security sign-off or external audit; no hosted demo.
- Native TLS is not built into the gateway binary; terminate TLS at a reverse proxy ([ADR-014](docs/adr/ADR-014-tls-termination.md)).
- Postgres tail serialization uses an advisory lock. Live Postgres tests are env-gated locally (`scripts/validate_postgres.sh`, default `postgres:16`) and run on every PR via the `pg-tests` job in `.github/workflows/rust-ci.yml`; Postgres/S2/HA are still not validated for production.
- Config `[[rule]]` resource globs (`*`/`?`) compile as exact literal resource matches under Cedar 4.15; use exact resources or a Cedar policy. Store permits cannot grant (veto-only).
- Secret scrubbing covers resolved canary values and known secret marker patterns, not arbitrary encoded or semantic exfiltration.
- Audit append-before-return and keyed verification are proven on covered MCP and mutating admin API paths, not every lifecycle/background path.
- `scopegate.toml.example` contains permissive local demo rules; do not use it as a secure default. `docker/scopegate.toml` keeps only the starter safe surface and a no-op rule.
- Release workflow hardening (four-target native binaries, CycloneDX SBOMs, keyless Sigstore signing, GitHub provenance attestations, multi-arch GHCR images, compatibility CI) is implemented in the beta path; `v0.5.0-beta.1` is published as a prerelease with signed checksums, SBOMs, provenance attestations, and multi-arch container images — still not production-ready or security-signed-off.

## Documentation

- [`docs/QUICKSTART.md`](docs/QUICKSTART.md) — quickstart (local + Docker; first release build takes several minutes)
- [`docs/RELEASE.md`](docs/RELEASE.md) — current pre-beta state, release workflow/verification, historical `v0.2.0` notes, and release/tag path
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — contributor-oriented architecture guide (request flow, tokens, Cedar, dispatch, broker, audit, approvals, storage)
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — contributor lanes, gates, and PR rules
- [`SECURITY.md`](SECURITY.md) — security policy, reporting, and current gaps
- [`bench/README.md`](bench/README.md) / [`bench/METHODOLOGY.md`](bench/METHODOLOGY.md) — attack bench usage and coverage
- [`bench/LOAD_TEST.md`](bench/LOAD_TEST.md) — recorded load baseline and caveats
- [`crates/cli/README.md`](crates/cli/README.md) — `scopegatectl` CLI/TUI usage
- [`sdk/python/README.md`](sdk/python/README.md) — Python SDK
- [`sdk/ts/README.md`](sdk/ts/README.md) — TypeScript SDK

## Contributing to ScopeGate

ScopeGate welcomes contributors, including first-time open-source contributors and WOCS 2026 participants. The project is pre-beta/beta preview; keep contributions factual, scoped, tested, and fail-closed in intent.

### Contributor journey

`Discover → Read → Choose issue → Claim → Implement → Test → Open PR → Automated review → Human review → Merge`

1. **Discover** — Browse open issues labeled `good first issue` or `help wanted`, or WOCS starter issues tagged `wocs` + `level 1/2/3`.
2. **Read** — `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, and `docs/ARCHITECTURE.md`.
3. **Choose issue** — Pick an issue, check no one is assigned and no open PR exists for it.
4. **Claim** — Star the repository, comment `/claim` or `/assign` on its own line, then post your understanding of the problem and planned approach before starting work. Work on one or two issues at a time. See [CONTRIBUTING.md](CONTRIBUTING.md#issue-claiming).
5. **Implement** — Fork, create a branch (`<type>/<issue-number>-<short-desc>`), make small focused commits with conventional messages.
6. **Test** — Run the relevant local gates and include actual command output/CI evidence.
7. **Open PR** — Use the PR template, link the issue (`Closes #N`), describe testing/docs/security impact.
8. **Automated review** — CI checks run automatically; CodeRabbit automated reviews run when the service is eligible (currently skipped under its star threshold), so never rely on it as a required gate.
9. **Human review** — A maintainer reviews; security-sensitive changes need explicit human review. Automated approval is never sufficient.
10. **Merge** — Maintainers apply `wocs` + exactly one `level 1/2/3` before merge for WOCS-scored PRs.

### Entry points

- Rust gateway/core: `crates/gateway/`, `crates/core/`
- Credential broker / storage / MCP: `crates/broker/`, `crates/store/`, `crates/mcp-pool/`
- CLI/TUI: `crates/cli/`
- Dashboard: `dashboard/`
- SDKs: `sdk/python/`, `sdk/ts/`
- Testing: `bench/`, `fuzz/`, `e2e/`
- Docs: `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `docs/`

### Getting help

- Comment on the relevant issue or PR (keep discussion public).
- Code Social Discord: https://discord.gg/MSTNyRSPYW
- Security: report privately via GitHub Security Advisories (see `SECURITY.md`). Never post exploit details publicly.

### Stars

Stars help others discover ScopeGate, but starring is never required to open an issue, fork, or submit a PR. Contributions are judged by the work, tests, review, and maintainership — not star status.

## License

MIT — see [`LICENSE`](LICENSE).
