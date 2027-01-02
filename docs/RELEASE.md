# ScopeGate — Release Notes and Beta Path

> **Pre-beta preview:** not production-ready and no security/release sign-off. Use on localhost or a trusted network only, with TLS terminated at a reverse proxy if external access is needed. The latest published prerelease is `v0.5.0-beta.1` (signed checksums, SBOMs, provenance attestations, multi-arch container images); `v0.2.0` is a historical preview tag. Covered by local/CI gates.

## Current `main` (pre-beta; `v0.5.0-beta.1` prerelease published)

Unreleased work since `v0.2.0` is on protected `main` and is covered by the local/CI gates:

- Cedar is the single MCP policy decision source: the gateway compiles one policy set at startup from the built-in starter safe-surface pack plus optional `cedar_policy`/`cedar_policy_path` and validated `[[rule]]` entries (both Cedar sources set is rejected). Store-backed policy can veto (forbid) but cannot grant; `tools/list` is filtered to Cedar-permitted tools for the verified principal. `[[rule]]` resource globs compile as exact literal matches under Cedar 4.15.
- Token issuance/attenuation stays offline via `scopegatectl` with the private root key kept client-side; the gateway accepts the configured root public key only. Signed Biscuit verification, revocation ids, and `max_calls` enforcement remain in place.
- Optional keyed audit (`audit_algorithm = "hmac-sha256"` plus runtime `audit_key`, not stored in the database) persists per-entry `signature` columns via migration 006; `/v1/audit/verify` verifies keyed chains and fails closed on tamper/unsigned/wrong-key entries. Covered MCP and mutating admin API paths seal audit append-before-return and fail closed when append fails.
- Transport-edge credential broker injection and canary/secret-marker scrubbing for agent-visible output, with tests for marker/JSON canary redaction.
- Durable four-eyes approvals bound to `args_hash` (migration 005): resolver distinct from requester, terminal re-resolution rejected, concurrent resolution exactly-one-winner test, SQLite restart persistence tests.
- Split listeners: agent `127.0.0.1:8080` (`/healthz`, `/readyz`, `/mcp`) and admin `127.0.0.1:8081` (`/v1/*`, `/metrics` requiring bearer admin auth or fail-closed 503); non-loopback admin bind refused without a token. Request guards: 30 s timeout, 1 MiB default max body, optional concurrency limit (unlimited unless configured), poison-safe request-path locks.
- Regression/evidence tooling: attack bench managed matrix with recorded results from 2026-12-23 (baseline/enforce 47 passed/0 xfailed, dryrun 45 passed/2 xfailed audit-only dry-run denials); expected next counts with the current 48-test collection are baseline/enforce 48 passed/0 xfailed and dryrun 46 passed/2 xfailed (not yet verified by regenerated artifacts); parser fuzz smoke (`scripts/fuzz_smoke.sh`), G3-style loopback load smoke baseline (`target_met: false`; see `bench/LOAD_TEST.md`), and CI `cargo audit` + `cargo deny check` steps.
- Optional Postgres adapter includes advisory-lock audit-tail serialization and migrations 005/006, but live Postgres tests remain env-gated and S2/HA are not validated for production.
- Release engineering: native four-target build matrix (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-apple-darwin`), CycloneDX SBOMs for binaries and source, cross-platform checksum/manifest assembly with verification (`scripts/release_bundle.py`), keyless Sigstore signing of checksums, GitHub build provenance attestations, and native-arch multi-arch GHCR image builds (`linux/amd64`, `linux/arm64`) with verified provenance and SBOM attestations per image. `workflow_dispatch` validates the pipeline without publishing.

**Remaining limits:** native TLS is deliberately deferred to a reverse proxy (ADR-014). The `v0.5.0-beta.1` annotated tag is cut on protected `main` and its release run passed; published artifacts are pre-beta prerelease only. Remaining before any production consideration: Postgres/HA/S2 validation, continuous fuzz campaigns, production load proof, external security review. Not production-ready; no security sign-off; no beta release artifacts beyond this prerelease.

## Version

Workspace version in `Cargo.toml`, `crates/cli/Cargo.toml`, and `VERSION` is `0.5.0-beta.1` on protected `main`. The `v0.5.0-beta.1` tag has been cut as a prerelease; do not label `v0.2.0`, `0.5.0-beta.1` on `main`, or any build as beta-released or production until the release is verified.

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
python3 -m pytest bench -q          # unconfigured baseline: 39 passed, 9 xfailed
./bench/ci_artifacts.sh matrix
bash scripts/fuzz_smoke.sh
bash scripts/run_load_test.sh
```

Artifacts on current `main`:

- `target/release/gateway` — built by `scripts/build_release.sh` as `scopegate-gateway-<version>-<target>`
- `target/release/scopegatectl` — built as `scopegatectl-<version>-<target>`
- `scripts/build_release.sh` writes per-target `SHA256SUMS` and `release-manifest.json` without requiring GNU `sha256sum` (macOS-safe)
- `scripts/release_bundle.py assemble` / `verify` checks per-target manifests, SBOMs, and combined release bundles; run `python3 -m unittest discover -s scripts/tests -v` for its unit tests

## Release workflow and verification

The release workflow builds and verifies native artifacts on Linux and macOS x86_64/aarch64 (also smoke-built by the PR `compat` matrix), generates CycloneDX JSON SBOMs for every binary plus the source tree, assembles and verifies a combined bundle, keyless-signs `SHA256SUMS` with cosign (OIDC identity bound to `.github/workflows/release.yml` at the GitHub ref), records GitHub artifact provenance attestations with `actions/attest`, and builds multi-arch GHCR images on native runners. Tag pushes publish a GitHub prerelease plus `v<version>`/`sha-<short>` multi-arch image tags and sign the image digests; `workflow_dispatch` runs the same build, SBOM, assembly, signing, and attestation steps without publishing or creating a release.

The `v0.5.0-beta.1` prerelease has been published. After a validated tag run, verify downloaded assets from the release directory:

```bash
sha256sum -c SHA256SUMS                 # macOS: shasum -a 256 -c SHA256SUMS
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/Bappaditya-kuilya/ScopeGate/.github/workflows/release.yml@refs/tags/v0.5.0-beta.1" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS
gh attestation verify <artifact-name> --repo Bappaditya-kuilya/ScopeGate
```

Use the identity ref of the actual release tag. For a published container image digest from `container-images.json`:

```bash
cosign verify \
  --certificate-identity "https://github.com/Bappaditya-kuilya/ScopeGate/.github/workflows/release.yml@refs/tags/v0.5.0-beta.1" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/bappaditya-kuilya/scopegate-gateway@sha256:<digest>
```

Container images built on tag pushes are published to `ghcr.io/<owner>/scopegate-gateway` and `ghcr.io/<owner>/scopegate-dashboard` for `linux/amd64` and `linux/arm64`.

### Container image provenance and SBOM

Each platform image is built with two BuildKit attestations: SLSA provenance, and an SPDX SBOM of the final image. They are stored in the image index next to the image they describe, so they need no separate download. Images from `v0.5.0-beta.1` and earlier do not have them.

The release workflow fails if either attestation is missing for a platform image or the SBOM lists no packages (`scripts/verify_image_attestations.py`). It checks each per-architecture image before the `v<version>` and `sha-<short>` tags are created, and the merged image afterwards. `workflow_dispatch` runs the same check on an unpushed OCI archive, and also checks that the subject inside each attestation is the image it is stored with.

Inspect a published image:

```bash
IMAGE=ghcr.io/bappaditya-kuilya/scopegate-gateway@sha256:<digest>
docker buildx imagetools inspect "$IMAGE"                                   # lists attestation manifests
docker buildx imagetools inspect "$IMAGE" --format '{{ json .Provenance }}'
docker buildx imagetools inspect "$IMAGE" --format '{{ json .SBOM }}'
python3 scripts/verify_image_attestations.py registry "$IMAGE" --platform linux/amd64 --platform linux/arm64
```

Limits:

- For pushed images the check matches attestations to images through the annotation that BuildKit writes in the image index. It does not read the subject inside the attestation, because `docker buildx imagetools inspect` does not expose it.
- The attestations are not signed individually. The cosign signature covers the digest of the merged image index, which includes them, so run `cosign verify` on the same digest first. `gh attestation verify` covers the release bundle files, not the images.
- The image SBOM lists what the scanner finds in the final image, such as OS packages. Use the CycloneDX SBOMs in the release bundle for the Rust binaries.
- GHCR shows attestation manifests as platform `unknown/unknown`. This is expected.

## Local Docker preview

```bash
export SCOPEGATE_ADMIN_TOKEN="$(openssl rand -hex 32)"
docker compose -f docker/compose.yml up --build
```

- Agent plane: `http://127.0.0.1:8080` (`/healthz`, `/readyz`, `/mcp`)
- Admin plane: `http://127.0.0.1:8081` (`/v1/*`, `/metrics`; requires `SCOPEGATE_ADMIN_TOKEN`)
- Dashboard: `http://localhost:3000` (static preview; no baked admin token; use an auth-injecting TLS proxy for `/v1/*`)
- State: SQLite WAL volume at `/data`; config from `docker/scopegate.toml`. Beyond the built-in starter pack (`initialize`, `ping`, `tools/list` only — every `tools/call`, including `gateway.health`, requires an explicit configured permit), no upstream tool is permitted until explicit least-privilege rules are configured.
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

At that tag Cedar was still an optional adapter rather than the single decision source; the post-tag work listed above addresses that and the audit/secret/limits gaps but has not yet been beta-tagged. No release artifacts were published for `v0.2.0`; its tag workflow still contained a placeholder signing path. The release workflow has since been hardened in the post-tag beta-path work; `v0.2.0` remains a tag-only preview. Use `v0.2.0` or later `main` for local preview evaluation only; do not use `v0.1.0`.

## Tag and release

`v0.2.0` is an annotated tag on protected `main`; do not tag a feature branch. The next candidate tag, `v0.5.0-beta.1`, must only be cut on protected `main` after the non-publishing `workflow_dispatch` release validation passed on `main`, all beta gates and the clean-clone stranger test pass on the release commit, and the release notes record evidence and remaining limits. Record stranger-test evidence and advisory links in release notes; keep hosted launch announcements deferred until the beta gates are green.
