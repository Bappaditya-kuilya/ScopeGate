# ScopeGate Release Checklist (v0.2.0 preview history; v0.5.0-beta.1 candidate gate)

> Preview checks, **not** production sign-off. Run the commands fresh on the candidate commit and attach evidence; do not rely on historical snapshots or artifact paths from another machine.

## Context

- `v0.2.0` is the latest tagged preview; no hardened release artifacts are published yet. Its historical tag workflow had a placeholder signing path, which has since been replaced in the beta-path release workflow (the non-publishing `workflow_dispatch` validation passed on protected `main`; tag run pending). Not production-ready.
- The next candidate is `v0.5.0-beta.1`. Do **not** tag or describe it as released until every unchecked item below is satisfied on protected `main` and release hardening is validated.

## Required gates for the beta candidate

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all --all-features
cargo audit
cargo deny check

python3 -m pip install -r bench/requirements.txt
python3 -m pytest bench -q                 # unconfigured baseline: 38 passed, 9 xfailed
BENCH_OUT_DIR=bench/artifacts bash bench/ci_artifacts.sh matrix
bash scripts/fuzz_smoke.sh
bash scripts/run_load_test.sh
```

- [ ] Rust checks green (record commit SHA, toolchain, and output summary; only known allowed advisory is `RUSTSEC-2026-0543`)
- [ ] Attack bench managed matrix rc 0 with fresh artifacts: baseline/enforce 47 passed/0 xfailed, dryrun 45 passed/2 xfailed (dry-run audit-only denials)
- [ ] Fuzz smoke passes all 3 targets (`fuzz_jsonrpc`, `fuzz_token`, `fuzz_policy`)
- [ ] Load smoke baseline recorded with its caveats (`target_met: false`, loopback 30 s/25 concurrency is not production capacity or G3 proof)
- [ ] Dashboard build green (`cd dashboard && npm ci && npm run build`)
- [ ] Clean-clone stranger test following `README.md` / `docs/QUICKSTART.md` completes from a fresh clone; record commit, build/runtime elapsed time, commands, and observed allow/deny/audit outcomes (cold release build can take several minutes; Phase 5 measured ~8.5 min build)
- [ ] `CHANGELOG.md`, `docs/RELEASE.md`, `README.md`, `SECURITY.md`, `VERSION`, workspace/Cargo versions, and Docker tags match the candidate version and say beta/preview honestly (never production)
- [ ] Security disclosure path verified: GitHub private vulnerability reporting enabled and linked in `SECURITY.md`; any advisory handled privately before public disclosure
- [ ] Protected `main` requires PR + linear history + conversation resolution + `rust`/`bench`/`dashboard`/`sdk`/`compat` checks

## Release hardening required before the beta tag (Phase 6/7)

- [ ] Non-publishing `workflow_dispatch` release validation passed on protected `main` (all four native binary targets, SBOMs, bundle verification, keyless checksum signature + verification, provenance attestation + verification, both container images built for amd64/arm64)
- [ ] Tag workflow builds multi-arch GHCR images and signed release artifacts with provenance/attestations; no fallback/placeholder signing path
- [ ] SBOM generation, checksum/signature verification, and combined `release-manifest.json` verified from the tag workflow
- [ ] Compatibility matrix (Linux/macOS x86_64+aarch64) and install instructions verified for published targets
- [ ] Release notes link evidence, advisory status, and remaining limits (`not production-ready` / no security sign-off)

## Tagging (only after all items above are checked)

1. Verify version consistency across `VERSION`, workspace `Cargo.toml`, `crates/cli/Cargo.toml`, docs, and Docker tags for `0.5.0-beta.1`.
2. Run the stranger test again from a fresh clone of the exact release commit.
3. Verify `v0.2.0` historical tag remains untouched; do not tag a feature branch.
4. Create and push the annotated tag on protected `main`:
   `git tag -a v0.5.0-beta.1 -m "ScopeGate v0.5.0-beta.1 — beta preview (not production-ready)"`
   `git push origin v0.5.0-beta.1`
5. Verify the tag workflow publishes the expected prerelease artifacts, checksums, manifest, SBOM, provenance, and signed multi-arch images; keep the release marked prerelease.

## Known limits (do not claim beyond evidence)

- No security sign-off, external audit, hosted demo, SSO/OAuth, HA/multi-tenancy, or production support.
- Native TLS is not built into the gateway binary; terminate at a reverse proxy (ADR-014).
- Postgres/S2 is optional/experimental with env-gated live tests; not production-validated.
- `[[rule]]` resource globs compile as exact literal matches under Cedar 4.15; store policy can veto but cannot grant.
- Secret scrubbing is heuristic (resolved canaries/marker patterns), not a DLP guarantee; audit append-before-return is proven on covered request paths, not every lifecycle path.
- Fuzz evidence is a smoke run; the load baseline is loopback smoke evidence only.

See `docs/RELEASE.md`, `SECURITY.md`, `docs/QUICKSTART.md`, `bench/LOAD_TEST.md`, and `scripts/release_checklist.sh`.
