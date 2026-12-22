# ScopeGate Release Checklist (v0.2.0 preview)

> Preview release notes, **not** production sign-off. Run the commands fresh and attach evidence; do not rely on historical snapshots.

## Required checks for v0.2.0

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all --all-features
cargo audit
cargo deny check
```

- [ ] Rust checks green (record commit SHA, toolchain, and output summary)
- [ ] `scopegatectl` + gateway clean-clone stranger test completed (quickstart under 5 minutes)
- [ ] Private GitHub security advisory published for `v0.1.0` issues fixed in `v0.2.0`
- [ ] `docs/RELEASE.md` and `CHANGELOG.md` match the tagged version
- [ ] `v0.2.0` annotated tag created on protected `main` and pushed (triggers release workflow)

## Preview release steps

1. Verify `VERSION`, workspace `Cargo.toml`, `crates/cli/Cargo.toml`, and preview Compose tags are `0.2.0`.
2. Build release binaries (`cargo build --release -p gateway -p scopegate-ctl`) or use tag workflow artifacts.
3. Run `./scripts/run_sqlite_demo.sh` and follow `docs/QUICKSTART.md` from a clean clone.
4. Push tag `v0.2.0`; verify the prerelease workflow publishes binaries, `SHA256SUMS`, `release-manifest.json`, and best-effort SBOM.
5. Verify release notes link the security advisory and clearly say preview / not production-ready.

## Known limits (still deferred to beta)

- Cedar is optional and not yet the single decision source with a starter policy pack.
- Full `rmcp` upstream execution, transport-edge secret injection/scrubbing proof, keyed audit proof across every path, and durable append-before-return audit guarantees remain incomplete.
- Postgres tail serialization, fuzzing duration, real-gateway load numbers, TLS termination, signed provenance/SBOM hardening, and beta gates are not complete.
- No hosted demo, HA/multi-tenancy, OAuth refresh, security sign-off, or production support.

See `docs/RELEASE.md`, `SECURITY.md`, and `docs/QUICKSTART.md`.
