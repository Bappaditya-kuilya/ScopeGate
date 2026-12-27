# Contributing to ScopeGate

ScopeGate is a pre-beta preview. Keep contributions factual, scoped, tested, and fail-closed in intent.

## Before you start

- Read [`README.md`](README.md), [`SECURITY.md`](SECURITY.md), and [`docs/QUICKSTART.md`](docs/QUICKSTART.md).
- Discuss significant or security-sensitive changes first (token/policy/audit/taint semantics, approvals, store behavior, MCP dispatch, release workflows).
- Report vulnerabilities privately through GitHub Security Advisories as described in [`SECURITY.md`](SECURITY.md). Never put exploit details or proof-of-concept code in a public issue or PR. Fix vulnerabilities through a private advisory fork first.

## Scope and honesty

- Do not claim runtime or security guarantees, release status, or verification results that are not implemented and evidenced by tests/artifacts.
- Never weaken, skip, or ignore a test to get green. Do not label anything production-ready before all beta/release gates pass.
- Current state: gateway has Cedar as the single MCP decision source with a starter pack and filtered `tools/list`; split agent/admin listeners with fail-closed admin bearer auth; optional keyed HMAC audit signatures plus fail-closed append-before-return on covered MCP/mutating API paths; four-eyes approvals bound to `args_hash`; transport-edge credential injection/canary scrubbing; request timeout/body/concurrency guards.
- Known incomplete areas: security sign-off, native TLS (use a reverse proxy), final release-workflow validation/tag and published signed artifacts, Postgres/HA/S2 validation, long fuzz campaigns, and production load proof. Release workflow hardening (multi-target binaries, SBOMs, keyless signing/attestations, multi-arch images, compatibility CI) is in the beta path but remains unvalidated until the `workflow_dispatch`/tag runs pass. `scopegate.toml.example` has permissive demo rules, not a secure default.
- Coordinate cross-lane edits; avoid changing files outside the scope you own.

## Contributor lanes

Pick one primary lane per PR (split unrelated work into separate PRs):

| Lane | Scope | First checks |
|---|---|---|
| Gateway runtime | `crates/gateway`, `crates/core`, `crates/broker`, `crates/store`, `crates/mcp-pool`, `crates/mcp-front` | Rust gate + relevant integration tests |
| Clients & UI | `crates/cli`, `sdk/python`, `sdk/ts`, `dashboard/` | Rust gate for CLI; `npm ci && npm run build` for dashboard; SDK behavior against a local gateway |
| Bench, fuzz & CI | `bench/`, `fuzz/`, `scripts/`, `.github/workflows/` | Attack bench, managed matrix, fuzz smoke, load smoke as applicable |
| Docs & security policy | `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `docs/`, `docker/` comments | `cargo test -p scopegate-ctl --test docs_hygiene --test security_policy --test release_metadata` plus a claims check against tests |

Cross-lane changes are fine when necessary (for example a config change that requires a docs update), but call out every affected lane in the PR. CODEOWNERS lists the default reviewer.

## Local gates (capture evidence)

### Rust (pre-beta gate)

```bash
./scripts/check_rust_toolchain.sh
# CI-parity (if appropriate): CHECK_RUST_RUN=1 ./scripts/check_rust_toolchain.sh

cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all --all-features
cargo audit
cargo deny check
```

Record the commit SHA, toolchain, and output summary. `cargo audit` currently reports the known allowed chrono advisory `RUSTSEC-2026-0543`; do not hide new advisories.

### Attack bench, matrix, fuzz, load

```bash
python3 -m pip install -r bench/requirements.txt
python3 -m unittest discover -s scripts/tests -v   # release bundle assembler/verifier tests
python3 -m pytest bench -q                 # unconfigured baseline: 38 passed, 9 xfailed
./bench/ci_artifacts.sh matrix            # managed live-gateway matrix, fresh ports/data
bash scripts/fuzz_smoke.sh                # builds and runs 3 parser fuzz smoke targets
bash scripts/run_load_test.sh             # 30 s loopback load smoke baseline; target_met=false
```

Expected latest clean managed matrix (2026-12-23): baseline `47 passed, 0 xfailed`; dryrun `45 passed, 2 xfailed` (dryrun audit-only policy denials cannot be hard-denied, explicitly xfailed); enforce `47 passed, 0 xfailed`. These are local loopback evidence, not independent security review or production capacity proof. See [`bench/README.md`](bench/README.md), [`bench/METHODOLOGY.md`](bench/METHODOLOGY.md), and [`bench/LOAD_TEST.md`](bench/LOAD_TEST.md). When testing admin bearer behavior, configure `SCOPEGATE_ADMIN_TOKEN`; managed bench scripts set it for live admin probes.

### Dashboard

```bash
cd dashboard
npm ci
npm run build
```

### E2E / demo evidence

```bash
./e2e/demo_flow.sh
# or: ./e2e/capture_live_evidence.sh
```

These are best-effort local evidence harnesses; artifacts/logs are not proof of complete security guarantees or release sign-off.

## Pull requests

1. Keep changes focused and consistent with existing patterns; add a failing test or red proof first for behavioral changes.
2. Run the relevant checks and include commands + outcomes (or environment limits).
3. Describe behavior/docs impact and remaining gaps/risks.
4. Keep docs accurate; remove anything that is no longer true. Do not add claims that tests do not prove.
5. Use conventional commit messages. Do not add AI/tool co-author trailers.
6. Never mention outside inspiration sources in files, commits, or PR descriptions.

## Security

See [`SECURITY.md`](SECURITY.md). Report privately; do not disclose exploit details in public issues or PRs.

## Good first issues

New contributors can start here:

- [Good first issues (WOCS Level 1)](https://github.com/Bappaditya-kuilya/ScopeGate/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22+label%3Awocs+label%3A%22level+1%22) - Beginner-friendly, small changes

Starter areas:
- **Docs / Quickstart:** Fix setup docs, add troubleshooting section
- **CLI:** Add small worked examples for token commands
- **Store:** Document migrations steps
