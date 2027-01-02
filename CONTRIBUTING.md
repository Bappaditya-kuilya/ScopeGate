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
- Known incomplete areas: security sign-off, native TLS (use a reverse proxy), hosted demo, live PostgreSQL validation beyond the PR/release `pg-tests` jobs (which run the ignored tests explicitly against Postgres 16; a passing release gate run is still pending), Postgres/HA/S2 validation, continuous fuzz campaigns, and production load proof. `v0.5.0-beta.1` is published as a prerelease with signed artifacts via the hardened release workflow (multi-target binaries, SBOMs, keyless signing/attestations, multi-arch images, compatibility CI) — still not production-ready or security-signed-off. `scopegate.toml.example` has permissive demo rules, not a secure default.
- Coordinate cross-lane edits; avoid changing files outside the scope you own.

## Contributor lanes

Pick one primary lane per PR (split unrelated work into separate PRs):

| Lane                   | Scope                                                                                                   | First checks                                                                                                                       |
| ---------------------- | ------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| Gateway runtime        | `crates/gateway`, `crates/core`, `crates/broker`, `crates/store`, `crates/mcp-pool`, `crates/mcp-front` | Rust gate + relevant integration tests                                                                                             |
| Clients & UI           | `crates/cli`, `sdk/python`, `sdk/ts`, `dashboard/`                                                      | Rust gate for CLI; `npm ci && npm run build` for dashboard; SDK behavior against a local gateway                                   |
| Bench, fuzz & CI       | `bench/`, `fuzz/`, `scripts/`, `.github/workflows/`                                                     | Attack bench, managed matrix, fuzz smoke, load smoke as applicable                                                                 |
| Docs & security policy | `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `docs/`, `docker/` comments                              | `cargo test -p scopegate-ctl --test docs_hygiene --test security_policy --test release_metadata` plus a claims check against tests |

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

### Live Postgres tests (PR gate)

The `pg-tests` job in [`.github/workflows/rust-ci.yml`](.github/workflows/rust-ci.yml) runs on every pull request (and push to `main`): it provisions a `postgres:16` service and runs the `#[ignore]`d live tests in `crates/store/tests/postgres_live.rs` with `--ignored`, failing if zero tests pass. The release workflow runs the same job before publishing, so store changes are gated before merge, not only at tag time.

To run the same check locally, use [`scripts/validate_postgres.sh`](scripts/validate_postgres.sh) (defaults to the `postgres:16` image, matching release/compose; override with `SCOPEGATE_PG_IMAGE`):

```bash
SCOPEGATE_PG_URL=postgres://scopegate:scopegate@127.0.0.1:54333/scopegate \
  bash scripts/validate_postgres.sh
```

If nothing answers at that host:port and Docker is available, the script starts a throwaway Postgres 16 container on `SCOPEGATE_PG_HOST_PORT` (default 54333), runs the store suite plus the live tests with the non-zero-pass guard, and stops the container afterwards. With `SCOPEGATE_PG_URL` unset it skips gracefully (exit 0).

### Attack bench, matrix, fuzz, load

```bash
python3 -m pip install -r bench/requirements.txt
python3 -m unittest discover -s scripts/tests -v   # release bundle assembler/verifier tests
python3 -m pytest bench -q                 # unconfigured baseline: 39 passed, 9 xfailed
./bench/ci_artifacts.sh matrix            # managed live-gateway matrix, fresh ports/data
bash scripts/fuzz_smoke.sh                # builds and runs 6 parser fuzz smoke targets
# Optional nightly campaign: see fuzz/README.md for scripts/fuzz_campaign.sh setup.
bash scripts/run_load_test.sh             # 30 s loopback load smoke baseline; target_met=false
```

Expected latest clean managed matrix (2026-12-23): baseline `47 passed, 0 xfailed`; dryrun `45 passed, 2 xfailed` (dryrun audit-only policy denials cannot be hard-denied, explicitly xfailed); enforce `47 passed, 0 xfailed`. These are the recorded local loopback results, not independent security review or production capacity proof.

With the current 48-test collection, the expected next managed matrix totals are baseline/enforce `48 passed, 0 xfailed` and dryrun `46 passed, 2 xfailed`. These are expected counts, not yet verified by a regenerated matrix run.

See [`bench/README.md`](bench/README.md), [`bench/METHODOLOGY.md`](bench/METHODOLOGY.md), and [`bench/LOAD_TEST.md`](bench/LOAD_TEST.md). When testing admin bearer behavior, configure `SCOPEGATE_ADMIN_TOKEN`; managed bench scripts set it for live admin probes.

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

## Developer setup

### Prerequisites

- Rust toolchain matching [`rust-toolchain.toml`](rust-toolchain.toml) (stable channel)
- Python 3 + `pytest` (attack bench)
- Node + npm (dashboard; optional)
- Docker + Docker Compose (optional; local demo)

### Rust toolchain setup

```bash
rustup component add rustfmt clippy
cargo --version
```

### Local environment setup

```bash
# Clone your fork and add the upstream
git remote add upstream https://github.com/Bappaditya-kuilya/ScopeGate.git
git fetch upstream
git checkout main
```

Copy [`scopegate.toml.example`](scopegate.toml.example) to `.scopegate/scopegate.toml` and adjust for local demo use. The example contains permissive local demo rules — do not use it as a secure default.

### Building the workspace

```bash
cargo build --release -p gateway
cargo build --release -p scopegate-ctl
```

Binaries: `target/release/gateway`, `target/release/scopegate-ctl`.

### Running tests

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all --all-features
cargo audit
cargo deny check
```

`cargo audit` currently reports the known allowed chrono advisory `RUSTSEC-2026-0543`; do not hide new advisories.

### Running the dashboard

```bash
cd dashboard
npm ci
npm run build
cd ..
```

### Working with SDKs

- Python SDK (`sdk/python/`): stdlib-only HTTP/MCP client scaffold; compile check `python3 -m py_compile sdk/python/src/scopegate_sdk/__init__.py`.
- TypeScript SDK (`sdk/ts/`): `npx -p typescript tsc -p tsconfig.json --noEmit`.
- Verify SDK behavior against a local running gateway where practical.

## Contributor workflow

`Discover → Read → Choose issue → Claim → Implement → Test → Open PR → Automated review → Human review → Merge`

### Issue claiming

**Claim flow (verified method) — star, claim, approach, then work:**

1. **Star** this repository.
2. **Claim** by commenting `/claim` (or `/assign`, `/assign me`) at the start of its own line in a comment on the issue — anywhere in the comment, but not inside a fenced code block. The bot verifies your star, then assigns you instantly if the issue is open and unassigned, adds `status:assigned`, and posts a confirmation. You may hold at most **5 open claimed issues** at once.
3. **Approach**: before starting work, post a comment on the issue describing the problem in your own words and your planned approach.
4. Open the pull request referencing the issue with `Closes #N`. Non-maintainer pull requests must pass the claim gate before merge: the bot verifies that the linked issue is assigned to the PR author and that the author has starred the repository. If either check fails, the PR gets one explanatory comment and the merge is blocked until it passes (maintainers and bots are exempt).

Use `/release` to give your claim back; maintainers can use `/unassign @user`. Claims with no activity are checked in at 7 days and released back to the pool at 10 days.

**Star requirement:** a star is required before claiming any issue, at every level. The bot checks your star status before assigning; if you have not starred, it will tell you to star and comment `/claim` again. (Starring is not required to open an issue, fork, or submit a pull request — only to claim work.)

**Manual path:** maintainers may assign manually only after verifying star status (e.g. when the bot's check fails) — otherwise use the claim flow above.

1. Find an open issue with no assignee and no open PR. Good starting points: `good first issue` and WOCS starter issues (`wocs` + `level 1/2/3`).
2. Work on one or two issues at a time. Release any issue you can no longer finish so others can pick it up.
3. Do not claim issues someone else is already working on.

### Branch naming

Create one branch per issue, never work directly on `main`:

```
<type>/<issue-number>-<short-description>
```

Examples: `fix/42-tool-list-filter`, `docs/57-readme-stale-claim`, `feat/88-sdk-typecheck`.

### Commit conventions

Use conventional commit messages (e.g. `feat(gateway): ...`, `fix(core): ...`, `docs(readme): ...`).

- Keep commits small and focused.
- Do not add AI/tool co-author trailers.
- Do not mention outside inspiration sources in files, commits, or PR descriptions.

### Pull request process

1. Fork the repository, push your branch, and open a PR against `main`.
2. Use the PR template and link the issue (`Closes #N`).
3. Include testing evidence: actual command output or CI results (do not claim tests you did not run).
4. Describe documentation impact and security considerations.
5. Add screenshots for dashboard/UI changes.
6. Disclose substantial AI assistance (see AI policy below).
7. Respond to CodeRabbit and CI feedback; resolve merge conflicts before requesting review.

### Security-sensitive change restrictions

Changes involving authentication, authorization, Biscuit tokens, Cedar policy, credentials, approvals, audit, or MCP dispatch:

- Must be discussed in the issue before implementation.
- Must be coordinated through a private GitHub security advisory per `SECURITY.md`.
- Require explicit human maintainer or mentor review before merge.
- Automated approval (CodeRabbit or any bot) is never sufficient.

### WOCS contribution requirements

- Register at https://woc.codesocial.tech before the coding period (Nov 1, 2026 – Jan 31, 2027).
- Comment to claim an issue and wait for assignment.
- Maintainers apply `wocs` plus exactly one `level 1`/`level 2`/`level 3` before merge; difficulty is not self-assigned. (Automation assist: a heuristic level bot evaluates the actual diff — paths, size, security-sensitive files — and applies `wocs` + a level with a reasoning comment on contributor PRs. A maintainer confirms or overrides before merge; once a human changes the level, the bot locks out and never re-applies.)
- Every WOCS-scored PR needs a human maintainer review; auto-merge is not used.
- Labels must be present before merging; points are recorded at merge time.

### AI contribution policy

AI-assisted contributions are permitted, with these rules:

- You are accountable for every line you submit, whether you wrote it or a tool did.
- Only submit code you can explain; maintainers and mentors may ask how your change works.
- Run and test AI-generated code before submitting; check for invented APIs, outdated dependencies, security problems, and licensing issues.
- Disclose substantial AI assistance in your PR description.
- Write issue comments and PR descriptions in your own words.
- Fabricated test results are prohibited.
- Bulk, auto-generated, or copy-pasted PRs without meaningful understanding are not acceptable and may be closed without review.
- Security-sensitive changes require human review.

This policy is consistent with the WOCS AI-assisted contribution policy. Project rules can be stricter than WOCS defaults but never override WOCS scoring, difficulty labels, review, or fair access.

### Stars

Starring ScopeGate is optional and never required to open an issue, fork, or submit a PR. Contribution quality is determined by the work, tests, review, and maintainership — not star status. Never star repositories on behalf of others.

## Good first issues

New contributors can start here:

- [Good first issues (WOCS Level 1)](https://github.com/Bappaditya-kuilya/ScopeGate/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22+label%3Awocs+label%3A%22level+1%22) - Beginner-friendly, small changes

Starter areas:

- **Docs / Quickstart:** Fix setup docs, add troubleshooting section
- **CLI:** Add small worked examples for token commands
- **Store:** Document migrations steps
