# ScopeGate Parser Fuzz Targets

Standalone release binaries for smoke-testing ScopeGate's ingress and parser boundaries without requiring `cargo-fuzz` or a nightly Rust toolchain, with optional coverage-guided campaign support.

> **Scope note:** `scripts/fuzz_smoke.sh` is a short deterministic + PRNG smoke check for CI and local regression screening. It is not a campaign by itself. The optional cargo-fuzz campaign described below provides bounded coverage-guided runs; neither mode constitutes security sign-off.

## Running the fuzz smoke suite

From the repository root:

```bash
bash scripts/fuzz_smoke.sh
# or via Makefile:
make fuzz
```

Individual targets can also be run directly from `fuzz/`:

```bash
cargo run --release --locked --manifest-path fuzz/Cargo.toml --bin fuzz_resp
cargo run --release --locked --manifest-path fuzz/Cargo.toml --bin fuzz_jsonrpc
cargo run --release --locked --manifest-path fuzz/Cargo.toml --bin fuzz_token
cargo run --release --locked --manifest-path fuzz/Cargo.toml --bin fuzz_policy
cargo run --release --locked --manifest-path fuzz/Cargo.toml --bin fuzz_yaml
cargo run --release --locked --manifest-path fuzz/Cargo.toml --bin fuzz_config
```

In CI, the `fence` job in `.github/workflows/scaffold-checks.yml` runs `bash scripts/fuzz_smoke.sh`.

## Running the coverage-guided campaign

The six targets also support `cargo-fuzz` through the optional `campaign` feature. This mode requires nightly Rust and a C++ compiler; the stable smoke build does not enable `libfuzzer-sys`.

The **Fuzz campaign** workflow (`.github/workflows/fuzz-campaign.yml`) runs nightly at 04:23 UTC. It builds with nightly Rust, installs `cargo-fuzz` 0.13.2, and runs each of the six targets for six minutes (36 minutes total), with a 60-minute job limit. Corpus directories are cached per ref and seeded from `fuzz/seed_corpus/` plus the bundled YAML and TOML examples. Corpus and crash artifacts are uploaded after every run. A nonzero fuzzer exit or a crash artifact fails the job.

To run the same bounded campaign locally, select nightly and install the pinned runner:

```bash
rustup override set nightly
cargo install cargo-fuzz --version 0.13.2 --locked
bash scripts/fuzz_campaign.sh
# Optional: shorten a local run or select one target.
FUZZ_DURATION_SECONDS=60 bash scripts/fuzz_campaign.sh fuzz_jsonrpc
# Restore the repository's stable default when finished.
rustup override unset
```

The runner accepts target names as arguments. `FUZZ_DURATION_SECONDS` defaults to `360` and is capped at `3600`; `FUZZ_MAX_LEN` defaults to `4096`. Generated `fuzz/corpus/`, `fuzz/artifacts/`, and `fuzz/injected/` directories are ignored by Git.

### Manual dispatch and crash-seed replay

Use **Actions → Fuzz campaign → Run workflow** to dispatch manually. Choose `all` for a normal campaign or one target for a focused run. `duration_minutes` accepts 1–6 so the six-target campaign remains within the job bound.

For the negative acceptance test, select exactly one target and provide a non-empty known crashing input as base64 in `crash_seed_base64`. The workflow replays only that input, intentionally exits nonzero, and uploads the supplied input as `injected-seed` together with any libFuzzer crash artifact. A seed that does not crash also fails with a clear error and preserves the input for diagnosis. Do not commit or publicly post sensitive crash inputs; triage potential vulnerabilities privately as described in [`SECURITY.md`](../SECURITY.md).

## Fuzz targets

Each target runs a deterministic smoke `corpus` followed by `2000` pseudo-random inputs generated with a fixed-seed xorshift PRNG. Every invocation is wrapped in `std::panic::catch_unwind` to verify fail-closed behavior with zero panics.

| Binary | Source | Exercised parser / boundary | Deterministic corpus | Randomized smoke |
|---|---|---|---|---|
| `fuzz_jsonrpc` | `fuzz/src/jsonrpc.rs` | `serde_json::from_slice::<Value>` and `serde_json::from_str::<Value>` (JSON-RPC ingress) | 13 inputs (empty, `{}`, `null`, `tools/call` envelope, truncated/malformed JSON, invalid UTF-8, NDJSON, 1000-deep braces, 10,000-char string, weird escapes) | 2,000 × 4,096-byte inputs |
| `fuzz_token` | `fuzz/src/token.rs` | `BiscuitTokenEngine::verifier(...).verify(...)` with `VerificationContext::new(0, &[])` | 9 inputs (empty, invalid strings, valid/malformed base64, dot-separated token, raw binary bytes) | 2,000 × 512-byte inputs |
| `fuzz_policy` | `fuzz/src/policy.rs` | `CedarPolicyEngine::compile(...)` | 10 inputs (empty, valid `permit`/`forbid` rules, invalid syntax, `;;;`, JSON object, raw binary bytes, 500-clause `when` expression) | 2,000 × 1,024-byte inputs |
| `fuzz_yaml` | `fuzz/src/yaml.rs` | `compile_yaml_scopes_to_cedar(...)` and `CedarPolicyEngine::compile(...)` | 23 inputs (bundled `allow-readonly.yaml`, empty/comments, bad indentation, tabs, duplicate keys, unsupported YAML features, flow sequence/string edge cases, schema/fail-closed errors, raw binary bytes, 500-item sequence) | 2,000 × 1,024-byte inputs |
| `fuzz_config` | `fuzz/src/config.rs` | `gateway::config::parse_gateway_config_strict(...)` (TOML deserialization plus validation) | 36 inputs: 35 with an expected accept/reject outcome and one checked only for panics (bundled `scopegate.toml.example`, duplicate keys and tables, unknown fields, missing fields, wrong types, extreme numbers, both Cedar sources, audit key and admin credential errors, malformed syntax, invalid UTF-8, 10,000-deep nesting, 1,000 rules) | 1,000 × 1,024-byte inputs and 1,000 mutated corpus inputs |
| `fuzz_resp` | `fuzz/src/resp.rs` | `gateway::state::event_bus::RespParser` (production Redis RESP parser) | 14 inputs (valid message frame, subscribe confirmation, split-feed inputs, oversized bulk declarations, invalid negative lengths, missing CRLF, malformed terminators, oversized buffer, empty input) | 2,000 × 1,024-byte inputs |

### `fuzz_config` notes

- **Dependency:** the target links the `gateway` crate so that it runs the production parser instead of a copy. This makes a cold fuzz build larger than with `core` alone.
- **Side effects:** the strict parser only reads its argument. The target opens no files or sockets and reads no environment variables.
- **Invalid UTF-8:** the gateway loads its config with `fs::read_to_string`, which rejects invalid UTF-8 before parsing. The target treats such input as rejected and also feeds a lossy copy to the parser.
- **Both Cedar sources:** `load_gateway_config_from_path` rejects `cedar_policy` together with `cedar_policy_path` after applying environment overrides. `parse_gateway_config_strict` does not check the pair, so this corpus input only asserts that nothing panics. A unit test in `crates/gateway/src/config.rs` covers the rejection.
- **Longer local run:** pass a randomized input count. Inputs are derived from their index, so a run is reproducible.

  ```bash
  cargo run --release --locked --manifest-path fuzz/Cargo.toml --bin fuzz_config -- 200000
  ```

## Reproducing and reporting a failure

1. For a smoke failure, rerun the failing binary. Inputs are fixed, so the same corpus entry or `randomized input <i>` fails again. `fuzz_config` needs a count greater than `<i>`. For a campaign failure, replay the uploaded artifact with `cargo fuzz run --features campaign <target> <artifact>` under nightly Rust, or use the manual seed-replay input.
2. Add the input to the target's corpus as a regression case, and fix the parser rather than the expectation.
3. If the failure could affect a running gateway, such as a crash or an accepted malformed config, report it privately as described in [`SECURITY.md`](../SECURITY.md). Do not open a public issue with the input.

## Pass criteria and regression expectations

A run of `bash scripts/fuzz_smoke.sh` passes when:

1. `cargo build --release --locked --manifest-path fuzz/Cargo.toml` succeeds.
2. All six binaries (`fuzz_jsonrpc`, `fuzz_token`, `fuzz_policy`, `fuzz_yaml`, `fuzz_config`, `fuzz_resp`) exist and are executable in `fuzz/target/release/`.
3. Each binary completes its deterministic corpus and randomized inputs without triggering a panic. `fuzz_config` also checks the accept/reject outcome of 35 of its 36 corpus inputs; the pair of Cedar sources is checked only for panics.
4. `scripts/fuzz_smoke.sh` exits `0` with `[fuzz_smoke] all fuzz targets passed`.

Any panic in a corpus or randomized input causes the binary to print `FAILURES DETECTED` and exit `1` (a stack overflow aborts the process instead). Either causes `scripts/fuzz_smoke.sh` to fail with `[fuzz_smoke] FAILURES DETECTED`.

**Expectation for parser changes:** Contributors modifying JSON-RPC ingress parsing, Biscuit token verification, Cedar policy compilation, YAML-scopes parsing, gateway config parsing, or Redis RESP parsing must ensure `bash scripts/fuzz_smoke.sh` passes and that malformed or untrusted inputs fail closed (`Err`) rather than panicking.

## Extending coverage

### Adding corpus inputs to an existing target

1. Open the relevant target in `fuzz/src/` (`jsonrpc.rs`, `token.rs`, `policy.rs`, `yaml.rs`, `config.rs`, or `resp.rs`).
2. Append new regression or edge-case byte vectors to `corpus: Vec<Vec<u8>>` (for example, malformed inputs discovered during bug fixes or new syntax edge cases). In `config.rs`, `corpus()` returns `(name, Expect, bytes)` tuples instead, so give each input a name and an expected outcome (`Accept`, `Reject`, or `NoPanic`):

   ```rust
   ("unknown broker key", Reject, b"[broker]\nnope = 1\n".to_vec()),
   ```

3. Run `bash scripts/fuzz_smoke.sh` and confirm the updated corpus count and `no panics` output.

### Adding a new fuzz target

1. Create `fuzz/src/<target>.rs` with:
   - `#![cfg_attr(fuzzing, no_main)]` and a `#[cfg(fuzzing)] libfuzzer_sys::fuzz_target!` wrapper around a `fuzz(data: &[u8])` function exercising the parser/boundary,
   - a `#[cfg(not(fuzzing))] main()` function that runs a deterministic `corpus` and a fixed-seed xorshift PRNG loop inside `std::panic::catch_unwind`, exiting `1` on any panic. Gate smoke-only imports and helpers with `#[cfg(not(fuzzing))]`.
2. Add a `[[bin]]` entry in `fuzz/Cargo.toml`:
   ```toml
   [[bin]]
   name = "fuzz_<target>"
   path = "src/<target>.rs"
   ```
   If you add dependencies to `fuzz/Cargo.toml`, update `fuzz/Cargo.lock` as well because `scripts/fuzz_smoke.sh` builds with `--locked`.
3. Register `run_bin fuzz_<target>` in `scripts/fuzz_smoke.sh`.
4. Run `bash scripts/fuzz_smoke.sh` to verify the new target builds and passes.
