# ScopeGate Parser Fuzz Smoke Targets

Standalone release binaries for smoke-testing ScopeGate's ingress and parser boundaries without requiring `cargo-fuzz` or a nightly Rust toolchain.

> **Scope note:** `scripts/fuzz_smoke.sh` is a short deterministic + PRNG smoke check for CI and local regression screening. It is **not** a long-running coverage-guided fuzz campaign and does not constitute security sign-off.

## Running the fuzz smoke suite

From the repository root:

```bash
bash scripts/fuzz_smoke.sh
# or via Makefile:
make fuzz
```

Individual targets can also be run directly from `fuzz/`:

```bash
cargo run --release --locked --manifest-path fuzz/Cargo.toml --bin fuzz_jsonrpc
cargo run --release --locked --manifest-path fuzz/Cargo.toml --bin fuzz_token
cargo run --release --locked --manifest-path fuzz/Cargo.toml --bin fuzz_policy
cargo run --release --locked --manifest-path fuzz/Cargo.toml --bin fuzz_yaml
```

In CI, the `fence` job in `.github/workflows/scaffold-checks.yml` runs `bash scripts/fuzz_smoke.sh`.

## Fuzz targets

Each target runs a deterministic smoke `corpus` followed by `2000` pseudo-random inputs generated with a fixed-seed xorshift PRNG. Every invocation is wrapped in `std::panic::catch_unwind` to verify fail-closed behavior with zero panics.

| Binary | Source | Exercised parser / boundary | Deterministic corpus | Randomized smoke |
|---|---|---|---|---|
| `fuzz_jsonrpc` | `fuzz/src/jsonrpc.rs` | `serde_json::from_slice::<Value>` and `serde_json::from_str::<Value>` (JSON-RPC ingress) | 13 inputs (empty, `{}`, `null`, `tools/call` envelope, truncated/malformed JSON, invalid UTF-8, NDJSON, 1000-deep braces, 10,000-char string, weird escapes) | 2,000 × 4,096-byte inputs |
| `fuzz_token` | `fuzz/src/token.rs` | `BiscuitTokenEngine::verifier(...).verify(...)` with `VerificationContext::new(0, &[])` | 9 inputs (empty, invalid strings, valid/malformed base64, dot-separated token, raw binary bytes) | 2,000 × 512-byte inputs |
| `fuzz_policy` | `fuzz/src/policy.rs` | `CedarPolicyEngine::compile(...)` | 10 inputs (empty, valid `permit`/`forbid` rules, invalid syntax, `;;;`, JSON object, raw binary bytes, 500-clause `when` expression) | 2,000 × 1,024-byte inputs |
| `fuzz_yaml` | `fuzz/src/yaml.rs` | `compile_yaml_scopes_to_cedar(...)` and `CedarPolicyEngine::compile(...)` | 23 inputs (bundled `allow-readonly.yaml`, empty/comments, bad indentation, tabs, duplicate keys, unsupported YAML features, flow sequence/string edge cases, schema/fail-closed errors, raw binary bytes, 500-item sequence) | 2,000 × 1,024-byte inputs |

## Pass criteria and regression expectations

A run of `bash scripts/fuzz_smoke.sh` passes when:

1. `cargo build --release --locked --manifest-path fuzz/Cargo.toml` succeeds.
2. All four binaries (`fuzz_jsonrpc`, `fuzz_token`, `fuzz_policy`, `fuzz_yaml`) exist and are executable in `fuzz/target/release/`.
3. Each binary completes all deterministic corpus inputs and all 2,000 randomized inputs without triggering a panic, printing `OK (<N> corpus + 2000 randomized inputs, no panics)` and exiting with status `0`.
4. `scripts/fuzz_smoke.sh` exits `0` with `[fuzz_smoke] all fuzz targets passed`.

Any panic in a corpus or randomized input causes the binary to print `FAILURES DETECTED` and exit `1`, which causes `scripts/fuzz_smoke.sh` to fail with `[fuzz_smoke] FAILURES DETECTED`.

**Expectation for parser changes:** Contributors modifying JSON-RPC ingress parsing, Biscuit token verification, Cedar policy compilation, or YAML-scopes parsing must ensure `bash scripts/fuzz_smoke.sh` passes and that malformed or untrusted inputs fail closed (`Err`) rather than panicking.

## Extending coverage

### Adding corpus inputs to an existing target

1. Open the relevant target in `fuzz/src/` (`jsonrpc.rs`, `token.rs`, `policy.rs`, or `yaml.rs`).
2. Append new regression or edge-case byte vectors to `corpus: Vec<Vec<u8>>` (for example, malformed inputs discovered during bug fixes or new syntax edge cases).
3. Run `bash scripts/fuzz_smoke.sh` and confirm the updated corpus count and `no panics` output.

### Adding a new fuzz target

1. Create `fuzz/src/<target>.rs` with:
   - a `fuzz(data: &[u8])` function exercising the parser/boundary,
   - a `main()` function that runs a deterministic `corpus` and a fixed-seed xorshift PRNG loop inside `std::panic::catch_unwind`, exiting `1` on any panic.
2. Add a `[[bin]]` entry in `fuzz/Cargo.toml`:
   ```toml
   [[bin]]
   name = "fuzz_<target>"
   path = "src/<target>.rs"
   ```
   If you add dependencies to `fuzz/Cargo.toml`, update `fuzz/Cargo.lock` as well because `scripts/fuzz_smoke.sh` builds with `--locked`.
3. Register `run_bin fuzz_<target>` in `scripts/fuzz_smoke.sh`.
4. Run `bash scripts/fuzz_smoke.sh` to verify the new target builds and passes.
