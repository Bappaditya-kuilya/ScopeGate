#![cfg_attr(fuzzing, no_main)]

//! Fuzz target: hand-written YAML-scopes parser and Cedar compiler.
//! Feeds arbitrary bytes through `compile_yaml_scopes_to_cedar` (and when
//! compilation succeeds, `CedarPolicyEngine::compile`); must never panic
//! (malformed YAML or invalid schemas must return Err, fail-closed).
//!
//! Run: cargo run --release --manifest-path fuzz/Cargo.toml --bin fuzz_yaml

use scopegate_core::policy::cedar_adapter::CedarPolicyEngine;
use scopegate_core::policy_yaml::compile_yaml_scopes_to_cedar;
#[cfg(not(fuzzing))]
use std::panic;

fn fuzz(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    // YAML-scopes compilation must never panic on malformed or adversarial input.
    if let Ok(cedar_src) = compile_yaml_scopes_to_cedar(&text) {
        let _ = CedarPolicyEngine::compile(&cedar_src);
    }
}

#[cfg(fuzzing)]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    fuzz(data);
});

#[cfg(not(fuzzing))]
fn main() {
    let corpus: Vec<Vec<u8>> = vec![
        // Bundled example policy.
        include_bytes!("../../policies/examples/allow-readonly.yaml").to_vec(),
        // Empty and whitespace/comment-only documents.
        b"".to_vec(),
        b"# comment only\n   \n".to_vec(),
        // Leading indentation and tab characters.
        b"  version: 1\n".to_vec(),
        b"version: 1\n\tname: tabbed\n".to_vec(),
        // Duplicate mapping key.
        b"version: 1\nversion: 1\n".to_vec(),
        // Unsupported YAML features (anchors, block scalars, flow maps).
        b"version: 1\nname: &anchor val\n".to_vec(),
        b"version: 1\ndescription: |\n  multiline\n".to_vec(),
        b"version: 1\nname: {a: b}\n".to_vec(),
        // Flow sequence edge cases (unterminated, nested, empty item).
        b"version: 1\ntools:\n  allow:\n    - server: \"*\"\n      tool: [\"read_*\"\n".to_vec(),
        b"version: 1\ntools:\n  allow:\n    - server: \"*\"\n      tool: [[\"a\"]]\n".to_vec(),
        b"version: 1\ntools:\n  allow:\n    - server: \"*\"\n      tool: [\"a\", ]\n".to_vec(),
        // String quoting and escape edge cases.
        b"version: 1\nname: \"unterminated\n".to_vec(),
        b"version: 1\nname: \"bad\\xescape\"\n".to_vec(),
        b"version: 1\nname: \"a\"b\"\n".to_vec(),
        // Schema and fail-closed edge cases.
        b"name: missing-version\ntools:\n  allow:\n    - \"read_*\"\n".to_vec(),
        b"version: 2\ntools:\n  allow:\n    - \"read_*\"\n".to_vec(),
        b"version: 1\nunknown_key: true\n".to_vec(),
        b"version: 1\nconditions:\n  default: allow\ntools:\n  allow:\n    - \"read_*\"\n".to_vec(),
        b"version: 1\ntools:\n  allow: []\n".to_vec(),
        b"version: 1\ntools:\n  allow:\n    - \"read_*\"; permit(principal,action,resource);\"\n"
            .to_vec(),
        // Raw binary / invalid UTF-8 bytes.
        b"\xff\xfe\x00\x01\x02".to_vec(),
        // Large repetitive sequence.
        format!(
            "version: 1\ntools:\n  allow:\n{}",
            "    - \"read_*\"\n".repeat(500)
        )
        .into_bytes(),
    ];

    let mut panicked = false;
    for input in &corpus {
        let result = panic::catch_unwind(panic::AssertUnwindSafe(|| fuzz(input)));
        if result.is_err() {
            panicked = true;
            eprintln!("fuzz_yaml: PANIC on input {:?}", input);
        }
    }

    // Randomized smoke with fixed-seed xorshift PRNG.
    let mut rng_data: Vec<u8> = vec![0; 1024];
    for i in 0..2000 {
        let mut state: u64 = 0xdeadbeefcafef00d ^ ((i as u64) * 0x9e3779b97f4a7c15);
        state = state.wrapping_add(state << 13);
        state ^= state >> 7;
        state = state.wrapping_add(state << 17);
        state ^= state >> 31;
        for byte in rng_data.iter_mut() {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *byte = (state >> 33) as u8;
        }
        let result = panic::catch_unwind(panic::AssertUnwindSafe(|| fuzz(&rng_data)));
        if result.is_err() {
            panicked = true;
            eprintln!("fuzz_yaml: PANIC on randomized input {i}");
        }
    }

    if panicked {
        eprintln!("fuzz_yaml: FAILURES DETECTED");
        std::process::exit(1);
    }
    println!(
        "fuzz_yaml: OK ({} corpus + 2000 randomized inputs, no panics)",
        corpus.len()
    );
}
