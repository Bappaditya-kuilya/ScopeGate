#![cfg_attr(fuzzing, no_main)]

//! Fuzz target: Cedar policy compilation.
//! Feeds arbitrary text through CedarPolicyEngine::compile; must never panic
//! (invalid policy text returns Err, fail-closed).
//!
//! Run: cargo run --release -p scopegate-fuzz --bin fuzz_policy

use scopegate_core::policy::cedar_adapter::CedarPolicyEngine;
#[cfg(not(fuzzing))]
use std::panic;

fn fuzz(data: &[u8]) {
    let text = std::str::from_utf8(data).unwrap_or("");
    // Cedar compile must never panic on malformed policy text.
    let _: Result<CedarPolicyEngine, _> = CedarPolicyEngine::compile(text);
}

#[cfg(fuzzing)]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    fuzz(data);
});

#[cfg(not(fuzzing))]
fn main() {
    let corpus: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"permit(principal, action, resource);".to_vec(),
        b"forbid(principal, action, resource) when { principal == Agent::\"alice\"; };".to_vec(),
        b"not valid cedar {{{".to_vec(),
        b"permit(principal == Agent::\"a\", action == Action::\"read\", resource == Resource::\"doc\");".to_vec(),
        b";;;".to_vec(),
        b"permit(principal, action, resource) when { true; };".to_vec(),
        b"{\"not\": \"cedar\"}".to_vec(),
        b"\x00\x01\x02".to_vec(),
        format!("permit(principal, action, resource) when {};", "true; ".repeat(500)).into_bytes(),
    ];

    let mut panicked = false;
    for input in &corpus {
        let result = panic::catch_unwind(panic::AssertUnwindSafe(|| fuzz(input)));
        if result.is_err() {
            panicked = true;
            eprintln!("fuzz_policy: PANIC on input {:?}", input);
        }
    }

    // Randomized smoke with xorshift PRNG.
    let mut rng_data: Vec<u8> = vec![0; 1024];
    for i in 0..2000 {
        let mut state: u64 = 0xcafebabecafebabe ^ ((i as u64) * 0x9e3779b97f4a7c15);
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
            eprintln!("fuzz_policy: PANIC on randomized input {i}");
        }
    }

    if panicked {
        eprintln!("fuzz_policy: FAILURES DETECTED");
        std::process::exit(1);
    }
    println!(
        "fuzz_policy: OK ({} corpus + 2000 randomized inputs, no panics)",
        corpus.len()
    );
}
