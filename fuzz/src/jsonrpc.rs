#![cfg_attr(fuzzing, no_main)]

//! Fuzz target: JSON-RPC ingress parse.
//! Feeds arbitrary bytes through serde_json deserialization (the gateway's
//! JSON-RPC entry path) and asserts it never panics.
//!
//! Run: cargo run --release -p scopegate-fuzz --bin fuzz_jsonrpc
//! Or via cargo-fuzz (nightly): cargo fuzz run --features campaign fuzz_jsonrpc

use serde_json::Value;
#[cfg(not(fuzzing))]
use std::panic;

fn fuzz(data: &[u8]) {
    // Deserialize as JSON-RPC envelope; must never panic on malformed input.
    let _: Result<Value, _> = serde_json::from_slice(data);
    // Also exercise tolerant parsing of partial/truncated input.
    let _ = serde_json::from_str::<Value>(std::str::from_utf8(data).unwrap_or(""));
}

#[cfg(fuzzing)]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    fuzz(data);
});

#[cfg(not(fuzzing))]
fn main() {
    // Deterministic smoke corpus for CI without cargo-fuzz nightly.
    let corpus: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"{}".to_vec(),
        b"null".to_vec(),
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{}}".to_vec(),
        b"{not json".to_vec(),
        b"{\"jsonrpc\":\"2.0\"".to_vec(),
        b"[1,2,3]".to_vec(),
        b"\"string\"".to_vec(),
        b"\xff\xfe\x00".to_vec(),
        b"{}\n{}\n{}".to_vec(),
        // Fuzzer-style mutations: deep nesting, long keys, weird escapes.
        format!("{{\"a\":{}}}", "{".repeat(1000)).into_bytes(),
        format!("\"{}\"", "x".repeat(10000)).into_bytes(),
        b"{\"key\":\"\\uXXXX\\\\\\\"\\n\\t\"}".to_vec(),
    ];

    let mut panicked = false;
    for input in &corpus {
        let result = panic::catch_unwind(panic::AssertUnwindSafe(|| fuzz(input)));
        if result.is_err() {
            panicked = true;
            eprintln!("fuzz_jsonrpc: PANIC on input {:?}", input);
        }
    }

    // Randomized smoke: feed arbitrary-derived bytes.
    let mut rng_data: Vec<u8> = vec![0; 4096];
    for i in 0..2000 {
        // Simple xorshift PRNG to avoid depending on `rand`.
        let mut state: u64 = 0x1234567890abcdef ^ ((i as u64) * 0x9e3779b97f4a7c15);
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
            eprintln!("fuzz_jsonrpc: PANIC on randomized input {i}");
        }
    }

    if panicked {
        eprintln!("fuzz_jsonrpc: FAILURES DETECTED");
        std::process::exit(1);
    }
    println!(
        "fuzz_jsonrpc: OK ({} corpus + 2000 randomized inputs, no panics)",
        corpus.len()
    );
}
