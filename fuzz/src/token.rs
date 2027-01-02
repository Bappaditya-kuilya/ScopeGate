#![cfg_attr(fuzzing, no_main)]

//! Fuzz target: Biscuit capability token verification.
//! Feeds arbitrary bytes through Biscuit::from_base64 + engine.verify; must
//! never panic (fail-closed on malformed/tampered tokens).
//!
//! Run: cargo run --release -p scopegate-fuzz --bin fuzz_token

//! Fuzz target: Biscuit capability token verification.
//! Feeds arbitrary bytes through Biscuit::from_base64 + engine.verify; must
//! never panic (fail-closed on malformed/tampered tokens).
//!
//! Run: cargo run --release -p scopegate-fuzz --bin fuzz_token

use scopegate_core::token::{biscuit_adapter::BiscuitTokenEngine, VerificationContext};
#[cfg(not(fuzzing))]
use std::panic;

fn fuzz(data: &[u8]) {
    let key = biscuit_auth::PrivateKey::new();
    let engine = BiscuitTokenEngine::verifier(key.public());
    let ctx = VerificationContext::new(0, &[]);

    // Invalid base64 / malformed token must error, never panic.
    let _ = engine.verify(std::str::from_utf8(data).unwrap_or(""), &ctx);
}

#[cfg(fuzzing)]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    fuzz(data);
});

#[cfg(not(fuzzing))]
fn main() {
    let corpus: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"not-a-biscuit".to_vec(),
        b"a".to_vec(),
        b"{}".to_vec(),
        b"AAAA".to_vec(),
        b"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PT0-Py8+"
            .to_vec(),
        b"not.base64!!.token".to_vec(),
        b"".repeat(10000).as_slice().to_vec(),
        b"\x00\x01\x02\xff\xfe".to_vec(),
    ];

    let mut panicked = false;
    for input in &corpus {
        let result = panic::catch_unwind(panic::AssertUnwindSafe(|| fuzz(input)));
        if result.is_err() {
            panicked = true;
            eprintln!("fuzz_token: PANIC on input {:?}", input);
        }
    }

    // Randomized smoke with xorshift PRNG.
    let mut rng_data: Vec<u8> = vec![0; 512];
    for i in 0..2000 {
        let mut state: u64 = 0xdeadbeef ^ ((i as u64) * 0x9e3779b97f4a7c15);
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
            eprintln!("fuzz_token: PANIC on randomized input {i}");
        }
    }

    if panicked {
        eprintln!("fuzz_token: FAILURES DETECTED");
        std::process::exit(1);
    }
    println!(
        "fuzz_token: OK ({} corpus + 2000 randomized inputs, no panics)",
        corpus.len()
    );
}
