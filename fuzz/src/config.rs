#![cfg_attr(fuzzing, no_main)]

//! Fuzz target: strict gateway TOML config parser.
//! Feeds arbitrary bytes through the production `parse_gateway_config_strict`
//! (TOML deserialization plus post-parse validation); must never panic, and
//! malformed or unknown configuration must return Err (fail-closed).
//!
//! The parser only reads its argument: no filesystem, network, or environment
//! access, so a run is deterministic.
//!
//! Run: cargo run --release --manifest-path fuzz/Cargo.toml --bin fuzz_config
//! Longer local run: append `-- <randomized input count>` (default 2000).

use gateway::config::parse_gateway_config_strict;
#[cfg(not(fuzzing))]
use std::panic;

#[cfg(not(fuzzing))]
const DEFAULT_RANDOMIZED: usize = 2000;
#[cfg(not(fuzzing))]
const RANDOM_LEN: usize = 1024;

#[cfg(not(fuzzing))]
/// Outcome a corpus input must produce, so that a fail-open regression is
/// reported as well as a panic.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Expect {
    Accept,
    Reject,
    /// Only the absence of a panic is checked.
    NoPanic,
}

/// Returns whether the bytes were accepted as a gateway config.
fn fuzz(data: &[u8]) -> bool {
    match std::str::from_utf8(data) {
        Ok(text) => parse_gateway_config_strict(text).is_ok(),
        Err(_) => {
            // The gateway reads its config with `fs::read_to_string`, so invalid
            // UTF-8 is rejected before the parser. Still feed a lossy copy to the
            // parser so that random bytes exercise it, without counting it as accepted.
            let _ = parse_gateway_config_strict(&String::from_utf8_lossy(data));
            false
        }
    }
}

#[cfg(not(fuzzing))]
fn corpus() -> Vec<(&'static str, Expect, Vec<u8>)> {
    use Expect::*;
    let mut inputs: Vec<(&'static str, Expect, Vec<u8>)> = vec![
        // Valid configuration and empty documents (defaults are fail-closed).
        (
            "bundled example",
            Accept,
            include_bytes!("../../scopegate.toml.example").to_vec(),
        ),
        ("empty", Accept, b"".to_vec()),
        ("comments only", Accept, b"# comment only\n   \n".to_vec()),
        // Duplicate keys and tables.
        (
            "duplicate key",
            Reject,
            b"[gateway]\nfail_closed = true\nfail_closed = false\n".to_vec(),
        ),
        ("duplicate table", Reject, b"[gateway]\n[gateway]\n".to_vec()),
        // Unknown fields at every level of the schema.
        ("unknown section", Reject, b"[nope]\n".to_vec()),
        ("unknown gateway key", Reject, b"[gateway]\nfail_open = true\n".to_vec()),
        ("unknown broker key", Reject, b"[broker]\nnope = 1\n".to_vec()),
        (
            "unknown rule key",
            Reject,
            b"[[rule]]\nprincipal = \"a\"\naction = \"b\"\nresource = \"c\"\nnope = 1\n".to_vec(),
        ),
        // Missing required fields and wrong types.
        ("rule missing fields", Reject, b"[[rule]]\nprincipal = \"a\"\n".to_vec()),
        ("upstream missing id", Reject, b"[[mcp_upstream]]\nurl = \"http://a\"\n".to_vec()),
        ("string for bool", Reject, b"[gateway]\nfail_closed = \"yes\"\n".to_vec()),
        ("table for array", Reject, b"[rule]\nprincipal = \"a\"\n".to_vec()),
        // Extreme and boundary numbers.
        (
            "integer beyond i64",
            Reject,
            b"[gateway]\nrequest_timeout_secs = 99999999999999999999999999\n".to_vec(),
        ),
        ("negative unsigned", Reject, b"[gateway]\nmax_body_bytes = -1\n".to_vec()),
        (
            "u32 overflow",
            Reject,
            b"[gateway]\nrate_limit_per_token_call_limit = 4294967296\n".to_vec(),
        ),
        ("float for integer", Reject, b"[gateway]\nrequest_timeout_secs = 1e400\n".to_vec()),
        (
            "i64 max values",
            Accept,
            b"[gateway]\nrequest_timeout_secs = 9223372036854775807\nhealth_poll_interval_secs = 9223372036854775807\nrate_limit_per_token_budget = 9223372036854775807\n[broker]\nvault_timeout_ms = 9223372036854775807\n".to_vec(),
        ),
        ("zero concurrency", Reject, b"[gateway]\nmax_concurrent_requests = 0\n".to_vec()),
        // Both Cedar sources. `load_gateway_config_from_path` rejects the pair at
        // startup, after environment overrides; the strict parser does not check it.
        (
            "both cedar sources",
            NoPanic,
            b"[gateway]\ncedar_policy = \"permit(principal, action, resource);\"\ncedar_policy_path = \"policy.cedar\"\n".to_vec(),
        ),
        // Audit key and admin credential validation.
        (
            "keyed audit without key",
            Reject,
            b"[gateway]\naudit_algorithm = \"hmac-sha256\"\n".to_vec(),
        ),
        (
            "non-ascii audit key",
            Reject,
            "[gateway]\naudit_key = \"\u{e9}\u{1f511}\"\n".as_bytes().to_vec(),
        ),
        ("unknown audit algorithm", Reject, b"[gateway]\naudit_algorithm = \"md5\"\n".to_vec()),
        (
            "malformed admin digest",
            Reject,
            b"[[gateway.admin_credentials]]\nlabel = \"ops\"\ntoken_sha256 = \"abc\"\n".to_vec(),
        ),
        // Malformed syntax and strings.
        ("unterminated table", Reject, b"[gateway\n".to_vec()),
        ("unterminated string", Reject, b"[gateway]\nlisten_addr = \"127\n".to_vec()),
        ("bad escape", Reject, b"[gateway]\nlisten_addr = \"\\xZZ\"\n".to_vec()),
        ("surrogate escape", Reject, b"[gateway]\nlisten_addr = \"\\uD800\"\n".to_vec()),
        ("nul byte", Reject, b"[gateway]\nlisten_addr = \"a\0b\"\n".to_vec()),
        // Invalid UTF-8.
        ("raw binary", Reject, b"\xff\xfe\x00\x01\x02".to_vec()),
        (
            "invalid utf-8 in string",
            Reject,
            b"[gateway]\nlisten_addr = \"\xc3\x28\"\n".to_vec(),
        ),
    ];

    // Deep nesting: a missing recursion limit would overflow the stack, which
    // aborts the process instead of unwinding.
    let depth = 10_000;
    inputs.push((
        "deep arrays",
        Reject,
        format!("a = {}{}\n", "[".repeat(depth), "]".repeat(depth)).into_bytes(),
    ));
    inputs.push((
        "deep inline tables",
        Reject,
        format!("a = {}1{}\n", "{a = ".repeat(depth), "}".repeat(depth)).into_bytes(),
    ));
    inputs.push((
        "deep dotted key",
        Reject,
        format!("{} = 1\n", vec!["a"; depth].join(".")).into_bytes(),
    ));
    // Large but well-formed collections.
    inputs.push((
        "1000 rules",
        Accept,
        "[[rule]]\nprincipal = \"a\"\naction = \"b\"\nresource = \"c\"\n"
            .repeat(1000)
            .into_bytes(),
    ));
    inputs.push((
        "10000 revoked ids",
        Accept,
        format!(
            "[gateway]\nrevoked_token_ids = [{}]\n",
            "\"id\", ".repeat(10_000)
        )
        .into_bytes(),
    ));
    inputs
}

#[cfg(not(fuzzing))]
/// Runs one input; returns false when it panicked or missed its expectation.
fn check(name: &str, expect: Expect, input: &[u8]) -> bool {
    let shown = String::from_utf8_lossy(&input[..input.len().min(256)]);
    match panic::catch_unwind(panic::AssertUnwindSafe(|| fuzz(input))) {
        Err(_) => {
            eprintln!(
                "fuzz_config: PANIC on {name} ({} bytes): {shown:?}",
                input.len()
            );
            false
        }
        Ok(accepted) => {
            let ok = match expect {
                Expect::Accept => accepted,
                Expect::Reject => !accepted,
                Expect::NoPanic => true,
            };
            if !ok {
                eprintln!("fuzz_config: MISMATCH on {name}: expected {expect:?}: {shown:?}");
            }
            ok
        }
    }
}

#[cfg(not(fuzzing))]
fn next(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    *state >> 33
}

#[cfg(fuzzing)]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = fuzz(data);
});

#[cfg(not(fuzzing))]
fn main() {
    let randomized = match std::env::args().nth(1) {
        None => DEFAULT_RANDOMIZED,
        Some(arg) => match arg.parse() {
            Ok(n) => n,
            Err(_) => {
                eprintln!("usage: fuzz_config [randomized input count]");
                std::process::exit(2);
            }
        },
    };

    let corpus = corpus();
    let mut failed = false;
    for (name, expect, input) in &corpus {
        failed |= !check(name, *expect, input);
    }

    // Randomized smoke with fixed-seed xorshift PRNG. Even inputs are raw bytes.
    // Odd inputs are mutated corpus entries, because raw bytes rarely get past
    // TOML syntax to the schema and validation code.
    let seeds: Vec<&Vec<u8>> = corpus
        .iter()
        .map(|(_, _, input)| input)
        .filter(|input| !input.is_empty() && input.len() <= 8192)
        .collect();
    for i in 0..randomized {
        let mut state: u64 = 0xdeadbeefcafef00d ^ (i as u64).wrapping_mul(0x9e3779b97f4a7c15);
        state = state.wrapping_add(state << 13);
        state ^= state >> 7;
        state = state.wrapping_add(state << 17);
        state ^= state >> 31;

        let input: Vec<u8> = if i % 2 == 0 {
            (0..RANDOM_LEN).map(|_| next(&mut state) as u8).collect()
        } else {
            let mut input = seeds[next(&mut state) as usize % seeds.len()].clone();
            for _ in 0..1 + next(&mut state) % 4 {
                let at = next(&mut state) as usize % input.len();
                match next(&mut state) % 3 {
                    0 => input[at] = next(&mut state) as u8,
                    1 => input.insert(at, (next(&mut state) % 128) as u8),
                    _ if input.len() > 1 => {
                        input.remove(at);
                    }
                    _ => {}
                }
            }
            input
        };
        failed |= !check(&format!("randomized input {i}"), Expect::NoPanic, &input);
    }

    if failed {
        eprintln!("fuzz_config: FAILURES DETECTED");
        std::process::exit(1);
    }
    println!(
        "fuzz_config: OK ({} corpus + {randomized} randomized inputs, no panics)",
        corpus.len()
    );
}
