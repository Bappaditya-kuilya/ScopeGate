#![cfg_attr(fuzzing, no_main)]

use gateway::state::event_bus::RespParser;
#[cfg(not(fuzzing))]
use std::panic;

#[cfg(not(fuzzing))]
const RANDOM_CASES: usize = 2000;
#[cfg(not(fuzzing))]
const RANDOM_LEN: usize = 1024;

fn fuzz(data: &[u8]) {
    let mut parser = RespParser::default();

    // Feed the input in chunks to exercise split-feed handling.
    for chunk in data.chunks(7) {
        if parser.feed(chunk).is_err() {
            break;
        }

        match parser.next_frame() {
            Ok(Some(_)) | Ok(None) | Err(_) => {}
        }
    }
}

#[cfg(not(fuzzing))]
fn exercise(data: &[u8]) {
    let result = panic::catch_unwind(|| fuzz(data));
    assert!(result.is_ok(), "RESP parser panicked");
}

#[cfg(fuzzing)]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    fuzz(data);
});

#[cfg(not(fuzzing))]
fn main() {
    let corpus: Vec<Vec<u8>> = vec![
        b"*3\r\n$7\r\nmessage\r\n$5\r\ntopic\r\n$5\r\nhello\r\n".to_vec(),
        b"*3\r\n$9\r\nsubscribe\r\n$5\r\ntopic\r\n:1\r\n".to_vec(),
        b"$999999999999999999\r\n".to_vec(),
        b"$32769\r\n".to_vec(),
        b"$-2\r\n".to_vec(),
        b"$5".to_vec(),
        b"*3".to_vec(),
        b"+OK".to_vec(),
        b":123".to_vec(),
        b"$5\r\nabc".to_vec(),
        b"$3\r\nabcXX".to_vec(),
        b"*999999999999999999\r\n".to_vec(),
        vec![b'A'; 64 * 1024 + 1],
        b"".to_vec(),
    ];

    for input in &corpus {
        exercise(input);
    }

    // Deterministic pseudo-random input generation.
    let mut seed: u64 = 0x1234_5678_9abc_def0;

    for _ in 0..RANDOM_CASES {
        let mut input = vec![0u8; RANDOM_LEN];

        for byte in &mut input {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *byte = seed as u8;
        }

        exercise(&input);
    }

    println!(
        "fuzz_resp: OK ({} corpus cases, {} randomized cases)",
        corpus.len(),
        RANDOM_CASES
    );
}
