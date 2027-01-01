//! Runs the real `scopegatectl` binary against a stub gateway and checks that a
//! failed reply never ends in exit code 0, even when it carries a body.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output};

const EVENT: &str = r#"{"seq":7,"ts":"1798563701","tool":"demo.echo","decision":"allow"}"#;

const HEALTHY: &str = r#"{"status":"Ok","body":{"status":"ok"},"fail_closed":false}"#;

/// Serve one canned reply to every request, except that `/healthz` is always
/// healthy, and return the base URL.
/// The thread ends with the test process.
fn stub_gateway(http_status: u16, body: String) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind stub gateway");
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
            let mut request_line = String::new();
            let _ = reader.read_line(&mut request_line);
            let (http_status, body) = if request_line.contains("/healthz") {
                (200, HEALTHY)
            } else {
                (http_status, body.as_str())
            };
            let mut content_length = 0;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    content_length = value.trim().parse().unwrap_or(0);
                }
            }
            let _ = reader.read_exact(&mut vec![0; content_length]);
            let _ = write!(
                stream,
                "HTTP/1.1 {http_status} Stub\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    url
}

fn ctl(url: &str, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_scopegatectl"));
    // The stub is on loopback, so a proxy from the environment must not be used.
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
        command
            .env_remove(name)
            .env_remove(name.to_ascii_lowercase());
    }
    command
        .args(["--url", url])
        .args(args)
        .output()
        .expect("run scopegatectl")
}

fn run(http_status: u16, body: &str, args: &[&str]) -> (Option<i32>, String, String) {
    let out = ctl(&stub_gateway(http_status, body.to_string()), args);
    (
        out.status.code(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

#[test]
fn audit_list_exits_1_on_fail_closed_503_and_still_prints_events() {
    let body = format!(
        r#"{{"status":"ServiceUnavailable","body":{{"events":[{EVENT}],"chain_verified":false,"verification":{{"ok":false,"checked_events":7,"first_bad_seq":7,"message":"hash mismatch"}}}},"fail_closed":true,"error":"audit chain verification failed (fail-closed)"}}"#
    );
    let (code, stdout, stderr) = run(503, &body, &["audit", "list"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(stdout.contains("chain_verified=false events=1"), "{stdout}");
    assert!(
        stdout.contains("7\t1798563701\tdemo.echo\tallow"),
        "{stdout}"
    );
    assert!(
        stderr.contains("audit chain verification failed (fail-closed): hash mismatch"),
        "{stderr}"
    );
}

#[test]
fn audit_list_exits_1_on_unverified_chain_in_a_200_reply() {
    // A gateway running with `fail_closed = false` answers 200 for a broken chain.
    let body = format!(
        r#"{{"status":"Ok","body":{{"events":[{EVENT}],"chain_verified":false}},"fail_closed":false}}"#
    );
    let (code, stdout, stderr) = run(200, &body, &["audit", "list"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(stdout.contains("demo.echo"), "{stdout}");
}

#[test]
fn audit_list_does_not_trust_a_verified_flag_in_a_failed_reply() {
    let body = r#"{"status":"ServiceUnavailable","body":{"events":[],"chain_verified":true},"fail_closed":true,"error":"store unavailable"}"#;
    let (code, stdout, stderr) = run(503, body, &["audit", "list"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(stdout.contains("chain_verified=false"), "{stdout}");
    assert!(stderr.contains("store unavailable"), "{stderr}");
}

#[test]
fn audit_list_exits_1_on_malformed_reply() {
    let (code, _, stderr) = run(503, "upstream connect error", &["audit", "list"]);
    assert_eq!(code, Some(1));
    assert!(stderr.contains("HTTP 503"), "{stderr}");
}

#[test]
fn audit_list_exits_0_on_verified_chain() {
    let body = format!(
        r#"{{"status":"Ok","body":{{"events":[{EVENT}],"chain_verified":true,"verification":{{"ok":true,"checked_events":1}}}},"fail_closed":false}}"#
    );
    let (code, stdout, stderr) = run(200, &body, &["audit", "list"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("chain_verified=true events=1"), "{stdout}");
    assert!(stderr.is_empty(), "{stderr}");
}

#[test]
fn audit_verify_keeps_the_report_of_a_failed_reply() {
    let body = r#"{"status":"ServiceUnavailable","body":{"ok":false,"checked_events":7,"first_bad_seq":3,"message":"hash mismatch"},"fail_closed":true,"error":"audit chain verification failed (fail-closed)"}"#;
    let (code, stdout, stderr) = run(503, body, &["audit", "verify"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(stdout.contains("first_bad_seq=Some(3)"), "{stdout}");
    assert!(stdout.contains("message: hash mismatch"), "{stdout}");
}

#[test]
fn commands_without_diagnostics_reject_a_failed_reply_with_a_body() {
    let failed = r#"{"status":"Forbidden","body":{"id":"x","status":"approved"},"fail_closed":true,"error":"denied by gateway"}"#;
    for args in [
        &["tasks"][..],
        &["policies"][..],
        &["approvals", "list"][..],
        &["approvals", "resolve", "x", "approve"][..],
        &["token", "revoke", "--token-id", "x"][..],
    ] {
        let (code, stdout, stderr) = run(403, failed, args);
        assert_eq!(code, Some(1), "{args:?}: {stdout}{stderr}");
        assert!(stdout.is_empty(), "{args:?}: {stdout}");
        assert!(stderr.contains("denied by gateway"), "{args:?}: {stderr}");
    }
}

#[test]
fn status_keeps_the_readiness_reason_of_a_failed_reply() {
    let body = r#"{"status":"ServiceUnavailable","body":{"ready":false,"reason":"store_unavailable"},"fail_closed":true,"error":"store_unavailable"}"#;
    // The second reply claims to be ready inside a failed envelope.
    for body in [
        body.to_string(),
        body.replace("\"ready\":false", "\"ready\":true"),
    ] {
        let (code, stdout, stderr) = run(503, &body, &["status"]);
        assert_eq!(code, Some(1), "{stdout}{stderr}");
        assert!(
            stdout.contains("ready    : no (store_unavailable)"),
            "{stdout}"
        );
        assert!(stderr.contains("gateway is not ready"), "{stderr}");
    }
}
