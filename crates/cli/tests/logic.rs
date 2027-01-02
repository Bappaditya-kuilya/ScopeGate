//! Small, network-free tests for the client's pure logic.
//! These are written before the implementation (RED).

use scopegate_ctl::client::{encode, join_url, metrics_from_text, resolve_action_to_decision};
use scopegate_ctl::model::Envelope;

#[test]
fn join_url_normalizes_slashes() {
    assert_eq!(
        join_url("http://127.0.0.1:8080/", "/v1/tasks"),
        "http://127.0.0.1:8080/v1/tasks"
    );
    assert_eq!(
        join_url("http://127.0.0.1:8080", "healthz"),
        "http://127.0.0.1:8080/healthz"
    );
}

#[test]
fn resolve_action_maps_human_words_to_api_decisions() {
    assert_eq!(resolve_action_to_decision("approve"), Some("approve"));
    assert_eq!(resolve_action_to_decision("deny"), Some("deny"));
    assert_eq!(resolve_action_to_decision("timeout"), Some("timeout"));
    assert_eq!(resolve_action_to_decision("nonsense"), None);
}

#[test]
fn encode_prevents_query_and_path_injection() {
    assert_eq!(encode("pending&limit=999"), "pending%26limit%3D999");
    assert_eq!(encode("a/b?c"), "a%2Fb%3Fc");
    assert_eq!(encode("ap-1"), "ap-1");
}

#[test]
fn metrics_keeps_raw_prometheus_text() {
    let text = "# HELP gateway_requests_total Total\ngateway_requests_total 42\n";
    let m = metrics_from_text(200, text.to_string()).expect("200 metrics");
    assert_eq!(m.body, text);
    assert_eq!(m.format, "text/plain; version=0.0.4");
}

#[test]
fn metrics_rejects_error_status() {
    let err = metrics_from_text(503, "unavailable".to_string()).expect_err("503 metrics");
    assert!(err.contains("503"), "{err}");
}

#[test]
fn metrics_rejects_redirect_status() {
    let err = metrics_from_text(302, "redirect".to_string()).expect_err("302 metrics");
    assert!(err.contains("302"), "{err}");
}

#[test]
fn envelope_ok_returns_body() {
    let json = r#"{"status":"Ok","body":{"status":"ok"},"fail_closed":false}"#;
    let env: Envelope<serde_json::Value> = serde_json::from_str(json).expect("valid envelope");
    let body = env.into_result().expect("ok envelope");
    assert_eq!(body["status"], "ok");
}

#[test]
fn envelope_fail_uses_gateway_error_message() {
    let json = r#"{"status":"ServiceUnavailable","body":null,"fail_closed":true,"error":"store unavailable (fail-closed)"}"#;
    let env: Envelope<serde_json::Value> = serde_json::from_str(json).expect("valid envelope");
    let err = env.into_result().expect_err("fail envelope");
    assert!(err.contains("store unavailable"), "{err}");
}

#[test]
fn envelope_fail_without_error_mentions_status() {
    let json = r#"{"status":"Forbidden","body":null,"fail_closed":true}"#;
    let env: Envelope<serde_json::Value> = serde_json::from_str(json).expect("valid envelope");
    let err = env.into_result().expect_err("fail envelope");
    assert!(err.contains("Forbidden"), "{err}");
}

#[test]
fn envelope_fail_closed_with_body_returns_err() {
    let json = r#"{"status":"ServiceUnavailable","body":{"events":[{"seq":1}],"chain_verified":false},"fail_closed":true,"error":"audit chain verification failed"}"#;
    let env: Envelope<serde_json::Value> = serde_json::from_str(json).expect("valid envelope");
    let err = env
        .into_result()
        .expect_err("fail-closed envelope with body must fail");
    assert!(err.contains("audit chain verification failed"), "{err}");
    assert!(err.contains("fail-closed"), "{err}");
}

#[test]
fn envelope_non_ok_status_with_body_returns_err() {
    let json = r#"{"status":"ServiceUnavailable","body":{"events":[]},"fail_closed":false}"#;
    let env: Envelope<serde_json::Value> = serde_json::from_str(json).expect("valid envelope");
    let err = env
        .into_result()
        .expect_err("non-Ok status with body must fail");
    assert!(err.contains("ServiceUnavailable"), "{err}");
}

#[test]
fn envelope_empty_body_and_empty_status_returns_err() {
    let env: Envelope<serde_json::Value> = serde_json::from_str("{}").expect("valid envelope");
    let err = env.into_result().expect_err("empty envelope must fail");
    assert!(err.contains("empty response"), "{err}");
}

#[test]
fn envelope_accepted_with_body_succeeds() {
    let json = r#"{"status":"Accepted","body":{"ok":true},"fail_closed":false}"#;
    let env: Envelope<serde_json::Value> = serde_json::from_str(json).expect("valid envelope");
    let body = env
        .into_result()
        .expect("Accepted envelope without fail_closed succeeds");
    assert_eq!(body["ok"], true);
}

#[test]
fn audit_stub_gateway_semantics_and_exit_codes() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::process::Command;

    fn serve_once(status_line: &str, body: &'static str) -> (String, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let status_owned = status_line.to_string();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 {status_owned}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        });
        (format!("http://{addr}"), handle)
    }

    fn scopegatectl() -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_scopegatectl"));
        // The stub is on loopback, so a proxy from the environment must not be used.
        for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
            command
                .env_remove(name)
                .env_remove(name.to_ascii_lowercase());
        }
        command
    }

    // 1. HTTP 503 fail-closed envelope with events -> CLI exits 1
    let (url_503, h1) = serve_once(
        "503 Service Unavailable",
        r#"{"status":"ServiceUnavailable","body":{"events":[{"seq":1,"ts":"2026-01-01T00:00:00Z","decision":"allow"}],"chain_verified":false},"fail_closed":true,"error":"audit chain verification failed"}"#,
    );
    let out_503 = scopegatectl()
        .args(["--url", &url_503, "audit", "list"])
        .output()
        .expect("run scopegatectl");
    h1.join().unwrap();
    assert_eq!(out_503.status.code(), Some(1));
    let stderr_503 = String::from_utf8_lossy(&out_503.stderr);
    assert!(
        stderr_503.contains("audit chain verification failed"),
        "{stderr_503}"
    );

    // 2. HTTP 200 Ok envelope with chain_verified=false -> CLI exits 1 and prints events
    let (url_unverified, h2) = serve_once(
        "200 OK",
        r#"{"status":"Ok","body":{"events":[{"seq":1,"ts":"2026-01-01T00:00:00Z","decision":"allow"}],"chain_verified":false},"fail_closed":false}"#,
    );
    let out_unverified = scopegatectl()
        .args(["--url", &url_unverified, "audit", "list"])
        .output()
        .expect("run scopegatectl");
    h2.join().unwrap();
    assert_eq!(out_unverified.status.code(), Some(1));
    let stdout_unverified = String::from_utf8_lossy(&out_unverified.stdout);
    assert!(
        stdout_unverified.contains("chain_verified=false events=1"),
        "{stdout_unverified}"
    );

    // 3. HTTP 200 Ok with empty events and chain_verified=true -> CLI exits 0
    let (url_ok, h3) = serve_once(
        "200 OK",
        r#"{"status":"Ok","body":{"events":[],"chain_verified":true},"fail_closed":false}"#,
    );
    let out_ok = scopegatectl()
        .args(["--url", &url_ok, "audit", "list"])
        .output()
        .expect("run scopegatectl");
    h3.join().unwrap();
    assert_eq!(out_ok.status.code(), Some(0));

    // 4. Malformed JSON response -> CLI exits 1
    let (url_bad, h4) = serve_once("200 OK", "{not-json");
    let out_bad = scopegatectl()
        .args(["--url", &url_bad, "audit", "list"])
        .output()
        .expect("run scopegatectl");
    h4.join().unwrap();
    assert_eq!(out_bad.status.code(), Some(1));
}

fn envelope(json: &str) -> Envelope<serde_json::Value> {
    serde_json::from_str(json).expect("valid envelope")
}

#[test]
fn envelope_needs_every_success_signal() {
    // Each case breaks exactly one signal and still carries a body.
    for (json, http, want) in [
        (
            r#"{"status":"Ok","body":{},"fail_closed":true}"#,
            200,
            "fail-closed",
        ),
        (
            r#"{"status":"Forbidden","body":{},"fail_closed":false}"#,
            200,
            "Forbidden",
        ),
        (
            r#"{"status":"Ok","body":{},"fail_closed":false}"#,
            503,
            "HTTP 503",
        ),
        (
            r#"{"body":{},"fail_closed":false}"#,
            200,
            "empty response status",
        ),
    ] {
        let mut env = envelope(json);
        env.http_status = Some(http);
        let err = env.into_result().expect_err(json);
        assert!(err.contains(want), "{json} (HTTP {http}): {err}");
    }
}

#[test]
fn envelope_accepts_ok_and_accepted_from_the_gateway_types() {
    use gateway::api::{ApiResponse, HttpStatus};
    for status in [HttpStatus::Ok, HttpStatus::Accepted] {
        let mut reply = ApiResponse::ok(serde_json::json!({"n": 1}));
        reply.status = status;
        let mut env = envelope(&serde_json::to_string(&reply).unwrap());
        env.http_status = Some(200);
        assert_eq!(env.into_result().expect("success envelope")["n"], 1);
    }
}

#[test]
fn envelope_report_keeps_the_body_next_to_the_failure() {
    let env = envelope(r#"{"status":"ServiceUnavailable","body":{"n":1},"fail_closed":true}"#);
    let (body, failure) = env.into_report().expect("body is present");
    assert_eq!(body["n"], 1);
    assert_eq!(
        failure.as_deref(),
        Some("gateway returned ServiceUnavailable (fail-closed)")
    );
}

#[test]
fn post_client_does_not_follow_redirects() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::process::Command;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    use std::thread;
    use std::time::{Duration, Instant};

    let destination_listener =
        TcpListener::bind("127.0.0.1:0").expect("bind redirect destination");
    destination_listener
        .set_nonblocking(true)
        .expect("make destination listener nonblocking");
    let destination_url = format!(
        "http://{}",
        destination_listener.local_addr().expect("destination address")
    );
    let destination_hit = Arc::new(AtomicBool::new(false));
    let destination_hit_thread = Arc::clone(&destination_hit);
    let destination_thread = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            match destination_listener.accept() {
                Ok((mut stream, _)) => {
                    destination_hit_thread.store(true, Ordering::SeqCst);
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    );
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let redirect_listener = TcpListener::bind("127.0.0.1:0").expect("bind redirect server");
    redirect_listener
        .set_nonblocking(true)
        .expect("make redirect listener nonblocking");
    let redirect_url = format!(
        "http://{}",
        redirect_listener.local_addr().expect("redirect server address")
    );
    let destination = destination_url.clone();
    let redirect_thread = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            match redirect_listener.accept() {
                Ok((mut stream, _)) => {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(1)))
                        .expect("set request read timeout");

                    let mut request = [0u8; 2048];
                    let request_len = stream
                        .read(&mut request)
                        .expect("read admin POST request");

                    let request_line = String::from_utf8_lossy(&request[..request_len])
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .to_owned();

                    assert!(
                        request_line.starts_with("POST "),
                        "expected an admin POST, received {request_line:?}"
                    );

                    let response = format!(
                        "HTTP/1.1 302 Found\r\nLocation: {destination}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );

                    stream
                        .write_all(response.as_bytes())
                        .expect("send redirect response");

                    return true;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        false
    });

    // Run the real CLI in a child process and remove inherited proxy settings,
    // matching the isolation used by the other loopback CLI tests.
    let mut command = Command::new(env!("CARGO_BIN_EXE_scopegatectl"));
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
        command
            .env_remove(name)
            .env_remove(name.to_ascii_lowercase());
    }
    let output = command
        .args([
            "--url",
            &redirect_url,
            "approvals",
            "resolve",
            "example",
            "approve",
        ])
        .output()
        .expect("run scopegatectl");

    let redirect_response_sent = redirect_thread.join().expect("redirect server thread");
    assert!(
        redirect_response_sent,
        "redirect server did not receive the admin POST and send the 302 response"
    );
    destination_thread.join().expect("destination server thread");

    assert!(
        !output.status.success(),
        "a 302 response must make the CLI command fail"
    );
    assert!(
        !destination_hit.load(Ordering::SeqCst),
        "the redirected admin request reached the destination server"
    );
}
