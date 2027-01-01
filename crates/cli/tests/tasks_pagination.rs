//! Runs the real `scopegatectl tasks` against a one-request stub gateway and
//! checks the query it sends and how it reports further pages.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::Command;

/// Run `scopegatectl tasks <args>` against `body`; returns (request line, stdout, stderr).
fn run_tasks(args: &[&str], body: &'static str) -> (String, String, String) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind stub gateway");
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
        let mut request_line = String::new();
        reader.read_line(&mut request_line).expect("request line");
        let mut header = String::new();
        while reader.read_line(&mut header).expect("header") > 0 && header != "\r\n" {
            header.clear();
        }
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .expect("reply");
        request_line
    });
    let mut command = Command::new(env!("CARGO_BIN_EXE_scopegatectl"));
    // The stub is on loopback, so a proxy from the environment must not be used.
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
        command
            .env_remove(name)
            .env_remove(name.to_ascii_lowercase());
    }
    let out = command
        .args(["--url", &url, "tasks"])
        .args(args)
        .output()
        .expect("run scopegatectl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "{stdout}{stderr}");
    (server.join().unwrap(), stdout, stderr)
}

const FULL_PAGE: &str = r#"{"status":"Ok","body":{"tasks":[{"id":"t002"},{"id":"t003"}],"limit":2,"offset":2,"has_more":true},"fail_closed":false}"#;
const LAST_PAGE: &str = r#"{"status":"Ok","body":{"tasks":[{"id":"t004"}],"limit":2,"offset":4,"has_more":false},"fail_closed":false}"#;

#[test]
fn tasks_sends_limit_and_offset_and_points_to_the_next_page() {
    let (request, stdout, stderr) = run_tasks(&["--limit", "2", "--offset", "2"], FULL_PAGE);
    assert!(
        request.starts_with("GET /v1/tasks?offset=2&limit=2 "),
        "{request}"
    );
    assert!(stdout.contains("t002") && stdout.contains("t003"));
    assert!(stderr.contains("--offset 4"), "{stderr}");
}

#[test]
fn tasks_prints_no_notice_on_the_last_page() {
    let (_, stdout, stderr) = run_tasks(&["--limit", "2", "--offset", "4"], LAST_PAGE);
    assert!(stdout.contains("t004"));
    assert!(!stderr.contains("more tasks"), "{stderr}");
}

#[test]
fn tasks_without_flags_leaves_the_limit_to_the_gateway() {
    let (request, _, _) = run_tasks(&[], LAST_PAGE);
    assert!(request.starts_with("GET /v1/tasks?offset=0 "), "{request}");
}
