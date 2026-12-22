use std::fs;

fn test_dir(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("scopegate-doctor-{}-{}", name, std::process::id()))
}

fn write_config(dir: &std::path::Path, contents: &str) -> std::path::PathBuf {
    let config = dir.join("scopegate.toml");
    fs::write(&config, contents).unwrap();
    config
}

fn cleanup(dir: &std::path::Path) {
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn doctor_safe_config_passes() {
    let dir = test_dir("safe");
    fs::create_dir_all(&dir).unwrap();
    let config = write_config(
        &dir,
        r#"[gateway]
listen_addr = "127.0.0.1:8080"
admin_listen_addr = "127.0.0.1:8081"
admin_token_sha256 = "deadbeef"
biscuit_root_public_key = "abc"
store_backend = "sqlite_wal"
database_url = "sqlite://./.scopegate/scopegate.db"
fail_closed = true
require_token_scope_for_action = true
audit_algorithm = "sha256"
"#,
    );

    let result = scopegate_ctl::commands::doctor(config.to_str().unwrap());
    assert!(result.is_ok(), "safe config should pass doctor: {result:?}");

    cleanup(&dir);
}

#[test]
fn doctor_fail_closed_false_fails() {
    let dir = test_dir("fail_closed_false");
    fs::create_dir_all(&dir).unwrap();
    let config = write_config(
        &dir,
        r#"[gateway]
listen_addr = "127.0.0.1:8080"
admin_token_sha256 = "deadbeef"
fail_closed = false
"#,
    );

    let result = scopegate_ctl::commands::doctor(config.to_str().unwrap());
    assert!(result.is_err(), "fail_closed=false should fail doctor");

    cleanup(&dir);
}

#[test]
fn doctor_no_admin_token_fails() {
    let dir = test_dir("no_admin_token");
    fs::create_dir_all(&dir).unwrap();
    let config = write_config(
        &dir,
        r#"[gateway]
listen_addr = "127.0.0.1:8080"
fail_closed = true
require_token_scope_for_action = true
"#,
    );

    let result = scopegate_ctl::commands::doctor(config.to_str().unwrap());
    assert!(result.is_err(), "missing admin token should fail doctor");

    cleanup(&dir);
}

#[test]
fn doctor_non_loopback_fails() {
    let dir = test_dir("non_loopback");
    fs::create_dir_all(&dir).unwrap();
    let config = write_config(
        &dir,
        r#"[gateway]
listen_addr = "0.0.0.0:8080"
admin_token_sha256 = "deadbeef"
fail_closed = true
require_token_scope_for_action = true
"#,
    );

    let result = scopegate_ctl::commands::doctor(config.to_str().unwrap());
    assert!(result.is_err(), "non-loopback should fail doctor");

    cleanup(&dir);
}

#[test]
fn doctor_dry_run_true_fails() {
    let dir = test_dir("dry_run_true");
    fs::create_dir_all(&dir).unwrap();
    let config = write_config(
        &dir,
        r#"[gateway]
listen_addr = "127.0.0.1:8080"
admin_token_sha256 = "deadbeef"
fail_closed = true
require_token_scope_for_action = true
dry_run = true
"#,
    );

    let result = scopegate_ctl::commands::doctor(config.to_str().unwrap());
    assert!(result.is_err(), "dry_run=true should fail doctor");

    cleanup(&dir);
}
