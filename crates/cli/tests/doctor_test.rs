use std::fs;

const VALID_ADMIN_HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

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
        &format!(
            r#"[gateway]
listen_addr = "127.0.0.1:8080"
admin_listen_addr = "127.0.0.1:8081"
admin_token_sha256 = "{VALID_ADMIN_HASH}"
biscuit_root_public_key = "abc"
store_backend = "sqlite_wal"
database_url = "sqlite://./.scopegate/scopegate.db"
fail_closed = true
require_token_scope_for_action = true
audit_algorithm = "sha256"
"#
        ),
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

#[test]
fn doctor_gateway_validation_rules_table() {
    let cases = [
        ("fnv1a64", format!("audit_algorithm = \"fnv1a64\"\nadmin_token_sha256 = \"{VALID_ADMIN_HASH}\"\n")),
        ("hmac_missing_key", format!("audit_algorithm = \"hmac-sha256\"\nadmin_token_sha256 = \"{VALID_ADMIN_HASH}\"\n")),
        ("hmac_empty_key", format!("audit_algorithm = \"hmac-sha256\"\naudit_key = \"\"\nadmin_token_sha256 = \"{VALID_ADMIN_HASH}\"\n")),
        ("cedar_both", format!("cedar_policy = \"permit(principal, action, resource);\"\ncedar_policy_path = \"policy.cedar\"\nadmin_token_sha256 = \"{VALID_ADMIN_HASH}\"\n")),
        ("zero_timeout", format!("request_timeout_secs = 0\nadmin_token_sha256 = \"{VALID_ADMIN_HASH}\"\n")),
        ("zero_body", format!("max_body_bytes = 0\nadmin_token_sha256 = \"{VALID_ADMIN_HASH}\"\n")),
        ("zero_concurrency", format!("max_concurrent_requests = 0\nadmin_token_sha256 = \"{VALID_ADMIN_HASH}\"\n")),
        ("bad_legacy_hash", "admin_token_sha256 = \"deadbeef\"\n".to_string()),
        ("bad_labeled_hash", "[[gateway.admin_credentials]]\nlabel = \"ops\"\ntoken_sha256 = \"deadbeef\"\n".to_string()),
    ];

    for (name, extra) in cases {
        let dir = test_dir(name);
        fs::create_dir_all(&dir).unwrap();
        let config = write_config(
            &dir,
            &format!(
                "[gateway]\nlisten_addr = \"127.0.0.1:8080\"\nfail_closed = true\nrequire_token_scope_for_action = true\n{extra}"
            ),
        );
        let result = scopegate_ctl::commands::doctor(config.to_str().unwrap());
        assert!(result.is_err(), "case '{name}' should fail doctor");
        cleanup(&dir);
    }
}

#[test]
fn doctor_normalizes_audit_algo_and_blank_cedar_sources() {
    let cases = [
        (
            "uppercase_sha256",
            format!("audit_algorithm = \"SHA256\"\nadmin_token_sha256 = \"{VALID_ADMIN_HASH}\"\n"),
        ),
        (
            "whitespace_sha256",
            format!(
                "audit_algorithm = \" sha256 \"\nadmin_token_sha256 = \"{VALID_ADMIN_HASH}\"\n"
            ),
        ),
        (
            "blank_audit_algo",
            format!("audit_algorithm = \"\"\nadmin_token_sha256 = \"{VALID_ADMIN_HASH}\"\n"),
        ),
        (
            "blank_cedar_path_with_inline",
            format!(
                "cedar_policy = \"permit(principal, action, resource);\"\ncedar_policy_path = \"   \"\nadmin_token_sha256 = \"{VALID_ADMIN_HASH}\"\n"
            ),
        ),
    ];

    for (name, extra) in cases {
        let dir = test_dir(name);
        fs::create_dir_all(&dir).unwrap();
        let config = write_config(
            &dir,
            &format!(
                "[gateway]\nlisten_addr = \"127.0.0.1:8080\"\nfail_closed = true\nrequire_token_scope_for_action = true\n{extra}"
            ),
        );
        let result = scopegate_ctl::commands::doctor(config.to_str().unwrap());
        assert!(
            result.is_ok(),
            "case '{name}' should pass doctor: {result:?}"
        );
        cleanup(&dir);
    }
}

#[test]
fn doctor_env_overrides_admin_token_and_audit_key() {
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = ENV_LOCK.lock().unwrap();

    // 1. SCOPEGATE_ADMIN_TOKEN overrides malformed file admin_token_sha256.
    let dir1 = test_dir("env_admin_override");
    fs::create_dir_all(&dir1).unwrap();
    let cfg1 = write_config(
        &dir1,
        r#"[gateway]
listen_addr = "127.0.0.1:8080"
admin_token_sha256 = "deadbeef"
fail_closed = true
require_token_scope_for_action = true
"#,
    );
    std::env::set_var("SCOPEGATE_ADMIN_TOKEN", "valid-env-token");
    let res1 = scopegate_ctl::commands::doctor(cfg1.to_str().unwrap());
    std::env::remove_var("SCOPEGATE_ADMIN_TOKEN");
    assert!(
        res1.is_ok(),
        "SCOPEGATE_ADMIN_TOKEN should override stale file hash: {res1:?}"
    );
    cleanup(&dir1);

    // 2. GATEWAY_AUDIT_KEY satisfies hmac-sha256 when file audit_key is absent.
    let dir2 = test_dir("env_audit_key");
    fs::create_dir_all(&dir2).unwrap();
    let cfg2 = write_config(
        &dir2,
        &format!(
            r#"[gateway]
listen_addr = "127.0.0.1:8080"
admin_token_sha256 = "{VALID_ADMIN_HASH}"
audit_algorithm = "hmac-sha256"
fail_closed = true
require_token_scope_for_action = true
"#
        ),
    );
    std::env::set_var("GATEWAY_AUDIT_KEY", "deadbeef");
    let res2 = scopegate_ctl::commands::doctor(cfg2.to_str().unwrap());
    std::env::remove_var("GATEWAY_AUDIT_KEY");
    assert!(
        res2.is_ok(),
        "GATEWAY_AUDIT_KEY should satisfy hmac-sha256: {res2:?}"
    );
    cleanup(&dir2);
}
