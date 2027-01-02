use std::fs;
use std::process::{Command, Output};
use std::sync::Mutex;

const VALID_ADMIN_HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

static ENV_LOCK: Mutex<()> = Mutex::new(());

const DOCTOR_ENV_VARS: &[&str] = &[
    "SCOPEGATE_ADMIN_TOKEN",
    "GATEWAY_AUDIT_ALGORITHM",
    "GATEWAY_AUDIT_KEY",
    "GATEWAY_CEDAR_POLICY",
    "GATEWAY_CEDAR_POLICY_PATH",
    "GATEWAY_MAX_CONCURRENT_REQUESTS",
];

fn run_doctor_in_child(config: &std::path::Path, env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_scopegatectl"));
    for key in DOCTOR_ENV_VARS {
        cmd.env_remove(key);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.args(["doctor", "--config", config.to_str().unwrap()])
        .output()
        .expect("run scopegatectl doctor")
}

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
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = test_dir("fail_closed_false");
    fs::create_dir_all(&dir).unwrap();
    let config = write_config(
        &dir,
        &format!(
            r#"[gateway]
listen_addr = "127.0.0.1:8080"
admin_token_sha256 = "{VALID_ADMIN_HASH}"
fail_closed = false
"#
        ),
    );

    let result = scopegate_ctl::commands::doctor(config.to_str().unwrap());
    assert!(result.is_err(), "fail_closed=false should fail doctor");

    cleanup(&dir);
}

#[test]
fn doctor_no_admin_token_fails() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = test_dir("non_loopback");
    fs::create_dir_all(&dir).unwrap();
    let config = write_config(
        &dir,
        &format!(
            r#"[gateway]
listen_addr = "0.0.0.0:8080"
admin_token_sha256 = "{VALID_ADMIN_HASH}"
fail_closed = true
require_token_scope_for_action = true
"#
        ),
    );

    let result = scopegate_ctl::commands::doctor(config.to_str().unwrap());
    assert!(result.is_err(), "non-loopback should fail doctor");

    cleanup(&dir);
}

#[test]
fn doctor_dry_run_true_fails() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = test_dir("dry_run_true");
    fs::create_dir_all(&dir).unwrap();
    let config = write_config(
        &dir,
        &format!(
            r#"[gateway]
listen_addr = "127.0.0.1:8080"
admin_token_sha256 = "{VALID_ADMIN_HASH}"
fail_closed = true
require_token_scope_for_action = true
dry_run = true
"#
        ),
    );

    let result = scopegate_ctl::commands::doctor(config.to_str().unwrap());
    assert!(result.is_err(), "dry_run=true should fail doctor");

    cleanup(&dir);
}

#[test]
fn doctor_gateway_validation_rules_table() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let same_hash = "c".repeat(64);
    let cases = [
        ("fnv1a64", format!("audit_algorithm = \"fnv1a64\"\nadmin_token_sha256 = \"{VALID_ADMIN_HASH}\"\n")),
        ("hmac_missing_key", format!("audit_algorithm = \"hmac-sha256\"\nadmin_token_sha256 = \"{VALID_ADMIN_HASH}\"\n")),
        ("hmac_empty_key", format!("audit_algorithm = \"hmac-sha256\"\naudit_key = \"\"\nadmin_token_sha256 = \"{VALID_ADMIN_HASH}\"\n")),
        ("hmac_noncanonical_base64_key", format!("audit_algorithm = \"hmac-sha256\"\naudit_key = \"AB==\"\nadmin_token_sha256 = \"{VALID_ADMIN_HASH}\"\n")),
        ("sha256_malformed_file_key", format!("audit_algorithm = \"sha256\"\naudit_key = \"!\"\nadmin_token_sha256 = \"{VALID_ADMIN_HASH}\"\n")),
        ("cedar_both", format!("cedar_policy = \"permit(principal, action, resource);\"\ncedar_policy_path = \"policy.cedar\"\nadmin_token_sha256 = \"{VALID_ADMIN_HASH}\"\n")),
        ("zero_timeout", format!("request_timeout_secs = 0\nadmin_token_sha256 = \"{VALID_ADMIN_HASH}\"\n")),
        ("zero_body", format!("max_body_bytes = 0\nadmin_token_sha256 = \"{VALID_ADMIN_HASH}\"\n")),
        ("zero_concurrency", format!("max_concurrent_requests = 0\nadmin_token_sha256 = \"{VALID_ADMIN_HASH}\"\n")),
        ("bad_legacy_hash", "admin_token_sha256 = \"deadbeef\"\n".to_string()),
        ("bad_labeled_hash", "[[gateway.admin_credentials]]\nlabel = \"ops\"\ntoken_sha256 = \"deadbeef\"\n".to_string()),
        ("duplicate_labeled_digest", format!("[[gateway.admin_credentials]]\nlabel = \"alice\"\ntoken_sha256 = \"{same_hash}\"\n[[gateway.admin_credentials]]\nlabel = \"bob\"\ntoken_sha256 = \"{same_hash}\"\n")),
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
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
            "canonical_base64_audit_key",
            format!(
                "audit_algorithm = \"hmac-sha256\"\naudit_key = \"AA==\"\nadmin_token_sha256 = \"{VALID_ADMIN_HASH}\"\n"
            ),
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

struct EnvDoctorCase<'a> {
    name: &'a str,
    extra: &'a str,
    env: &'a [(&'a str, &'a str)],
    should_pass: bool,
}

#[test]
fn doctor_env_overrides_table() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let valid_ops = format!(
        "[[gateway.admin_credentials]]\nlabel = \"ops\"\ntoken_sha256 = \"{VALID_ADMIN_HASH}\"\n"
    );
    let conflict_admin_label = format!(
        "[[gateway.admin_credentials]]\nlabel = \"admin\"\ntoken_sha256 = \"{VALID_ADMIN_HASH}\"\n"
    );
    let hmac_base =
        format!("admin_token_sha256 = \"{VALID_ADMIN_HASH}\"\naudit_algorithm = \"hmac-sha256\"\n");
    let sha256_base =
        format!("admin_token_sha256 = \"{VALID_ADMIN_HASH}\"\naudit_algorithm = \"sha256\"\n");
    let malformed_file_key_hmac = format!(
        "admin_token_sha256 = \"{VALID_ADMIN_HASH}\"\naudit_algorithm = \"hmac-sha256\"\naudit_key = \"!\"\n"
    );
    let cedar_inline_base = format!(
        "admin_token_sha256 = \"{VALID_ADMIN_HASH}\"\ncedar_policy = \"permit(principal, action, resource);\"\n"
    );
    let cedar_path_base = format!(
        "admin_token_sha256 = \"{VALID_ADMIN_HASH}\"\ncedar_policy_path = \"policy.cedar\"\n"
    );
    let concurrency_zero_base =
        format!("admin_token_sha256 = \"{VALID_ADMIN_HASH}\"\nmax_concurrent_requests = 0\n");
    let concurrency_ten_base =
        format!("admin_token_sha256 = \"{VALID_ADMIN_HASH}\"\nmax_concurrent_requests = 10\n");

    let cases = [
        EnvDoctorCase {
            name: "env_admin_overrides_stale_file_hash",
            extra: "admin_token_sha256 = \"deadbeef\"\n",
            env: &[("SCOPEGATE_ADMIN_TOKEN", "valid-env-token")],
            should_pass: true,
        },
        EnvDoctorCase {
            name: "env_admin_preserves_valid_labeled_creds",
            extra: &valid_ops,
            env: &[("SCOPEGATE_ADMIN_TOKEN", "valid-env-token")],
            should_pass: true,
        },
        EnvDoctorCase {
            name: "env_admin_rejects_bad_labeled_creds",
            extra: "[[gateway.admin_credentials]]\nlabel = \"ops\"\ntoken_sha256 = \"deadbeef\"\n",
            env: &[("SCOPEGATE_ADMIN_TOKEN", "valid-env-token")],
            should_pass: false,
        },
        EnvDoctorCase {
            name: "env_admin_rejects_admin_label_conflict",
            extra: &conflict_admin_label,
            env: &[("SCOPEGATE_ADMIN_TOKEN", "valid-env-token")],
            should_pass: false,
        },
        EnvDoctorCase {
            name: "env_audit_key_satisfies_hmac",
            extra: &hmac_base,
            env: &[("GATEWAY_AUDIT_KEY", "deadbeef")],
            should_pass: true,
        },
        EnvDoctorCase {
            name: "env_audit_key_rejects_noncanonical_base64",
            extra: &hmac_base,
            env: &[("GATEWAY_AUDIT_KEY", "AB==")],
            should_pass: false,
        },
        EnvDoctorCase {
            name: "env_audit_algo_sha256_overrides_hmac",
            extra: &hmac_base,
            env: &[("GATEWAY_AUDIT_ALGORITHM", "sha256")],
            should_pass: true,
        },
        EnvDoctorCase {
            name: "env_audit_algo_hmac_requires_key",
            extra: &sha256_base,
            env: &[("GATEWAY_AUDIT_ALGORITHM", " HMAC-SHA256 ")],
            should_pass: false,
        },
        EnvDoctorCase {
            name: "env_audit_key_does_not_mask_malformed_file_key",
            extra: &malformed_file_key_hmac,
            env: &[("GATEWAY_AUDIT_KEY", "deadbeef")],
            should_pass: false,
        },
        EnvDoctorCase {
            name: "env_cedar_path_conflicts_with_file_inline",
            extra: &cedar_inline_base,
            env: &[("GATEWAY_CEDAR_POLICY_PATH", "policy.cedar")],
            should_pass: false,
        },
        EnvDoctorCase {
            name: "env_blank_cedar_path_does_not_conflict",
            extra: &cedar_inline_base,
            env: &[("GATEWAY_CEDAR_POLICY_PATH", "   ")],
            should_pass: true,
        },
        EnvDoctorCase {
            name: "env_cedar_inline_conflicts_with_file_path",
            extra: &cedar_path_base,
            env: &[(
                "GATEWAY_CEDAR_POLICY",
                "permit(principal, action, resource);",
            )],
            should_pass: false,
        },
        EnvDoctorCase {
            name: "env_blank_cedar_inline_does_not_conflict",
            extra: &cedar_path_base,
            env: &[("GATEWAY_CEDAR_POLICY", "   ")],
            should_pass: true,
        },
        EnvDoctorCase {
            name: "env_concurrency_nonzero_overrides_file_zero",
            extra: &concurrency_zero_base,
            env: &[("GATEWAY_MAX_CONCURRENT_REQUESTS", "10")],
            should_pass: true,
        },
        EnvDoctorCase {
            name: "env_concurrency_zero_fails_valid_file",
            extra: &concurrency_ten_base,
            env: &[("GATEWAY_MAX_CONCURRENT_REQUESTS", "0")],
            should_pass: false,
        },
        EnvDoctorCase {
            name: "env_concurrency_unparsable_keeps_file_zero",
            extra: &concurrency_zero_base,
            env: &[("GATEWAY_MAX_CONCURRENT_REQUESTS", "not-a-number")],
            should_pass: false,
        },
    ];

    for case in cases {
        let dir = test_dir(case.name);
        fs::create_dir_all(&dir).unwrap();
        let cfg = write_config(
            &dir,
            &format!(
                "[gateway]\nlisten_addr = \"127.0.0.1:8080\"\nfail_closed = true\nrequire_token_scope_for_action = true\n{}",
                case.extra
            ),
        );
        let out = run_doctor_in_child(&cfg, case.env);
        cleanup(&dir);
        assert_eq!(
            out.status.success(),
            case.should_pass,
            "case '{}' unexpected exit {:?}; stdout={}; stderr={}",
            case.name,
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }
}
