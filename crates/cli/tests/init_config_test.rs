use std::fs;
use std::path::PathBuf;

fn unique_dir(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("scopegate-initcfg-{name}-{nanos}"))
}

#[test]
fn init_config_loads_in_gateway() {
    let dir = unique_dir("load");
    fs::create_dir_all(&dir).unwrap();
    let config = dir.join("scopegate.toml");
    let key = dir.join("root.key");

    scopegate_ctl::commands::init(config.to_str().unwrap(), key.to_str().unwrap()).unwrap();

    let cfg = gateway::config::load_gateway_config_from_path(&config)
        .expect("gateway must load the config init wrote");
    assert!(
        cfg.biscuit_root_public_key.is_some(),
        "gateway must read the public key written by init"
    );
    assert!(
        matches!(
            cfg.store_selection,
            gateway::config::StoreSelection::SqliteWal
        ),
        "init must select sqlite_wal, got {:?}",
        cfg.store_selection
    );
    assert!(
        cfg.admin_token_sha256.is_some(),
        "gateway must read admin_token_sha256 written by init"
    );
    assert_eq!(
        cfg.admin_listen_addr.as_deref(),
        Some("127.0.0.1:8081"),
        "gateway must read admin_listen_addr written by init"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn unknown_config_key_rejected() {
    let dir = unique_dir("unknown");
    fs::create_dir_all(&dir).unwrap();
    let config = dir.join("scopegate.toml");
    fs::write(
        &config,
        r#"[gateway]
listen_addr = "127.0.0.1:8080"
store_backend = "sqlite_wal"
not_a_real_key = "oops"
"#,
    )
    .unwrap();

    let result = gateway::config::load_gateway_config_from_path(&config);
    assert!(
        result.is_err(),
        "unknown config key must be a startup error, not a silent no-op"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn doctor_uses_gateway_schema() {
    let dir = unique_dir("doctor-schema");
    fs::create_dir_all(&dir).unwrap();
    let config = dir.join("scopegate.toml");
    fs::write(
        &config,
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
not_a_real_key = "oops"
"#,
    )
    .unwrap();

    let result = scopegate_ctl::commands::doctor(config.to_str().unwrap());
    assert!(
        result.is_err(),
        "doctor must reject a config key the gateway schema rejects"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn init_refuses_to_overwrite_existing_files_and_keeps_them_byte_identical() {
    let dir = unique_dir("no-overwrite");
    fs::create_dir_all(&dir).unwrap();
    let config = dir.join("scopegate.toml");
    let key = dir.join("root.key");

    scopegate_ctl::commands::init(config.to_str().unwrap(), key.to_str().unwrap()).unwrap();
    let orig_config = fs::read(&config).unwrap();
    let orig_key = fs::read(&key).unwrap();

    let err = scopegate_ctl::commands::init(config.to_str().unwrap(), key.to_str().unwrap())
        .expect_err("second init without --force must fail");
    assert!(
        err.contains("--force"),
        "error should mention --force, got: {err}"
    );
    assert_eq!(
        fs::read(&config).unwrap(),
        orig_config,
        "existing config must remain byte-identical"
    );
    assert_eq!(
        fs::read(&key).unwrap(),
        orig_key,
        "existing root key must remain byte-identical"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn init_refuses_partial_overwrite_and_leaves_existing_file_untouched() {
    let dir = unique_dir("partial");
    fs::create_dir_all(&dir).unwrap();

    // Only key exists
    let cfg_a = dir.join("a.toml");
    let key_a = dir.join("a.key");
    fs::write(&key_a, b"existing-key-bytes").unwrap();
    let err = scopegate_ctl::commands::init(cfg_a.to_str().unwrap(), key_a.to_str().unwrap())
        .expect_err("init must refuse when root key already exists");
    assert!(err.contains("--force"), "unexpected error: {err}");
    assert_eq!(fs::read(&key_a).unwrap(), b"existing-key-bytes");
    assert!(
        !cfg_a.exists(),
        "config must not be created when key exists"
    );

    // Only config exists
    let cfg_b = dir.join("b.toml");
    let key_b = dir.join("b.key");
    fs::write(&cfg_b, b"existing-config-bytes").unwrap();
    let err = scopegate_ctl::commands::init(cfg_b.to_str().unwrap(), key_b.to_str().unwrap())
        .expect_err("init must refuse when config already exists");
    assert!(err.contains("--force"), "unexpected error: {err}");
    assert_eq!(fs::read(&cfg_b).unwrap(), b"existing-config-bytes");
    assert!(
        !key_b.exists(),
        "key must not be created when config exists"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn init_force_overwrites_existing_files_and_does_not_strand_key_on_bad_config() {
    let dir = unique_dir("force");
    fs::create_dir_all(&dir).unwrap();
    let config = dir.join("scopegate.toml");
    let key = dir.join("root.key");

    scopegate_ctl::commands::init(config.to_str().unwrap(), key.to_str().unwrap()).unwrap();
    let orig_config = fs::read(&config).unwrap();
    let orig_key = fs::read(&key).unwrap();

    scopegate_ctl::commands::init_with_options(
        config.to_str().unwrap(),
        key.to_str().unwrap(),
        true,
    )
    .expect("init with --force must succeed");
    assert_ne!(fs::read(&key).unwrap(), orig_key, "root key should rotate");
    assert_ne!(
        fs::read(&config).unwrap(),
        orig_config,
        "config should be rewritten"
    );
    gateway::config::load_gateway_config_from_path(&config)
        .expect("re-initialized config must load in gateway");

    // Bad config path (an existing directory) must not strand a freshly generated root key.
    let bad_cfg_dir = dir.join("is-a-dir");
    fs::create_dir_all(&bad_cfg_dir).unwrap();
    let fresh_key = dir.join("fresh.key");
    assert!(scopegate_ctl::commands::init(
        bad_cfg_dir.to_str().unwrap(),
        fresh_key.to_str().unwrap()
    )
    .is_err());
    assert!(
        !fresh_key.exists(),
        "root key must not be stranded when config path fails"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn init_cli_generates_distinct_os_random_tokens_matching_config_hash() {
    use sha2::Digest;
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_scopegatectl");
    let dir1 = unique_dir("tok1");
    let dir2 = unique_dir("tok2");
    fs::create_dir_all(&dir1).unwrap();
    fs::create_dir_all(&dir2).unwrap();

    let run_init = |dir: &PathBuf| -> (String, String) {
        let cfg = dir.join("scopegate.toml");
        let key = dir.join("root.key");
        let out = Command::new(bin)
            .args([
                "init",
                "--config",
                cfg.to_str().unwrap(),
                "--key",
                key.to_str().unwrap(),
            ])
            .output()
            .expect("run scopegatectl init");
        assert!(
            out.status.success(),
            "init failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        let token = stdout
            .lines()
            .find_map(|l| l.strip_prefix("ADMIN_TOKEN="))
            .and_then(|rest| rest.split_whitespace().next())
            .expect("ADMIN_TOKEN line missing")
            .to_string();
        assert_eq!(token.len(), 64, "admin token must be 64 hex chars");
        assert!(
            token.chars().all(|c| c.is_ascii_hexdigit()),
            "admin token must be hex"
        );
        let loaded = gateway::config::load_gateway_config_from_path(&cfg).unwrap();
        let expected_sha = hex::encode(sha2::Sha256::digest(token.as_bytes()).as_slice());
        assert_eq!(
            loaded.admin_token_sha256.as_deref(),
            Some(expected_sha.as_str()),
            "config admin_token_sha256 must match printed ADMIN_TOKEN"
        );
        (token, expected_sha)
    };

    let (tok1, sha1) = run_init(&dir1);
    let (tok2, sha2) = run_init(&dir2);
    assert_ne!(tok1, tok2, "two fresh inits must produce distinct tokens");
    assert_ne!(sha1, sha2, "two fresh inits must produce distinct hashes");

    let _ = fs::remove_dir_all(&dir1);
    let _ = fs::remove_dir_all(&dir2);
}

#[cfg(unix)]
#[test]
fn init_refuses_dangling_symlink() {
    use std::os::unix::fs::symlink;

    let dir = unique_dir("unix-edge");
    fs::create_dir_all(&dir).unwrap();

    // Dangling symlink must be treated as an existing path without --force.
    let dangling_cfg = dir.join("dangling.toml");
    symlink(dir.join("nonexistent.toml"), &dangling_cfg).unwrap();
    let key_path = dir.join("root.key");
    let err =
        scopegate_ctl::commands::init(dangling_cfg.to_str().unwrap(), key_path.to_str().unwrap())
            .expect_err("dangling symlink must be refused without --force");
    assert!(err.contains("--force"), "unexpected error: {err}");
    assert!(
        fs::symlink_metadata(&dangling_cfg).is_ok(),
        "dangling symlink must remain untouched"
    );
    assert!(!key_path.exists(), "key must not be written");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn init_cleans_staged_files_when_config_placement_fails() {
    let dir = unique_dir("placement-failure");
    let subdir = dir.join("sub");
    fs::create_dir_all(&subdir).unwrap();
    let key = dir.join("root.key");
    // Both paths start absent. Once the staged key is placed, the config
    // points at that same file, so no-overwrite config placement must fail.
    let config = subdir.join("..").join("root.key");
    let err = scopegate_ctl::commands::init(config.to_str().unwrap(), key.to_str().unwrap())
        .expect_err("config placement must refuse to overwrite the newly placed key");
    assert!(
        err.starts_with(&format!(
            "refusing to overwrite existing file: {}",
            config.display()
        )),
        "expected config placement to fail after staging, got: {err}"
    );
    assert!(!key.exists(), "the newly placed key must be rolled back");
    assert!(!config.exists(), "the config must not be created");
    let remaining: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(
        remaining.as_slice(),
        std::slice::from_ref(&subdir),
        "no staged files may remain"
    );
    assert!(fs::read_dir(&subdir).unwrap().next().is_none());

    let _ = fs::remove_dir_all(&dir);
}
