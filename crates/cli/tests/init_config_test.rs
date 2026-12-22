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
