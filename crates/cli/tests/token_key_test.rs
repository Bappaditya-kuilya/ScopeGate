use std::fs;
use std::path::PathBuf;

fn unique_dir(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("scopegate-key-{name}-{nanos}"))
}

#[test]
fn token_issue_finds_key_written_by_init() {
    let dir = unique_dir("issue");
    fs::create_dir_all(&dir).unwrap();
    let config = dir.join("scopegate.toml");
    let key = dir.join("root.key");

    scopegate_ctl::commands::init(config.to_str().unwrap(), key.to_str().unwrap()).unwrap();
    // init wrote the key at the path recorded in the config; point the CLI at
    // that config so it resolves the same key path.
    std::env::set_var("SCOPEGATE_CONFIG", &config);
    let result = scopegate_ctl::commands::token_issue("agent-1", "tools/call", 600, 5);
    std::env::remove_var("SCOPEGATE_CONFIG");

    assert!(
        result.is_ok(),
        "token issue must find the key written by init via config root_key_path: {result:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}
