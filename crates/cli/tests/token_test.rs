use std::fs;
use std::path::PathBuf;

use scopegate_core::token::{
    biscuit_adapter::BiscuitTokenEngine, Budget, Expiry, RevocationId, Scope, TaskToken,
    VerificationContext,
};

fn unique_dir(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("scopegate-{name}-{nanos}"))
}

#[test]
fn init_writes_key_config_and_admin_token() {
    let dir = unique_dir("init");
    fs::create_dir_all(&dir).unwrap();
    let config = dir.join("scopegate.toml");
    let key = dir.join("root.key");

    scopegate_ctl::commands::init(config.to_str().unwrap(), key.to_str().unwrap()).unwrap();

    assert!(key.exists(), "root key file should exist");
    assert!(config.exists(), "config file should exist");

    let key_meta = fs::metadata(&key).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            key_meta.permissions().mode() & 0o777,
            0o600,
            "key must be 0600"
        );
    }

    let toml = fs::read_to_string(&config).unwrap();
    assert!(
        toml.contains("biscuit_root_public_key"),
        "config has public key"
    );
    assert!(toml.contains("admin_token_sha256"), "config has admin hash");
    assert!(toml.contains("127.0.0.1"), "config binds loopback");
    assert!(toml.contains("sha256"), "config defaults sha256");

    let sha_line = toml
        .lines()
        .find(|l| l.starts_with("admin_token_sha256"))
        .unwrap();
    let hash = sha_line.split('=').nth(1).unwrap().trim();
    let hash = hash.trim_matches('"');
    assert_eq!(hash.len(), 64, "admin_token_sha256 is 64 hex chars");
    assert!(hash.chars().all(|c| c.is_ascii_hexdigit()), "hash is hex");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn token_issue_roundtrip_verifies() {
    let dir = unique_dir("issue");
    fs::create_dir_all(&dir).unwrap();
    let key = dir.join("root.key");

    let kp = biscuit_auth::PrivateKey::new();
    let pub_key = kp.public();
    let key_bytes = kp.to_bytes();
    fs::write(&key, &key_bytes).unwrap();

    let engine = BiscuitTokenEngine::new(kp);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = TaskToken::new(
        RevocationId::new("test-agent"),
        vec![Scope::new("tools/call")],
        Budget::limited(5),
        Some(Expiry(now + 3600)),
    );
    let encoded = engine.issue(&token).unwrap();

    let verifier = BiscuitTokenEngine::verifier(pub_key);
    let ctx = VerificationContext::new(now, &[]);
    let verified = verifier.verify(&encoded, &ctx).unwrap();
    assert_eq!(verified.revocation_id.as_str(), "test-agent");
    assert_eq!(verified.scopes, vec![Scope::new("tools/call")]);
    assert_eq!(verified.budget, Budget::limited(5));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn token_attenuate_narrows_budget_and_scope() {
    let dir = unique_dir("attenuate");
    fs::create_dir_all(&dir).unwrap();
    let key = dir.join("root.key");

    let kp = biscuit_auth::PrivateKey::new();
    let pub_key = kp.public();
    let key_bytes = kp.to_bytes();
    fs::write(&key, &key_bytes).unwrap();

    let engine = BiscuitTokenEngine::new(kp);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let parent = TaskToken::new(
        RevocationId::new("parent"),
        vec![Scope::new("tools/call"), Scope::new("tools/write")],
        Budget::limited(10),
        Some(Expiry(now + 7200)),
    );
    let parent_encoded = engine.issue(&parent).unwrap();

    let verifier = BiscuitTokenEngine::verifier(pub_key);
    let child = engine
        .attenuate_with_revoked(
            &parent_encoded,
            scopegate_core::token::Attenuation {
                scopes: vec![Scope::new("tools/call")],
                budget: scopegate_core::token::Budget::limited(3),
                expires_at: Some(scopegate_core::token::Expiry(now + 3600)),
            },
            RevocationId::new("child"),
            now,
            &[],
        )
        .unwrap();

    let ctx = VerificationContext::new(now, &[]);
    let verified = verifier.verify(&child, &ctx).unwrap();
    assert_eq!(verified.scopes, vec![Scope::new("tools/call")]);
    assert_eq!(verified.budget, Budget::limited(3));
    assert!(
        !verified.scopes.iter().any(|s| s.as_str() == "tools/write"),
        "write scope removed"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scope_tool_name_alone_rejected_with_clear_error() {
    let err = scopegate_ctl::commands::token_issue("agent-1", "gateway.health", 600, 1)
        .expect_err("a tool name alone must be rejected as a scope");
    assert!(
        err.contains("action") && err.contains("resource-glob"),
        "error should explain the action / action:resource-glob grammar: {err}"
    );
    assert!(
        err.contains("tools/call:gateway.health"),
        "error should suggest the correct action:resource form: {err}"
    );
}
