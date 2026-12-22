use std::fs;
use std::path::PathBuf;
use std::process::Command;

use scopegate_core::token::biscuit_adapter::BiscuitTokenEngine;
use scopegate_core::token::VerificationContext;

fn unique_dir(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("scopegate-tokenid-{name}-{nanos}"))
}

fn setup_key(name: &str) -> (PathBuf, PathBuf) {
    let dir = unique_dir(name);
    fs::create_dir_all(&dir).unwrap();
    let config = dir.join("scopegate.toml");
    let key = dir.join("root.key");
    scopegate_ctl::commands::init(config.to_str().unwrap(), key.to_str().unwrap()).unwrap();
    (dir, key)
}

fn issue(key: &PathBuf, agent: &str) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_scopegatectl"))
        .args([
            "token",
            "issue",
            "--agent",
            agent,
            "--scope",
            "tools/call",
            "--ttl-secs",
            "600",
            "--max-calls",
            "5",
            "--key",
            key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "token issue failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn attenuate(key: &PathBuf, parent: &str) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_scopegatectl"))
        .args([
            "token",
            "attenuate",
            "--parent",
            parent,
            "--scope",
            "tools/call",
            "--max-calls",
            "1",
            "--ttl-secs",
            "300",
            "--key",
            key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "token attenuate failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn revocations(key: &PathBuf, tokens: &[String]) -> Vec<String> {
    let bytes = fs::read(key).unwrap();
    let private = biscuit_auth::PrivateKey::from_bytes(&bytes, biscuit_auth::Algorithm::Ed25519)
        .unwrap();
    let engine = BiscuitTokenEngine::verifier(private.public());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let ctx = VerificationContext::new(now, &[]);
    tokens
        .iter()
        .map(|t| {
            engine
                .verify(t, &ctx)
                .expect("token verifies")
                .revocation_id
                .as_str()
                .to_string()
        })
        .collect()
}

#[test]
fn two_tokens_same_agent_have_distinct_revocation_ids() {
    let (dir, key) = setup_key("same-agent");
    let t1 = issue(&key, "agent-1");
    let t2 = issue(&key, "agent-1");
    let ids = revocations(&key, &[t1, t2]);
    assert_ne!(
        ids[0], ids[1],
        "two tokens for the same agent must have distinct revocation ids"
    );
    assert!(
        ids[0].starts_with("agent-1-") && ids[1].starts_with("agent-1-"),
        "revocation ids should keep the agent label for operators: {ids:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn two_attenuated_children_have_distinct_revocation_ids() {
    let (dir, key) = setup_key("children");
    let parent = issue(&key, "agent-1");
    let c1 = attenuate(&key, &parent);
    let c2 = attenuate(&key, &parent);
    let ids = revocations(&key, &[parent, c1, c2]);
    assert_ne!(ids[1], ids[2], "sibling children must have distinct ids");
    assert_ne!(ids[0], ids[1], "child id must differ from parent id");
    assert_ne!(ids[0], ids[2], "child id must differ from parent id");
    let _ = fs::remove_dir_all(&dir);
}
