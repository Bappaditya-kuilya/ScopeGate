//! One-shot commands. Plain text output so output is pipeable.

use std::fs;
use std::io::Write;
use std::path::Path;

use scopegate_core::token::{
    biscuit_adapter::BiscuitTokenEngine, Attenuation, Budget, Expiry, RevocationId, Scope,
    TaskToken, VerificationContext,
};
use serde_json::Value;
use sha2::Digest;

use crate::client::Client;

fn root_dir() -> std::path::PathBuf {
    std::env::var("HOME")
        .map(|h| std::path::PathBuf::from(h).join(".scopegate"))
        .unwrap_or_else(|_| std::path::PathBuf::from(".scopegate"))
}

fn read_root_key(path: &Path) -> Result<biscuit_auth::PrivateKey, String> {
    let bytes = fs::read(path).map_err(|e| format!("cannot read root key {path:?}: {e}"))?;
    biscuit_auth::PrivateKey::from_bytes(&bytes, biscuit_auth::Algorithm::Ed25519)
        .map_err(|e| format!("invalid root key: {e:?}"))
}

fn write_root_key(path: &Path, key: &biscuit_auth::PrivateKey) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("cannot create key dir: {e}"))?;
    }
    let mut file = fs::File::create(path).map_err(|e| format!("cannot create {path:?}: {e}"))?;
    file.write_all(&key.to_bytes())
        .map_err(|e| format!("cannot write {path:?}: {e}"))?;
    // Mode 0600
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = file
            .metadata()
            .map_err(|e| format!("cannot stat {path:?}: {e}"))?
            .permissions();
        perms.set_mode(0o600);
        fs::set_permissions(path, perms).map_err(|e| format!("cannot set key perms: {e}"))?;
    }
    Ok(())
}

pub fn init(config: &str, key_path: &str) -> Result<(), String> {
    let key_path = Path::new(key_path);
    let key = biscuit_auth::PrivateKey::new();
    write_root_key(key_path, &key)?;

    let pub_hex = hex::encode(key.public().to_bytes());
    let admin_token: String = (0..32).map(|_| format!("{:02x}", rand_byte())).collect();
    let admin_sha = hex::encode(sha2::Sha256::digest(admin_token.as_bytes()).as_slice());

    let toml = format!(
        r#"gateway_addr = "127.0.0.1:8080"
admin_listen_addr = "127.0.0.1:8081"
admin_token_sha256 = "{admin_sha}"
biscuit_root_public_key = "{pub_hex}"
store_backend = "sqlite_wal"
database_url = "sqlite://./.scopegate/scopegate.db"
fail_closed = true
require_token_scope_for_action = true
audit_algorithm = "sha256"
"#
    );
    fs::write(config, &toml).map_err(|e| format!("cannot write {config}: {e}"))?;

    println!("init: wrote {config}");
    println!("init: wrote {} (mode 0600)", key_path.display());
    println!("ADMIN_TOKEN={admin_token}  (store it now — shown once)");
    Ok(())
}

fn rand_byte() -> u8 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    std::time::SystemTime::now().hash(&mut hasher);
    std::process::id().hash(&mut hasher);
    (hasher.finish() & 0xff) as u8
}

pub fn token_issue(agent: &str, scope: &str, ttl_secs: u64, max_calls: u32) -> Result<(), String> {
    let key_path = root_dir().join("root.key");
    let key = read_root_key(&key_path)?;
    let engine = BiscuitTokenEngine::new(key);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("clock: {e}"))?
        .as_secs();
    let token = TaskToken::new(
        RevocationId::new(agent),
        vec![Scope::new(scope)],
        Budget::limited(max_calls),
        Some(Expiry(now + ttl_secs)),
    );
    let encoded = engine
        .issue(&token)
        .map_err(|e| format!("issue failed: {e:?}"))?;
    println!("{encoded}");
    Ok(())
}

pub fn token_attenuate(
    parent: &str,
    scope: &str,
    max_calls: u32,
    ttl_secs: u64,
) -> Result<(), String> {
    let key_path = root_dir().join("root.key");
    let key = read_root_key(&key_path)?;
    let engine = BiscuitTokenEngine::verifier(key.public());

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("clock: {e}"))?
        .as_secs();
    let child_rev = RevocationId::new(format!("{parent}-child-{now}"));
    let child = engine
        .attenuate_with_revoked(
            parent,
            Attenuation {
                scopes: vec![Scope::new(scope)],
                budget: Budget::limited(max_calls),
                expires_at: Some(Expiry(now + ttl_secs)),
            },
            child_rev,
            now,
            &[],
        )
        .map_err(|e| format!("attenuate failed: {e:?}"))?;
    println!("{child}");
    Ok(())
}

pub fn token_revoke(client: &Client, token_id: &str) -> Result<(), String> {
    let path = format!("/v1/tasks/{}/revoke", crate::client::encode(token_id));
    let _resp: Value = client
        .post_envelope(&path, &serde_json::json!({}))
        .map_err(|e| format!("revoke failed: {e}"))?
        .into_result()
        .map_err(|e| format!("revoke rejected: {e}"))?;
    println!("revoked {token_id}");
    Ok(())
}

pub fn token_inspect(token: &str) -> Result<(), String> {
    let key_path = root_dir().join("root.key");
    let key = read_root_key(&key_path)?;
    let engine = BiscuitTokenEngine::verifier(key.public());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("clock: {e}"))?
        .as_secs();
    let verified = engine
        .verify(token, &VerificationContext::new(now, &[]))
        .map_err(|e| format!("inspect failed: {e:?}"))?;
    println!("revocation_id: {}", verified.revocation_id.as_str());
    println!("scopes: {:?}", verified.scopes);
    println!("budget: {:?}", verified.budget);
    println!("expires_at: {:?}", verified.expires_at);
    Ok(())
}

pub fn status(client: &Client) -> Result<(), String> {
    let health = client.health()?;
    let ready = client.ready()?;
    let metrics = match client.metrics() {
        Ok(m) => format!("{} bytes ({})", m.body.len(), m.format),
        Err(e) => format!("unavailable ({e})"),
    };

    println!("endpoint : {}", client.endpoint());
    println!("health   : {}", health.status);
    println!(
        "ready    : {}{}",
        if ready.ready { "yes" } else { "no" },
        ready.reason.map(|r| format!(" ({r})")).unwrap_or_default()
    );
    println!("metrics  : {metrics}");

    if !ready.ready {
        return Err("gateway is not ready".to_string());
    }
    Ok(())
}

pub fn tasks(client: &Client) -> Result<(), String> {
    let tasks = client.tasks()?;
    println!("ID\tTOKEN\tBUDGET\tEXPIRES\tREVOKED");
    for t in tasks {
        println!(
            "{}\t{}\t{}\t{}\t{}",
            t.id, t.token_id, t.budget, t.expires_at, t.revoked
        );
    }
    Ok(())
}

pub fn approvals(client: &Client, status: Option<&str>) -> Result<(), String> {
    let approvals = client.approvals(status)?;
    println!("ID\tTASK\tTOOL\tSTATUS\tCREATED");
    for a in approvals {
        println!(
            "{}\t{}\t{}\t{}\t{}",
            a.id, a.task_id, a.tool, a.status, a.created_at
        );
    }
    Ok(())
}

pub fn resolve(client: &Client, id: &str, decision: &str) -> Result<(), String> {
    let view = client.resolve(id, decision)?;
    println!("{} -> {}", view.id, view.status);
    Ok(())
}

pub fn audit(client: &Client, limit: u32) -> Result<(), String> {
    let view = client.audit(limit)?;
    println!(
        "chain_verified={} events={}",
        view.chain_verified,
        view.events.len()
    );
    println!("SEQ\tTS\tTOOL\tDECISION\tREASON");
    for e in view.events {
        println!(
            "{}\t{}\t{}\t{}\t{}",
            e.seq,
            e.ts,
            e.tool.unwrap_or_default(),
            e.decision,
            e.reason.unwrap_or_default()
        );
    }
    Ok(())
}

pub fn audit_verify(client: &Client) -> Result<(), String> {
    let report = client.audit_verify()?;
    println!(
        "ok={} checked_events={} first_bad_seq={:?}",
        report.ok, report.checked_events, report.first_bad_seq
    );
    if let Some(message) = report.message {
        println!("message: {message}");
    }
    if !report.ok {
        return Err("audit chain verification failed (fail-closed)".to_string());
    }
    Ok(())
}

pub fn policy(client: &Client) -> Result<(), String> {
    let p = client.policy()?;
    println!("id       : {}", p.id);
    println!("active   : {}", p.active);
    println!("version  : {:?}", p.version);
    if let Some(body) = p.body {
        println!("body     : {body}");
    }
    Ok(())
}
