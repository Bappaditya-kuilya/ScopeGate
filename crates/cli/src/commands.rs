//! One-shot commands. Plain text output so output is pipeable.

use std::fs;
use std::io::Write;
use std::path::Path;

use scopegate_core::config_schema::{FileConfig, GatewaySection};
use scopegate_core::token::{
    biscuit_adapter::BiscuitTokenEngine, Attenuation, Budget, Expiry, RevocationId, Scope,
    TaskToken, VerificationContext,
};
use serde_json::Value;
use sha2::Digest;

use crate::client::Client;
use crate::model::VerifyReport;

fn root_dir() -> std::path::PathBuf {
    std::env::var("HOME")
        .map(|h| std::path::PathBuf::from(h).join(".scopegate"))
        .unwrap_or_else(|_| std::path::PathBuf::from(".scopegate"))
}

/// Resolve the root private key path for offline token commands.
/// Precedence: explicit `--key` > `SCOPEGATE_ROOT_KEY` > config `root_key_path`
/// > `./.scopegate/root.key` (if present) > `$HOME/.scopegate/root.key`.
fn resolve_key_path(explicit: Option<&str>) -> std::path::PathBuf {
    if let Some(p) = explicit {
        return std::path::PathBuf::from(p);
    }
    if let Ok(p) = std::env::var("SCOPEGATE_ROOT_KEY") {
        if !p.trim().is_empty() {
            return std::path::PathBuf::from(p);
        }
    }
    let cfg_path = std::env::var("SCOPEGATE_CONFIG")
        .or_else(|_| std::env::var("GATEWAY_CONFIG"))
        .unwrap_or_else(|_| "scopegate.toml".to_string());
    if let Ok(text) = fs::read_to_string(&cfg_path) {
        if let Ok(file) = toml::from_str::<FileConfig>(&text) {
            if let Some(p) = file.gateway.root_key_path {
                if !p.trim().is_empty() {
                    return std::path::PathBuf::from(p);
                }
            }
        }
    }
    let cwd_default = std::path::PathBuf::from(".scopegate/root.key");
    if cwd_default.exists() {
        return cwd_default;
    }
    root_dir().join("root.key")
}

fn read_root_key(path: &Path) -> Result<biscuit_auth::PrivateKey, String> {
    let bytes = fs::read(path).map_err(|e| format!("cannot read root key {path:?}: {e}"))?;
    biscuit_auth::PrivateKey::from_bytes(&bytes, biscuit_auth::Algorithm::Ed25519)
        .map_err(|e| format!("invalid root key: {e:?}"))
}

fn create_temp_path(target: &Path) -> Result<std::path::PathBuf, String> {
    let mut suffix = [0u8; 8];
    getrandom::getrandom(&mut suffix).map_err(|e| format!("failed to read OS randomness: {e}"))?;
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid target path {}", target.display()))?;
    let tmp_name = format!(".{name}.tmp.{}", hex::encode(suffix));
    Ok(match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => std::path::PathBuf::from(tmp_name),
    })
}

fn ensure_parent_dir(path: &Path, label: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("cannot create {label} dir: {e}"))?;
        }
    }
    Ok(())
}

fn write_temp_file(path: &Path, contents: &[u8], secret_mode: bool) -> Result<(), String> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if secret_mode {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = secret_mode;

    let mut file = opts
        .open(path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    file.write_all(contents)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("cannot sync {}: {e}", path.display()))?;
    #[cfg(unix)]
    if secret_mode {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = file
            .metadata()
            .map_err(|e| format!("cannot stat {}: {e}", path.display()))?
            .permissions();
        perms.set_mode(0o600);
        fs::set_permissions(path, perms)
            .map_err(|e| format!("cannot set key perms on {}: {e}", path.display()))?;
    }
    Ok(())
}

fn path_exists_or_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn place_new_file(tmp: &Path, target: &Path) -> Result<(), String> {
    fs::hard_link(tmp, target).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            format!(
                "refusing to overwrite existing file: {} (re-run with --force to replace)",
                target.display()
            )
        } else {
            format!("cannot place {}: {e}", target.display())
        }
    })?;
    let _ = fs::remove_file(tmp);
    Ok(())
}

fn replace_file(tmp: &Path, target: &Path) -> Result<(), String> {
    #[cfg(windows)]
    if path_exists_or_symlink(target) {
        fs::remove_file(target).map_err(|e| format!("cannot replace {}: {e}", target.display()))?;
    }
    fs::rename(tmp, target).map_err(|e| format!("cannot place {}: {e}", target.display()))
}

fn generate_admin_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes)
        .map_err(|e| format!("failed to read OS randomness for admin token: {e}"))?;
    Ok(hex::encode(bytes))
}

pub fn init(config: &str, key_path: &str) -> Result<(), String> {
    init_with_options(config, key_path, false)
}

pub fn init_with_options(config: &str, key_path: &str, force: bool) -> Result<(), String> {
    let config_path = Path::new(config);
    let key_path = Path::new(key_path);

    if config_path == key_path {
        return Err("config path and key path must be different files".to_string());
    }
    if config_path.is_dir() {
        return Err(format!("config path {config} is a directory"));
    }
    if key_path.is_dir() {
        return Err(format!("key path {} is a directory", key_path.display()));
    }

    if !force {
        let existing: Vec<String> = [config_path, key_path]
            .into_iter()
            .filter(|p| path_exists_or_symlink(p))
            .map(|p| p.display().to_string())
            .collect();
        if !existing.is_empty() {
            return Err(format!(
                "refusing to overwrite existing file(s): {} (re-run with --force to replace)",
                existing.join(", ")
            ));
        }
    }

    let key = biscuit_auth::PrivateKey::new();
    let pub_hex = hex::encode(key.public().to_bytes());
    let admin_token = generate_admin_token()?;
    let admin_sha = hex::encode(sha2::Sha256::digest(admin_token.as_bytes()).as_slice());

    let file_config = FileConfig {
        gateway: GatewaySection {
            listen_addr: Some("127.0.0.1:8080".to_string()),
            admin_listen_addr: Some("127.0.0.1:8081".to_string()),
            admin_token_sha256: Some(admin_sha),
            biscuit_root_public_key: Some(pub_hex),
            store_backend: Some("sqlite_wal".to_string()),
            database_url: Some("sqlite://./.scopegate/scopegate.db".to_string()),
            fail_closed: Some(true),
            require_token_scope_for_action: Some(true),
            audit_algorithm: Some("sha256".to_string()),
            root_key_path: Some(key_path.to_string_lossy().into_owned()),
            ..Default::default()
        },
        ..Default::default()
    };
    let toml = toml::to_string(&file_config).map_err(|e| format!("serialize config: {e}"))?;

    ensure_parent_dir(key_path, "key")?;
    ensure_parent_dir(config_path, "config")?;

    let key_tmp = create_temp_path(key_path)?;
    let cfg_tmp = create_temp_path(config_path)?;

    if let Err(e) = write_temp_file(&key_tmp, &key.to_bytes(), true) {
        let _ = fs::remove_file(&key_tmp);
        return Err(e);
    }
    if let Err(e) = write_temp_file(&cfg_tmp, toml.as_bytes(), false) {
        let _ = fs::remove_file(&key_tmp);
        let _ = fs::remove_file(&cfg_tmp);
        return Err(e);
    }

    let prev_key_bytes = if force && key_path.is_file() {
        fs::read(key_path).ok()
    } else {
        None
    };

    let place_key = if force {
        replace_file(&key_tmp, key_path)
    } else {
        place_new_file(&key_tmp, key_path)
    };
    if let Err(e) = place_key {
        let _ = fs::remove_file(&key_tmp);
        let _ = fs::remove_file(&cfg_tmp);
        return Err(e);
    }

    let place_cfg = if force {
        replace_file(&cfg_tmp, config_path)
    } else {
        place_new_file(&cfg_tmp, config_path)
    };
    if let Err(e) = place_cfg {
        let _ = fs::remove_file(&cfg_tmp);
        if let Some(prev) = prev_key_bytes {
            if let Ok(rollback_tmp) = create_temp_path(key_path) {
                if write_temp_file(&rollback_tmp, &prev, true).is_ok() {
                    let _ = replace_file(&rollback_tmp, key_path);
                } else {
                    let _ = fs::remove_file(&rollback_tmp);
                }
            }
        } else {
            let _ = fs::remove_file(key_path);
        }
        return Err(e);
    }

    println!("init: wrote {config}");
    println!("init: wrote {} (mode 0600)", key_path.display());
    println!("ADMIN_TOKEN={admin_token}  (store it now — shown once)");
    Ok(())
}

pub fn token_issue(agent: &str, scope: &str, ttl_secs: u64, max_calls: u32) -> Result<(), String> {
    token_issue_with_key(agent, scope, ttl_secs, max_calls, None)
}

fn sanitize_agent(agent: &str) -> String {
    let cleaned: String = agent
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "agent".to_string()
    } else {
        cleaned
    }
}

fn validate_issue_scope(scope: &str) -> Result<(), String> {
    let parsed = Scope::new(scope);
    let spec = parsed.parse().ok_or_else(|| {
        format!(
            "invalid scope \"{scope}\": expected action or action:resource-glob (e.g. tools/call:gateway.health)"
        )
    })?;
    if !scopegate_core::token::is_known_action(&spec.action) {
        return Err(format!(
            "invalid scope \"{scope}\": unknown action \"{}\"; scope must be an MCP action or action:resource-glob (for a tool use e.g. tools/call:{scope})",
            spec.action
        ));
    }
    Ok(())
}

pub fn token_issue_with_key(
    agent: &str,
    scope: &str,
    ttl_secs: u64,
    max_calls: u32,
    key_path: Option<&str>,
) -> Result<(), String> {
    validate_issue_scope(scope)?;
    let key_path = resolve_key_path(key_path);
    let key = read_root_key(&key_path)?;
    let engine = BiscuitTokenEngine::new(key);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("clock: {e}"))?
        .as_secs();
    let revocation_id = format!(
        "{}-{}",
        sanitize_agent(agent),
        uuid::Uuid::new_v4().simple()
    );
    let token = TaskToken::new(
        RevocationId::new(revocation_id),
        vec![Scope::new(scope)],
        Budget::limited(max_calls),
        Some(Expiry(now + ttl_secs)),
    );
    let encoded = engine
        .issue(&token)
        .map_err(|e| format!("issue failed: {e:?}"))?;
    println!("{encoded}");
    eprintln!("granted scope: {scope}");
    Ok(())
}

pub fn token_attenuate(
    parent: &str,
    scope: &str,
    max_calls: u32,
    ttl_secs: u64,
) -> Result<(), String> {
    token_attenuate_with_key(parent, scope, max_calls, ttl_secs, None)
}

pub fn token_attenuate_with_key(
    parent: &str,
    scope: &str,
    max_calls: u32,
    ttl_secs: u64,
    key_path: Option<&str>,
) -> Result<(), String> {
    validate_issue_scope(scope)?;
    let key_path = resolve_key_path(key_path);
    let key = read_root_key(&key_path)?;
    let engine = BiscuitTokenEngine::verifier(key.public());

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("clock: {e}"))?
        .as_secs();
    let child_rev = RevocationId::new(format!("child-{}", uuid::Uuid::new_v4().simple()));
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
    eprintln!("granted scope: {scope}");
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
    token_inspect_with_key(token, None)
}

pub fn token_inspect_with_key(token: &str, key_path: Option<&str>) -> Result<(), String> {
    let key_path = resolve_key_path(key_path);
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

/// Error for an audit reply whose chain did not verify, with the gateway's reason.
fn unverified_chain_error(verification: Option<VerifyReport>) -> String {
    let base = "audit chain verification failed (fail-closed)";
    match verification.and_then(|v| v.message) {
        Some(reason) if !reason.trim().is_empty() && reason != base => format!("{base}: {reason}"),
        _ => base.to_string(),
    }
}

/// Print recent events, then fail unless the gateway verified the audit chain.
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
    if !view.chain_verified {
        return Err(unverified_chain_error(view.verification));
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

fn is_loopback_addr(addr: &str) -> bool {
    addr.starts_with("127.0.0.1") || addr.starts_with("localhost") || addr.starts_with("[::1]")
}

/// Validate config using the gateway's own schema and fail nonzero on unsafe settings.
pub fn doctor(config: &str) -> Result<(), String> {
    let contents = fs::read_to_string(config).map_err(|e| format!("cannot read {config}: {e}"))?;
    let parsed: FileConfig =
        toml::from_str(&contents).map_err(|e| format!("invalid config {config}: {e}"))?;
    let gateway = parsed.gateway;

    let mut problems: Vec<String> = Vec::new();

    // fail_closed must be true (or unset defaults true).
    if gateway.fail_closed == Some(false) {
        problems.push("fail_closed=false: gateway will not deny on errors".to_string());
    }
    // dry_run must not be true in production.
    if gateway.dry_run == Some(true) {
        problems.push("dry_run=true: denials are only logged, not enforced".to_string());
    }
    // require_token_scope_for_action must be true.
    if gateway.require_token_scope_for_action == Some(false) {
        problems.push(
            "require_token_scope_for_action=false: tokens not required for calls".to_string(),
        );
    }
    // Admin token must be configured via file or env.
    let admin_token_set = gateway
        .admin_token_sha256
        .as_deref()
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
        || gateway
            .admin_credentials
            .as_ref()
            .map(|creds| {
                !creds.is_empty()
                    && creds
                        .iter()
                        .all(|c| !c.label.trim().is_empty() && !c.token_sha256.trim().is_empty())
            })
            .unwrap_or(false)
        || std::env::var("SCOPEGATE_ADMIN_TOKEN")
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
    if !admin_token_set {
        problems
            .push("admin_token_sha256 not set: /v1/* admin plane is unauthenticated".to_string());
    }
    // Bind address must be loopback.
    if let Some(addr) = gateway.listen_addr.as_deref() {
        if !is_loopback_addr(addr) {
            problems.push(format!(
                "listen_addr={addr}: not loopback; admin API may be reachable on network"
            ));
        }
    }
    // Admin listen addr must be loopback.
    if let Some(addr) = gateway.admin_listen_addr.as_deref() {
        if !is_loopback_addr(addr) {
            problems.push(format!(
                "admin_listen_addr={addr}: not loopback; admin API may be reachable on network"
            ));
        }
    }
    // Audit algorithm should be sha256.
    if gateway.audit_algorithm.as_deref() == Some("fnv") {
        problems.push("audit_algorithm=fnv: non-cryptographic hash chain".to_string());
    }

    if problems.is_empty() {
        println!("doctor: {config} is safe (fail-closed)");
        Ok(())
    } else {
        println!("doctor: {config} is UNSAFE:");
        for p in &problems {
            println!("  - {p}");
        }
        Err(format!("doctor found {} unsafe setting(s)", problems.len()))
    }
}

/// Run a blocked-attack demo flow against a running gateway.
pub fn demo(url: &str, token_env: &str) -> Result<(), String> {
    println!("demo: ScopeGate blocked-attack flow against {url}");

    // 1. Health check (public, no auth required).
    let health = Client::new(url, None)
        .health()
        .map_err(|e| format!("healthz check failed: {e}"))?;
    println!("  [1/4] /healthz -> {} (public, OK)", health.status);

    // 2. Readiness check (public).
    let ready = Client::new(url, None)
        .ready()
        .map_err(|e| format!("readyz check failed: {e}"))?;
    println!(
        "  [2/4] /readyz -> {} ({})",
        if ready.ready { "yes" } else { "no" },
        ready.reason.as_deref().unwrap_or("")
    );
    if !ready.ready {
        return Err("gateway is not ready".to_string());
    }

    // 3. Unauthenticated /v1/tasks must be rejected (401).
    let client = Client::new(url, None);
    let payload = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"gateway.health","arguments":{}}});
    let result: Result<crate::model::Envelope<serde_json::Value>, String> =
        client.post_envelope("/v1/tasks", &payload);
    match result {
        Ok(env) => {
            let status = env.fail_closed;
            println!("  [3/4] POST /v1/tasks (no token) -> fail_closed={status}");
            if !status {
                return Err(
                    "demo failed: unauthenticated /v1/tasks was not fail-closed".to_string()
                );
            }
        }
        Err(e) => {
            // HTTP error from client means the gateway rejected it (good for demo).
            println!("  [3/4] POST /v1/tasks (no token) -> HTTP error (expected): {e}");
        }
    }

    // 4. Audit log records decisions (may require admin token; best-effort).
    match client.audit(5) {
        Ok(audit) => {
            println!(
                "  [4/4] /v1/audit -> {} events, chain_verified={}",
                audit.events.len(),
                audit.chain_verified
            );
            if !audit.chain_verified {
                return Err(format!(
                    "demo failed: {}",
                    unverified_chain_error(audit.verification)
                ));
            }
        }
        Err(e) => {
            println!("  [4/4] /v1/audit -> {e} (admin token may be required)");
        }
    }

    let token_set = std::env::var(token_env).is_ok();
    println!("demo: complete. Set {token_env}={token_set} to operate the admin plane.",);
    Ok(())
}
