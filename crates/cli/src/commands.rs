//! One-shot commands. Plain text output so output is pipeable.

use std::fs;
use std::io::Write;
use std::path::Path;

use base64::Engine as _;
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

fn is_valid_audit_key(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let is_hex =
        trimmed.len().is_multiple_of(2) && trimmed.as_bytes().iter().all(|b| b.is_ascii_hexdigit());
    if is_hex {
        return true;
    }
    base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .is_ok()
}

fn env_nonblank(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn validate_doctor_admin_credentials(gateway: &GatewaySection, problems: &mut Vec<String>) {
    // SCOPEGATE_ADMIN_TOKEN overrides admin_token_sha256 while preserving any
    // labeled [[gateway.admin_credentials]] (matching gateway/src/config.rs).
    let mut single_admin_hash = env_nonblank("SCOPEGATE_ADMIN_TOKEN")
        .map(|v| hex::encode(sha2::Sha256::digest(v.as_bytes())));
    if single_admin_hash.is_none() {
        if let Some(raw) = gateway.admin_token_sha256.as_deref() {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                if trimmed.len() != 64 || !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
                    problems
                        .push("invalid admin_token_sha256: expected 64 hex characters".to_string());
                } else {
                    single_admin_hash = Some(trimmed.to_ascii_lowercase());
                }
            }
        }
    }

    let mut creds_valid = false;
    if let Some(creds) = gateway.admin_credentials.as_ref() {
        if !creds.is_empty() {
            let mut seen_labels = std::collections::BTreeSet::new();
            let mut seen_digests = std::collections::BTreeSet::new();
            creds_valid = true;
            for cred in creds {
                let label = cred.label.trim();
                if label.is_empty() || label.chars().any(|c| c.is_control() || c.is_whitespace()) {
                    problems.push(
                        "invalid admin credential label: must be non-empty without whitespace/control"
                            .to_string(),
                    );
                    creds_valid = false;
                }
                let hash = cred.token_sha256.trim();
                if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
                    problems.push(format!(
                        "invalid admin token_sha256 for credential '{label}': expected 64 hex characters"
                    ));
                    creds_valid = false;
                }
                if !seen_labels.insert(label.to_ascii_lowercase()) {
                    problems.push(format!("duplicate admin credential label '{label}'"));
                    creds_valid = false;
                }
                if !seen_digests.insert(hash.to_ascii_lowercase()) {
                    problems.push(format!(
                        "duplicate admin token_sha256 for credential '{label}': distinct labels must not share a token"
                    ));
                    creds_valid = false;
                }
            }
            if let Some(ref single_hash) = single_admin_hash {
                if seen_labels.contains("admin") {
                    problems.push(
                        "conflicting admin credential label 'admin': cannot combine labeled credential 'admin' with admin_token_sha256 / SCOPEGATE_ADMIN_TOKEN"
                            .to_string(),
                    );
                    creds_valid = false;
                }
                if seen_digests.contains(single_hash) {
                    problems.push(
                        "conflicting admin credential token_sha256: admin_token_sha256 / SCOPEGATE_ADMIN_TOKEN matches a labeled credential in [[gateway.admin_credentials]]"
                            .to_string(),
                    );
                    creds_valid = false;
                }
            }
        }
    }

    if single_admin_hash.is_none() && !creds_valid {
        problems
            .push("admin_token_sha256 not set: /v1/* admin plane is unauthenticated".to_string());
    }
}

fn validate_doctor_audit(gateway: &GatewaySection, problems: &mut Vec<String>) {
    // Gateway decodes any non-blank file audit_key during config build before env overrides.
    let file_key_valid = match gateway
        .audit_key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
    {
        Some(k) => {
            if is_valid_audit_key(k) {
                true
            } else {
                problems.push("invalid audit_key: expected hex or valid base64".to_string());
                false
            }
        }
        None => false,
    };

    // Apply non-blank GATEWAY_AUDIT_ALGORITHM override before normalizing (trim/lowercase, blank -> sha256).
    let audit_algo = env_nonblank("GATEWAY_AUDIT_ALGORITHM")
        .or_else(|| gateway.audit_algorithm.clone())
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());

    match audit_algo.as_deref().unwrap_or("sha256") {
        "sha256" => {}
        "fnv1a64" => {
            problems.push("audit_algorithm=fnv1a64: non-cryptographic hash chain".to_string());
        }
        "hmac-sha256" => {
            let env_key_valid = env_nonblank("GATEWAY_AUDIT_KEY")
                .map(|v| is_valid_audit_key(&v))
                .unwrap_or(false);
            if !env_key_valid && !file_key_valid {
                problems.push(
                    "audit_algorithm=\"hmac-sha256\" requires non-empty valid audit_key"
                        .to_string(),
                );
            }
        }
        other => {
            problems.push(format!(
                "unsupported audit_algorithm {other:?}; expected sha256, fnv1a64, or hmac-sha256"
            ));
        }
    }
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
    validate_doctor_admin_credentials(&gateway, &mut problems);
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
    validate_doctor_audit(&gateway, &mut problems);
    // Cedar policy options are mutually exclusive (blank values count as unset; non-blank env overrides file).
    let cedar_inline =
        env_nonblank("GATEWAY_CEDAR_POLICY").or_else(|| gateway.cedar_policy.clone());
    let cedar_path =
        env_nonblank("GATEWAY_CEDAR_POLICY_PATH").or_else(|| gateway.cedar_policy_path.clone());
    let has_cedar_inline = cedar_inline
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let has_cedar_path = cedar_path
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    if has_cedar_inline && has_cedar_path {
        problems.push("cedar_policy and cedar_policy_path are mutually exclusive".to_string());
    }
    // Request timeout, body size, and concurrency limits must be nonzero.
    if gateway.request_timeout_secs == Some(0) {
        problems.push("request_timeout_secs must be greater than 0".to_string());
    }
    if gateway.max_body_bytes == Some(0) {
        problems.push("max_body_bytes must be greater than 0".to_string());
    }
    // Parsable GATEWAY_MAX_CONCURRENT_REQUESTS overrides file; unparsable values are ignored.
    let max_concurrent = env_nonblank("GATEWAY_MAX_CONCURRENT_REQUESTS")
        .and_then(|v| v.parse::<usize>().ok())
        .or(gateway.max_concurrent_requests);
    if max_concurrent == Some(0) {
        problems.push("max_concurrent_requests must be greater than 0".to_string());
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
