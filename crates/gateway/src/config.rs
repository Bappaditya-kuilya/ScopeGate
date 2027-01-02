//! Configuration loading from `scopegate.toml`/env with fail-closed defaults.

use base64::Engine as _;
use mcp_pool::{TransportSpec, UpstreamConfig, UpstreamServerConfig};
use scopegate_core::config_schema::{FileConfig, McpUpstreamSection};
use scopegate_core::policy::{PolicyDecision, Rule};
use scopegate_core::rate_limit::Limits;
use scopegate_core::taint::EgressPolicy;
use std::{collections::BTreeMap, fs, path::Path};

/// MCP runtime mode for gateway binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum McpMode {
    #[default]
    Http,
    Stdio,
}

/// Parsed MCP upstream configuration (pool wiring).
#[derive(Debug, Clone)]
pub struct McpUpstreamConfig {
    pub server: UpstreamServerConfig,
    pub pool: UpstreamConfig,
}

/// Store backend selection for gateway runtime wiring (compat field for existing callers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StoreBackend {
    /// Default: in-memory (non-durable, dev/test compatible with existing behavior).
    #[default]
    InMemory,
    /// Durable SQLite (WAL) store via sqlx adapter (S1-oriented).
    SqliteWal,
}

/// Effective store selection hook (includes postgres). `store_backend` remains a
/// compatibility projection for existing runtime wiring.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StoreSelection {
    #[default]
    InMemory,
    SqliteWal,
    Postgres,
}

impl StoreSelection {
    pub fn is_durable(self) -> bool {
        !matches!(self, Self::InMemory)
    }
}

/// Hooks for optional runtime state integrations (fail-closed defaults).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeIntegrationHooks {
    /// Attempt to persist lifecycle audit entries via configured store (async callers).
    pub persist_audit_events: bool,
    /// Sync revoked token ids from store revocation records when available.
    pub sync_revocations_from_store: bool,
    /// Enable approval store integration hooks where callers/state support them.
    pub use_approval_store: bool,
    /// Enable in-memory rate-limit/budget tracker state when limits are configured.
    pub enable_rate_limit_state: bool,
    /// Persist rate/budget tracker snapshots to durable store when rate-limit state is enabled.
    /// Defaults to true for backward-compatible fail-closed restart behavior; set false to keep
    /// rate-limit state in-memory only (no restart recovery).
    pub persist_rate_limit_state: bool,
    /// Enable broker credential injection in lifecycle when secret refs are present.
    pub enable_broker_injection: bool,
}

/// Configuration for the credential broker (secret resolution and injection).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
pub struct BrokerConfig {
    /// Prefix prepended to environment variable names when resolving `env:` refs.
    /// Example: `env_prefix = "SG_"` makes `env:DB_PASS` resolve from `SG_DB_PASS`.
    pub env_prefix: Option<String>,
    /// Base directory for resolving `file:` refs. Relative paths are joined with this directory.
    /// Example: `file_dir = "/etc/secrets"` makes `file:api_key` resolve from `/etc/secrets/api_key`.
    pub file_dir: Option<String>,
    /// HTTP vault URL for resolving `vault:` refs (http or https; https certificates are verified via rustls).
    /// Example: `vault_url = "http://vault:8200/v1/secret/data/myapp"`.
    pub vault_url: Option<String>,
    /// JSON field to extract from the vault HTTP response body.
    /// Defaults to `"value"`.
    pub vault_field: Option<String>,
    /// Timeout in milliseconds for vault HTTP requests.
    /// Defaults to `2000`.
    pub vault_timeout_ms: Option<u64>,
}

impl BrokerConfig {
    pub fn vault_field(&self) -> &str {
        self.vault_field.as_deref().unwrap_or("value")
    }
    pub fn vault_timeout_ms(&self) -> u64 {
        self.vault_timeout_ms.unwrap_or(2000)
    }
}

impl Default for RuntimeIntegrationHooks {
    fn default() -> Self {
        Self {
            persist_audit_events: false,
            sync_revocations_from_store: false,
            use_approval_store: false,
            enable_rate_limit_state: true,
            persist_rate_limit_state: true,
            enable_broker_injection: true,
        }
    }
}

/// Gateway runtime/configuration knobs. Fail-closed by default.
#[derive(Debug, Clone)]
pub struct GatewayConfig {
    pub rules: Vec<Rule>,
    pub revoked_token_ids: Vec<String>,
    pub egress_policy: EgressPolicy,
    pub require_token_scope_for_action: bool,
    pub fail_closed: bool,
    /// Optional bind address override (parsed by main/server callers).
    pub listen_addr: Option<String>,
    /// Optional admin bind address override (parsed by main/server callers).
    /// Admin listener serves /v1/* and /metrics; defaults to 127.0.0.1:8081.
    pub admin_listen_addr: Option<String>,
    /// MCP upstreams for front→pool→upstream dispatch.
    pub mcp_upstreams: Vec<McpUpstreamConfig>,
    /// Default upstream id when request does not specify one.
    pub mcp_default_upstream: Option<String>,
    /// Runtime mode for `gateway` binary.
    pub mcp_mode: McpMode,
    /// Store backend to wire in `gateway` main/runtime entrypoints (compat projection).
    pub store_backend: StoreBackend,
    /// Effective store selection hook (sqlite/postgres).
    pub store_selection: StoreSelection,
    /// Store/database URL for durable backends (e.g. sqlite/postgres URL).
    pub store_database_url: Option<String>,
    /// Optional Redis URL (`redis://host:6379`) for opt-in pub/sub fan-out of
    /// gateway SSE events across processes (observability only, never
    /// enforcement). `None` (default) disables fan-out entirely.
    pub redis_url: Option<String>,
    /// Runtime integration hooks for store/audit/approval/revocation/rate-limit state.
    pub runtime_hooks: RuntimeIntegrationHooks,
    /// Optional rate/budget limits for in-memory tracker state initialization.
    pub rate_limits: Limits,
    /// Preview mode: policy/token denials are audited/streamed as "would-deny" but allowed.
    /// Defaults to false (enforce). Non-policy errors still fail closed.
    pub dry_run: bool,
    /// Store health poll interval (secs) for degraded-mode detection; 0 disables the poller.
    pub health_poll_interval_secs: u64,
    /// Approval store poll interval (secs) for cross-node eviction replay; 0 disables the poller.
    pub approval_poll_interval_secs: u64,
    /// Trusted Biscuit root public key (hex or base64) for encoded-token verification.
    /// Gateway never holds the private key; encoded issuance/attenuation is verification-only.
    pub biscuit_root_public_key: Option<String>,
    /// Optional key id label for the configured root public key (observability only).
    pub biscuit_root_public_key_kid: Option<String>,
    /// Optional Cedar policy source as inline text. Mutually exclusive with `cedar_policy_path`.
    /// When set, compiled and used by CedarPolicyEngine; otherwise local rules are used.
    pub cedar_policy: Option<String>,
    /// Optional path to Cedar policy file. Mutually exclusive with `cedar_policy`.
    /// When set, loaded and compiled by CedarPolicyEngine; otherwise local rules are used.
    pub cedar_policy_path: Option<String>,
    /// Audit hash algorithm: "sha256" (default, SHA-256, tamper-evidence only) or "fnv" (FNV-1a 64-bit, legacy).
    /// "sha256" requires the `sha2` feature and is NOT a cryptographic sign-off — it provides tamper
    /// evidence when the published anchor is kept where the chain writer cannot rewrite it.
    /// See scopegate_core::audit module docs for limits.
    pub audit_algorithm: Option<String>,
    /// Decoded key material for keyed (HMAC-SHA256) audit signatures. Held in
    /// memory only for the process lifetime; never written to the audit log or
    /// logged. Required when `audit_algorithm = "hmac-sha256"`.
    pub audit_key: Option<Vec<u8>>,
    /// Per-request deadline in seconds; defaults to 30s when not configured.
    pub request_timeout_secs: u64,
    /// Maximum request body size in bytes; defaults to 1 MiB.
    pub max_body_bytes: usize,
    /// Maximum concurrent in-flight requests; `None` means unlimited.
    pub max_concurrent_requests: Option<usize>,
    /// SHA-256 hex digest of the admin bearer token required for all `/v1/*` admin API calls.
    /// Set via `SCOPEGATE_ADMIN_TOKEN` env var. When `None`, all `/v1/*` admin routes fail closed
    /// with 503 unless bound to loopback only (startup guard). Never stored plaintext.
    pub admin_token_sha256: Option<String>,
    /// Labeled admin credentials (`[[gateway.admin_credentials]]`). Each label is the
    /// authenticated identity used for approval resolution and accountability.
    pub admin_credentials: Vec<AdminCredentialConfig>,
    /// Credential broker configuration for secret resolution and injection.
    pub broker: BrokerConfig,
    /// Enable Prometheus-style hot-path metrics emission at `/metrics`.
    /// Defaults to true.
    pub metrics_enabled: bool,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            revoked_token_ids: Vec::new(),
            egress_policy: EgressPolicy::RequireApprovalOnConflict,
            require_token_scope_for_action: true,
            fail_closed: true,
            listen_addr: None,
            admin_listen_addr: None,
            mcp_upstreams: Vec::new(),
            mcp_default_upstream: None,
            mcp_mode: McpMode::Http,
            store_backend: StoreBackend::InMemory,
            store_selection: StoreSelection::InMemory,
            store_database_url: None,
            redis_url: None,
            runtime_hooks: RuntimeIntegrationHooks::default(),
            rate_limits: Limits::default(),
            dry_run: false,
            health_poll_interval_secs: 5,
            approval_poll_interval_secs: 10,
            biscuit_root_public_key: None,
            biscuit_root_public_key_kid: None,
            cedar_policy: None,
            cedar_policy_path: None,
            audit_algorithm: Some("sha256".to_string()),
            audit_key: None,
            request_timeout_secs: 30,
            max_body_bytes: 1_048_576,
            max_concurrent_requests: None,
            admin_token_sha256: None,
            admin_credentials: Vec::new(),
            broker: BrokerConfig::default(),
            metrics_enabled: true,
        }
    }
}

/// A labeled admin bearer credential (digest only; raw token never stored).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminCredentialConfig {
    pub label: String,
    pub token_sha256: String,
}

impl GatewayConfig {
    /// Effective admin credentials: all configured labeled credentials
    /// (`[[gateway.admin_credentials]]`) plus the single admin token
    /// (`admin_token_sha256` / `SCOPEGATE_ADMIN_TOKEN`) under label `admin`
    /// when configured. Preserving both ensures setting `SCOPEGATE_ADMIN_TOKEN`
    /// never silently erases labeled principals.
    pub fn effective_admin_credentials(&self) -> Vec<AdminCredentialConfig> {
        let mut creds = self.admin_credentials.clone();
        if let Some(hash) = self
            .admin_token_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            creds.push(AdminCredentialConfig {
                label: "admin".to_string(),
                token_sha256: hash.to_ascii_lowercase(),
            });
        }
        creds
    }

    pub fn with_rules(mut self, rules: Vec<Rule>) -> Self {
        self.rules = rules;
        self
    }
    pub fn with_revoked(mut self, revoked: Vec<String>) -> Self {
        self.revoked_token_ids = revoked;
        self
    }
    pub fn with_egress_policy(mut self, policy: EgressPolicy) -> Self {
        self.egress_policy = policy;
        self
    }
    pub fn with_store_selection(
        mut self,
        selection: StoreSelection,
        database_url: Option<String>,
    ) -> Self {
        self.set_store_selection(selection, database_url);
        self
    }
    pub fn with_rate_limits(mut self, limits: Limits) -> Self {
        self.rate_limits = limits;
        self
    }

    /// Set effective store selection and keep compatibility `store_backend` in sync.
    /// Postgres selection is represented as durable in compat field to preserve fail-closed
    /// startup behavior in existing wiring.
    pub fn set_store_selection(&mut self, selection: StoreSelection, database_url: Option<String>) {
        self.store_selection = selection;
        self.store_backend = match selection {
            StoreSelection::InMemory => StoreBackend::InMemory,
            StoreSelection::SqliteWal | StoreSelection::Postgres => StoreBackend::SqliteWal,
        };
        if database_url.is_some() {
            self.store_database_url = database_url;
        }
    }

    pub fn is_postgres_selected(&self) -> bool {
        matches!(self.store_selection, StoreSelection::Postgres)
    }
}

fn parse_decision(s: &str) -> PolicyDecision {
    match s.to_ascii_lowercase().as_str() {
        "permit" | "allow" => PolicyDecision::Permit,
        "require_approval" | "approval" => PolicyDecision::RequireApproval,
        _ => PolicyDecision::Forbid,
    }
}

fn parse_egress(s: &str) -> EgressPolicy {
    match s.to_ascii_lowercase().as_str() {
        "block" | "block_on_conflict" => EgressPolicy::BlockOnConflict,
        "require_approval" | "require_approval_on_conflict" => {
            EgressPolicy::RequireApprovalOnConflict
        }
        _ => EgressPolicy::RequireApprovalOnConflict, // fail-closed default
    }
}

fn parse_mode(s: &str) -> McpMode {
    match s.to_ascii_lowercase().as_str() {
        "stdio" => McpMode::Stdio,
        _ => McpMode::Http,
    }
}

fn parse_store_selection(s: &str) -> StoreSelection {
    match s.to_ascii_lowercase().as_str() {
        "sqlite" | "sqlite_wal" | "sqlite-wal" | "sqlite3" => StoreSelection::SqliteWal,
        "postgres" | "postgresql" | "pg" => StoreSelection::Postgres,
        "memory" | "inmemory" | "in_memory" | "in-memory" => StoreSelection::InMemory,
        _ => StoreSelection::InMemory, // fail closed to safe/default behavior
    }
}

fn upstream_from_section(sec: &McpUpstreamSection) -> Option<McpUpstreamConfig> {
    let mut map = BTreeMap::new();
    let transport = sec.transport.clone().unwrap_or_else(|| {
        if sec.program.is_some() {
            "stdio"
        } else {
            "http"
        }
        .to_string()
    });
    map.insert("transport".into(), transport);
    if let Some(v) = &sec.endpoint {
        map.insert("endpoint".into(), v.clone());
        map.insert("url".into(), v.clone());
    }
    if let Some(v) = &sec.url {
        map.insert("url".into(), v.clone());
    }
    if let Some(v) = &sec.program {
        map.insert("program".into(), v.clone());
    }
    if let Some(v) = &sec.cwd {
        map.insert("cwd".into(), v.clone());
    }
    if let Some(v) = &sec.auth_profile {
        map.insert("auth_profile".into(), v.clone());
    }
    for (k, v) in &sec.env {
        map.insert(format!("env.{k}"), v.clone());
    }
    for (k, v) in &sec.headers {
        map.insert(format!("header.{k}"), v.clone());
    }
    let mut server = UpstreamServerConfig::from_config_map(&sec.id, &map).ok()?;
    if let TransportSpec::Stdio(stdio) = &mut server.transport_spec {
        // TOML already separates arguments. The map's CSV parser would split and trim them.
        stdio.args.clone_from(&sec.args);
    }
    let mut pool = UpstreamConfig::default();
    if let Some(v) = sec.max_leases {
        pool.max_leases = v.max(1);
        pool.concurrency.max_leases = v.max(1);
    }
    if let Some(v) = sec.max_retries {
        pool.max_retries = v;
        pool.retry.max_retries = v;
    }
    Some(McpUpstreamConfig { server, pool })
}

fn env_truthy(v: &str) -> bool {
    !matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off"
    )
}

/// Parse a Biscuit root public key from hex (64 hex chars) or base64 (standard/url-safe).
/// Gateway is verification-only: private keys are intentionally not accepted here.
pub fn parse_biscuit_public_key(raw: &str) -> Result<biscuit_auth::PublicKey, String> {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine as _;

    let raw = raw.trim();
    if raw.is_empty() {
        return Err("empty biscuit root public key".into());
    }
    let bytes = if raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(raw).map_err(|e| format!("invalid hex public key: {e}"))?
    } else {
        STANDARD
            .decode(raw)
            .or_else(|_| URL_SAFE_NO_PAD.decode(raw))
            .map_err(|e| format!("invalid base64 public key: {e}"))?
    };
    biscuit_auth::PublicKey::from_bytes(&bytes, biscuit_auth::Algorithm::Ed25519)
        .map_err(|e| format!("invalid ed25519 public key: {e}"))
}

#[derive(Debug, Clone, Copy, Default)]
struct ExplicitRuntimeHooks {
    persist_audit_events: bool,
    sync_revocations_from_store: bool,
    use_approval_store: bool,
}

fn apply_live_proof_runtime_hook_defaults(cfg: &mut GatewayConfig, explicit: ExplicitRuntimeHooks) {
    if !cfg.store_selection.is_durable() {
        return;
    }
    // Durable sqlite/postgres live-proof flows require store-backed audit/approval/revocation hooks.
    // Enable by default only when not explicitly configured (fail-closed-compatible defaults).
    if !explicit.persist_audit_events {
        cfg.runtime_hooks.persist_audit_events = true;
    }
    if !explicit.sync_revocations_from_store {
        cfg.runtime_hooks.sync_revocations_from_store = true;
    }
    if !explicit.use_approval_store {
        cfg.runtime_hooks.use_approval_store = true;
    }
}

fn apply_env(mut cfg: GatewayConfig, file_explicit_hooks: ExplicitRuntimeHooks) -> GatewayConfig {
    if let Ok(v) = std::env::var("GATEWAY_FAIL_CLOSED") {
        cfg.fail_closed = env_truthy(&v);
    }
    if let Ok(v) = std::env::var("GATEWAY_REQUIRE_TOKEN_SCOPE") {
        cfg.require_token_scope_for_action = env_truthy(&v);
    }
    if let Ok(v) = std::env::var("GATEWAY_EGRESS_POLICY") {
        cfg.egress_policy = parse_egress(&v);
    }
    if let Ok(v) = std::env::var("GATEWAY_REVOKED_TOKEN_IDS") {
        cfg.revoked_token_ids = v
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Ok(v) = std::env::var("GATEWAY_ADDR") {
        if !v.trim().is_empty() {
            cfg.listen_addr = Some(v);
        }
    }
    if let Ok(v) =
        std::env::var("GATEWAY_REDIS_URL").or_else(|_| std::env::var("SCOPEGATE_REDIS_URL"))
    {
        if !v.trim().is_empty() {
            cfg.redis_url = Some(v);
        }
    }
    if let Ok(v) = std::env::var("GATEWAY_MCP_MODE") {
        cfg.mcp_mode = parse_mode(&v);
    }
    if let Ok(v) = std::env::var("GATEWAY_MCP_DEFAULT_UPSTREAM") {
        if !v.trim().is_empty() {
            cfg.mcp_default_upstream = Some(v);
        }
    }
    if let Ok(v) =
        std::env::var("GATEWAY_STORE_BACKEND").or_else(|_| std::env::var("SCOPEGATE_STORE_BACKEND"))
    {
        if !v.trim().is_empty() {
            let sel = parse_store_selection(&v);
            cfg.set_store_selection(sel, None);
        }
    }
    let mut store_url_from_env = false;
    if let Ok(v) = std::env::var("GATEWAY_STORE_URL")
        .or_else(|_| std::env::var("SCOPEGATE_STORE_URL"))
        .or_else(|_| std::env::var("GATEWAY_DATABASE_URL"))
        .or_else(|_| std::env::var("SCOPEGATE_DATABASE_URL"))
        .or_else(|_| std::env::var("DATABASE_URL"))
    {
        if !v.trim().is_empty() {
            store_url_from_env = true;
            cfg.store_database_url = Some(v.clone());
            // If a durable URL is explicitly provided, prefer inferred durable backend unless overridden.
            if matches!(cfg.store_selection, StoreSelection::InMemory)
                && std::env::var("GATEWAY_STORE_BACKEND").is_err()
                && std::env::var("SCOPEGATE_STORE_BACKEND").is_err()
            {
                cfg.set_store_selection(infer_store_selection_from_url(&v), Some(v));
            }
        }
    }
    // Durable store selection (from file/env/URL inference) should enable sqlite+stdio live-proof hooks
    // by default when neither file nor env explicitly configured them.
    if cfg.store_selection.is_durable() {
        if std::env::var("GATEWAY_PERSIST_AUDIT_EVENTS").is_err()
            && !file_explicit_hooks.persist_audit_events
        {
            cfg.runtime_hooks.persist_audit_events = true;
        }
        if std::env::var("GATEWAY_SYNC_REVOCATIONS_FROM_STORE").is_err()
            && !file_explicit_hooks.sync_revocations_from_store
        {
            cfg.runtime_hooks.sync_revocations_from_store = true;
        }
        if std::env::var("GATEWAY_USE_APPROVAL_STORE").is_err()
            && !file_explicit_hooks.use_approval_store
        {
            cfg.runtime_hooks.use_approval_store = true;
        }
    }
    let _ = store_url_from_env;
    if let Ok(v) = std::env::var("GATEWAY_PERSIST_AUDIT_EVENTS") {
        cfg.runtime_hooks.persist_audit_events = env_truthy(&v);
    }
    if let Ok(v) = std::env::var("GATEWAY_SYNC_REVOCATIONS_FROM_STORE") {
        cfg.runtime_hooks.sync_revocations_from_store = env_truthy(&v);
    }
    if let Ok(v) = std::env::var("GATEWAY_USE_APPROVAL_STORE") {
        cfg.runtime_hooks.use_approval_store = env_truthy(&v);
    }
    if let Ok(v) = std::env::var("GATEWAY_ENABLE_RATE_LIMIT_STATE") {
        cfg.runtime_hooks.enable_rate_limit_state = env_truthy(&v);
    }
    if let Ok(v) = std::env::var("GATEWAY_PERSIST_RATE_LIMIT_STATE") {
        cfg.runtime_hooks.persist_rate_limit_state = env_truthy(&v);
    }
    if let Ok(v) = std::env::var("GATEWAY_ENABLE_BROKER_INJECTION") {
        cfg.runtime_hooks.enable_broker_injection = env_truthy(&v);
    }
    if let Ok(v) = std::env::var("GATEWAY_RATE_LIMIT_PER_TOKEN_CALL_LIMIT") {
        if let Ok(n) = v.trim().parse::<u32>() {
            cfg.rate_limits.per_token_call_limit = Some(n);
        }
    }
    if let Ok(v) = std::env::var("GATEWAY_RATE_LIMIT_PER_TOKEN_BUDGET") {
        if let Ok(n) = v.trim().parse::<u64>() {
            cfg.rate_limits.per_token_budget = Some(n);
        }
    }
    if let Ok(v) = std::env::var("GATEWAY_DRY_RUN") {
        cfg.dry_run = env_truthy(&v);
    }
    if let Ok(v) = std::env::var("GATEWAY_HEALTH_POLL_INTERVAL_SECS")
        .or_else(|_| std::env::var("SCOPEGATE_HEALTH_POLL_INTERVAL_SECS"))
    {
        if let Ok(n) = v.trim().parse::<u64>() {
            cfg.health_poll_interval_secs = n.min(3600);
        }
    }
    if let Ok(v) = std::env::var("GATEWAY_APPROVAL_POLL_INTERVAL_SECS")
        .or_else(|_| std::env::var("SCOPEGATE_APPROVAL_POLL_INTERVAL_SECS"))
    {
        if let Ok(n) = v.trim().parse::<u64>() {
            cfg.approval_poll_interval_secs = n.min(3600);
        }
    }
    if let Ok(v) = std::env::var("GATEWAY_BISCUIT_ROOT_PUBLIC_KEY") {
        if !v.trim().is_empty() {
            cfg.biscuit_root_public_key = Some(v);
        }
    }
    if let Ok(v) = std::env::var("GATEWAY_BISCUIT_ROOT_PUBLIC_KEY_KID") {
        if !v.trim().is_empty() {
            cfg.biscuit_root_public_key_kid = Some(v);
        }
    }
    if let Ok(v) = std::env::var("GATEWAY_CEDAR_POLICY") {
        if !v.trim().is_empty() {
            cfg.cedar_policy = Some(v);
        }
    }
    if let Ok(v) = std::env::var("GATEWAY_CEDAR_POLICY_PATH") {
        if !v.trim().is_empty() {
            cfg.cedar_policy_path = Some(v);
        }
    }
    if let Ok(v) = std::env::var("GATEWAY_AUDIT_ALGORITHM") {
        if !v.trim().is_empty() {
            cfg.audit_algorithm = Some(v.trim().to_lowercase());
        }
    }
    if let Ok(v) = std::env::var("GATEWAY_AUDIT_KEY") {
        if !v.trim().is_empty() {
            // A malformed env key is conservatively ignored (the file-configured
            // key, if any, is kept) rather than silently falling back to no key.
            if let Ok(decoded) = decode_audit_key(&v) {
                cfg.audit_key = Some(decoded);
            }
        }
    }
    if let Ok(v) = std::env::var("GATEWAY_REQUEST_TIMEOUT_SECS") {
        if !v.trim().is_empty() {
            if let Ok(n) = v.trim().parse::<u64>() {
                if n > 0 {
                    cfg.request_timeout_secs = n;
                }
            }
        }
    }
    if let Ok(v) = std::env::var("GATEWAY_MAX_BODY_BYTES") {
        if !v.trim().is_empty() {
            if let Ok(n) = v.trim().parse::<usize>() {
                if n > 0 {
                    cfg.max_body_bytes = n;
                }
            }
        }
    }
    if let Ok(v) = std::env::var("GATEWAY_MAX_CONCURRENT_REQUESTS") {
        if !v.trim().is_empty() {
            if let Ok(n) = v.trim().parse::<usize>() {
                cfg.max_concurrent_requests = Some(n);
            }
        }
    }
    // Admin bearer token for /v1/* admin API. SHA-256 digest is stored; raw token never touches disk.
    // Preserve any labeled [[gateway.admin_credentials]] loaded from the config file so
    // separation-of-duties principals are never silently dropped when SCOPEGATE_ADMIN_TOKEN is set.
    if let Ok(v) = std::env::var("SCOPEGATE_ADMIN_TOKEN") {
        if !v.trim().is_empty() {
            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            hasher.update(v.trim().as_bytes());
            cfg.admin_token_sha256 = Some(format!("{:x}", hasher.finalize()));
        }
    }
    // Broker config from env
    if let Ok(v) = std::env::var("GATEWAY_BROKER_ENV_PREFIX") {
        if !v.trim().is_empty() {
            cfg.broker.env_prefix = Some(v);
        }
    }
    if let Ok(v) = std::env::var("GATEWAY_BROKER_FILE_DIR") {
        if !v.trim().is_empty() {
            cfg.broker.file_dir = Some(v);
        }
    }
    if let Ok(v) = std::env::var("GATEWAY_BROKER_VAULT_URL") {
        if !v.trim().is_empty() {
            cfg.broker.vault_url = Some(v);
        }
    }
    if let Ok(v) = std::env::var("GATEWAY_BROKER_VAULT_FIELD") {
        if !v.trim().is_empty() {
            cfg.broker.vault_field = Some(v);
        }
    }
    if let Ok(v) = std::env::var("GATEWAY_BROKER_VAULT_TIMEOUT_MS") {
        if let Ok(n) = v.trim().parse::<u64>() {
            cfg.broker.vault_timeout_ms = Some(n);
        }
    }
    // Env shortcut: single HTTP upstream via endpoint URL.
    if let Ok(url) = std::env::var("GATEWAY_MCP_UPSTREAM_URL") {
        if !url.trim().is_empty() {
            let id = std::env::var("GATEWAY_MCP_UPSTREAM_ID").unwrap_or_else(|_| "default".into());
            let mut map = BTreeMap::new();
            map.insert("transport".into(), "http".into());
            map.insert("url".into(), url.clone());
            if let Ok(server) = UpstreamServerConfig::from_config_map(&id, &map) {
                cfg.mcp_upstreams.push(McpUpstreamConfig {
                    server,
                    pool: UpstreamConfig::default(),
                });
                if cfg.mcp_default_upstream.is_none() {
                    cfg.mcp_default_upstream = Some(id);
                }
            }
        }
    }
    // Env shortcut: single stdio upstream via command.
    if let Ok(program) = std::env::var("GATEWAY_MCP_UPSTREAM_CMD") {
        if !program.trim().is_empty() {
            let id = std::env::var("GATEWAY_MCP_UPSTREAM_ID").unwrap_or_else(|_| "default".into());
            let mut map = BTreeMap::new();
            map.insert("transport".into(), "stdio".into());
            map.insert("program".into(), program);
            if let Ok(args) = std::env::var("GATEWAY_MCP_UPSTREAM_ARGS") {
                map.insert("args".into(), args);
            }
            if let Ok(server) = UpstreamServerConfig::from_config_map(&id, &map) {
                cfg.mcp_upstreams.push(McpUpstreamConfig {
                    server,
                    pool: UpstreamConfig::default(),
                });
                if cfg.mcp_default_upstream.is_none() {
                    cfg.mcp_default_upstream = Some(id);
                }
            }
        }
    }
    cfg
}

fn infer_store_selection_from_url(url: &str) -> StoreSelection {
    let lower = url.trim().to_ascii_lowercase();
    if lower.starts_with("postgres://") || lower.starts_with("postgresql://") {
        StoreSelection::Postgres
    } else {
        StoreSelection::SqliteWal
    }
}

/// Parse config from TOML content strictly. Unknown keys and invalid TOML are errors.
pub fn parse_gateway_config_strict(source: &str) -> Result<GatewayConfig, String> {
    let parsed: FileConfig = toml::from_str(source).map_err(|e| format!("invalid config: {e}"))?;
    let (cfg, _) = build_gateway_config(parsed)?;
    validate_admin_credentials(&cfg)?;
    validate_audit_config(&cfg)?;
    validate_limits_config(&cfg)?;
    Ok(cfg)
}

fn validate_admin_credentials(cfg: &GatewayConfig) -> Result<(), String> {
    let mut seen_labels: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut seen_digests: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for cred in &cfg.admin_credentials {
        let label = cred.label.trim();
        if label.is_empty() || label.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(
                "invalid admin credential label: must be non-empty without whitespace/control"
                    .to_string(),
            );
        }
        if cred.token_sha256.len() != 64
            || !cred.token_sha256.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Err(format!(
                "invalid admin token_sha256 for credential '{label}': expected 64 hex characters"
            ));
        }
        if !seen_labels.insert(label.to_ascii_lowercase()) {
            return Err(format!("duplicate admin credential label '{label}'"));
        }
        if !seen_digests.insert(cred.token_sha256.to_ascii_lowercase()) {
            return Err(format!(
                "duplicate admin token_sha256 for credential '{label}': distinct labels must not share a token"
            ));
        }
    }
    if let Some(env_hash) = cfg
        .admin_token_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !cfg.admin_credentials.is_empty() {
            if seen_labels.contains("admin") {
                return Err(
                    "conflicting admin credential label 'admin': cannot combine labeled credential 'admin' with admin_token_sha256 / SCOPEGATE_ADMIN_TOKEN"
                        .to_string(),
                );
            }
            if seen_digests.contains(&env_hash.to_ascii_lowercase()) {
                return Err(
                    "conflicting admin credential token_sha256: admin_token_sha256 / SCOPEGATE_ADMIN_TOKEN matches a labeled credential in [[gateway.admin_credentials]]"
                        .to_string(),
                );
            }
        }
    }
    Ok(())
}

/// `cedar_policy` and `cedar_policy_path` are mutually exclusive: both would
/// compile into the same Cedar policy set, so configuring both is ambiguous.
fn validate_cedar_config(cfg: &GatewayConfig) -> Result<(), String> {
    if cfg.cedar_policy.is_some() && cfg.cedar_policy_path.is_some() {
        return Err("cedar_policy and cedar_policy_path are mutually exclusive".to_string());
    }
    Ok(())
}

/// Decode audit key material: hex (even-length, all hex digits) or base64.
fn decode_audit_key(raw: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let is_hex =
        trimmed.len().is_multiple_of(2) && trimmed.as_bytes().iter().all(|b| b.is_ascii_hexdigit());
    if is_hex {
        return hex::decode(trimmed).map_err(|e| format!("invalid hex audit_key: {e}"));
    }
    base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .map_err(|e| format!("invalid base64 audit_key: {e}"))
}

/// `hmac-sha256` requires a configured audit key; unknown algorithms are rejected.
/// Key material is held in memory only and never logged or written to the audit log.
fn validate_audit_config(cfg: &GatewayConfig) -> Result<(), String> {
    let algo = cfg.audit_algorithm.as_deref().unwrap_or("sha256");
    match algo {
        "sha256" | "fnv1a64" => {}
        "hmac-sha256" => {
            let Some(key) = &cfg.audit_key else {
                return Err(
                    "audit_algorithm = \"hmac-sha256\" requires audit_key to be configured"
                        .to_string(),
                );
            };
            if key.is_empty() {
                return Err("audit_key must be non-empty for hmac-sha256".to_string());
            }
        }
        other => {
            return Err(format!(
                "unsupported audit_algorithm {other:?}; expected sha256, fnv1a64, or hmac-sha256"
            ));
        }
    }
    Ok(())
}

/// Validate request timeout, body size, and concurrency limits.
/// Values are coerced to positive/nonzero at parse time; here we only enforce
/// that configured values are nonzero.
fn validate_limits_config(cfg: &GatewayConfig) -> Result<(), String> {
    if cfg.request_timeout_secs == 0 {
        return Err("request_timeout_secs must be greater than 0".to_string());
    }
    if cfg.max_body_bytes == 0 {
        return Err("max_body_bytes must be greater than 0".to_string());
    }
    if let Some(n) = cfg.max_concurrent_requests {
        if n == 0 {
            return Err("max_concurrent_requests must be greater than 0".to_string());
        }
    }
    Ok(())
}

/// Returns the keyed HMAC-SHA256 hasher plus its key when keyed audit is configured.
/// The key is held in memory only for the process lifetime.
pub fn audit_keyed_hasher(
    cfg: &GatewayConfig,
) -> Option<(scopegate_core::audit::HmacSha256Hasher, Vec<u8>)> {
    if cfg.audit_algorithm.as_deref() == Some("hmac-sha256") {
        let key = cfg.audit_key.clone()?;
        Some((scopegate_core::audit::HmacSha256Hasher, key))
    } else {
        None
    }
}

/// Parse config from TOML content. Invalid/unknown values fail closed toward defaults.
pub fn parse_gateway_config(source: &str) -> GatewayConfig {
    parse_gateway_config_strict(source).unwrap_or_default()
}

fn build_gateway_config(
    parsed: FileConfig,
) -> Result<(GatewayConfig, ExplicitRuntimeHooks), String> {
    let mut cfg = GatewayConfig::default();
    let backend_specified = parsed.gateway.store_backend.is_some();
    let explicit_hooks = ExplicitRuntimeHooks {
        persist_audit_events: parsed.gateway.persist_audit_events.is_some(),
        sync_revocations_from_store: parsed.gateway.sync_revocations_from_store.is_some(),
        use_approval_store: parsed.gateway.use_approval_store.is_some(),
    };
    if let Some(v) = parsed.gateway.fail_closed {
        cfg.fail_closed = v;
    }
    if let Some(v) = parsed.gateway.require_token_scope_for_action {
        cfg.require_token_scope_for_action = v;
    }
    if let Some(v) = parsed.gateway.egress_policy {
        cfg.egress_policy = parse_egress(&v);
    }
    if let Some(v) = parsed.gateway.revoked_token_ids {
        cfg.revoked_token_ids = v;
    }
    if let Some(v) = parsed.gateway.listen_addr {
        cfg.listen_addr = Some(v);
    }
    if let Some(v) = parsed.gateway.admin_listen_addr {
        if !v.trim().is_empty() {
            cfg.admin_listen_addr = Some(v);
        }
    }
    if let Some(v) = parsed.gateway.admin_token_sha256 {
        if !v.trim().is_empty() {
            cfg.admin_token_sha256 = Some(v.trim().to_string());
        }
    }
    if let Some(creds) = parsed.gateway.admin_credentials {
        cfg.admin_credentials = creds
            .into_iter()
            .map(|c| AdminCredentialConfig {
                label: c.label.trim().to_string(),
                token_sha256: c.token_sha256.trim().to_ascii_lowercase(),
            })
            .collect();
    }
    if let Some(v) = parsed.gateway.store_backend {
        cfg.set_store_selection(parse_store_selection(&v), None);
    }
    if let Some(v) = parsed
        .gateway
        .store_database_url
        .or(parsed.gateway.database_url)
    {
        if !v.trim().is_empty() {
            cfg.store_database_url = Some(v.clone());
            if !backend_specified && matches!(cfg.store_selection, StoreSelection::InMemory) {
                cfg.set_store_selection(infer_store_selection_from_url(&v), Some(v));
            }
        }
    }
    if let Some(v) = parsed.gateway.redis_url {
        if !v.trim().is_empty() {
            cfg.redis_url = Some(v);
        }
    }
    if let Some(v) = parsed.gateway.persist_audit_events {
        cfg.runtime_hooks.persist_audit_events = v;
    }
    if let Some(v) = parsed.gateway.sync_revocations_from_store {
        cfg.runtime_hooks.sync_revocations_from_store = v;
    }
    if let Some(v) = parsed.gateway.use_approval_store {
        cfg.runtime_hooks.use_approval_store = v;
    }
    if let Some(v) = parsed.gateway.enable_rate_limit_state {
        cfg.runtime_hooks.enable_rate_limit_state = v;
    }
    if let Some(v) = parsed.gateway.persist_rate_limit_state {
        cfg.runtime_hooks.persist_rate_limit_state = v;
    }
    if let Some(v) = parsed.gateway.enable_broker_injection {
        cfg.runtime_hooks.enable_broker_injection = v;
    }
    if let Some(v) = parsed.gateway.rate_limit_per_token_call_limit {
        cfg.rate_limits.per_token_call_limit = Some(v);
    }
    if let Some(v) = parsed.gateway.rate_limit_per_token_budget {
        cfg.rate_limits.per_token_budget = Some(v);
    }
    if let Some(v) = parsed.gateway.dry_run {
        cfg.dry_run = v;
    }
    if let Some(v) = parsed.gateway.health_poll_interval_secs {
        cfg.health_poll_interval_secs = v.min(3600);
    }
    if let Some(v) = parsed.gateway.approval_poll_interval_secs {
        cfg.approval_poll_interval_secs = v.min(3600);
    }
    if let Some(v) = parsed.gateway.biscuit_root_public_key {
        if !v.trim().is_empty() {
            cfg.biscuit_root_public_key = Some(v);
        }
    }
    if let Some(v) = parsed.gateway.biscuit_root_public_key_kid {
        if !v.trim().is_empty() {
            cfg.biscuit_root_public_key_kid = Some(v);
        }
    }
    if let Some(v) = parsed.gateway.cedar_policy {
        if !v.trim().is_empty() {
            cfg.cedar_policy = Some(v);
        }
    }
    if let Some(v) = parsed.gateway.cedar_policy_path {
        if !v.trim().is_empty() {
            cfg.cedar_policy_path = Some(v);
        }
    }
    if let Some(v) = parsed.gateway.audit_key {
        if !v.trim().is_empty() {
            cfg.audit_key = Some(decode_audit_key(&v)?);
        }
    }
    if let Some(v) = parsed.gateway.audit_algorithm {
        if !v.trim().is_empty() {
            cfg.audit_algorithm = Some(v.trim().to_lowercase());
        }
    }
    if let Some(v) = parsed.gateway.request_timeout_secs {
        if v > 0 {
            cfg.request_timeout_secs = v;
        }
    }
    if let Some(v) = parsed.gateway.max_body_bytes {
        if v > 0 {
            cfg.max_body_bytes = v;
        }
    }
    if let Some(v) = parsed.gateway.max_concurrent_requests {
        cfg.max_concurrent_requests = Some(v);
    }
    if let Some(v) = parsed.gateway.metrics_enabled {
        cfg.metrics_enabled = v;
    }
    // Parse broker config from [broker] section
    if let Some(v) = parsed.broker.env_prefix {
        if !v.trim().is_empty() {
            cfg.broker.env_prefix = Some(v);
        }
    }
    if let Some(v) = parsed.broker.file_dir {
        if !v.trim().is_empty() {
            cfg.broker.file_dir = Some(v);
        }
    }
    if let Some(v) = parsed.broker.vault_url {
        if !v.trim().is_empty() {
            cfg.broker.vault_url = Some(v);
        }
    }
    if let Some(v) = parsed.broker.vault_field {
        if !v.trim().is_empty() {
            cfg.broker.vault_field = Some(v);
        }
    }
    if let Some(v) = parsed.broker.vault_timeout_ms {
        cfg.broker.vault_timeout_ms = Some(v);
    }
    for r in parsed.rule {
        let decision = r
            .decision
            .as_deref()
            .map(parse_decision)
            .unwrap_or(PolicyDecision::Forbid);
        cfg.rules
            .push(Rule::exact(&r.principal, &r.action, &r.resource, decision));
    }
    if let Some(mode) = parsed.mcp.mode {
        cfg.mcp_mode = parse_mode(&mode);
    }
    cfg.mcp_default_upstream = parsed.mcp.default_upstream;
    for sec in parsed.mcp_upstreams {
        if sec.id.trim().is_empty() {
            continue;
        }
        if let Some(up) = upstream_from_section(&sec) {
            cfg.mcp_upstreams.push(up);
        }
    }
    if cfg.mcp_default_upstream.is_none() {
        cfg.mcp_default_upstream = cfg.mcp_upstreams.first().map(|u| u.server.id.0.clone());
    }
    // Durable sqlite/postgres selections enable live-proof hooks by default unless explicitly set.
    apply_live_proof_runtime_hook_defaults(&mut cfg, explicit_hooks);
    Ok((cfg, explicit_hooks))
}

/// Load config from env with fail-closed defaults.
pub fn load_gateway_config_from_env() -> GatewayConfig {
    apply_env(GatewayConfig::default(), ExplicitRuntimeHooks::default())
}

/// Load config from file path. A missing file falls back to env/defaults;
/// an existing file with invalid TOML or unknown keys is a startup error.
pub fn load_gateway_config_from_path(path: impl AsRef<Path>) -> Result<GatewayConfig, String> {
    let path = path.as_ref();
    let cfg = match fs::read_to_string(path) {
        Ok(text) => {
            let parsed: FileConfig = toml::from_str(&text)
                .map_err(|e| format!("invalid config {}: {e}", path.display()))?;
            let (cfg, explicit_hooks) = build_gateway_config(parsed)?;
            apply_env(cfg, explicit_hooks)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => load_gateway_config_from_env(),
        Err(e) => return Err(format!("cannot read config {}: {e}", path.display())),
    };
    validate_cedar_config(&cfg)?;
    validate_admin_credentials(&cfg)?;
    if !cfg.admin_credentials.is_empty()
        && cfg
            .admin_token_sha256
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
    {
        tracing::warn!(
            labeled_count = cfg.admin_credentials.len(),
            "both [[gateway.admin_credentials]] and admin_token_sha256 / SCOPEGATE_ADMIN_TOKEN are configured; preserving labeled credentials alongside the single token under label \"admin\". To authorize only labeled principals, remove admin_token_sha256 from the config and unset SCOPEGATE_ADMIN_TOKEN. Clearing only one leaves the other active."
        );
    }
    validate_audit_config(&cfg)?;
    validate_limits_config(&cfg)?;
    Ok(cfg)
}

/// Compatibility placeholders (used by existing callers).
pub fn parse_gateway_config_placeholder(source: &str) -> GatewayConfig {
    parse_gateway_config(source)
}
pub fn load_gateway_config_from_env_placeholder() -> GatewayConfig {
    load_gateway_config_from_env()
}
pub fn load_gateway_config_from_path_placeholder(path: &str) -> GatewayConfig {
    load_gateway_config_from_path(path).unwrap_or_default()
}

/// Returns the selected audit hasher based on the config's audit_algorithm.
/// The gateway default is "sha256"; FNV-1a is used when "fnv" is selected
/// (legacy deployments) or the value is unrecognized. SHA-256 requires the `sha2` feature.
pub fn audit_hasher(config: &GatewayConfig) -> Box<dyn scopegate_core::audit::AuditHasher> {
    match config.audit_algorithm.as_deref() {
        Some("sha256") | Some("hmac-sha256") => scopegate_core::audit::runtime_hasher("sha256")
            .expect("sha256 hasher requires sha2 feature"),
        _ => scopegate_core::audit::runtime_hasher("fnv1a64")
            .expect("fnv1a64 hasher always available"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_config_fails_closed_default() {
        let cfg = parse_gateway_config("not = [toml");
        assert!(cfg.fail_closed);
        assert!(cfg.rules.is_empty());
        assert!(matches!(cfg.store_selection, StoreSelection::InMemory));
    }

    #[test]
    fn parses_rules_and_policy() {
        let toml = r#"
[gateway]
fail_closed = true
egress_policy = "block"

[[rule]]
principal = "agent"
action = "tool.invoke"
resource = "tool"
decision = "permit"
"#;
        let cfg = parse_gateway_config(toml);
        assert!(cfg.fail_closed);
        assert_eq!(cfg.rules.len(), 1);
        assert!(matches!(cfg.egress_policy, EgressPolicy::BlockOnConflict));
    }

    #[test]
    fn parses_postgres_store_selection_and_runtime_hooks() {
        let toml = r#"
[gateway]
store_backend = "postgres"
store_database_url = "postgres://user:pass@localhost/db"
persist_audit_events = true
sync_revocations_from_store = true
use_approval_store = true
enable_rate_limit_state = false
rate_limit_per_token_call_limit = 7
rate_limit_per_token_budget = 42
"#;
        let cfg = parse_gateway_config(toml);
        assert!(matches!(cfg.store_selection, StoreSelection::Postgres));
        assert!(matches!(cfg.store_backend, StoreBackend::SqliteWal)); // compat projection
        assert_eq!(
            cfg.store_database_url.as_deref(),
            Some("postgres://user:pass@localhost/db")
        );
        assert!(cfg.runtime_hooks.persist_audit_events);
        assert!(cfg.runtime_hooks.sync_revocations_from_store);
        assert!(cfg.runtime_hooks.use_approval_store);
        assert!(!cfg.runtime_hooks.enable_rate_limit_state);
        assert!(cfg.runtime_hooks.persist_rate_limit_state);
        assert!(cfg.runtime_hooks.enable_broker_injection);
        assert_eq!(cfg.rate_limits.per_token_call_limit, Some(7));
        assert_eq!(cfg.rate_limits.per_token_budget, Some(42));
    }

    #[test]
    fn durable_store_enables_live_proof_runtime_hooks_by_default() {
        let toml = r#"
[gateway]
store_backend = "sqlite_wal"
database_url = "sqlite://./.scopegate/scopegate.db"

[mcp]
mode = "stdio"
"#;
        let cfg = parse_gateway_config(toml);
        assert!(matches!(cfg.store_selection, StoreSelection::SqliteWal));
        assert!(cfg.runtime_hooks.persist_audit_events);
        assert!(cfg.runtime_hooks.sync_revocations_from_store);
        assert!(cfg.runtime_hooks.use_approval_store);
    }

    #[test]
    fn durable_store_runtime_hook_defaults_can_be_explicitly_disabled() {
        let toml = r#"
[gateway]
store_backend = "sqlite_wal"
database_url = "sqlite://./.scopegate/scopegate.db"
persist_audit_events = false
sync_revocations_from_store = false
use_approval_store = false
"#;
        let cfg = parse_gateway_config(toml);
        assert!(matches!(cfg.store_selection, StoreSelection::SqliteWal));
        assert!(!cfg.runtime_hooks.persist_audit_events);
        assert!(!cfg.runtime_hooks.sync_revocations_from_store);
        assert!(!cfg.runtime_hooks.use_approval_store);
    }

    #[test]
    fn inferred_durable_store_from_url_enables_live_proof_hooks() {
        let toml = r#"
[gateway]
database_url = "sqlite://./.scopegate/s1.db"

[mcp]
mode = "stdio"
"#;
        let cfg = parse_gateway_config(toml);
        assert!(matches!(cfg.store_selection, StoreSelection::SqliteWal));
        assert!(cfg.runtime_hooks.persist_audit_events);
        assert!(cfg.runtime_hooks.sync_revocations_from_store);
        assert!(cfg.runtime_hooks.use_approval_store);
    }

    #[test]
    fn parses_broker_and_store_hook_knobs() {
        let toml = r#"
[gateway]
store_backend = "sqlite_wal"
enable_broker_injection = false
use_approval_store = true
"#;
        let cfg = parse_gateway_config(toml);
        assert!(matches!(cfg.store_selection, StoreSelection::SqliteWal));
        assert!(!cfg.runtime_hooks.enable_broker_injection);
        assert!(cfg.runtime_hooks.use_approval_store);
        assert!(cfg.runtime_hooks.enable_rate_limit_state);
        // Durable defaults still enable other live-proof hooks when unspecified.
        assert!(cfg.runtime_hooks.persist_audit_events);
        assert!(cfg.runtime_hooks.sync_revocations_from_store);
    }

    #[test]
    fn preserves_stdio_upstream_args_from_toml() {
        let cfg = parse_gateway_config(
            r#"
[[mcp_upstream]]
id = "demo"
program = "demo-server"
args = ["--opt=a,b", "", "x", " padded "]
"#,
        );
        let TransportSpec::Stdio(stdio) = &cfg.mcp_upstreams[0].server.transport_spec else {
            panic!("expected a stdio upstream");
        };
        assert_eq!(stdio.args, ["--opt=a,b", "", "x", " padded "]);
    }

    #[test]
    fn parses_stdio_mode_and_sqlite_store_for_s1_config() {
        let toml = r#"
[gateway]
store_backend = "sqlite_wal"
database_url = "sqlite://./.scopegate/scopegate.db"
listen_addr = "127.0.0.1:8080"

[mcp]
mode = "stdio"
"#;
        let cfg = parse_gateway_config(toml);
        assert!(matches!(cfg.mcp_mode, McpMode::Stdio));
        assert!(matches!(cfg.store_selection, StoreSelection::SqliteWal));
        assert_eq!(
            cfg.store_database_url.as_deref(),
            Some("sqlite://./.scopegate/scopegate.db")
        );
        assert_eq!(cfg.listen_addr.as_deref(), Some("127.0.0.1:8080"));
        assert!(cfg.runtime_hooks.persist_audit_events);
        assert!(cfg.runtime_hooks.sync_revocations_from_store);
        assert!(cfg.runtime_hooks.use_approval_store);
    }

    #[test]
    fn infers_sqlite_store_from_database_url_when_backend_unspecified() {
        let toml = r#"
[gateway]
database_url = "sqlite://./.scopegate/s1.db"

[mcp]
mode = "stdio"
"#;
        let cfg = parse_gateway_config(toml);
        assert!(matches!(cfg.mcp_mode, McpMode::Stdio));
        assert!(matches!(cfg.store_selection, StoreSelection::SqliteWal));
        assert_eq!(
            cfg.store_database_url.as_deref(),
            Some("sqlite://./.scopegate/s1.db")
        );
    }

    #[test]
    fn infers_postgres_store_from_database_url_when_backend_unspecified() {
        let toml = r#"
[gateway]
store_database_url = "postgres://user:pass@localhost/db"
"#;
        let cfg = parse_gateway_config(toml);
        assert!(matches!(cfg.store_selection, StoreSelection::Postgres));
        assert!(cfg.is_postgres_selected());
    }

    #[test]
    fn explicit_store_backend_takes_precedence_over_url_inference() {
        let toml = r#"
[gateway]
store_backend = "memory"
database_url = "sqlite://./.scopegate/s1.db"
"#;
        let cfg = parse_gateway_config(toml);
        assert!(matches!(cfg.store_selection, StoreSelection::InMemory));
        assert_eq!(
            cfg.store_database_url.as_deref(),
            Some("sqlite://./.scopegate/s1.db")
        );
    }

    #[test]
    fn default_runtime_hooks_fail_closed_but_preserve_core_behavior() {
        let cfg = GatewayConfig::default();
        assert!(!cfg.runtime_hooks.persist_audit_events);
        assert!(!cfg.runtime_hooks.sync_revocations_from_store);
        assert!(!cfg.runtime_hooks.use_approval_store);
        assert!(cfg.runtime_hooks.enable_rate_limit_state);
        assert!(cfg.runtime_hooks.persist_rate_limit_state);
        assert!(cfg.runtime_hooks.enable_broker_injection);
    }

    #[test]
    fn redis_url_defaults_none_and_parses_from_toml() {
        assert!(GatewayConfig::default().redis_url.is_none());
        let cfg = parse_gateway_config("[gateway]\nredis_url = \"redis://127.0.0.1:6379\"\n");
        assert_eq!(cfg.redis_url.as_deref(), Some("redis://127.0.0.1:6379"));
    }

    #[test]
    fn env_truthy_defaults_to_fail_closed() {
        assert!(env_truthy("1"));
        assert!(env_truthy("true"));
        assert!(!env_truthy("0"));
        assert!(!env_truthy("false"));
        assert!(!env_truthy("no"));
    }

    #[test]
    fn health_poll_interval_defaults_parses_and_clamps() {
        assert_eq!(GatewayConfig::default().health_poll_interval_secs, 5);
        let cfg = parse_gateway_config("[gateway]\nhealth_poll_interval_secs = 7\n");
        assert_eq!(cfg.health_poll_interval_secs, 7);
        let cfg = parse_gateway_config("[gateway]\nhealth_poll_interval_secs = 99999\n");
        assert_eq!(cfg.health_poll_interval_secs, 3600);
        let cfg = parse_gateway_config("[gateway]\nhealth_poll_interval_secs = 0\n");
        assert_eq!(cfg.health_poll_interval_secs, 0);
    }

    #[test]
    fn approval_poll_interval_defaults_parses_and_clamps() {
        assert_eq!(GatewayConfig::default().approval_poll_interval_secs, 10);
        let cfg = parse_gateway_config("[gateway]\napproval_poll_interval_secs = 7\n");
        assert_eq!(cfg.approval_poll_interval_secs, 7);
        let cfg = parse_gateway_config("[gateway]\napproval_poll_interval_secs = 99999\n");
        assert_eq!(cfg.approval_poll_interval_secs, 3600);
        let cfg = parse_gateway_config("[gateway]\napproval_poll_interval_secs = 0\n");
        assert_eq!(cfg.approval_poll_interval_secs, 0);
    }

    #[test]
    fn dry_run_defaults_false_and_parses_from_config() {
        assert!(!GatewayConfig::default().dry_run);
        let cfg = parse_gateway_config("[gateway]\ndry_run = true\n");
        assert!(cfg.dry_run);
    }

    #[test]
    fn parses_biscuit_root_public_key_and_kid() {
        let key = biscuit_auth::PrivateKey::new();
        let hex_key = key.public().to_bytes_hex();
        let toml = format!(
            "[gateway]\nbiscuit_root_public_key = \"{hex_key}\"\nbiscuit_root_public_key_kid = \"root-1\"\n"
        );
        let cfg = parse_gateway_config(&toml);
        assert_eq!(
            cfg.biscuit_root_public_key.as_deref(),
            Some(hex_key.as_str())
        );
        assert_eq!(cfg.biscuit_root_public_key_kid.as_deref(), Some("root-1"));
    }

    #[test]
    fn admin_token_hash_loaded_from_file() {
        let hash = "a".repeat(64);
        let toml = format!("[gateway]\nadmin_token_sha256 = \"{hash}\"\n");
        let cfg = parse_gateway_config_strict(&toml).unwrap();
        assert_eq!(cfg.admin_token_sha256.as_deref(), Some(hash.as_str()));
    }

    fn write_temp_config(toml: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "scopegate_config_test_{}.toml",
            uuid::Uuid::new_v4()
        ));
        std::fs::write(&path, toml).unwrap();
        path
    }

    static ADMIN_TOKEN_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn env_overrides_file_token() {
        use sha2::Digest;
        let _guard = ADMIN_TOKEN_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let file_hash = "b".repeat(64);
        let toml = format!("[gateway]\nadmin_token_sha256 = \"{file_hash}\"\n");
        let parsed: FileConfig = toml::from_str(&toml).unwrap();
        let (cfg, hooks) = build_gateway_config(parsed).unwrap();
        std::env::set_var("SCOPEGATE_ADMIN_TOKEN", "env-secret");
        let cfg = apply_env(cfg, hooks);
        std::env::remove_var("SCOPEGATE_ADMIN_TOKEN");
        let expected = hex::encode(sha2::Sha256::digest(b"env-secret"));
        assert_eq!(cfg.admin_token_sha256.as_deref(), Some(expected.as_str()));
    }

    #[test]
    fn env_admin_token_preserves_labeled_file_credentials() {
        use sha2::Digest;
        let _guard = ADMIN_TOKEN_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let alice_hash = hex::encode(sha2::Sha256::digest(b"alice-secret"));
        let bob_hash = hex::encode(sha2::Sha256::digest(b"bob-secret"));
        let env_hash = hex::encode(sha2::Sha256::digest(b"compose-env-secret"));
        let toml = format!(
            r#"
[gateway]
fail_closed = true

[[gateway.admin_credentials]]
label = "alice"
token_sha256 = "{alice_hash}"

[[gateway.admin_credentials]]
label = "bob"
token_sha256 = "{bob_hash}"
"#
        );
        let path = write_temp_config(&toml);

        std::env::set_var("SCOPEGATE_ADMIN_TOKEN", "compose-env-secret");
        let result = load_gateway_config_from_path(&path);
        std::env::remove_var("SCOPEGATE_ADMIN_TOKEN");
        let _ = std::fs::remove_file(&path);

        let cfg = result.expect("labeled credentials + distinct env token should load");
        assert_eq!(cfg.admin_credentials.len(), 2);
        assert_eq!(cfg.admin_token_sha256.as_deref(), Some(env_hash.as_str()));

        let effective = cfg.effective_admin_credentials();
        assert_eq!(effective.len(), 3);
        assert!(effective
            .iter()
            .any(|c| c.label == "alice" && c.token_sha256 == alice_hash));
        assert!(effective
            .iter()
            .any(|c| c.label == "bob" && c.token_sha256 == bob_hash));
        assert!(effective
            .iter()
            .any(|c| c.label == "admin" && c.token_sha256 == env_hash));
    }

    #[test]
    fn env_admin_token_rejects_duplicate_admin_label_conflict() {
        use sha2::Digest;
        let _guard = ADMIN_TOKEN_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let admin_file_hash = hex::encode(sha2::Sha256::digest(b"file-admin-secret"));
        let toml = format!(
            r#"
[gateway]
[[gateway.admin_credentials]]
label = "admin"
token_sha256 = "{admin_file_hash}"
"#
        );
        let path = write_temp_config(&toml);

        std::env::set_var("SCOPEGATE_ADMIN_TOKEN", "env-admin-secret");
        let result = load_gateway_config_from_path(&path);
        std::env::remove_var("SCOPEGATE_ADMIN_TOKEN");
        let _ = std::fs::remove_file(&path);
        let err = result.unwrap_err();

        assert!(
            err.contains("conflicting admin credential label 'admin'"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn env_admin_token_rejects_duplicate_digest_conflict() {
        use sha2::Digest;
        let _guard = ADMIN_TOKEN_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let shared_hash = hex::encode(sha2::Sha256::digest(b"shared-secret"));
        let toml = format!(
            r#"
[gateway]
[[gateway.admin_credentials]]
label = "alice"
token_sha256 = "{shared_hash}"
"#
        );
        let path = write_temp_config(&toml);

        std::env::set_var("SCOPEGATE_ADMIN_TOKEN", "shared-secret");
        let result = load_gateway_config_from_path(&path);
        std::env::remove_var("SCOPEGATE_ADMIN_TOKEN");
        let _ = std::fs::remove_file(&path);
        let err = result.unwrap_err();

        assert!(
            err.contains("conflicting admin credential token_sha256"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn effective_admin_credentials_normalizes_uppercase_single_token_digest() {
        let lower = "ab".repeat(32);
        let upper = lower.to_ascii_uppercase();
        let toml = format!("[gateway]\nadmin_token_sha256 = \"{upper}\"\n");
        let cfg = parse_gateway_config_strict(&toml).unwrap();
        let effective = cfg.effective_admin_credentials();
        assert_eq!(effective.len(), 1);
        assert_eq!(effective[0].label, "admin");
        assert_eq!(effective[0].token_sha256, lower);
    }

    #[test]
    fn duplicate_token_sha256_in_admin_credentials_rejected() {
        let same_hash = "c".repeat(64);
        let toml = format!(
            r#"
[gateway]
[[gateway.admin_credentials]]
label = "alice"
token_sha256 = "{same_hash}"

[[gateway.admin_credentials]]
label = "bob"
token_sha256 = "{same_hash}"
"#
        );
        let err = parse_gateway_config_strict(&toml).unwrap_err();
        assert!(
            err.contains("duplicate admin token_sha256"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn parse_biscuit_public_key_accepts_hex_and_base64() {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine as _;

        let key = biscuit_auth::PrivateKey::new().public();
        let from_hex = parse_biscuit_public_key(&key.to_bytes_hex()).expect("hex key");
        let from_b64 =
            parse_biscuit_public_key(&STANDARD.encode(key.to_bytes())).expect("base64 key");
        assert_eq!(from_hex, key);
        assert_eq!(from_b64, key);
        assert!(parse_biscuit_public_key("not-a-key").is_err());
        assert!(parse_biscuit_public_key("").is_err());
    }

    #[test]
    fn audit_keyed_algorithm_requires_key() {
        let toml = "[gateway]\naudit_algorithm = \"hmac-sha256\"\n";
        let err = parse_gateway_config_strict(toml).unwrap_err();
        assert!(err.contains("requires audit_key"), "unexpected: {err}");
    }

    #[test]
    fn audit_keyed_algorithm_rejects_empty_key() {
        let toml = "[gateway]\naudit_algorithm = \"hmac-sha256\"\naudit_key = \"\"\n";
        let err = parse_gateway_config_strict(toml).unwrap_err();
        assert!(err.contains("audit_key"), "unexpected: {err}");
    }

    #[test]
    fn audit_keyed_algorithm_accepts_hex_and_base64_key() {
        use base64::Engine as _;
        let key_bytes = b"0123456789abcdef0123456789abcdef";
        let hex_key = hex::encode(key_bytes);
        let b64_key = base64::engine::general_purpose::STANDARD.encode(key_bytes);

        let cfg = parse_gateway_config_strict(&format!(
            "[gateway]\naudit_algorithm = \"hmac-sha256\"\naudit_key = \"{hex_key}\"\n"
        ))
        .expect("hex key");
        assert_eq!(cfg.audit_key.as_deref(), Some(key_bytes.as_slice()));

        let cfg = parse_gateway_config_strict(&format!(
            "[gateway]\naudit_algorithm = \"hmac-sha256\"\naudit_key = \"{b64_key}\"\n"
        ))
        .expect("base64 key");
        assert_eq!(cfg.audit_key.as_deref(), Some(key_bytes.as_slice()));
    }

    #[test]
    fn load_from_path_rejects_both_cedar_sources() {
        let path = std::env::temp_dir().join(format!(
            "scopegate-both-cedar-sources-{}.toml",
            std::process::id()
        ));
        fs::write(
            &path,
            "[gateway]\ncedar_policy = \"permit(principal, action, resource);\"\ncedar_policy_path = \"policy.cedar\"\n",
        )
        .unwrap();
        let result = load_gateway_config_from_path(&path);
        fs::remove_file(&path).unwrap();
        let err = result.unwrap_err();
        assert!(err.contains("mutually exclusive"), "unexpected: {err}");
    }

    #[test]
    fn unknown_audit_algorithm_is_rejected() {
        let toml = "[gateway]\naudit_algorithm = \"md5\"\n";
        let err = parse_gateway_config_strict(toml).unwrap_err();
        assert!(err.contains("unsupported"), "unexpected: {err}");
    }

    #[test]
    fn audit_keyed_hasher_returns_hasher_and_key() {
        use scopegate_core::audit::AuditHasher as _;
        let key = b"k".repeat(32);
        let toml = format!(
            "[gateway]\naudit_algorithm = \"hmac-sha256\"\naudit_key = \"{}\"\n",
            hex::encode(&key)
        );
        let cfg = parse_gateway_config_strict(&toml).expect("keyed config");
        let (hasher, k) = audit_keyed_hasher(&cfg).expect("keyed hasher present");
        assert_eq!(hasher.algorithm(), "hmac-sha256");
        assert_eq!(k.as_slice(), key.as_slice());

        // Non-keyed algorithms return None.
        let cfg = GatewayConfig::default();
        assert!(audit_keyed_hasher(&cfg).is_none());
    }

    #[test]
    fn audit_hasher_selects_sha256_for_keyed_algorithm() {
        let cfg = parse_gateway_config_strict(
            "[gateway]\naudit_algorithm = \"hmac-sha256\"\naudit_key = \"deadbeef\"\n",
        )
        .expect("keyed config");
        let hasher = audit_hasher(&cfg);
        assert_eq!(hasher.algorithm(), "sha256");
    }
}
