//! Shared on-disk schema for `scopegate.toml`.
//!
//! Both the CLI (`init`, `doctor`) and the gateway import these types so the
//! file the CLI writes is the exact schema the gateway loads. Unknown keys are
//! rejected instead of silently ignored (N-1).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

fn is_empty<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    #[serde(default, skip_serializing_if = "is_empty")]
    pub gateway: GatewaySection,
    #[serde(default, skip_serializing_if = "is_empty")]
    pub broker: BrokerSection,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule: Vec<RuleSection>,
    #[serde(default, skip_serializing_if = "is_empty")]
    pub mcp: McpSection,
    #[serde(
        default,
        rename = "mcp_upstream",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub mcp_upstreams: Vec<McpUpstreamSection>,
}

/// Labeled admin credential: label is the authenticated resolver identity,
/// token_sha256 is the SHA-256 hex digest of the bearer token.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminCredentialSection {
    pub label: String,
    pub token_sha256: String,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewaySection {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_closed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_token_scope_for_action: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_token_ids: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_listen_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_backend: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_database_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redis_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persist_audit_events: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_revocations_from_store: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_approval_store: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_rate_limit_state: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persist_rate_limit_state: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_broker_injection: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit_per_token_call_limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit_per_token_budget: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dry_run: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_poll_interval_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_poll_interval_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub biscuit_root_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub biscuit_root_public_key_kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cedar_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cedar_policy_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_algorithm: Option<String>,
    /// Optional key material for keyed (HMAC-SHA256) audit signatures. The raw
    /// value is held in memory only for the process lifetime and is never written
    /// to the audit log. Required when `audit_algorithm = "hmac-sha256"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_token_sha256: Option<String>,
    /// Per-request deadline in seconds. Defaults to 30s; 0 or unset means the
    /// gateway default. Applied to both agent and admin routers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_timeout_secs: Option<u64>,
    /// Maximum request body size in bytes. Defaults to 1 MiB; larger bodies are
    /// rejected with 413: before reading when `content-length` exceeds this,
    /// otherwise (e.g. chunked) as soon as the bytes read exceed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_bytes: Option<usize>,
    /// Maximum concurrent in-flight requests across both listeners. Defaults to
    /// `None` (unlimited); when set, excess requests receive 503.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_requests: Option<usize>,
    /// Multiple labeled admin credentials (`[[gateway.admin_credentials]]`).
    /// When configured alongside `admin_token_sha256` or `SCOPEGATE_ADMIN_TOKEN`,
    /// labeled credentials are preserved alongside the single token (under label `admin`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_credentials: Option<Vec<AdminCredentialSection>>,
    /// Path to the Biscuit root private key used offline by token issuance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_key_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics_enabled: Option<bool>,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerSection {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_timeout_ms: Option<u64>,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSection {
    pub principal: String,
    pub action: String,
    pub resource: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpSection {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_upstream: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpUpstreamSection {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_profile: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_leases: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_retries: Option<u32>,
}
