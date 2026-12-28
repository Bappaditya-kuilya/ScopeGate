//! Request/runtime state integrating core, broker, store, and event hooks.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering},
    Arc,
};

use broker::{
    ApprovalQueue, ApprovalRequest, BrokerError, CredentialBroker, ResolvingCredentialBroker,
    SecretRef, SecretResolutionContext, SecretResolver,
};
use hex;
use mcp_pool::{
    CallRequest, Dispatcher, ForwardRequest, ForwardResponse, McpClientSession, McpPool, PoolError,
    TransportKind, TransportSpec, UpstreamId,
};
use scopegate_core::audit::{sign_entry_with, AuditEntry, Sha256Hasher};
use scopegate_core::policy::cedar_adapter::{self, CedarPolicyEngine};
use scopegate_core::policy::DecisionCache;
use scopegate_core::rate_limit::InMemoryRateLimitTracker;
use serde::Serialize;
use serde_json::Value;
use store::{
    ApprovalQuery, ApprovalRecord, ApprovalStatus as StoreApprovalStatus, AuditEvent, AuditQuery,
    RateLimitSnapshotRecord, RevocationQuery, Store,
};
use tokio::sync::{broadcast, mpsc};

use crate::config::{audit_keyed_hasher, BrokerConfig, GatewayConfig};
use crate::lifecycle::{
    audit_persistence_denied, handle_request_with_hooks_and_log_and_policy,
    runtime_integration_denied, to_store_audit_event, GatewayOutcome, InboundRequest, Stage,
};

// Metrics primitives live in `metrics.rs`; declared here because `lib.rs` is owned elsewhere.
#[path = "metrics.rs"]
mod metrics;
use metrics::Histogram;

// Redis pub/sub fan-out (observability only); declared here for the same reason.
#[path = "event_bus.rs"]
pub mod event_bus;

/// Composite secret resolver that routes based on secret ref scheme:
/// - `env:NAME` or raw name -> EnvSecretResolver (with optional prefix)
/// - `file:PATH` or raw path -> FileSecretResolver (with optional base dir)
/// - `vault:KEY` -> HttpVaultSecretResolver (with configured URL/field/timeout)
/// - other schemes -> fail-closed (SecretNotFound)
#[derive(Debug, Clone)]
pub struct GatewaySecretResolver {
    env_prefix: Option<String>,
    file_dir: Option<String>,
    vault_url: Option<String>,
    vault_field: String,
    vault_timeout_ms: u64,
}

impl GatewaySecretResolver {
    pub fn from_config(cfg: &BrokerConfig) -> Self {
        Self {
            env_prefix: cfg.env_prefix.clone(),
            file_dir: cfg.file_dir.clone(),
            vault_url: cfg.vault_url.clone(),
            vault_field: cfg.vault_field().to_string(),
            vault_timeout_ms: cfg.vault_timeout_ms(),
        }
    }
}

impl SecretResolver for GatewaySecretResolver {
    type Error = BrokerError;

    fn resolve(
        &self,
        secret: &SecretRef,
        ctx: &SecretResolutionContext,
    ) -> Result<broker::ResolvedSecret, Self::Error> {
        let s = secret.0.trim();
        if let Some(name) = s.strip_prefix("env:") {
            let name = name.trim();
            if name.is_empty() {
                return Err(BrokerError::SecretNotFound(secret.clone()));
            }
            let env_name = match &self.env_prefix {
                Some(prefix) => format!("{}{}", prefix, name),
                None => name.to_string(),
            };
            match std::env::var(&env_name) {
                Ok(v) if !v.is_empty() => Ok(broker::ResolvedSecret {
                    reference: secret.clone(),
                    value: v,
                }),
                Ok(_) => Err(BrokerError::ResolutionFailed(format!(
                    "empty env secret: {env_name}"
                ))),
                Err(_) => Err(BrokerError::SecretNotFound(secret.clone())),
            }
        } else if let Some(path) = s.strip_prefix("file:") {
            let path = path.trim();
            if path.is_empty() {
                return Err(BrokerError::SecretNotFound(secret.clone()));
            }
            let full_path = match &self.file_dir {
                Some(dir) if !path.starts_with('/') => std::path::Path::new(dir)
                    .join(path)
                    .to_string_lossy()
                    .into_owned(),
                _ => path.to_string(),
            };
            let value = std::fs::read_to_string(&full_path).map_err(|e| {
                BrokerError::ResolutionFailed(format!(
                    "file secret read failed for {full_path}: {e}"
                ))
            })?;
            if value.is_empty() {
                return Err(BrokerError::ResolutionFailed(format!(
                    "empty file secret: {full_path}"
                )));
            }
            Ok(broker::ResolvedSecret {
                reference: secret.clone(),
                value,
            })
        } else if let Some(key) = s.strip_prefix("vault:") {
            let _key = key.trim(); // reserved for future per-key vault paths
            let url = self
                .vault_url
                .as_ref()
                .ok_or_else(|| BrokerError::ResolutionFailed("vault URL not configured".into()))?;
            broker::HttpVaultSecretResolver::new(url.clone(), self.vault_field.clone())
                .with_timeout_ms(self.vault_timeout_ms)
                .resolve(secret, ctx)
        } else {
            // Unknown scheme: fail-closed
            Err(BrokerError::SecretNotFound(secret.clone()))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeMode {
    Starting,
    Healthy,
    Degraded,
}

impl NodeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            NodeMode::Starting => "starting",
            NodeMode::Healthy => "healthy",
            NodeMode::Degraded => "degraded",
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => NodeMode::Healthy,
            2 => NodeMode::Degraded,
            _ => NodeMode::Starting,
        }
    }

    fn to_u8(self) -> u8 {
        match self {
            NodeMode::Starting => 0,
            NodeMode::Healthy => 1,
            NodeMode::Degraded => 2,
        }
    }
}

#[derive(Debug, Default)]
pub struct Metrics {
    pub requests_total: AtomicU64,
    pub requests_denied: AtomicU64,
    pub requests_allowed: AtomicU64,
    pub audit_appends: AtomicU64,
    pub audit_append_failures: AtomicU64,
    /// Scopegate hot-path counters (PRD F11 §16, M6).
    pub calls_allowed: AtomicU64,
    pub calls_denied: AtomicU64,
    pub upstream_errors: AtomicU64,
    /// Gauge: approvals currently pending.
    pub approvals_pending: AtomicU64,
    /// Gauge: audit entries awaiting durable persistence (lag).
    pub audit_lag: AtomicU64,
    /// Histogram of decision latency (ms).
    pub decision_latency_ms: Histogram,
    /// Gauge: current node mode (0=starting, 1=healthy, 2=degraded).
    pub node_mode: AtomicU64,
    /// Counter: node mode transitions.
    pub mode_transitions_total: AtomicU64,
}

impl Metrics {
    pub fn snapshot_prometheus(&self) -> String {
        let total = self.requests_total.load(Ordering::Relaxed);
        let denied = self.requests_denied.load(Ordering::Relaxed);
        let allowed = self.requests_allowed.load(Ordering::Relaxed);
        let app = self.audit_appends.load(Ordering::Relaxed);
        let app_fail = self.audit_append_failures.load(Ordering::Relaxed);
        let mut out = format!(
            "# HELP gateway_requests_total Total handled requests\n# TYPE gateway_requests_total counter\ngateway_requests_total {total}\n# HELP gateway_requests_denied_total Denied requests\n# TYPE gateway_requests_denied_total counter\ngateway_requests_denied_total {denied}\n# HELP gateway_requests_allowed_total Allowed requests\n# TYPE gateway_requests_allowed_total counter\ngateway_requests_allowed_total {allowed}\n# HELP gateway_audit_appends_total Audit append attempts persisted\n# TYPE gateway_audit_appends_total counter\ngateway_audit_appends_total {app}\n# HELP gateway_audit_append_failures_total Audit append failures\n# TYPE gateway_audit_append_failures_total counter\ngateway_audit_append_failures_total {app_fail}\n"
        );
        out.push_str(&self.snapshot_scopegate_prometheus());
        out
    }

    /// Render the Scopegate hot-path series appended to the gateway snapshot.
    pub fn snapshot_scopegate_prometheus(&self) -> String {
        let calls_allowed = self.calls_allowed.load(Ordering::Relaxed);
        let calls_denied = self.calls_denied.load(Ordering::Relaxed);
        let _upstream_errors = self.upstream_errors.load(Ordering::Relaxed);
        let _approvals_pending = self.approvals_pending.load(Ordering::Relaxed);
        let _audit_lag = self.audit_lag.load(Ordering::Relaxed);
        let mut out = String::new();
        out.push_str(
            "# HELP scopegate_calls_total Total lifecycle calls by decision\n# TYPE scopegate_calls_total counter\n",
        );
        out.push_str(&format!(
            "scopegate_calls_total{{decision=\"allow\"}} {calls_allowed}\n"
        ));
        out.push_str(&format!(
            "scopegate_calls_total{{decision=\"deny\"}} {calls_denied}\n"
        ));
        out.push_str(
            "# HELP scopegate_approvals_pending Approvals currently pending\n# TYPE scopegate_approvals_pending gauge\nscopegate_approvals_pending {_approvals_pending}\n",
        );
        out.push_str(
            "# HELP scopegate_upstream_errors_total Upstream stage failures\n# TYPE scopegate_upstream_errors_total counter\nscopegate_upstream_errors_total {_upstream_errors}\n",
        );
        out.push_str(
            "# HELP scopegate_audit_lag Audit entries awaiting durable persistence\n# TYPE scopegate_audit_lag gauge\nscopegate_audit_lag {_audit_lag}\n",
        );
        out.push_str(&self.decision_latency_ms.render_prometheus(
            "scopegate_decision_latency_ms",
            "Decision latency in milliseconds",
        ));
        let node_mode = self.node_mode.load(Ordering::Relaxed);
        let mode_transitions = self.mode_transitions_total.load(Ordering::Relaxed);
        out.push_str(
            "# HELP scopegate_node_mode Current node mode (0=starting, 1=healthy, 2=degraded)\n# TYPE scopegate_node_mode gauge\n",
        );
        out.push_str(&format!("scopegate_node_mode {node_mode}\n"));
        out.push_str(
            "# HELP scopegate_node_mode_transitions_total Node mode transitions\n# TYPE scopegate_node_mode_transitions_total counter\n",
        );
        out.push_str(&format!(
            "scopegate_node_mode_transitions_total {mode_transitions}\n"
        ));
        out
    }

    pub fn record_audit_append_success(&self) {
        self.audit_appends.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_audit_append_failure(&self) {
        self.audit_append_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// Record one lifecycle decision with its latency (ms).
    pub fn record_decision(&self, allowed: bool, latency_ms: u64) {
        if allowed {
            self.calls_allowed.fetch_add(1, Ordering::Relaxed);
        } else {
            self.calls_denied.fetch_add(1, Ordering::Relaxed);
        }
        self.decision_latency_ms.observe_ms(latency_ms as f64);
    }

    pub fn record_upstream_error(&self) {
        self.upstream_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_approvals_pending(&self, n: u64) {
        self.approvals_pending.store(n, Ordering::Relaxed);
    }

    pub fn set_audit_lag(&self, n: u64) {
        self.audit_lag.store(n, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct StreamEvent {
    pub kind: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
}

/// Live MCP session handle used by gateway pool dispatch.
/// Stdio upstreams are backed by a spawned subprocess with line-delimited JSON-RPC.
/// Non-stdio transports fail closed until a concrete runtime/session is wired.
pub enum McpSession {
    Stdio(StdioLineSession),
}

impl McpClientSession for McpSession {
    fn is_ready(&self) -> bool {
        match self {
            McpSession::Stdio(s) => s.is_ready(),
        }
    }

    fn ping(&mut self) -> Result<(), PoolError> {
        match self {
            McpSession::Stdio(s) => s.ping(),
        }
    }

    fn forward(&mut self, request: &ForwardRequest) -> Result<ForwardResponse, PoolError> {
        match self {
            McpSession::Stdio(s) => s.forward(request),
        }
    }
}

/// Synchronous stdio JSON-RPC session (newline-delimited) for configured MCP upstreams.
/// Supports forwarding MCP envelopes such as initialize/tools/list/tools/call.
struct StdioInner {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: i64,
    ready: bool,
}

pub struct StdioLineSession {
    inner: std::sync::Mutex<StdioInner>,
}

impl std::fmt::Debug for StdioLineSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (pid, next_id, ready) = match self.inner.lock() {
            Ok(g) => (Some(g.child.id()), g.next_id, g.ready),
            Err(_) => (None, 0, false),
        };
        f.debug_struct("StdioLineSession")
            .field("pid", &pid)
            .field("next_id", &next_id)
            .field("ready", &ready)
            .finish()
    }
}

impl StdioLineSession {
    fn spawn(server: &mcp_pool::UpstreamServerConfig) -> Result<Self, PoolError> {
        let spec = match &server.transport_spec {
            TransportSpec::Stdio(s) => s,
            _ => {
                return Err(PoolError::Unavailable(
                    "stdio transport spec required".into(),
                ))
            }
        };
        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(cwd) = &spec.cwd {
            cmd.current_dir(cwd);
        }
        for (k, v) in &spec.env {
            cmd.env(k, v);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| PoolError::Unavailable(format!("spawn failed: {e}")))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| PoolError::Unavailable("missing stdin".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| PoolError::Unavailable("missing stdout".into()))?;
        Ok(Self {
            inner: std::sync::Mutex::new(StdioInner {
                child,
                stdin,
                stdout: BufReader::new(stdout),
                next_id: 1,
                ready: true,
            }),
        })
    }

    fn send_value(&self, mut request: Value) -> Result<Value, PoolError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| PoolError::Unavailable("session lock poisoned".into()))?;
        if !inner.ready {
            return Err(PoolError::Unavailable("stdio session not ready".into()));
        }
        if let Ok(Some(_)) = inner.child.try_wait() {
            inner.ready = false;
            return Err(PoolError::Unavailable("stdio process exited".into()));
        }
        if request.get("id").is_none() {
            let id = inner.next_id;
            inner.next_id = inner.next_id.saturating_add(1);
            request["id"] = Value::from(id);
        }
        if request.get("jsonrpc").is_none() {
            request["jsonrpc"] = Value::from("2.0");
        }
        let expected_id = request.get("id").cloned();
        let mut line = serde_json::to_string(&request)
            .map_err(|e| PoolError::DispatchFailed(format!("encode: {e}")))?;
        line.push('\n');
        inner.stdin.write_all(line.as_bytes()).map_err(|e| {
            inner.ready = false;
            PoolError::DispatchFailed(format!("stdin write: {e}"))
        })?;
        inner.stdin.flush().map_err(|e| {
            inner.ready = false;
            PoolError::DispatchFailed(format!("stdin flush: {e}"))
        })?;
        loop {
            let mut out = String::new();
            let n = inner.stdout.read_line(&mut out).map_err(|e| {
                inner.ready = false;
                PoolError::DispatchFailed(format!("stdout read: {e}"))
            })?;
            if n == 0 {
                inner.ready = false;
                return Err(PoolError::Unavailable("stdio closed".into()));
            }
            let trimmed = out.trim_end();
            if trimmed.is_empty() {
                continue;
            }
            let msg: Value = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(e) => {
                    // Fail-closed: corrupted/desynced stdio stream is not reusable.
                    inner.ready = false;
                    let _ = inner.child.kill();
                    return Err(PoolError::DispatchFailed(format!("decode: {e}")));
                }
            };
            // Skip server->client notifications/requests while waiting for this response.
            if let Some(exp) = &expected_id {
                if msg.get("id") == Some(exp) {
                    return Ok(msg);
                }
                if msg.get("id").is_none() {
                    continue;
                }
                // Response to a different id (unexpected in single-flight stdio session): keep waiting.
                continue;
            }
            return Ok(msg);
        }
    }
}

impl McpClientSession for StdioLineSession {
    fn is_ready(&self) -> bool {
        let mut inner = match self.inner.lock() {
            Ok(g) => g,
            Err(_) => return false,
        };
        if inner.ready {
            if let Ok(Some(_)) = inner.child.try_wait() {
                inner.ready = false;
            }
        }
        inner.ready
    }

    fn ping(&mut self) -> Result<(), PoolError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| PoolError::Unavailable("session lock poisoned".into()))?;
        if let Ok(Some(_)) = inner.child.try_wait() {
            inner.ready = false;
        }
        if inner.ready {
            Ok(())
        } else {
            Err(PoolError::Unavailable("stdio session not ready".into()))
        }
    }

    fn forward(&mut self, request: &ForwardRequest) -> Result<ForwardResponse, PoolError> {
        let payload_val: Value = serde_json::from_str(&request.payload)
            .unwrap_or(Value::String(request.payload.clone()));
        let req = match payload_val {
            Value::Object(mut obj) => {
                let looks_like_envelope = obj.contains_key("jsonrpc")
                    || obj.contains_key("method")
                    || obj.contains_key("id");
                if looks_like_envelope {
                    if !obj.contains_key("jsonrpc") {
                        obj.insert("jsonrpc".into(), Value::String("2.0".into()));
                    }
                    if !obj.contains_key("method") {
                        obj.insert("method".into(), Value::String(request.method.clone()));
                    }
                    Value::Object(obj)
                } else {
                    serde_json::json!({
                        "jsonrpc":"2.0",
                        "method": request.method,
                        "params": Value::Object(obj),
                    })
                }
            }
            other => serde_json::json!({
                "jsonrpc":"2.0",
                "method": request.method,
                "params": other,
            }),
        };
        let resp = self.send_value(req)?;
        // Return raw JSON-RPC response payload for front/gateway extraction.
        Ok(ForwardResponse {
            payload: resp.to_string(),
        })
    }
}

impl Drop for StdioLineSession {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.inner.lock() {
            let _ = inner.child.kill();
            let _ = inner.child.wait();
        }
    }
}

struct RuntimeSessionDispatcher<'a> {
    sessions: &'a mut HashMap<UpstreamId, McpSession>,
}

impl Dispatcher for RuntimeSessionDispatcher<'_> {
    fn call(
        &mut self,
        upstream: &UpstreamId,
        request: &CallRequest,
    ) -> Result<mcp_pool::CallResponse, PoolError> {
        let session = self.sessions.get_mut(upstream).ok_or_else(|| {
            PoolError::Unavailable(format!("no session for upstream {}", upstream.0))
        })?;
        if !session.is_ready() {
            return Err(PoolError::Unavailable(format!(
                "session not ready for upstream {}",
                upstream.0
            )));
        }
        session.forward(request)
    }
}

/// MCP pool runtime wiring (front→pool→upstream dispatch abstractions).
pub struct McpRuntime {
    pub pool: McpPool,
    pub sessions: HashMap<UpstreamId, McpSession>,
    pub default_upstream: Option<UpstreamId>,
}

/// Gateway application state.
/// Store is abstracted behind `store::Store` trait; handlers fail closed when unavailable.
/// Mutable subsystems use internal locks so MCP/API handlers can run concurrently without
/// holding a global state mutex across async dispatch.
pub struct AppState {
    pub config: GatewayConfig,
    /// Runtime-synced revocation IDs merged into lifecycle/config checks without requiring &mut config.
    pub(crate) synced_revocations: std::sync::Mutex<Vec<String>>,
    pub approvals: std::sync::Mutex<ApprovalQueue>,
    pub rate_tracker: std::sync::Mutex<Option<InMemoryRateLimitTracker>>,
    pub store: Option<Arc<dyn Store>>,
    pub metrics: Arc<Metrics>,
    pub events_tx: broadcast::Sender<String>,
    /// Outbound queue feeding the optional Redis publish task; `None` until
    /// `enable_redis_event_bus` succeeds. Fed (non-blocking) by `emit_event`.
    pub(crate) event_publish_tx: std::sync::Mutex<Option<mpsc::UnboundedSender<String>>>,
    pub mcp: tokio::sync::Mutex<Option<McpRuntime>>,
    /// Tracks whether in-memory rate/budget counters changed since last durable snapshot persist.
    pub(crate) rate_limit_snapshot_dirty: AtomicBool,
    /// Cedar policy engine (optional, initialized when Cedar policy source is configured).
    pub(crate) cedar_engine: std::sync::Mutex<Option<CedarPolicyEngine>>,
    /// Decision cache for policy evaluations, versioned by policy config hash.
    pub(crate) decision_cache: std::sync::Mutex<DecisionCache>,
    /// Credential broker for secret resolution and injection (fail-closed when disabled/missing).
    pub credential_broker:
        std::sync::Mutex<Option<Box<dyn CredentialBroker<Error = BrokerError> + Send + Sync>>>,
    /// Optional semaphore capping in-flight requests across both listeners.
    pub concurrency_semaphore: Option<Arc<tokio::sync::Semaphore>>,
    pub(crate) node_mode: AtomicU8,
}

impl Default for AppState {
    fn default() -> Self {
        Self::fail_closed()
    }
}

impl AppState {
    /// Construct fail-closed state with default config and no external dependencies.
    pub fn fail_closed() -> Self {
        let (events_tx, _) = broadcast::channel(128);
        Self {
            config: GatewayConfig::default(),
            synced_revocations: std::sync::Mutex::new(Vec::new()),
            approvals: std::sync::Mutex::new(ApprovalQueue::new()),
            rate_tracker: std::sync::Mutex::new(None),
            store: None,
            metrics: Arc::new(Metrics::default()),
            events_tx,
            event_publish_tx: std::sync::Mutex::new(None),
            mcp: tokio::sync::Mutex::new(None),
            rate_limit_snapshot_dirty: AtomicBool::new(false),
            cedar_engine: std::sync::Mutex::new(None),
            decision_cache: std::sync::Mutex::new(DecisionCache::new(1024)),
            credential_broker: std::sync::Mutex::new(None),
            concurrency_semaphore: None,
            node_mode: AtomicU8::new(0),
        }
    }

    pub fn node_mode(&self) -> NodeMode {
        NodeMode::from_u8(self.node_mode.load(Ordering::Relaxed))
    }

    pub fn set_node_mode(&self, mode: NodeMode) {
        let new = mode.to_u8();
        let mut cur = self.node_mode.load(Ordering::Relaxed);
        loop {
            if cur == new {
                return;
            }
            match self.node_mode.compare_exchange_weak(
                cur,
                new,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.metrics.node_mode.store(new as u64, Ordering::Relaxed);
                    self.metrics
                        .mode_transitions_total
                        .fetch_add(1, Ordering::Relaxed);
                    return;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Configure the credential broker from gateway config.
    /// Called during startup or config reload.
    pub fn configure_credential_broker(&self) {
        if !self.config.runtime_hooks.enable_broker_injection {
            *self
                .credential_broker
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            return;
        }
        let resolver = GatewaySecretResolver::from_config(&self.config.broker);
        let broker = ResolvingCredentialBroker::new(resolver);
        *self
            .credential_broker
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(Box::new(broker));
    }

    pub fn with_store(mut self, store: Arc<dyn Store>) -> Self {
        self.store = Some(store);
        self
    }

    pub fn with_rate_tracker(self, tracker: InMemoryRateLimitTracker) -> Self {
        // Builder on owned state; no concurrent access possible.
        *self.rate_tracker.lock().unwrap_or_else(|e| e.into_inner()) = Some(tracker);
        self
    }

    /// Set the concurrency semaphore used to cap in-flight requests.
    pub fn with_concurrency_semaphore(mut self, semaphore: Arc<tokio::sync::Semaphore>) -> Self {
        self.concurrency_semaphore = Some(semaphore);
        self
    }

    pub fn has_store(&self) -> bool {
        self.store.is_some()
    }
    pub fn has_broker(&self) -> bool {
        self.credential_broker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    pub fn has_rate_tracker(&self) -> bool {
        self.rate_tracker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    pub async fn has_mcp_runtime(&self) -> bool {
        self.mcp.lock().await.is_some()
    }

    /// Helper for durable/store-backed integrations: whether audit persistence can be attempted.
    pub fn audit_persistence_configured(&self) -> bool {
        self.store.is_some() && self.config.runtime_hooks.persist_audit_events
    }

    /// Configure in-memory rate/budget tracker state from config hooks (fail-closed defaults).
    /// Preserves an existing tracker across repeated hook preparation to keep runtime rate/budget
    /// state continuity (S1 restart-safe/runtime lifecycle behavior) unless hooks are disabled.
    pub fn configure_rate_limit_state(&self) {
        let mut rt = self.rate_tracker.lock().unwrap_or_else(|e| e.into_inner());
        if !self.config.runtime_hooks.enable_rate_limit_state {
            *rt = None;
            self.rate_limit_snapshot_dirty
                .store(false, Ordering::Relaxed);
            return;
        }
        if rt.is_some() {
            return;
        }
        let limits = self.config.rate_limits.clone();
        let configured = limits.per_token_window.is_some()
            || limits.per_token_tool_window.is_some()
            || limits.per_token_call_limit.is_some()
            || limits.per_token_budget.is_some();
        if configured {
            *rt = Some(InMemoryRateLimitTracker::new(limits));
            self.rate_limit_snapshot_dirty
                .store(false, Ordering::Relaxed);
        }
    }

    /// Ensure a tracker exists when a signed token carries `max_calls`, even if
    /// no global rate limits are configured: token call caps must still count.
    pub fn ensure_token_budget_tracker(&self) {
        if !self.config.runtime_hooks.enable_rate_limit_state {
            return;
        }
        self.configure_rate_limit_state();
        let mut rt = self.rate_tracker.lock().unwrap_or_else(|e| e.into_inner());
        if rt.is_none() {
            *rt = Some(InMemoryRateLimitTracker::new(
                self.config.rate_limits.clone(),
            ));
        }
    }

    /// Effective revocation ids merged from config and store (durable hook).
    /// Fails closed (returns error) if a configured store query fails.
    pub async fn effective_revoked_token_ids(&self) -> Result<Vec<String>, String> {
        let mut merged = self.config.revoked_token_ids.clone();
        if let Ok(synced) = self.synced_revocations.lock() {
            for id in synced.iter() {
                if !merged.iter().any(|x| x == id) {
                    merged.push(id.clone());
                }
            }
        }
        if self.store.is_some() && self.config.runtime_hooks.sync_revocations_from_store {
            let ids = self.load_revoked_token_ids_from_store().await?;
            for id in ids {
                if !merged.iter().any(|x| x == &id) {
                    merged.push(id);
                }
            }
        }
        Ok(merged)
    }

    async fn load_revoked_token_ids_from_store(&self) -> Result<Vec<String>, String> {
        let Some(store) = &self.store else {
            return Ok(Vec::new());
        };
        let recs = store
            .list_revocations(RevocationQuery::default())
            .await
            .map_err(|e| format!("store revocation query failed: {e}"))?;
        Ok(recs
            .into_iter()
            .map(|r| r.target_id)
            .filter(|s| !s.trim().is_empty())
            .collect())
    }

    /// Sync store-backed revocations into config for synchronous lifecycle checks.
    /// Fail-closed: returns error on store failure or when durable sync is required but unavailable.
    pub async fn sync_revocations_from_store(&self) -> Result<usize, String> {
        if !self.config.runtime_hooks.sync_revocations_from_store {
            return Ok(0);
        }
        if self.store.is_none() {
            return Err("revocation sync hook requires store (fail-closed)".into());
        }
        let ids = self.load_revoked_token_ids_from_store().await?;
        let mut added = 0usize;
        let mut synced = self
            .synced_revocations
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for id in ids {
            if !self.config.revoked_token_ids.iter().any(|x| x == &id)
                && !synced.iter().any(|x| x == &id)
            {
                synced.push(id);
                added += 1;
            }
        }
        Ok(added)
    }

    /// Persist in-memory lifecycle audit entries to durable store (append-before-return hook).
    /// Fail-closed: returns error on append failure and records metrics.
    /// One persist batch is a single store transaction/lock; the whole batch commits
    /// atomically or not at all. Per-persist full chain verify is dropped (O(chain) per
    /// persist); chain integrity is verified on `GET /v1/audit/verify` and on a periodic
    /// schedule instead — the appended entries' `prev_hash` equals the head hash read
    /// under lock, which the tail-lock design already guarantees structurally.
    /// Seal (chain + key-sign) audit entries against the durable store head before
    /// they are persisted, so signatures cover the final stored sequence/hash and
    /// verification fails closed on any tampering. No-op when keyed audit is not
    /// configured.
    pub async fn seal_audit_entries(&self, entries: &mut [AuditEntry]) -> Result<(), String> {
        let Some((hasher, key)) = audit_keyed_hasher(&self.config) else {
            return Ok(());
        };
        let Some(store) = &self.store else {
            return Ok(());
        };
        let events = store
            .query_audit(AuditQuery::default())
            .await
            .map_err(|e| format!("audit seal head query: {e}"))?;
        let mut prev_hash_hex = events
            .last()
            .and_then(|e| e.hash.as_deref().map(hex::encode))
            .unwrap_or_default();
        if prev_hash_hex.is_empty() {
            prev_hash_hex = "genesis".to_string();
        }
        for (i, entry) in entries.iter_mut().enumerate() {
            entry.prev_hash = prev_hash_hex.clone();
            entry.seq = i as u64; // 0-based for canonical payload; store assigns 1-based seq
            entry.hash = entry.compute_hash_with(&Sha256Hasher);
            sign_entry_with(entry, &hasher, &key);
            prev_hash_hex = entry.hash.clone();
        }
        Ok(())
    }

    pub async fn persist_audit_log(
        &self,
        log: &mut [AuditEntry],
    ) -> Result<Vec<AuditEvent>, String> {
        let Some(store) = &self.store else {
            return Err("audit persistence unavailable: no store configured".into());
        };
        if log.is_empty() {
            return Ok(vec![]);
        }
        // Keyed audit: gateway pre-computes and signs the durable chain, so the
        // store must preserve seq/prev_hash/hash/signature instead of reassigning them.
        let preserve_chain = matches!(self.config.audit_algorithm.as_deref(), Some("hmac-sha256"))
            && self.config.audit_key.is_some();
        self.seal_audit_entries(log).await?;
        let store_events: Vec<AuditEvent> = log
            .iter()
            .map(|e| to_store_audit_event(e, preserve_chain))
            .collect();
        match store.append_audit_events(&store_events).await {
            Ok(persisted) => {
                for _ in &persisted {
                    self.metrics.record_audit_append_success();
                }
                Ok(persisted)
            }
            Err(e) => {
                self.metrics.record_audit_append_failure();
                Err(format!("audit append failed (fail-closed): {e}"))
            }
        }
    }

    /// Approval integration hook: query store-backed approval records.
    pub async fn list_store_approvals(
        &self,
        query: ApprovalQuery,
    ) -> Result<Vec<ApprovalRecord>, String> {
        let Some(store) = &self.store else {
            return Err("approval store unavailable".into());
        };
        store
            .list_approvals(query)
            .await
            .map_err(|e| format!("approval query failed: {e}"))
    }

    /// Replay one durable store approval record into the local in-memory queue
    /// (poll-before-dispatch eviction). Store Pending is a no-op; terminal
    /// store statuses store the raw broker status (Expired -> TimedOut).
    /// Only applies when the id exists locally; never creates entries.
    pub fn replay_store_approval_locally(&self, rec: &ApprovalRecord) {
        let local_status = match rec.status {
            StoreApprovalStatus::Approved => broker::ApprovalStatus::Approved,
            StoreApprovalStatus::Denied => broker::ApprovalStatus::Denied,
            StoreApprovalStatus::Expired => broker::ApprovalStatus::TimedOut,
            StoreApprovalStatus::Pending => return,
        };
        let mut approvals = self.approvals.lock().unwrap_or_else(|e| e.into_inner());
        if approvals.get(&rec.id).is_some() {
            let _ = approvals.apply_replayed_status(&rec.id, local_status);
        }
    }

    /// Rehydrate pending approvals from durable store into in-memory approval queue.
    /// Restart-safe helper; idempotent for already-present approvals.
    /// Fail-closed when approval-store hook is enabled but store is unavailable.
    pub async fn rehydrate_pending_approvals_from_store(&self) -> Result<usize, String> {
        let Some(store) = &self.store else {
            if self.config.runtime_hooks.use_approval_store {
                return Err("approval store hook requires store (fail-closed)".into());
            }
            return Ok(0);
        };
        let pending = store
            .list_approvals(ApprovalQuery {
                status: Some(StoreApprovalStatus::Pending),
                ..Default::default()
            })
            .await
            .map_err(|e| format!("approval rehydration query failed (fail-closed): {e}"))?;
        // Terminal records (for evicting stale local pending entries below);
        // ApprovalQueue has no remove/delete API, so eviction replays the raw
        // store status via `apply_replayed_status`, dropping the entry from
        // `pending()` without a persistence-hook call.
        let all = store
            .list_approvals(ApprovalQuery::default())
            .await
            .map_err(|e| format!("approval rehydration query failed (fail-closed): {e}"))?;
        let mut restored = 0usize;
        let mut approvals = self.approvals.lock().unwrap_or_else(|e| e.into_inner());
        for rec in pending {
            let req = ApprovalRequest {
                id: rec.id.clone(),
                principal: "rehydrated".to_string(),
                action: rec.tool.clone(),
                resource: rec.task_id.clone(),
                reason: None,
            };
            let args_hash = if rec.args_hash.is_empty() {
                None
            } else {
                Some(rec.args_hash.clone())
            };
            match approvals.create_with_binding(req, None, args_hash) {
                Ok(()) => restored += 1,
                Err(broker::BrokerError::DuplicateApproval(_)) => {}
                Err(e) => {
                    return Err(format!(
                        "approval rehydration failed for {} (fail-closed): {e:?}",
                        rec.id
                    ));
                }
            }
        }
        // Evict stale local pending entries the store no longer has as Pending.
        for rec in &all {
            if rec.status == StoreApprovalStatus::Pending {
                continue;
            }
            let is_local_pending = approvals
                .get(&rec.id)
                .is_some_and(|r| r.status == broker::ApprovalStatus::Pending);
            if !is_local_pending {
                continue;
            }
            let local_status = match rec.status {
                StoreApprovalStatus::Approved => broker::ApprovalStatus::Approved,
                StoreApprovalStatus::Denied => broker::ApprovalStatus::Denied,
                StoreApprovalStatus::Expired => broker::ApprovalStatus::TimedOut,
                StoreApprovalStatus::Pending => continue,
            };
            approvals
                .apply_replayed_status(&rec.id, local_status)
                .map_err(|e| {
                    format!(
                        "approval rehydration eviction failed for {} (fail-closed): {e:?}",
                        rec.id
                    )
                })?;
        }
        Ok(restored)
    }

    /// Load persisted rate/budget counters into the in-memory tracker.
    /// Fail-closed on store read/deserialize/unsupported-version errors when persistence is enabled.
    ///
    /// Version guard: snapshots from a newer schema version are rejected; legacy snapshots with no
    /// version field are accepted as version 0.
    ///
    /// Config-drift semantics: restored counters are applied as-is; current configured limits are
    /// enforced on subsequent checks. If limits changed across restart, restored counts may be
    /// evaluated against the new limits (intentional, fail-closed toward enforcement).
    pub async fn load_rate_limit_snapshot_from_store(&self) -> Result<bool, String> {
        if !self.config.runtime_hooks.enable_rate_limit_state
            || !self.config.runtime_hooks.persist_rate_limit_state
        {
            return Ok(false);
        }
        let Some(store) = &self.store else {
            tracing::warn!(
                "rate_limit snapshot load skipped: store unavailable (no store configured); node may be degraded_audit_unavailable"
            );
            return Ok(false);
        };
        let rec = store
            .load_rate_limit_snapshot()
            .await
            .map_err(|e| format!("rate limit snapshot load failed (fail-closed): {e}"))?;
        let Some(rec) = rec else {
            return Ok(false);
        };
        let snapshot: scopegate_core::rate_limit::RateLimitTrackerSnapshot =
            serde_json::from_str(&rec.snapshot_json).map_err(|e| {
                format!("rate limit snapshot deserialize failed (fail-closed): {e}")
            })?;
        let supported = scopegate_core::rate_limit::RATE_LIMIT_SNAPSHOT_VERSION;
        if snapshot.version > supported {
            return Err(format!(
                "rate limit snapshot version {} exceeds supported version {supported} (fail-closed)",
                snapshot.version
            ));
        }
        self.configure_rate_limit_state();
        let mut rt = self.rate_tracker.lock().unwrap_or_else(|e| e.into_inner());
        let Some(tracker) = rt.as_mut() else {
            if self.config.runtime_hooks.enable_rate_limit_state {
                tracing::warn!(
                    "rate_limit snapshot load skipped: no tracker configured; node may be degraded_audit_unavailable"
                );
            }
            return Ok(false);
        };
        // Merge (not replace) so two nodes sharing one store keep each other's
        // increments; on first load the tracker is empty and merge == replace.
        // Sequential sharing is exact; truly concurrent increments from a stale
        // base can undercount by at most the concurrent delta (accepted risk).
        tracker.merge_snapshot(snapshot);
        self.rate_limit_snapshot_dirty
            .store(false, Ordering::Relaxed);
        Ok(true)
    }

    /// Persist current rate/budget counters for restart-safe recovery.
    /// Fail-closed on serialize/store errors when persistence is enabled with a store.
    ///
    /// Accepted risk: each dirty persist upserts one full global snapshot row (no per-token delta,
    /// checkpoint, or batching) and is not integrity-signed. Batching would defer a durable write
    /// past the fail-closed response, so overhead is bounded to one row write per dirty request.
    /// The stored row is loaded and max-merged with the local snapshot before writing, so
    /// sequential cross-node sharing is exact and a stale node cannot regress stored counts;
    /// truly concurrent increments from a stale base can undercount by at most the concurrent
    /// delta (accepted risk, errs toward max).
    pub async fn persist_rate_limit_snapshot_to_store(&self) -> Result<bool, String> {
        if !self.config.runtime_hooks.enable_rate_limit_state
            || !self.config.runtime_hooks.persist_rate_limit_state
        {
            self.rate_limit_snapshot_dirty
                .store(false, Ordering::Relaxed);
            return Ok(false);
        }
        let Some(store) = self.store.clone() else {
            tracing::warn!(
                "rate_limit snapshot persist skipped: store unavailable (no store configured); node may be degraded_audit_unavailable"
            );
            return Ok(false);
        };
        let local_snapshot = {
            let rt = self.rate_tracker.lock().unwrap_or_else(|e| e.into_inner());
            let Some(tracker) = rt.as_ref() else {
                if self.config.runtime_hooks.enable_rate_limit_state {
                    tracing::warn!(
                        "rate_limit snapshot persist skipped: no tracker configured; node may be degraded_audit_unavailable"
                    );
                }
                return Ok(false);
            };
            tracker.snapshot()
        };
        // Merge local into the stored snapshot (stored base + local max-merge)
        // instead of blindly overwriting, so a stale node cannot regress
        // counts another node already persisted. Load/deserialize/version
        // failures fail closed like the load path; never overwrite blindly.
        // Sequential sharing is exact via merge; truly concurrent increments
        // from a stale base can undercount by at most the concurrent delta.
        let mut expected_version: u32 = 0;
        let merged_snapshot = match store
            .load_rate_limit_snapshot()
            .await
            .map_err(|e| format!("rate limit snapshot load failed (fail-closed): {e}"))?
        {
            Some(rec) => {
                expected_version = rec.version;
                let stored: scopegate_core::rate_limit::RateLimitTrackerSnapshot =
                    serde_json::from_str(&rec.snapshot_json).map_err(|e| {
                        format!("rate limit snapshot deserialize failed (fail-closed): {e}")
                    })?;
                let supported = scopegate_core::rate_limit::RATE_LIMIT_SNAPSHOT_VERSION;
                if stored.version > supported {
                    return Err(format!(
                        "rate limit snapshot version {} exceeds supported version {supported} (fail-closed)",
                        stored.version
                    ));
                }
                let mut base = InMemoryRateLimitTracker::default();
                base.restore_snapshot(stored);
                base.merge_snapshot(local_snapshot.clone());
                base.snapshot()
            }
            None => local_snapshot.clone(),
        };
        let snapshot_json = serde_json::to_string(&merged_snapshot)
            .map_err(|e| format!("rate limit snapshot serialize failed (fail-closed): {e}"))?;
        let updated_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis().to_string())
            .unwrap_or_else(|_| "0".to_string());
        let mut rec = RateLimitSnapshotRecord {
            snapshot_json,
            updated_at,
            ..Default::default()
        };
        // Compare-and-swap with bounded retries: a concurrent node that
        // persisted first bumps the write counter, so a stale-base merge must
        // re-read, re-merge, and retry instead of blindly overwriting.
        let mut retries = 0u32;
        loop {
            match store
                .save_rate_limit_snapshot_cas(&rec, expected_version)
                .await
            {
                Ok(_) => {
                    self.rate_limit_snapshot_dirty
                        .store(false, Ordering::Relaxed);
                    return Ok(true);
                }
                Err(store::StoreError::Conflict(_)) => {
                    if retries >= 3 {
                        return Err(
                            "rate limit snapshot CAS exhausted retries (fail-closed)".into()
                        );
                    }
                    retries += 1;
                    // Re-read the stored base and re-merge local on top.
                    let stored = match store.load_rate_limit_snapshot().await {
                        Ok(Some(r)) => r,
                        Ok(None) => {
                            // Row vanished between read and CAS: retry with 0.
                            RateLimitSnapshotRecord {
                                snapshot_json: String::new(),
                                updated_at: String::new(),
                                version: 0,
                            }
                        }
                        Err(e) => {
                            return Err(format!(
                                "rate limit snapshot reload failed (fail-closed): {e}"
                            ))
                        }
                    };
                    let supported = scopegate_core::rate_limit::RATE_LIMIT_SNAPSHOT_VERSION;
                    let stored_snap: scopegate_core::rate_limit::RateLimitTrackerSnapshot =
                        serde_json::from_str(&stored.snapshot_json).map_err(|e| {
                            format!("rate limit snapshot deserialize failed (fail-closed): {e}")
                        })?;
                    if stored_snap.version > supported {
                        return Err(format!(
                            "rate limit snapshot version {} exceeds supported version {supported} (fail-closed)",
                            stored_snap.version
                        ));
                    }
                    let mut base = InMemoryRateLimitTracker::default();
                    base.restore_snapshot(stored_snap);
                    base.merge_snapshot(local_snapshot.clone());
                    let remerged = base.snapshot();
                    let remerged_json = serde_json::to_string(&remerged).map_err(|e| {
                        format!("rate limit snapshot serialize failed (fail-closed): {e}")
                    })?;
                    rec.snapshot_json.clone_from(&remerged_json);
                    expected_version = stored.version;
                }
                Err(e) => {
                    return Err(format!(
                        "rate limit snapshot save failed (fail-closed): {e}"
                    ));
                }
            }
        }
    }

    /// Persist rate/budget snapshot only when in-memory counters changed since last persist.
    /// This is the explicit async helper for sync handle paths that cannot await persistence.
    pub async fn persist_rate_limit_snapshot_if_dirty(&self) -> Result<bool, String> {
        if !self.rate_limit_snapshot_dirty.load(Ordering::Relaxed) {
            return Ok(false);
        }
        self.persist_rate_limit_snapshot_to_store().await
    }

    /// Apply configured durable hooks before handling (sync-revocations/rate-limit/approval state).
    /// Fail-closed on store sync/rehydration errors when hooks require durable state.
    pub async fn prepare_runtime_hooks(&self) -> Result<(), String> {
        if self.node_mode() == NodeMode::Degraded {
            return Err("degraded_audit_unavailable".into());
        }
        self.prepare_runtime_hooks_inner().await
    }

    async fn prepare_runtime_hooks_inner(&self) -> Result<(), String> {
        match self.prepare_runtime_hooks_inner_impl().await {
            Ok(()) => {
                if self.store.is_some() && !self.store_healthy().await {
                    self.set_node_mode(NodeMode::Degraded);
                    return Err("degraded_audit_unavailable".into());
                }
                self.set_node_mode(NodeMode::Healthy);
                Ok(())
            }
            Err(e) => {
                if self.store.is_some() {
                    self.set_node_mode(NodeMode::Degraded);
                }
                Err(e)
            }
        }
    }

    async fn prepare_runtime_hooks_inner_impl(&self) -> Result<(), String> {
        self.configure_rate_limit_state();
        self.configure_credential_broker();
        self.initialize_cedar_engine()?;
        if self.config.runtime_hooks.sync_revocations_from_store && self.store.is_none() {
            return Err("revocation sync hook requires store (fail-closed)".into());
        }
        self.sync_revocations_from_store().await.map(|_| ())?;
        self.load_rate_limit_snapshot_from_store().await?;
        if self.config.runtime_hooks.use_approval_store {
            if self.store.is_none() {
                return Err("approval store hook requires store (fail-closed)".into());
            }
            self.rehydrate_pending_approvals_from_store().await?;
        }
        Ok(())
    }

    pub fn spawn_health_poller(self: &Arc<Self>) {
        let secs = self.config.health_poll_interval_secs;
        if secs == 0 {
            return;
        }
        let this = self.clone();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(std::time::Duration::from_secs(secs));
            iv.tick().await;
            loop {
                iv.tick().await;
                this.poll_health_once().await;
            }
        });
    }

    pub fn spawn_approval_poller(self: &Arc<Self>) {
        let secs = self.config.approval_poll_interval_secs;
        if secs == 0 {
            return;
        }
        let this = self.clone();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(std::time::Duration::from_secs(secs));
            iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            iv.tick().await;
            loop {
                iv.tick().await;
                if this.config.runtime_hooks.use_approval_store {
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        this.rehydrate_pending_approvals_from_store(),
                    )
                    .await
                    {
                        Err(_) => {
                            tracing::warn!(
                                "approval poll rehydrate timed out (5s); will retry next tick"
                            )
                        }
                        Ok(Err(e)) => {
                            tracing::warn!(
                                "approval poll rehydrate failed: {e}; will retry next tick"
                            )
                        }
                        Ok(Ok(_)) => {}
                    }
                }
            }
        });
    }

    pub async fn poll_health_once(self: &Arc<Self>) -> NodeMode {
        let healthy = self.store_healthy().await;
        if !healthy {
            self.set_node_mode(NodeMode::Degraded);
        } else {
            match self.node_mode() {
                NodeMode::Degraded => {
                    if self.prepare_runtime_hooks_inner().await.is_err() {
                        self.set_node_mode(NodeMode::Degraded);
                    }
                }
                NodeMode::Starting => {
                    if self.prepare_runtime_hooks_inner().await.is_err() {
                        self.set_node_mode(NodeMode::Degraded);
                    }
                }
                NodeMode::Healthy => {}
            }
        }
        self.node_mode()
    }

    pub fn emit_event(&self, event: StreamEvent) {
        if let Ok(json) = serde_json::to_string(&event) {
            // Optional Redis fan-out (observability only): non-blocking
            // send on an unbounded channel never blocks; dropped when the
            // publish task is gone. Never blocks
            // or fails the local broadcast below.
            if let Ok(queue) = self.event_publish_tx.lock() {
                if let Some(tx) = queue.as_ref() {
                    let _ = tx.send(json.clone());
                }
            }
            let _ = self.events_tx.send(json);
        }
    }

    /// Enable opt-in Redis pub/sub fan-out for SSE events (observability
    /// only). Called from `main` startup only. Probes Redis first: on any
    /// failure it logs a warning, stays local-only, and returns `false`.
    /// On success spawns the publish task (fed by `emit_event`) and the
    /// subscribe task (forwards other processes' events into `events_tx`).
    /// Idempotent: a second call after success returns `true` immediately.
    pub async fn enable_redis_event_bus(&self, url: &str) -> bool {
        {
            let queue = self
                .event_publish_tx
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if queue.is_some() {
                return true;
            }
        }
        let bus = match event_bus::RedisEventBus::new(url) {
            Ok(bus) => Arc::new(bus),
            Err(e) => {
                tracing::warn!(error = %e, "redis event bus disabled: invalid redis url");
                return false;
            }
        };
        if let Err(e) = bus.probe().await {
            tracing::warn!(error = %e, "redis event bus disabled: initial connect failed, continuing local-only");
            return false;
        }
        let (publish_tx, publish_rx) = mpsc::unbounded_channel();
        *self
            .event_publish_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(publish_tx);
        tokio::spawn(event_bus::publish_loop(bus.clone(), publish_rx));
        let events_tx = self.events_tx.clone();
        tokio::spawn(async move {
            bus.subscribe_loop(events_tx).await;
        });
        tracing::info!(channel = event_bus::CHANNEL, "redis event bus enabled");
        true
    }

    pub async fn store_healthy(&self) -> bool {
        match &self.store {
            // Bounded: an unbounded health_check against a dead Postgres
            // blocks on sqlx pool acquire (~30s), which would stall the
            // degraded poller (and Starting readyz probes) past any
            // reasonable cadence. Timeout = unhealthy.
            Some(s) => matches!(
                tokio::time::timeout(std::time::Duration::from_secs(2), s.health_check()).await,
                Ok(Ok(()))
            ),
            None => false,
        }
    }

    fn connect_mcp_upstream(
        pool: &mut McpPool,
        sessions: &mut HashMap<UpstreamId, McpSession>,
        upstream: &UpstreamId,
    ) -> Result<(), PoolError> {
        let server = pool
            .server_config(upstream)
            .cloned()
            .ok_or_else(|| PoolError::UnknownUpstream(upstream.0.clone()))?;
        if let Some(existing) = sessions.get(upstream) {
            if existing.is_ready()
                && matches!(
                    pool.state(upstream),
                    Some(mcp_pool::ConnectionState::Connected)
                )
            {
                return Ok(());
            }
        }
        // Drop/replace any stale session before reconnect.
        sessions.remove(upstream);
        let _ = pool.set_state(upstream, mcp_pool::ConnectionState::Connecting);
        match server.transport {
            TransportKind::Stdio => match StdioLineSession::spawn(&server) {
                Ok(sess) => {
                    sessions.insert(upstream.clone(), McpSession::Stdio(sess));
                    if let Err(e) = pool.set_state(upstream, mcp_pool::ConnectionState::Connected) {
                        sessions.remove(upstream);
                        let _ = pool.set_state(upstream, mcp_pool::ConnectionState::Unhealthy);
                        return Err(e);
                    }
                    Ok(())
                }
                Err(e) => {
                    let _ = pool.set_state(upstream, mcp_pool::ConnectionState::Unhealthy);
                    Err(e)
                }
            },
            _ => {
                let _ = pool.set_state(upstream, mcp_pool::ConnectionState::Unhealthy);
                Err(PoolError::Unavailable(format!(
                    "unsupported transport for live dispatch: {:?}",
                    server.transport
                )))
            }
        }
    }

    /// Configure MCP pool runtime from config. Fail-closed: invalid/missing upstream config leaves mcp disabled.
    pub fn configure_mcp_runtime(&self) {
        if self.config.mcp_upstreams.is_empty() {
            *self.mcp.try_lock().expect("startup mcp lock") = None;
            return;
        }
        let mut pool = McpPool::default();
        let mut sessions = HashMap::new();
        let mut default_upstream: Option<UpstreamId> = self
            .config
            .mcp_default_upstream
            .as_ref()
            .map(|s| UpstreamId(s.clone()));
        for up in &self.config.mcp_upstreams {
            pool.register_with_server_config(up.server.clone(), up.pool);
            if Self::connect_mcp_upstream(&mut pool, &mut sessions, &up.server.id).is_err() {
                // Keep upstream registered but unavailable (fail-closed per dispatch).
                let _ = pool.set_state(&up.server.id, mcp_pool::ConnectionState::Unhealthy);
            }
            if default_upstream.is_none() {
                default_upstream = Some(up.server.id.clone());
            }
        }
        let selected = match default_upstream.clone() {
            Some(id) if pool.server_config(&id).is_some() => id,
            _ => {
                *self.mcp.try_lock().expect("startup mcp lock") = None;
                return;
            }
        };
        // Keep runtime available for registered upstreams (dispatch remains fail-closed if unavailable).
        *self.mcp.try_lock().expect("startup mcp lock") = Some(McpRuntime {
            pool,
            sessions,
            default_upstream: Some(selected),
        });
    }

    /// Starter policy pack: the safe read surface. Every tool call requires an
    /// explicit `[[rule]]` grant; Cedar's default-deny covers everything else.
    /// Principals are unrestricted for these read/health actions.
    const STARTER_CEDAR_POLICY: &str = r#"
permit(principal, action, resource) when { action == Action::"initialize" };
permit(principal, action, resource) when { action == Action::"ping" };
permit(principal, action, resource) when { action == Action::"tools/list" };
"#;

    /// Initialize Cedar policy engine and decision cache from config.
    /// Called during gateway startup or config reload.
    ///
    /// Cedar is the single decision source: the starter pack plus every
    /// `[[rule]]` is compiled into one `PolicySet`, and the optional inline
    /// `cedar_policy` / `cedar_policy_path` (mutually exclusive) is merged into
    /// the same set. There is no separate local-rule fallback. Compilation
    /// failure fails closed (startup error).
    /// Returns the policy config hash for cache versioning.
    pub fn initialize_cedar_engine(&self) -> Result<u64, String> {
        let mut src = String::from(Self::STARTER_CEDAR_POLICY);
        // Compile the [[rule]] list into the same Cedar policy set.
        for rule in &self.config.rules {
            src.push_str(
                &cedar_adapter::rule_to_cedar_policy(rule)
                    .map_err(|e| format!("invalid cedar rule {rule:?}: {e}"))?,
            );
        }
        // Optional inline/file policy merged into the same set (mutually exclusive).
        let mut extra = String::new();
        match (&self.config.cedar_policy, &self.config.cedar_policy_path) {
            (Some(_), Some(_)) => {
                return Err("cedar_policy and cedar_policy_path are mutually exclusive".into());
            }
            (Some(p), None) => extra.push_str(p),
            (None, Some(path)) => {
                extra = std::fs::read_to_string(path)
                    .map_err(|e| format!("cedar policy load error ({path}): {e}"))?;
            }
            (None, None) => {}
        }
        if !extra.trim().is_empty() {
            src.push_str(&extra);
        }

        let engine = CedarPolicyEngine::compile(&src)?;
        let mut engine_lock = self.cedar_engine.lock().unwrap_or_else(|e| e.into_inner());
        *engine_lock = Some(engine);

        // Compute a simple hash of the policy source for cache versioning
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut hasher = DefaultHasher::new();
        src.hash(&mut hasher);
        let version = hasher.finish();

        // Set cache version (bumping version clears the cache)
        self.decision_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set_version(version);

        Ok(version)
    }

    /// Reload Cedar policy engine from config (e.g., on config change).
    /// Returns new policy version hash.
    pub fn reload_cedar_engine(&self) -> Result<u64, String> {
        self.initialize_cedar_engine()
    }

    /// Get a reference to the Cedar engine if initialized.
    pub fn cedar_engine(&self) -> std::sync::MutexGuard<'_, Option<CedarPolicyEngine>> {
        self.cedar_engine.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Get a mutable reference to the decision cache.
    pub fn decision_cache(&self) -> std::sync::MutexGuard<'_, DecisionCache> {
        self.decision_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Dispatch an MCP call through pool→upstream abstraction with live stdio session forwarding.
    /// Fail-closed on unavailable/connect/dispatch errors; preserves pool health/metrics hooks.
    /// Uses internal MCP runtime lock so concurrent MCP requests do not serialize on global AppState.
    pub async fn dispatch_mcp_via_pool(
        &self,
        method: &str,
        payload: String,
        upstream: Option<&str>,
    ) -> Result<String, String> {
        let mut mcp = self.mcp.lock().await;
        let Some(rt) = mcp.as_mut() else {
            // If no upstream configured, allow local placeholder dispatch behavior via pool-less path caller.
            return Err("mcp_pool_unavailable".into());
        };
        let upstream_id = upstream
            .map(|s| UpstreamId(s.to_string()))
            .or_else(|| rt.default_upstream.clone())
            .ok_or_else(|| "mcp_upstream_unselected".to_string())?;
        let req = CallRequest {
            method: method.to_string(),
            payload,
        };

        // Ensure a live session exists for stdio upstreams before pool dispatch/acquire.
        let session_ready = rt
            .sessions
            .get(&upstream_id)
            .map(|s| s.is_ready())
            .unwrap_or(false);
        if !session_ready
            || !matches!(
                rt.pool.state(&upstream_id),
                Some(mcp_pool::ConnectionState::Connected)
            )
        {
            if let Err(e) = Self::connect_mcp_upstream(&mut rt.pool, &mut rt.sessions, &upstream_id)
            {
                return Err(format!("pool_dispatch_failed:{e}"));
            }
        }

        let mut dispatcher = RuntimeSessionDispatcher {
            sessions: &mut rt.sessions,
        };
        match rt.pool.dispatch(&upstream_id, &req, &mut dispatcher) {
            Ok(out) => Ok(out.response.payload),
            Err(e) => {
                // Fail-closed: any dispatch failure may leave runtime/session state suspect.
                // Drop session and mark unhealthy so next call reconnects cleanly.
                rt.sessions.remove(&upstream_id);
                let _ = rt
                    .pool
                    .set_state(&upstream_id, mcp_pool::ConnectionState::Unhealthy);
                Err(format!("pool_dispatch_failed:{e}"))
            }
        }
    }

    /// Execute request lifecycle using integrated abstractions.
    ///
    /// Note: sync path; rate/budget counter mutations are not durably persisted here.
    /// Use `handle_and_persist_audit` or `persist_rate_limit_snapshot_if_dirty` for restart safety.
    pub fn handle(&self, req: &InboundRequest) -> GatewayOutcome {
        let (out, _audit_log) = self.handle_with_audit_log(req);
        out
    }

    fn effective_config_for_lifecycle(&self) -> GatewayConfig {
        let mut cfg = self.config.clone();
        if let Ok(synced) = self.synced_revocations.lock() {
            for id in synced.iter() {
                if !cfg.revoked_token_ids.iter().any(|x| x == id) {
                    cfg.revoked_token_ids.push(id.clone());
                }
            }
        }
        cfg
    }

    /// Execute request lifecycle and return the in-memory audit log for durable/store-backed hooks.
    /// Preserves existing lifecycle behavior and fail-closed semantics.
    /// Uses Cedar engine + cache if initialized; otherwise falls back to local rules.
    pub fn handle_with_audit_log(&self, req: &InboundRequest) -> (GatewayOutcome, Vec<AuditEntry>) {
        let cfg = self.effective_config_for_lifecycle();
        let __t0 = std::time::Instant::now();
        let (out, audit_log) = {
            let mut approvals = self.approvals.lock().unwrap_or_else(|e| e.into_inner());
            let mut rate_tracker = self.rate_tracker.lock().unwrap_or_else(|e| e.into_inner());
            let rate_mut_before = rate_tracker.as_ref().map(|t| t.mutation_count());

            // Get engine and cache if Cedar is configured
            let engine_guard = self.cedar_engine.lock().unwrap_or_else(|e| e.into_inner());
            let mut cache_guard = self
                .decision_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let engine_ref = engine_guard.as_ref();
            let cache_ref = Some(&mut *cache_guard);

            // Get credential broker if configured
            let broker_guard = self
                .credential_broker
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let broker_ref = broker_guard.as_deref();

            let (out, audit_log) = match rate_tracker.as_mut() {
                Some(tracker) => handle_request_with_hooks_and_log_and_policy(
                    req,
                    &cfg,
                    &mut approvals,
                    Some(tracker),
                    engine_ref,
                    cache_ref,
                    broker_ref,
                ),
                None => handle_request_with_hooks_and_log_and_policy(
                    req,
                    &cfg,
                    &mut approvals,
                    None,
                    engine_ref,
                    cache_ref,
                    broker_ref,
                ),
            };
            if let Some(before) = rate_mut_before {
                if rate_tracker
                    .as_ref()
                    .is_some_and(|t| t.mutation_count() != before)
                {
                    self.rate_limit_snapshot_dirty
                        .store(true, Ordering::Relaxed);
                }
            }
            if self.config.metrics_enabled {
                let pending = approvals.pending(req.now).len() as u64;
                self.metrics.set_approvals_pending(pending);
            }
            (out, audit_log)
        };
        if self.config.metrics_enabled {
            let latency_ms = __t0.elapsed().as_millis() as u64;
            self.metrics.record_decision(out.allowed, latency_ms);
            if !out.allowed && out.stage == Stage::Upstream {
                self.metrics.record_upstream_error();
            }
            self.metrics.set_audit_lag(audit_log.len() as u64);
        }
        self.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
        if out.allowed {
            self.metrics
                .requests_allowed
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.metrics.requests_denied.fetch_add(1, Ordering::Relaxed);
        }
        self.emit_event(StreamEvent {
            kind: if out.allowed {
                "task.allowed"
            } else {
                "task.denied"
            }
            .into(),
            message: format!("stage={:?}", out.stage),
            task_id: Some(req.task_id.clone()),
        });
        (out, audit_log)
    }

    /// Execute lifecycle and enforce durable audit append-before-return when configured.
    /// Fail-closed: persistence errors or missing durable audit store deny the outcome.
    pub async fn handle_and_persist_audit(
        &self,
        req: &InboundRequest,
    ) -> (GatewayOutcome, Vec<AuditEntry>) {
        let persist_required = self.config.runtime_hooks.persist_audit_events;
        let (out, mut audit_log) = self.handle_with_audit_log(req);
        if persist_required {
            if self.store.is_none() {
                if out.allowed {
                    self.metrics
                        .requests_allowed
                        .fetch_sub(1, Ordering::Relaxed);
                    self.metrics.requests_denied.fetch_add(1, Ordering::Relaxed);
                }
                self.emit_event(StreamEvent {
                    kind: "audit.persist_denied".into(),
                    message: "audit persistence required but store unavailable".into(),
                    task_id: Some(req.task_id.clone()),
                });
                return (
                    audit_persistence_denied(
                        &audit_log,
                        req.request_id.as_str(),
                        "audit persistence required but store unavailable",
                    ),
                    audit_log,
                );
            }
            if let Err(e) = self.persist_audit_log(&mut audit_log).await {
                if out.allowed {
                    self.metrics
                        .requests_allowed
                        .fetch_sub(1, Ordering::Relaxed);
                    self.metrics.requests_denied.fetch_add(1, Ordering::Relaxed);
                }
                self.emit_event(StreamEvent {
                    kind: "audit.persist_denied".into(),
                    message: format!("audit persistence failed: {e}"),
                    task_id: Some(req.task_id.clone()),
                });
                return (
                    audit_persistence_denied(&audit_log, req.request_id.as_str(), e),
                    audit_log,
                );
            }
        }
        if self.rate_limit_snapshot_dirty.load(Ordering::Relaxed) {
            if let Err(e) = self.persist_rate_limit_snapshot_if_dirty().await {
                if out.allowed {
                    self.metrics
                        .requests_allowed
                        .fetch_sub(1, Ordering::Relaxed);
                    self.metrics.requests_denied.fetch_add(1, Ordering::Relaxed);
                }
                self.emit_event(StreamEvent {
                    kind: "rate_limit.persist_denied".into(),
                    message: format!("rate limit snapshot persist failed: {e}"),
                    task_id: Some(req.task_id.clone()),
                });
                return (
                    runtime_integration_denied(
                        &audit_log,
                        Stage::BudgetRateLimit,
                        req.request_id.to_string(),
                        format!("rate limit snapshot persistence failed (fail-closed): {e}"),
                    ),
                    audit_log,
                );
            }
        }
        (out, audit_log)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::StoreSelection;
    use crate::lifecycle::{RequestHints, Stage};
    use broker::ApprovalStatus;
    use scopegate_core::policy::{PolicyDecision, Rule};
    use scopegate_core::rate_limit::InMemoryRateLimitTracker;
    use scopegate_core::taint::OperationTarget;
    use scopegate_core::token::{Budget, Expiry, RevocationId, Scope, TaskToken};
    use std::sync::Arc;
    use store::{InMemoryStore, RevocationRecord, StoreConfig};

    fn base_req() -> InboundRequest {
        InboundRequest {
            task_id: "task-state-1".into(),
            principal: "agent".into(),
            action: "tool.invoke".into(),
            resource: "tool".into(),
            token: TaskToken {
                revocation_id: RevocationId("rev-state-1".into()),
                scopes: vec![Scope("tool.invoke".into())],
                budget: Budget { max_calls: Some(1) },
                expires_at: Some(Expiry(100)),
                attenuation: None,
            },
            operation: OperationTarget::other("local"),
            taint_labels: vec![],
            secret: None,
            now: 1,
            approval_deadline: Some(10),
            approval_resolution: Some(ApprovalStatus::Approved),
            hints: RequestHints::default(),
            request_id: "test-req-1".into(),
        }
    }

    #[test]
    fn handle_with_audit_log_returns_chain_for_store_hooks() {
        let mut state = AppState::fail_closed();
        state.config = state.config.clone().with_rules(vec![Rule::exact(
            "agent",
            "tool.invoke",
            "tool",
            PolicyDecision::Permit,
        )]);
        let req = base_req();
        let (out, log) = state.handle_with_audit_log(&req);
        assert!(out.allowed);
        assert!(!log.is_empty());
        // Default audit algorithm is sha256: verify with the sha256 hasher.
        let hasher = scopegate_core::audit::runtime_hasher("sha256").expect("sha2 feature");
        assert!(scopegate_core::audit::verify_chain_with(
            &log,
            hasher.as_ref()
        ));
        assert_eq!(state.metrics.requests_total.load(Ordering::Relaxed), 1);
        assert_eq!(state.metrics.requests_allowed.load(Ordering::Relaxed), 1);
        assert_eq!(state.metrics.requests_denied.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn handle_preserves_fail_closed_denials_and_metrics() {
        let state = AppState::fail_closed();
        let req = base_req(); // no permit rules => policy deny/fail-closed
        let out = state.handle(&req);
        assert!(!out.allowed);
        assert_eq!(out.stage, Stage::Denied);
        assert_eq!(state.metrics.requests_total.load(Ordering::Relaxed), 1);
        assert_eq!(state.metrics.requests_denied.load(Ordering::Relaxed), 1);
        assert_eq!(state.metrics.requests_allowed.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn state_helpers_reflect_store_and_rate_tracker_configuration() {
        let mut state = AppState::fail_closed();
        assert!(!state.audit_persistence_configured());
        assert!(!state.has_rate_tracker());
        state.config.runtime_hooks.persist_audit_events = true;
        let store = Arc::new(InMemoryStore::new(StoreConfig {
            backend: store::BackendKind::InMemory,
            database_url: "memory://".into(),
            fail_closed_on_audit_error: true,
        })) as Arc<dyn Store>;
        state = state.with_store(store);
        assert!(state.audit_persistence_configured());
        state = state.with_rate_tracker(InMemoryRateLimitTracker::new(
            scopegate_core::rate_limit::Limits::default(),
        ));
        assert!(state.has_rate_tracker());
        state.metrics.record_audit_append_success();
        state.metrics.record_audit_append_failure();
        assert_eq!(state.metrics.audit_appends.load(Ordering::Relaxed), 1);
        assert_eq!(
            state.metrics.audit_append_failures.load(Ordering::Relaxed),
            1
        );
    }

    #[test]
    fn configure_rate_limit_state_from_config_hooks() {
        let mut state = AppState::fail_closed();
        state.config.runtime_hooks.enable_rate_limit_state = true;
        state.config.rate_limits.per_token_call_limit = Some(2);
        state.configure_rate_limit_state();
        assert!(state.has_rate_tracker());
        state.config.runtime_hooks.enable_rate_limit_state = false;
        state.configure_rate_limit_state();
        assert!(!state.has_rate_tracker());
    }

    #[tokio::test]
    async fn syncs_revocations_from_store_and_persists_audit_fail_closed() {
        let store = Arc::new(InMemoryStore::default()) as Arc<dyn Store>;
        store
            .record_revocation(RevocationRecord {
                id: "r1".into(),
                target_kind: "token".into(),
                target_id: "rev-state-1".into(),
                reason: Some("test".into()),
                revoked_at: "1".into(),
                revoked_by: None,
            })
            .await
            .unwrap();

        let mut state = AppState::fail_closed().with_store(store);
        state.config.store_selection = StoreSelection::SqliteWal; // durable hook context
        state.config.runtime_hooks.sync_revocations_from_store = true;
        state.config.runtime_hooks.persist_audit_events = true;
        let added = state.sync_revocations_from_store().await.unwrap();
        assert_eq!(added, 1);
        assert!(state
            .effective_revoked_token_ids()
            .await
            .unwrap()
            .iter()
            .any(|s| s == "rev-state-1"));

        let req = base_req();
        state.config = state.config.clone().with_rules(vec![Rule::exact(
            "agent",
            "tool.invoke",
            "tool",
            PolicyDecision::Permit,
        )]);
        let (out, mut log) = state.handle_with_audit_log(&req);
        assert!(!out.allowed); // revoked by synced id
        let persisted = state.persist_audit_log(&mut log).await.unwrap();
        assert_eq!(persisted.len(), log.len());
        assert!(state.metrics.audit_appends.load(Ordering::Relaxed) as usize >= log.len());
    }

    #[tokio::test]
    async fn persist_audit_fails_closed_without_store() {
        let state = AppState::fail_closed();
        let mut empty: Vec<scopegate_core::audit::AuditEntry> = vec![];
        let err = state.persist_audit_log(&mut empty).await.unwrap_err();
        assert!(err.contains("no store configured"));
    }

    #[tokio::test]
    async fn persist_audit_log_batch_contiguous() {
        let store = Arc::new(InMemoryStore::default()) as Arc<dyn Store>;
        let mut state = AppState::fail_closed().with_store(store.clone());
        state.config.runtime_hooks.persist_audit_events = true;

        let req = base_req();
        let (_, mut log) = state.handle_with_audit_log(&req);
        assert!(!log.is_empty());
        let persisted = state.persist_audit_log(&mut log).await.unwrap();
        assert_eq!(persisted.len(), log.len());
        let seqs: Vec<i64> = persisted.iter().map(|e| e.seq).collect();
        assert_eq!(seqs, (1..=log.len() as i64).collect::<Vec<_>>());
        for w in persisted.windows(2) {
            assert_eq!(w[1].prev_hash, w[0].hash);
        }
        let rep = store.verify_audit_chain().await.unwrap();
        assert!(rep.ok && rep.checked_events == log.len() as u64);

        // A second batch continues from the head (not restarted at 1).
        let req2 = base_req();
        let (_, mut log2) = state.handle_with_audit_log(&req2);
        let persisted2 = state.persist_audit_log(&mut log2).await.unwrap();
        let start = *seqs.last().unwrap() + 1;
        let seqs2: Vec<i64> = persisted2.iter().map(|e| e.seq).collect();
        assert_eq!(
            seqs2,
            (start..=start + log2.len() as i64 - 1).collect::<Vec<_>>()
        );
        let rep = store.verify_audit_chain().await.unwrap();
        assert!(rep.ok && rep.checked_events == (log.len() + log2.len()) as u64);
    }

    #[tokio::test]
    async fn handle_and_persist_audit_enforces_append_before_return_when_configured() {
        let store = Arc::new(InMemoryStore::default()) as Arc<dyn Store>;
        let mut state = AppState::fail_closed().with_store(store);
        state.config = state.config.clone().with_rules(vec![Rule::exact(
            "agent",
            "tool.invoke",
            "tool",
            PolicyDecision::Permit,
        )]);
        state.config.runtime_hooks.persist_audit_events = true;

        let req = base_req();
        let (out, log) = state.handle_and_persist_audit(&req).await;
        assert!(out.allowed);
        assert!(out.audit_verified);
        assert!(!log.is_empty());
        assert!(state.metrics.audit_appends.load(Ordering::Relaxed) as usize >= log.len());

        // No persistence configured => original outcome returned without store dependency.
        let mut no_persist = AppState::fail_closed();
        no_persist.config = no_persist.config.clone().with_rules(vec![Rule::exact(
            "agent",
            "tool.invoke",
            "tool",
            PolicyDecision::Permit,
        )]);
        let (out2, _) = no_persist.handle_and_persist_audit(&base_req()).await;
        assert!(out2.allowed);
    }

    #[tokio::test]
    async fn handle_and_persist_audit_fails_closed_when_required_store_missing() {
        let mut state = AppState::fail_closed();
        state.config = state.config.clone().with_rules(vec![Rule::exact(
            "agent",
            "tool.invoke",
            "tool",
            PolicyDecision::Permit,
        )]);
        state.config.runtime_hooks.persist_audit_events = true;

        let (out, log) = state.handle_and_persist_audit(&base_req()).await;
        assert!(
            !out.allowed,
            "must deny when append-before-return unavailable"
        );
        assert_eq!(out.stage, Stage::Audit);
        assert!(matches!(
            out.error,
            Some(crate::lifecycle::GatewayError::AuditInvalid)
        ));
        assert!(!log.is_empty());
        assert_eq!(state.metrics.requests_total.load(Ordering::Relaxed), 1);
        assert_eq!(state.metrics.requests_allowed.load(Ordering::Relaxed), 0);
        assert_eq!(state.metrics.requests_denied.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn prepare_runtime_hooks_rehydrates_pending_approvals_when_enabled() {
        let store = Arc::new(InMemoryStore::default()) as Arc<dyn Store>;
        store
            .create_approval(store::ApprovalRecord {
                id: "ap-1".into(),
                task_id: "task-state-1".into(),
                tool: "tool.invoke".into(),
                args_hash: "h1".into(),
                status: store::ApprovalStatus::Pending,
                created_at: "1".into(),
                resolved_at: None,
                resolver: None,
            })
            .await
            .unwrap();

        let mut state = AppState::fail_closed().with_store(store);
        state.config.runtime_hooks.use_approval_store = true;
        state.prepare_runtime_hooks().await.unwrap();
        assert!(state
            .approvals
            .lock()
            .expect("approvals lock")
            .get("ap-1")
            .is_some());

        // idempotent sync
        state.prepare_runtime_hooks().await.unwrap();
        assert!(state
            .approvals
            .lock()
            .expect("approvals lock")
            .get("ap-1")
            .is_some());
    }

    #[tokio::test]
    async fn rehydrate_pending_approvals_is_restart_safe_without_store() {
        let state = AppState::fail_closed();
        let restored = state
            .rehydrate_pending_approvals_from_store()
            .await
            .unwrap();
        assert_eq!(restored, 0);
    }

    #[tokio::test]
    async fn durable_hooks_fail_closed_when_store_missing() {
        let mut rev = AppState::fail_closed();
        rev.config.runtime_hooks.sync_revocations_from_store = true;
        assert!(rev.prepare_runtime_hooks().await.is_err());
        assert!(rev.sync_revocations_from_store().await.is_err());

        let mut appr = AppState::fail_closed();
        appr.config.runtime_hooks.use_approval_store = true;
        assert!(appr.prepare_runtime_hooks().await.is_err());
        assert!(appr.rehydrate_pending_approvals_from_store().await.is_err());
    }

    fn fake_stdio_mcp_server_args() -> Vec<String> {
        let script = r#"
import sys, json
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        req = json.loads(line)
    except Exception:
        continue
    mid = req.get("id")
    method = req.get("method")
    if method == "initialize":
        res = {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "fake-stdio", "version": "1"},
        }
    elif method == "tools/list":
        res = {"tools": [{"name": "echo", "inputSchema": {"type": "object"}}]}
    elif method == "tools/call":
        res = {"content": [{"type": "text", "text": "called"}], "isError": False}
    elif method == "ping":
        res = {}
    else:
        print(json.dumps({"jsonrpc":"2.0","id":mid,"error":{"code":-32601,"message":"method not found"}}), flush=True)
        continue
    print(json.dumps({"jsonrpc":"2.0","id":mid,"result":res}), flush=True)
"#;
        vec!["-u".into(), "-c".into(), script.into()]
    }

    #[tokio::test]
    async fn configure_mcp_runtime_dispatches_stdio_initialize_list_and_call() {
        let mut state = AppState::fail_closed();
        let server = mcp_pool::UpstreamServerConfig::with_stdio(
            "fake",
            "python3",
            fake_stdio_mcp_server_args(),
        );
        state.config.mcp_upstreams = vec![crate::config::McpUpstreamConfig {
            server,
            pool: mcp_pool::UpstreamConfig::default(),
        }];
        state.config.mcp_default_upstream = Some("fake".into());

        state.configure_mcp_runtime();
        let rt_guard = state.mcp.lock().await;
        let rt = rt_guard.as_ref().expect("mcp runtime configured");
        assert_eq!(
            rt.pool.state(&UpstreamId("fake".into())),
            Some(mcp_pool::ConnectionState::Connected)
        );
        assert!(rt
            .sessions
            .get(&UpstreamId("fake".into()))
            .is_some_and(|s| s.is_ready()));
        drop(rt_guard);

        // Non-envelope params form should still dispatch to initialize (forward normalization path).
        let init_obj = state
            .dispatch_mcp_via_pool(
                "initialize",
                r#"{"protocolVersion":"2024-11-05","capabilities":{}}"#.to_string(),
                None,
            )
            .await
            .expect("initialize via params normalization");
        assert!(init_obj.contains("protocolVersion"), "init_obj={init_obj}");

        for (method, payload, needle) in [
            (
                "initialize",
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
                "protocolVersion",
            ),
            (
                "tools/list",
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
                "\"tools\"",
            ),
            (
                "tools/call",
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#,
                "called",
            ),
        ] {
            let out = state
                .dispatch_mcp_via_pool(method, payload.to_string(), None)
                .await
                .expect(method);
            assert!(out.contains(needle), "method={method} out={out}");
        }
    }

    #[tokio::test]
    async fn configure_mcp_runtime_fail_closed_on_stdio_connect_error() {
        let mut state = AppState::fail_closed();
        let server = mcp_pool::UpstreamServerConfig::with_stdio(
            "bad",
            "/definitely/missing-mcp-binary",
            vec![],
        );
        state.config.mcp_upstreams = vec![crate::config::McpUpstreamConfig {
            server,
            pool: mcp_pool::UpstreamConfig::default(),
        }];
        state.config.mcp_default_upstream = Some("bad".into());

        state.configure_mcp_runtime();
        let err = state
            .dispatch_mcp_via_pool(
                "initialize",
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#.into(),
                None,
            )
            .await
            .expect_err("dispatch must fail closed when stdio connect unavailable");
        assert!(err.contains("pool_dispatch_failed"), "{err}");
    }

    #[tokio::test]
    async fn dispatch_mcp_via_pool_fails_closed_without_runtime() {
        let state = AppState::fail_closed();
        let err = state
            .dispatch_mcp_via_pool(
                "initialize",
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#.into(),
                None,
            )
            .await
            .expect_err("no runtime");
        assert_eq!(err, "mcp_pool_unavailable");
    }

    #[tokio::test]
    async fn prepare_runtime_hooks_configures_rate_tracker_for_s1_live_proof() {
        let mut state = AppState::fail_closed();
        state.config.runtime_hooks.enable_rate_limit_state = true;
        state.config.rate_limits.per_token_call_limit = Some(1);
        state.prepare_runtime_hooks().await.unwrap();
        assert!(state.has_rate_tracker());
    }

    #[tokio::test]
    async fn rate_limit_snapshot_restarts_restore_counters_fail_closed() {
        let store = Arc::new(InMemoryStore::default()) as Arc<dyn Store>;
        let mut state1 = AppState::fail_closed().with_store(store.clone());
        state1.config = state1.config.clone().with_rules(vec![Rule::exact(
            "agent",
            "tool.invoke",
            "tool",
            PolicyDecision::Permit,
        )]);
        state1.config.runtime_hooks.enable_rate_limit_state = true;
        state1.config.rate_limits.per_token_call_limit = Some(2);
        state1.prepare_runtime_hooks().await.unwrap();

        let req = base_req();
        let (out1, _) = state1.handle_and_persist_audit(&req).await;
        assert!(
            out1.allowed,
            "first call should be allowed: {:?}",
            out1.error
        );

        let mut state2 = AppState::fail_closed().with_store(store);
        state2.config = state2.config.clone().with_rules(vec![Rule::exact(
            "agent",
            "tool.invoke",
            "tool",
            PolicyDecision::Permit,
        )]);
        state2.config.runtime_hooks.enable_rate_limit_state = true;
        state2.config.rate_limits.per_token_call_limit = Some(2);
        state2.prepare_runtime_hooks().await.unwrap();

        let count = {
            let g = state2.rate_tracker.lock().expect("rate tracker lock");
            g.as_ref()
                .expect("tracker restored")
                .token_total_calls(&base_req().token.revocation_id.0)
        };
        assert_eq!(count, 1);

        let (out2, _) = state2.handle_and_persist_audit(&base_req()).await;
        assert!(out2.allowed, "second call after restart should be allowed");
        let (out3, _) = state2.handle_and_persist_audit(&base_req()).await;
        assert!(
            !out3.allowed,
            "third call should be denied by restored counter"
        );
        assert!(matches!(
            out3.error,
            Some(crate::lifecycle::GatewayError::BudgetOrRateLimited(_))
        ));
    }

    fn rate_limited_state(store: Arc<dyn Store>) -> AppState {
        let mut state = AppState::fail_closed().with_store(store);
        state.config = state.config.clone().with_rules(vec![Rule::exact(
            "agent",
            "tool.invoke",
            "tool",
            PolicyDecision::Permit,
        )]);
        state.config.runtime_hooks.enable_rate_limit_state = true;
        state.config.runtime_hooks.persist_rate_limit_state = true;
        state.config.rate_limits.per_token_call_limit = Some(2);
        state
    }

    #[tokio::test]
    async fn rate_limit_cross_node_visibility_via_merge() {
        let store = Arc::new(InMemoryStore::default()) as Arc<dyn Store>;
        let node_a = rate_limited_state(store.clone());
        node_a.prepare_runtime_hooks().await.unwrap();
        let (out_a1, _) = node_a.handle_and_persist_audit(&base_req()).await;
        assert!(out_a1.allowed, "node A first call: {:?}", out_a1.error);

        let node_b = rate_limited_state(store.clone());
        node_b.prepare_runtime_hooks().await.unwrap();
        let (out_b1, _) = node_b.handle_and_persist_audit(&base_req()).await;
        assert!(out_b1.allowed, "node B call: {:?}", out_b1.error);

        // A re-prepares: merge must surface B's increment (count 2), so the
        // next A call is denied at per_token_call_limit=2.
        node_a.prepare_runtime_hooks().await.unwrap();
        let count = {
            let g = node_a.rate_tracker.lock().expect("rate tracker lock");
            g.as_ref()
                .expect("tracker present")
                .token_total_calls(&base_req().token.revocation_id.0)
        };
        assert_eq!(count, 2, "node A must see node B's consumed call");
        let (out_a2, _) = node_a.handle_and_persist_audit(&base_req()).await;
        assert!(!out_a2.allowed, "third cross-node call must be denied");
        assert!(matches!(
            out_a2.error,
            Some(crate::lifecycle::GatewayError::BudgetOrRateLimited(_))
        ));
    }

    #[tokio::test]
    async fn rate_limit_stale_persist_does_not_regress_stored_counts() {
        let store = Arc::new(InMemoryStore::default()) as Arc<dyn Store>;
        let node_a = rate_limited_state(store.clone());
        node_a.prepare_runtime_hooks().await.unwrap();
        let (out_a1, _) = node_a.handle_and_persist_audit(&base_req()).await;
        assert!(out_a1.allowed);

        let node_b = rate_limited_state(store.clone());
        node_b.prepare_runtime_hooks().await.unwrap();
        let (out_b1, _) = node_b.handle_and_persist_audit(&base_req()).await;
        assert!(out_b1.allowed, "node B call advances stored count to 2");

        // Stale node A (local count still 1) persists without re-loading;
        // merge-on-persist must not regress the stored count from 2 to 1.
        assert!(node_a.persist_rate_limit_snapshot_to_store().await.unwrap());
        let rec = store
            .load_rate_limit_snapshot()
            .await
            .unwrap()
            .expect("snapshot persisted");
        let stored: scopegate_core::rate_limit::RateLimitTrackerSnapshot =
            serde_json::from_str(&rec.snapshot_json).unwrap();
        assert_eq!(
            stored.tokens[&base_req().token.revocation_id.0].total_calls,
            2,
            "stale persist must not decrease stored count"
        );
    }

    #[tokio::test]
    async fn rehydrate_evicts_local_pending_resolved_in_store() {
        let store = Arc::new(InMemoryStore::default()) as Arc<dyn Store>;
        store
            .create_approval(store::ApprovalRecord {
                id: "ap-evict".into(),
                task_id: "task-state-1".into(),
                tool: "tool.invoke".into(),
                args_hash: "h1".into(),
                status: store::ApprovalStatus::Pending,
                created_at: "1".into(),
                resolved_at: None,
                resolver: None,
            })
            .await
            .unwrap();
        store
            .resolve_approval(
                "ap-evict",
                store::ApprovalStatus::Approved,
                Some("resolver".into()),
                "2".into(),
            )
            .await
            .unwrap();

        let mut state = AppState::fail_closed().with_store(store);
        state.config.runtime_hooks.use_approval_store = true;
        state
            .approvals
            .lock()
            .expect("approvals lock")
            .create_with_binding(
                ApprovalRequest {
                    id: "ap-evict".into(),
                    principal: "agent".into(),
                    action: "tool.invoke".into(),
                    resource: "tool".into(),
                    reason: None,
                },
                None,
                None,
            )
            .unwrap();
        assert_eq!(
            state
                .approvals
                .lock()
                .expect("approvals lock")
                .get("ap-evict")
                .map(|r| r.status),
            Some(ApprovalStatus::Pending)
        );

        let restored = state
            .rehydrate_pending_approvals_from_store()
            .await
            .unwrap();
        assert_eq!(restored, 0);
        assert_eq!(
            state
                .approvals
                .lock()
                .expect("approvals lock")
                .get("ap-evict")
                .map(|r| r.status),
            Some(ApprovalStatus::Approved),
            "store-terminal approval must evict the stale local pending entry"
        );
    }

    #[tokio::test]
    async fn rehydrate_evicts_local_pending_with_expired_store_status_as_raw_timed_out() {
        let store = Arc::new(InMemoryStore::default()) as Arc<dyn Store>;
        store
            .create_approval(store::ApprovalRecord {
                id: "ap-evict-exp".into(),
                task_id: "task-state-1".into(),
                tool: "tool.invoke".into(),
                args_hash: "h1".into(),
                status: store::ApprovalStatus::Pending,
                created_at: "1".into(),
                resolved_at: None,
                resolver: None,
            })
            .await
            .unwrap();
        store
            .resolve_approval(
                "ap-evict-exp",
                store::ApprovalStatus::Expired,
                Some("resolver".into()),
                "2".into(),
            )
            .await
            .unwrap();

        let mut state = AppState::fail_closed().with_store(store);
        state.config.runtime_hooks.use_approval_store = true;
        state
            .approvals
            .lock()
            .expect("approvals lock")
            .create_with_binding(
                ApprovalRequest {
                    id: "ap-evict-exp".into(),
                    principal: "agent".into(),
                    action: "tool.invoke".into(),
                    resource: "tool".into(),
                    reason: None,
                },
                None,
                None,
            )
            .unwrap();

        let restored = state
            .rehydrate_pending_approvals_from_store()
            .await
            .unwrap();
        assert_eq!(restored, 0);
        let rec = state
            .approvals
            .lock()
            .expect("approvals lock")
            .get("ap-evict-exp")
            .cloned()
            .expect("local record retained");
        assert_eq!(rec.status, ApprovalStatus::TimedOut, "raw broker status");
        assert_eq!(rec.status.effective(), ApprovalStatus::Denied);
    }

    #[tokio::test]
    async fn approval_poller_evicts_local_pending_without_manual_rehydrate() {
        let store = Arc::new(InMemoryStore::default()) as Arc<dyn Store>;
        store
            .create_approval(store::ApprovalRecord {
                id: "ap-poll".into(),
                task_id: "task-state-1".into(),
                tool: "tool.invoke".into(),
                args_hash: "h1".into(),
                status: store::ApprovalStatus::Pending,
                created_at: "1".into(),
                resolved_at: None,
                resolver: None,
            })
            .await
            .unwrap();
        store
            .resolve_approval(
                "ap-poll",
                store::ApprovalStatus::Denied,
                Some("node-b".into()),
                "2".into(),
            )
            .await
            .unwrap();

        let mut state = AppState::fail_closed().with_store(store);
        state.config.runtime_hooks.use_approval_store = true;
        state.config.approval_poll_interval_secs = 1;
        state
            .approvals
            .lock()
            .expect("approvals lock")
            .create_with_binding(
                ApprovalRequest {
                    id: "ap-poll".into(),
                    principal: "agent".into(),
                    action: "tool.invoke".into(),
                    resource: "tool".into(),
                    reason: None,
                },
                None,
                None,
            )
            .unwrap();
        let state = Arc::new(state);
        state.spawn_approval_poller();

        let mut local_status = None;
        for _ in 0..50 {
            local_status = state
                .approvals
                .lock()
                .expect("approvals lock")
                .get("ap-poll")
                .map(|r| r.status);
            if local_status == Some(ApprovalStatus::Denied) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(
            local_status,
            Some(ApprovalStatus::Denied),
            "poller must evict local pending to Denied within 5s"
        );
    }

    #[tokio::test]
    async fn rate_limit_snapshot_config_drift_applies_new_limits_to_restored_counts() {
        let store = Arc::new(InMemoryStore::default()) as Arc<dyn Store>;
        let mut state1 = AppState::fail_closed().with_store(store.clone());
        state1.config = state1.config.clone().with_rules(vec![Rule::exact(
            "agent",
            "tool.invoke",
            "tool",
            PolicyDecision::Permit,
        )]);
        state1.config.runtime_hooks.enable_rate_limit_state = true;
        state1.config.runtime_hooks.persist_rate_limit_state = true;
        state1.config.rate_limits.per_token_call_limit = Some(2);
        state1.prepare_runtime_hooks().await.unwrap();
        let (out1, _) = state1.handle_and_persist_audit(&base_req()).await;
        assert!(out1.allowed);

        // Restart with stricter limit: restored count=1 should be evaluated against new limit=1.
        let mut state2 = AppState::fail_closed().with_store(store);
        state2.config = state2.config.clone().with_rules(vec![Rule::exact(
            "agent",
            "tool.invoke",
            "tool",
            PolicyDecision::Permit,
        )]);
        state2.config.runtime_hooks.enable_rate_limit_state = true;
        state2.config.runtime_hooks.persist_rate_limit_state = true;
        state2.config.rate_limits.per_token_call_limit = Some(1);
        state2.prepare_runtime_hooks().await.unwrap();
        let (out2, _) = state2.handle_and_persist_audit(&base_req()).await;
        assert!(
            !out2.allowed,
            "restored count should be enforced against new stricter limit"
        );
        assert!(matches!(
            out2.error,
            Some(crate::lifecycle::GatewayError::BudgetOrRateLimited(_))
        ));
    }

    #[tokio::test]
    async fn sync_handle_path_marks_dirty_and_explicit_persist_recovers() {
        let store = Arc::new(InMemoryStore::default()) as Arc<dyn Store>;
        let mut state = AppState::fail_closed().with_store(store.clone());
        state.config = state.config.clone().with_rules(vec![Rule::exact(
            "agent",
            "tool.invoke",
            "tool",
            PolicyDecision::Permit,
        )]);
        state.config.runtime_hooks.enable_rate_limit_state = true;
        state.config.runtime_hooks.persist_rate_limit_state = true;
        state.config.rate_limits.per_token_call_limit = Some(2);
        state.prepare_runtime_hooks().await.unwrap();

        let (out, _) = state.handle_with_audit_log(&base_req());
        assert!(out.allowed);
        assert!(
            state
                .rate_limit_snapshot_dirty
                .load(std::sync::atomic::Ordering::Relaxed),
            "sync handle should mark rate snapshot dirty"
        );
        let persisted = state.persist_rate_limit_snapshot_if_dirty().await.unwrap();
        assert!(persisted);

        let mut restarted = AppState::fail_closed().with_store(store);
        restarted.config = restarted.config.clone().with_rules(vec![Rule::exact(
            "agent",
            "tool.invoke",
            "tool",
            PolicyDecision::Permit,
        )]);
        restarted.config.runtime_hooks.enable_rate_limit_state = true;
        restarted.config.runtime_hooks.persist_rate_limit_state = true;
        restarted.config.rate_limits.per_token_call_limit = Some(2);
        restarted.prepare_runtime_hooks().await.unwrap();
        let tracker = restarted.rate_tracker.lock().expect("rate tracker lock");
        let tracker = tracker.as_ref().expect("tracker restored");
        assert_eq!(
            tracker.token_total_calls(&base_req().token.revocation_id.0),
            1
        );
    }

    #[tokio::test]
    async fn dispatch_mcp_stdio_decode_failure_is_fail_closed_and_clears_session() {
        let mut state = AppState::fail_closed();
        let script = r#"
import sys
line = sys.stdin.readline()
print("NOT_JSON", flush=True)
sys.stdout.flush()
try:
    sys.stdin.readline()
except Exception:
    pass
"#;
        let server = mcp_pool::UpstreamServerConfig::with_stdio(
            "badjson",
            "python3",
            vec!["-u".into(), "-c".into(), script.into()],
        );
        state.config.mcp_upstreams = vec![crate::config::McpUpstreamConfig {
            server,
            pool: mcp_pool::UpstreamConfig::default(),
        }];
        state.config.mcp_default_upstream = Some("badjson".into());
        state.configure_mcp_runtime();

        let err = state
            .dispatch_mcp_via_pool(
                "initialize",
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#.into(),
                None,
            )
            .await
            .expect_err("decode failure must fail closed");
        assert!(err.contains("pool_dispatch_failed"), "{err}");

        let rt = state.mcp.lock().await;
        let rt = rt.as_ref().expect("runtime present");
        assert!(
            !rt.sessions.contains_key(&UpstreamId("badjson".into())),
            "corrupt session must be removed for reconnect-on-next-call"
        );
        assert_eq!(
            rt.pool.state(&UpstreamId("badjson".into())),
            Some(mcp_pool::ConnectionState::Unhealthy)
        );
    }

    #[tokio::test]
    async fn dispatch_mcp_stdio_closed_upstream_is_fail_closed_and_clears_session() {
        let mut state = AppState::fail_closed();
        let script = r#"
import sys
sys.stdin.readline()
# exit without response to simulate closed/broken stdio upstream
"#;
        let server = mcp_pool::UpstreamServerConfig::with_stdio(
            "closed",
            "python3",
            vec!["-u".into(), "-c".into(), script.into()],
        );
        state.config.mcp_upstreams = vec![crate::config::McpUpstreamConfig {
            server,
            pool: mcp_pool::UpstreamConfig::default(),
        }];
        state.config.mcp_default_upstream = Some("closed".into());
        state.configure_mcp_runtime();

        let err = state
            .dispatch_mcp_via_pool(
                "initialize",
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#.into(),
                None,
            )
            .await
            .expect_err("closed upstream must fail closed");
        assert!(err.contains("pool_dispatch_failed"), "{err}");

        let rt = state.mcp.lock().await;
        let rt = rt.as_ref().expect("runtime present");
        assert!(
            !rt.sessions.contains_key(&UpstreamId("closed".into())),
            "closed session must be removed"
        );
        assert_eq!(
            rt.pool.state(&UpstreamId("closed".into())),
            Some(mcp_pool::ConnectionState::Unhealthy)
        );
    }

    #[derive(Debug, Default)]
    struct FailingAuditStore;

    #[async_trait::async_trait]
    impl Store for FailingAuditStore {
        fn backend(&self) -> store::BackendKind {
            store::BackendKind::InMemory
        }
        async fn append_audit_event(
            &self,
            _event: store::AuditEvent,
        ) -> store::StoreResult<store::AuditEvent> {
            Err(store::StoreError::Unavailable(
                "simulated append failure".into(),
            ))
        }
        async fn query_audit(
            &self,
            _query: store::AuditQuery,
        ) -> store::StoreResult<Vec<store::AuditEvent>> {
            Ok(vec![])
        }
        async fn verify_audit_chain(&self) -> store::StoreResult<store::AuditVerificationReport> {
            Ok(store::AuditVerificationReport {
                ok: true,
                ..Default::default()
            })
        }
        async fn create_approval(
            &self,
            approval: store::ApprovalRecord,
        ) -> store::StoreResult<store::ApprovalRecord> {
            Ok(approval)
        }
        async fn get_approval(
            &self,
            _id: &str,
        ) -> store::StoreResult<Option<store::ApprovalRecord>> {
            Ok(None)
        }
        async fn list_approvals(
            &self,
            _query: store::ApprovalQuery,
        ) -> store::StoreResult<Vec<store::ApprovalRecord>> {
            Ok(vec![])
        }
        async fn resolve_approval(
            &self,
            _id: &str,
            _status: store::ApprovalStatus,
            _resolver: Option<String>,
            _resolved_at: String,
        ) -> store::StoreResult<store::ApprovalRecord> {
            Err(store::StoreError::NotFound("not found".into()))
        }
        async fn upsert_task(
            &self,
            task: store::TaskRecord,
        ) -> store::StoreResult<store::TaskRecord> {
            Ok(task)
        }
        async fn get_task(&self, _id: &str) -> store::StoreResult<Option<store::TaskRecord>> {
            Ok(None)
        }
        async fn list_tasks(
            &self,
            _query: store::TaskQuery,
        ) -> store::StoreResult<Vec<store::TaskRecord>> {
            Ok(vec![])
        }
        async fn upsert_policy(
            &self,
            policy: store::PolicyRecord,
        ) -> store::StoreResult<store::PolicyRecord> {
            Ok(policy)
        }
        async fn get_active_policy(&self) -> store::StoreResult<Option<store::PolicyRecord>> {
            Ok(None)
        }
        async fn record_revocation(
            &self,
            record: store::RevocationRecord,
        ) -> store::StoreResult<store::RevocationRecord> {
            Ok(record)
        }
        async fn list_revocations(
            &self,
            _query: store::RevocationQuery,
        ) -> store::StoreResult<Vec<store::RevocationRecord>> {
            Ok(vec![])
        }
        async fn record_taint_snapshot(
            &self,
            snapshot: store::TaintSnapshotRecord,
        ) -> store::StoreResult<store::TaintSnapshotRecord> {
            Ok(snapshot)
        }
        async fn list_taint_snapshots(
            &self,
            _query: store::TaintSnapshotQuery,
        ) -> store::StoreResult<Vec<store::TaintSnapshotRecord>> {
            Ok(vec![])
        }
        async fn get_tool_pin(
            &self,
            _upstream_id: &str,
            _tool_name: &str,
        ) -> store::StoreResult<Option<store::ToolPinRecord>> {
            Ok(None)
        }
        async fn upsert_tool_pin(
            &self,
            record: store::ToolPinRecord,
        ) -> store::StoreResult<store::ToolPinRecord> {
            Ok(record)
        }
        async fn save_rate_limit_snapshot_cas(
            &self,
            snapshot: &store::RateLimitSnapshotRecord,
            _expected_version: u32,
        ) -> store::StoreResult<store::RateLimitSnapshotRecord> {
            Ok(snapshot.clone())
        }
        async fn load_rate_limit_snapshot(
            &self,
        ) -> store::StoreResult<Option<store::RateLimitSnapshotRecord>> {
            Ok(None)
        }
        async fn health_check(&self) -> store::StoreResult<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn handle_and_persist_audit_fails_closed_on_append_error() {
        let store = Arc::new(FailingAuditStore) as Arc<dyn Store>;
        let mut state = AppState::fail_closed().with_store(store);
        state.config = state.config.clone().with_rules(vec![Rule::exact(
            "agent",
            "tool.invoke",
            "tool",
            PolicyDecision::Permit,
        )]);
        state.config.runtime_hooks.persist_audit_events = true;

        let (out, log) = state.handle_and_persist_audit(&base_req()).await;
        assert!(!out.allowed, "append-before-return failure must deny");
        assert_eq!(out.stage, Stage::Audit);
        assert!(matches!(
            out.error,
            Some(crate::lifecycle::GatewayError::AuditInvalid)
        ));
        assert!(!log.is_empty());
        assert_eq!(state.metrics.requests_total.load(Ordering::Relaxed), 1);
        assert_eq!(state.metrics.requests_allowed.load(Ordering::Relaxed), 0);
        assert_eq!(state.metrics.requests_denied.load(Ordering::Relaxed), 1);
        assert!(
            state.metrics.audit_append_failures.load(Ordering::Relaxed) >= 1,
            "append failure must be recorded"
        );
    }

    #[tokio::test]
    async fn effective_revoked_token_ids_fails_closed_on_store_query_error() {
        #[derive(Debug, Default)]
        struct FailingRevocationStore;
        #[async_trait::async_trait]
        impl Store for FailingRevocationStore {
            fn backend(&self) -> store::BackendKind {
                store::BackendKind::InMemory
            }
            async fn append_audit_event(
                &self,
                event: store::AuditEvent,
            ) -> store::StoreResult<store::AuditEvent> {
                Ok(event)
            }
            async fn query_audit(
                &self,
                _query: store::AuditQuery,
            ) -> store::StoreResult<Vec<store::AuditEvent>> {
                Ok(vec![])
            }
            async fn verify_audit_chain(
                &self,
            ) -> store::StoreResult<store::AuditVerificationReport> {
                Ok(store::AuditVerificationReport {
                    ok: true,
                    ..Default::default()
                })
            }
            async fn create_approval(
                &self,
                approval: store::ApprovalRecord,
            ) -> store::StoreResult<store::ApprovalRecord> {
                Ok(approval)
            }
            async fn get_approval(
                &self,
                _id: &str,
            ) -> store::StoreResult<Option<store::ApprovalRecord>> {
                Ok(None)
            }
            async fn list_approvals(
                &self,
                _query: store::ApprovalQuery,
            ) -> store::StoreResult<Vec<store::ApprovalRecord>> {
                Ok(vec![])
            }
            async fn resolve_approval(
                &self,
                _id: &str,
                _status: store::ApprovalStatus,
                _resolver: Option<String>,
                _resolved_at: String,
            ) -> store::StoreResult<store::ApprovalRecord> {
                Err(store::StoreError::NotFound("not found".into()))
            }
            async fn upsert_task(
                &self,
                task: store::TaskRecord,
            ) -> store::StoreResult<store::TaskRecord> {
                Ok(task)
            }
            async fn get_task(&self, _id: &str) -> store::StoreResult<Option<store::TaskRecord>> {
                Ok(None)
            }
            async fn list_tasks(
                &self,
                _query: store::TaskQuery,
            ) -> store::StoreResult<Vec<store::TaskRecord>> {
                Ok(vec![])
            }
            async fn upsert_policy(
                &self,
                policy: store::PolicyRecord,
            ) -> store::StoreResult<store::PolicyRecord> {
                Ok(policy)
            }
            async fn get_active_policy(&self) -> store::StoreResult<Option<store::PolicyRecord>> {
                Ok(None)
            }
            async fn record_revocation(
                &self,
                record: store::RevocationRecord,
            ) -> store::StoreResult<store::RevocationRecord> {
                Ok(record)
            }
            async fn list_revocations(
                &self,
                _query: store::RevocationQuery,
            ) -> store::StoreResult<Vec<store::RevocationRecord>> {
                Err(store::StoreError::Unavailable(
                    "revocation query boom".into(),
                ))
            }
            async fn record_taint_snapshot(
                &self,
                snapshot: store::TaintSnapshotRecord,
            ) -> store::StoreResult<store::TaintSnapshotRecord> {
                Ok(snapshot)
            }
            async fn list_taint_snapshots(
                &self,
                _query: store::TaintSnapshotQuery,
            ) -> store::StoreResult<Vec<store::TaintSnapshotRecord>> {
                Ok(vec![])
            }
            async fn get_tool_pin(
                &self,
                _upstream_id: &str,
                _tool_name: &str,
            ) -> store::StoreResult<Option<store::ToolPinRecord>> {
                Ok(None)
            }
            async fn upsert_tool_pin(
                &self,
                record: store::ToolPinRecord,
            ) -> store::StoreResult<store::ToolPinRecord> {
                Ok(record)
            }
            async fn save_rate_limit_snapshot_cas(
                &self,
                snapshot: &store::RateLimitSnapshotRecord,
                _expected_version: u32,
            ) -> store::StoreResult<store::RateLimitSnapshotRecord> {
                Ok(snapshot.clone())
            }
            async fn load_rate_limit_snapshot(
                &self,
            ) -> store::StoreResult<Option<store::RateLimitSnapshotRecord>> {
                Ok(None)
            }
            async fn health_check(&self) -> store::StoreResult<()> {
                Ok(())
            }
        }

        let mut state = AppState::fail_closed().with_store(Arc::new(FailingRevocationStore));
        state.config.runtime_hooks.sync_revocations_from_store = true;
        let err = state
            .effective_revoked_token_ids()
            .await
            .expect_err("revocation store query failure must fail closed");
        assert!(err.contains("revocation query"), "{err}");
    }

    #[tokio::test]
    async fn prepare_runtime_hooks_preserves_rate_tracker_state_across_repeated_calls() {
        let mut state = AppState::fail_closed();
        state.config.runtime_hooks.enable_rate_limit_state = true;
        state.config.rate_limits.per_token_call_limit = Some(5);

        state.prepare_runtime_hooks().await.unwrap();
        {
            let mut rt = state.rate_tracker.lock().expect("rate tracker lock");
            let tracker = rt.as_mut().expect("tracker configured");
            tracker.consume("tok-rt", "tool.echo", 1, 0);
            assert_eq!(tracker.token_total_calls("tok-rt"), 1);
        }

        state.prepare_runtime_hooks().await.unwrap();
        let tracker = state.rate_tracker.lock().expect("rate tracker lock");
        let tracker = tracker.as_ref().expect("tracker preserved");
        assert_eq!(
            tracker.token_total_calls("tok-rt"),
            1,
            "repeated hook prep must not reset in-process rate/budget counters"
        );
    }

    #[tokio::test]
    async fn prepare_runtime_hooks_initializes_cedar_engine_when_policy_configured() {
        let mut state = AppState::fail_closed();
        state.config.cedar_policy =
            Some("permit(principal, action, resource) when { true };".into());
        let version = state.initialize_cedar_engine().expect("cedar init");
        assert_ne!(version, 0, "policy config hash should be non-zero");
        assert!(state.cedar_engine().is_some(), "cedar engine should be set");

        // prepare_runtime_hooks should keep it initialized (idempotent).
        state.prepare_runtime_hooks().await.unwrap();
        assert!(state.cedar_engine().is_some());

        // The cached engine should evaluate a permit request.
        let engine_guard = state.cedar_engine();
        let engine = engine_guard.as_ref().expect("engine set");
        let req = scopegate_core::policy::PolicyRequest::new("a", "tool.invoke", "tool");
        assert_eq!(
            engine.evaluate(&req).decision,
            scopegate_core::policy::PolicyDecision::Permit
        );
    }
}
