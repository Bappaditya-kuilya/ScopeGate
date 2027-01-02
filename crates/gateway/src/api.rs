//! HTTP/admin API route constants, DTOs, and handlers wired to gateway state.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::{audit_hasher, audit_keyed_hasher, GatewayConfig};
use crate::lifecycle::{InboundRequest, RequestHints, Stage};
use crate::state::{AppState, NodeMode};
use broker::{ApprovalRequest, ApprovalStatus};
use scopegate_core::audit::{digest_with, verify_keyed_chain_with, AuditEntry};
use scopegate_core::policy::{BudgetHint, CallCountHint, RateLimitHint};
use scopegate_core::taint::{OperationTarget, TaintLabel};
use scopegate_core::token::biscuit_adapter::BiscuitTokenEngine;
use scopegate_core::token::{
    Attenuation, Budget, Expiry, RevocationId, Scope, TaskToken, TokenError,
};

use hex;
use store::{
    AuditEvent, AuditQuery, PolicyRecord, RevocationQuery, RevocationRecord, StoreError, TaskQuery,
    TaskRecord,
};
use uuid::Uuid;

/// Route table.
pub mod routes {
    pub const HEALTHZ: &str = "/healthz";
    pub const READYZ: &str = "/readyz";
    pub const METRICS: &str = "/metrics";
    pub const V1_TASKS: &str = "/v1/tasks";
    pub const V1_TASKS_ID: &str = "/v1/tasks/:id";
    pub const V1_TASKS_REVOKE: &str = "/v1/tasks/:id/revoke";
    pub const V1_TASKS_ATTENUATE: &str = "/v1/tasks/:id/attenuate";
    pub const V1_AUDIT: &str = "/v1/audit";
    pub const V1_AUDIT_VERIFY: &str = "/v1/audit/verify";
    pub const V1_AUDIT_ANCHOR: &str = "/v1/audit/anchor";
    pub const V1_APPROVALS: &str = "/v1/approvals";
    pub const V1_APPROVALS_ID: &str = "/v1/approvals/:id";
    pub const V1_APPROVALS_RESOLVE: &str = "/v1/approvals/:id/resolve";
    pub const V1_POLICIES: &str = "/v1/policies";
    pub const V1_STREAM: &str = "/v1/stream";
    pub const ALL: &[&str] = &[
        HEALTHZ,
        READYZ,
        METRICS,
        V1_TASKS,
        V1_TASKS_ID,
        V1_TASKS_REVOKE,
        V1_TASKS_ATTENUATE,
        V1_AUDIT,
        V1_AUDIT_VERIFY,
        V1_AUDIT_ANCHOR,
        V1_APPROVALS,
        V1_APPROVALS_ID,
        V1_APPROVALS_RESOLVE,
        V1_POLICIES,
        V1_STREAM,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HttpStatus {
    Ok,
    Accepted,
    BadRequest,
    Unauthorized,
    Forbidden,
    NotFound,
    Conflict,
    ServiceUnavailable,
    NotImplemented,
    InternalServerError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiResponse<T> {
    pub status: HttpStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<T>,
    pub fail_closed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl<T> ApiResponse<T> {
    pub fn ok(body: T) -> Self {
        Self {
            status: HttpStatus::Ok,
            body: Some(body),
            fail_closed: false,
            error: None,
        }
    }
    pub fn fail(status: HttpStatus, error: impl Into<String>) -> Self {
        Self {
            status,
            body: None,
            fail_closed: true,
            error: Some(error.into()),
        }
    }
    pub fn unavailable(error: impl Into<String>) -> Self {
        Self::fail(HttpStatus::ServiceUnavailable, error)
    }
    pub fn bad_request(error: impl Into<String>) -> Self {
        Self::fail(HttpStatus::BadRequest, error)
    }
    pub fn forbidden(error: impl Into<String>) -> Self {
        Self::fail(HttpStatus::Forbidden, error)
    }
    pub fn conflict(error: impl Into<String>) -> Self {
        Self::fail(HttpStatus::Conflict, error)
    }
    pub fn internal(error: impl Into<String>) -> Self {
        Self::fail(HttpStatus::InternalServerError, error)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthzResponse {
    pub status: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadyzResponse {
    pub ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsResponse {
    pub format: String,
    pub body: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskTokenDto {
    pub revocation_id: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub max_calls: Option<u32>,
    pub expires_at: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskHintsDto {
    pub rate_calls_in_window: Option<u32>,
    pub rate_limit: Option<u32>,
    pub rate_exceeded: Option<bool>,
    pub budget_used: Option<u64>,
    pub budget_limit: Option<u64>,
    pub budget_exceeded: Option<bool>,
    pub call_count: Option<u64>,
    pub call_count_limit: Option<u64>,
    pub call_count_exceeded: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TaskCreateRequest {
    pub task_id: String,
    pub principal: String,
    pub action: String,
    pub resource: String,
    #[serde(default)]
    pub token: Option<TaskTokenDto>,
    #[serde(default)]
    pub operation: Option<String>, // "egress" or other target
    #[serde(default)]
    pub taint_labels: Vec<String>,
    #[serde(default)]
    pub secret_ref: Option<String>,
    #[serde(default)]
    pub now: Option<u64>,
    #[serde(default)]
    pub approval_deadline: Option<u64>,
    #[serde(default)]
    pub approval_resolution: Option<String>,
    #[serde(default)]
    pub hints: Option<TaskHintsDto>,
    #[serde(default)]
    pub persist: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TaskRecordView {
    pub id: String,
    pub state: String,
    pub stage: Option<String>,
    pub allowed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_verified: Option<bool>,
}

/// Rows returned by a list endpoint when the client sends no `limit`.
pub const DEFAULT_PAGE_LIMIT: u32 = 100;
/// Most rows a list endpoint returns per request; larger limits are clamped.
///
/// Enforced here and not in the store: audit sealing/verification and approval
/// rehydration use the same store queries and must read every row.
pub const MAX_PAGE_LIMIT: u32 = 500;

/// Resolve a client-supplied `limit`: default when omitted, error on 0, clamp above the max.
fn resolve_page_limit(limit: Option<u32>) -> Result<u32, &'static str> {
    match limit {
        None => Ok(DEFAULT_PAGE_LIMIT),
        Some(0) => Err("limit must be at least 1"),
        Some(n) => Ok(n.min(MAX_PAGE_LIMIT)),
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskListQueryRequest {
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub offset: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaskListResponse {
    pub tasks: Vec<TaskRecord>,
    /// Limit actually applied, after defaulting and clamping.
    pub limit: u32,
    pub offset: u32,
    /// True when more tasks exist after this page.
    pub has_more: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskRevokeRequest {
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub revoked_by: Option<String>,
    #[serde(default)]
    pub revocation_id: Option<String>,
    #[serde(default)]
    pub now: Option<u64>,
}

/// Attenuate an encoded Biscuit parent token into a narrowed child token.
/// The gateway holds only the root public key; attenuation appends a signed block
/// without requiring the private key. Plain JSON parent tokens are rejected (fail-closed).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskAttenuateRequest {
    /// Base64-encoded Biscuit parent token.
    pub parent_token: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub max_calls: Option<u32>,
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub child_revocation_id: Option<String>,
    #[serde(default)]
    pub now: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskAttenuateResponse {
    pub child_token: String,
    pub revocation_id: String,
    pub scopes: Vec<String>,
    pub max_calls: Option<u32>,
    pub expires_at: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditQueryRequest {
    pub task_id: Option<String>,
    pub decision: Option<String>,
    pub limit: Option<u32>,
    pub offset: Option<u32>,
    pub verify: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditQueryResponse {
    pub events: Vec<AuditEvent>,
    pub chain_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification: Option<store::AuditVerificationReport>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditAnchorResponse {
    pub algorithm: String,
    pub anchor: String,
    pub head_seq: u64,
    pub head_hash: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalDecisionRequest {
    pub id: String,
    #[serde(default)]
    pub action: Option<String>, // create|approve|deny
    pub decision: Option<String>,
    pub principal: Option<String>,
    /// Authenticated admin identity injected by the server middleware; never
    /// deserialized from client JSON (ignored by serde).
    #[serde(skip)]
    pub authenticated_identity: Option<String>,
    pub tool: Option<String>,
    pub resource: Option<String>,
    pub reason: Option<String>,
    pub expires_at: Option<u64>,
    pub now: Option<u64>,
    pub args_hash: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalListQueryRequest {
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApprovalListResponse {
    pub approvals: Vec<store::ApprovalRecord>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalPathResolveRequest {
    #[serde(default)]
    pub action: Option<String>, // approve|deny|timeout
    #[serde(default)]
    pub decision: Option<String>,
    #[serde(default)]
    pub principal: Option<String>,
    /// Authenticated admin identity injected by the server middleware; never
    /// deserialized from client JSON (ignored by serde).
    #[serde(skip)]
    pub authenticated_identity: Option<String>,
    #[serde(default)]
    pub now: Option<u64>,
    #[serde(default)]
    pub args_hash: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ApprovalView {
    pub id: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PolicyUpsertRequest {
    pub id: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub version: Option<i64>,
    #[serde(default)]
    pub active: Option<bool>,
    #[serde(default)]
    pub rule: Option<PolicyRuleDto>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PolicyRuleDto {
    pub principal: String,
    pub action: String,
    pub resource: String,
    pub decision: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PolicyView {
    pub id: String,
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamSubscribeRequest {
    pub task_id: Option<String>,
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn parse_taint(label: &str) -> Option<TaintLabel> {
    match label.to_ascii_lowercase().as_str() {
        "private_data" | "private" | "pii" => Some(TaintLabel::PrivateData),
        "untrusted_content" | "untrusted" => Some(TaintLabel::UntrustedContent),
        _ => None,
    }
}

fn parse_op(op: Option<&str>) -> OperationTarget {
    match op.map(|s| s.to_ascii_lowercase()) {
        Some(ref s) if s == "egress" || s == "external_egress" => OperationTarget::ExternalEgress,
        Some(s) => OperationTarget::other(s),
        None => OperationTarget::other("unspecified"),
    }
}

fn degraded_unavailable<T>(state: &AppState) -> Option<ApiResponse<T>> {
    if state.node_mode() == NodeMode::Degraded {
        Some(ApiResponse::unavailable(
            "runtime hook preparation failed (fail-closed): degraded_audit_unavailable",
        ))
    } else {
        None
    }
}

fn approval_status_from_str(s: &str) -> Option<ApprovalStatus> {
    match s.to_ascii_lowercase().as_str() {
        "approved" | "approve" | "allow" => Some(ApprovalStatus::Approved),
        "denied" | "deny" | "reject" => Some(ApprovalStatus::Denied),
        "timed_out" | "timeout" | "expired" => Some(ApprovalStatus::TimedOut),
        _ => None,
    }
}

fn to_inbound(req: &TaskCreateRequest) -> Result<InboundRequest, String> {
    if req.task_id.trim().is_empty()
        || req.principal.trim().is_empty()
        || req.action.trim().is_empty()
        || req.resource.trim().is_empty()
    {
        return Err("task_id/principal/action/resource required".into());
    }
    let tok = req
        .token
        .as_ref()
        .ok_or("token required for lifecycle execution (fail-closed)")?;
    if tok.revocation_id.trim().is_empty() {
        return Err("token.revocation_id required".into());
    }
    let scopes = if tok.scopes.is_empty() {
        vec![Scope::new(req.action.clone())]
    } else {
        tok.scopes.iter().cloned().map(Scope::new).collect()
    };
    let token = TaskToken::new(
        RevocationId::new(tok.revocation_id.clone()),
        scopes,
        Budget {
            max_calls: tok.max_calls,
        },
        tok.expires_at.map(Expiry),
    );
    let hints = req.hints.as_ref();
    let rl = hints.and_then(|h| match (h.rate_calls_in_window, h.rate_limit) {
        (Some(calls), Some(limit)) => Some(RateLimitHint {
            calls_in_window: calls,
            limit,
            exceeded: h.rate_exceeded.unwrap_or(false),
        }),
        _ => None,
    });
    let budget = hints.and_then(|h| match (h.budget_used, h.budget_limit) {
        (Some(used), Some(limit)) => Some(BudgetHint {
            used,
            limit,
            exceeded: h.budget_exceeded.unwrap_or(false),
        }),
        _ => None,
    });
    let call_count = hints.and_then(|h| match (h.call_count, h.call_count_limit) {
        (Some(count), Some(limit)) => Some(CallCountHint {
            count: count.min(u32::MAX as u64) as u32,
            limit: Some(limit.min(u32::MAX as u64) as u32),
            exceeded: h.call_count_exceeded.unwrap_or(false),
        }),
        _ => None,
    });
    Ok(InboundRequest {
        request_id: Uuid::new_v4().to_string(),
        task_id: req.task_id.clone(),
        principal: req.principal.clone(),
        action: req.action.clone(),
        resource: req.resource.clone(),
        token,
        operation: parse_op(req.operation.as_deref()),
        taint_labels: req
            .taint_labels
            .iter()
            .filter_map(|s| parse_taint(s))
            .collect(),
        secret: req
            .secret_ref
            .as_ref()
            .map(|s| broker::SecretRef(s.clone())),
        now: req.now.unwrap_or_else(now_unix),
        approval_deadline: req.approval_deadline,
        approval_resolution: req
            .approval_resolution
            .as_deref()
            .and_then(approval_status_from_str),
        hints: RequestHints {
            rate_limit: rl,
            budget,
            call_count,
        },
    })
}

pub fn handle_healthz(_config: &GatewayConfig) -> ApiResponse<HealthzResponse> {
    ApiResponse::ok(HealthzResponse {
        status: "ok".to_string(),
    })
}

pub async fn handle_readyz(state: &AppState) -> ApiResponse<ReadyzResponse> {
    let mode = state.node_mode();
    if mode == NodeMode::Degraded {
        return ApiResponse {
            status: HttpStatus::ServiceUnavailable,
            body: Some(ReadyzResponse {
                ready: false,
                reason: Some("degraded_audit_unavailable".into()),
                mode: Some(mode.as_str().into()),
            }),
            fail_closed: true,
            error: Some("degraded_audit_unavailable".into()),
        };
    }
    let store_ok = match mode {
        NodeMode::Healthy => state.has_store(),
        _ => state.has_store() && state.store_healthy().await,
    };
    // Broker is only required when injection is enabled.
    let broker_required = state.config.runtime_hooks.enable_broker_injection;
    let broker_ok = !broker_required || state.has_broker();
    if store_ok && broker_ok {
        ApiResponse::ok(ReadyzResponse {
            ready: true,
            reason: None,
            mode: Some(mode.as_str().into()),
        })
    } else {
        let reason = if !store_ok {
            "store_unavailable"
        } else {
            "broker_unavailable"
        };
        ApiResponse {
            status: HttpStatus::ServiceUnavailable,
            body: Some(ReadyzResponse {
                ready: false,
                reason: Some(reason.into()),
                mode: Some(mode.as_str().into()),
            }),
            fail_closed: true,
            error: Some(reason.into()),
        }
    }
}

pub fn handle_metrics(state: &AppState) -> ApiResponse<MetricsResponse> {
    ApiResponse::ok(MetricsResponse {
        format: "text/plain; version=0.0.4".into(),
        body: state.metrics.snapshot_prometheus(),
    })
}

pub async fn handle_v1_tasks(
    state: &AppState,
    req: TaskCreateRequest,
) -> ApiResponse<TaskRecordView> {
    let Some(store) = state.store.clone() else {
        return ApiResponse::unavailable("store unavailable (fail-closed)");
    };
    let inbound = match to_inbound(&req) {
        Ok(v) => v,
        Err(e) => return ApiResponse::bad_request(e),
    };

    // Sync durable runtime state (revocations/approvals/rate hooks) before lifecycle evaluation.
    // Fail closed when required hook state cannot be loaded/verified.
    if let Err(e) = state.prepare_runtime_hooks().await {
        return ApiResponse::unavailable(format!(
            "runtime hook preparation failed (fail-closed): {e}"
        ));
    }

    // Idempotency/conflict: task creation is not replay-safe because lifecycle evaluation
    // and audit append are side-effecting. Fail closed on duplicate IDs.
    match store.get_task(&inbound.task_id).await {
        Ok(Some(_)) => {
            return ApiResponse::conflict(format!("task '{}' already exists", inbound.task_id))
        }
        Ok(None) => {}
        Err(e) => return map_store_err(e),
    }

    let mut out = state.handle(&inbound);
    if out.allowed {
        if let Err(e) = state.persist_rate_limit_snapshot_if_dirty().await {
            state
                .metrics
                .requests_allowed
                .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            state
                .metrics
                .requests_denied
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            out = crate::lifecycle::runtime_integration_denied(
                &[],
                crate::lifecycle::Stage::BudgetRateLimit,
                inbound.request_id.clone(),
                format!("rate limit snapshot persistence failed (fail-closed): {e}"),
            );
        }
    } else {
        // Still persist consumed counters on denied outcomes when dirty; fail-closed on error.
        if let Err(e) = state.persist_rate_limit_snapshot_if_dirty().await {
            out = crate::lifecycle::runtime_integration_denied(
                &[],
                crate::lifecycle::Stage::BudgetRateLimit,
                inbound.request_id.clone(),
                format!("rate limit snapshot persistence failed (fail-closed): {e}"),
            );
        }
    }
    let stage = format!("{:?}", out.stage);
    let state_str = if out.allowed { "allowed" } else { "denied" };

    // Append lifecycle summary audit event before persisting task state so the decision
    // is durably recorded when the store enforces append-before-return semantics.
    let hasher = audit_hasher(&state.config);
    let audit = AuditEvent {
        seq: 0,
        ts: inbound.now.to_string(),
        task_id: Some(inbound.task_id.clone()),
        tool: Some(inbound.action.clone()),
        decision: state_str.to_string(),
        reason: out.error.as_ref().map(|e| format!("{e:?}")),
        args_digest: Some(digest_with(
            hasher.as_ref(),
            &format!("{}:{}", inbound.action, inbound.resource),
        )),
        result_digest: Some(digest_with(hasher.as_ref(), &stage)),
        prev_hash: None,
        hash: None,
        signature: None,
    };
    match store.append_audit_event(audit).await {
        Ok(_) => {
            state
                .metrics
                .audit_appends
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Err(e) => {
            state
                .metrics
                .audit_append_failures
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if state.config.fail_closed {
                return ApiResponse::unavailable(format!("audit append failed (fail-closed): {e}"));
            }
        }
    }

    // Persist task record (lifecycle+store wiring). Fail closed on persistence errors when required.
    let task = TaskRecord {
        id: inbound.task_id.clone(),
        parent_id: None,
        token_id: inbound.token.revocation_id.0.clone(),
        scopes: serde_json::to_string(
            &inbound
                .token
                .scopes
                .iter()
                .map(|s| s.0.clone())
                .collect::<Vec<_>>(),
        )
        .unwrap_or_else(|_| "[]".into()),
        budget: inbound.token.budget.max_calls.unwrap_or(0) as i64,
        expires_at: inbound
            .token
            .expires_at
            .map(|e| e.0.to_string())
            .unwrap_or_default(),
        revoked: false,
        revocation_reason: None,
        taint_snapshot_id: None,
    };
    if let Err(e) = store.create_task_if_absent(task).await {
        if matches!(e, StoreError::Conflict(_)) {
            return map_store_err(e);
        }
        if state.config.fail_closed {
            return ApiResponse::unavailable(format!("task persistence failed (fail-closed): {e}"));
        }
    }

    let status = if out.allowed {
        HttpStatus::Ok
    } else if matches!(out.stage, Stage::Denied) {
        HttpStatus::Forbidden
    } else {
        HttpStatus::ServiceUnavailable
    };
    ApiResponse {
        status,
        body: Some(TaskRecordView {
            id: inbound.task_id,
            state: state_str.into(),
            stage: Some(stage),
            allowed: Some(out.allowed),
            error: out.error.map(|e| format!("{e:?}")),
            audit_verified: Some(out.audit_verified),
        }),
        fail_closed: !out.allowed,
        error: None,
    }
}

pub async fn handle_v1_tasks_list(
    state: &AppState,
    req: TaskListQueryRequest,
) -> ApiResponse<TaskListResponse> {
    let limit = match resolve_page_limit(req.limit) {
        Ok(limit) => limit,
        Err(msg) => return ApiResponse::bad_request(msg),
    };
    let offset = req.offset.unwrap_or(0);
    let Some(store) = &state.store else {
        return ApiResponse::unavailable("store unavailable (fail-closed)");
    };
    match store
        .list_tasks(TaskQuery {
            // One extra row tells us whether another page exists.
            limit: Some(limit + 1),
            offset: Some(offset),
            ..Default::default()
        })
        .await
    {
        Ok(mut tasks) => {
            let has_more = tasks.len() > limit as usize;
            tasks.truncate(limit as usize);
            ApiResponse::ok(TaskListResponse {
                tasks,
                limit,
                offset,
                has_more,
            })
        }
        Err(e) => map_store_err(e),
    }
}

pub async fn handle_v1_task_get(state: &AppState, id: &str) -> ApiResponse<TaskRecord> {
    let Some(store) = &state.store else {
        return ApiResponse::unavailable("store unavailable (fail-closed)");
    };
    if id.trim().is_empty() {
        return ApiResponse::bad_request("task id required");
    }
    match store.get_task(id).await {
        Ok(Some(task)) => ApiResponse::ok(task),
        Ok(None) => ApiResponse::fail(HttpStatus::NotFound, "task not found"),
        Err(e) => map_store_err(e),
    }
}

pub async fn handle_v1_task_revoke(
    state: &AppState,
    id: &str,
    req: TaskRevokeRequest,
) -> ApiResponse<TaskRecord> {
    if let Some(resp) = degraded_unavailable(state) {
        return resp;
    }
    let Some(store) = &state.store else {
        return ApiResponse::unavailable("store unavailable (fail-closed)");
    };
    if id.trim().is_empty() {
        return ApiResponse::bad_request("task id required");
    }
    let existing = match store.get_task(id).await {
        Ok(Some(t)) => t,
        Ok(None) => {
            return record_offline_token_revocation(state, store.as_ref(), id, req).await;
        }
        Err(e) => return map_store_err(e),
    };
    if existing.revoked {
        // Idempotent revoke: preserve durable state and avoid duplicate revocation records.
        return ApiResponse::ok(existing);
    }

    let reason = req.reason.clone();
    let rec = RevocationRecord {
        id: req
            .revocation_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
        target_kind: "task".to_string(),
        target_id: existing.id.clone(),
        reason: reason.clone(),
        revoked_at: req.now.unwrap_or_else(now_unix).to_string(),
        revoked_by: req.revoked_by.clone(),
    };
    let revoked_at_ts = rec.revoked_at.clone();
    let revocation_id_for_audit = rec.id.clone();
    let revoked_by_for_audit = rec.revoked_by.clone().unwrap_or_default();
    if let Err(e) = store.record_revocation(rec).await {
        return map_store_err(e);
    }

    let mut task = existing;
    task.revoked = true;
    task.revocation_reason = reason.clone().or(task.revocation_reason);
    if let Err(e) = store.upsert_task(task.clone()).await {
        return map_store_err(e);
    }

    // Append-before-return: durable audit for task revocation. Fail closed on append failure.
    let hasher = audit_hasher(&state.config);
    let audit = AuditEvent {
        seq: 0,
        ts: revoked_at_ts,
        task_id: Some(task.id.clone()),
        tool: Some("task.revoke".to_string()),
        decision: "revoked".to_string(),
        reason: reason.clone(),
        args_digest: Some(digest_with(
            hasher.as_ref(),
            &format!(
                "revocation_id={};revoked_by={}",
                revocation_id_for_audit, revoked_by_for_audit
            ),
        )),
        result_digest: Some(digest_with(
            hasher.as_ref(),
            &format!("revoked={};task_id={}", task.revoked, task.id),
        )),
        prev_hash: None,
        hash: None,
        signature: None,
    };
    match store.append_audit_event(audit).await {
        Ok(_) => {
            state
                .metrics
                .audit_appends
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Err(e) => {
            state
                .metrics
                .audit_append_failures
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if state.config.fail_closed {
                return ApiResponse::unavailable(format!("audit append failed (fail-closed): {e}"));
            }
        }
    }

    ApiResponse::ok(task)
}

/// Revoke an offline-issued token by its revocation id. Offline tokens are not
/// rows in `tasks`, so the revocation record is keyed by `target_kind = "token"`
/// and the gateway's store-backed revocation sync rejects the token on later calls.
async fn record_offline_token_revocation(
    state: &AppState,
    store: &dyn store::Store,
    id: &str,
    req: TaskRevokeRequest,
) -> ApiResponse<TaskRecord> {
    let existing = match store
        .list_revocations(RevocationQuery {
            target_kind: Some("token".to_string()),
            target_id: Some(id.to_string()),
            ..Default::default()
        })
        .await
    {
        Ok(recs) => recs.into_iter().next(),
        Err(e) => return map_store_err(e),
    };
    if let Some(rec) = existing {
        return ApiResponse::ok(TaskRecord {
            id: id.to_string(),
            token_id: id.to_string(),
            revoked: true,
            revocation_reason: rec.reason,
            ..Default::default()
        });
    }

    let reason = req.reason.clone();
    let rec = RevocationRecord {
        id: req
            .revocation_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
        target_kind: "token".to_string(),
        target_id: id.to_string(),
        reason: reason.clone(),
        revoked_at: req.now.unwrap_or_else(now_unix).to_string(),
        revoked_by: req.revoked_by.clone(),
    };
    let revoked_at_ts = rec.revoked_at.clone();
    let revocation_id_for_audit = rec.id.clone();
    let revoked_by_for_audit = rec.revoked_by.clone().unwrap_or_default();
    if let Err(e) = store.record_revocation(rec).await {
        return map_store_err(e);
    }

    let hasher = audit_hasher(&state.config);
    let audit = AuditEvent {
        seq: 0,
        ts: revoked_at_ts,
        task_id: Some(id.to_string()),
        tool: Some("token.revoke".to_string()),
        decision: "revoked".to_string(),
        reason: reason.clone(),
        args_digest: Some(digest_with(
            hasher.as_ref(),
            &format!(
                "revocation_id={};revoked_by={}",
                revocation_id_for_audit, revoked_by_for_audit
            ),
        )),
        result_digest: Some(digest_with(
            hasher.as_ref(),
            &format!("revoked=true;token_id={id}"),
        )),
        prev_hash: None,
        hash: None,
        signature: None,
    };
    match store.append_audit_event(audit).await {
        Ok(_) => {
            state
                .metrics
                .audit_appends
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Err(e) => {
            state
                .metrics
                .audit_append_failures
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if state.config.fail_closed {
                return ApiResponse::unavailable(format!("audit append failed (fail-closed): {e}"));
            }
        }
    }

    ApiResponse::ok(TaskRecord {
        id: id.to_string(),
        token_id: id.to_string(),
        revoked: true,
        revocation_reason: reason,
        ..Default::default()
    })
}

fn attenuation_error(e: TokenError) -> (HttpStatus, String) {
    let msg = format!("attenuation failed (fail-closed): {e}");
    let status = match e {
        TokenError::ScopeNotSubset { .. }
        | TokenError::BudgetWidened
        | TokenError::ExpiryWidened
        | TokenError::MissingScopes
        | TokenError::EmptyScope
        | TokenError::EmptyRevocationId
        | TokenError::InvalidExpiry
        | TokenError::InvalidBudget
        | TokenError::MalformedToken => HttpStatus::BadRequest,
        TokenError::Revoked
        | TokenError::Expired
        | TokenError::ScopeDenied { .. }
        | TokenError::BudgetExhausted
        | TokenError::InvalidSignature
        | TokenError::UnknownKey => HttpStatus::Forbidden,
    };
    (status, msg)
}

async fn append_attenuate_audit(
    state: &AppState,
    store: &dyn store::Store,
    task_id: &str,
    decision: &str,
    reason: Option<String>,
    result_digest: Option<String>,
) -> Result<(), String> {
    let hasher = audit_hasher(&state.config);
    let args_digest = digest_with(hasher.as_ref(), task_id);
    let result_digest = result_digest.unwrap_or_else(|| digest_with(hasher.as_ref(), ""));
    let ev = AuditEvent {
        seq: 0,
        ts: now_unix().to_string(),
        task_id: Some(task_id.to_string()),
        tool: Some("task.attenuate".to_string()),
        decision: decision.to_string(),
        reason,
        args_digest: Some(args_digest),
        result_digest: Some(result_digest),
        prev_hash: None,
        hash: None,
        signature: None,
    };
    match store.append_audit_event(ev).await {
        Ok(_) => {
            state
                .metrics
                .audit_appends
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }
        Err(e) => {
            state
                .metrics
                .audit_append_failures
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Err(format!("audit append failed: {e}"))
        }
    }
}

/// Attenuate an encoded Biscuit parent token into a narrowed child token.
/// Fail-closed when no root public key is configured, the task is missing/revoked,
/// or the parent token is not encoded (JSON issuance would require a private key).
pub async fn handle_v1_task_attenuate(
    state: &AppState,
    id: &str,
    req: TaskAttenuateRequest,
) -> ApiResponse<TaskAttenuateResponse> {
    if let Some(resp) = degraded_unavailable(state) {
        return resp;
    }
    let Some(store) = &state.store else {
        return ApiResponse::unavailable("store unavailable (fail-closed)");
    };
    if id.trim().is_empty() {
        return ApiResponse::bad_request("task id required");
    }
    match store.get_task(id).await {
        Ok(Some(t)) if t.revoked => return ApiResponse::forbidden("task revoked (fail-closed)"),
        Ok(Some(_)) => {}
        Ok(None) => return ApiResponse::fail(HttpStatus::NotFound, "task not found"),
        Err(e) => return map_store_err(e),
    }
    let Some(key_raw) = state.config.biscuit_root_public_key.as_deref() else {
        return ApiResponse::unavailable("biscuit_root_public_key not configured (fail-closed)");
    };
    let key = match crate::config::parse_biscuit_public_key(key_raw) {
        Ok(k) => k,
        Err(e) => {
            return ApiResponse::unavailable(format!(
                "biscuit_root_public_key invalid (fail-closed): {e}"
            ))
        }
    };
    if req.parent_token.trim().is_empty() {
        return ApiResponse::bad_request("parent_token required (fail-closed)");
    }
    let scopes: Vec<Scope> = req.scopes.iter().cloned().map(Scope::new).collect();
    if scopes.is_empty() {
        return ApiResponse::bad_request("scopes required (fail-closed)");
    }
    let child_revocation_id = req
        .child_revocation_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let now = req.now.unwrap_or_else(now_unix);
    let revoked = match state.effective_revoked_token_ids().await {
        Ok(v) => v,
        Err(e) => {
            return ApiResponse::unavailable(format!("auth context unavailable (fail-closed): {e}"))
        }
    };
    let revoked_refs: Vec<&str> = revoked.iter().map(String::as_str).collect();
    let engine = BiscuitTokenEngine::verifier(key);
    let attenuation = Attenuation {
        scopes: scopes.clone(),
        budget: Budget {
            max_calls: req.max_calls,
        },
        expires_at: req.expires_at.map(Expiry),
    };
    let child = match engine.attenuate_with_revoked(
        &req.parent_token,
        attenuation,
        RevocationId::new(child_revocation_id.clone()),
        now,
        &revoked_refs,
    ) {
        Ok(child) => child,
        Err(e) => {
            let (status, msg) = attenuation_error(e);
            if append_attenuate_audit(state, store.as_ref(), id, "deny", Some(msg.clone()), None)
                .await
                .is_err()
                && state.config.fail_closed
            {
                return ApiResponse::unavailable("audit append failed (fail-closed)");
            }
            return ApiResponse::fail(status, msg);
        }
    };
    if append_attenuate_audit(
        state,
        store.as_ref(),
        id,
        "allow",
        None,
        Some(scopegate_core::audit::digest(&child)),
    )
    .await
    .is_err()
        && state.config.fail_closed
    {
        return ApiResponse::unavailable("audit append failed (fail-closed)");
    }
    ApiResponse::ok(TaskAttenuateResponse {
        child_token: child,
        revocation_id: child_revocation_id,
        scopes: scopes.iter().map(|s| s.0.clone()).collect(),
        max_calls: req.max_calls,
        expires_at: req.expires_at,
    })
}

pub async fn handle_v1_audit(
    state: &AppState,
    req: AuditQueryRequest,
) -> ApiResponse<AuditQueryResponse> {
    let Some(store) = &state.store else {
        return ApiResponse::unavailable("store unavailable (fail-closed)");
    };
    let events = match store
        .query_audit(AuditQuery {
            task_id: req.task_id,
            decision: req.decision,
            limit: req.limit,
            offset: req.offset,
            ..Default::default()
        })
        .await
    {
        Ok(v) => v,
        Err(e) => return map_store_err(e),
    };
    let verification = match store.verify_audit_chain().await {
        Ok(rep) => Some(rep),
        Err(StoreError::Integrity(msg)) => Some(store::AuditVerificationReport {
            ok: false,
            checked_events: 0,
            first_bad_seq: None,
            message: Some(msg),
            expected_hash_hex: None,
            actual_hash_hex: None,
        }),
        Err(e) => return map_store_err(e),
    };
    let chain_verified = verification.as_ref().map(|v| v.ok).unwrap_or(false);
    if state.config.fail_closed && !chain_verified {
        return ApiResponse {
            status: HttpStatus::ServiceUnavailable,
            body: Some(AuditQueryResponse {
                events,
                chain_verified,
                verification,
            }),
            fail_closed: true,
            error: Some("audit chain verification failed (fail-closed)".into()),
        };
    }
    ApiResponse::ok(AuditQueryResponse {
        events,
        chain_verified,
        verification,
    })
}

/// Verify audit hash chain via store. Fail-closed when store unavailable or chain invalid.
pub async fn handle_v1_audit_verify(
    state: &AppState,
) -> ApiResponse<store::AuditVerificationReport> {
    let Some(store) = &state.store else {
        return ApiResponse::unavailable("store unavailable (fail-closed)");
    };
    // When keyed audit is configured, verify HMAC signatures over the canonical
    // payload of every entry in addition to the store-side hash chain. Fails
    // closed when any entry is missing a signature or any signature is invalid.
    if let Some((hasher, key)) = audit_keyed_hasher(&state.config) {
        let events = match store.query_audit(AuditQuery::default()).await {
            Ok(e) => e,
            Err(e) => {
                return ApiResponse {
                    status: HttpStatus::ServiceUnavailable,
                    body: Some(store::AuditVerificationReport {
                        ok: false,
                        checked_events: 0,
                        first_bad_seq: None,
                        message: Some(format!("audit query for keyed verify: {e}")),
                        expected_hash_hex: None,
                        actual_hash_hex: None,
                    }),
                    fail_closed: true,
                    error: Some("audit chain verification failed (fail-closed)".into()),
                };
            }
        };
        let mut entries: Vec<AuditEntry> = Vec::with_capacity(events.len());
        for ev in &events {
            entries.push(AuditEntry {
                seq: ev.seq.saturating_sub(1) as u64,
                ts: ev.ts.parse().unwrap_or(0),
                task_id: ev.task_id.clone().unwrap_or_default(),
                tool: ev.tool.clone().unwrap_or_default(),
                decision: ev.decision.clone(),
                reason: ev.reason.clone().unwrap_or_default(),
                args_digest: ev.args_digest.clone().unwrap_or_default(),
                result_digest: ev.result_digest.clone().unwrap_or_default(),
                prev_hash: match ev.prev_hash.as_deref() {
                    Some(h) => hex::encode(h),
                    None => "genesis".to_string(),
                },
                hash: hex::encode(ev.hash.as_deref().unwrap_or(&[])),
                signature: ev.signature.clone(),
                metadata: Vec::new(),
            });
        }
        if let Err(e) = verify_keyed_chain_with(&entries, &hasher, &key) {
            return ApiResponse {
                status: HttpStatus::ServiceUnavailable,
                body: Some(store::AuditVerificationReport {
                    ok: false,
                    checked_events: 0,
                    first_bad_seq: None,
                    message: Some(format!("keyed audit verification failed: {e}")),
                    expected_hash_hex: None,
                    actual_hash_hex: None,
                }),
                fail_closed: true,
                error: Some("audit chain verification failed (fail-closed)".into()),
            };
        }
    }
    match store.verify_audit_chain().await {
        Ok(rep) => {
            if !rep.ok && state.config.fail_closed {
                ApiResponse {
                    status: HttpStatus::ServiceUnavailable,
                    body: Some(rep),
                    fail_closed: true,
                    error: Some("audit chain verification failed (fail-closed)".into()),
                }
            } else {
                ApiResponse::ok(rep)
            }
        }
        Err(StoreError::Integrity(msg)) => ApiResponse {
            status: HttpStatus::ServiceUnavailable,
            body: Some(store::AuditVerificationReport {
                ok: false,
                checked_events: 0,
                first_bad_seq: None,
                message: Some(msg),
                expected_hash_hex: None,
                actual_hash_hex: None,
            }),
            fail_closed: true,
            error: Some("audit chain verification failed (fail-closed)".into()),
        },
        Err(e) => map_store_err(e),
    }
}

/// Get the SHA-256 chain-head anchor when audit_algorithm=sha256.
/// Returns 404/unsupported when the gateway is not configured for SHA-256 audit chains.
/// This provides tamper-evidence only — NOT a cryptographic security sign-off.
/// The anchor is a point-in-time digest of the current chain head; publish it
/// where the chain writer cannot rewrite it for meaningful detection.
pub async fn handle_v1_audit_anchor(state: &AppState) -> ApiResponse<AuditAnchorResponse> {
    // Only supported when sha256 audit algorithm is configured
    let is_sha256 = matches!(state.config.audit_algorithm.as_deref(), Some("sha256"));
    if !is_sha256 {
        return ApiResponse::fail(
            HttpStatus::NotFound,
            "audit anchor unsupported: configure audit_algorithm=sha256 (tamper-evidence only)",
        );
    }

    let Some(store) = &state.store else {
        return ApiResponse::unavailable("store unavailable (fail-closed)");
    };

    // Query all audit events to compute the chain anchor
    let events = match store.query_audit(AuditQuery::default()).await {
        Ok(v) => v,
        Err(e) => return map_store_err(e),
    };

    // Convert store events to core AuditEntry for chain verification.
    // Store uses seq starting at 1; core expects seq starting at 0. Adjust by -1.
    // Stored prev_hash/hash are raw SHA-256 bytes; hex-encode them for core.
    let mut chain: Vec<scopegate_core::audit::AuditEntry> = Vec::with_capacity(events.len());
    for ev in &events {
        let prev_hash = ev
            .prev_hash
            .as_deref()
            .map(hex::encode)
            .unwrap_or_else(|| "genesis".to_string());
        let hash = ev.hash.as_deref().map(hex::encode).unwrap_or_default();
        chain.push(scopegate_core::audit::AuditEntry {
            seq: ev.seq.saturating_sub(1) as u64,
            ts: ev.ts.parse().unwrap_or(0),
            task_id: ev.task_id.clone().unwrap_or_default(),
            tool: ev.tool.clone().unwrap_or_default(),
            decision: ev.decision.clone(),
            reason: ev.reason.clone().unwrap_or_default(),
            args_digest: ev.args_digest.clone().unwrap_or_default(),
            result_digest: ev.result_digest.clone().unwrap_or_default(),
            prev_hash,
            hash,
            signature: None,
            metadata: Vec::new(),
        });
    }

    // Verify the chain with SHA-256 hasher
    #[cfg(feature = "sha2")]
    {
        use scopegate_core::audit::{sha256_chain_anchor, verify_sha256_chain_detailed};
        if let Err(err) = verify_sha256_chain_detailed(&chain) {
            return ApiResponse::fail(
                HttpStatus::ServiceUnavailable,
                format!("audit chain verification failed: {err}"),
            );
        }
        let anchor = sha256_chain_anchor(&chain);
        let (head_seq, head_hash) = match chain.last() {
            Some(tail) => (tail.seq, tail.hash.clone()),
            None => (0, "genesis".to_string()),
        };
        ApiResponse::ok(AuditAnchorResponse {
            algorithm: "sha256".to_string(),
            anchor,
            head_seq,
            head_hash,
        })
    }
    #[cfg(not(feature = "sha2"))]
    {
        // This branch should be unreachable because is_sha256 requires the sha2 feature
        ApiResponse::fail(
            HttpStatus::ServiceUnavailable,
            "sha256 audit not compiled (sha2 feature required)",
        )
    }
}

pub async fn handle_v1_approvals(
    state: &AppState,
    req: ApprovalDecisionRequest,
) -> ApiResponse<ApprovalView> {
    if let Some(resp) = degraded_unavailable(state) {
        return resp;
    }
    let Some(store) = state.store.clone() else {
        return ApiResponse::unavailable("store unavailable (fail-closed)");
    };
    let now = req.now.unwrap_or_else(now_unix);
    let action = req
        .action
        .as_deref()
        .or(req.decision.as_deref())
        .unwrap_or("");
    if req.id.trim().is_empty() {
        return ApiResponse::bad_request("id required");
    }

    // "create" path: create approval in broker queue and persist to store.
    if matches!(action, "create" | "pending") {
        let areq = ApprovalRequest {
            id: req.id.clone(),
            principal: req.principal.clone().unwrap_or_else(|| "unknown".into()),
            action: req.tool.clone().unwrap_or_else(|| "unknown".into()),
            resource: req.resource.clone().unwrap_or_else(|| "unknown".into()),
            reason: req.reason.clone(),
        };
        let expected_task_id = req.resource.clone().unwrap_or_else(|| req.id.clone());
        let expected_tool = areq.action.clone();
        let expected_args_hash = req.args_hash.clone().unwrap_or_default();
        // Approval integrity (F-04): every approval must be bound to the exact
        // request arguments hash so it cannot be replayed for different args.
        if expected_args_hash.trim().is_empty() {
            return ApiResponse::bad_request(
                "args_hash required for approval binding (fail-closed)",
            );
        }

        let create_res = {
            let mut approvals = state.approvals.lock().unwrap_or_else(|e| e.into_inner());
            approvals.create_with_binding(areq.clone(), req.expires_at, req.args_hash.clone())
        };
        if let Err(e) = create_res {
            // allow conflict if same record semantics not critical; fail closed otherwise
            if !matches!(e, broker::BrokerError::DuplicateApproval(_)) {
                return ApiResponse::conflict(format!("approval create failed: {e:?}"));
            }
        }
        let rec = store::ApprovalRecord {
            id: req.id.clone(),
            task_id: expected_task_id.clone(),
            tool: expected_tool.clone(),
            args_hash: expected_args_hash.clone(),
            status: store::ApprovalStatus::Pending,
            created_at: now.to_string(),
            resolved_at: None,
            resolver: None,
        };
        let hasher = audit_hasher(&state.config);
        let create_args_digest = digest_with(
            hasher.as_ref(),
            &format!("approval_id={};principal={}", req.id, areq.principal),
        );
        let create_audit = AuditEvent {
            seq: 0,
            ts: now.to_string(),
            task_id: Some(expected_task_id.clone()),
            tool: Some("approval.create".to_string()),
            decision: "pending".to_string(),
            reason: req.reason.clone(),
            args_digest: Some(create_args_digest.clone()),
            result_digest: Some(digest_with(
                hasher.as_ref(),
                &format!(
                    "status=pending;task_id={};args_hash={}",
                    expected_task_id, expected_args_hash
                ),
            )),
            prev_hash: None,
            hash: None,
            signature: None,
        };
        // Under fail_closed, audit the creation before the approval row exists.
        // If the audit append fails, nothing pending is persisted, so a later
        // cleanup failure cannot leave an unaudited pending approval behind.
        if state.config.fail_closed {
            match store.get_approval(&req.id).await {
                Ok(Some(_)) => {}
                Ok(None) => {
                    match store
                        .append_audit_event_unless_present(
                            create_audit.clone(),
                            "approval.create",
                            &create_args_digest,
                        )
                        .await
                    {
                        Ok(Some(_)) => {
                            state
                                .metrics
                                .audit_appends
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        Ok(None) => {}
                        Err(e) => {
                            state
                                .metrics
                                .audit_append_failures
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let _ = state
                                .approvals
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .resolve_with_meta(
                                    &req.id,
                                    ApprovalStatus::TimedOut,
                                    now,
                                    broker::ApprovalDecisionMeta {
                                        resolver: Some("system:audit-failure".to_string()),
                                        args_hash: None,
                                        enforce_args_hash_binding: false,
                                    },
                                );
                            return ApiResponse::unavailable(format!(
                                "audit append failed (fail-closed): {e}"
                            ));
                        }
                    }
                }
                Err(e) => return map_store_err(e),
            }
        }
        match store.create_approval(rec).await {
            Ok(created) => {
                // Audit the creation itself so four-eyes approvals are traceable
                // from the moment they are requested. fail_closed already wrote it.
                if !state.config.fail_closed {
                    match store.append_audit_event(create_audit).await {
                        Ok(_) => {
                            state
                                .metrics
                                .audit_appends
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        Err(_) => {
                            state
                                .metrics
                                .audit_append_failures
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                }
                state.emit_event(crate::state::StreamEvent {
                    kind: "approval.pending".into(),
                    message: created.id.clone(),
                    task_id: Some(created.task_id.clone()),
                });
                return ApiResponse::ok(ApprovalView {
                    id: created.id,
                    status: "pending".into(),
                    task_id: Some(created.task_id),
                    source: Some("broker+store".into()),
                });
            }
            Err(StoreError::Conflict(_)) => match store.get_approval(&req.id).await {
                Ok(Some(existing)) => {
                    // Idempotent replay only for the same create payload; fail closed on drift.
                    if existing.task_id != expected_task_id
                        || existing.tool != expected_tool
                        || existing.args_hash != expected_args_hash
                    {
                        return ApiResponse::conflict(
                            "approval create conflict with different payload (fail-closed)",
                        );
                    }
                    return ApiResponse::ok(ApprovalView {
                        id: existing.id,
                        status: format!("{:?}", existing.status).to_lowercase(),
                        task_id: Some(existing.task_id),
                        source: Some("broker+store".into()),
                    });
                }
                Ok(None) => {
                    return ApiResponse::conflict(
                        "approval create conflict but store record missing (fail-closed)",
                    );
                }
                Err(e) => return map_store_err(e),
            },
            Err(e) => return map_store_err(e),
        }
    }

    // resolve path
    let Some(decision) = approval_status_from_str(action)
        .or_else(|| req.decision.as_deref().and_then(approval_status_from_str))
    else {
        return ApiResponse::bad_request("decision/action must be create|approve|deny|timeout");
    };
    // Resolver identity comes only from the authenticated admin credential label
    // injected by server middleware; body `principal` is ignored on resolve.
    let resolver = req
        .authenticated_identity
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(resolver) = resolver else {
        return ApiResponse::bad_request("authenticated resolver identity required (fail-closed)");
    };
    // Four-eyes: the principal resolving an approval must not be its requester.
    {
        let approvals = state.approvals.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rec) = approvals.get(&req.id) {
            let requester = rec.request.principal.trim();
            if !requester.is_empty()
                && !requester.eq_ignore_ascii_case("rehydrated")
                && !requester.eq_ignore_ascii_case("unknown")
                && requester.eq_ignore_ascii_case(resolver)
            {
                return ApiResponse::fail(
                    HttpStatus::Forbidden,
                    "resolver must differ from requester (four-eyes, fail-closed)",
                );
            }
        }
    }
    // If a hash is supplied at resolution, it must match the durable binding.
    if let Some(provided_hash) = req
        .args_hash
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match store.get_approval(&req.id).await {
            Ok(Some(existing)) => {
                if existing.args_hash.is_empty() || existing.args_hash != provided_hash {
                    return ApiResponse::conflict("approval args_hash mismatch (fail-closed)");
                }
            }
            Ok(None) => {}
            Err(e) => return map_store_err(e),
        }
    }
    let store_status = match decision {
        ApprovalStatus::Approved => store::ApprovalStatus::Approved,
        ApprovalStatus::Denied => store::ApprovalStatus::Denied,
        // Preserve timeout semantics in durable store records.
        ApprovalStatus::TimedOut => store::ApprovalStatus::Expired,
        ApprovalStatus::Pending => store::ApprovalStatus::Pending,
    };
    // Persist first so durable store remains source of truth before returning.
    match store
        .resolve_approval(
            &req.id,
            store_status,
            Some(resolver.to_string()),
            now.to_string(),
        )
        .await
    {
        Ok(r) => {
            // Update broker best-effort for in-process consistency.
            let _ = state
                .approvals
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .resolve_with_meta(
                    &req.id,
                    decision,
                    now,
                    broker::ApprovalDecisionMeta {
                        resolver: Some(resolver.to_string()),
                        args_hash: req.args_hash.clone(),
                        enforce_args_hash_binding: req.args_hash.is_some(),
                    },
                );
            let hasher = audit_hasher(&state.config);
            let resolve_args_digest = digest_with(
                hasher.as_ref(),
                &format!("approval_id={};principal={}", r.id, resolver),
            );
            let audit = AuditEvent {
                seq: 0,
                ts: now.to_string(),
                task_id: Some(r.task_id.clone()),
                tool: Some("approval.resolve".to_string()),
                decision: format!("{:?}", r.status).to_lowercase(),
                reason: req.reason.clone(),
                args_digest: Some(resolve_args_digest.clone()),
                result_digest: Some(digest_with(
                    hasher.as_ref(),
                    &format!("status={:?};task_id={}", r.status, r.task_id),
                )),
                prev_hash: None,
                hash: None,
                signature: None,
            };
            match store
                .append_audit_event_unless_present(audit, "approval.resolve", &resolve_args_digest)
                .await
            {
                Ok(Some(_)) => {
                    state
                        .metrics
                        .audit_appends
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                // A concurrent same-decision retry already recorded this resolution.
                Ok(None) => {}
                Err(e) => {
                    state
                        .metrics
                        .audit_append_failures
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if state.config.fail_closed {
                        return ApiResponse::unavailable(format!(
                            "audit append failed (fail-closed): {e}"
                        ));
                    }
                }
            }
            state.emit_event(crate::state::StreamEvent {
                kind: "approval.resolved".into(),
                message: format!("{}:{:?}", r.id, r.status),
                task_id: None,
            });
            ApiResponse::ok(ApprovalView {
                id: r.id,
                status: format!("{:?}", r.status).to_lowercase(),
                task_id: Some(r.task_id),
                source: Some("broker+store".into()),
            })
        }
        Err(StoreError::Conflict(msg)) if msg.contains("approval not pending") => {
            match store.get_approval(&req.id).await {
                Ok(Some(existing)) => {
                    // A previous resolve may have persisted the decision and then failed
                    // to append its audit event (503). A retry with the same decision and
                    // resolver completes that missing audit instead of reporting a conflict.
                    let same_decision = existing.status == store_status;
                    let same_resolver = existing
                        .resolver
                        .as_deref()
                        .map(|r| r == resolver)
                        .unwrap_or(false);
                    if same_decision && same_resolver {
                        let hasher = audit_hasher(&state.config);
                        let expected_args = digest_with(
                            hasher.as_ref(),
                            &format!("approval_id={};principal={}", existing.id, resolver),
                        );
                        let audit = AuditEvent {
                            seq: 0,
                            ts: now.to_string(),
                            task_id: Some(existing.task_id.clone()),
                            tool: Some("approval.resolve".to_string()),
                            decision: format!("{:?}", existing.status).to_lowercase(),
                            reason: req.reason.clone(),
                            args_digest: Some(expected_args.clone()),
                            result_digest: Some(digest_with(
                                hasher.as_ref(),
                                &format!(
                                    "status={:?};task_id={}",
                                    existing.status, existing.task_id
                                ),
                            )),
                            prev_hash: None,
                            hash: None,
                            signature: None,
                        };
                        // Check and append in one store operation so overlapping
                        // retries, or a retry overlapping the original append,
                        // cannot record the same resolution twice.
                        match store
                            .append_audit_event_unless_present(
                                audit,
                                "approval.resolve",
                                &expected_args,
                            )
                            .await
                        {
                            Ok(None) => {
                                return ApiResponse::conflict(format!(
                                    "approval {} already resolved as {:?}",
                                    existing.id, existing.status
                                ));
                            }
                            Ok(Some(_)) => {
                                state
                                    .metrics
                                    .audit_appends
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                            Err(e) => {
                                state
                                    .metrics
                                    .audit_append_failures
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                if state.config.fail_closed {
                                    return ApiResponse::unavailable(format!(
                                        "audit append failed (fail-closed): {e}"
                                    ));
                                }
                            }
                        }
                        state.emit_event(crate::state::StreamEvent {
                            kind: "approval.resolved".into(),
                            message: format!("{}:{:?}", existing.id, existing.status),
                            task_id: None,
                        });
                        return ApiResponse::ok(ApprovalView {
                            id: existing.id,
                            status: format!("{:?}", existing.status).to_lowercase(),
                            task_id: Some(existing.task_id),
                            source: Some("broker+store".into()),
                        });
                    }
                    ApiResponse::conflict(format!(
                        "approval {} already resolved as {:?}",
                        existing.id, existing.status
                    ))
                }
                Ok(None) => ApiResponse::conflict(msg),
                Err(e) => map_store_err(e),
            }
        }
        Err(e) => map_store_err(e),
    }
}

fn approval_status_matches_filter(status: store::ApprovalStatus, filter: &str) -> bool {
    let f = filter.to_ascii_lowercase();
    match status {
        store::ApprovalStatus::Pending => matches!(f.as_str(), "pending"),
        store::ApprovalStatus::Approved => matches!(f.as_str(), "approved" | "approve"),
        store::ApprovalStatus::Denied => matches!(f.as_str(), "denied" | "deny" | "rejected"),
        store::ApprovalStatus::Expired => {
            matches!(f.as_str(), "expired" | "timeout" | "timed_out")
        }
    }
}

pub async fn handle_v1_approvals_list(
    state: &AppState,
    req: ApprovalListQueryRequest,
) -> ApiResponse<ApprovalListResponse> {
    let Some(store) = &state.store else {
        return ApiResponse::unavailable("store unavailable (fail-closed)");
    };

    // Read matching records from durable store as source of truth, and union broker-known IDs
    // for consistency (including pending approvals rehydrated at startup).
    let store_status_filter = match req.status.as_deref() {
        Some(s) => match s.to_ascii_lowercase().as_str() {
            "pending" => Some(store::ApprovalStatus::Pending),
            "approved" | "approve" => Some(store::ApprovalStatus::Approved),
            "denied" | "deny" | "rejected" => Some(store::ApprovalStatus::Denied),
            "expired" | "timeout" | "timed_out" => Some(store::ApprovalStatus::Expired),
            _ => return ApiResponse::bad_request("invalid approval status filter"),
        },
        None => None,
    };

    let mut approvals = match store
        .list_approvals(store::ApprovalQuery {
            task_id: req.task_id.clone(),
            status: store_status_filter,
            ..Default::default()
        })
        .await
    {
        Ok(v) => v,
        Err(e) => return map_store_err(e),
    };

    // Include broker-known records that may not be captured by the filtered store query
    // (best-effort consistency with in-process state).
    let mut seen = approvals
        .iter()
        .map(|a| a.id.clone())
        .collect::<std::collections::HashSet<_>>();
    let mut ids = state
        .approvals
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .snapshot()
        .into_iter()
        .map(|r| r.request.id)
        .collect::<Vec<_>>();
    ids.sort();
    ids.dedup();
    for id in ids {
        if seen.contains(&id) {
            continue;
        }
        match store.get_approval(&id).await {
            Ok(Some(rec)) => {
                if let Some(task_id) = &req.task_id {
                    if &rec.task_id != task_id {
                        continue;
                    }
                }
                if let Some(status) = &req.status {
                    if !approval_status_matches_filter(rec.status, status) {
                        continue;
                    }
                }
                seen.insert(rec.id.clone());
                approvals.push(rec);
            }
            Ok(None) => {}
            Err(e) => return map_store_err(e),
        }
    }

    approvals.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
    approvals.dedup_by(|a, b| a.id == b.id);
    if let Some(limit) = req.limit {
        approvals.truncate(limit as usize);
    }

    ApiResponse::ok(ApprovalListResponse { approvals })
}

pub async fn handle_v1_approval_get(
    state: &AppState,
    id: &str,
) -> ApiResponse<store::ApprovalRecord> {
    let Some(store) = &state.store else {
        return ApiResponse::unavailable("store unavailable (fail-closed)");
    };
    if id.trim().is_empty() {
        return ApiResponse::bad_request("approval id required");
    }
    match store.get_approval(id).await {
        Ok(Some(rec)) => ApiResponse::ok(rec),
        Ok(None) => ApiResponse::fail(HttpStatus::NotFound, "approval not found"),
        Err(e) => map_store_err(e),
    }
}

pub async fn handle_v1_approval_resolve(
    state: &AppState,
    id: &str,
    req: ApprovalPathResolveRequest,
) -> ApiResponse<ApprovalView> {
    if let Some(resp) = degraded_unavailable(state) {
        return resp;
    }
    if id.trim().is_empty() {
        return ApiResponse::bad_request("approval id required");
    }
    let action = req
        .action
        .as_deref()
        .or(req.decision.as_deref())
        .unwrap_or("");
    if action.trim().is_empty() || matches!(action, "create" | "pending") {
        return ApiResponse::bad_request("decision/action must be approve|deny|timeout");
    }
    handle_v1_approvals(
        state,
        ApprovalDecisionRequest {
            id: id.to_string(),
            action: req.action,
            decision: req.decision,
            principal: None,
            authenticated_identity: req.authenticated_identity,
            tool: None,
            resource: None,
            reason: None,
            expires_at: None,
            now: req.now,
            args_hash: req.args_hash,
        },
    )
    .await
}

pub async fn handle_v1_policies(
    state: &AppState,
    req: Option<PolicyUpsertRequest>,
) -> ApiResponse<PolicyView> {
    let Some(store) = &state.store else {
        return ApiResponse::unavailable("store unavailable (fail-closed)");
    };
    if let Some(req) = req {
        if let Some(resp) = degraded_unavailable(state) {
            return resp;
        }
        if req.id.trim().is_empty() {
            return ApiResponse::bad_request("id required");
        }
        let body = if !req.body.is_empty() {
            req.body
        } else if let Some(rule) = req.rule {
            serde_json::to_string(&serde_json::json!({"principal":rule.principal,"action":rule.action,"resource":rule.resource,"decision":rule.decision})).unwrap_or_else(|_| "{}".into())
        } else {
            "{}".into()
        };
        let record = PolicyRecord {
            id: req.id.clone(),
            version: req.version.unwrap_or(1),
            body,
            created_at: now_unix().to_string(),
            active: req.active.unwrap_or(true),
        };
        match store.upsert_policy(record).await {
            Ok(p) => {
                let hasher = audit_hasher(&state.config);
                let audit = AuditEvent {
                    seq: 0,
                    ts: p.created_at.clone(),
                    task_id: None,
                    tool: Some("policy.upsert".to_string()),
                    decision: "upserted".to_string(),
                    reason: Some(format!("version={};active={}", p.version, p.active)),
                    args_digest: Some(digest_with(
                        hasher.as_ref(),
                        &format!("policy_id={};version={}", p.id, p.version),
                    )),
                    result_digest: Some(digest_with(
                        hasher.as_ref(),
                        &format!("active={};id={}", p.active, p.id),
                    )),
                    prev_hash: None,
                    hash: None,
                    signature: None,
                };
                match store.append_audit_event(audit).await {
                    Ok(_) => {
                        state
                            .metrics
                            .audit_appends
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    Err(e) => {
                        state
                            .metrics
                            .audit_append_failures
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if state.config.fail_closed {
                            return ApiResponse::unavailable(format!(
                                "audit append failed (fail-closed): {e}"
                            ));
                        }
                    }
                }
                ApiResponse::ok(PolicyView {
                    id: p.id,
                    active: p.active,
                    version: Some(p.version),
                    created_at: Some(p.created_at),
                    body: serde_json::from_str(&p.body).ok(),
                })
            }
            Err(e) => map_store_err(e),
        }
    } else {
        match store.get_active_policy().await {
            Ok(Some(p)) => ApiResponse::ok(PolicyView {
                id: p.id,
                active: p.active,
                version: Some(p.version),
                created_at: Some(p.created_at),
                body: serde_json::from_str(&p.body).ok(),
            }),
            Ok(None) => ApiResponse::fail(HttpStatus::NotFound, "no active policy"),
            Err(e) => map_store_err(e),
        }
    }
}

fn map_store_err<T>(e: StoreError) -> ApiResponse<T> {
    match e {
        StoreError::NotFound(msg) => ApiResponse::fail(HttpStatus::NotFound, msg),
        StoreError::Conflict(msg) => ApiResponse::conflict(msg),
        StoreError::Invalid(msg) => ApiResponse::bad_request(msg),
        StoreError::Integrity(msg) => {
            ApiResponse::unavailable(format!("integrity failure (fail-closed): {msg}"))
        }
        StoreError::Unavailable(msg) => ApiResponse::unavailable(msg),
        StoreError::NotImplemented(msg) => ApiResponse::unavailable(format!(
            "store backend not implemented (fail-closed): {msg}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scopegate_core::policy::{PolicyDecision, Rule};
    use std::sync::Arc;
    use store::InMemoryStore;

    fn state_with_store() -> AppState {
        let mut s = AppState::fail_closed().with_store(Arc::new(InMemoryStore::default()));
        s.config = s.config.clone().with_rules(vec![Rule::exact(
            "agent",
            "tool.invoke",
            "tool",
            PolicyDecision::Permit,
        )]);
        s
    }

    fn deny_all_rules_state() -> AppState {
        let mut s = AppState::fail_closed().with_store(Arc::new(InMemoryStore::default()));
        s.config = s.config.clone().with_rules(vec![Rule::exact(
            "agent",
            "tool.invoke",
            "tool",
            PolicyDecision::Forbid,
        )]);
        s
    }

    fn task_req() -> TaskCreateRequest {
        TaskCreateRequest {
            task_id: "t1".into(),
            principal: "agent".into(),
            action: "tool.invoke".into(),
            resource: "tool".into(),
            token: Some(TaskTokenDto {
                revocation_id: "r1".into(),
                scopes: vec!["tool.invoke".into()],
                max_calls: Some(1),
                expires_at: Some(1_000_000_000),
            }),
            operation: Some("local".into()),
            taint_labels: vec![],
            secret_ref: None,
            now: Some(1),
            approval_deadline: None,
            approval_resolution: None,
            hints: None,
            persist: Some(true),
        }
    }

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Runtime::new().unwrap()
    }

    #[test]
    fn readyz_fails_closed_without_store() {
        rt().block_on(async {
            let st = AppState::fail_closed();
            let resp = handle_readyz(&st).await;
            assert_eq!(resp.status, HttpStatus::ServiceUnavailable);
            assert!(resp.fail_closed);
        });
    }

    #[test]
    fn tasks_wired_to_lifecycle_and_store() {
        rt().block_on(async {
            let st = state_with_store();
            let resp = handle_v1_tasks(&st, task_req()).await;
            assert_eq!(resp.status, HttpStatus::Ok);
            let body = resp.body.unwrap();
            assert_eq!(body.state, "allowed");
            let list = handle_v1_tasks_list(&st, TaskListQueryRequest::default()).await;
            assert_eq!(list.body.unwrap().tasks.len(), 1);
        });
    }

    #[test]
    fn task_get_and_revoke_endpoints() {
        rt().block_on(async {
            let st = state_with_store();
            let _ = handle_v1_tasks(&st, task_req()).await;

            let got = handle_v1_task_get(&st, "t1").await;
            assert_eq!(got.status, HttpStatus::Ok);
            let task = got.body.unwrap();
            assert_eq!(task.id, "t1");
            assert!(!task.revoked);

            let revoked = handle_v1_task_revoke(
                &st,
                "t1",
                TaskRevokeRequest {
                    reason: Some("manual".into()),
                    revoked_by: Some("admin".into()),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(revoked.status, HttpStatus::Ok);
            let task = revoked.body.unwrap();
            assert!(task.revoked);
            assert_eq!(task.revocation_reason.as_deref(), Some("manual"));

            let missing = handle_v1_task_get(&st, "nope").await;
            assert_eq!(missing.status, HttpStatus::NotFound);
            assert!(missing.fail_closed);

            let offline = handle_v1_task_revoke(
                &st,
                "offline-token-1",
                TaskRevokeRequest {
                    reason: Some("offline compromise".into()),
                    revoked_by: Some("admin".into()),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(offline.status, HttpStatus::Ok);
            let rec = offline.body.unwrap();
            assert!(rec.revoked);
            assert_eq!(rec.id, "offline-token-1");
        });
    }

    #[test]
    fn offline_token_revoke_persists_and_is_idempotent() {
        rt().block_on(async {
            let mut st = state_with_store();
            st.config.runtime_hooks.sync_revocations_from_store = true;
            let first = handle_v1_task_revoke(
                &st,
                "agent-1-offline",
                TaskRevokeRequest {
                    reason: Some("lost laptop".into()),
                    revoked_by: Some("admin".into()),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(first.status, HttpStatus::Ok);
            let rec = first.body.unwrap();
            assert!(rec.revoked);
            assert_eq!(rec.id, "agent-1-offline");

            let second = handle_v1_task_revoke(
                &st,
                "agent-1-offline",
                TaskRevokeRequest {
                    reason: Some("again".into()),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(second.status, HttpStatus::Ok);

            let store = st.store.as_ref().expect("store");
            let revocations = store
                .list_revocations(store::RevocationQuery {
                    target_kind: Some("token".into()),
                    target_id: Some("agent-1-offline".into()),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert_eq!(revocations.len(), 1, "idempotent token revoke");
            assert_eq!(revocations[0].target_kind, "token");
            assert_eq!(revocations[0].target_id, "agent-1-offline");

            let effective = st.effective_revoked_token_ids().await.unwrap();
            assert!(
                effective.iter().any(|id| id == "agent-1-offline"),
                "offline token revocation must reach the gateway check: {effective:?}"
            );
            let token = TaskToken::new(
                RevocationId::new("agent-1-offline"),
                vec![Scope::new("tools/call")],
                Budget::limited(5),
                None,
            );
            let refs: Vec<&str> = effective.iter().map(String::as_str).collect();
            assert_eq!(
                token.validate(1_700_000_000, &refs),
                Err(TokenError::Revoked),
                "revoked offline token must be rejected"
            );

            let audit = handle_v1_audit(
                &st,
                AuditQueryRequest {
                    task_id: Some("agent-1-offline".into()),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(audit.status, HttpStatus::Ok);
        });
    }

    #[test]
    fn task_get_and_revoke_fail_closed_without_store() {
        rt().block_on(async {
            let st = AppState::fail_closed();
            let got = handle_v1_task_get(&st, "t1").await;
            assert_eq!(got.status, HttpStatus::ServiceUnavailable);
            assert!(got.fail_closed);
            let revoked = handle_v1_task_revoke(&st, "t1", TaskRevokeRequest::default()).await;
            assert_eq!(revoked.status, HttpStatus::ServiceUnavailable);
            assert!(revoked.fail_closed);
        });
    }

    #[test]
    fn task_get_and_revoke_validate_id() {
        rt().block_on(async {
            let st = state_with_store();
            let got = handle_v1_task_get(&st, " ").await;
            assert_eq!(got.status, HttpStatus::BadRequest);
            assert!(got.fail_closed);
            let revoked = handle_v1_task_revoke(&st, "", TaskRevokeRequest::default()).await;
            assert_eq!(revoked.status, HttpStatus::BadRequest);
            assert!(revoked.fail_closed);
        });
    }

    #[test]
    fn audit_query_and_verify_from_store() {
        rt().block_on(async {
            let st = state_with_store();
            let _ = handle_v1_tasks(&st, task_req()).await;
            let resp = handle_v1_audit(
                &st,
                AuditQueryRequest {
                    task_id: Some("t1".into()),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(resp.status, HttpStatus::Ok);
            let body = resp.body.unwrap();
            assert!(!body.events.is_empty());
            assert!(body.chain_verified);
        });
    }

    #[test]
    fn policies_upsert_and_get_active() {
        rt().block_on(async {
            let st = state_with_store();
            let up = handle_v1_policies(
                &st,
                Some(PolicyUpsertRequest {
                    id: "p1".into(),
                    body: r#"{"allow":"all"}"#.into(),
                    version: Some(1),
                    active: Some(true),
                    rule: None,
                }),
            )
            .await;
            assert_eq!(up.status, HttpStatus::Ok);
            let got = handle_v1_policies(&st, None).await;
            assert_eq!(got.status, HttpStatus::Ok);
            assert_eq!(got.body.unwrap().id, "p1");
        });
    }

    #[test]
    fn approvals_broker_and_store_flow() {
        rt().block_on(async {
            let st = state_with_store();
            let created = handle_v1_approvals(
                &st,
                ApprovalDecisionRequest {
                    id: "a1".into(),
                    action: Some("create".into()),
                    principal: Some("u".into()),
                    tool: Some("act".into()),
                    resource: Some("res".into()),
                    now: Some(1),
                    args_hash: Some("h".into()),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(created.status, HttpStatus::Ok);
            let resolved = handle_v1_approvals(
                &st,
                ApprovalDecisionRequest {
                    id: "a1".into(),
                    action: Some("approve".into()),
                    principal: Some("spoofed".into()),
                    authenticated_identity: Some("admin".into()),
                    now: Some(2),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(resolved.status, HttpStatus::Ok);
            assert_eq!(resolved.body.unwrap().status, "approved");
            let rec = handle_v1_approval_get(&st, "a1").await.body.unwrap();
            assert_eq!(rec.resolver.as_deref(), Some("admin"));
        });
    }

    #[test]
    fn approval_reapprove_is_rejected() {
        rt().block_on(async {
            let st = state_with_store();
            let _ = handle_v1_approvals(
                &st,
                ApprovalDecisionRequest {
                    id: "a-idem".into(),
                    action: Some("create".into()),
                    principal: Some("u".into()),
                    tool: Some("act".into()),
                    resource: Some("task-x".into()),
                    now: Some(1),
                    args_hash: Some("h".into()),
                    ..Default::default()
                },
            )
            .await;
            let first = handle_v1_approval_resolve(
                &st,
                "a-idem",
                ApprovalPathResolveRequest {
                    action: Some("approve".into()),
                    authenticated_identity: Some("admin".into()),
                    now: Some(2),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(first.status, HttpStatus::Ok);
            let second = handle_v1_approval_resolve(
                &st,
                "a-idem",
                ApprovalPathResolveRequest {
                    action: Some("approve".into()),
                    authenticated_identity: Some("admin".into()),
                    now: Some(3),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(second.status, HttpStatus::Conflict);
            assert!(second.fail_closed);
            let rec = handle_v1_approval_get(&st, "a-idem").await.body.unwrap();
            assert_eq!(rec.status, store::ApprovalStatus::Approved);
            assert_eq!(rec.resolver.as_deref(), Some("admin"));
        });
    }

    #[test]
    fn approval_list_rejects_invalid_status_filter() {
        rt().block_on(async {
            let st = state_with_store();
            let resp = handle_v1_approvals_list(
                &st,
                ApprovalListQueryRequest {
                    status: Some("bogus".into()),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(resp.status, HttpStatus::BadRequest);
            assert!(resp.fail_closed);
        });
    }

    #[test]
    fn approvals_list_get_and_path_resolve() {
        rt().block_on(async {
            let st = state_with_store();
            let _ = handle_v1_approvals(
                &st,
                ApprovalDecisionRequest {
                    id: "a1".into(),
                    action: Some("create".into()),
                    principal: Some("u".into()),
                    tool: Some("act".into()),
                    resource: Some("task-a".into()),
                    now: Some(1),
                    args_hash: Some("h".into()),
                    ..Default::default()
                },
            )
            .await;
            let _ = handle_v1_approvals(
                &st,
                ApprovalDecisionRequest {
                    id: "a2".into(),
                    action: Some("create".into()),
                    principal: Some("u".into()),
                    tool: Some("act2".into()),
                    resource: Some("task-b".into()),
                    now: Some(1),
                    args_hash: Some("h".into()),
                    ..Default::default()
                },
            )
            .await;

            let list = handle_v1_approvals_list(&st, ApprovalListQueryRequest::default()).await;
            assert_eq!(list.status, HttpStatus::Ok);
            assert_eq!(list.body.unwrap().approvals.len(), 2);

            let filtered = handle_v1_approvals_list(
                &st,
                ApprovalListQueryRequest {
                    task_id: Some("task-a".into()),
                    status: Some("pending".into()),
                    limit: Some(10),
                },
            )
            .await;
            assert_eq!(filtered.status, HttpStatus::Ok);
            let approvals = filtered.body.unwrap().approvals;
            assert_eq!(approvals.len(), 1);
            assert_eq!(approvals[0].id, "a1");

            let got = handle_v1_approval_get(&st, "a1").await;
            assert_eq!(got.status, HttpStatus::Ok);
            assert_eq!(got.body.unwrap().task_id, "task-a");

            let resolved = handle_v1_approval_resolve(
                &st,
                "a2",
                ApprovalPathResolveRequest {
                    action: Some("deny".into()),
                    authenticated_identity: Some("admin".into()),
                    now: Some(3),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(resolved.status, HttpStatus::Ok);
            assert_eq!(resolved.body.unwrap().status, "denied");

            let missing = handle_v1_approval_get(&st, "nope").await;
            assert_eq!(missing.status, HttpStatus::NotFound);
            assert!(missing.fail_closed);
        });
    }

    #[test]
    fn approvals_list_get_resolve_fail_closed_without_store() {
        rt().block_on(async {
            let st = AppState::fail_closed();
            let list = handle_v1_approvals_list(&st, ApprovalListQueryRequest::default()).await;
            assert_eq!(list.status, HttpStatus::ServiceUnavailable);
            assert!(list.fail_closed);

            let got = handle_v1_approval_get(&st, "a1").await;
            assert_eq!(got.status, HttpStatus::ServiceUnavailable);
            assert!(got.fail_closed);

            let resolved = handle_v1_approval_resolve(
                &st,
                "a1",
                ApprovalPathResolveRequest {
                    action: Some("approve".into()),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(resolved.status, HttpStatus::ServiceUnavailable);
            assert!(resolved.fail_closed);
        });
    }

    #[test]
    fn approval_get_and_path_resolve_validate_id() {
        rt().block_on(async {
            let st = state_with_store();
            let got = handle_v1_approval_get(&st, "").await;
            assert_eq!(got.status, HttpStatus::BadRequest);
            assert!(got.fail_closed);
            let resolved = handle_v1_approval_resolve(
                &st,
                " ",
                ApprovalPathResolveRequest {
                    action: Some("approve".into()),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(resolved.status, HttpStatus::BadRequest);
            assert!(resolved.fail_closed);
        });
    }

    #[test]
    fn approvals_list_reads_store_records_even_without_broker_snapshot() {
        rt().block_on(async {
            let st = state_with_store();
            let store = st.store.clone().unwrap();
            store
                .create_approval(store::ApprovalRecord {
                    id: "rehyd".into(),
                    task_id: "task-rehyd".into(),
                    tool: "act".into(),
                    args_hash: "h".into(),
                    status: store::ApprovalStatus::Pending,
                    created_at: "1".into(),
                    resolved_at: None,
                    resolver: None,
                })
                .await
                .unwrap();

            let list = handle_v1_approvals_list(&st, ApprovalListQueryRequest::default()).await;
            assert_eq!(list.status, HttpStatus::Ok);
            let approvals = list.body.unwrap().approvals;
            assert_eq!(approvals.len(), 1);
            assert_eq!(approvals[0].id, "rehyd");
            assert_eq!(approvals[0].task_id, "task-rehyd");
        });
    }

    #[test]
    fn denied_task_persists_deny_audit_before_return() {
        rt().block_on(async {
            let st = deny_all_rules_state();
            let resp = handle_v1_tasks(&st, task_req()).await;
            assert_eq!(resp.status, HttpStatus::Forbidden);
            assert!(resp.fail_closed);
            assert_eq!(resp.body.as_ref().unwrap().state, "denied");

            let audit = handle_v1_audit(
                &st,
                AuditQueryRequest {
                    task_id: Some("t1".into()),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(audit.status, HttpStatus::Ok);
            let events = audit.body.unwrap().events;
            assert!(!events.is_empty());
            assert_eq!(events.last().unwrap().decision, "denied");
        });
    }

    #[test]
    fn metrics_reflect_activity() {
        let st = state_with_store();
        let resp = handle_metrics(&st);
        assert!(resp.body.unwrap().body.contains("gateway_requests_total"));
    }

    #[test]
    fn mcp_dispatch_integration_point() {
        let resp = crate::mcp::handle_mcp_request(
            crate::mcp::McpRequest {
                method: String::new(),
                payload_json: r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#.into(),
                upstream: None,
            },
            None,
        );
        assert!(resp.ok);
        assert!(!resp.fail_closed);
        let bad = crate::mcp::handle_mcp_request(
            crate::mcp::McpRequest {
                method: String::new(),
                payload_json:
                    r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"nope"}}"#
                        .into(),
                upstream: None,
            },
            None,
        );
        assert!(!bad.ok);
        assert!(bad.fail_closed);
    }

    #[test]
    fn tasks_require_token_and_fail_closed_on_bad_input() {
        rt().block_on(async {
            let st = state_with_store();
            let mut bad = task_req();
            bad.token = None;
            let resp = handle_v1_tasks(&st, bad).await;
            assert_eq!(resp.status, HttpStatus::BadRequest);
            assert!(resp.fail_closed);
            assert!(resp.error.unwrap_or_default().contains("token"));
        });
    }

    #[test]
    fn tasks_require_core_fields() {
        rt().block_on(async {
            let st = state_with_store();
            for req in [
                {
                    let mut r = task_req();
                    r.task_id = "".into();
                    r
                },
                {
                    let mut r = task_req();
                    r.principal = " ".into();
                    r
                },
                {
                    let mut r = task_req();
                    r.action = "".into();
                    r
                },
                {
                    let mut r = task_req();
                    r.resource = "".into();
                    r
                },
            ] {
                let resp = handle_v1_tasks(&st, req).await;
                assert_eq!(resp.status, HttpStatus::BadRequest);
                assert!(resp.fail_closed);
            }
        });
    }

    #[test]
    fn task_create_duplicate_is_conflict() {
        rt().block_on(async {
            let st = state_with_store();
            let first = handle_v1_tasks(&st, task_req()).await;
            assert_eq!(first.status, HttpStatus::Ok);
            let second = handle_v1_tasks(&st, task_req()).await;
            assert_eq!(second.status, HttpStatus::Conflict);
            assert!(second.fail_closed);
            assert!(second.error.unwrap_or_default().contains("already exists"));
        });
    }

    #[test]
    fn task_revoke_is_idempotent() {
        rt().block_on(async {
            let st = state_with_store();
            let _ = handle_v1_tasks(&st, task_req()).await;
            let first = handle_v1_task_revoke(
                &st,
                "t1",
                TaskRevokeRequest {
                    reason: Some("manual".into()),
                    revoked_by: Some("admin".into()),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(first.status, HttpStatus::Ok);
            assert!(first.body.as_ref().unwrap().revoked);
            let second = handle_v1_task_revoke(&st, "t1", TaskRevokeRequest::default()).await;
            assert_eq!(second.status, HttpStatus::Ok);
            let body = second.body.unwrap();
            assert!(body.revoked);
            assert_eq!(body.revocation_reason.as_deref(), Some("manual"));
        });
    }

    #[test]
    fn policy_view_includes_metadata() {
        rt().block_on(async {
            let st = state_with_store();
            let up = handle_v1_policies(
                &st,
                Some(PolicyUpsertRequest {
                    id: "p-meta".into(),
                    body: r#"{"allow":true}"#.into(),
                    version: Some(7),
                    active: Some(true),
                    rule: None,
                }),
            )
            .await;
            assert_eq!(up.status, HttpStatus::Ok);
            let body = up.body.unwrap();
            assert_eq!(body.id, "p-meta");
            assert_eq!(body.version, Some(7));
            assert!(body.created_at.is_some());
            assert!(body.body.is_some());
        });
    }

    #[test]
    fn approval_create_requires_args_hash_binding() {
        rt().block_on(async {
            let st = state_with_store();
            let resp = handle_v1_approvals(
                &st,
                ApprovalDecisionRequest {
                    id: "a-unbound".into(),
                    action: Some("create".into()),
                    principal: Some("u".into()),
                    tool: Some("act".into()),
                    resource: Some("task-x".into()),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(resp.status, HttpStatus::BadRequest);
            assert!(resp.fail_closed);
            assert!(resp
                .error
                .unwrap_or_default()
                .contains("args_hash required"));
        });
    }

    #[test]
    fn approval_resolve_requires_distinct_resolver_and_matching_hash() {
        rt().block_on(async {
            let st = state_with_store();
            let created = handle_v1_approvals(
                &st,
                ApprovalDecisionRequest {
                    id: "a-feyes".into(),
                    action: Some("create".into()),
                    principal: Some("requester".into()),
                    tool: Some("act".into()),
                    resource: Some("task-f".into()),
                    args_hash: Some("hash-1".into()),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(created.status, HttpStatus::Ok);

            // Missing resolver fails closed.
            let no_resolver = handle_v1_approval_resolve(
                &st,
                "a-feyes",
                ApprovalPathResolveRequest {
                    action: Some("approve".into()),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(no_resolver.status, HttpStatus::BadRequest);
            assert!(no_resolver.fail_closed);

            // Self-approval (resolver == requester) is forbidden (four-eyes).
            let self_approve = handle_v1_approval_resolve(
                &st,
                "a-feyes",
                ApprovalPathResolveRequest {
                    action: Some("approve".into()),
                    principal: Some("bob".into()),
                    authenticated_identity: Some("requester".into()),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(self_approve.status, HttpStatus::Forbidden);
            assert!(self_approve.fail_closed);

            // Resolver presenting a different args hash is rejected.
            let wrong_hash = handle_v1_approval_resolve(
                &st,
                "a-feyes",
                ApprovalPathResolveRequest {
                    action: Some("approve".into()),
                    authenticated_identity: Some("reviewer".into()),
                    args_hash: Some("hash-2".into()),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(wrong_hash.status, HttpStatus::Conflict);
            assert!(wrong_hash.fail_closed);

            // Correct resolver + matching hash succeeds and records resolver.
            let ok = handle_v1_approval_resolve(
                &st,
                "a-feyes",
                ApprovalPathResolveRequest {
                    action: Some("approve".into()),
                    authenticated_identity: Some("reviewer".into()),
                    args_hash: Some("hash-1".into()),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(ok.status, HttpStatus::Ok);
            let rec = handle_v1_approval_get(&st, "a-feyes").await.body.unwrap();
            assert_eq!(rec.status, store::ApprovalStatus::Approved);
            assert_eq!(rec.resolver.as_deref(), Some("reviewer"));
        });
    }

    #[test]
    fn approval_create_conflict_is_store_backed_and_timeout_maps_to_expired() {
        rt().block_on(async {
            let st = state_with_store();
            let created = handle_v1_approvals(
                &st,
                ApprovalDecisionRequest {
                    id: "a-conf".into(),
                    action: Some("create".into()),
                    principal: Some("u".into()),
                    tool: Some("act".into()),
                    resource: Some("task-x".into()),
                    now: Some(1),
                    args_hash: Some("h".into()),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(created.status, HttpStatus::Ok);
            let created_body = created.body.unwrap();
            assert_eq!(created_body.status, "pending");
            assert_eq!(created_body.task_id.as_deref(), Some("task-x"));

            // idempotent create returns existing pending record
            let created_again = handle_v1_approvals(
                &st,
                ApprovalDecisionRequest {
                    id: "a-conf".into(),
                    action: Some("create".into()),
                    principal: Some("u".into()),
                    tool: Some("act".into()),
                    resource: Some("task-x".into()),
                    now: Some(2),
                    args_hash: Some("h".into()),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(created_again.status, HttpStatus::Ok);
            assert_eq!(created_again.body.unwrap().status, "pending");

            // mismatched create payload for same ID fails closed as conflict
            let mismatched = handle_v1_approvals(
                &st,
                ApprovalDecisionRequest {
                    id: "a-conf".into(),
                    action: Some("create".into()),
                    principal: Some("u".into()),
                    tool: Some("different-tool".into()),
                    resource: Some("task-x".into()),
                    now: Some(2),
                    args_hash: Some("h".into()),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(mismatched.status, HttpStatus::Conflict);
            assert!(mismatched.fail_closed);
            assert!(mismatched
                .error
                .unwrap_or_default()
                .contains("different payload"));

            // timeout resolves to expired in store-backed view
            let timed_out = handle_v1_approval_resolve(
                &st,
                "a-conf",
                ApprovalPathResolveRequest {
                    action: Some("timeout".into()),
                    authenticated_identity: Some("system".into()),
                    now: Some(3),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(timed_out.status, HttpStatus::Ok);
            let to_body = timed_out.body.unwrap();
            assert_eq!(to_body.status, "expired");
            assert_eq!(to_body.task_id.as_deref(), Some("task-x"));

            let rec = handle_v1_approval_get(&st, "a-conf").await.body.unwrap();
            assert_eq!(rec.status, store::ApprovalStatus::Expired);

            // idempotent create replay after terminal resolution remains store-backed
            let replay_after_timeout = handle_v1_approvals(
                &st,
                ApprovalDecisionRequest {
                    id: "a-conf".into(),
                    action: Some("create".into()),
                    principal: Some("u".into()),
                    tool: Some("act".into()),
                    resource: Some("task-x".into()),
                    now: Some(4),
                    args_hash: Some("h".into()),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(replay_after_timeout.status, HttpStatus::Ok);
            assert_eq!(replay_after_timeout.body.unwrap().status, "expired");
        });
    }

    #[test]
    fn audit_verify_endpoint_reports_store_state() {
        rt().block_on(async {
            let st = state_with_store();
            let _ = handle_v1_tasks(&st, task_req()).await;
            let resp = handle_v1_audit_verify(&st).await;
            assert_eq!(resp.status, HttpStatus::Ok);
            assert!(resp.body.unwrap().ok);
        });
    }

    #[test]
    fn audit_endpoints_fail_closed_without_store() {
        rt().block_on(async {
            let st = AppState::fail_closed();
            let q = handle_v1_audit(&st, AuditQueryRequest::default()).await;
            assert_eq!(q.status, HttpStatus::ServiceUnavailable);
            assert!(q.fail_closed);
            let v = handle_v1_audit_verify(&st).await;
            assert_eq!(v.status, HttpStatus::ServiceUnavailable);
            assert!(v.fail_closed);
        });
    }

    #[test]
    fn policies_store_backed_get_and_upsert_fail_closed_without_store() {
        rt().block_on(async {
            let st = AppState::fail_closed();
            let got = handle_v1_policies(&st, None).await;
            assert_eq!(got.status, HttpStatus::ServiceUnavailable);
            assert!(got.fail_closed);
            let up = handle_v1_policies(
                &st,
                Some(PolicyUpsertRequest {
                    id: "p".into(),
                    body: "{}".into(),
                    ..Default::default()
                }),
            )
            .await;
            assert_eq!(up.status, HttpStatus::ServiceUnavailable);
            assert!(up.fail_closed);
        });
    }

    #[test]
    fn policies_get_returns_not_found_when_no_active_policy() {
        rt().block_on(async {
            let st = state_with_store();
            let got = handle_v1_policies(&st, None).await;
            assert_eq!(got.status, HttpStatus::NotFound);
            assert!(got.fail_closed);
        });
    }

    #[test]
    fn policies_upsert_requires_id() {
        rt().block_on(async {
            let st = state_with_store();
            let up = handle_v1_policies(
                &st,
                Some(PolicyUpsertRequest {
                    id: " ".into(),
                    body: "{}".into(),
                    ..Default::default()
                }),
            )
            .await;
            assert_eq!(up.status, HttpStatus::BadRequest);
            assert!(up.fail_closed);
        });
    }

    #[test]
    fn task_audit_policy_flows_survive_restart_persisted_store_state() {
        rt().block_on(async {
            let store = Arc::new(InMemoryStore::default()) as Arc<dyn store::Store>;

            // "Pre-restart" state: create task, upsert active policy.
            let mut st1 = AppState::fail_closed().with_store(store.clone());
            st1.config = st1.config.clone().with_rules(vec![Rule::exact(
                "agent",
                "tool.invoke",
                "tool",
                PolicyDecision::Permit,
            )]);

            let created = handle_v1_tasks(&st1, task_req()).await;
            assert_eq!(created.status, HttpStatus::Ok);

            let policy_up = handle_v1_policies(
                &st1,
                Some(PolicyUpsertRequest {
                    id: "p-restart".into(),
                    body: r#"{"allow":"persisted"}"#.into(),
                    version: Some(1),
                    active: Some(true),
                    rule: None,
                }),
            )
            .await;
            assert_eq!(policy_up.status, HttpStatus::Ok);

            // "Post-restart" fresh state against same durable store.
            let mut st2 = AppState::fail_closed().with_store(store.clone());
            st2.config = st2.config.clone().with_rules(vec![Rule::exact(
                "agent",
                "tool.invoke",
                "tool",
                PolicyDecision::Permit,
            )]);

            let got = handle_v1_task_get(&st2, "t1").await;
            assert_eq!(got.status, HttpStatus::Ok);
            let list = handle_v1_tasks_list(&st2, TaskListQueryRequest::default()).await;
            assert_eq!(list.status, HttpStatus::Ok);
            assert_eq!(list.body.unwrap().tasks.len(), 1);

            let dup = handle_v1_tasks(&st2, task_req()).await;
            assert_eq!(dup.status, HttpStatus::Conflict);
            assert!(dup.fail_closed);

            let audit = handle_v1_audit(
                &st2,
                AuditQueryRequest {
                    task_id: Some("t1".into()),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(audit.status, HttpStatus::Ok);
            let audit_body = audit.body.unwrap();
            assert!(!audit_body.events.is_empty());
            assert!(audit_body.chain_verified);
            let verify = handle_v1_audit_verify(&st2).await;
            assert_eq!(verify.status, HttpStatus::Ok);
            assert!(verify.body.unwrap().ok);

            let policy = handle_v1_policies(&st2, None).await;
            assert_eq!(policy.status, HttpStatus::Ok);
            assert_eq!(policy.body.unwrap().id, "p-restart");
        });
    }

    #[test]
    fn approval_flows_survive_restart_persisted_store_state() {
        rt().block_on(async {
            let store = Arc::new(InMemoryStore::default()) as Arc<dyn store::Store>;

            // Pre-restart: create pending approvals in durable store.
            let st1 = AppState::fail_closed().with_store(store.clone());
            let created = handle_v1_approvals(
                &st1,
                ApprovalDecisionRequest {
                    id: "a-restart".into(),
                    action: Some("create".into()),
                    principal: Some("u".into()),
                    tool: Some("act".into()),
                    resource: Some("task-r".into()),
                    now: Some(1),
                    args_hash: Some("h".into()),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(created.status, HttpStatus::Ok);

            let _ = handle_v1_approvals(
                &st1,
                ApprovalDecisionRequest {
                    id: "a-restart-timeout".into(),
                    action: Some("create".into()),
                    principal: Some("u".into()),
                    tool: Some("act".into()),
                    resource: Some("task-t".into()),
                    now: Some(1),
                    args_hash: Some("h".into()),
                    ..Default::default()
                },
            )
            .await;

            // Post-restart: fresh broker/runtime state, same durable store.
            let st2 = AppState::fail_closed().with_store(store.clone());

            let listed = handle_v1_approvals_list(&st2, ApprovalListQueryRequest::default()).await;
            assert_eq!(listed.status, HttpStatus::Ok);
            assert_eq!(listed.body.unwrap().approvals.len(), 2);

            let got = handle_v1_approval_get(&st2, "a-restart").await;
            assert_eq!(got.status, HttpStatus::Ok);
            assert_eq!(got.body.unwrap().status, store::ApprovalStatus::Pending);

            // Resolve after restart must persist durably and be idempotent.
            let resolved = handle_v1_approval_resolve(
                &st2,
                "a-restart",
                ApprovalPathResolveRequest {
                    action: Some("approve".into()),
                    authenticated_identity: Some("admin".into()),
                    now: Some(2),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(resolved.status, HttpStatus::Ok);
            assert_eq!(resolved.body.unwrap().status, "approved");

            let resolved_again = handle_v1_approval_resolve(
                &st2,
                "a-restart",
                ApprovalPathResolveRequest {
                    action: Some("approve".into()),
                    authenticated_identity: Some("admin".into()),
                    now: Some(3),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(resolved_again.status, HttpStatus::Conflict);

            let timed = handle_v1_approval_resolve(
                &st2,
                "a-restart-timeout",
                ApprovalPathResolveRequest {
                    action: Some("timeout".into()),
                    authenticated_identity: Some("admin".into()),
                    now: Some(3),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(timed.status, HttpStatus::Ok);
            assert_eq!(timed.body.unwrap().status, "expired");

            // "Restart again": durable terminal states remain visible/correct.
            let st3 = AppState::fail_closed().with_store(store);
            let got_a = handle_v1_approval_get(&st3, "a-restart").await;
            assert_eq!(got_a.body.unwrap().status, store::ApprovalStatus::Approved);
            let got_t = handle_v1_approval_get(&st3, "a-restart-timeout").await;
            assert_eq!(got_t.body.unwrap().status, store::ApprovalStatus::Expired);
            let filtered = handle_v1_approvals_list(
                &st3,
                ApprovalListQueryRequest {
                    status: Some("approved".into()),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(filtered.status, HttpStatus::Ok);
            assert_eq!(filtered.body.unwrap().approvals.len(), 1);
        });
    }

    #[test]
    fn task_create_syncs_durable_revocations_fail_closed_before_lifecycle() {
        rt().block_on(async {
            let store = Arc::new(InMemoryStore::default()) as Arc<dyn store::Store>;
            store
                .record_revocation(store::RevocationRecord {
                    id: "rev-1".into(),
                    target_kind: "token".into(),
                    target_id: "r1".into(),
                    reason: Some("compromised".into()),
                    revoked_at: "1".into(),
                    revoked_by: Some("admin".into()),
                })
                .await
                .unwrap();

            let mut st = AppState::fail_closed().with_store(store);
            st.config = st.config.clone().with_rules(vec![Rule::exact(
                "agent",
                "tool.invoke",
                "tool",
                PolicyDecision::Permit,
            )]);
            st.config.runtime_hooks.sync_revocations_from_store = true;

            // No manual sync: API path must prepare runtime hooks and deny with restored revocation.
            let resp = handle_v1_tasks(&st, task_req()).await;
            assert_eq!(resp.status, HttpStatus::Forbidden);
            assert!(resp.fail_closed);
            let body = resp.body.unwrap();
            assert_eq!(body.state, "denied");
            assert!(body
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("InvalidToken"));
            assert!(st
                .effective_revoked_token_ids()
                .await
                .unwrap()
                .iter()
                .any(|id| id == "r1"));
        });
    }

    #[test]
    fn task_create_fails_closed_when_required_revocation_sync_store_missing() {
        rt().block_on(async {
            let mut st = AppState::fail_closed();
            st.config = st.config.clone().with_rules(vec![Rule::exact(
                "agent",
                "tool.invoke",
                "tool",
                PolicyDecision::Permit,
            )]);
            st.config.runtime_hooks.sync_revocations_from_store = true;

            let resp = handle_v1_tasks(&st, task_req()).await;
            assert_eq!(resp.status, HttpStatus::ServiceUnavailable);
            assert!(resp.fail_closed);
            let err = resp.error.unwrap_or_default();
            assert!(
                err.contains("store unavailable")
                    || err.contains("runtime hook preparation failed"),
                "unexpected error: {err}"
            );
        });
    }

    #[derive(Debug, Default)]
    struct FailingAuditStore;

    #[async_trait::async_trait]
    impl store::Store for FailingAuditStore {
        fn backend(&self) -> store::BackendKind {
            store::BackendKind::InMemory
        }
        async fn append_audit_event(
            &self,
            _event: store::AuditEvent,
        ) -> store::StoreResult<store::AuditEvent> {
            Err(store::StoreError::Unavailable(
                "simulated audit append failure".into(),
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

    #[test]
    fn task_create_fails_closed_when_audit_append_fails() {
        rt().block_on(async {
            let mut st = AppState::fail_closed().with_store(Arc::new(FailingAuditStore));
            st.config = st.config.clone().with_rules(vec![Rule::exact(
                "agent",
                "tool.invoke",
                "tool",
                PolicyDecision::Permit,
            )]);

            let resp = handle_v1_tasks(&st, task_req()).await;
            assert_eq!(resp.status, HttpStatus::ServiceUnavailable);
            assert!(resp.fail_closed);
            assert!(resp
                .error
                .unwrap_or_default()
                .contains("audit append failed (fail-closed)"));
            assert!(
                st.metrics
                    .audit_append_failures
                    .load(std::sync::atomic::Ordering::Relaxed)
                    >= 1
            );
        });
    }

    #[test]
    fn attenuate_route_narrows_encoded_parent_and_audits() {
        rt().block_on(async {
            let mut st = state_with_store();
            let signer = BiscuitTokenEngine::new(biscuit_auth::PrivateKey::new());
            st.config.biscuit_root_public_key = Some(signer.root_public_key().to_bytes_hex());
            let _ = handle_v1_tasks(&st, task_req()).await;

            let parent = signer
                .issue(&TaskToken::new(
                    RevocationId::new("r1"),
                    vec![Scope::new("tool.invoke"), Scope::new("tool.read")],
                    Budget::limited(5),
                    Some(Expiry(1_000_000_000)),
                ))
                .expect("issue parent");

            let resp = handle_v1_task_attenuate(
                &st,
                "t1",
                TaskAttenuateRequest {
                    parent_token: parent,
                    scopes: vec!["tool.invoke".into()],
                    max_calls: Some(2),
                    expires_at: Some(900_000_000),
                    child_revocation_id: Some("child-1".into()),
                    now: Some(1),
                },
            )
            .await;
            assert_eq!(resp.status, HttpStatus::Ok, "{:?}", resp.error);
            let body = resp.body.unwrap();
            assert_eq!(body.revocation_id, "child-1");

            let child = signer
                .verify(
                    &body.child_token,
                    &scopegate_core::token::VerificationContext::new(1, &[]),
                )
                .expect("verify child");
            assert_eq!(child.revocation_id.as_str(), "child-1");
            assert_eq!(child.scopes, vec![Scope::new("tool.invoke")]);
            assert_eq!(child.budget, Budget::limited(2));

            let events = st
                .store
                .as_ref()
                .unwrap()
                .query_audit(store::AuditQuery {
                    limit: Some(20),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(events
                .iter()
                .any(|e| e.tool.as_deref() == Some("task.attenuate") && e.decision == "allow"));
        });
    }

    #[test]
    fn attenuate_fails_closed_without_root_public_key() {
        rt().block_on(async {
            let st = state_with_store();
            let _ = handle_v1_tasks(&st, task_req()).await;
            let resp = handle_v1_task_attenuate(
                &st,
                "t1",
                TaskAttenuateRequest {
                    parent_token: "encoded".into(),
                    scopes: vec!["tool.invoke".into()],
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(resp.status, HttpStatus::ServiceUnavailable);
            assert!(resp.fail_closed);
            assert!(resp
                .error
                .unwrap_or_default()
                .contains("biscuit_root_public_key"));
        });
    }

    #[test]
    fn attenuate_rejects_scope_widening_fail_closed() {
        rt().block_on(async {
            let mut st = state_with_store();
            let signer = BiscuitTokenEngine::new(biscuit_auth::PrivateKey::new());
            st.config.biscuit_root_public_key = Some(signer.root_public_key().to_bytes_hex());
            let _ = handle_v1_tasks(&st, task_req()).await;
            let parent = signer
                .issue(&TaskToken::new(
                    RevocationId::new("r1"),
                    vec![Scope::new("tool.invoke")],
                    Budget::limited(5),
                    Some(Expiry(1_000_000_000)),
                ))
                .expect("issue parent");
            let resp = handle_v1_task_attenuate(
                &st,
                "t1",
                TaskAttenuateRequest {
                    parent_token: parent,
                    scopes: vec!["tool.admin".into()],
                    max_calls: Some(1),
                    expires_at: Some(900_000_000),
                    child_revocation_id: Some("child-bad".into()),
                    now: Some(1),
                },
            )
            .await;
            assert_eq!(resp.status, HttpStatus::BadRequest);
            assert!(resp.fail_closed);
            assert!(resp.error.unwrap_or_default().contains("scope not subset"));
        });
    }

    struct BarrierTaskStore {
        inner: Arc<InMemoryStore>,
        barrier: Arc<tokio::sync::Barrier>,
        revoke_before_insert: Option<store::TaskRecord>,
    }

    #[async_trait::async_trait]
    impl store::Store for BarrierTaskStore {
        fn backend(&self) -> store::BackendKind {
            self.inner.backend()
        }
        async fn append_audit_event(
            &self,
            event: store::AuditEvent,
        ) -> store::StoreResult<store::AuditEvent> {
            self.inner.append_audit_event(event).await
        }
        async fn query_audit(
            &self,
            query: store::AuditQuery,
        ) -> store::StoreResult<Vec<store::AuditEvent>> {
            self.inner.query_audit(query).await
        }
        async fn verify_audit_chain(&self) -> store::StoreResult<store::AuditVerificationReport> {
            self.inner.verify_audit_chain().await
        }
        async fn create_approval(
            &self,
            approval: store::ApprovalRecord,
        ) -> store::StoreResult<store::ApprovalRecord> {
            self.inner.create_approval(approval).await
        }
        async fn get_approval(
            &self,
            id: &str,
        ) -> store::StoreResult<Option<store::ApprovalRecord>> {
            self.inner.get_approval(id).await
        }
        async fn list_approvals(
            &self,
            query: store::ApprovalQuery,
        ) -> store::StoreResult<Vec<store::ApprovalRecord>> {
            self.inner.list_approvals(query).await
        }
        async fn resolve_approval(
            &self,
            id: &str,
            status: store::ApprovalStatus,
            resolver: Option<String>,
            resolved_at: String,
        ) -> store::StoreResult<store::ApprovalRecord> {
            self.inner
                .resolve_approval(id, status, resolver, resolved_at)
                .await
        }
        async fn upsert_task(
            &self,
            task: store::TaskRecord,
        ) -> store::StoreResult<store::TaskRecord> {
            self.inner.upsert_task(task).await
        }
        async fn create_task_if_absent(
            &self,
            task: store::TaskRecord,
        ) -> store::StoreResult<store::TaskRecord> {
            if let Some(revoked) = &self.revoke_before_insert {
                let _ = self.inner.create_task_if_absent(revoked.clone()).await;
            }
            self.inner.create_task_if_absent(task).await
        }
        async fn get_task(&self, id: &str) -> store::StoreResult<Option<store::TaskRecord>> {
            let res = self.inner.get_task(id).await;
            self.barrier.wait().await;
            res
        }
        async fn list_tasks(
            &self,
            query: store::TaskQuery,
        ) -> store::StoreResult<Vec<store::TaskRecord>> {
            self.inner.list_tasks(query).await
        }
        async fn upsert_policy(
            &self,
            policy: store::PolicyRecord,
        ) -> store::StoreResult<store::PolicyRecord> {
            self.inner.upsert_policy(policy).await
        }
        async fn get_active_policy(&self) -> store::StoreResult<Option<store::PolicyRecord>> {
            self.inner.get_active_policy().await
        }
        async fn record_revocation(
            &self,
            record: store::RevocationRecord,
        ) -> store::StoreResult<store::RevocationRecord> {
            self.inner.record_revocation(record).await
        }
        async fn list_revocations(
            &self,
            query: store::RevocationQuery,
        ) -> store::StoreResult<Vec<store::RevocationRecord>> {
            self.inner.list_revocations(query).await
        }
        async fn record_taint_snapshot(
            &self,
            snapshot: store::TaintSnapshotRecord,
        ) -> store::StoreResult<store::TaintSnapshotRecord> {
            self.inner.record_taint_snapshot(snapshot).await
        }
        async fn list_taint_snapshots(
            &self,
            query: store::TaintSnapshotQuery,
        ) -> store::StoreResult<Vec<store::TaintSnapshotRecord>> {
            self.inner.list_taint_snapshots(query).await
        }
        async fn get_tool_pin(
            &self,
            upstream_id: &str,
            tool_name: &str,
        ) -> store::StoreResult<Option<store::ToolPinRecord>> {
            self.inner.get_tool_pin(upstream_id, tool_name).await
        }
        async fn upsert_tool_pin(
            &self,
            record: store::ToolPinRecord,
        ) -> store::StoreResult<store::ToolPinRecord> {
            self.inner.upsert_tool_pin(record).await
        }
        async fn save_rate_limit_snapshot_cas(
            &self,
            snapshot: &store::RateLimitSnapshotRecord,
            expected_version: u32,
        ) -> store::StoreResult<store::RateLimitSnapshotRecord> {
            self.inner
                .save_rate_limit_snapshot_cas(snapshot, expected_version)
                .await
        }
        async fn load_rate_limit_snapshot(
            &self,
        ) -> store::StoreResult<Option<store::RateLimitSnapshotRecord>> {
            self.inner.load_rate_limit_snapshot().await
        }
        async fn health_check(&self) -> store::StoreResult<()> {
            self.inner.health_check().await
        }
    }

    #[test]
    fn concurrent_duplicate_task_create_allows_only_one_and_preserves_revoked_state() {
        use store::Store;

        rt().block_on(async {
            // 1. Two concurrent creates forced past get_task simultaneously: exactly one Ok, one Conflict.
            let inner = Arc::new(InMemoryStore::default());
            let barrier_store = Arc::new(BarrierTaskStore {
                inner: inner.clone(),
                barrier: Arc::new(tokio::sync::Barrier::new(2)),
                revoke_before_insert: None,
            });
            let mut st = AppState::fail_closed().with_store(barrier_store);
            st.config = st.config.clone().with_rules(vec![Rule::exact(
                "agent",
                "tool.invoke",
                "tool",
                PolicyDecision::Permit,
            )]);
            let mut req1 = task_req();
            req1.token.as_mut().unwrap().max_calls = Some(5);
            let mut req2 = task_req();
            req2.token.as_mut().unwrap().max_calls = Some(5);
            let (r1, r2) = tokio::join!(handle_v1_tasks(&st, req1), handle_v1_tasks(&st, req2));
            let statuses = [r1.status, r2.status];
            assert_eq!(
                statuses.iter().filter(|&&s| s == HttpStatus::Ok).count(),
                1,
                "expected exactly one Ok, got {statuses:?}"
            );
            assert_eq!(
                statuses
                    .iter()
                    .filter(|&&s| s == HttpStatus::Conflict)
                    .count(),
                1,
                "expected exactly one Conflict, got {statuses:?}"
            );

            // 2. Interleaved revoke between get_task and insert must not be resurrected.
            let inner2 = Arc::new(InMemoryStore::default());
            let revoked_row = store::TaskRecord {
                id: "t1".into(),
                token_id: "r1".into(),
                scopes: r#"["tool.invoke"]"#.into(),
                budget: 1,
                expires_at: "1000000000".into(),
                revoked: true,
                revocation_reason: Some("revoked-mid-flight".into()),
                ..Default::default()
            };
            let racing_store = Arc::new(BarrierTaskStore {
                inner: inner2.clone(),
                barrier: Arc::new(tokio::sync::Barrier::new(1)),
                revoke_before_insert: Some(revoked_row),
            });
            let mut st2 = AppState::fail_closed().with_store(racing_store);
            st2.config = st2.config.clone().with_rules(vec![Rule::exact(
                "agent",
                "tool.invoke",
                "tool",
                PolicyDecision::Permit,
            )]);
            let resp = handle_v1_tasks(&st2, task_req()).await;
            assert_eq!(resp.status, HttpStatus::Conflict);
            let stored = inner2.get_task("t1").await.unwrap().unwrap();
            assert!(
                stored.revoked,
                "concurrent create must not resurrect a revoked task"
            );
            assert_eq!(
                stored.revocation_reason.as_deref(),
                Some("revoked-mid-flight")
            );
            assert_eq!(stored.scopes, r#"["tool.invoke"]"#);
        });
    }
}
