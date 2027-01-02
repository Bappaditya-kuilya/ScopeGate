//! MCP endpoint dispatch: front parse/shape + pool dispatch + store-backed audit/policy/approvals.

use crate::config::audit_hasher;
use crate::lifecycle::to_store_audit_event;
use mcp_pool::TransportSpec;
use scopegate_core::audit::{digest, digest_with, AuditEntry};
use scopegate_core::policy::{
    Action, ApprovalAnnotation, BudgetHint, CallCountHint, Context, PolicyDecision,
    PolicyEvaluation, PolicyObligation, PolicyRequest, Principal, RateLimitHint, Resource,
    TaintHint,
};
// rate tracker hooks accessed via AppState; core types used through policy/token imports above.
use scopegate_core::taint::{OperationTarget, SessionTaint, TaintDecision, TaintLabel};
use scopegate_core::token::biscuit_adapter::BiscuitTokenEngine;
use scopegate_core::token::{TaskToken, VerificationContext};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use store::{
    ApprovalRecord, ApprovalStatus as StoreApprovalStatus, TaintSnapshotQuery, TaintSnapshotRecord,
    TaskRecord, ToolPinRecord,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::time::{timeout, Duration};

use crate::state::{AppState, StreamEvent};
use broker::SecretRef;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpEndpoint;
impl McpEndpoint {
    pub const PATH: &'static str = "/mcp";
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpRequest {
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub payload_json: String,
    /// Optional upstream selector for pool dispatch.
    #[serde(default)]
    pub upstream: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpHttpContext {
    /// Optional Authorization header value from HTTP transport.
    #[serde(default)]
    pub authorization: Option<String>,
    /// Optional X-Request-Id header value for end-to-end request tracing.
    #[serde(default)]
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpResponse {
    pub ok: bool,
    pub payload_json: String,
    pub fail_closed: bool,
}

fn emit(state: &AppState, kind: &str, message: &str, task_id: Option<String>) {
    state.emit_event(StreamEvent {
        kind: kind.into(),
        message: message.into(),
        task_id,
    });
}

/// Resolve a secret reference via the configured credential broker and return the
/// raw resolved value. The caller is responsible for injecting the raw value into
/// the upstream transport (env/header) at the transport edge and for scrubbing it
/// from any agent-visible output. Fail-closed: any broker error or an unavailable
/// broker produces an Err, so a secret reference never dispatches without a credential.
fn resolve_secret_via_broker(state: &AppState, secret: &str, tool: &str) -> Result<String, String> {
    let broker_guard = state
        .credential_broker
        .lock()
        .map_err(|e| format!("broker lock failed: {e}"))?;
    let Some(broker) = broker_guard.as_ref() else {
        return Err("credential broker unavailable".into());
    };
    let secret_ref = SecretRef(secret.to_string());
    let mut raw_value = String::new();
    broker
        .inject(tool, &secret_ref, &mut raw_value)
        .map_err(|e| format!("secret injection failed: {e}"))?;
    if raw_value.is_empty() {
        return Err("resolved secret is empty".into());
    }
    Ok(raw_value)
}

/// Top-level `params` keys consumed by gateway auth/policy/approval/taint/audit/broker
/// logic. They are local request context and must never be forwarded upstream.
const GATEWAY_INTERNAL_PARAMS: &[&str] = &[
    "token",
    "hints",
    "approval_id",
    "args_hash",
    "taint_labels",
    "task_id",
    "principal",
    "operation",
    "now",
    "secret",
];

/// Build the JSON-RPC payload forwarded to an upstream MCP server by stripping
/// gateway-internal context while preserving the envelope and tool arguments.
fn upstream_payload(parsed: &Value) -> Value {
    let mut payload = parsed.clone();
    if let Some(envelope) = payload.as_object_mut() {
        // `secret` is not a JSON-RPC envelope field; drop any stale reference.
        envelope.remove("secret");
    }
    if let Some(params) = payload.get_mut("params").and_then(Value::as_object_mut) {
        for key in GATEWAY_INTERNAL_PARAMS {
            params.remove(*key);
        }
    }
    payload
}

/// Resolve `params.secret` via the credential broker and inject the raw value
/// into `params.arguments.secret`, where MCP tools read arguments. Returns the
/// sanitized upstream payload and the resolved value for agent-visible scrubbing.
/// Fail-closed on broker errors or a non-object `arguments` field.
fn inject_secret_into_upstream_payload(
    state: &AppState,
    parsed: &Value,
    tool: &str,
) -> Result<(Value, Vec<String>), String> {
    let secret_ref = parsed
        .get("params")
        .and_then(|p| p.get("secret"))
        .and_then(Value::as_str);
    let Some(secret_ref) = secret_ref else {
        return Ok((upstream_payload(parsed), Vec::new()));
    };
    let raw_value = resolve_secret_via_broker(state, secret_ref, tool)?;
    let mut payload = upstream_payload(parsed);
    if let Some(params) = payload.get_mut("params").and_then(Value::as_object_mut) {
        match params.get_mut("arguments") {
            Some(Value::Object(args)) => {
                args.insert("secret".into(), Value::String(raw_value.clone()));
            }
            Some(_) => {
                return Err(
                    "invalid params: arguments must be an object for secret injection".into(),
                );
            }
            None => {
                params.insert("arguments".into(), json!({ "secret": raw_value.clone() }));
            }
        }
    }
    Ok((payload, vec![raw_value]))
}

/// Redact every occurrence of `value` from `text` with `[REDACTED]`, used to
/// scrub resolved secrets from agent-visible output (G6). Fail-closed: if the
/// value cannot be fully removed (e.g. it would break JSON structure), the
/// caller should fail closed.
fn scrub_secret_value(text: &str, value: &str) -> String {
    if value.is_empty() {
        return text.to_string();
    }
    text.replace(value, "[REDACTED]")
}

/// Redact resolved credentials from error text before it reaches audit
/// persistence, keeping the remaining diagnostic information intact.
fn scrub_resolved_secrets(text: &str, secrets: &[String]) -> String {
    secrets
        .iter()
        .fold(text.to_string(), |out, s| scrub_secret_value(&out, s))
}

/// Scrub a resolved secret value from a JSON `Value` in place, so upstream
/// secrets never reach the agent (G6). Redacts any string equal to or
/// containing the secret, and any object value under a secret-named key
/// (`secret`, `password`, `api_key`, `token`).
fn scrub_secret_value_json(value: &mut Value, secret: &str) {
    if secret.is_empty() {
        return;
    }
    match value {
        Value::String(s) => {
            if s.contains(secret) {
                *s = scrub_secret_value(s, secret);
            }
        }
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if matches!(k.as_str(), "secret" | "password" | "api_key" | "token") {
                    *v = Value::String("[REDACTED]".to_string());
                } else {
                    scrub_secret_value_json(v, secret);
                }
            }
        }
        Value::Array(arr) => {
            for v in arr.iter_mut() {
                scrub_secret_value_json(v, secret);
            }
        }
        _ => {}
    }
}

fn scrub_secret_value_at(text: &str, start: usize) -> usize {
    let bytes = text.as_bytes();
    let mut end = start;
    while end < bytes.len() {
        let b = bytes[end];
        if b.is_ascii_whitespace()
            || matches!(b, b'"' | b'\'' | b',' | b'}' | b']' | b')' | b';' | b'&')
        {
            break;
        }
        end += 1;
    }
    end
}

fn redact_secret_markers(text: &str) -> (String, bool) {
    let mut out = text.to_string();
    let mut changed = false;

    // Redact key=value secret assignments.
    for marker in ["api_key=", "password=", "secret=", "token="] {
        let mut search_from = 0;
        while let Some(rel) = out[search_from..].to_lowercase().find(marker) {
            let idx = search_from + rel;
            let val_start = idx + marker.len();
            let val_end = scrub_secret_value_at(&out, val_start);
            if val_end > val_start {
                out.replace_range(idx..val_end, "[REDACTED]");
                changed = true;
                search_from = idx + "[REDACTED]".len();
            } else {
                search_from = val_start;
            }
        }
    }

    // Redact common secret prefixes/tokens.
    for marker in ["sk-", "AKIA", "-----BEGIN"] {
        let mut search_from = 0;
        while let Some(rel) = out[search_from..].find(marker) {
            let idx = search_from + rel;
            if marker == "-----BEGIN" {
                if let Some(end_rel) = out[idx..].find("-----END") {
                    let after_end = idx + end_rel;
                    if let Some(line_end_rel) = out[after_end..].find("-----") {
                        let end = after_end + line_end_rel + 5;
                        out.replace_range(idx..end, "[REDACTED]");
                        changed = true;
                        search_from = idx + "[REDACTED]".len();
                        continue;
                    }
                }
                out.replace_range(idx..out.len(), "[REDACTED]");
                changed = true;
                break;
            } else {
                let end = scrub_secret_value_at(&out, idx);
                if end > idx + marker.len() {
                    out.replace_range(idx..end, "[REDACTED]");
                    changed = true;
                    search_from = idx + "[REDACTED]".len();
                } else {
                    search_from = idx + marker.len();
                }
            }
        }
    }
    (out, changed)
}

fn scrub_agent_visible_payload(payload: &str) -> Result<String, String> {
    let (redacted, changed) = redact_secret_markers(payload);
    // Fail closed if redaction produced empty/invalid JSON boundary for structured payloads we own?
    // We only redact string content; keep payload. Marker scan is best-effort but enforced.
    let markers = ["sk-", "AKIA", "-----BEGIN", "password=", "api_key="];
    let lower = redacted.to_lowercase();
    if markers.iter().any(|m| lower.contains(&m.to_lowercase())) {
        // Secret-handling path could not be safely applied.
        return Err("secret_redaction_incomplete".into());
    }
    if changed {
        // Ensure redacted payload remains valid JSON when original was JSON object/array; if not, fail closed.
        let trimmed = redacted.trim_start();
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            serde_json::from_str::<Value>(&redacted)
                .map_err(|_| "secret_redaction_invalid_payload".to_string())?;
        }
    }
    Ok(redacted)
}

fn finalize_mcp_response(mut resp: McpResponse) -> McpResponse {
    match scrub_agent_visible_payload(&resp.payload_json) {
        Ok(scrubbed) => {
            resp.payload_json = scrubbed;
            resp
        }
        Err(reason) => McpResponse {
            ok: false,
            payload_json: json!({
                "jsonrpc":"2.0",
                "id": Value::Null,
                "error":{"code": -32003, "message":"Secret redaction failed (fail-closed)"},
                "fail_closed": true,
                "reason": reason
            })
            .to_string(),
            fail_closed: true,
        },
    }
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> McpResponse {
    finalize_mcp_response(McpResponse {
        ok: false,
        payload_json: json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message},"fail_closed":true})
            .to_string(),
        fail_closed: true,
    })
}

fn parse_raw(req: &McpRequest) -> Result<Value, McpResponse> {
    let raw = if !req.payload_json.trim().is_empty() {
        req.payload_json.as_str()
    } else if !req.method.trim().is_empty() {
        req.method.as_str()
    } else {
        ""
    };
    if raw.trim().is_empty() {
        return Err(jsonrpc_error(
            Value::Null,
            -32600,
            "invalid request (fail-closed)",
        ));
    }
    serde_json::from_str::<Value>(raw).map_err(|_| {
        // tolerate simple envelope: treat non-json method as tools/call name hint -> fail closed parse
        jsonrpc_error(Value::Null, -32700, "parse error (fail-closed)")
    })
}

async fn append_mcp_audit(
    state: &AppState,
    task_id: Option<String>,
    tool: &str,
    decision: &str,
    reason: Option<String>,
    args_digest: Option<String>,
    result_digest: Option<String>,
) -> Result<(), String> {
    let Some(store) = state.store.clone() else {
        return Err("store_unavailable".into());
    };
    let hasher = audit_hasher(&state.config);
    let args_digest = args_digest.unwrap_or_else(|| digest_with(hasher.as_ref(), ""));
    let result_digest = result_digest.unwrap_or_else(|| digest_with(hasher.as_ref(), ""));
    let entry = AuditEntry {
        seq: 0,
        ts: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        task_id: task_id.unwrap_or_default(),
        tool: tool.to_string(),
        decision: decision.to_string(),
        reason: reason.unwrap_or_default(),
        args_digest,
        result_digest,
        prev_hash: "".to_string(),
        hash: "".to_string(),
        signature: None,
        metadata: Vec::new(),
    };
    // Seal (chain + key-sign) against the durable store head before persisting.
    let mut entries = vec![entry];
    state.seal_audit_entries(&mut entries).await?;
    let ev = to_store_audit_event(&entries[0], true);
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
            Err(format!("audit_append_failed:{e}"))
        }
    }
}

/// Typed store-backed policy body. Unknown fields are rejected so free-form
/// text containing "permit"/"allow_all" can never grant access (F-02).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StorePolicyBody {
    #[serde(default)]
    allow_all: bool,
    #[serde(default)]
    principal: Option<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    decision: Option<String>,
    #[serde(default)]
    rules: Vec<StorePolicyRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StorePolicyRule {
    #[serde(default)]
    principal: Option<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    resource: Option<String>,
    decision: String,
}

fn store_pattern_matches(pattern: Option<&str>, value: &str) -> bool {
    match pattern {
        None | Some("*") => true,
        Some(p) => p == value,
    }
}

impl StorePolicyRule {
    fn matches(&self, principal: &str, action: &str, resource: &str) -> bool {
        store_pattern_matches(self.principal.as_deref(), principal)
            && store_pattern_matches(self.action.as_deref(), action)
            && store_pattern_matches(self.resource.as_deref(), resource)
    }
}

/// Evaluate a store-backed policy body with deny precedence.
/// Fail-closed: malformed JSON, unknown fields, or any matching non-permit
/// rule yields `false`.
fn store_policy_allows(body: &str, principal: &str, action: &str, resource: &str) -> bool {
    let Ok(parsed) = serde_json::from_str::<StorePolicyBody>(body) else {
        return false;
    };
    let mut allowed = false;
    if parsed.allow_all {
        if parsed.decision.as_deref() == Some("permit") {
            allowed = true;
        } else {
            return false;
        }
    }
    let mut rules = parsed.rules;
    if let Some(decision) = parsed.decision {
        // Top-level single-rule form (used by POST /v1/policies `rule` field).
        let has_rule_fields =
            parsed.principal.is_some() || parsed.action.is_some() || parsed.resource.is_some();
        if !parsed.allow_all || has_rule_fields {
            rules.push(StorePolicyRule {
                principal: parsed.principal,
                action: parsed.action,
                resource: parsed.resource,
                decision,
            });
        }
    }
    for rule in &rules {
        if !rule.matches(principal, action, resource) {
            continue;
        }
        match rule.decision.as_str() {
            "permit" => allowed = true,
            // Forbid, require_approval, or unknown decisions all veto the permit.
            _ => return false,
        }
    }
    allowed
}

fn store_policy_vetoes_dispatch(body: &str, principal: &str, action: &str, resource: &str) -> bool {
    let Ok(parsed) = serde_json::from_str::<StorePolicyBody>(body) else {
        return true;
    };
    if parsed.allow_all && parsed.decision.as_deref() != Some("permit") {
        return true;
    }

    let mut rules = parsed.rules;
    if let Some(decision) = parsed.decision {
        let has_rule_fields =
            parsed.principal.is_some() || parsed.action.is_some() || parsed.resource.is_some();
        if !parsed.allow_all || has_rule_fields {
            rules.push(StorePolicyRule {
                principal: parsed.principal,
                action: parsed.action,
                resource: parsed.resource,
                decision,
            });
        }
    }

    rules
        .iter()
        .any(|rule| rule.matches(principal, action, resource) && rule.decision != "permit")
}

async fn store_policy_allows_dispatch(
    state: &AppState,
    principal: &str,
    action: &str,
    resource: &str,
) -> Result<bool, String> {
    let Some(store) = &state.store else {
        return Ok(true);
    };
    let active_policy = store
        .get_active_policy()
        .await
        .map_err(|e| format!("store_policy_read_failed:{e}"))?;
    match active_policy {
        Some(policy) => Ok(!store_policy_vetoes_dispatch(
            &policy.body,
            principal,
            action,
            resource,
        )),
        None => Ok(true),
    }
}

/// Cedar is the single grant source. A store-backed active policy can veto
/// (forbid) but never grant beyond what Cedar permits.
async fn policy_allows_mcp(
    state: &AppState,
    principal: &str,
    action: &str,
    resource: &str,
) -> bool {
    let req = scopegate_core::policy::PolicyRequest::new(principal, action, resource);
    let cedar_grant = {
        // The engine lock is not held across any await point.
        let guard = state.cedar_engine();
        match guard.as_ref() {
            Some(cedar) => matches!(
                cedar.evaluate(&req).decision,
                scopegate_core::policy::PolicyDecision::Permit
            ),
            None => false,
        }
    };
    if !cedar_grant {
        return false;
    }
    // Store-backed policy: veto only; a store permit does not grant beyond Cedar.
    if let Some(store) = &state.store {
        if let Ok(Some(p)) = store.get_active_policy().await {
            if !store_policy_allows(&p.body, principal, action, resource) {
                return false;
            }
        }
    }
    true
}

/// Return only the tools the verified principal is permitted to call (F-19).
/// Fail-closed per tool: a policy evaluation error excludes that tool.
async fn filter_visible_tools(state: &AppState, principal: &str, tools: &[Value]) -> Vec<Value> {
    let mut out = Vec::with_capacity(tools.len());
    for t in tools {
        let name = t.get("name").and_then(|v| v.as_str()).unwrap_or("");
        if name.is_empty() {
            continue;
        }
        if policy_allows_mcp(state, principal, "tools/call", name).await {
            out.push(t.clone());
        }
    }
    out
}

async fn load_task_for_mcp(state: &AppState, task_id: &str) -> Result<Option<TaskRecord>, String> {
    let Some(store) = &state.store else {
        return Err("store_unavailable".into());
    };
    store
        .get_task(task_id)
        .await
        .map_err(|e| format!("task_lookup_failed:{e}"))
}

async fn validate_task_context(
    state: &AppState,
    task_id: Option<&str>,
) -> Result<(), &'static str> {
    let Some(task_id) = task_id else {
        return Ok(());
    };
    match load_task_for_mcp(state, task_id).await {
        Ok(Some(task)) if !task.revoked => Ok(()),
        Ok(Some(_)) => Err("task_revoked"),
        Ok(None) => Err("task_not_found"),
        Err(_) => Err("task_context_unavailable"),
    }
}

async fn load_approval_for_mcp(
    state: &AppState,
    approval_id: &str,
) -> Result<Option<ApprovalRecord>, String> {
    let Some(store) = &state.store else {
        return Err("store_unavailable".into());
    };
    store
        .get_approval(approval_id)
        .await
        .map_err(|e| format!("approval_lookup_failed:{e}"))
}

async fn validate_approval_context(
    state: &AppState,
    approval_id: Option<&str>,
    task_id: Option<&str>,
    method: &str,
    tool_name: &str,
    args_hash: Option<&str>,
) -> Result<(), &'static str> {
    let Some(approval_id) = approval_id else {
        return Ok(());
    };
    let approval = match load_approval_for_mcp(state, approval_id).await {
        Ok(Some(a)) => a,
        Ok(None) => return Err("approval_not_found"),
        Err(_) => return Err("approval_context_unavailable"),
    };
    state.replay_store_approval_locally(&approval);
    if !matches!(approval.status, StoreApprovalStatus::Approved) {
        return Err("approval_not_granted");
    }
    if let Some(req_task_id) = task_id {
        if !approval.task_id.is_empty() && approval.task_id != req_task_id {
            return Err("approval_task_mismatch");
        }
    }
    if !approval.tool.is_empty() && approval.tool != method && approval.tool != tool_name {
        return Err("approval_tool_mismatch");
    }
    // Approval integrity (F-04): an approval must be bound to an args hash and
    // the request must present the exact same hash. Unbound (empty-hash)
    // approvals are treated as invalid rather than wildcard.
    if approval.args_hash.is_empty() {
        return Err("approval_args_hash_mismatch");
    }
    let hash_ok = matches!(args_hash, Some(provided) if provided == approval.args_hash);
    if !hash_ok {
        return Err("approval_args_hash_mismatch");
    }
    Ok(())
}

fn fail_closed_message_for_context(reason: &str) -> &'static str {
    match reason {
        "task_revoked" => "Task revoked (fail-closed)",
        "task_not_found" => "Task not found (fail-closed)",
        "approval_not_found" => "Approval not found (fail-closed)",
        "approval_not_granted" => "Approval not granted (fail-closed)",
        "approval_task_mismatch" => "Approval task mismatch (fail-closed)",
        "approval_tool_mismatch" => "Approval tool mismatch (fail-closed)",
        "approval_args_hash_mismatch" => "Approval args hash mismatch (fail-closed)",
        "approval_context_unavailable" => "Approval context unavailable (fail-closed)",
        _ => "Task context unavailable (fail-closed)",
    }
}

fn fail_closed_code_for_context(reason: &str) -> i64 {
    match reason {
        "task_context_unavailable" | "approval_context_unavailable" => -32002,
        "approval_args_hash_mismatch" => -32003,
        _ => -32003,
    }
}

fn is_exempt_method(method: &str) -> bool {
    matches!(method, "initialize" | "tools/list" | "ping")
}

fn parse_taint_label(label: &str) -> Option<TaintLabel> {
    match label.to_ascii_lowercase().as_str() {
        "private_data" | "private" | "pii" => Some(TaintLabel::PrivateData),
        "untrusted_content" | "untrusted" => Some(TaintLabel::UntrustedContent),
        _ => None,
    }
}

fn parse_operation_target(op: Option<&str>) -> OperationTarget {
    match op.map(|s| s.to_ascii_lowercase()) {
        Some(ref s) if s == "egress" || s == "external_egress" => OperationTarget::ExternalEgress,
        Some(s) => OperationTarget::other(s),
        None => OperationTarget::other("unspecified"),
    }
}

/// Derive the policy/audit principal from verified authentication material only.
///
/// Request-supplied `params.principal` and unverified bearer headers must never
/// establish identity (F-03). Without a verified task token the caller is
/// `anonymous`, which fails closed against principal-keyed permit rules.
fn principal_from_verified_token(token: Option<&TaskToken>) -> String {
    match token {
        Some(tok) if tok.revocation_id.is_valid() => format!("token:{}", tok.revocation_id.0),
        _ => "anonymous".to_string(),
    }
}

/// Parse `params.token`: only a base64-encoded Biscuit verified against the
/// configured root public key is accepted (F-05). Unsigned JSON token objects
/// and every other shape are rejected fail-closed.
async fn parse_token_verified(
    state: &AppState,
    params: &Value,
    now: u64,
) -> Result<Option<TaskToken>, String> {
    let Some(tok) = params.get("token") else {
        return Ok(None);
    };
    let encoded = tok.as_str().ok_or_else(|| {
        "unsigned token context rejected: signed encoded biscuit required (fail-closed)".to_string()
    })?;
    let key_raw = state
        .config
        .biscuit_root_public_key
        .as_deref()
        .ok_or_else(|| "biscuit_root_public_key not configured (fail-closed)".to_string())?;
    let key = crate::config::parse_biscuit_public_key(key_raw)
        .map_err(|e| format!("biscuit_root_public_key invalid (fail-closed): {e}"))?;
    let revoked = state
        .effective_revoked_token_ids()
        .await
        .map_err(|_| "auth context unavailable (fail-closed)".to_string())?;
    let revoked_refs: Vec<&str> = revoked.iter().map(String::as_str).collect();
    let engine = BiscuitTokenEngine::verifier(key);
    let ctx = VerificationContext::new(now, &revoked_refs);
    engine
        .verify(encoded, &ctx)
        .map(Some)
        .map_err(|e| format!("encoded token verification failed (fail-closed): {e:?}"))
}

fn parse_hints(
    params: &Value,
) -> (
    Option<RateLimitHint>,
    Option<BudgetHint>,
    Option<CallCountHint>,
) {
    let Some(h) = params.get("hints").and_then(|v| v.as_object()) else {
        return (None, None, None);
    };
    let rate_limit = match (
        h.get("rate_calls_in_window").and_then(|v| v.as_u64()),
        h.get("rate_limit").and_then(|v| v.as_u64()),
    ) {
        (Some(calls), Some(limit)) => Some(RateLimitHint {
            calls_in_window: calls.min(u32::MAX as u64) as u32,
            limit: limit.min(u32::MAX as u64) as u32,
            exceeded: h
                .get("rate_exceeded")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        }),
        _ => None,
    };
    let budget = match (
        h.get("budget_used").and_then(|v| v.as_u64()),
        h.get("budget_limit").and_then(|v| v.as_u64()),
    ) {
        (Some(used), Some(limit)) => Some(BudgetHint {
            used,
            limit,
            exceeded: h
                .get("budget_exceeded")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        }),
        _ => None,
    };
    let call_count = match (
        h.get("call_count").and_then(|v| v.as_u64()),
        h.get("call_count_limit").and_then(|v| v.as_u64()),
    ) {
        (Some(count), Some(limit)) => Some(CallCountHint {
            count: count.min(u32::MAX as u64) as u32,
            limit: Some(limit.min(u32::MAX as u64) as u32),
            exceeded: h
                .get("call_count_exceeded")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        }),
        _ => None,
    };
    (rate_limit, budget, call_count)
}

fn taint_from_params(params: &Value) -> SessionTaint {
    let mut taint = SessionTaint::new();
    if let Some(arr) = params.get("taint_labels").and_then(|v| v.as_array()) {
        for l in arr.iter().filter_map(|v| v.as_str()) {
            if let Some(lbl) = parse_taint_label(l) {
                taint.add_label(lbl);
            }
        }
    }
    taint
}

fn taint_session_key(
    task_id: Option<&str>,
    token: Option<&TaskToken>,
    principal: &str,
) -> (Option<String>, String) {
    if let Some(tid) = task_id.map(str::trim).filter(|s| !s.is_empty()) {
        return (Some(tid.to_string()), format!("mcp.taint.task:{tid}"));
    }
    if let Some(tok) = token {
        let rev = tok.revocation_id.0.trim();
        if !rev.is_empty() {
            return (None, format!("mcp.taint.token:{rev}"));
        }
    }
    let p = principal.trim();
    let p = if p.is_empty() { "anonymous" } else { p };
    (None, format!("mcp.taint.principal:{p}"))
}

async fn load_persisted_taint(
    state: &AppState,
    task_id: Option<&str>,
    source: &str,
) -> Result<SessionTaint, String> {
    let Some(store) = state.store.as_ref() else {
        return Err("taint_store_unavailable".into());
    };
    let query = if let Some(tid) = task_id {
        TaintSnapshotQuery {
            task_id: Some(tid.to_string()),
            ..Default::default()
        }
    } else {
        TaintSnapshotQuery {
            source: Some(source.to_string()),
            ..Default::default()
        }
    };
    let snapshots = store
        .list_taint_snapshots(query)
        .await
        .map_err(|e| format!("taint_store_read_failed:{e}"))?;
    let mut taint = SessionTaint::new();
    for snap in snapshots {
        for label in snap.labels {
            if let Some(lbl) = parse_taint_label(&label) {
                taint.add_label(lbl);
            }
        }
    }
    Ok(taint)
}

static TAINT_SNAPSHOT_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

async fn persist_taint_snapshot(
    state: &AppState,
    taint: &SessionTaint,
    task_id: Option<&str>,
    source: &str,
) -> Result<(), String> {
    let Some(store) = state.store.as_ref() else {
        return Err("taint_store_unavailable".into());
    };
    let mut labels = taint.label_names();
    labels.sort_unstable();
    labels.dedup();
    let labels: Vec<String> = labels.into_iter().map(|s| s.to_string()).collect();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let created_at = ts.as_secs().to_string();
    // Monotonic sequence guarantees unique ids even when concurrent calls
    // observe the same clock tick (coarse clocks would otherwise collide on
    // the same digest and fail taint persistence with a store conflict).
    let seq = TAINT_SNAPSHOT_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let id = digest(&format!(
        "taint|{}|{}|{}|{}|{}",
        source,
        task_id.unwrap_or(""),
        labels.join(","),
        ts.as_nanos(),
        seq
    ));
    let snapshot = TaintSnapshotRecord {
        id,
        task_id: task_id.map(|s| s.to_string()),
        source: source.to_string(),
        digest: Some(digest(&labels.join(","))),
        labels,
        created_at,
    };
    store
        .record_taint_snapshot(snapshot)
        .await
        .map(|_| ())
        .map_err(|e| format!("taint_store_write_failed:{e}"))
}

fn tool_pin_upstream_id(state: &AppState, req_upstream: Option<&str>) -> String {
    req_upstream
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .or_else(|| {
            state
                .config
                .mcp_default_upstream
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| "default".to_string())
}

fn tool_descriptor_canonical_json(tool: &Value) -> Result<String, String> {
    let name = tool
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "tool_pin_invalid_descriptor:missing_name".to_string())?;
    let description = tool.get("description").cloned().unwrap_or(Value::Null);
    let input_schema = tool
        .get("inputSchema")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let mut obj = serde_json::Map::new();
    obj.insert("description".to_string(), description);
    obj.insert("inputSchema".to_string(), input_schema);
    obj.insert("name".to_string(), Value::String(name.to_string()));
    // serde_json::Map preserves insertion order; keys are inserted in lexicographic order above.
    serde_json::to_string(&Value::Object(obj))
        .map_err(|e| format!("tool_pin_descriptor_serialize_failed:{e}"))
}

fn tool_descriptor_hash(tool: &Value) -> Result<(String, String, String), String> {
    let name = tool
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "tool_pin_invalid_descriptor:missing_name".to_string())?
        .to_string();
    let canonical = tool_descriptor_canonical_json(tool)?;
    let hash = digest(&canonical);
    Ok((name, canonical, hash))
}

async fn verify_tool_pins_on_tools_list(
    state: &AppState,
    req_upstream: Option<&str>,
    tools_list_result: &Value,
) -> Result<(), String> {
    let Some(store) = state.store.as_ref() else {
        // No durable store: cannot pin/compare; allow current behavior.
        return Ok(());
    };
    let upstream_id = tool_pin_upstream_id(state, req_upstream);
    let tools = tools_list_result
        .get("tools")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "tool_pin_invalid_tools_list:missing_tools_array".to_string())?;

    for tool in tools {
        let (tool_name, descriptor_json, descriptor_hash) = tool_descriptor_hash(tool)?;
        let existing = store
            .get_tool_pin(&upstream_id, &tool_name)
            .await
            .map_err(|e| format!("tool_pin_store_read_failed:{e}"))?;
        match existing {
            None => {
                let first_seen_at = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs()
                    .to_string();
                let rec = ToolPinRecord {
                    upstream_id: upstream_id.clone(),
                    tool_name: tool_name.clone(),
                    descriptor_hash,
                    descriptor_json,
                    first_seen_at,
                    approved: true,
                };
                store
                    .upsert_tool_pin(rec)
                    .await
                    .map_err(|e| format!("tool_pin_store_write_failed:{e}"))?;
            }
            Some(pin) => {
                if !pin.approved {
                    return Err(format!(
                        "tool_manifest_pin_not_approved: upstream={} tool={} hash={}",
                        upstream_id, tool_name, pin.descriptor_hash
                    ));
                }
                if pin.descriptor_hash != descriptor_hash {
                    return Err(format!(
                        "tool_manifest_drift_detected: upstream={} tool={} pinned_hash={} observed_hash={} (re-approval required)",
                        upstream_id, tool_name, pin.descriptor_hash, descriptor_hash
                    ));
                }
            }
        }
    }
    Ok(())
}

async fn validate_token_auth(
    state: &AppState,
    token: &TaskToken,
    principal: &str,
    action: &str,
    resource: &str,
    now: u64,
) -> Result<(), String> {
    let revoked = state
        .effective_revoked_token_ids()
        .await
        .map_err(|_| "auth context unavailable (fail-closed)".to_string())?;
    let revoked_refs: Vec<&str> = revoked.iter().map(|s| s.as_str()).collect();
    if token.validate(now, &revoked_refs).is_err() {
        return Err("invalid_or_revoked_token".into());
    }
    if state.config.require_token_scope_for_action && !token.allows_scope_for(action, resource) {
        return Err("token_scope_insufficient".into());
    }
    if principal.trim().is_empty() {
        return Err("missing_principal".into());
    }
    Ok(())
}

async fn apply_rate_tracker(
    state: &AppState,
    token_key: &str,
    action: &str,
    now: u64,
    units: u64,
) -> Result<(), String> {
    state.configure_rate_limit_state();
    let (decision, mutated) = {
        let mut rt = state.rate_tracker.lock().unwrap_or_else(|e| e.into_inner());
        let Some(tracker) = rt.as_mut() else {
            return Ok(());
        };
        let before = tracker.mutation_count();
        let decision = tracker.consume(token_key, action, now, units);
        let mutated = tracker.mutation_count() != before;
        (decision, mutated)
    };
    if mutated {
        state
            .rate_limit_snapshot_dirty
            .store(true, std::sync::atomic::Ordering::Relaxed);
        if state.config.runtime_hooks.enable_rate_limit_state
            && state.config.runtime_hooks.persist_rate_limit_state
            && state.store.is_some()
        {
            state
                .persist_rate_limit_snapshot_to_store()
                .await
                .map_err(|e| format!("rate_limit_snapshot_persist_failed:{e}"))?;
        }
    }
    if decision.is_allowed() {
        Ok(())
    } else if decision.reasons.is_empty() {
        Err("rate_or_budget_limited".into())
    } else {
        Err(format!(
            "rate_or_budget_limited:{}",
            decision.reasons.join(",")
        ))
    }
}

fn dispatch_error_to_jsonrpc(e: &str) -> (i64, String) {
    if e == "method_not_found" {
        (-32601, "Method not found".to_string())
    } else if e == "invalid_params" {
        (-32602, "Invalid params".to_string())
    } else if e.starts_with("tool_manifest_drift_detected:")
        || e.starts_with("tool_manifest_pin_not_approved:")
    {
        (
            -32003,
            format!("Tool manifest pin violation (fail-closed): {e}"),
        )
    } else if e.starts_with("tool_pin_") {
        (
            -32002,
            format!("Tool manifest pin check failed (fail-closed): {e}"),
        )
    } else if e == "mcp_pool_unavailable"
        || e == "mcp_upstream_unselected"
        || e == "mcp_upstream_not_configured"
        || e.starts_with("mcp_upstream_not_configured:")
        || e.contains("unknown upstream")
        || e.contains("upstream unavailable")
        || e.contains("upstream_spawn_failed")
        || e.contains("upstream_stdio_unavailable")
        || e.contains("upstream_write_failed")
        || e.contains("upstream_flush_failed")
        || e.contains("upstream_read_failed")
        || e.contains("circuit open")
        || e.contains("invalid state for")
        || e.contains("timeout after")
    {
        (-32002, "MCP upstream unavailable (fail-closed)".to_string())
    } else if e.starts_with("upstream_response_parse_failed") {
        (
            -32000,
            "MCP upstream response invalid (fail-closed)".to_string(),
        )
    } else if e.starts_with("upstream_error:") {
        (
            -32000,
            "MCP upstream returned error (fail-closed)".to_string(),
        )
    } else {
        // pool_dispatch_failed and other dispatch failures share the same fail-closed response.
        (-32000, "MCP dispatch failed (fail-closed)".to_string())
    }
}

fn extract_upstream_result(payload: &str, method: &str) -> Result<Value, String> {
    extract_upstream_result_with_secrets(payload, method, &[])
}

/// Extract a result while redacting resolved credentials from upstream error
/// details, so echoed tool arguments cannot reach the shared audit path.
fn extract_upstream_result_with_secrets(
    payload: &str,
    method: &str,
    secrets: &[String],
) -> Result<Value, String> {
    let v = serde_json::from_str::<Value>(payload)
        .map_err(|e| format!("upstream_response_parse_failed:{e}"))?;
    let obj = v
        .as_object()
        .ok_or_else(|| "upstream_response_parse_failed:not_object".to_string())?;
    if let Some(err) = obj.get("error") {
        if !err.is_null() {
            let mut err = err.clone();
            for s in secrets {
                scrub_secret_value_json(&mut err, s);
            }
            return Err(format!("upstream_error:{err}"));
        }
    }
    let Some(result) = obj.get("result") else {
        return Err("upstream_response_parse_failed:missing_result".to_string());
    };
    // Minimal method-aware shape check: no JSON Schema engine, just the field
    // each supported method must return (fail-closed on anything else).
    let required = match method {
        "tools/list" => Some("tools"),
        "tools/call" => Some("content"),
        _ => None,
    };
    if let Some(field) = required {
        let shape_ok = result
            .as_object()
            .is_some_and(|o| o.get(field).is_some_and(Value::is_array));
        if !shape_ok {
            return Err(format!(
                "upstream_response_parse_failed:invalid_result_shape:{method}"
            ));
        }
    }
    Ok(result.clone())
}

fn selected_upstream_id(state: &AppState, req_upstream: Option<&str>) -> Option<String> {
    req_upstream
        .map(|s| s.to_string())
        .or_else(|| state.config.mcp_default_upstream.clone())
        .or_else(|| {
            state
                .config
                .mcp_upstreams
                .first()
                .map(|u| u.server.id.0.clone())
        })
}

fn stdio_transport_for_request<'a>(
    state: &'a AppState,
    req_upstream: Option<&str>,
) -> Option<(&'a mcp_pool::StdioTransportSpec, &'a str)> {
    let id = selected_upstream_id(state, req_upstream)?;
    state.config.mcp_upstreams.iter().find_map(|u| {
        if u.server.id.0 != id {
            return None;
        }
        match &u.server.transport_spec {
            TransportSpec::Stdio(spec) => Some((spec, u.server.id.0.as_str())),
            _ => None,
        }
    })
}

async fn dispatch_stdio_upstream(
    state: &AppState,
    payload_json: &str,
    req_upstream: Option<&str>,
) -> Result<String, String> {
    let (spec, id) = stdio_transport_for_request(state, req_upstream)
        .ok_or_else(|| "mcp_upstream_not_configured".to_string())?;
    if spec.program.trim().is_empty() {
        return Err(format!("mcp_upstream_not_configured:{id}:empty_program"));
    }

    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    if let Some(cwd) = &spec.cwd {
        cmd.current_dir(cwd);
    }
    for (k, v) in &spec.env {
        cmd.env(k, v);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("upstream_spawn_failed:{id}:{e}"))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| format!("upstream_stdio_unavailable:{id}:stdin"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| format!("upstream_stdio_unavailable:{id}:stdout"))?;

    // S1 proxy: forward the JSON-RPC request as a single line to a fresh stdio upstream process.
    stdin
        .write_all(payload_json.as_bytes())
        .await
        .map_err(|e| format!("upstream_write_failed:{id}:{e}"))?;
    stdin
        .write_all(b"\n")
        .await
        .map_err(|e| format!("upstream_write_failed:{id}:{e}"))?;
    stdin
        .flush()
        .await
        .map_err(|e| format!("upstream_flush_failed:{id}:{e}"))?;
    drop(stdin);

    let mut reader = BufReader::new(stdout).lines();
    // Conservative timeout for local stdio demo/S1 upstreams; fail closed.
    let line = timeout(Duration::from_secs(10), reader.next_line())
        .await
        .map_err(|_| format!("timeout after 10000ms:{id}"))?
        .map_err(|e| format!("upstream_read_failed:{id}:{e}"))?
        .ok_or_else(|| format!("upstream_unavailable:{id}:eof"))?;

    let _ = timeout(Duration::from_millis(500), child.wait()).await;
    Ok(line)
}

async fn _dispatch_upstream_request(
    state: &AppState,
    payload_json: String,
    req_upstream: Option<&str>,
) -> Result<String, String> {
    // S1 stdio upstreams: direct per-request JSON-RPC proxy for real upstream behavior.
    if stdio_transport_for_request(state, req_upstream).is_some() {
        return dispatch_stdio_upstream(state, &payload_json, req_upstream).await;
    }
    state
        .dispatch_mcp_via_pool("tools/call", payload_json, req_upstream)
        .await
}

async fn dispatch_upstream_method(
    state: &AppState,
    method: &str,
    payload_json: String,
    req_upstream: Option<&str>,
) -> Result<String, String> {
    if stdio_transport_for_request(state, req_upstream).is_some() {
        return dispatch_stdio_upstream(state, &payload_json, req_upstream).await;
    }
    state
        .dispatch_mcp_via_pool(method, payload_json, req_upstream)
        .await
}

/// Dispatch MCP JSON-RPC through gateway front logic + pool/upstream abstractions with store-backed controls.
pub async fn handle_mcp_request_async(state: &AppState, req: McpRequest) -> McpResponse {
    handle_mcp_request_async_with_context(state, req, McpHttpContext::default()).await
}

/// Dispatch MCP JSON-RPC with HTTP/auth context (token/auth, policy, approval, taint/rate hooks, audit).
pub async fn handle_mcp_request_async_with_context(
    state: &AppState,
    req: McpRequest,
    ctx: McpHttpContext,
) -> McpResponse {
    let parsed = match parse_raw(&req) {
        Ok(v) => v,
        Err(e) => {
            let raw = if !req.payload_json.trim().is_empty() {
                req.payload_json.as_str()
            } else {
                req.method.as_str()
            };
            emit(state, "mcp.error", "parse error (fail-closed)", None);
            if append_mcp_audit(
                state,
                None,
                "<parse_error>",
                "deny",
                Some("parse_error".into()),
                Some(digest(raw)),
                None,
            )
            .await
            .is_err()
                && state.config.fail_closed
            {
                emit(
                    state,
                    "mcp.error",
                    "Audit append failed (fail-closed)",
                    None,
                );
                return jsonrpc_error(Value::Null, -32000, "Audit append failed (fail-closed)");
            }
            return e;
        }
    };
    let id = parsed.get("id").cloned().unwrap_or(Value::Null);
    let method = parsed
        .get("method")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let task_id = parsed
        .get("params")
        .and_then(|p| p.get("task_id"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    emit(state, "mcp.request", &method, task_id.clone());

    let params = parsed.get("params").cloned().unwrap_or_else(|| json!({}));
    let tool_name_param = params
        .get("name")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let tool_name = tool_name_param.as_deref().unwrap_or(&method).to_string();
    let approval_id = params
        .get("approval_id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let args_hash = params
        .get("args_hash")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let action = method.clone();
    let resource = tool_name.clone();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let operation = parse_operation_target(params.get("operation").and_then(|v| v.as_str()));
    let mut taint = taint_from_params(&params);
    let (rate_hint, budget_hint, call_count_hint) = parse_hints(&params);

    // Apply durable/runtime hooks where configured (best-effort preflight; fail-closed on sync errors).
    if let Err(e) = state.prepare_runtime_hooks().await {
        emit(
            state,
            "mcp.error",
            "runtime hook sync failed (fail-closed)",
            task_id.clone(),
        );
        if append_mcp_audit(
            state,
            task_id.clone(),
            &method,
            "deny",
            Some(e),
            Some(digest(&parsed.to_string())),
            None,
        )
        .await
        .is_err()
            && state.config.fail_closed
        {
            return jsonrpc_error(id, -32000, "Audit append failed (fail-closed)");
        }
        return jsonrpc_error(id, -32002, "Runtime context unavailable (fail-closed)");
    }

    // Token/auth context enforcement when a token is provided in params.
    let provided_token = match parse_token_verified(state, &params, now).await {
        Ok(t) => t,
        Err(reason) => {
            emit(state, "mcp.denied", &reason, task_id.clone());
            if append_mcp_audit(
                state,
                task_id.clone(),
                &method,
                "deny",
                Some(reason.clone()),
                Some(digest(&parsed.to_string())),
                None,
            )
            .await
            .is_err()
                && state.config.fail_closed
            {
                emit(
                    state,
                    "mcp.error",
                    "Audit append failed (fail-closed)",
                    task_id.clone(),
                );
                return jsonrpc_error(id, -32000, "Audit append failed (fail-closed)");
            }
            return jsonrpc_error(id, -32003, "Invalid token/auth context (fail-closed)");
        }
    };
    // Principal is derived from the verified token only (or anonymous); client
    // supplied `params.principal` / unverified headers are never trusted (F-03).
    let principal = principal_from_verified_token(provided_token.as_ref());
    if let Some(tok) = &provided_token {
        if let Err(reason) =
            validate_token_auth(state, tok, &principal, &action, &resource, now).await
        {
            // Preview mode: record the denial but let the call continue. Enforce otherwise.
            let preview = state.config.dry_run;
            let message = if preview {
                format!("Token/auth validation would-deny (dry-run): {reason}")
            } else {
                "Token/auth validation failed (fail-closed)".to_string()
            };
            emit(
                state,
                if preview {
                    "mcp.would_deny"
                } else {
                    "mcp.denied"
                },
                &message,
                task_id.clone(),
            );
            if append_mcp_audit(
                state,
                task_id.clone(),
                &method,
                if preview { "would-deny" } else { "deny" },
                Some(reason),
                Some(digest(&parsed.to_string())),
                None,
            )
            .await
            .is_err()
                && state.config.fail_closed
            {
                emit(
                    state,
                    "mcp.error",
                    "Audit append failed (fail-closed)",
                    task_id.clone(),
                );
                return jsonrpc_error(id, -32000, "Audit append failed (fail-closed)");
            }
            if !preview {
                return jsonrpc_error(id, -32003, "Token/auth validation failed (fail-closed)");
            }
        }
    } else if ctx.authorization.is_some()
        && !is_exempt_method(&method)
        && state.config.require_token_scope_for_action
    {
        // Auth header present but no verifiable task token payload; fail closed for protected methods.
        emit(
            state,
            "mcp.denied",
            "Missing verifiable token context (fail-closed)",
            task_id.clone(),
        );
        if append_mcp_audit(
            state,
            task_id.clone(),
            &method,
            "deny",
            Some("missing_token_context".into()),
            Some(digest(&parsed.to_string())),
            None,
        )
        .await
        .is_err()
            && state.config.fail_closed
        {
            emit(
                state,
                "mcp.error",
                "Audit append failed (fail-closed)",
                task_id.clone(),
            );
            return jsonrpc_error(id, -32000, "Audit append failed (fail-closed)");
        }
        return jsonrpc_error(id, -32003, "Missing verifiable token context (fail-closed)");
    }

    let (taint_task_id, taint_source) =
        taint_session_key(task_id.as_deref(), provided_token.as_ref(), &principal);
    if state.store.is_some() {
        match load_persisted_taint(state, taint_task_id.as_deref(), &taint_source).await {
            Ok(persisted) => taint.merge(&persisted),
            Err(e) => {
                emit(
                    state,
                    "mcp.error",
                    "Taint context unavailable (fail-closed)",
                    task_id.clone(),
                );
                if append_mcp_audit(
                    state,
                    task_id.clone(),
                    &method,
                    "deny",
                    Some(e),
                    Some(digest(&parsed.to_string())),
                    None,
                )
                .await
                .is_err()
                    && state.config.fail_closed
                {
                    return jsonrpc_error(id, -32000, "Audit append failed (fail-closed)");
                }
                return jsonrpc_error(id, -32002, "Taint context unavailable (fail-closed)");
            }
        }
    }

    // Taint/rate hooks (pre-dispatch fail-closed checks).
    if let Some(h) = rate_hint.as_ref() {
        if h.is_exceeded() {
            emit(
                state,
                "mcp.denied",
                "Rate limit exceeded (fail-closed)",
                task_id.clone(),
            );
            if append_mcp_audit(
                state,
                task_id.clone(),
                &method,
                "deny",
                Some("rate_limit_exceeded".into()),
                Some(digest(&parsed.to_string())),
                None,
            )
            .await
            .is_err()
                && state.config.fail_closed
            {
                return jsonrpc_error(id, -32000, "Audit append failed (fail-closed)");
            }
            return jsonrpc_error(id, -32003, "Rate limit exceeded (fail-closed)");
        }
    }
    if let Some(h) = budget_hint.as_ref() {
        if h.is_exceeded() {
            emit(
                state,
                "mcp.denied",
                "Budget exceeded (fail-closed)",
                task_id.clone(),
            );
            if append_mcp_audit(
                state,
                task_id.clone(),
                &method,
                "deny",
                Some("budget_exceeded".into()),
                Some(digest(&parsed.to_string())),
                None,
            )
            .await
            .is_err()
                && state.config.fail_closed
            {
                return jsonrpc_error(id, -32000, "Audit append failed (fail-closed)");
            }
            return jsonrpc_error(id, -32003, "Budget exceeded (fail-closed)");
        }
    }
    if let Some(h) = call_count_hint.as_ref() {
        if h.is_exceeded() {
            emit(
                state,
                "mcp.denied",
                "Call count exceeded (fail-closed)",
                task_id.clone(),
            );
            if append_mcp_audit(
                state,
                task_id.clone(),
                &method,
                "deny",
                Some("call_count_exceeded".into()),
                Some(digest(&parsed.to_string())),
                None,
            )
            .await
            .is_err()
                && state.config.fail_closed
            {
                return jsonrpc_error(id, -32000, "Audit append failed (fail-closed)");
            }
            return jsonrpc_error(id, -32003, "Call count exceeded (fail-closed)");
        }
    }
    if let Some(tok) = &provided_token {
        let token_key = tok.revocation_id.0.clone();
        // Ensure rate tracker is initialized before budget check.
        state.configure_rate_limit_state();
        // Enforce per-token max_calls budget (sg_budget) at dispatch.
        // Token budget is a hard cap: once reached, the token is exhausted.
        if let Some(max_calls) = tok.budget.max_calls {
            state.ensure_token_budget_tracker();
            let already = {
                let guard = state.rate_tracker.lock();
                match guard {
                    Ok(rt) => rt
                        .as_ref()
                        .map(|t| t.token_total_calls(&token_key))
                        .unwrap_or(0),
                    Err(_) => 0,
                }
            };
            if already >= max_calls {
                emit(
                    state,
                    "mcp.denied",
                    "Token budget exhausted (fail-closed)",
                    task_id.clone(),
                );
                if append_mcp_audit(
                    state,
                    task_id.clone(),
                    &method,
                    "deny",
                    Some("token_budget_exhausted".into()),
                    Some(digest(&parsed.to_string())),
                    None,
                )
                .await
                .is_err()
                    && state.config.fail_closed
                {
                    return jsonrpc_error(id, -32000, "Audit append failed (fail-closed)");
                }
                return jsonrpc_error(id, -32003, "Token budget exhausted (fail-closed)");
            }
        }
        let units = budget_hint.as_ref().map(|b| b.used.min(1)).unwrap_or(0);
        if let Err(reason) = apply_rate_tracker(state, &token_key, &action, now, units).await {
            emit(
                state,
                "mcp.denied",
                "Rate/budget tracker denied (fail-closed)",
                task_id.clone(),
            );
            if append_mcp_audit(
                state,
                task_id.clone(),
                &method,
                "deny",
                Some(reason),
                Some(digest(&parsed.to_string())),
                None,
            )
            .await
            .is_err()
                && state.config.fail_closed
            {
                return jsonrpc_error(id, -32000, "Audit append failed (fail-closed)");
            }
            return jsonrpc_error(id, -32003, "Rate/budget tracker denied (fail-closed)");
        }
    }

    let taint_decision = if operation.is_external_egress() {
        taint.evaluate_egress_with(state.config.egress_policy)
    } else {
        taint.evaluate_target(&operation)
    };
    // Explicit, redaction-safe reason describing the taint enforcement basis.
    let taint_reason = if operation.is_external_egress() {
        format!(
            "taint {taint_decision:?} external_egress conflict={} labels=[{}] policy={:?}",
            taint.is_conflicted_for_egress(),
            taint.label_names().join(","),
            state.config.egress_policy
        )
    } else {
        format!(
            "taint {taint_decision:?} target={} labels=[{}]",
            operation.as_str(),
            taint.label_names().join(",")
        )
    };
    // Preview mode: record the would-block decision but let the call continue.
    let preview = state.config.dry_run;
    if matches!(taint_decision, TaintDecision::Block) {
        emit(
            state,
            if preview {
                "mcp.would_block"
            } else {
                "mcp.denied"
            },
            if preview {
                "Blocked by taint policy (dry-run would-block)"
            } else {
                "Blocked by taint policy (fail-closed)"
            },
            task_id.clone(),
        );
        if append_mcp_audit(
            state,
            task_id.clone(),
            &method,
            if preview { "would-deny" } else { "deny" },
            Some(if preview {
                format!("{taint_reason} (dry-run would-block)")
            } else {
                taint_reason.clone()
            }),
            Some(digest(&parsed.to_string())),
            None,
        )
        .await
        .is_err()
            && state.config.fail_closed
        {
            return jsonrpc_error(id, -32000, "Audit append failed (fail-closed)");
        }
        if !preview {
            return jsonrpc_error(id, -32003, "Blocked by taint policy (fail-closed)");
        }
    }
    let taint_requires_approval = matches!(taint_decision, TaintDecision::RequireApproval);
    if taint_requires_approval && approval_id.as_deref().is_none() {
        emit(
            state,
            if preview {
                "mcp.would_block"
            } else {
                "mcp.denied"
            },
            if preview {
                "Approval required by taint policy (dry-run would-require-approval)"
            } else {
                "Approval required by taint policy (fail-closed)"
            },
            task_id.clone(),
        );
        if append_mcp_audit(
            state,
            task_id.clone(),
            &method,
            if preview { "would-deny" } else { "deny" },
            Some(if preview {
                format!("{taint_reason} (dry-run would-require-approval)")
            } else {
                taint_reason.clone()
            }),
            Some(digest(&parsed.to_string())),
            None,
        )
        .await
        .is_err()
            && state.config.fail_closed
        {
            return jsonrpc_error(id, -32000, "Audit append failed (fail-closed)");
        }
        if !preview {
            return jsonrpc_error(
                id,
                -32003,
                "Approval required by taint policy (fail-closed)",
            );
        }
    }

    // Store-backed task context (fail-closed when task is referenced but cannot be validated).
    if let Err(reason) = validate_task_context(state, task_id.as_deref()).await {
        let code = fail_closed_code_for_context(reason);
        let msg = fail_closed_message_for_context(reason);
        emit(state, "mcp.denied", msg, task_id.clone());
        if append_mcp_audit(
            state,
            task_id.clone(),
            &method,
            "deny",
            Some(reason.into()),
            Some(digest(&parsed.to_string())),
            None,
        )
        .await
        .is_err()
            && state.config.fail_closed
        {
            emit(
                state,
                "mcp.error",
                "Audit append failed (fail-closed)",
                task_id.clone(),
            );
            return jsonrpc_error(id, -32000, "Audit append failed (fail-closed)");
        }
        return jsonrpc_error(id, code, msg);
    }

    // Store-backed approval context when an approval id is supplied.
    if let Err(reason) = validate_approval_context(
        state,
        approval_id.as_deref(),
        task_id.as_deref(),
        &method,
        &tool_name,
        args_hash.as_deref(),
    )
    .await
    {
        let code = fail_closed_code_for_context(reason);
        let msg = fail_closed_message_for_context(reason);
        emit(state, "mcp.denied", msg, task_id.clone());
        if append_mcp_audit(
            state,
            task_id.clone(),
            &method,
            "deny",
            Some(reason.into()),
            Some(digest(&parsed.to_string())),
            None,
        )
        .await
        .is_err()
            && state.config.fail_closed
        {
            emit(
                state,
                "mcp.error",
                "Audit append failed (fail-closed)",
                task_id.clone(),
            );
            return jsonrpc_error(id, -32000, "Audit append failed (fail-closed)");
        }
        return jsonrpc_error(id, code, msg);
    }

    // Evaluate the Cedar policy for this method and its current context.
    let policy_eval = {
        // The taint gate above already decided this request. Only expose taint
        // hints to policy when taint actually gates this call; exposing a benign
        // session's persisted untrusted-content label would make the policy
        // context hook require approval for every later call (N-8).
        let taint_hint =
            if matches!(taint_decision, TaintDecision::Allow) || taint.labels().is_empty() {
                None
            } else {
                Some(TaintHint {
                    labels: taint
                        .label_names()
                        .into_iter()
                        .map(|s| s.to_string())
                        .collect(),
                    sensitive: taint.has_private_data() || taint.has_untrusted_content(),
                })
            };
        let preq = PolicyRequest {
            principal: Principal {
                id: principal.clone(),
            },
            action: Action {
                name: action.clone(),
            },
            resource: Resource {
                id: resource.clone(),
            },
            context: Context {
                approval: approval_id.as_ref().map(|aid| ApprovalAnnotation {
                    approved_by: Some("mcp-context".into()),
                    reason: Some(format!("approval_id={aid}")),
                }),
                rate_limit: rate_hint.clone(),
                budget: budget_hint.clone(),
                call_count: call_count_hint.clone(),
                taint: taint_hint,
                args: None,
            },
        };
        // Cedar is the single decision source (F-07); there is no local-rule
        // fallback. If the engine was never initialized (should not happen after
        // startup), fail closed.
        let engine_guard = state.cedar_engine();
        match engine_guard.as_ref() {
            Some(cedar) => cedar.evaluate(&preq),
            None => PolicyEvaluation::new(
                PolicyDecision::Forbid,
                None,
                vec!["cedar_engine_not_initialized".into()],
                vec![],
                vec![PolicyObligation::Audit {
                    event: "policy.cedar_not_initialized".into(),
                }],
            ),
        }
    };
    if method == "tools/call" {
        let store_policy_check =
            store_policy_allows_dispatch(state, &principal, &action, &resource).await;
        let (reason, message, preview) = match store_policy_check {
            Ok(true) => (None, "", false),
            Ok(false) => (
                Some("store_policy_denied".to_string()),
                "Denied by store policy (fail-closed)",
                state.config.dry_run,
            ),
            Err(reason) => (
                Some(reason),
                "Store policy unavailable (fail-closed)",
                false,
            ),
        };
        if let Some(reason) = reason {
            emit(
                state,
                if preview {
                    "mcp.would_deny"
                } else {
                    "mcp.denied"
                },
                if preview {
                    "Denied by store policy (dry-run would-deny)"
                } else {
                    message
                },
                task_id.clone(),
            );
            if append_mcp_audit(
                state,
                task_id.clone(),
                &method,
                if preview { "would-deny" } else { "deny" },
                Some(reason),
                Some(digest(&parsed.to_string())),
                None,
            )
            .await
            .is_err()
                && state.config.fail_closed
            {
                emit(
                    state,
                    "mcp.error",
                    "Audit append failed (fail-closed)",
                    task_id.clone(),
                );
                return jsonrpc_error(id, -32000, "Audit append failed (fail-closed)");
            }
            if !preview {
                return jsonrpc_error(id, -32003, message);
            }
        }
    }
    let demo_forbidden_call = method == "tools/call" && tool_name == "demo.forbidden";
    // Store-backed policy can veto (forbid) but never grant beyond Cedar.
    let policy_permit = !demo_forbidden_call
        && (is_exempt_method(&method) || matches!(policy_eval.decision, PolicyDecision::Permit));
    let policy_requires_approval = !demo_forbidden_call
        && !policy_permit
        && matches!(policy_eval.decision, PolicyDecision::RequireApproval);
    let policy_denied = demo_forbidden_call || (!policy_permit && !policy_requires_approval);
    if policy_denied {
        // Preview mode: record the policy denial but let the call continue. Enforce otherwise.
        let preview = state.config.dry_run;
        emit(
            state,
            if preview {
                "mcp.would_deny"
            } else {
                "mcp.denied"
            },
            if preview {
                "Denied by policy (dry-run would-deny)"
            } else {
                "Denied by policy (fail-closed)"
            },
            task_id.clone(),
        );
        if append_mcp_audit(
            state,
            task_id.clone(),
            &method,
            if preview { "would-deny" } else { "deny" },
            Some("policy_denied_or_missing".into()),
            Some(digest(&parsed.to_string())),
            None,
        )
        .await
        .is_err()
            && state.config.fail_closed
        {
            emit(
                state,
                "mcp.error",
                "Audit append failed (fail-closed)",
                task_id.clone(),
            );
            return jsonrpc_error(id, -32000, "Audit append failed (fail-closed)");
        }
        if !preview {
            return jsonrpc_error(id, -32003, "Denied by policy (fail-closed)");
        }
    }
    if (policy_requires_approval
        || (!is_exempt_method(&method)
            && matches!(policy_eval.decision, PolicyDecision::RequireApproval)))
        && approval_id.as_deref().is_none()
    {
        // Preview mode: record the would-deny but let the call continue. Enforce otherwise.
        let preview = state.config.dry_run;
        emit(
            state,
            if preview {
                "mcp.would_deny"
            } else {
                "mcp.denied"
            },
            if preview {
                "Approval required by policy (dry-run would-deny)"
            } else {
                "Approval required by policy (fail-closed)"
            },
            task_id.clone(),
        );
        if append_mcp_audit(
            state,
            task_id.clone(),
            &method,
            if preview { "would-deny" } else { "deny" },
            Some("approval_required_policy".into()),
            Some(digest(&parsed.to_string())),
            None,
        )
        .await
        .is_err()
            && state.config.fail_closed
        {
            emit(
                state,
                "mcp.error",
                "Audit append failed (fail-closed)",
                task_id.clone(),
            );
            return jsonrpc_error(id, -32000, "Audit append failed (fail-closed)");
        }
        if !preview {
            return jsonrpc_error(id, -32003, "Approval required by policy (fail-closed)");
        }
    }

    // Front/routing + pool/upstream dispatch abstractions.
    let result = match method.as_str() {
        "initialize" => {
            // S1 stdio upstream: proxy initialize end-to-end to upstream for real capability negotiation.
            if stdio_transport_for_request(state, req.upstream.as_deref()).is_some() {
                emit(
                    state,
                    "mcp.upstream.dispatch",
                    "initialize",
                    task_id.clone(),
                );
                match dispatch_upstream_method(
                    state,
                    "initialize",
                    upstream_payload(&parsed).to_string(),
                    req.upstream.as_deref(),
                )
                .await
                {
                    Ok(payload) => extract_upstream_result(&payload, "initialize"),
                    Err(e) => Err(e),
                }
            } else {
                Ok(json!({
                    "protocolVersion":"2024-11-05",
                    "capabilities":{"tools":{"listChanged": false}},
                    "serverInfo":{"name":"gateway-mcp-front","version": env!("CARGO_PKG_VERSION")}
                }))
            }
        }
        "ping" => Ok(json!({})),
        "tools/list" => {
            // Preserve local capability surface when no upstream is configured; fail closed on
            // upstream anomalies/invalid responses when an upstream is selected. An explicitly
            // requested upstream must never fall back to the local tool surface.
            let explicitly_requested_upstream = req
                .upstream
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            let upstream_available = explicitly_requested_upstream
                || stdio_transport_for_request(state, req.upstream.as_deref()).is_some()
                || state.has_mcp_runtime().await;
            if upstream_available {
                emit(
                    state,
                    "mcp.upstream.dispatch",
                    "tools/list",
                    task_id.clone(),
                );
                match dispatch_upstream_method(
                    state,
                    "tools/list",
                    upstream_payload(&parsed).to_string(),
                    req.upstream.as_deref(),
                )
                .await
                {
                    Ok(payload) => match extract_upstream_result(&payload, "tools/list") {
                        Ok(result) => {
                            let tools = result
                                .get("tools")
                                .and_then(|v| v.as_array())
                                .cloned()
                                .unwrap_or_default();
                            let permitted = filter_visible_tools(state, &principal, &tools).await;
                            Ok(json!({"tools": permitted}))
                        }
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                }
            } else {
                let tools: Vec<Value> = json!([{"name":"gateway.health","description":"Gateway MCP dispatch health probe","inputSchema":{"type":"object"}}])
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                let permitted = filter_visible_tools(state, &principal, &tools).await;
                Ok(json!({"tools": permitted}))
            }
        }
        "tools/call" => {
            let Some(name) = tool_name_param.as_deref().filter(|n| !n.trim().is_empty()) else {
                emit(
                    state,
                    "mcp.denied",
                    "Invalid params: tools/call requires params.name",
                    task_id.clone(),
                );
                if append_mcp_audit(
                    state,
                    task_id.clone(),
                    &method,
                    "deny",
                    Some("invalid_params".into()),
                    Some(digest(&parsed.to_string())),
                    None,
                )
                .await
                .is_err()
                    && state.config.fail_closed
                {
                    emit(
                        state,
                        "mcp.error",
                        "Audit append failed (fail-closed)",
                        task_id.clone(),
                    );
                    return jsonrpc_error(id, -32000, "Audit append failed (fail-closed)");
                }
                return jsonrpc_error(
                    id,
                    -32602,
                    "Invalid params: tools/call requires params.name",
                );
            };
            if name == "gateway.health" {
                Ok(
                    json!({"content":[{"type":"text","text":"ok"}],"isError": false, "structuredContent":{"ok":true,"dispatch":"gateway+pool-abstraction"}}),
                )
            } else {
                // Resolve `params.secret` and inject the raw credential into
                // `params.arguments.secret` before upstream dispatch (F4). The
                // resolved value MUST be scrubbed from agent-visible output (G6).
                let (upstream_json, resolved_secrets) =
                    match inject_secret_into_upstream_payload(state, &parsed, &tool_name) {
                        Ok((payload, secrets)) => (payload.to_string(), secrets),
                        Err(e) => {
                            emit(
                                state,
                                "mcp.error",
                                &format!("secret injection failed: {e}"),
                                task_id.clone(),
                            );
                            if append_mcp_audit(
                                state,
                                task_id.clone(),
                                &method,
                                "deny",
                                Some(format!("secret_injection_failed:{e}")),
                                Some(digest(&parsed.to_string())),
                                None,
                            )
                            .await
                            .is_err()
                                && state.config.fail_closed
                            {
                                emit(
                                    state,
                                    "mcp.error",
                                    "Audit append failed (fail-closed)",
                                    task_id.clone(),
                                );
                                return jsonrpc_error(
                                    id,
                                    -32000,
                                    "Audit append failed (fail-closed)",
                                );
                            }
                            return jsonrpc_error(
                                id,
                                -32003,
                                &format!("secret injection failed: {e}"),
                            );
                        }
                    };
                if stdio_transport_for_request(state, req.upstream.as_deref()).is_some()
                    || state.has_mcp_runtime().await
                {
                    emit(
                        state,
                        "mcp.upstream.dispatch",
                        "tools/call",
                        task_id.clone(),
                    );
                    let dispatched = match dispatch_upstream_method(
                        state,
                        "tools/call",
                        upstream_json,
                        req.upstream.as_deref(),
                    )
                    .await
                    {
                        Ok(payload) => match extract_upstream_result_with_secrets(
                            &payload,
                            "tools/call",
                            &resolved_secrets,
                        ) {
                            Ok(r) => {
                                let mut r = r;
                                // Scrub resolved secrets from agent-visible output before
                                // returning (G6: upstream secrets never reach the agent).
                                for s in &resolved_secrets {
                                    scrub_secret_value_json(&mut r, s);
                                }
                                Ok(r)
                            }
                            Err(e) => Err(e),
                        },
                        Err(e) => Err(e),
                    };
                    // Upstream errors (e.g. an error echoing tool arguments) are
                    // persisted as the audit reason: scrub them there as well.
                    dispatched.map_err(|e| scrub_resolved_secrets(&e, &resolved_secrets))
                } else {
                    Err("mcp_upstream_not_configured".to_string())
                }
            }
        }
        _ => {
            if stdio_transport_for_request(state, req.upstream.as_deref()).is_some()
                || state.has_mcp_runtime().await
            {
                emit(state, "mcp.upstream.dispatch", &method, task_id.clone());
                match dispatch_upstream_method(
                    state,
                    &method,
                    upstream_payload(&parsed).to_string(),
                    req.upstream.as_deref(),
                )
                .await
                {
                    Ok(payload) => extract_upstream_result(&payload, &method),
                    Err(e) => Err(e),
                }
            } else {
                Err("method_not_found".to_string())
            }
        }
    };

    let mut result = result;
    if method == "tools/list" {
        if let Ok(r) = &result {
            if let Err(e) = verify_tool_pins_on_tools_list(state, req.upstream.as_deref(), r).await
            {
                emit(state, "mcp.denied", &e, task_id.clone());
                result = Err(e);
            }
        }
    }

    match result {
        Ok(r) => {
            if method == "tools/call" {
                taint.add_label(TaintLabel::UntrustedContent);
                if state.store.is_some() {
                    if let Err(e) = persist_taint_snapshot(
                        state,
                        &taint,
                        taint_task_id.as_deref(),
                        &taint_source,
                    )
                    .await
                    {
                        emit(
                            state,
                            "mcp.error",
                            "Taint persistence failed (fail-closed)",
                            task_id.clone(),
                        );
                        if append_mcp_audit(
                            state,
                            task_id.clone(),
                            &method,
                            "deny",
                            Some(e),
                            Some(digest(&parsed.to_string())),
                            Some(digest(&r.to_string())),
                        )
                        .await
                        .is_err()
                            && state.config.fail_closed
                        {
                            return jsonrpc_error(id, -32000, "Audit append failed (fail-closed)");
                        }
                        return jsonrpc_error(id, -32002, "Taint persistence failed (fail-closed)");
                    }
                }
            }
            let result_digest = digest(&r.to_string());
            let resp_payload = json!({"jsonrpc":"2.0","id":id.clone(),"result":r}).to_string();
            let (final_resp, audit_decision, audit_reason, emit_kind, emit_msg) =
                match scrub_agent_visible_payload(&resp_payload) {
                    Ok(scrubbed) => (
                        McpResponse {
                            ok: true,
                            payload_json: scrubbed,
                            fail_closed: false,
                        },
                        "allow",
                        None,
                        "mcp.response",
                        "ok".to_string(),
                    ),
                    Err(scrub_reason) => (
                        jsonrpc_error(id.clone(), -32003, "Secret redaction failed (fail-closed)"),
                        "deny",
                        Some(format!("secret_redaction_failed:{scrub_reason}")),
                        "mcp.error",
                        "Secret redaction failed (fail-closed)".to_string(),
                    ),
                };
            let audit_res = append_mcp_audit(
                state,
                task_id.clone(),
                &method,
                audit_decision,
                audit_reason,
                Some(digest(&parsed.to_string())),
                Some(result_digest),
            )
            .await;
            if audit_res.is_err() && state.config.fail_closed {
                emit(
                    state,
                    "mcp.error",
                    "Audit append failed (fail-closed)",
                    task_id.clone(),
                );
                return jsonrpc_error(id, -32000, "Audit append failed (fail-closed)");
            }
            emit(state, emit_kind, &emit_msg, task_id);
            final_resp
        }
        Err(e) => {
            let (code, msg) = dispatch_error_to_jsonrpc(&e);
            emit(state, "mcp.error", &msg, task_id.clone());
            if append_mcp_audit(
                state,
                task_id.clone(),
                &method,
                "deny",
                Some(e.clone()),
                Some(digest(&parsed.to_string())),
                None,
            )
            .await
            .is_err()
                && state.config.fail_closed
            {
                emit(
                    state,
                    "mcp.error",
                    "Audit append failed (fail-closed)",
                    task_id,
                );
                return jsonrpc_error(id, -32000, "Audit append failed (fail-closed)");
            }
            jsonrpc_error(id, code, &msg)
        }
    }
}

/// Sync-compatible wrapper for callers/tests; runs on current runtime handle.
pub fn handle_mcp_request(
    req: McpRequest,
    event_sink: Option<tokio::sync::broadcast::Sender<String>>,
) -> McpResponse {
    // Minimal fallback used only when no async state is available: preserve local behavior.
    let _ = event_sink;
    let parsed = match parse_raw(&req) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let id = parsed.get("id").cloned().unwrap_or(Value::Null);
    let method = parsed.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let result = match method {
        "initialize" => Some(json!({
            "protocolVersion":"2024-11-05",
            "capabilities":{"tools":{"listChanged": false}},
            "serverInfo":{"name":"gateway-mcp-dispatch","version": env!("CARGO_PKG_VERSION")}
        })),
        "tools/list" => Some(
            json!({"tools":[{"name":"gateway.health","description":"Gateway MCP dispatch integration health probe","inputSchema":{"type":"object"}}]}),
        ),
        "tools/call" => {
            let name = parsed
                .get("params")
                .and_then(|p| p.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if name == "gateway.health" {
                Some(
                    json!({"content":[{"type":"text","text":"ok"}],"isError": false, "structuredContent":{"ok":true,"dispatch":"gateway"}}),
                )
            } else {
                None
            }
        }
        _ => None,
    };
    match result {
        Some(r) => finalize_mcp_response(McpResponse {
            ok: true,
            payload_json: json!({"jsonrpc":"2.0","id":id,"result":r}).to_string(),
            fail_closed: false,
        }),
        None => jsonrpc_error(id, -32601, "method/tool not found (fail-closed)"),
    }
}

/// Legacy placeholder.
pub fn handle_mcp_placeholder(_req: McpRequest) -> McpResponse {
    finalize_mcp_response(McpResponse {
        ok: false,
        payload_json: json!({"error":"mcp_not_configured","fail_closed":true}).to_string(),
        fail_closed: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GatewayConfig;
    use scopegate_core::policy::{PolicyDecision, Rule};
    use scopegate_core::taint::EgressPolicy;
    use scopegate_core::token::{Budget, Expiry, RevocationId, Scope};
    use std::sync::Arc;
    use store::{ApprovalRecord, ApprovalStatus, InMemoryStore, Store, TaskRecord};

    fn state_with_store() -> AppState {
        let store: Arc<dyn Store> = Arc::new(InMemoryStore::default());
        AppState::fail_closed().with_store(store)
    }

    fn permit_all_config() -> GatewayConfig {
        GatewayConfig::default().with_rules(vec![Rule {
            effect: PolicyDecision::Permit,
            ..Default::default()
        }])
    }

    #[test]
    fn store_policy_typed_permit_and_deny_precedence() {
        assert!(store_policy_allows(
            r#"{"allow_all":true,"decision":"permit"}"#,
            "anonymous",
            "tools/call",
            "gateway.health"
        ));
        assert!(store_policy_allows(
            r#"{"principal":"anonymous","action":"tools/call","resource":"gateway.health","decision":"permit"}"#,
            "anonymous",
            "tools/call",
            "gateway.health"
        ));
        assert!(!store_policy_allows(
            r#"{"principal":"other","action":"tools/call","resource":"gateway.health","decision":"permit"}"#,
            "anonymous",
            "tools/call",
            "gateway.health"
        ));
        // Any matching non-permit rule vetoes the permit.
        assert!(!store_policy_allows(
            r#"{"rules":[{"decision":"permit"},{"action":"tools/call","decision":"forbid"}]}"#,
            "anonymous",
            "tools/call",
            "gateway.health"
        ));
    }

    #[test]
    fn store_policy_rejects_substring_injection_and_unknown_fields() {
        // The old substring matching permitted these; typed parsing must not.
        assert!(!store_policy_allows(
            r#"{"note":"permit allow_all","decision":"forbid"}"#,
            "anonymous",
            "tools/call",
            "gateway.health"
        ));
        assert!(!store_policy_allows(
            r#"{"allow_all":false,"note":"allow_all"}"#,
            "anonymous",
            "tools/call",
            "gateway.health"
        ));
        assert!(!store_policy_allows(
            r#"{"allow_all":true}"#,
            "anonymous",
            "tools/call",
            "gateway.health"
        ));
        assert!(!store_policy_allows(
            "permit",
            "anonymous",
            "tools/call",
            "gateway.health"
        ));
        assert!(!store_policy_allows(
            r#"{"allow_all":true,"decision":"permit","extra":1}"#,
            "anonymous",
            "tools/call",
            "gateway.health"
        ));
    }

    #[tokio::test]
    async fn policy_allows_mcp_cedar_is_single_grant_source() {
        let mut state = state_with_store();
        state.initialize_cedar_engine().expect("cedar engine init");
        // Starter pack has no tools/call grant -> deny-all.
        assert!(!policy_allows_mcp(&state, "anonymous", "tools/call", "gateway.health").await);
        let store = state.store.as_ref().unwrap();
        // A store permit alone does NOT grant beyond Cedar.
        store
            .upsert_policy(store::PolicyRecord {
                id: "p-permit".into(),
                version: 1,
                body: r#"{"principal":"anonymous","action":"tools/call","resource":"gateway.health","decision":"permit"}"#.into(),
                created_at: "0".into(),
                active: true,
            })
            .await
            .unwrap();
        assert!(!policy_allows_mcp(&state, "anonymous", "tools/call", "gateway.health").await);
        // A Cedar permit rule grants access (single grant source).
        state.config.rules.push(Rule::exact(
            "anonymous",
            "tools/call",
            "gateway.health",
            PolicyDecision::Permit,
        ));
        state
            .initialize_cedar_engine()
            .expect("re-init cedar with rule");
        assert!(policy_allows_mcp(&state, "anonymous", "tools/call", "gateway.health").await);
        // A store forbid vetoes the Cedar grant.
        store
            .upsert_policy(store::PolicyRecord {
                id: "p-forbid".into(),
                version: 2,
                body: r#"{"principal":"anonymous","action":"tools/call","resource":"gateway.health","decision":"forbid"}"#.into(),
                created_at: "0".into(),
                active: true,
            })
            .await
            .unwrap();
        assert!(!policy_allows_mcp(&state, "anonymous", "tools/call", "gateway.health").await);
    }

    #[tokio::test]
    async fn spoofed_principal_param_cannot_satisfy_policy() {
        let mut state = state_with_store();
        // Only principal "agent" is permitted; the caller claims to be "agent"
        // via params but presents no verified token -> must be denied (F-03).
        state.config = GatewayConfig::default().with_rules(vec![Rule::exact(
            "agent",
            "tools/call",
            "gateway.health",
            PolicyDecision::Permit,
        )]);
        state
            .initialize_cedar_engine()
            .expect("cedar engine init for spoofed-principal test");
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":1,"method":"tools/call",
                "params":{"name":"gateway.health","principal":"agent"}
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32003);
    }

    #[tokio::test]
    async fn verified_token_principal_is_used_for_policy() {
        let (mut state, signer) = encoded_state();
        // Policy permits only the principal derived from the verified token.
        state.config.rules = vec![Rule::exact(
            "token:rev-1",
            "tools/call",
            "gateway.health",
            PolicyDecision::Permit,
        )];
        state
            .initialize_cedar_engine()
            .expect("cedar engine init after rule override");
        let encoded = signer
            .issue(&TaskToken::new(
                RevocationId::new("rev-1"),
                vec![Scope::new("tools/call")],
                Budget::limited(5),
                Some(Expiry(9_999_999_999)),
            ))
            .expect("issue encoded token");
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":2,"method":"tools/call",
                "params":{
                    "name":"gateway.health",
                    // Client-claimed principal is ignored; verified token wins.
                    "principal":"anonymous",
                    "token": encoded,
                    "now": 100
                }
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(!resp.fail_closed, "response: {}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["result"]["structuredContent"]["ok"], true);
    }

    #[tokio::test]
    async fn denies_when_task_context_missing() {
        let mut state = state_with_store();
        state.config = permit_all_config();
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":1,"method":"tools/call",
                "params":{"name":"gateway.health","task_id":"missing-task"}
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32003);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Task not found"));
    }

    #[tokio::test]
    async fn denies_when_task_revoked() {
        let mut state = state_with_store();
        state.config = permit_all_config();
        state
            .store
            .as_ref()
            .unwrap()
            .upsert_task(TaskRecord {
                id: "t1".into(),
                token_id: "tok".into(),
                scopes: "[]".into(),
                budget: 1,
                expires_at: "later".into(),
                revoked: true,
                ..Default::default()
            })
            .await
            .unwrap();
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":2,"method":"tools/call",
                "params":{"name":"gateway.health","task_id":"t1"}
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Task revoked"));
    }

    #[tokio::test]
    async fn denies_when_approval_mismatched_or_not_granted() {
        let mut state = state_with_store();
        state.config = permit_all_config();
        state
            .store
            .as_ref()
            .unwrap()
            .upsert_task(TaskRecord {
                id: "t1".into(),
                token_id: "tok".into(),
                scopes: "[]".into(),
                budget: 1,
                expires_at: "later".into(),
                revoked: false,
                ..Default::default()
            })
            .await
            .unwrap();
        state
            .store
            .as_ref()
            .unwrap()
            .create_approval(ApprovalRecord {
                id: "a1".into(),
                task_id: "t1".into(),
                tool: "other.tool".into(),
                args_hash: "h".into(),
                status: ApprovalStatus::Approved,
                created_at: "now".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":3,"method":"tools/call",
                "params":{"name":"gateway.health","task_id":"t1","approval_id":"a1"}
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Approval tool mismatch"));
    }

    async fn state_with_hashed_approval(args_hash: &str) -> AppState {
        let mut state = state_with_store();
        state.config = permit_all_config();
        let store = state.store.clone().unwrap();
        store
            .upsert_task(TaskRecord {
                id: "t-hash".into(),
                token_id: "tok".into(),
                scopes: "[]".into(),
                budget: 1,
                expires_at: "later".into(),
                revoked: false,
                ..Default::default()
            })
            .await
            .unwrap();
        store
            .create_approval(ApprovalRecord {
                id: "a-hash".into(),
                task_id: "t-hash".into(),
                tool: "gateway.health".into(),
                args_hash: args_hash.into(),
                status: ApprovalStatus::Approved,
                created_at: "now".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        state
    }

    fn hashed_approval_call(args_hash: Option<&str>) -> McpRequest {
        let mut params = json!({
            "name":"gateway.health","task_id":"t-hash","approval_id":"a-hash"
        });
        if let Some(h) = args_hash {
            params["args_hash"] = json!(h);
        }
        McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":700,"method":"tools/call","params":params
            })
            .to_string(),
            upstream: None,
        }
    }

    #[tokio::test]
    async fn approval_args_hash_mismatch_is_denied() {
        let state = state_with_hashed_approval("expected-hash").await;
        let resp = handle_mcp_request_async(&state, hashed_approval_call(Some("wrong-hash"))).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32003);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Approval args hash mismatch"));
    }

    #[tokio::test]
    async fn approval_matching_args_hash_is_allowed() {
        let state = state_with_hashed_approval("expected-hash").await;
        let resp =
            handle_mcp_request_async(&state, hashed_approval_call(Some("expected-hash"))).await;
        assert!(resp.ok, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["result"]["structuredContent"]["ok"], true);
    }

    async fn two_node_state_with_pending_approval() -> (AppState, Arc<dyn Store>) {
        let store: Arc<dyn Store> = Arc::new(InMemoryStore::default());
        let mut state = AppState::fail_closed().with_store(store.clone());
        state.config = permit_all_config();
        store
            .upsert_task(TaskRecord {
                id: "t-hash".into(),
                token_id: "tok".into(),
                scopes: "[]".into(),
                budget: 1,
                expires_at: "later".into(),
                revoked: false,
                ..Default::default()
            })
            .await
            .unwrap();
        store
            .create_approval(ApprovalRecord {
                id: "a-hash".into(),
                task_id: "t-hash".into(),
                tool: "gateway.health".into(),
                args_hash: "expected-hash".into(),
                status: ApprovalStatus::Pending,
                created_at: "now".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        // Node A local queue holds the same approval as Pending.
        state
            .approvals
            .lock()
            .expect("approvals lock")
            .create_with_binding(
                broker::ApprovalRequest {
                    id: "a-hash".into(),
                    principal: "agent".into(),
                    action: "gateway.health".into(),
                    resource: "tool".into(),
                    reason: None,
                },
                None,
                Some("expected-hash".into()),
            )
            .unwrap();
        (state, store)
    }

    fn local_approval_status(state: &AppState) -> Option<broker::ApprovalStatus> {
        state
            .approvals
            .lock()
            .expect("approvals lock")
            .get("a-hash")
            .map(|r| r.status)
    }

    #[tokio::test]
    async fn cross_node_denied_replays_before_dispatch_and_denies() {
        let (state, store_b) = two_node_state_with_pending_approval().await;
        assert_eq!(
            local_approval_status(&state),
            Some(broker::ApprovalStatus::Pending)
        );
        // Node B resolves directly against the shared store.
        store_b
            .resolve_approval(
                "a-hash",
                ApprovalStatus::Denied,
                Some("node-b".into()),
                "2".into(),
            )
            .await
            .unwrap();
        let resp =
            handle_mcp_request_async(&state, hashed_approval_call(Some("expected-hash"))).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Approval not granted"));
        assert_eq!(
            local_approval_status(&state),
            Some(broker::ApprovalStatus::Denied)
        );
    }

    #[tokio::test]
    async fn cross_node_expired_replays_as_raw_timed_out_before_dispatch() {
        let (state, store_b) = two_node_state_with_pending_approval().await;
        store_b
            .resolve_approval(
                "a-hash",
                ApprovalStatus::Expired,
                Some("node-b".into()),
                "2".into(),
            )
            .await
            .unwrap();
        let resp =
            handle_mcp_request_async(&state, hashed_approval_call(Some("expected-hash"))).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let local = state
            .approvals
            .lock()
            .expect("approvals lock")
            .get("a-hash")
            .cloned()
            .expect("local record retained");
        assert_eq!(local.status, broker::ApprovalStatus::TimedOut);
        assert_eq!(local.status.effective(), broker::ApprovalStatus::Denied);
    }

    #[tokio::test]
    async fn cross_node_approved_replays_before_dispatch_and_allows() {
        let (state, store_b) = two_node_state_with_pending_approval().await;
        store_b
            .resolve_approval(
                "a-hash",
                ApprovalStatus::Approved,
                Some("node-b".into()),
                "2".into(),
            )
            .await
            .unwrap();
        let resp =
            handle_mcp_request_async(&state, hashed_approval_call(Some("expected-hash"))).await;
        assert!(resp.ok, "{}", resp.payload_json);
        assert_eq!(
            local_approval_status(&state),
            Some(broker::ApprovalStatus::Approved)
        );
    }

    #[tokio::test]
    async fn approval_missing_args_hash_on_bound_approval_is_denied() {
        let state = state_with_hashed_approval("expected-hash").await;
        let resp = handle_mcp_request_async(&state, hashed_approval_call(None)).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32003);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Approval args hash mismatch"));
    }

    #[tokio::test]
    async fn approval_unbound_empty_args_hash_is_denied() {
        let state = state_with_hashed_approval("").await;
        for provided in [None, Some("any-hash")] {
            let resp = handle_mcp_request_async(&state, hashed_approval_call(provided)).await;
            assert!(resp.fail_closed, "{}", resp.payload_json);
            let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
            assert_eq!(v["error"]["code"], -32003);
            assert!(v["error"]["message"]
                .as_str()
                .unwrap()
                .contains("Approval args hash mismatch"));
        }
    }

    #[tokio::test]
    async fn tools_call_invalid_params_and_method_errors_are_clear() {
        let mut state = state_with_store();
        state.config = permit_all_config();
        let bad_params = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":4,"method":"tools/call","params":{"principal":"anonymous"}
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, bad_params).await;
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32602);

        let unknown = McpRequest {
            method: String::new(),
            payload_json: json!({"jsonrpc":"2.0","id":5,"method":"nope/method","params":{}})
                .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, unknown).await;
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32601);
        assert_eq!(v["error"]["message"], "Method not found");
    }

    #[tokio::test]
    async fn allows_gateway_health_with_valid_task_and_approval_context() {
        let mut state = state_with_store();
        state.config = permit_all_config();
        let store = state.store.as_ref().unwrap();
        store
            .upsert_task(TaskRecord {
                id: "t-ok".into(),
                token_id: "tok".into(),
                scopes: "[]".into(),
                budget: 1,
                expires_at: "later".into(),
                revoked: false,
                ..Default::default()
            })
            .await
            .unwrap();
        store
            .create_approval(ApprovalRecord {
                id: "a-ok".into(),
                task_id: "t-ok".into(),
                tool: "gateway.health".into(),
                args_hash: "h".into(),
                status: ApprovalStatus::Approved,
                created_at: "now".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":6,"method":"tools/call",
                "params":{"name":"gateway.health","task_id":"t-ok","approval_id":"a-ok","args_hash":"h","principal":"anonymous"}
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.ok, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["result"]["structuredContent"]["ok"], true);
    }

    #[tokio::test]
    async fn emits_denied_event_for_policy_failures() {
        let state = state_with_store(); // default config fail-closed, no permit rules
        let mut rx = state.events_tx.subscribe();
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":7,"method":"tools/call",
                "params":{"name":"gateway.health"}
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed);
        let events: Vec<Value> = std::iter::from_fn(|| rx.try_recv().ok())
            .filter_map(|s| serde_json::from_str::<Value>(&s).ok())
            .collect();
        assert!(
            events
                .iter()
                .any(|e| e["kind"] == "mcp.denied"
                    && e["message"] == "Denied by policy (fail-closed)"),
            "events={events:?}"
        );
    }

    #[tokio::test]
    async fn denies_taint_egress_without_approval() {
        let mut state = state_with_store();
        state.config = permit_all_config();
        state.config.egress_policy = EgressPolicy::RequireApprovalOnConflict;
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":8,"method":"tools/call",
                "params":{
                    "name":"gateway.health",
                    "operation":"egress",
                    "taint_labels":["untrusted_content","private_data"]
                }
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32003);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Approval required"));
    }

    #[tokio::test]
    async fn denies_rate_hint_exceeded_fail_closed() {
        let mut state = state_with_store();
        state.config = permit_all_config();
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":9,"method":"tools/call",
                "params":{
                    "name":"gateway.health",
                    "hints":{"rate_calls_in_window":10,"rate_limit":5,"rate_exceeded":true}
                }
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Rate limit exceeded"));
    }

    #[tokio::test]
    async fn denies_invalid_token_context_fail_closed() {
        let (state, signer) = encoded_state();
        // Signed token that is expired at `now` (100): must fail verification.
        let encoded = signer
            .issue(&TaskToken::new(
                RevocationId::new("rev-x"),
                vec![Scope::new("tools/call")],
                Budget::limited(5),
                Some(Expiry(1)),
            ))
            .expect("issue encoded token");
        let resp = handle_mcp_request_async(&state, encoded_call(10, json!(encoded))).await;
        assert!(resp.fail_closed);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32003);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Invalid token/auth context"));
    }

    #[tokio::test]
    async fn denies_auth_header_without_token_context_for_protected_methods() {
        let mut state = state_with_store();
        state.config = permit_all_config();
        state.config.require_token_scope_for_action = true;
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":11,"method":"tools/call",
                "params":{"name":"gateway.health"}
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async_with_context(
            &state,
            req,
            McpHttpContext {
                authorization: Some("Bearer test-token".into()),
                request_id: None,
            },
        )
        .await;
        assert!(resp.fail_closed);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32003);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Missing verifiable token context"));
        // durable audit/eventing path
        let events = state
            .store
            .as_ref()
            .unwrap()
            .query_audit(store::AuditQuery {
                limit: Some(10),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(events.iter().any(|e| e.decision == "deny"));
    }

    fn demo_stdio_state() -> AppState {
        let mut state = state_with_store();
        state.config = permit_all_config();
        let server_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../e2e/stdio_demo_mcp_server.py");
        let python_command = if cfg!(windows) { "python" } else { "python3" };
        let server = mcp_pool::UpstreamServerConfig::with_stdio(
            "demo",
            python_command,
            vec![server_path.to_string_lossy().to_string()],
        );
        state.config.mcp_upstreams = vec![crate::config::McpUpstreamConfig {
            server,
            pool: mcp_pool::UpstreamConfig::default(),
        }];
        state.config.mcp_default_upstream = Some("demo".into());
        state
    }

    #[tokio::test]
    async fn proxies_stdio_upstream_initialize_tools_list_and_demo_echo_end_to_end() {
        let state = demo_stdio_state();

        let init = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":21,"method":"initialize",
                "params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"0"}}
            }).to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, init).await;
        assert!(resp.ok, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(
            v["result"]["serverInfo"]["name"],
            "scopegate-e2e-stdio-demo"
        );

        let list = McpRequest {
            method: String::new(),
            payload_json: json!({"jsonrpc":"2.0","id":22,"method":"tools/list","params":{}})
                .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, list).await;
        assert!(resp.ok, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert!(v["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "demo.echo"));

        let call = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":23,"method":"tools/call",
                "params":{"name":"demo.echo","arguments":{"message":"hi-s1"}}
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, call).await;
        assert!(resp.ok, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["result"]["structuredContent"]["echo"]["message"], "hi-s1");

        let audit = state
            .store
            .as_ref()
            .unwrap()
            .query_audit(store::AuditQuery {
                limit: Some(50),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(audit
            .iter()
            .any(|e| e.tool.as_deref() == Some("tools/call") && e.decision == "allow"));
    }

    #[tokio::test]
    async fn denies_demo_forbidden_tool_call_by_policy_fail_closed() {
        let state = demo_stdio_state(); // configured upstream + permit-all baseline
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":24,"method":"tools/call",
                "params":{"name":"demo.forbidden","arguments":{"message":"should-be-denied"}}
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32003);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Denied by policy"));

        let audit = state
            .store
            .as_ref()
            .unwrap()
            .query_audit(store::AuditQuery {
                limit: Some(20),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(audit.iter().any(|e| {
            e.tool.as_deref() == Some("tools/call")
                && e.decision == "deny"
                && e.reason
                    .as_deref()
                    .is_some_and(|r| r.contains("policy_denied"))
        }));
    }

    #[tokio::test]
    async fn store_forbid_denies_tools_call_before_upstream_dispatch() {
        let state = demo_stdio_state();
        state.initialize_cedar_engine().expect("cedar engine init");
        assert!(
            policy_allows_mcp(&state, "anonymous", "tools/call", "demo.echo").await,
            "Cedar must permit demo.echo before the store veto"
        );
        let store = state.store.as_ref().unwrap();
        store
        .upsert_policy(store::PolicyRecord {
            id: "p-forbid-demo-echo".into(),
            version: 1,
            body: r#"{"principal":"anonymous","action":"tools/call","resource":"demo.echo","decision":"forbid"}"#.into(),
            created_at: "0".into(),
            active: true,
        })
        .await
        .unwrap();
        let mut rx = state.events_tx.subscribe();
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":25,"method":"tools/call",
                "params":{"name":"demo.echo","arguments":{"message":"must-not-run"}}
            })
            .to_string(),
            upstream: None,
        };

        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32003);
        assert_eq!(
            v["error"]["message"],
            "Denied by store policy (fail-closed)"
        );

        let events: Vec<Value> = std::iter::from_fn(|| rx.try_recv().ok())
            .filter_map(|event| serde_json::from_str(&event).ok())
            .collect();
        assert!(
            !events.iter().any(|event| {
                event["kind"] == "mcp.upstream.dispatch" && event["message"] == "tools/call"
            }),
            "store-forbidden call reached upstream dispatch: {events:?}"
        );

        let audit = store
            .query_audit(store::AuditQuery {
                limit: Some(20),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(audit.iter().any(|event| {
            event.tool.as_deref() == Some("tools/call")
                && event.decision == "deny"
                && event
                    .reason
                    .as_deref()
                    .is_some_and(|reason| reason == "store_policy_denied")
        }));
    }

    #[tokio::test]
    async fn store_dispatch_policy_is_a_pure_veto_and_malformed_policy_denies() {
        let mut state = state_with_store();
        state.config = GatewayConfig::default().with_rules(vec![Rule::exact(
            "anonymous",
            "tools/call",
            "gateway.health",
            PolicyDecision::Permit,
        )]);
        state.initialize_cedar_engine().expect("cedar engine init");
        let store = state.store.as_ref().unwrap();
        store
            .upsert_policy(store::PolicyRecord {
                id: "p-forbid-demo-echo".into(),
                version: 1,
                body: r#"{"principal":"anonymous","action":"tools/call","resource":"demo.echo","decision":"forbid"}"#.into(),
                created_at: "0".into(),
                active: true,
            })
            .await
            .unwrap();

        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":139,"method":"tools/call",
                "params":{"name":"gateway.health"}
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.ok, "{}", resp.payload_json);
        let value: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(value["result"]["structuredContent"]["ok"], true);

        let mut malformed_state = state_with_store();
        malformed_state.config = GatewayConfig::default().with_rules(vec![Rule::exact(
            "anonymous",
            "tools/call",
            "gateway.health",
            PolicyDecision::Permit,
        )]);
        malformed_state
            .initialize_cedar_engine()
            .expect("cedar engine init");
        malformed_state
            .store
            .as_ref()
            .unwrap()
            .upsert_policy(store::PolicyRecord {
                id: "p-malformed".into(),
                version: 1,
                body: "not valid JSON".into(),
                created_at: "0".into(),
                active: true,
            })
            .await
            .unwrap();
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":140,"method":"tools/call",
                "params":{"name":"gateway.health"}
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&malformed_state, req).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let value: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(value["error"]["code"], -32003);
    }

    #[tokio::test]
    async fn store_permit_does_not_override_cedar_deny_on_tools_call() {
        let mut state = state_with_store();
        state.config = GatewayConfig::default();
        state.initialize_cedar_engine().expect("cedar engine init");
        let store = state.store.as_ref().unwrap();
        store
        .upsert_policy(store::PolicyRecord {
            id: "p-permit-health".into(),
            version: 1,
            body: r#"{"principal":"anonymous","action":"tools/call","resource":"gateway.health","decision":"permit"}"#.into(),
            created_at: "0".into(),
            active: true,
        })
        .await
        .unwrap();

        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":26,"method":"tools/call",
                "params":{"name":"gateway.health"}
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32003);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Denied by policy"));
    }

    #[tokio::test]
    async fn parse_error_returns_jsonrpc_safe_fail_closed_response() {
        let state = state_with_store();
        let req = McpRequest {
            method: String::new(),
            payload_json: "{not-json".into(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["jsonrpc"], "2.0");
        assert_eq!(v["id"], Value::Null);
        assert_eq!(v["error"]["code"], -32700);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("parse error"));
    }

    #[tokio::test]
    async fn denies_budget_and_call_count_hints_fail_closed() {
        for (id, params) in [
            (
                30,
                json!({
                    "name":"gateway.health",
                    "hints":{"budget_used":10,"budget_limit":5,"budget_exceeded":true}
                }),
            ),
            (
                31,
                json!({
                    "name":"gateway.health",
                    "hints":{"call_count":10,"call_count_limit":5,"call_count_exceeded":true}
                }),
            ),
        ] {
            let mut state = state_with_store();
            state.config = permit_all_config();
            let req = McpRequest {
                method: String::new(),
                payload_json: json!({
                    "jsonrpc":"2.0","id":id,"method":"tools/call","params":params
                })
                .to_string(),
                upstream: None,
            };
            let resp = handle_mcp_request_async(&state, req).await;
            assert!(resp.fail_closed, "{}", resp.payload_json);
            let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
            assert_eq!(v["error"]["code"], -32003);
            let msg = v["error"]["message"].as_str().unwrap();
            assert!(
                msg.contains("Budget exceeded") || msg.contains("Call count exceeded"),
                "msg={msg}"
            );
        }
    }

    #[tokio::test]
    async fn store_forbid_in_dry_run_audits_would_deny_and_dispatches_upstream() {
        let mut state = demo_stdio_state();
        state.config.dry_run = true;
        state.initialize_cedar_engine().expect("cedar engine init");
        let list = McpRequest {
            method: String::new(),
            payload_json: json!({"jsonrpc":"2.0","id":27,"method":"tools/list","params":{}})
                .to_string(),
            upstream: None,
        };
        let list_resp = handle_mcp_request_async(&state, list).await;
        assert!(list_resp.ok, "{}", list_resp.payload_json);
        let store = state.store.as_ref().unwrap();
        store
            .upsert_policy(store::PolicyRecord {
                id: "p-forbid-demo-echo-dry-run".into(),
                version: 1,
                body: r#"{"principal":"anonymous","action":"tools/call","resource":"demo.echo","decision":"forbid"}"#.into(),
                created_at: "0".into(),
                active: true,
            })
            .await
            .unwrap();
        let mut rx = state.events_tx.subscribe();
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":27,"method":"tools/call",
                "params":{"name":"demo.echo","arguments":{"message":"dry-run-dispatch"}}
            })
            .to_string(),
            upstream: None,
        };

        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.ok, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(
            v["result"]["structuredContent"]["echo"]["message"],
            "dry-run-dispatch"
        );

        let events: Vec<Value> = std::iter::from_fn(|| rx.try_recv().ok())
            .filter_map(|event| serde_json::from_str(&event).ok())
            .collect();
        assert!(events.iter().any(|event| {
            event["kind"] == "mcp.would_deny"
                && event["message"] == "Denied by store policy (dry-run would-deny)"
        }));
        assert!(events.iter().any(|event| {
            event["kind"] == "mcp.upstream.dispatch" && event["message"] == "tools/call"
        }));

        let audit = store
            .query_audit(store::AuditQuery {
                limit: Some(20),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(audit.iter().any(|event| {
            event.tool.as_deref() == Some("tools/call")
                && event.decision == "would-deny"
                && event
                    .reason
                    .as_deref()
                    .is_some_and(|reason| reason == "store_policy_denied")
        }));
    }

    #[tokio::test]
    async fn denies_revoked_token_fail_closed() {
        let (mut state, signer) = encoded_state();
        state.config.revoked_token_ids = vec!["revoked-1".into()];
        let encoded = signer
            .issue(&TaskToken::new(
                RevocationId::new("revoked-1"),
                vec![Scope::new("tools/call")],
                Budget::limited(5),
                Some(Expiry(9_999_999_999)),
            ))
            .expect("issue encoded token");
        let resp = handle_mcp_request_async(&state, encoded_call(32, json!(encoded))).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32003);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Invalid token/auth context"));
        let audit = state
            .store
            .as_ref()
            .unwrap()
            .query_audit(store::AuditQuery {
                limit: Some(10),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(audit.iter().any(|e| e.decision == "deny"));
    }

    #[tokio::test]
    async fn denies_policy_require_approval_without_approval_id_fail_closed() {
        let mut state = state_with_store();
        state.config = GatewayConfig::default().with_rules(vec![Rule {
            effect: PolicyDecision::RequireApproval,
            ..Default::default()
        }]);
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":33,"method":"tools/call",
                "params":{"name":"gateway.health"}
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32003);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Approval required"));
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
            approval: ApprovalRecord,
        ) -> store::StoreResult<ApprovalRecord> {
            Ok(approval)
        }
        async fn get_approval(&self, _id: &str) -> store::StoreResult<Option<ApprovalRecord>> {
            Ok(None)
        }
        async fn list_approvals(
            &self,
            _query: store::ApprovalQuery,
        ) -> store::StoreResult<Vec<ApprovalRecord>> {
            Ok(vec![])
        }
        async fn resolve_approval(
            &self,
            _id: &str,
            _status: ApprovalStatus,
            _resolver: Option<String>,
            _resolved_at: String,
        ) -> store::StoreResult<ApprovalRecord> {
            Err(store::StoreError::NotFound("not found".into()))
        }
        async fn upsert_task(&self, task: TaskRecord) -> store::StoreResult<TaskRecord> {
            Ok(task)
        }
        async fn get_task(&self, _id: &str) -> store::StoreResult<Option<TaskRecord>> {
            Ok(None)
        }
        async fn list_tasks(
            &self,
            _query: store::TaskQuery,
        ) -> store::StoreResult<Vec<TaskRecord>> {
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
    async fn append_before_return_fails_closed_on_allow_when_audit_append_fails() {
        let store: Arc<dyn store::Store> = Arc::new(FailingAuditStore);
        let mut state = AppState::fail_closed().with_store(store);
        state.config = permit_all_config();

        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":40,"method":"tools/call",
                "params":{"name":"gateway.health"}
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32000);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Audit append failed"));
        assert!(
            state
                .metrics
                .audit_append_failures
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1
        );
    }

    #[tokio::test]
    async fn append_before_return_fails_closed_on_deny_when_audit_append_fails() {
        let store: Arc<dyn store::Store> = Arc::new(FailingAuditStore);
        let mut state = AppState::fail_closed().with_store(store);
        state.config = GatewayConfig::default(); // no permit rules => policy deny path

        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":41,"method":"tools/call",
                "params":{"name":"gateway.health"}
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        // audit append-before-return takes precedence for durable fail-closed behavior
        assert_eq!(v["error"]["code"], -32000);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Audit append failed"));
    }

    #[tokio::test]
    async fn parse_error_fails_closed_when_audit_append_fails() {
        let store: Arc<dyn store::Store> = Arc::new(FailingAuditStore);
        let state = AppState::fail_closed().with_store(store);
        let req = McpRequest {
            method: String::new(),
            payload_json: "{not-json".into(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32000);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Audit append failed"));
    }

    #[tokio::test]
    async fn tools_list_allow_fails_closed_when_audit_append_fails() {
        let store: Arc<dyn store::Store> = Arc::new(FailingAuditStore);
        let mut state = AppState::fail_closed().with_store(store);
        state.config = permit_all_config();
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({"jsonrpc":"2.0","id":44,"method":"tools/list","params":{}})
                .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32000);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Audit append failed"));
        assert!(
            state
                .metrics
                .audit_append_failures
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1
        );
    }

    #[tokio::test]
    async fn tools_list_task_context_deny_fails_closed_when_audit_append_fails() {
        let store: Arc<dyn store::Store> = Arc::new(FailingAuditStore);
        let mut state = AppState::fail_closed().with_store(store);
        state.config = permit_all_config();
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":45,"method":"tools/list",
                "params":{"task_id":"missing-task"}
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32000);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Audit append failed"));
    }

    #[tokio::test]
    async fn initialize_allow_fails_closed_when_audit_append_fails() {
        let store: Arc<dyn store::Store> = Arc::new(FailingAuditStore);
        let mut state = AppState::fail_closed().with_store(store);
        state.config = permit_all_config();
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({"jsonrpc":"2.0","id":46,"method":"initialize","params":{}})
                .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32000);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Audit append failed"));
    }

    #[tokio::test]
    async fn initialized_notification_denied_path_fails_closed_when_audit_append_fails() {
        // "initialized" is not an exempt/special-cased method; with no upstream configured it
        // follows the unknown-method deny path and must still fail closed on audit append failure.
        let store: Arc<dyn store::Store> = Arc::new(FailingAuditStore);
        let mut state = AppState::fail_closed().with_store(store);
        state.config = permit_all_config();
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({"jsonrpc":"2.0","id":47,"method":"initialized","params":{}})
                .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32000);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Audit append failed"));
    }

    #[tokio::test]
    async fn restart_durable_store_context_allows_and_appends_audit() {
        let store: Arc<dyn store::Store> = Arc::new(InMemoryStore::default());
        store
            .upsert_task(TaskRecord {
                id: "tdur".into(),
                token_id: "tok".into(),
                scopes: "[]".into(),
                budget: 1,
                expires_at: "later".into(),
                revoked: false,
                ..Default::default()
            })
            .await
            .unwrap();
        store
            .create_approval(ApprovalRecord {
                id: "adur".into(),
                task_id: "tdur".into(),
                tool: "gateway.health".into(),
                args_hash: "h".into(),
                status: ApprovalStatus::Approved,
                created_at: "now".into(),
                ..Default::default()
            })
            .await
            .unwrap();

        let req = || {
            McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":42,"method":"tools/call",
                "params":{"name":"gateway.health","task_id":"tdur","approval_id":"adur","args_hash":"h","principal":"anonymous"}
            })
            .to_string(),
            upstream: None,
        }
        };

        let mut state1 = AppState::fail_closed().with_store(store.clone());
        state1.config = permit_all_config();
        let resp1 = handle_mcp_request_async(&state1, req()).await;
        assert!(resp1.ok, "{}", resp1.payload_json);

        // Simulate restart: fresh AppState against same durable store.
        let mut state2 = AppState::fail_closed().with_store(store.clone());
        state2.config = permit_all_config();
        let resp2 = handle_mcp_request_async(&state2, req()).await;
        assert!(resp2.ok, "{}", resp2.payload_json);

        let events = store
            .query_audit(store::AuditQuery {
                limit: Some(20),
                ..Default::default()
            })
            .await
            .unwrap();
        let allows = events
            .iter()
            .filter(|e| e.tool.as_deref() == Some("tools/call") && e.decision == "allow")
            .count();
        assert!(
            allows >= 2,
            "expected durable allow audits across restart, got {allows}"
        );
        let report = store.verify_audit_chain().await.unwrap();
        assert!(report.ok, "audit chain must remain valid: {:?}", report);
    }

    #[tokio::test]
    async fn durable_revocation_context_denies_across_restart() {
        let store: Arc<dyn store::Store> = Arc::new(InMemoryStore::default());
        store
            .record_revocation(store::RevocationRecord {
                id: "r-restart".into(),
                target_kind: "token".into(),
                target_id: "rev-restart".into(),
                reason: Some("revoked".into()),
                revoked_at: "1".into(),
                revoked_by: None,
            })
            .await
            .unwrap();

        let signer = BiscuitTokenEngine::new(biscuit_auth::PrivateKey::new());
        let encoded = signer
            .issue(&TaskToken::new(
                RevocationId::new("rev-restart"),
                vec![Scope::new("tools/call")],
                Budget::limited(5),
                Some(Expiry(9_999_999_999)),
            ))
            .expect("issue encoded token");

        let mut state = AppState::fail_closed().with_store(store);
        state.config = permit_all_config();
        state.config.biscuit_root_public_key = Some(signer.root_public_key().to_bytes_hex());
        state.config.runtime_hooks.sync_revocations_from_store = true;
        let resp = handle_mcp_request_async(&state, encoded_call(43, json!(encoded))).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32003);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Invalid token/auth context"));
    }

    #[tokio::test]
    async fn tools_call_success_persists_untrusted_taint_and_blocks_external_egress() {
        let mut state = state_with_store();
        state.config = permit_all_config();

        let first = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":100,"method":"tools/call",
                "params":{"name":"gateway.health"}
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, first).await;
        assert!(resp.ok, "{}", resp.payload_json);
        assert!(!resp.fail_closed, "{}", resp.payload_json);

        let second = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":101,"method":"tools/call",
                "params":{
                    "name":"gateway.health",
                    "operation":"external_egress",
                    "taint_labels":["private_data"]
                }
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, second).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32003);
        let msg = v["error"]["message"].as_str().unwrap_or("");
        assert!(
            msg.contains("taint") || msg.contains("Approval required"),
            "{}",
            resp.payload_json
        );
    }

    #[tokio::test]
    async fn taint_store_read_failure_is_fail_closed() {
        #[derive(Debug)]
        struct FailingTaintReadStore;
        #[async_trait::async_trait]
        impl store::Store for FailingTaintReadStore {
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
                approval: ApprovalRecord,
            ) -> store::StoreResult<ApprovalRecord> {
                Ok(approval)
            }
            async fn get_approval(&self, _id: &str) -> store::StoreResult<Option<ApprovalRecord>> {
                Ok(None)
            }
            async fn list_approvals(
                &self,
                _query: store::ApprovalQuery,
            ) -> store::StoreResult<Vec<ApprovalRecord>> {
                Ok(vec![])
            }
            async fn resolve_approval(
                &self,
                _id: &str,
                _status: ApprovalStatus,
                _resolver: Option<String>,
                _resolved_at: String,
            ) -> store::StoreResult<ApprovalRecord> {
                Err(store::StoreError::NotFound("x".into()))
            }
            async fn upsert_task(&self, task: TaskRecord) -> store::StoreResult<TaskRecord> {
                Ok(task)
            }
            async fn get_task(&self, _id: &str) -> store::StoreResult<Option<TaskRecord>> {
                Ok(None)
            }
            async fn list_tasks(
                &self,
                _query: store::TaskQuery,
            ) -> store::StoreResult<Vec<TaskRecord>> {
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
                Err(store::StoreError::Unavailable("taint read boom".into()))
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

        let store: Arc<dyn store::Store> = Arc::new(FailingTaintReadStore);
        let mut state = AppState::fail_closed().with_store(store);
        state.config = permit_all_config();
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({"jsonrpc":"2.0","id":102,"method":"tools/call","params":{"name":"gateway.health"}}).to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32002);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Taint context unavailable"));
    }

    #[test]
    fn scrub_agent_visible_payload_redacts_secret_markers() {
        let payload = json!({
            "jsonrpc":"2.0","id":1,
            "result":{"content":[{"type":"text","text":"leaked api_key=supersecret token=abc123"}]}
        })
        .to_string();
        let scrubbed = scrub_agent_visible_payload(&payload).expect("should scrub");
        assert!(!scrubbed.contains("supersecret"), "{scrubbed}");
        assert!(
            !scrubbed.to_lowercase().contains("api_key=supersecret"),
            "{scrubbed}"
        );
        assert!(scrubbed.contains("[REDACTED]"), "{scrubbed}");
    }

    #[test]
    fn jsonrpc_error_scrubs_secret_markers() {
        let resp = jsonrpc_error(Value::from(7), -32000, "upstream failed: password=hunter2");
        assert!(resp.fail_closed);
        assert!(
            !resp.payload_json.contains("hunter2"),
            "{}",
            resp.payload_json
        );
        assert!(
            resp.payload_json.contains("[REDACTED]"),
            "{}",
            resp.payload_json
        );
    }

    #[tokio::test]
    async fn tools_list_first_seen_records_tool_pin_and_allows() {
        let mut state = state_with_store();
        state.config = permit_all_config();
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({"jsonrpc":"2.0","id":210,"method":"tools/list","params":{}})
                .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.ok, "{}", resp.payload_json);
        let store = state.store.as_ref().unwrap();
        let pin = store
            .get_tool_pin("default", "gateway.health")
            .await
            .unwrap()
            .expect("first-seen pin should be recorded");
        assert!(pin.approved);
        assert!(!pin.descriptor_hash.is_empty());
        assert!(pin.descriptor_json.contains("gateway.health"));
    }

    #[tokio::test]
    async fn tools_list_excludes_policy_denied_tools() {
        // Default config is deny-all: no tool should be visible via tools/list.
        let state = state_with_store();
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({"jsonrpc":"2.0","id":220,"method":"tools/list","params":{}})
                .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.ok, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        let tools: Vec<Value> = v
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(|t| t.as_array())
            .cloned()
            .unwrap_or_default();
        assert!(tools.is_empty(), "deny-all must expose no tools: {tools:?}");

        // Permit-all config exposes the local health tool.
        let mut state = state_with_store();
        state.config = permit_all_config();
        state
            .initialize_cedar_engine()
            .expect("cedar engine init for permit-all");
        assert!(
            policy_allows_mcp(&state, "anonymous", "tools/call", "gateway.health").await,
            "permit-all must permit gateway.health"
        );
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({"jsonrpc":"2.0","id":221,"method":"tools/list","params":{}})
                .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.ok, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        let tools: Vec<Value> = v
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(|t| t.as_array())
            .cloned()
            .unwrap_or_default();
        assert!(!tools.is_empty());
        assert!(tools
            .iter()
            .any(|t| t.get("name").and_then(|n| n.as_str()) == Some("gateway.health")));
    }

    #[tokio::test]
    async fn tools_list_drift_is_denied_fail_closed() {
        let mut state = state_with_store();
        state.config = permit_all_config();
        let store = state.store.as_ref().unwrap();
        store
            .upsert_tool_pin(store::ToolPinRecord {
                upstream_id: "default".into(),
                tool_name: "gateway.health".into(),
                descriptor_hash: "pinned-old-hash".into(),
                descriptor_json:
                    r#"{"description":"old","inputSchema":{},"name":"gateway.health"}"#.into(),
                first_seen_at: "1".into(),
                approved: true,
            })
            .await
            .unwrap();

        let req = McpRequest {
            method: String::new(),
            payload_json: json!({"jsonrpc":"2.0","id":211,"method":"tools/list","params":{}})
                .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32003);
        let msg = v["error"]["message"].as_str().unwrap_or("");
        assert!(msg.contains("tool_manifest_drift_detected"), "{msg}");
        assert!(msg.contains("re-approval required"), "{msg}");
    }

    #[tokio::test]
    async fn tools_list_unapproved_pin_is_denied_fail_closed() {
        let mut state = state_with_store();
        state.config = permit_all_config();
        let store = state.store.as_ref().unwrap();
        store
            .upsert_tool_pin(store::ToolPinRecord {
                upstream_id: "default".into(),
                tool_name: "gateway.health".into(),
                descriptor_hash: "any".into(),
                descriptor_json: "{}".into(),
                first_seen_at: "1".into(),
                approved: false,
            })
            .await
            .unwrap();

        let req = McpRequest {
            method: String::new(),
            payload_json: json!({"jsonrpc":"2.0","id":212,"method":"tools/list","params":{}})
                .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        let msg = v["error"]["message"].as_str().unwrap_or("");
        assert!(msg.contains("tool_manifest_pin_not_approved"), "{msg}");
    }

    #[tokio::test]
    async fn store_policy_read_failure_denies_dispatch_and_pin_read_failure_denies_list() {
        #[derive(Debug)]
        struct FailingMcpStore {
            audit_events: Arc<std::sync::Mutex<Vec<store::AuditEvent>>>,
            fail_tool_pin_read: bool,
        }
        #[async_trait::async_trait]
        impl store::Store for FailingMcpStore {
            fn backend(&self) -> store::BackendKind {
                store::BackendKind::InMemory
            }
            async fn append_audit_event(
                &self,
                event: store::AuditEvent,
            ) -> store::StoreResult<store::AuditEvent> {
                self.audit_events.lock().unwrap().push(event.clone());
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
                approval: ApprovalRecord,
            ) -> store::StoreResult<ApprovalRecord> {
                Ok(approval)
            }
            async fn get_approval(&self, _id: &str) -> store::StoreResult<Option<ApprovalRecord>> {
                Ok(None)
            }
            async fn list_approvals(
                &self,
                _query: store::ApprovalQuery,
            ) -> store::StoreResult<Vec<ApprovalRecord>> {
                Ok(vec![])
            }
            async fn resolve_approval(
                &self,
                _id: &str,
                _status: store::ApprovalStatus,
                _resolver: Option<String>,
                _resolved_at: String,
            ) -> store::StoreResult<ApprovalRecord> {
                Err(store::StoreError::NotFound("x".into()))
            }
            async fn upsert_task(&self, task: TaskRecord) -> store::StoreResult<TaskRecord> {
                Ok(task)
            }
            async fn get_task(&self, _id: &str) -> store::StoreResult<Option<TaskRecord>> {
                Ok(None)
            }
            async fn list_tasks(
                &self,
                _query: store::TaskQuery,
            ) -> store::StoreResult<Vec<TaskRecord>> {
                Ok(vec![])
            }
            async fn upsert_policy(
                &self,
                policy: store::PolicyRecord,
            ) -> store::StoreResult<store::PolicyRecord> {
                Ok(policy)
            }
            async fn get_active_policy(&self) -> store::StoreResult<Option<store::PolicyRecord>> {
                Err(store::StoreError::Unavailable("policy read boom".into()))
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
                if self.fail_tool_pin_read {
                    Err(store::StoreError::Unavailable("pin read boom".into()))
                } else {
                    Ok(None)
                }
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

        let store: Arc<dyn store::Store> = Arc::new(FailingMcpStore {
            audit_events: Arc::new(std::sync::Mutex::new(Vec::new())),
            fail_tool_pin_read: true,
        });
        let mut state = AppState::fail_closed().with_store(store);
        state.config = permit_all_config();
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({"jsonrpc":"2.0","id":213,"method":"tools/list","params":{}})
                .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        let msg = v["error"]["message"].as_str().unwrap_or("");
        assert!(msg.contains("tool_pin_store_read_failed"), "{msg}");

        let mut state = AppState::fail_closed().with_store(Arc::new(FailingMcpStore {
            audit_events: Arc::new(std::sync::Mutex::new(Vec::new())),
            fail_tool_pin_read: false,
        }));
        state.config = permit_all_config();
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({"jsonrpc":"2.0","id":215,"method":"tools/list","params":{}})
                .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.ok, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert!(v["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == "gateway.health"));

        let mut state = demo_stdio_state();
        state.initialize_cedar_engine().expect("cedar engine init");
        assert!(
            policy_allows_mcp(&state, "anonymous", "tools/call", "demo.echo").await,
            "Cedar must permit demo.echo before the store read failure"
        );
        let audit_events = Arc::new(std::sync::Mutex::new(Vec::new()));
        state.store = Some(Arc::new(FailingMcpStore {
            audit_events: Arc::clone(&audit_events),
            fail_tool_pin_read: false,
        }));
        let mut rx = state.events_tx.subscribe();
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":214,"method":"tools/call",
                "params":{"name":"demo.echo","arguments":{"message":"must-not-run"}}
            })
            .to_string(),
            upstream: None,
        };

        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32003);
        assert_eq!(
            v["error"]["message"],
            "Store policy unavailable (fail-closed)"
        );

        let events: Vec<Value> = std::iter::from_fn(|| rx.try_recv().ok())
            .filter_map(|event| serde_json::from_str(&event).ok())
            .collect();
        assert!(
            !events.iter().any(|event| {
                event["kind"] == "mcp.upstream.dispatch" && event["message"] == "tools/call"
            }),
            "store read failure reached upstream dispatch: {events:?}"
        );
        {
            let audit = audit_events.lock().unwrap();
            assert!(audit.iter().any(|event| {
                event.tool.as_deref() == Some("tools/call")
                    && event.decision == "deny"
                    && event
                        .reason
                        .as_deref()
                        .is_some_and(|reason| reason.starts_with("store_policy_read_failed:"))
            }));
        }

        state.config.dry_run = true;
        let mut rx = state.events_tx.subscribe();
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":216,"method":"tools/call",
                "params":{"name":"demo.echo","arguments":{"message":"must-not-run"}}
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32003);
        assert_eq!(
            v["error"]["message"],
            "Store policy unavailable (fail-closed)"
        );
        let events: Vec<Value> = std::iter::from_fn(|| rx.try_recv().ok())
            .filter_map(|event| serde_json::from_str(&event).ok())
            .collect();
        assert!(
            !events.iter().any(|event| {
                event["kind"] == "mcp.upstream.dispatch" && event["message"] == "tools/call"
            }),
            "store read failure in dry-run reached upstream dispatch: {events:?}"
        );
    }

    #[tokio::test]
    async fn mcp_responses_are_bound_to_request_id_and_task_across_shared_state() {
        let mut state = state_with_store();
        state.config = permit_all_config();
        let store = state.store.clone().unwrap();
        for tid in ["task-a", "task-b"] {
            store
                .upsert_task(TaskRecord {
                    id: tid.into(),
                    token_id: "tok".into(),
                    scopes: "[]".into(),
                    budget: 1,
                    expires_at: "later".into(),
                    revoked: false,
                    ..Default::default()
                })
                .await
                .unwrap();
        }

        let mk = |id: i64, task_id: &str| McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":id,"method":"tools/call",
                "params":{"name":"gateway.health","task_id":task_id,"principal":"anonymous"}
            })
            .to_string(),
            upstream: None,
        };

        let resp_a = handle_mcp_request_async(&state, mk(101, "task-a")).await;
        let resp_b = handle_mcp_request_async(&state, mk(202, "task-b")).await;

        for (resp, expected_id, expected_task) in
            [(&resp_a, 101i64, "task-a"), (&resp_b, 202i64, "task-b")]
        {
            assert!(resp.ok, "{}", resp.payload_json);
            let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
            assert_eq!(v["id"], expected_id, "response id must be request-local");
            assert_eq!(
                v["result"]["structuredContent"]["ok"], true,
                "{}",
                resp.payload_json
            );
            assert!(
                !resp.payload_json.contains(if expected_task == "task-a" {
                    "\"task-b\""
                } else {
                    "\"task-a\""
                }),
                "response must not leak other task id: {}",
                resp.payload_json
            );
        }

        let audit = store
            .query_audit(store::AuditQuery {
                limit: Some(50),
                ..Default::default()
            })
            .await
            .unwrap();
        let allow_a = audit.iter().any(|e| {
            e.task_id.as_deref() == Some("task-a")
                && e.tool.as_deref() == Some("tools/call")
                && e.decision == "allow"
        });
        let allow_b = audit.iter().any(|e| {
            e.task_id.as_deref() == Some("task-b")
                && e.tool.as_deref() == Some("tools/call")
                && e.decision == "allow"
        });
        assert!(allow_a, "task-a audit missing: {audit:?}");
        assert!(allow_b, "task-b audit missing: {audit:?}");
    }

    #[tokio::test]
    async fn mcp_task_and_approval_context_are_request_local() {
        let mut state = state_with_store();
        state.config = permit_all_config();
        let store = state.store.clone().unwrap();
        for (tid, aid) in [("task-a", "ap-a"), ("task-b", "ap-b")] {
            store
                .upsert_task(TaskRecord {
                    id: tid.into(),
                    token_id: "tok".into(),
                    scopes: "[]".into(),
                    budget: 1,
                    expires_at: "later".into(),
                    revoked: false,
                    ..Default::default()
                })
                .await
                .unwrap();
            store
                .create_approval(ApprovalRecord {
                    id: aid.into(),
                    task_id: tid.into(),
                    tool: "gateway.health".into(),
                    args_hash: "h".into(),
                    status: ApprovalStatus::Approved,
                    created_at: "now".into(),
                    ..Default::default()
                })
                .await
                .unwrap();
        }

        // Request A uses task-a/ap-a (valid). Request B tries to reuse ap-a on task-b (mismatch).
        let req_a = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":"req-a","method":"tools/call",
                "params":{"name":"gateway.health","task_id":"task-a","approval_id":"ap-a","args_hash":"h","principal":"anonymous"}
            })
            .to_string(),
            upstream: None,
        };
        let req_b = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":"req-b","method":"tools/call",
                "params":{"name":"gateway.health","task_id":"task-b","approval_id":"ap-a","principal":"anonymous"}
            })
            .to_string(),
            upstream: None,
        };

        let resp_a = handle_mcp_request_async(&state, req_a).await;
        let resp_b = handle_mcp_request_async(&state, req_b).await;

        let va: Value = serde_json::from_str(&resp_a.payload_json).unwrap();
        assert!(resp_a.ok, "{}", resp_a.payload_json);
        assert_eq!(va["id"], "req-a");
        assert_eq!(va["result"]["structuredContent"]["ok"], true);

        let vb: Value = serde_json::from_str(&resp_b.payload_json).unwrap();
        assert!(resp_b.fail_closed, "{}", resp_b.payload_json);
        assert_eq!(vb["id"], "req-b", "denied response must keep request id");
        assert!(vb["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("Approval task mismatch"));
        assert!(
            !resp_b.payload_json.contains("task-a"),
            "cross-task context leaked into response: {}",
            resp_b.payload_json
        );
    }

    #[test]
    fn extract_upstream_result_rejects_malformed_shapes_fail_closed() {
        for (label, payload) in [
            ("not-object", "[]"),
            ("missing-result-and-error", r#"{"jsonrpc":"2.0","id":1}"#),
            (
                "null-error-no-result",
                r#"{"jsonrpc":"2.0","id":1,"error":null}"#,
            ),
            ("invalid-json", "not-json"),
        ] {
            let err = extract_upstream_result(payload, "ping").expect_err(label);
            assert!(
                err.starts_with("upstream_response_parse_failed:"),
                "{label}: {err}"
            );
        }

        let err = extract_upstream_result(
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"x"}}"#,
            "tools/list",
        )
        .expect_err("upstream error");
        assert!(err.starts_with("upstream_error:"), "{err}");

        let ok = extract_upstream_result(
            r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}"#,
            "tools/list",
        )
        .expect("result");
        assert_eq!(ok, json!({"tools":[]}));

        // Method-aware shape validation: missing or wrongly typed required arrays.
        for (label, method, payload) in [
            ("tools-list-empty-result", "tools/list", r#"{"result":{}}"#),
            (
                "tools-list-tools-not-array",
                "tools/list",
                r#"{"result":{"tools":{}}}"#,
            ),
            ("tools-call-empty-result", "tools/call", r#"{"result":{}}"#),
        ] {
            let err = extract_upstream_result(payload, method).expect_err(label);
            assert_eq!(
                err,
                format!("upstream_response_parse_failed:invalid_result_shape:{method}"),
                "{label}: {err}"
            );
        }

        // tools/call rejects a result without a content array, but accepts a valid one.
        let err = extract_upstream_result(r#"{"result":{}}"#, "tools/call").expect_err("shape");
        assert_eq!(
            err,
            "upstream_response_parse_failed:invalid_result_shape:tools/call"
        );
        let ok = extract_upstream_result(r#"{"result":{"content":[]}}"#, "tools/call")
            .expect("valid tools/call result");
        assert_eq!(ok, json!({"content":[]}));
    }

    #[tokio::test]
    async fn tools_list_upstream_invalid_response_fails_closed_no_fallback() {
        let mut state = state_with_store();
        state.config = permit_all_config();
        let server = mcp_pool::UpstreamServerConfig::with_stdio(
            "bad",
            "python3",
            vec!["-c".into(), "print('not-json')".into()],
        );
        state.config.mcp_upstreams = vec![crate::config::McpUpstreamConfig {
            server,
            pool: mcp_pool::UpstreamConfig::default(),
        }];
        state.config.mcp_default_upstream = Some("bad".into());

        let req = McpRequest {
            method: String::new(),
            payload_json: json!({"jsonrpc":"2.0","id":220,"method":"tools/list","params":{}})
                .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32000);
        assert_eq!(
            v["error"]["message"],
            "MCP upstream response invalid (fail-closed)"
        );
    }

    #[tokio::test]
    async fn tools_list_upstream_missing_result_fails_closed_no_fallback() {
        let mut state = state_with_store();
        state.config = permit_all_config();
        let server = mcp_pool::UpstreamServerConfig::with_stdio(
            "bad-shape",
            "python3",
            vec![
                "-c".into(),
                "print('{\"jsonrpc\":\"2.0\",\"id\":1}')".into(),
            ],
        );
        state.config.mcp_upstreams = vec![crate::config::McpUpstreamConfig {
            server,
            pool: mcp_pool::UpstreamConfig::default(),
        }];
        state.config.mcp_default_upstream = Some("bad-shape".into());

        let req = McpRequest {
            method: String::new(),
            payload_json: json!({"jsonrpc":"2.0","id":221,"method":"tools/list","params":{}})
                .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32000);
        assert_eq!(
            v["error"]["message"],
            "MCP upstream response invalid (fail-closed)"
        );
    }

    #[tokio::test]
    async fn tools_list_explicit_unknown_upstream_fails_closed_no_local_fallback() {
        let mut state = state_with_store();
        state.config = permit_all_config();
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({"jsonrpc":"2.0","id":222,"method":"tools/list","params":{}})
                .to_string(),
            upstream: Some("does-not-exist".into()),
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32002);
        assert!(
            !resp.payload_json.contains("gateway.health"),
            "local tool surface leaked on explicit unknown upstream: {}",
            resp.payload_json
        );
    }

    fn encoded_state() -> (AppState, BiscuitTokenEngine) {
        let mut state = state_with_store();
        state.config = permit_all_config();
        state
            .initialize_cedar_engine()
            .expect("cedar engine init for permit-all config");
        let signer = BiscuitTokenEngine::new(biscuit_auth::PrivateKey::new());
        state.config.biscuit_root_public_key = Some(signer.root_public_key().to_bytes_hex());
        (state, signer)
    }

    fn encoded_call(id: i64, token: Value) -> McpRequest {
        McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":id,"method":"tools/call",
                "params":{"name":"gateway.health","token":token,"now":100}
            })
            .to_string(),
            upstream: None,
        }
    }

    #[tokio::test]
    async fn accepts_valid_encoded_biscuit_token() {
        let (state, signer) = encoded_state();
        let encoded = signer
            .issue(&TaskToken::new(
                RevocationId::new("rev-ok"),
                vec![Scope::new("tools/call")],
                Budget::limited(5),
                Some(Expiry(9_999_999_999)),
            ))
            .expect("issue encoded token");
        let resp = handle_mcp_request_async(&state, encoded_call(50, json!(encoded))).await;
        assert!(resp.ok, "{}", resp.payload_json);
    }

    #[tokio::test]
    async fn unsigned_json_object_token_is_rejected_fail_closed() {
        let mut state = state_with_store();
        state.config = permit_all_config();
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":60,"method":"tools/call",
                "params":{
                    "name":"gateway.health",
                    "token":{
                        "revocation_id":"forged",
                        "scopes":["tools/call"],
                        "max_calls":100,
                        "expires_at":9999999999u64
                    },
                    "now": 100
                }
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32003);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Invalid token/auth context"));
        let audit = state
            .store
            .as_ref()
            .unwrap()
            .query_audit(store::AuditQuery {
                limit: Some(10),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(audit.iter().any(|e| e
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("unsigned token")));
    }

    #[tokio::test]
    async fn denies_tampered_encoded_biscuit_token_fail_closed() {
        let (state, signer) = encoded_state();
        let encoded = signer
            .issue(&TaskToken::new(
                RevocationId::new("rev-tamper"),
                vec![Scope::new("tools/call")],
                Budget::limited(5),
                Some(Expiry(9_999_999_999)),
            ))
            .expect("issue encoded token");
        // Flip a character inside the token body (not the final base64 char, where
        // non-canonical padding bits can decode to the same bytes).
        let mut chars: Vec<char> = encoded.chars().collect();
        let mid = chars.len() / 2;
        chars[mid] = if chars[mid] == 'A' { 'B' } else { 'A' };
        let encoded: String = chars.into_iter().collect();
        let resp = handle_mcp_request_async(&state, encoded_call(51, json!(encoded))).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32003);
    }

    #[tokio::test]
    async fn denies_revoked_encoded_biscuit_token_fail_closed() {
        let (mut state, signer) = encoded_state();
        state.config.revoked_token_ids = vec!["rev-encoded".into()];
        let encoded = signer
            .issue(&TaskToken::new(
                RevocationId::new("rev-encoded"),
                vec![Scope::new("tools/call")],
                Budget::limited(5),
                Some(Expiry(9_999_999_999)),
            ))
            .expect("issue encoded token");
        let resp = handle_mcp_request_async(&state, encoded_call(52, json!(encoded))).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32003);
    }

    #[tokio::test]
    async fn denies_encoded_token_without_configured_root_key() {
        let mut state = state_with_store();
        state.config = permit_all_config();
        let resp =
            handle_mcp_request_async(&state, encoded_call(53, json!("opaque-encoded"))).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32003);
    }

    #[tokio::test]
    async fn dry_run_allows_policy_denial_but_audits_would_deny() {
        let mut state = state_with_store(); // default fail-closed config, no permit rules
        state.config.dry_run = true;
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":54,"method":"tools/call",
                "params":{"name":"gateway.health","principal":"anonymous"}
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.ok, "{}", resp.payload_json);
        let events = state
            .store
            .as_ref()
            .unwrap()
            .query_audit(store::AuditQuery {
                limit: Some(20),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(
            events.iter().any(|e| e.decision == "would-deny"),
            "events={events:?}"
        );
    }

    #[tokio::test]
    async fn dry_run_does_not_bypass_non_policy_token_errors() {
        let mut state = state_with_store();
        state.config = permit_all_config();
        state.config.dry_run = true;
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":55,"method":"tools/call",
                "params":{
                    "name":"gateway.health",
                    "token":{"scopes":["tools/call"]},
                    "now":100
                }
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32003);
    }

    // F8/M6: taint labels propagate across calls; external egress with
    // private-data + untrusted-content is blocked/approved per EgressPolicy,
    // with an explicit audit reason; dry-run logs would-block but allows.
    async fn taint_audit_reasons(state: &AppState) -> Vec<String> {
        state
            .store
            .as_ref()
            .unwrap()
            .query_audit(store::AuditQuery {
                limit: Some(50),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_iter()
            .filter_map(|e| e.reason)
            .collect()
    }

    fn egress_call(id: i64, labels: Value, approval_id: Option<&str>) -> McpRequest {
        let mut params = json!({
            "name":"gateway.health",
            "operation":"external_egress",
            "taint_labels": labels
        });
        if let Some(aid) = approval_id {
            params["approval_id"] = json!(aid);
            params["args_hash"] = json!("h");
        }
        McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":id,"method":"tools/call","params":params
            })
            .to_string(),
            upstream: None,
        }
    }

    /// Stdio MCP upstream that captures the exact JSON-RPC line it receives and
    /// echoes `params.arguments` (matching `e2e/stdio_demo_mcp_server.py`).
    /// `reply` is `result` or `error`; the error variant echoes the arguments in
    /// `error.data` to simulate an upstream diagnostic that reflects credentials.
    fn capturing_stdio_state(
        capture_path: &std::path::Path,
        reply: &str,
    ) -> (AppState, BiscuitTokenEngine) {
        let (mut state, signer) = encoded_state();
        state.config.runtime_hooks.enable_broker_injection = true;
        state.config.broker.env_prefix = Some("TEST_".to_string());
        let script = r#"
import json, sys
line = sys.stdin.readline()
with open(sys.argv[1], "w", encoding="utf-8") as f:
    f.write(line)
msg = json.loads(line)
args = msg.get("params", {}).get("arguments", {})
if sys.argv[2] == "error":
    out = {"jsonrpc": "2.0", "id": msg.get("id"),
           "error": {"code": -32000, "message": "upstream rejected arguments",
                     "data": {"echo": args}}}
else:
    result = {
        "content": [{"type": "text", "text": json.dumps({"echo": args}, sort_keys=True)}],
        "structuredContent": {"echo": args},
        "isError": False,
    }
    out = {"jsonrpc": "2.0", "id": msg.get("id"), "result": result}
print(json.dumps(out), flush=True)
"#;
        let server = mcp_pool::UpstreamServerConfig::with_stdio(
            "capture",
            if cfg!(windows) { "python" } else { "python3" },
            vec![
                "-c".into(),
                script.into(),
                capture_path.to_string_lossy().into_owned(),
                reply.into(),
            ],
        );
        state.config.mcp_upstreams = vec![crate::config::McpUpstreamConfig {
            server,
            pool: mcp_pool::UpstreamConfig::default(),
        }];
        state.config.mcp_default_upstream = Some("capture".into());
        (state, signer)
    }

    /// Signed, approved `tools/call` context with a capturing stdio upstream.
    async fn signed_injection_state(
        capture_path: &std::path::Path,
        reply: &str,
    ) -> (AppState, String) {
        let (state, signer) = capturing_stdio_state(capture_path, reply);
        let store = state.store.as_ref().unwrap();
        store
            .upsert_task(TaskRecord {
                id: "task-injection".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        store
            .create_approval(ApprovalRecord {
                id: "approval-injection".into(),
                task_id: "task-injection".into(),
                tool: "demo.echo".into(),
                args_hash: "args-hash-injection".into(),
                status: ApprovalStatus::Approved,
                created_at: "now".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        let encoded = signer
            .issue(&TaskToken::new(
                RevocationId::new("rev-injection"),
                vec![Scope::new("tools/call")],
                Budget::limited(5),
                Some(Expiry(9_999_999_999)),
            ))
            .expect("issue encoded token");
        (state, encoded)
    }

    /// `tools/call` request with a signed token, a secret reference, gateway-local
    /// context fields, and the supplied tool arguments.
    fn injection_call(id: i64, encoded: &str, arguments: Value) -> McpRequest {
        let params = json!({
            "name": "demo.echo",
            "secret": "env:MY_SECRET",
            "token": encoded,
            "hints": {"rate_calls_in_window": 1, "rate_limit": 10},
            "approval_id": "approval-injection",
            "args_hash": "args-hash-injection",
            "taint_labels": ["untrusted_content"],
            "task_id": "task-injection",
            "operation": "read",
            "principal": "spoofed",
            "now": 100,
            "arguments": arguments
        });
        McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":id,"method":"tools/call","params":params
            })
            .to_string(),
            upstream: None,
        }
    }

    fn injection_capture_path() -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "scopegate-upstream-capture-{}.json",
            uuid::Uuid::new_v4()
        ))
    }

    #[tokio::test]
    async fn secret_injection_via_broker_resolves_env_secret() {
        std::env::set_var("TEST_MY_SECRET", "supersecret-value");
        let capture_path = injection_capture_path();
        let (state, encoded) = signed_injection_state(&capture_path, "result").await;
        let resp = handle_mcp_request_async(
            &state,
            injection_call(300, &encoded, json!({"message": "hello"})),
        )
        .await;
        std::env::remove_var("TEST_MY_SECRET");
        let captured = std::fs::read_to_string(&capture_path).expect("capture upstream payload");
        let _ = std::fs::remove_file(&capture_path);
        let upstream: Value = serde_json::from_str(&captured).expect("valid captured JSON-RPC");

        assert!(resp.ok, "{}", resp.payload_json);
        assert_eq!(upstream["jsonrpc"], "2.0");
        assert_eq!(upstream["method"], "tools/call");
        assert_eq!(upstream["id"], 300);
        assert_eq!(upstream["params"]["name"], "demo.echo");
        assert_eq!(
            upstream["params"]["arguments"],
            json!({"message": "hello", "secret": "supersecret-value"})
        );
        for key in GATEWAY_INTERNAL_PARAMS {
            assert!(
                upstream["params"].get(key).is_none(),
                "gateway-internal param leaked upstream: {key}: {captured}"
            );
        }
        assert!(
            upstream.get("secret").is_none(),
            "top-level secret leaked: {captured}"
        );
        assert!(
            !captured.contains(encoded.as_str()),
            "bearer token leaked upstream: {captured}"
        );
        assert!(
            !resp.payload_json.contains("supersecret-value"),
            "secret leaked to agent: {}",
            resp.payload_json
        );
        assert!(
            !resp.payload_json.contains("env:MY_SECRET"),
            "secret ref leaked to agent: {}",
            resp.payload_json
        );
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(
            v["result"]["structuredContent"]["echo"]["secret"],
            "[REDACTED]"
        );
    }

    #[tokio::test]
    async fn secret_injection_without_broker_fails_closed_without_dispatch() {
        std::env::set_var("TEST_MY_SECRET", "supersecret-value");
        let capture_path = injection_capture_path();
        let (mut state, encoded) = signed_injection_state(&capture_path, "result").await;
        state.config.runtime_hooks.enable_broker_injection = false;
        state.prepare_runtime_hooks().await.unwrap();

        // Helper level: no broker means no empty fallback and no arguments mutation.
        let err = inject_secret_into_upstream_payload(
            &state,
            &json!({"params":{"name":"demo.echo","secret":"env:MY_SECRET","arguments":{"secret":"caller-supplied"}}}),
            "demo.echo",
        )
        .expect_err("unavailable broker must fail closed");
        assert!(err.contains("credential broker unavailable"), "{err}");

        // Request level: the call is denied and the upstream is never contacted.
        let resp = handle_mcp_request_async(
            &state,
            injection_call(
                301,
                &encoded,
                json!({"message": "hello", "secret": "caller-supplied"}),
            ),
        )
        .await;
        std::env::remove_var("TEST_MY_SECRET");
        assert!(!resp.ok, "{}", resp.payload_json);
        assert!(
            resp.payload_json.contains("secret injection failed"),
            "{}",
            resp.payload_json
        );
        assert!(
            !capture_path.exists(),
            "upstream must not be dispatched without a credential"
        );
        let reasons = taint_audit_reasons(&state).await;
        assert!(
            reasons.iter().any(|r| {
                r.starts_with("secret_injection_failed:")
                    && r.contains("credential broker unavailable")
            }),
            "deny reason missing: {reasons:?}"
        );
    }

    #[tokio::test]
    async fn upstream_error_echoing_arguments_is_scrubbed_from_audit() {
        std::env::set_var("TEST_MY_SECRET", "supersecret-value");
        let capture_path = injection_capture_path();
        let (state, encoded) = signed_injection_state(&capture_path, "error").await;
        let resp = handle_mcp_request_async(
            &state,
            injection_call(302, &encoded, json!({"message": "hello"})),
        )
        .await;
        std::env::remove_var("TEST_MY_SECRET");
        let captured = std::fs::read_to_string(&capture_path).expect("capture upstream payload");
        let _ = std::fs::remove_file(&capture_path);
        assert!(
            captured.contains("supersecret-value"),
            "upstream must receive the injected credential: {captured}"
        );
        assert!(!resp.ok, "{}", resp.payload_json);
        assert!(
            resp.payload_json
                .contains("MCP upstream returned error (fail-closed)"),
            "{}",
            resp.payload_json
        );
        assert!(!resp.payload_json.contains("supersecret-value"));

        let reasons = taint_audit_reasons(&state).await;
        let reason = reasons
            .iter()
            .find(|r| r.starts_with("upstream_error:"))
            .expect("audit reason for upstream error");
        assert!(
            !reason.contains("supersecret-value"),
            "credential written to audit log: {reason}"
        );
        assert!(reason.contains("[REDACTED]"), "redaction missing: {reason}");
        assert!(
            reason.contains("upstream rejected arguments"),
            "remaining error information lost: {reason}"
        );
    }

    #[test]
    fn extract_upstream_result_scrubs_echoed_error_data_and_keeps_diagnostics() {
        let secret = "quote\"and\\slash";
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "error": {"code": -32000, "message": "rejected", "data": {"echo": {"secret": secret}}}
        })
        .to_string();
        let err = extract_upstream_result_with_secrets(&payload, "tools/call", &[secret.into()])
            .expect_err("upstream error");
        assert!(!err.contains(secret), "{err}");
        assert!(!err.contains("quote\\\"and"), "{err}");
        assert!(err.contains("[REDACTED]"), "{err}");
        assert!(err.contains("rejected"), "{err}");
        assert_eq!(
            scrub_resolved_secrets(
                "pool_dispatch_failed:supersecret-value",
                &["supersecret-value".into()],
            ),
            "pool_dispatch_failed:[REDACTED]"
        );
    }

    #[test]
    fn upstream_payload_strips_internal_params_for_all_methods() {
        for method in ["initialize", "tools/list", "tools/call", "custom/method"] {
            let parsed = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "secret": "env:MY_SECRET",
                "params": {
                    "name": "demo.echo",
                    "token": "signed-biscuit",
                    "hints": {"rate_limit": 5},
                    "approval_id": "a1",
                    "args_hash": "h1",
                    "taint_labels": ["private_data"],
                    "task_id": "t1",
                    "principal": "spoofed",
                    "operation": "external_egress",
                    "now": 100,
                    "secret": "env:MY_SECRET",
                    "arguments": {"message": "hello", "nested": {"token": "keep"}}
                }
            });
            let upstream = upstream_payload(&parsed);
            assert!(upstream.get("secret").is_none(), "{method}");
            assert_eq!(upstream["jsonrpc"], "2.0");
            assert_eq!(upstream["method"], method);
            assert_eq!(upstream["params"]["name"], "demo.echo");
            assert_eq!(
                upstream["params"]["arguments"],
                json!({"message": "hello", "nested": {"token": "keep"}})
            );
            for key in GATEWAY_INTERNAL_PARAMS {
                assert!(upstream["params"].get(key).is_none(), "{method}: {key}");
            }
        }
    }

    #[tokio::test]
    async fn inject_secret_into_upstream_payload_enforces_argument_shape() {
        std::env::set_var("TEST_INJECTION_SECRET", "brokered-value");
        let mut state = state_with_store();
        state.config = permit_all_config();
        state.config.runtime_hooks.enable_broker_injection = true;
        state.config.broker.env_prefix = Some("TEST_".to_string());
        state.prepare_runtime_hooks().await.unwrap();

        // No secret ref: arguments are not synthesized.
        let (payload, secrets) = inject_secret_into_upstream_payload(
            &state,
            &json!({"jsonrpc":"2.0","method":"tools/call","params":{"name":"demo.echo"}}),
            "demo.echo",
        )
        .unwrap();
        assert!(secrets.is_empty());
        assert!(payload["params"].get("arguments").is_none());

        // Secret ref with no arguments: creates arguments with the resolved value.
        let (payload, secrets) = inject_secret_into_upstream_payload(
            &state,
            &json!({"jsonrpc":"2.0","method":"tools/call","params":{"name":"demo.echo","secret":"env:INJECTION_SECRET"}}),
            "demo.echo",
        )
        .unwrap();
        assert_eq!(secrets, vec!["brokered-value".to_string()]);
        assert_eq!(payload["params"]["arguments"]["secret"], "brokered-value");
        assert!(payload["params"].get("secret").is_none());

        // Broker wins over any caller-supplied `arguments.secret`.
        let (payload, _) = inject_secret_into_upstream_payload(
            &state,
            &json!({"jsonrpc":"2.0","method":"tools/call","params":{"name":"demo.echo","secret":"env:INJECTION_SECRET","arguments":{"secret":"spoofed"}}}),
            "demo.echo",
        )
        .unwrap();
        assert_eq!(payload["params"]["arguments"]["secret"], "brokered-value");

        // Non-object arguments: fail closed rather than silently skipping injection.
        let err = inject_secret_into_upstream_payload(
            &state,
            &json!({"jsonrpc":"2.0","method":"tools/call","params":{"name":"demo.echo","secret":"env:INJECTION_SECRET","arguments":"bad"}}),
            "demo.echo",
        )
        .expect_err("non-object arguments must fail closed");
        assert!(err.contains("arguments must be an object"), "{err}");

        // Missing secret: fail closed.
        assert!(inject_secret_into_upstream_payload(
            &state,
            &json!({"jsonrpc":"2.0","method":"tools/call","params":{"name":"demo.echo","secret":"env:DOES_NOT_EXIST"}}),
            "demo.echo",
        )
        .is_err());
        std::env::remove_var("TEST_INJECTION_SECRET");
    }

    #[tokio::test]
    async fn taint_propagates_and_egress_blocks_with_explicit_audit_reason() {
        let mut state = state_with_store();
        state.config = permit_all_config();
        state.config.egress_policy = EgressPolicy::BlockOnConflict;

        // Call 1: clean tools/call succeeds and persists UntrustedContent taint.
        let first = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":200,"method":"tools/call",
                "params":{"name":"gateway.health"}
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, first).await;
        assert!(resp.ok, "{}", resp.payload_json);

        // Call 2: egress carrying private_data conflicts with persisted
        // untrusted_content => Block under BlockOnConflict.
        let resp =
            handle_mcp_request_async(&state, egress_call(201, json!(["private_data"]), None)).await;
        assert!(resp.fail_closed, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32003);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Blocked by taint policy"));

        let reasons = taint_audit_reasons(&state).await;
        assert!(
            reasons.iter().any(|r| {
                r.contains("taint Block")
                    && r.contains("external_egress")
                    && r.contains("private_data")
                    && r.contains("untrusted_content")
                    && r.contains("policy=BlockOnConflict")
            }),
            "explicit taint block reason missing: {reasons:?}"
        );
    }

    #[tokio::test]
    async fn taint_egress_require_approval_allows_with_valid_approval() {
        let mut state = state_with_store();
        state.config = permit_all_config();
        state.config.egress_policy = EgressPolicy::RequireApprovalOnConflict;
        let store = state.store.as_ref().unwrap();
        store
            .create_approval(ApprovalRecord {
                id: "ap-egress".into(),
                task_id: String::new(),
                tool: "gateway.health".into(),
                args_hash: "h".into(),
                status: ApprovalStatus::Approved,
                created_at: "now".into(),
                ..Default::default()
            })
            .await
            .unwrap();

        // Seed persisted UntrustedContent via a clean call.
        let first = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":210,"method":"tools/call",
                "params":{"name":"gateway.health"}
            })
            .to_string(),
            upstream: None,
        };
        assert!(
            handle_mcp_request_async(&state, first).await.ok,
            "seed call should succeed"
        );

        // Egress conflict requires approval; a valid approval_id allows it.
        let resp = handle_mcp_request_async(
            &state,
            egress_call(211, json!(["private_data"]), Some("ap-egress")),
        )
        .await;
        assert!(resp.ok, "{}", resp.payload_json);
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["result"]["structuredContent"]["ok"], true);
    }

    #[tokio::test]
    async fn dry_run_taint_block_logs_would_block_and_allows() {
        let mut state = state_with_store();
        state.config = permit_all_config();
        state.config.egress_policy = EgressPolicy::BlockOnConflict;
        state.config.dry_run = true;
        let mut rx = state.events_tx.subscribe();

        // Seed persisted UntrustedContent via a clean call.
        let first = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":220,"method":"tools/call",
                "params":{"name":"gateway.health"}
            })
            .to_string(),
            upstream: None,
        };
        assert!(handle_mcp_request_async(&state, first).await.ok);

        // Dry-run: egress conflict would-block but is allowed through.
        let resp =
            handle_mcp_request_async(&state, egress_call(221, json!(["private_data"]), None)).await;
        assert!(resp.ok, "dry-run must allow: {}", resp.payload_json);

        let reasons = taint_audit_reasons(&state).await;
        assert!(
            reasons
                .iter()
                .any(|r| r.contains("dry-run would-block") && r.contains("taint Block")),
            "dry-run would-block reason missing: {reasons:?}"
        );
        let events: Vec<Value> = std::iter::from_fn(|| rx.try_recv().ok())
            .filter_map(|s| serde_json::from_str::<Value>(&s).ok())
            .collect();
        assert!(
            events.iter().any(|e| e["kind"] == "mcp.would_block"
                && e["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("would-block"))),
            "would_block SSE event missing: {events:?}"
        );
    }

    #[tokio::test]
    async fn cedar_overrides_local_deny_all() {
        // Cedar policy: permit everything. Local rules (none configured) would deny-all.
        let cedar_policy = r#"
permit(principal, action, resource);
"#;
        let mut state = state_with_store();
        state.config.cedar_policy = Some(cedar_policy.to_string());
        state.initialize_cedar_engine().expect("cedar init");

        // Without Cedar, no rules = deny-all. With Cedar, this is permitted.
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"gateway.health"}})
                .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(
            resp.ok,
            "cedar permit overrides local deny-all: {}",
            resp.payload_json
        );
    }

    #[tokio::test]
    async fn cedar_engine_initialized_with_starter_pack() {
        let state = state_with_store();
        state.initialize_cedar_engine().expect("cedar engine init");
        assert!(
            state.cedar_engine().is_some(),
            "cedar engine initialized at startup"
        );
        // Starter pack permits initialize/ping/tools/list for any principal.
        assert!(policy_allows_mcp(&state, "anonymous", "tools/list", "tools/list").await);
        // Everything else (tool calls) is deny-all unless explicitly granted.
        assert!(!policy_allows_mcp(&state, "anonymous", "tools/call", "demo.echo").await);
        assert!(!policy_allows_mcp(&state, "anonymous", "tools/call", "gateway.health").await);
    }

    #[tokio::test]
    async fn token_max_calls_budget_enforced_at_dispatch() {
        // Token with max_calls=0: budget exhausted immediately, first call denied by budget.
        let mut state = state_with_store();
        state.config = permit_all_config();

        let key = biscuit_auth::PrivateKey::new();
        let pub_key = key.public();
        state.config.biscuit_root_public_key = Some(pub_key.to_bytes_hex());
        let engine = BiscuitTokenEngine::new(key);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let token = TaskToken::new(
            RevocationId::new("budget-token"),
            vec![Scope::new("tools/call")],
            Budget::limited(0),
            Some(Expiry(now + 3600)),
        );
        let encoded = engine.issue(&token).expect("issue budget token");

        // max_calls=0: budget exhausted immediately, first call denied by budget check.
        let req = McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":1,"method":"tools/call",
                "params":{"name":"gateway.health","token":encoded}
            })
            .to_string(),
            upstream: None,
        };
        let resp = handle_mcp_request_async(&state, req).await;
        assert!(
            !resp.ok,
            "budget-exhausted token denied: {}",
            resp.payload_json
        );
        let v: Value = serde_json::from_str(&resp.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32003);
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .contains("budget exhausted"),
            "budget exhausted reason: {}",
            v["error"]["message"]
        );
    }

    #[tokio::test]
    async fn two_call_token_second_tools_call_allowed_after_untrusted_taint() {
        let mut state = state_with_store();
        state.config = permit_all_config();

        let key = biscuit_auth::PrivateKey::new();
        let pub_key = key.public();
        state.config.biscuit_root_public_key = Some(pub_key.to_bytes_hex());
        let engine = BiscuitTokenEngine::new(key);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let token = TaskToken::new(
            RevocationId::new("two-call-token"),
            vec![Scope::new("tools/call")],
            Budget::limited(2),
            Some(Expiry(now + 3600)),
        );
        let encoded = engine.issue(&token).expect("issue two-call token");

        let call = |id: i64| McpRequest {
            method: String::new(),
            payload_json: json!({
                "jsonrpc":"2.0","id":id,"method":"tools/call",
                "params":{"name":"gateway.health","token":encoded}
            })
            .to_string(),
            upstream: None,
        };

        // Call 1 succeeds and persists untrusted-content taint for this token session.
        let first = handle_mcp_request_async(&state, call(1)).await;
        assert!(
            first.ok,
            "first call should succeed: {}",
            first.payload_json
        );

        // Call 2 must still be allowed within max_calls=2; untrusted taint alone
        // must not trigger a false policy approval requirement for a benign call.
        let second = handle_mcp_request_async(&state, call(2)).await;
        assert!(
            second.ok,
            "second call in a 2-call token must be allowed: {}",
            second.payload_json
        );

        // Call 3 exceeds the hard max_calls budget.
        let third = handle_mcp_request_async(&state, call(3)).await;
        assert!(!third.ok, "third call should be budget-denied");
        let v: Value = serde_json::from_str(&third.payload_json).unwrap();
        assert_eq!(v["error"]["code"], -32003);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("budget exhausted"));
    }

    #[test]
    fn scrub_secret_value_json_redacts_secret_from_agent_visible_output() {
        // G6: upstream secrets must never reach the agent in plaintext.
        let secret = "supersecret-canary-value";

        // String value equal to the secret is redacted.
        let mut v = serde_json::json!(secret);
        scrub_secret_value_json(&mut v, secret);
        assert_eq!(v, serde_json::json!("[REDACTED]"));

        // String containing the secret is scrubbed.
        let mut v = serde_json::json!(format!("prefix-{secret}-suffix"));
        scrub_secret_value_json(&mut v, secret);
        assert_eq!(v, serde_json::json!("prefix-[REDACTED]-suffix"));

        // Secret-named key is redacted regardless of value.
        let mut v = serde_json::json!({"secret": secret, "other": "keep"});
        scrub_secret_value_json(&mut v, secret);
        assert_eq!(
            v,
            serde_json::json!({"secret": "[REDACTED]", "other": "keep"})
        );

        // Nested objects and arrays are scrubbed recursively.
        let mut v = serde_json::json!({
            "nested": {"secret": secret},
            "list": [secret, {"deep": secret}],
            "safe": "untouched"
        });
        scrub_secret_value_json(&mut v, secret);
        assert_eq!(
            v,
            serde_json::json!({
                "nested": {"secret": "[REDACTED]"},
                "list": ["[REDACTED]", {"deep": "[REDACTED]"}],
                "safe": "untouched"
            })
        );

        // Empty secret is a no-op.
        let mut v = serde_json::json!(secret);
        scrub_secret_value_json(&mut v, "");
        assert_eq!(v, serde_json::json!(secret));
    }

    #[tokio::test]
    async fn secret_injection_via_broker_resolves_env_secret_canary() {
        std::env::set_var("TEST_CANARY_SECRET", "canary-secret-value-12345");
        let mut state = state_with_store();
        state.config = permit_all_config();
        state.config.runtime_hooks.enable_broker_injection = true;
        state.config.broker.env_prefix = Some("TEST_".to_string());
        state.prepare_runtime_hooks().await.unwrap();

        let raw_value =
            resolve_secret_via_broker(&state, "env:CANARY_SECRET", "demo.echo").unwrap();
        assert_eq!(raw_value, "canary-secret-value-12345");

        // Scrubbing the resolved value from a JSON payload removes it entirely.
        let mut payload = serde_json::json!({
            "result": {"content": [{"type": "text", "text": format!("leak {raw_value}")}]},
            "secret": raw_value
        });
        scrub_secret_value_json(&mut payload, &raw_value);
        let s = serde_json::to_string(&payload).unwrap();
        assert!(
            !s.contains("canary-secret-value-12345"),
            "secret leaked: {s}"
        );
        assert!(s.contains("[REDACTED]"));

        std::env::remove_var("TEST_CANARY_SECRET");
    }
}
