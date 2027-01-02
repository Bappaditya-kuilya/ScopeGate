//! Axum HTTP server wiring for gateway runtime.

use std::{convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};

use axum::body::Bytes;
use axum::extract::Request;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::middleware;
use axum::middleware::Next;
use axum::response::{
    sse::{Event, KeepAlive, Sse},
    IntoResponse, Json, Response,
};
use axum::routing::{any, get, post};
use axum::{Extension, Router};
use serde_json::json;
use tokio::net::TcpListener;
use tokio_stream::{wrappers::BroadcastStream, StreamExt};

use crate::api::{self, routes, ApiResponse, HttpStatus};
use crate::mcp;
use crate::state::AppState;

pub type SharedState = Arc<AppState>;

/// Constant-time byte comparison for secret digests.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Authenticated admin identity derived from the bearer credential label.
#[derive(Debug, Clone)]
pub struct AdminIdentity(pub String);

/// Admin bearer-token middleware for all `/v1/*` routes and `/metrics`.
///
/// Rejects with 401 unless `Authorization: Bearer <token>` matches a configured
/// SHA-256 credential digest. On match, inserts `AdminIdentity` with the
/// credential's label into request extensions (never trusts body identity).
/// When no admin credential is configured, all `/v1/*` and `/metrics` requests
/// fail closed with 503 (startup guard should prevent this on non-loopback binds).
/// Public liveness routes (healthz, readyz) pass through unauthenticated, and
/// `/mcp` has its own token-based enforcement.
async fn admin_auth_middleware(
    admin_credentials: Vec<crate::config::AdminCredentialConfig>,
    mut request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    if !path.starts_with("/v1/") && path != routes::METRICS {
        return next.run(request).await;
    }

    if admin_credentials.is_empty() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "error": "admin token not configured (fail-closed)",
                "fail_closed": true
            })),
        )
            .into_response();
    }

    let Some(auth_header) = request.headers().get(header::AUTHORIZATION) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "authorization required (fail-closed)",
                "fail_closed": true
            })),
        )
            .into_response();
    };

    let Ok(auth_str) = auth_header.to_str() else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "invalid authorization header (fail-closed)",
                "fail_closed": true
            })),
        )
            .into_response();
    };

    let Some(token) = auth_str.strip_prefix("Bearer ") else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "bearer token required (fail-closed)",
                "fail_closed": true
            })),
        )
            .into_response();
    };

    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    let token_hash = format!("{:x}", hasher.finalize());

    // Compare against every configured credential without early exit; select
    // the unique matching label for authenticated identity.
    let mut matched: Option<&crate::config::AdminCredentialConfig> = None;
    for cred in &admin_credentials {
        if ct_eq(token_hash.as_bytes(), cred.token_sha256.as_bytes()) {
            matched = Some(cred);
        }
    }
    let Some(cred) = matched else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "invalid admin token (fail-closed)",
                "fail_closed": true
            })),
        )
            .into_response();
    };
    request
        .extensions_mut()
        .insert(AdminIdentity(cred.label.clone()));

    next.run(request).await
}

/// Per-request timeout middleware so slow clients cannot hold the gateway
/// thread indefinitely (F-11). Returns 408 when the deadline passes.
/// The deadline is taken from `state.config.request_timeout_secs`.
async fn timeout_middleware(request: Request, next: Next, request_timeout_secs: u64) -> Response {
    match tokio::time::timeout(Duration::from_secs(request_timeout_secs), next.run(request)).await {
        Ok(resp) => resp,
        Err(_) => StatusCode::REQUEST_TIMEOUT.into_response(),
    }
}

/// Body-size fast path: rejects requests whose `content-length` exceeds
/// `max_body_bytes` before the body is read (413). Bodies without that header
/// (e.g. chunked) are capped while being read by the routers' `DefaultBodyLimit`.
async fn body_limit_middleware(request: Request, next: Next, max_body_bytes: usize) -> Response {
    if let Some(len) = request
        .headers()
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
    {
        if len > max_body_bytes {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        }
    }
    next.run(request).await
}

/// Concurrency middleware: caps in-flight requests across both listeners.
/// Returns 503 when the semaphore has no available permit. The permit is
/// released when the response future completes. When no semaphore is
/// configured (unlimited concurrency), requests pass through unchanged.
async fn concurrency_middleware(
    request: Request,
    next: Next,
    semaphore: Option<Arc<tokio::sync::Semaphore>>,
) -> Response {
    match semaphore {
        Some(s) => match s.try_acquire().ok() {
            Some(permit) => {
                let response = next.run(request).await;
                drop(permit);
                response
            }
            None => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        },
        None => next.run(request).await,
    }
}

/// Agent-plane router: public health/readyz plus MCP dispatch.
/// /v1/* admin routes are NOT present here.
pub fn agent_router(state: SharedState) -> Router {
    let request_timeout_secs = state.config.request_timeout_secs;
    let max_body_bytes = state.config.max_body_bytes;
    let semaphore = state.concurrency_semaphore.clone();
    let app = Router::new()
        .route(routes::HEALTHZ, get(healthz))
        .route(routes::READYZ, get(readyz))
        .route(mcp::McpEndpoint::PATH, any(mcp_handler))
        .fallback(fail_closed_fallback)
        // Timeout is innermost (wraps the handler), concurrency is outermost
        // (cheapest check, rejects before body is read or timeout starts).
        .route_layer(middleware::from_fn(move |request: Request, next: Next| {
            let timeout_secs = request_timeout_secs;
            async move { timeout_middleware(request, next, timeout_secs).await }
        }))
        .route_layer(middleware::from_fn(move |request: Request, next: Next| {
            let body_limit = max_body_bytes;
            async move { body_limit_middleware(request, next, body_limit).await }
        }))
        .route_layer(middleware::from_fn(move |request: Request, next: Next| {
            let semaphore = semaphore.clone();
            async move { concurrency_middleware(request, next, semaphore).await }
        }))
        .layer(DefaultBodyLimit::max(max_body_bytes));
    app.with_state(state)
}

/// Admin-plane router: /v1/* admin routes plus /metrics, with public health
/// probes so the operator CLI can use one admin base URL.
/// Requires admin bearer token on all /v1/* routes and /metrics.
/// /mcp is NOT present here.
pub fn admin_router(state: SharedState) -> Router {
    let admin_credentials = state.config.effective_admin_credentials();
    let request_timeout_secs = state.config.request_timeout_secs;
    let max_body_bytes = state.config.max_body_bytes;
    let semaphore = state.concurrency_semaphore.clone();
    let app = Router::new()
        .route(routes::HEALTHZ, get(healthz))
        .route(routes::READYZ, get(readyz))
        .route(routes::METRICS, get(metrics))
        .route(routes::V1_TASKS, post(v1_tasks).get(v1_tasks_list))
        .route(routes::V1_TASKS_REVOKE, post(v1_task_revoke))
        .route(routes::V1_TASKS_ATTENUATE, post(v1_task_attenuate))
        .route(routes::V1_TASKS_ID, get(v1_task_get))
        .route(routes::V1_AUDIT, get(v1_audit_get).post(v1_audit_post))
        .route(routes::V1_AUDIT_VERIFY, get(v1_audit_verify))
        .route(routes::V1_AUDIT_ANCHOR, get(v1_audit_anchor))
        .route(
            routes::V1_APPROVALS,
            get(v1_approvals_list).post(v1_approvals),
        )
        .route(routes::V1_APPROVALS_ID, get(v1_approval_get))
        .route(routes::V1_APPROVALS_RESOLVE, post(v1_approval_resolve))
        .route(
            routes::V1_POLICIES,
            get(v1_policies_get).post(v1_policies_post),
        )
        .route(routes::V1_STREAM, get(v1_stream))
        .route_layer(middleware::from_fn(move |request: Request, next: Next| {
            let admin_credentials = admin_credentials.clone();
            async move { admin_auth_middleware(admin_credentials, request, next).await }
        }))
        .fallback(fail_closed_fallback)
        // Timeout innermost, body limit next, concurrency outermost.
        .route_layer(middleware::from_fn(move |request: Request, next: Next| {
            let timeout_secs = request_timeout_secs;
            async move { timeout_middleware(request, next, timeout_secs).await }
        }))
        .route_layer(middleware::from_fn(move |request: Request, next: Next| {
            let body_limit = max_body_bytes;
            async move { body_limit_middleware(request, next, body_limit).await }
        }))
        .route_layer(middleware::from_fn(move |request: Request, next: Next| {
            let semaphore = semaphore.clone();
            async move { concurrency_middleware(request, next, semaphore).await }
        }))
        .layer(DefaultBodyLimit::max(max_body_bytes));
    app.with_state(state)
}

/// Backward-compatible combined router (single listener).
/// Used by tests and existing callers; new deployments should use
/// agent_router + admin_router on separate addresses.
pub fn router(state: SharedState) -> Router {
    let admin_credentials = state.config.effective_admin_credentials();
    let request_timeout_secs = state.config.request_timeout_secs;
    let max_body_bytes = state.config.max_body_bytes;
    let semaphore = state.concurrency_semaphore.clone();
    let app = Router::new()
        .route(routes::HEALTHZ, get(healthz))
        .route(routes::READYZ, get(readyz))
        .route(routes::METRICS, get(metrics))
        .route(routes::V1_TASKS, post(v1_tasks).get(v1_tasks_list))
        .route(routes::V1_TASKS_REVOKE, post(v1_task_revoke))
        .route(routes::V1_TASKS_ATTENUATE, post(v1_task_attenuate))
        .route(routes::V1_TASKS_ID, get(v1_task_get))
        .route(routes::V1_AUDIT, get(v1_audit_get).post(v1_audit_post))
        .route(routes::V1_AUDIT_VERIFY, get(v1_audit_verify))
        .route(routes::V1_AUDIT_ANCHOR, get(v1_audit_anchor))
        .route(
            routes::V1_APPROVALS,
            get(v1_approvals_list).post(v1_approvals),
        )
        .route(routes::V1_APPROVALS_ID, get(v1_approval_get))
        .route(routes::V1_APPROVALS_RESOLVE, post(v1_approval_resolve))
        .route(
            routes::V1_POLICIES,
            get(v1_policies_get).post(v1_policies_post),
        )
        .route(routes::V1_STREAM, get(v1_stream))
        .route(mcp::McpEndpoint::PATH, any(mcp_handler))
        .route_layer(middleware::from_fn(move |request: Request, next: Next| {
            let admin_credentials = admin_credentials.clone();
            async move { admin_auth_middleware(admin_credentials, request, next).await }
        }))
        .fallback(fail_closed_fallback)
        // Timeout innermost, body limit next, concurrency outermost.
        .route_layer(middleware::from_fn(move |request: Request, next: Next| {
            let timeout_secs = request_timeout_secs;
            async move { timeout_middleware(request, next, timeout_secs).await }
        }))
        .route_layer(middleware::from_fn(move |request: Request, next: Next| {
            let body_limit = max_body_bytes;
            async move { body_limit_middleware(request, next, body_limit).await }
        }))
        .route_layer(middleware::from_fn(move |request: Request, next: Next| {
            let semaphore = semaphore.clone();
            async move { concurrency_middleware(request, next, semaphore).await }
        }))
        .layer(DefaultBodyLimit::max(max_body_bytes));
    app.with_state(state)
}

pub async fn serve(addr: SocketAddr, state: SharedState) -> anyhow::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    axum::serve(listener, router(state)).await?;
    Ok(())
}

/// Serve agent and admin planes on separate addresses.
/// Admin listener should be loopback-only; agent listener is the public MCP plane.
pub async fn serve_split(
    agent_addr: SocketAddr,
    admin_addr: SocketAddr,
    state: SharedState,
) -> anyhow::Result<()> {
    let agent_state = state.clone();
    let admin_state = state;
    let agent_handle = tokio::spawn(async move {
        let listener = TcpListener::bind(agent_addr).await?;
        axum::serve(listener, agent_router(agent_state)).await
    });
    let admin_handle = tokio::spawn(async move {
        let listener = TcpListener::bind(admin_addr).await?;
        axum::serve(listener, admin_router(admin_state)).await
    });
    // Wait for either server to fail.
    tokio::try_join!(agent_handle, admin_handle).map(|_| ())?;
    Ok(())
}

fn status_code(s: HttpStatus) -> StatusCode {
    match s {
        HttpStatus::Ok => StatusCode::OK,
        HttpStatus::Accepted => StatusCode::ACCEPTED,
        HttpStatus::BadRequest => StatusCode::BAD_REQUEST,
        HttpStatus::Unauthorized => StatusCode::UNAUTHORIZED,
        HttpStatus::Forbidden => StatusCode::FORBIDDEN,
        HttpStatus::NotFound => StatusCode::NOT_FOUND,
        HttpStatus::Conflict => StatusCode::CONFLICT,
        HttpStatus::ServiceUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        HttpStatus::NotImplemented => StatusCode::NOT_IMPLEMENTED,
        HttpStatus::InternalServerError => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn json_response<T: serde::Serialize>(resp: ApiResponse<T>) -> Response {
    (status_code(resp.status), Json(resp)).into_response()
}

/// Parse a JSON request body. Empty bodies and valid-but-incomplete JSON
/// fall back to `T::default()` (preserving existing route semantics);
/// syntactically invalid JSON is rejected with 400 instead of silently
/// defaulting a malformed request.
fn parse_body_or_default<T>(body: &Bytes) -> Result<T, Box<Response>>
where
    T: serde::de::DeserializeOwned + Default,
{
    if body.is_empty() {
        return Ok(T::default());
    }
    match serde_json::from_slice::<T>(body) {
        Ok(req) => Ok(req),
        Err(e) => {
            if serde_json::from_slice::<serde_json::Value>(body).is_ok() {
                Ok(T::default())
            } else {
                Err(Box::new(json_response(ApiResponse::<()>::bad_request(
                    format!("invalid JSON body: {e}"),
                ))))
            }
        }
    }
}

async fn fail_closed_fallback(uri: axum::http::Uri) -> Response {
    let path = uri.path();
    if path == "/v1" || path.starts_with("/v1/") {
        json_response(ApiResponse::<()>::fail(
            HttpStatus::NotFound,
            format!("not found (fail-closed): {path}"),
        ))
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

fn jsonrpc_error_value(id: serde_json::Value, code: i64, message: &str) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
        "fail_closed": true
    })
}

async fn healthz(State(state): State<SharedState>) -> Response {
    json_response(api::handle_healthz(&state.config))
}

async fn readyz(State(state): State<SharedState>) -> Response {
    json_response(api::handle_readyz(&state).await)
}

async fn metrics(State(state): State<SharedState>) -> Response {
    let resp = api::handle_metrics(&state);
    let body = resp.body.map(|b| b.body).unwrap_or_default();
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4")],
        body,
    )
        .into_response()
}

async fn v1_tasks(
    State(state): State<SharedState>,
    Json(req): Json<api::TaskCreateRequest>,
) -> Response {
    let resp = api::handle_v1_tasks(&state, req).await;
    json_response(resp)
}

async fn v1_tasks_list(
    State(state): State<SharedState>,
    Query(req): Query<api::TaskListQueryRequest>,
) -> Response {
    let resp = api::handle_v1_tasks_list(&state, req).await;
    json_response(resp)
}

async fn v1_task_get(State(state): State<SharedState>, Path(id): Path<String>) -> Response {
    let resp = api::handle_v1_task_get(&state, &id).await;
    json_response(resp)
}

async fn v1_task_revoke(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let req = match parse_body_or_default::<api::TaskRevokeRequest>(&body) {
        Ok(req) => req,
        Err(resp) => return *resp,
    };
    let resp = api::handle_v1_task_revoke(&state, &id, req).await;
    json_response(resp)
}

async fn v1_task_attenuate(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let req = match parse_body_or_default::<api::TaskAttenuateRequest>(&body) {
        Ok(req) => req,
        Err(resp) => return *resp,
    };
    let resp = api::handle_v1_task_attenuate(&state, &id, req).await;
    json_response(resp)
}

async fn v1_audit_get(
    State(state): State<SharedState>,
    Query(req): Query<api::AuditQueryRequest>,
) -> Response {
    let resp = api::handle_v1_audit(&state, req).await;
    json_response(resp)
}

async fn v1_audit_post(
    State(state): State<SharedState>,
    Json(req): Json<api::AuditQueryRequest>,
) -> Response {
    let resp = api::handle_v1_audit(&state, req).await;
    json_response(resp)
}

async fn v1_audit_verify(State(state): State<SharedState>) -> Response {
    let resp = api::handle_v1_audit_verify(&state).await;
    json_response(resp)
}

async fn v1_audit_anchor(State(state): State<SharedState>) -> Response {
    let resp = api::handle_v1_audit_anchor(&state).await;
    json_response(resp)
}

async fn v1_approvals(
    State(state): State<SharedState>,
    Extension(identity): Extension<AdminIdentity>,
    Json(mut req): Json<api::ApprovalDecisionRequest>,
) -> Response {
    req.authenticated_identity = Some(identity.0);
    let resp = api::handle_v1_approvals(&state, req).await;
    json_response(resp)
}

async fn v1_approvals_list(
    State(state): State<SharedState>,
    Query(req): Query<api::ApprovalListQueryRequest>,
) -> Response {
    let resp = api::handle_v1_approvals_list(&state, req).await;
    json_response(resp)
}

async fn v1_approval_get(State(state): State<SharedState>, Path(id): Path<String>) -> Response {
    let resp = api::handle_v1_approval_get(&state, &id).await;
    json_response(resp)
}

async fn v1_approval_resolve(
    State(state): State<SharedState>,
    Extension(identity): Extension<AdminIdentity>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let mut req = match parse_body_or_default::<api::ApprovalPathResolveRequest>(&body) {
        Ok(req) => req,
        Err(resp) => return *resp,
    };
    req.authenticated_identity = Some(identity.0);
    let resp = api::handle_v1_approval_resolve(&state, &id, req).await;
    json_response(resp)
}

async fn v1_policies_get(State(state): State<SharedState>) -> Response {
    let resp = api::handle_v1_policies(&state, None).await;
    json_response(resp)
}

async fn v1_policies_post(
    State(state): State<SharedState>,
    Json(req): Json<api::PolicyUpsertRequest>,
) -> Response {
    let resp = api::handle_v1_policies(&state, Some(req)).await;
    json_response(resp)
}

async fn v1_stream(State(state): State<SharedState>) -> Response {
    let rx = state.events_tx.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(data) => Some(Ok::<Event, Infallible>(
            Event::default().event("gateway").data(data),
        )),
        Err(tokio_stream::wrappers::errors::BroadcastStreamRecvError::Lagged(n)) => {
            let payload =
                format!("{{\"kind\":\"stream.lagged\",\"message\":\"missed {n} events\"}}");
            Some(Ok::<Event, Infallible>(
                Event::default().event("gateway").data(payload),
            ))
        }
    });
    Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("keepalive"),
        )
        .into_response()
}

fn mcp_http_status(resp: &mcp::McpResponse) -> StatusCode {
    if !resp.fail_closed {
        return StatusCode::OK;
    }
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&resp.payload_json) {
        if let Some(code) = v
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(|c| c.as_i64())
        {
            return match code {
                -32700 | -32600 | -32602 => StatusCode::BAD_REQUEST,
                -32601 => StatusCode::NOT_FOUND,
                -32003 => StatusCode::FORBIDDEN,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            };
        }
    }
    StatusCode::SERVICE_UNAVAILABLE
}

async fn mcp_handler(
    State(state): State<SharedState>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if method != Method::POST {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            Json(jsonrpc_error_value(
                serde_json::Value::Null,
                -32600,
                "POST required (fail-closed)",
            )),
        )
            .into_response();
    }
    if body.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(jsonrpc_error_value(
                serde_json::Value::Null,
                -32700,
                "Invalid or missing JSON body (fail-closed)",
            )),
        )
            .into_response();
    }
    let value = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(jsonrpc_error_value(
                    serde_json::Value::Null,
                    -32700,
                    "Invalid or missing JSON body (fail-closed)",
                )),
            )
                .into_response();
        }
    };
    let raw_jsonrpc = value.get("jsonrpc").is_some()
        && value.get("payload_json").is_none()
        && value.get("upstream").is_none();
    let mut req = match serde_json::from_value::<mcp::McpRequest>(value.clone()) {
        Ok(r) => r,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(jsonrpc_error_value(
                    value.get("id").cloned().unwrap_or(serde_json::Value::Null),
                    -32600,
                    "Invalid MCP request (fail-closed)",
                )),
            )
                .into_response();
        }
    };
    if req.payload_json.trim().is_empty() && raw_jsonrpc {
        req.payload_json = String::from_utf8_lossy(&body).into_owned();
    }
    // Fail-closed: empty payloads are invalid for MCP dispatch (raw or envelope form).
    if req.payload_json.trim().is_empty() && req.method.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(jsonrpc_error_value(
                value.get("id").cloned().unwrap_or(serde_json::Value::Null),
                -32600,
                "Invalid MCP request (fail-closed)",
            )),
        )
            .into_response();
    }
    let auth = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let request_id = headers
        .get(axum::http::header::HeaderName::from_static("x-request-id"))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    // Narrow locking: MCP dispatch uses internal subsystem locks; no global AppState mutex held.
    let resp = mcp::handle_mcp_request_async_with_context(
        &state,
        req,
        mcp::McpHttpContext {
            authorization: auth,
            request_id: request_id.clone(),
        },
    )
    .await;
    let status = mcp_http_status(&resp);
    let mut response = if raw_jsonrpc {
        if let Ok(payload) = serde_json::from_str::<serde_json::Value>(&resp.payload_json) {
            (status, Json(payload)).into_response()
        } else {
            (status, resp.payload_json).into_response()
        }
    } else {
        (status, Json(resp)).into_response()
    };
    if let Some(rid) = &request_id {
        if let Ok(val) = axum::http::HeaderValue::from_str(rid) {
            response.headers_mut().insert(
                axum::http::header::HeaderName::from_static("x-request-id"),
                val,
            );
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use serde_json::json;
    use tokio::sync::Semaphore;
    use tower::ServiceExt;

    /// Bearer token used by `/v1/*` tests. Its SHA-256 digest is precomputed so the
    /// test state never stores the plaintext token (mirrors production behaviour).
    const TEST_ADMIN_TOKEN: &str = "test-admin-token";
    const TEST_ADMIN_TOKEN_SHA256: &str =
        "17d6bfe05d1b1fb7bc499f8e3f639c7b3eda4c40f321eef8887a0c04c89a99c5";

    fn app_state() -> SharedState {
        let store = Arc::new(store::InMemoryStore::default()) as Arc<dyn store::Store>;
        let mut state = AppState::fail_closed().with_store(store);
        state.config.admin_token_sha256 = Some(TEST_ADMIN_TOKEN_SHA256.to_string());
        Arc::new(state)
    }

    /// State without an admin token configured — every `/v1/*` route must fail closed.
    fn app_state_without_token() -> SharedState {
        let store = Arc::new(store::InMemoryStore::default()) as Arc<dyn store::Store>;
        Arc::new(AppState::fail_closed().with_store(store))
    }

    fn admin_auth(uri: &str) -> Request<Body> {
        Request::builder()
            .uri(uri)
            .header("authorization", format!("Bearer {TEST_ADMIN_TOKEN}"))
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn mcp_get_is_fail_closed_method_not_allowed() {
        let app = router(app_state());
        let res = app
            .oneshot(Request::builder().uri("/mcp").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(res.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["jsonrpc"], "2.0");
        assert_eq!(body["fail_closed"], true);
        assert_eq!(body["error"]["code"], -32600);
        assert!(body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("POST required"));
    }

    #[tokio::test]
    async fn mcp_post_without_json_body_is_fail_closed_bad_request() {
        let app = router(app_state());
        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(res.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["jsonrpc"], "2.0");
        assert_eq!(body["id"], serde_json::Value::Null);
        assert_eq!(body["error"]["code"], -32700);
        assert_eq!(body["fail_closed"], true);
    }

    #[tokio::test]
    async fn mcp_post_with_invalid_json_is_fail_closed_bad_request() {
        let app = router(app_state());
        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("content-type", "application/json")
                    .body(Body::from("{not-json"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(res.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["jsonrpc"], "2.0");
        assert_eq!(body["id"], serde_json::Value::Null);
        assert_eq!(body["error"]["code"], -32700);
        assert_eq!(body["fail_closed"], true);
    }

    #[tokio::test]
    async fn mcp_policy_denial_maps_to_http_forbidden() {
        let app = router(app_state());
        let req = json!({
            "method":"",
            "payload_json": json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"gateway.health","principal":"anonymous"}}).to_string()
        });
        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("content-type", "application/json")
                    .body(Body::from(req.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(res.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["fail_closed"], true);
        let inner: serde_json::Value =
            serde_json::from_str(body["payload_json"].as_str().unwrap()).unwrap();
        assert_eq!(inner["error"]["code"], -32003);
    }

    #[tokio::test]
    async fn metrics_and_sse_endpoints_available() {
        let app = router(app_state());
        let res = app.clone().oneshot(admin_auth("/metrics")).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let ct = res.headers().get("content-type").unwrap().to_str().unwrap();
        assert!(ct.contains("text/plain"));
        let body = to_bytes(res.into_body(), usize::MAX).await.unwrap();
        assert!(String::from_utf8(body.to_vec())
            .unwrap()
            .contains("gateway_requests_total"));

        let res = app.oneshot(admin_auth("/v1/stream")).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let ct = res.headers().get("content-type").unwrap().to_str().unwrap();
        assert!(ct.contains("text/event-stream"));
    }

    #[tokio::test]
    async fn unknown_v1_route_is_fail_closed_not_found() {
        let app = router(app_state());
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/v1/does-not-exist")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(res.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["fail_closed"], true);
        assert_eq!(body["status"], "NotFound");
        assert!(body["error"]
            .as_str()
            .unwrap()
            .contains("not found (fail-closed)"));
    }

    #[tokio::test]
    async fn unknown_non_v1_route_is_plain_not_found() {
        let app = router(app_state());
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/does-not-exist")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        let body = to_bytes(res.into_body(), usize::MAX).await.unwrap();
        assert!(body.is_empty());
    }

    async fn seed_tasks(state: &SharedState, count: usize) {
        let store = state.store.as_ref().unwrap();
        for i in 0..count {
            store
                .upsert_task(store::TaskRecord {
                    id: format!("t{i:03}"),
                    token_id: "tok".into(),
                    scopes: "[]".into(),
                    budget: 1,
                    expires_at: "x".into(),
                    ..Default::default()
                })
                .await
                .unwrap();
        }
    }

    async fn get_json(state: &SharedState, uri: &str) -> (StatusCode, serde_json::Value) {
        let res = router(state.clone())
            .oneshot(admin_auth(uri))
            .await
            .unwrap();
        let status = res.status();
        let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
        // Query-parse rejections are plain text, not the JSON envelope.
        let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, body)
    }

    #[tokio::test]
    async fn v1_tasks_list_returns_second_page() {
        let state = app_state();
        seed_tasks(&state, 150).await;

        let (status, body) = get_json(&state, "/v1/tasks?limit=100&offset=100").await;

        assert_eq!(status, StatusCode::OK);
        let tasks = body["body"]["tasks"].as_array().unwrap();
        assert_eq!(tasks.len(), 50);
        assert_eq!(tasks[0]["id"], "t100");
        assert_eq!(body["body"]["has_more"], false);
    }

    #[tokio::test]
    async fn v1_tasks_list_default_page_signals_more() {
        let state = app_state();
        seed_tasks(&state, 150).await;

        let (status, body) = get_json(&state, "/v1/tasks").await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["body"]["tasks"].as_array().unwrap().len(), 100);
        assert_eq!(body["body"]["has_more"], true);
    }

    #[tokio::test]
    async fn v1_tasks_list_exact_page_has_no_more() {
        let state = app_state();
        seed_tasks(&state, 100).await;

        let (_, body) = get_json(&state, "/v1/tasks?limit=100").await;

        assert_eq!(body["body"]["tasks"].as_array().unwrap().len(), 100);
        assert_eq!(body["body"]["has_more"], false);
    }

    #[tokio::test]
    async fn v1_tasks_list_rejects_zero_and_negative_limits() {
        let state = app_state();
        for uri in ["/v1/tasks?limit=0", "/v1/tasks?limit=-1"] {
            let (status, _) = get_json(&state, uri).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
        }
    }

    #[tokio::test]
    async fn v1_tasks_list_clamps_oversized_limit() {
        let state = app_state();
        seed_tasks(&state, 501).await;

        let (status, body) = get_json(&state, "/v1/tasks?limit=4294967295").await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["body"]["tasks"].as_array().unwrap().len(), 500);
        assert_eq!(body["body"]["limit"], 500);
        assert_eq!(body["body"]["has_more"], true);
    }

    #[tokio::test]
    async fn v1_audit_get_accepts_query_params() {
        let app = router(app_state());
        let res = app
            .oneshot(admin_auth("/v1/audit?task_id=t1&verify=true&limit=5"))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(res.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["status"], "Ok");
        assert_eq!(body["fail_closed"], false);
        assert!(body["body"]["events"].is_array());
        assert!(body["body"]["chain_verified"].is_boolean());
        assert!(body["body"]["verification"].is_object());
    }

    #[tokio::test]
    async fn v1_audit_verify_route_available() {
        let app = router(app_state());
        let res = app.oneshot(admin_auth("/v1/audit/verify")).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(res.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["status"], "Ok");
        assert_eq!(body["fail_closed"], false);
        assert!(body["body"].is_object());
    }

    #[tokio::test]
    async fn mcp_envelope_initialize_returns_envelope_contract() {
        let app = router(app_state());
        let req = json!({
            "method": "initialize",
            "upstream": "gateway",
            "payload_json": json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string()
        });
        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("content-type", "application/json")
                    .body(Body::from(req.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(res.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["ok"], true);
        assert_eq!(body["fail_closed"], false);
        assert!(body.get("payload_json").is_some());
        let inner: serde_json::Value =
            serde_json::from_str(body["payload_json"].as_str().unwrap()).unwrap();
        assert_eq!(inner["jsonrpc"], "2.0");
        assert_eq!(inner["id"], 1);
        assert!(inner.get("result").is_some());
    }

    #[tokio::test]
    async fn mcp_accepts_raw_jsonrpc_over_http() {
        let app = router(app_state());
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        });
        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("content-type", "application/json")
                    .body(Body::from(req.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(res.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["jsonrpc"], "2.0");
        assert_eq!(body["id"], 1);
        assert!(body.get("result").is_some());
        assert!(body.get("payload_json").is_none());
    }

    #[tokio::test]
    async fn mcp_raw_jsonrpc_policy_denial_maps_status_and_stays_raw() {
        let app = router(app_state());
        let req = json!({
            "jsonrpc":"2.0",
            "id": 7,
            "method":"tools/call",
            "params":{"name":"gateway.health","principal":"anonymous"}
        });
        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("content-type", "application/json")
                    .body(Body::from(req.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(res.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["jsonrpc"], "2.0");
        assert_eq!(body["id"], 7);
        assert_eq!(body["error"]["code"], -32003);
        assert_eq!(body["fail_closed"], true);
        assert!(body.get("payload_json").is_none());
    }

    #[tokio::test]
    async fn readyz_degraded_is_503_and_healthz_still_200() {
        let state = app_state();
        state.set_node_mode(crate::state::NodeMode::Degraded);
        let app = router(state);
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(res.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["fail_closed"], true);
        assert_eq!(body["body"]["ready"], false);
        assert_eq!(body["body"]["reason"], "degraded_audit_unavailable");
        assert_eq!(body["body"]["mode"], "degraded");
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn attenuate_route_is_wired_and_fails_closed_for_missing_task() {
        let app = router(app_state());
        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/tasks/missing/attenuate")
                    .header("authorization", format!("Bearer {TEST_ADMIN_TOKEN}"))
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(res.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["fail_closed"], true);
        assert!(body["error"].as_str().unwrap().contains("task not found"));
    }

    #[tokio::test]
    async fn v1_route_without_token_is_401() {
        let app = router(app_state());
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/v1/audit/verify")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(res.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["fail_closed"], true);
    }

    #[tokio::test]
    async fn v1_route_with_wrong_token_is_401() {
        let app = router(app_state());
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/v1/audit/verify")
                    .header("authorization", "Bearer not-the-right-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(res.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["fail_closed"], true);
        assert!(body["error"]
            .as_str()
            .unwrap()
            .contains("invalid admin token"));
    }

    #[tokio::test]
    async fn v1_route_with_non_bearer_scheme_is_401() {
        let app = router(app_state());
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/v1/audit/verify")
                    .header("authorization", "Basic dXNlcjpwYXNz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(res.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert!(body["error"].as_str().unwrap().contains("bearer token"));
    }

    #[tokio::test]
    async fn v1_route_with_correct_token_proceeds() {
        let app = router(app_state());
        let res = app.oneshot(admin_auth("/v1/audit/verify")).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn approval_resolver_identity_is_authenticated_credential_label() {
        use sha2::{Digest, Sha256};
        fn hash(t: &str) -> String {
            format!("{:x}", Sha256::digest(t.as_bytes()))
        }
        let alice_token = "alice-admin-token";
        let bob_token = "bob-admin-token";
        let toml = format!(
            r#"
[gateway]
fail_closed = true
[[gateway.admin_credentials]]
label = "alice"
token_sha256 = "{}"
[[gateway.admin_credentials]]
label = "bob"
token_sha256 = "{}"
"#,
            hash(alice_token),
            hash(bob_token)
        );
        let cfg = crate::config::parse_gateway_config_strict(&toml)
            .expect("labeled admin credentials should parse");
        let store = Arc::new(store::InMemoryStore::default()) as Arc<dyn store::Store>;
        let mut state = AppState::fail_closed().with_store(store.clone());
        state.config = cfg;
        let app = router(Arc::new(state));

        let create = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/approvals")
                    .header("authorization", format!("Bearer {bob_token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "id": "a-auth",
                            "action": "create",
                            "principal": "requester",
                            "tool": "act",
                            "resource": "task-auth",
                            "args_hash": "hash-auth",
                            "now": 1
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create.status(), StatusCode::OK);

        // Body principal is untrusted; resolver must be Alice's credential label.
        let resolve = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/approvals/a-auth/resolve")
                    .header("authorization", format!("Bearer {alice_token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"action": "approve", "principal": "spoofed", "now": 2}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resolve.status(), StatusCode::OK);
        let rec = store.get_approval("a-auth").await.unwrap().unwrap();
        assert_eq!(rec.status, store::ApprovalStatus::Approved);
        assert_eq!(
            rec.resolver.as_deref(),
            Some("alice"),
            "resolver must come from authenticated credential label"
        );

        // Terminal approvals reject a second decision with 409.
        let again = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/approvals/a-auth/resolve")
                    .header("authorization", format!("Bearer {bob_token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"action": "approve", "principal": "alice", "now": 3}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(again.status(), StatusCode::CONFLICT);
        let rec_after = store.get_approval("a-auth").await.unwrap().unwrap();
        assert_eq!(rec_after.resolver.as_deref(), Some("alice"));

        // Four-eyes uses the authenticated identity, not the body principal.
        let create_self = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/approvals")
                    .header("authorization", format!("Bearer {alice_token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "id": "a-self",
                            "action": "create",
                            "principal": "alice",
                            "tool": "act",
                            "resource": "task-self",
                            "args_hash": "hash-self",
                            "now": 1
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_self.status(), StatusCode::OK);
        let self_resolve = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/approvals/a-self/resolve")
                    .header("authorization", format!("Bearer {alice_token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"action": "approve", "principal": "bob", "now": 2}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(self_resolve.status(), StatusCode::FORBIDDEN);
        let self_rec = store.get_approval("a-self").await.unwrap().unwrap();
        assert_eq!(self_rec.status, store::ApprovalStatus::Pending);
    }

    #[tokio::test]
    async fn labeled_credentials_and_env_admin_token_preserve_resolver_identity() {
        use sha2::{Digest, Sha256};
        fn hash(t: &str) -> String {
            format!("{:x}", Sha256::digest(t.as_bytes()))
        }
        let alice_token = "alice-mixed-token";
        let bob_token = "bob-mixed-token";
        let env_token = "env-mixed-token";
        let toml = format!(
            r#"
[gateway]
fail_closed = true
admin_token_sha256 = "{}"
[[gateway.admin_credentials]]
label = "alice"
token_sha256 = "{}"
[[gateway.admin_credentials]]
label = "bob"
token_sha256 = "{}"
"#,
            hash(env_token),
            hash(alice_token),
            hash(bob_token)
        );
        let cfg = crate::config::parse_gateway_config_strict(&toml)
            .expect("labeled credentials + distinct single token should parse");
        let store = Arc::new(store::InMemoryStore::default()) as Arc<dyn store::Store>;
        let mut state = AppState::fail_closed().with_store(store.clone());
        state.config = cfg;
        let app = router(Arc::new(state));

        // Bob creates an approval; Alice resolves it and keeps her labeled identity.
        let create_1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/approvals")
                    .header("authorization", format!("Bearer {bob_token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "id": "a-mixed-1",
                            "action": "create",
                            "principal": "bob",
                            "tool": "act",
                            "resource": "task-mixed-1",
                            "args_hash": "hash-mixed-1",
                            "now": 1
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_1.status(), StatusCode::OK);

        let resolve_alice = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/approvals/a-mixed-1/resolve")
                    .header("authorization", format!("Bearer {alice_token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"action": "approve", "principal": "spoofed", "now": 2}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resolve_alice.status(), StatusCode::OK);
        let rec_1 = store.get_approval("a-mixed-1").await.unwrap().unwrap();
        assert_eq!(rec_1.resolver.as_deref(), Some("alice"));

        // Alice creates an approval; Bob resolves it as "bob", while Alice self-resolve is denied.
        let create_2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/approvals")
                    .header("authorization", format!("Bearer {alice_token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "id": "a-mixed-2",
                            "action": "create",
                            "principal": "alice",
                            "tool": "act",
                            "resource": "task-mixed-2",
                            "args_hash": "hash-mixed-2",
                            "now": 3
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_2.status(), StatusCode::OK);

        let self_resolve = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/approvals/a-mixed-2/resolve")
                    .header("authorization", format!("Bearer {alice_token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"action": "approve", "principal": "bob", "now": 4}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(self_resolve.status(), StatusCode::FORBIDDEN);

        let resolve_bob = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/approvals/a-mixed-2/resolve")
                    .header("authorization", format!("Bearer {bob_token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"action": "approve", "principal": "spoofed", "now": 5}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resolve_bob.status(), StatusCode::OK);
        let rec_2 = store.get_approval("a-mixed-2").await.unwrap().unwrap();
        assert_eq!(rec_2.resolver.as_deref(), Some("bob"));

        // The single/env admin token still authenticates under label "admin".
        let create_3 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/approvals")
                    .header("authorization", format!("Bearer {alice_token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "id": "a-mixed-3",
                            "action": "create",
                            "principal": "alice",
                            "tool": "act",
                            "resource": "task-mixed-3",
                            "args_hash": "hash-mixed-3",
                            "now": 6
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_3.status(), StatusCode::OK);

        let resolve_env = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/approvals/a-mixed-3/resolve")
                    .header("authorization", format!("Bearer {env_token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"action": "approve", "principal": "spoofed", "now": 7}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resolve_env.status(), StatusCode::OK);
        let rec_3 = store.get_approval("a-mixed-3").await.unwrap().unwrap();
        assert_eq!(rec_3.resolver.as_deref(), Some("admin"));
    }

    #[tokio::test]
    async fn v1_route_without_configured_token_is_503() {
        let app = router(app_state_without_token());
        let res = app.oneshot(admin_auth("/v1/audit/verify")).await.unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(res.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["fail_closed"], true);
        assert!(body["error"]
            .as_str()
            .unwrap()
            .contains("admin token not configured"));
    }

    #[tokio::test]
    async fn health_bypasses_admin_auth_but_metrics_requires_auth() {
        let app = router(app_state());
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        let res = app.clone().oneshot(admin_auth("/metrics")).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // Admin listener exposes /metrics too and must enforce the same auth.
        let admin = admin_router(app_state());
        let res = admin
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let res = admin.oneshot(admin_auth("/metrics")).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // Missing configured credentials fail closed rather than exposing metrics.
        let app_no_token = router(app_state_without_token());
        let res = app_no_token.oneshot(admin_auth("/metrics")).await.unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn admin_router_serves_public_health_for_operator_cli() {
        let admin = admin_router(app_state());
        let res = admin
            .clone()
            .oneshot(
                Request::builder()
                    .uri(routes::HEALTHZ)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        // Readiness may be 503 when degraded, but the admin listener must route
        // it (not fall through to fail-closed 404) for the operator CLI.
        let res = admin
            .oneshot(
                Request::builder()
                    .uri(routes::READYZ)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(res.status(), StatusCode::NOT_FOUND);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(res.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert!(body.get("body").is_some(), "readyz JSON envelope: {body}");
    }

    #[tokio::test]
    async fn route_enumeration_requires_admin_auth_on_v1() {
        // Public routes stay open without credentials; every /v1/* route and
        // /metrics requires the admin bearer token (401). Auth is checked before
        // body validation, so an invalid/empty body still yields 401, not 400.
        let app = router(app_state());
        for uri in routes::ALL {
            let is_public = *uri == routes::HEALTHZ || *uri == routes::READYZ;
            let method = if is_public || *uri == routes::METRICS {
                "GET"
            } else {
                "POST"
            };
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(*uri)
                        .header("content-type", "application/json")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            if is_public {
                assert_ne!(
                    res.status(),
                    StatusCode::UNAUTHORIZED,
                    "expected public route {uri} to not be admin-gated"
                );
            } else {
                assert_eq!(
                    res.status(),
                    StatusCode::UNAUTHORIZED,
                    "expected /v1/* route {uri} to require admin auth"
                );
            }
        }
    }

    #[tokio::test]
    async fn mcp_is_not_gated_by_admin_auth() {
        // `/mcp` enforces its own token checks; the admin middleware must not
        // pre-empt it with a 401/503.
        let app = router(app_state_without_token());
        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(res.status(), StatusCode::UNAUTHORIZED);
        assert_ne!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn ct_eq_matches_only_identical_bytes() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(!ct_eq(b"", b"a"));
    }

    #[tokio::test]
    async fn unknown_v1_route_bypasses_admin_auth_and_is_404() {
        let app = router(app_state_without_token());
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/v1/does-not-exist")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn timeout_middleware_returns_408_on_slow_handler() {
        let timeout_secs = 1u64;
        let app = Router::new()
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    Body::empty()
                }),
            )
            .route_layer(middleware::from_fn(move |request: Request, next: Next| {
                let timeout_secs = timeout_secs;
                async move { timeout_middleware(request, next, timeout_secs).await }
            }));
        let resp = app
            .oneshot(Request::builder().uri("/slow").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT);
    }

    #[tokio::test]
    async fn timeout_middleware_allows_fast_handler() {
        let timeout_secs = 30u64;
        let app = Router::new()
            .route(
                "/fast",
                get(|| async { Ok::<_, Infallible>(Response::new(Body::empty())) }),
            )
            .route_layer(middleware::from_fn(
                move |request: Request<Body>, next: Next| {
                    let timeout_secs = timeout_secs;
                    async move { timeout_middleware(request, next, timeout_secs).await }
                },
            ));
        let resp = app
            .oneshot(Request::builder().uri("/fast").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn body_limit_middleware_returns_413_on_oversized_content_length() {
        let max_body = 100usize;
        let app = Router::new()
            .route(
                "/test",
                get(|| async { Ok::<_, Infallible>(Response::new(Body::empty())) }),
            )
            .route_layer(middleware::from_fn(move |request: Request, next: Next| {
                let max_body = max_body;
                async move { body_limit_middleware(request, next, max_body).await }
            }));
        let mut request = Request::builder().uri("/test").body(Body::empty()).unwrap();
        request
            .headers_mut()
            .insert("content-length", "999999".parse().unwrap());
        let resp = app.oneshot(request).await.unwrap();
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn body_limit_middleware_allows_under_limit() {
        let max_body = 100usize;
        let app = Router::new()
            .route(
                "/test",
                get(|| async { Ok::<_, Infallible>(Response::new(Body::empty())) }),
            )
            .route_layer(middleware::from_fn(move |request: Request, next: Next| {
                let max_body = max_body;
                async move { body_limit_middleware(request, next, max_body).await }
            }));
        let mut request = Request::builder().uri("/test").body(Body::empty()).unwrap();
        request
            .headers_mut()
            .insert("content-length", "10".parse().unwrap());
        let resp = app.oneshot(request).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn concurrency_middleware_returns_503_when_at_limit() {
        let semaphore = Arc::new(Semaphore::new(1));
        let semaphore_for_closure = semaphore.clone();
        // Acquire the only permit, simulating at-capacity.
        let _permit = semaphore.acquire().await.unwrap();

        let app = Router::new()
            .route(
                "/test",
                get(|| async { Ok::<_, Infallible>(Response::new(Body::empty())) }),
            )
            .route_layer(middleware::from_fn(move |request: Request, next: Next| {
                let semaphore = semaphore_for_closure.clone();
                async move { concurrency_middleware(request, next, Some(semaphore.clone())).await }
            }));
        let resp = app
            .oneshot(Request::builder().uri("/test").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn concurrency_middleware_releases_permit_after_request() {
        let semaphore = Arc::new(Semaphore::new(1));
        let _held_permit = semaphore.acquire().await.unwrap();

        // At capacity: should be 503.
        let semaphore_first = semaphore.clone();
        let app = Router::new()
            .route(
                "/test",
                get(|| async { Ok::<_, Infallible>(Response::new(Body::empty())) }),
            )
            .route_layer(middleware::from_fn(move |request: Request, next: Next| {
                let semaphore = semaphore_first.clone();
                async move { concurrency_middleware(request, next, Some(semaphore.clone())).await }
            }));
        let resp = app
            .oneshot(Request::builder().uri("/test").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        // Release the held permit; should now succeed.
        drop(_held_permit);

        let semaphore_second = semaphore.clone();
        let app = Router::new()
            .route(
                "/test",
                get(|| async { Ok::<_, Infallible>(Response::new(Body::empty())) }),
            )
            .route_layer(middleware::from_fn(move |request: Request, next: Next| {
                let semaphore = semaphore_second.clone();
                async move { concurrency_middleware(request, next, Some(semaphore.clone())).await }
            }));
        let resp = app
            .oneshot(Request::builder().uri("/test").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn concurrency_middleware_without_limit_allows_requests() {
        let app = Router::new()
            .route(
                "/test",
                get(|| async { Ok::<_, Infallible>(Response::new(Body::empty())) }),
            )
            .route_layer(middleware::from_fn(
                move |request: Request, next: Next| async move {
                    concurrency_middleware(request, next, None).await
                },
            ));
        let resp = app
            .oneshot(Request::builder().uri("/test").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// Small limit for streamed-body tests: far below axum's own 2 MB default,
    /// so a 413 can only come from `max_body_bytes`.
    const SMALL_BODY_LIMIT: usize = 1024;
    const MCP_PING: &str = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;

    fn app_state_with_body_limit(max_body_bytes: usize) -> SharedState {
        let store = Arc::new(store::InMemoryStore::default()) as Arc<dyn store::Store>;
        let mut state = AppState::fail_closed().with_store(store);
        state.config.admin_token_sha256 = Some(TEST_ADMIN_TOKEN_SHA256.to_string());
        state.config.max_body_bytes = max_body_bytes;
        Arc::new(state)
    }

    /// Valid JSON padded with trailing spaces to exactly `len` bytes.
    fn padded_json(json: &str, len: usize) -> Vec<u8> {
        let mut body = json.as_bytes().to_vec();
        assert!(body.len() <= len);
        body.resize(len, b' ');
        body
    }

    /// POST `json` padded to `len` bytes as a multi-chunk stream without Content-Length.
    async fn post_streamed(app: Router, uri: &str, json: &str, len: usize) -> StatusCode {
        let chunks: Vec<Result<Bytes, Infallible>> = padded_json(json, len)
            .chunks(len.div_ceil(4))
            .map(|chunk| Ok(Bytes::copy_from_slice(chunk)))
            .collect();
        let request = Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {TEST_ADMIN_TOKEN}"))
            .body(Body::from_stream(tokio_stream::iter(chunks)))
            .unwrap();
        assert!(!request.headers().contains_key(header::CONTENT_LENGTH));
        app.oneshot(request).await.unwrap().status()
    }

    #[tokio::test]
    async fn agent_router_rejects_streamed_body_over_limit() {
        let app = agent_router(app_state_with_body_limit(SMALL_BODY_LIMIT));
        let status = post_streamed(app, "/mcp", MCP_PING, SMALL_BODY_LIMIT + 1).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn admin_router_rejects_streamed_body_over_limit() {
        // /v1/audit reads the body through `Json`, the revoke route through `Bytes`.
        for uri in ["/v1/audit", "/v1/tasks/task-1/revoke"] {
            let app = admin_router(app_state_with_body_limit(SMALL_BODY_LIMIT));
            let status = post_streamed(app, uri, "{}", SMALL_BODY_LIMIT + 1).await;
            assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{uri}");
        }
    }

    #[tokio::test]
    async fn combined_router_rejects_streamed_body_over_limit() {
        for (uri, json) in [("/mcp", MCP_PING), ("/v1/audit", "{}")] {
            let app = router(app_state_with_body_limit(SMALL_BODY_LIMIT));
            let status = post_streamed(app, uri, json, SMALL_BODY_LIMIT + 1).await;
            assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{uri}");
        }
    }

    #[tokio::test]
    async fn streamed_body_at_or_under_limit_succeeds_on_all_routers() {
        for len in [SMALL_BODY_LIMIT - 1, SMALL_BODY_LIMIT] {
            let state = app_state_with_body_limit(SMALL_BODY_LIMIT);
            for (app, uri, json) in [
                (agent_router(state.clone()), "/mcp", MCP_PING),
                (admin_router(state.clone()), "/v1/audit", "{}"),
                (router(state.clone()), "/mcp", MCP_PING),
                (router(state.clone()), "/v1/audit", "{}"),
            ] {
                let status = post_streamed(app, uri, json, len).await;
                assert_eq!(status, StatusCode::OK, "{uri} with {len} bytes");
            }
        }
    }

    #[tokio::test]
    async fn default_config_rejects_streamed_body_just_over_one_mib() {
        let state = app_state();
        assert_eq!(state.config.max_body_bytes, 1_048_576);
        let status = post_streamed(agent_router(state), "/mcp", MCP_PING, 1_048_576 + 1).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn configured_limit_above_axum_default_accepts_larger_body() {
        const MIB: usize = 1024 * 1024;
        let state = app_state_with_body_limit(4 * MIB);
        for (app, uri, json) in [
            (agent_router(state.clone()), "/mcp", MCP_PING),
            (admin_router(state.clone()), "/v1/audit", "{}"),
            (router(state.clone()), "/mcp", MCP_PING),
        ] {
            let status = post_streamed(app, uri, json, 3 * MIB).await;
            assert_eq!(status, StatusCode::OK, "{uri}");
        }
    }

    #[tokio::test]
    async fn live_listener_rejects_chunked_mcp_post_over_limit() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = agent_router(app_state_with_body_limit(SMALL_BODY_LIMIT));
        let server = tokio::spawn(async move { axum::serve(listener, app).await });

        let mut raw = b"POST /mcp HTTP/1.1\r\nHost: localhost\r\n\
            Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n"
            .to_vec();
        for chunk in padded_json(MCP_PING, SMALL_BODY_LIMIT + 1).chunks(512) {
            raw.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            raw.extend_from_slice(chunk);
            raw.extend_from_slice(b"\r\n");
        }
        raw.extend_from_slice(b"0\r\n\r\n");

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(&raw).await.unwrap();
        let mut status_line = String::new();
        tokio::time::timeout(
            Duration::from_secs(10),
            BufReader::new(stream).read_line(&mut status_line),
        )
        .await
        .expect("gateway must answer")
        .unwrap();
        server.abort();
        assert!(status_line.starts_with("HTTP/1.1 413 "), "{status_line:?}");
    }
}
