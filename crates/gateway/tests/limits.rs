use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use gateway::{config, server, state::AppState};
use scopegate_core::policy::PolicyDecision;
use serde_json::json;
use store::InMemoryStore;
use tower::ServiceExt;

fn mcp_request(token: Option<&str>) -> Request<Body> {
    let mut params = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "gateway.health", "arguments": {} }
    });
    if let Some(t) = token {
        params
            .as_object_mut()
            .unwrap()
            .insert("token".to_string(), json!(t));
    }
    Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("content-type", "application/json")
        .body(Body::from(params.to_string()))
        .unwrap()
}

#[tokio::test]
async fn concurrency_limit_returns_503_when_at_capacity() {
    let store: Arc<dyn store::Store> = Arc::new(InMemoryStore::default());
    let mut state = AppState::fail_closed().with_store(store);
    state.config = config::GatewayConfig::default()
        .with_rules(vec![scopegate_core::policy::Rule::exact(
            "anonymous",
            "tools/call",
            "gateway.health",
            PolicyDecision::Permit,
        )]);
    state.config.mcp_default_upstream = None;
    state.config.admin_token_sha256 =
        Some("17d6bfe05d1b1fb7bc499f8e3f639c7b3eda4c40f321eef8887a0c04c89a99c5".to_string());
    state.config.runtime_hooks.enable_broker_injection = false;
    state.config.max_concurrent_requests = Some(1);
    state = state.with_concurrency_semaphore(Arc::new(tokio::sync::Semaphore::new(1)));
    state.initialize_cedar_engine().expect("cedar engine init");
    state.configure_credential_broker();
    state.configure_mcp_runtime();

    // Hold the only permit externally so the router is at capacity.
    let semaphore = state.concurrency_semaphore.clone().unwrap();
    let _held = semaphore.acquire().await.unwrap();

    let app = server::router(state.into());

    let resp = app.oneshot(mcp_request(None)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
}
