use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use gateway::{config, server, state::AppState};
use scopegate_core::policy::PolicyDecision;
use scopegate_core::token::biscuit_adapter::BiscuitTokenEngine;
use scopegate_core::token::{Budget, Expiry, RevocationId, Scope, TaskToken};
use serde_json::json;
use store::InMemoryStore;
use tower::ServiceExt;

fn rate_limited_state() -> (Arc<AppState>, BiscuitTokenEngine) {
    let store: Arc<dyn store::Store> = Arc::new(InMemoryStore::default());
    let mut state = AppState::fail_closed().with_store(store);
    state.config = config::GatewayConfig::default().with_rules(vec![
        scopegate_core::policy::Rule::exact(
            "anonymous",
            "tools/call",
            "gateway.health",
            PolicyDecision::Permit,
        ),
        scopegate_core::policy::Rule::exact(
            "token:rev-limit",
            "tools/call",
            "gateway.health",
            PolicyDecision::Permit,
        ),
    ]);
    state.config.mcp_default_upstream = None;
    state.config.admin_token_sha256 =
        Some("17d6bfe05d1b1fb7bc499f8e3f639c7b3eda4c40f321eef8887a0c04c89a99c5".to_string());
    state.config.runtime_hooks.enable_broker_injection = false;
    state.config.runtime_hooks.enable_rate_limit_state = true;
    let signer = BiscuitTokenEngine::new(biscuit_auth::PrivateKey::new());
    state.config.biscuit_root_public_key = Some(signer.root_public_key().to_bytes_hex());
    state.initialize_cedar_engine().expect("cedar engine init");
    state.configure_credential_broker();
    state.configure_mcp_runtime();
    (Arc::new(state), signer)
}

fn mcp_request(token: Option<&str>) -> Request<Body> {
    let mut call_params = json!({ "name": "gateway.health", "arguments": {} });
    if let Some(t) = token {
        call_params
            .as_object_mut()
            .unwrap()
            .insert("token".to_string(), json!(t));
    }
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": call_params
    });
    Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

#[tokio::test]
async fn rate_limit_token_budget_denies_after_limit() {
    let (state, signer) = rate_limited_state();
    let app = server::router(state);

    let encoded = signer
        .issue(&TaskToken::new(
            RevocationId::new("rev-limit"),
            vec![Scope::new("tools/call")],
            Budget::limited(1),
            Some(Expiry(9_999_999_999)),
        ))
        .expect("issue token");

    // First call consumes the token's single-call budget.
    let resp = app
        .clone()
        .oneshot(mcp_request(Some(&encoded)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Second call must be denied fail-closed by the token budget tracker.
    let resp = app
        .clone()
        .oneshot(mcp_request(Some(&encoded)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn poisoned_rate_tracker_lock_does_not_panic_request_path() {
    let (state, signer) = rate_limited_state();
    let poison_target = state.clone();
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _guard = poison_target.rate_tracker.lock().unwrap();
        panic!("intentional lock poisoning");
    }));

    let app = server::router(state);
    let encoded = signer
        .issue(&TaskToken::new(
            RevocationId::new("rev-limit"),
            vec![Scope::new("tools/call")],
            Budget::limited(1),
            Some(Expiry(9_999_999_999)),
        ))
        .expect("issue token");
    let resp = app
        .oneshot(mcp_request(Some(&encoded)))
        .await
        .expect("request must not panic on poisoned lock");
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn concurrency_limit_returns_503_when_at_capacity() {
    let store: Arc<dyn store::Store> = Arc::new(InMemoryStore::default());
    let mut state = AppState::fail_closed().with_store(store);
    state.config =
        config::GatewayConfig::default().with_rules(vec![scopegate_core::policy::Rule::exact(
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
