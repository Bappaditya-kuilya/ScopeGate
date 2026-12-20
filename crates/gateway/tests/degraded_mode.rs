use std::sync::{atomic::Ordering, Arc};

use gateway::api::{
    handle_readyz, handle_v1_approval_resolve, handle_v1_policies, handle_v1_task_attenuate,
    handle_v1_task_revoke, handle_v1_tasks, ApprovalPathResolveRequest, HttpStatus,
    PolicyUpsertRequest, TaskAttenuateRequest, TaskCreateRequest, TaskRevokeRequest, TaskTokenDto,
};
use gateway::state::{AppState, NodeMode};
use scopegate_core::policy::{PolicyDecision, Rule};
use store::{InMemoryStore, Store, UnimplementedStore};

fn state_with_store() -> AppState {
    let mut s =
        AppState::fail_closed().with_store(Arc::new(InMemoryStore::default()) as Arc<dyn Store>);
    s.config = s.config.clone().with_rules(vec![Rule::exact(
        "agent",
        "tool.invoke",
        "tool",
        PolicyDecision::Permit,
    )]);
    s
}

fn task_req() -> TaskCreateRequest {
    TaskCreateRequest {
        task_id: "t-degraded".into(),
        principal: "agent".into(),
        action: "tool.invoke".into(),
        resource: "tool".into(),
        token: Some(TaskTokenDto {
            revocation_id: "r-degraded".into(),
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

#[test]
fn node_mode_transitions_count_metrics_once() {
    let state = AppState::fail_closed();
    assert_eq!(state.node_mode(), NodeMode::Starting);
    assert_eq!(NodeMode::from_u8(0).as_str(), "starting");
    assert_eq!(NodeMode::from_u8(1).as_str(), "healthy");
    assert_eq!(NodeMode::from_u8(2).as_str(), "degraded");
    assert_eq!(NodeMode::from_u8(99), NodeMode::Starting);

    state.set_node_mode(NodeMode::Degraded);
    assert_eq!(state.metrics.node_mode.load(Ordering::Relaxed), 2);
    assert_eq!(
        state.metrics.mode_transitions_total.load(Ordering::Relaxed),
        1
    );

    // Same-set is a no-op for the counter.
    state.set_node_mode(NodeMode::Degraded);
    assert_eq!(state.metrics.node_mode.load(Ordering::Relaxed), 2);
    assert_eq!(
        state.metrics.mode_transitions_total.load(Ordering::Relaxed),
        1
    );

    let snap = state.metrics.snapshot_prometheus();
    assert!(snap.contains("scopegate_node_mode 2"), "{snap}");
    assert!(
        snap.contains("scopegate_node_mode_transitions_total 1"),
        "{snap}"
    );
}

#[tokio::test]
async fn poll_health_once_no_store_degrades() {
    let state = Arc::new(AppState::fail_closed());
    let mode = state.poll_health_once().await;
    assert_eq!(mode, NodeMode::Degraded);
    assert_eq!(state.node_mode(), NodeMode::Degraded);
}

#[tokio::test]
async fn poll_health_once_starting_to_healthy_and_recovers_from_degraded() {
    let state = Arc::new(state_with_store());
    assert_eq!(state.node_mode(), NodeMode::Starting);
    assert_eq!(state.poll_health_once().await, NodeMode::Healthy);

    state.set_node_mode(NodeMode::Degraded);
    assert_eq!(state.poll_health_once().await, NodeMode::Healthy);
}

#[tokio::test]
async fn prepare_gate_blocks_when_degraded_then_poller_recovers() {
    let state = Arc::new(state_with_store());
    state.set_node_mode(NodeMode::Degraded);
    let err = state.prepare_runtime_hooks().await.unwrap_err();
    assert!(err.contains("degraded_audit_unavailable"), "{err}");

    assert_eq!(state.poll_health_once().await, NodeMode::Healthy);
    state.prepare_runtime_hooks().await.unwrap();
}

#[tokio::test]
async fn readyz_degraded_503_healthy_200_starting_no_store_503() {
    // Degraded
    let degraded = state_with_store();
    degraded.set_node_mode(NodeMode::Degraded);
    let resp = handle_readyz(&degraded).await;
    assert_eq!(resp.status, HttpStatus::ServiceUnavailable);
    assert!(resp.fail_closed);
    let body = resp.body.unwrap();
    assert!(!body.ready);
    assert_eq!(body.reason.as_deref(), Some("degraded_audit_unavailable"));
    assert_eq!(body.mode.as_deref(), Some("degraded"));

    // Healthy: prepare sets Healthy + broker, so live broker check passes.
    let healthy = state_with_store();
    healthy.prepare_runtime_hooks().await.unwrap();
    assert_eq!(healthy.node_mode(), NodeMode::Healthy);
    let resp = handle_readyz(&healthy).await;
    assert_eq!(resp.status, HttpStatus::Ok, "{:?}", resp.error);
    let body = resp.body.unwrap();
    assert!(body.ready);
    assert_eq!(body.mode.as_deref(), Some("healthy"));

    // Starting + no store: legacy live probe.
    let starting = AppState::fail_closed();
    assert_eq!(starting.node_mode(), NodeMode::Starting);
    let resp = handle_readyz(&starting).await;
    assert_eq!(resp.status, HttpStatus::ServiceUnavailable);
    let body = resp.body.unwrap();
    assert_eq!(body.reason.as_deref(), Some("store_unavailable"));
    assert_eq!(body.mode.as_deref(), Some("starting"));
}

#[tokio::test]
async fn prepare_hooks_disabled_unhealthy_store_degrades_not_healthy() {
    // UnimplementedStore::health_check returns Err; with hooks disabled the
    // impl path is Ok, so only the store_healthy re-check can catch this.
    let mut s = AppState::fail_closed().with_store(Arc::new(UnimplementedStore) as Arc<dyn Store>);
    s.config.runtime_hooks.enable_rate_limit_state = false;
    s.config.runtime_hooks.persist_rate_limit_state = false;
    s.config.runtime_hooks.persist_audit_events = false;
    s.config.runtime_hooks.sync_revocations_from_store = false;
    s.config.runtime_hooks.use_approval_store = false;
    let state = Arc::new(s);
    let err = state.prepare_runtime_hooks().await.unwrap_err();
    assert!(err.contains("degraded_audit_unavailable"), "{err}");
    assert_eq!(state.node_mode(), NodeMode::Degraded);
    assert_eq!(state.poll_health_once().await, NodeMode::Degraded);
}

#[tokio::test]
async fn mutation_gate_degraded_task_create_is_503() {
    let state = state_with_store();
    state.set_node_mode(NodeMode::Degraded);
    let resp = handle_v1_tasks(&state, task_req()).await;
    assert_eq!(resp.status, HttpStatus::ServiceUnavailable);
    assert!(resp.fail_closed);
    assert!(resp
        .error
        .unwrap_or_default()
        .contains("degraded_audit_unavailable"));
}

#[tokio::test]
async fn mutation_gates_degraded_revoke_attenuate_resolve_policy_are_503() {
    let state = state_with_store();
    state.set_node_mode(NodeMode::Degraded);

    // Gate fires before any store op: unknown ids would otherwise be 404.
    let revoke = handle_v1_task_revoke(&state, "t-degraded", TaskRevokeRequest::default()).await;
    assert_eq!(revoke.status, HttpStatus::ServiceUnavailable);
    assert!(revoke.fail_closed);
    assert!(revoke
        .error
        .unwrap_or_default()
        .contains("degraded_audit_unavailable"));

    let attenuate = handle_v1_task_attenuate(
        &state,
        "t-degraded",
        TaskAttenuateRequest {
            parent_token: "x".into(),
            scopes: vec!["tool.invoke".into()],
            ..Default::default()
        },
    )
    .await;
    assert_eq!(attenuate.status, HttpStatus::ServiceUnavailable);
    assert!(attenuate.fail_closed);
    assert!(attenuate
        .error
        .unwrap_or_default()
        .contains("degraded_audit_unavailable"));

    let resolve = handle_v1_approval_resolve(
        &state,
        "a-degraded",
        ApprovalPathResolveRequest {
            action: Some("approve".into()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(resolve.status, HttpStatus::ServiceUnavailable);
    assert!(resolve.fail_closed);
    assert!(resolve
        .error
        .unwrap_or_default()
        .contains("degraded_audit_unavailable"));

    let policy = handle_v1_policies(
        &state,
        Some(PolicyUpsertRequest {
            id: "p-degraded".into(),
            body: "{}".into(),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(policy.status, HttpStatus::ServiceUnavailable);
    assert!(policy.fail_closed);
    assert!(policy
        .error
        .unwrap_or_default()
        .contains("degraded_audit_unavailable"));
}
