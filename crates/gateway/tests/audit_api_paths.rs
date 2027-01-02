use std::sync::Arc;

use gateway::api::{
    handle_v1_approval_resolve, handle_v1_approvals, handle_v1_audit_anchor,
    handle_v1_audit_verify, handle_v1_policies, handle_v1_task_revoke, handle_v1_tasks,
    ApprovalDecisionRequest, ApprovalPathResolveRequest, HttpStatus, PolicyUpsertRequest,
    TaskCreateRequest, TaskRevokeRequest, TaskTokenDto,
};
use gateway::state::AppState;
#[allow(unused_imports)]
use scopegate_core::audit::{sha256_chain_anchor, verify_sha256_chain_anchor, Sha256Hasher};
use scopegate_core::policy::{PolicyDecision, Rule};
use store::{AuditEvent, AuditQuery, InMemoryStore, Store, StoreError};

fn state_with_store() -> AppState {
    let mut st = AppState::fail_closed().with_store(Arc::new(InMemoryStore::default()));
    st.config = st.config.clone().with_rules(vec![Rule::exact(
        "agent",
        "tool.invoke",
        "tool",
        PolicyDecision::Permit,
    )]);
    st
}

#[allow(dead_code)]
fn state_with_store_sha256() -> AppState {
    let mut st = AppState::fail_closed().with_store(Arc::new(InMemoryStore::default()));
    st.config = st.config.clone().with_rules(vec![Rule::exact(
        "agent",
        "tool.invoke",
        "tool",
        PolicyDecision::Permit,
    )]);
    st.config.audit_algorithm = Some("sha256".to_string());
    st
}

fn task_req(task_id: &str) -> TaskCreateRequest {
    TaskCreateRequest {
        task_id: task_id.into(),
        principal: "agent".into(),
        action: "tool.invoke".into(),
        resource: "tool".into(),
        token: Some(TaskTokenDto {
            revocation_id: format!("rev-{task_id}"),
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

// Store wrapper that simulates an audit append failure while delegating every other
// operation to an in-memory store. Shared by the fail-closed tests below.
#[derive(Clone)]
struct FailAudit {
    inner: Arc<InMemoryStore>,
}

#[async_trait::async_trait]
impl Store for FailAudit {
    fn backend(&self) -> store::BackendKind {
        self.inner.backend()
    }
    async fn append_audit_event(&self, _event: AuditEvent) -> store::StoreResult<AuditEvent> {
        Err(StoreError::Unavailable(
            "simulated audit append failure".into(),
        ))
    }
    async fn query_audit(&self, q: AuditQuery) -> store::StoreResult<Vec<AuditEvent>> {
        self.inner.query_audit(q).await
    }
    async fn verify_audit_chain(&self) -> store::StoreResult<store::AuditVerificationReport> {
        self.inner.verify_audit_chain().await
    }
    async fn create_approval(
        &self,
        a: store::ApprovalRecord,
    ) -> store::StoreResult<store::ApprovalRecord> {
        self.inner.create_approval(a).await
    }
    async fn get_approval(&self, id: &str) -> store::StoreResult<Option<store::ApprovalRecord>> {
        self.inner.get_approval(id).await
    }
    async fn list_approvals(
        &self,
        q: store::ApprovalQuery,
    ) -> store::StoreResult<Vec<store::ApprovalRecord>> {
        self.inner.list_approvals(q).await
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
    async fn upsert_task(&self, t: store::TaskRecord) -> store::StoreResult<store::TaskRecord> {
        self.inner.upsert_task(t).await
    }
    async fn get_task(&self, id: &str) -> store::StoreResult<Option<store::TaskRecord>> {
        self.inner.get_task(id).await
    }
    async fn list_tasks(&self, q: store::TaskQuery) -> store::StoreResult<Vec<store::TaskRecord>> {
        self.inner.list_tasks(q).await
    }
    async fn upsert_policy(
        &self,
        p: store::PolicyRecord,
    ) -> store::StoreResult<store::PolicyRecord> {
        self.inner.upsert_policy(p).await
    }
    async fn get_active_policy(&self) -> store::StoreResult<Option<store::PolicyRecord>> {
        self.inner.get_active_policy().await
    }
    async fn record_revocation(
        &self,
        r: store::RevocationRecord,
    ) -> store::StoreResult<store::RevocationRecord> {
        self.inner.record_revocation(r).await
    }
    async fn list_revocations(
        &self,
        q: store::RevocationQuery,
    ) -> store::StoreResult<Vec<store::RevocationRecord>> {
        self.inner.list_revocations(q).await
    }
    async fn record_taint_snapshot(
        &self,
        s: store::TaintSnapshotRecord,
    ) -> store::StoreResult<store::TaintSnapshotRecord> {
        self.inner.record_taint_snapshot(s).await
    }
    async fn list_taint_snapshots(
        &self,
        q: store::TaintSnapshotQuery,
    ) -> store::StoreResult<Vec<store::TaintSnapshotRecord>> {
        self.inner.list_taint_snapshots(q).await
    }
    async fn get_tool_pin(
        &self,
        u: &str,
        t: &str,
    ) -> store::StoreResult<Option<store::ToolPinRecord>> {
        self.inner.get_tool_pin(u, t).await
    }
    async fn upsert_tool_pin(
        &self,
        r: store::ToolPinRecord,
    ) -> store::StoreResult<store::ToolPinRecord> {
        self.inner.upsert_tool_pin(r).await
    }
    async fn save_rate_limit_snapshot_cas(
        &self,
        s: &store::RateLimitSnapshotRecord,
        _v: u32,
    ) -> store::StoreResult<store::RateLimitSnapshotRecord> {
        self.inner.save_rate_limit_snapshot_cas(s, 0).await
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

#[tokio::test]
async fn task_revoke_appends_audit_and_chain_verifies() {
    let st = state_with_store();
    let create = handle_v1_tasks(&st, task_req("t1")).await;
    assert_eq!(create.status, HttpStatus::Ok);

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
    assert!(revoked.body.as_ref().unwrap().revoked);

    let store = st.store.as_ref().unwrap();
    let events = store
        .query_audit(AuditQuery {
            task_id: Some("t1".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(events
        .iter()
        .any(|e| e.tool.as_deref() == Some("task.revoke") && e.decision == "revoked"));
    let verify = handle_v1_audit_verify(&st).await;
    assert_eq!(verify.status, HttpStatus::Ok);
    assert!(verify.body.unwrap().ok);
}

#[tokio::test]
async fn task_revoke_fails_closed_when_audit_append_fails() {
    let inner = Arc::new(InMemoryStore::default());
    inner
        .upsert_task(store::TaskRecord {
            id: "t1".into(),
            parent_id: None,
            token_id: "tok".into(),
            scopes: "[\"tool.invoke\"]".into(),
            budget: 1,
            expires_at: "1000000000".into(),
            revoked: false,
            revocation_reason: None,
            taint_snapshot_id: None,
        })
        .await
        .unwrap();

    let st = AppState::fail_closed().with_store(Arc::new(FailAudit { inner }));
    let resp = handle_v1_task_revoke(
        &st,
        "t1",
        TaskRevokeRequest {
            reason: Some("manual".into()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(resp.status, HttpStatus::ServiceUnavailable);
    assert!(resp.fail_closed);
    assert!(resp
        .error
        .unwrap_or_default()
        .contains("audit append failed (fail-closed)"));
}

#[tokio::test]
async fn approval_resolve_appends_audit_and_chain_verifies() {
    let st = state_with_store();
    let created = handle_v1_approvals(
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
    assert_eq!(created.status, HttpStatus::Ok);

    let resolved = handle_v1_approval_resolve(
        &st,
        "a1",
        ApprovalPathResolveRequest {
            action: Some("approve".into()),
            authenticated_identity: Some("admin".into()),
            now: Some(2),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(resolved.status, HttpStatus::Ok);

    let store = st.store.as_ref().unwrap();
    let events = store.query_audit(AuditQuery::default()).await.unwrap();
    assert!(events
        .iter()
        .any(|e| e.tool.as_deref() == Some("approval.resolve") && e.decision == "approved"));
    let verify = handle_v1_audit_verify(&st).await;
    assert_eq!(verify.status, HttpStatus::Ok);
    assert!(verify.body.unwrap().ok);
}

#[tokio::test]
async fn approval_resolve_fails_closed_when_audit_append_fails() {
    let inner = Arc::new(InMemoryStore::default());
    inner
        .create_approval(store::ApprovalRecord {
            id: "a1".into(),
            task_id: "task-a".into(),
            tool: "act".into(),
            args_hash: "h".into(),
            status: store::ApprovalStatus::Pending,
            created_at: "1".into(),
            resolved_at: None,
            resolver: None,
        })
        .await
        .unwrap();

    let st = AppState::fail_closed().with_store(Arc::new(FailAudit { inner }));
    let resp = handle_v1_approvals(
        &st,
        ApprovalDecisionRequest {
            id: "a1".into(),
            action: Some("approve".into()),
            principal: Some("admin".into()),
            authenticated_identity: Some("admin".into()),
            now: Some(2),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(resp.status, HttpStatus::ServiceUnavailable);
    assert!(resp.fail_closed);
    assert!(resp
        .error
        .unwrap_or_default()
        .contains("audit append failed (fail-closed)"));
}

fn create_req(id: &str) -> ApprovalDecisionRequest {
    ApprovalDecisionRequest {
        id: id.into(),
        action: Some("create".into()),
        principal: Some("u".into()),
        tool: Some("act".into()),
        resource: Some("task-a".into()),
        now: Some(1),
        args_hash: Some("h".into()),
        ..Default::default()
    }
}

fn resolve_req(action: &str, resolver: &str) -> ApprovalPathResolveRequest {
    ApprovalPathResolveRequest {
        action: Some(action.into()),
        authenticated_identity: Some(resolver.into()),
        now: Some(2),
        ..Default::default()
    }
}

#[tokio::test]
async fn approval_create_appends_create_audit_event_and_chain_verifies() {
    // Successful approval creation is audited with an approval.create event.
    let st = state_with_store();
    let created = handle_v1_approvals(&st, create_req("a1")).await;
    assert_eq!(created.status, HttpStatus::Ok);

    let store = st.store.as_ref().unwrap();
    let events = store.query_audit(AuditQuery::default()).await.unwrap();
    let created_events: Vec<_> = events
        .iter()
        .filter(|e| e.tool.as_deref() == Some("approval.create"))
        .collect();
    assert_eq!(
        created_events.len(),
        1,
        "expected one approval.create audit: {events:?}"
    );
    assert_eq!(created_events[0].decision, "pending");
    assert_eq!(created_events[0].task_id.as_deref(), Some("task-a"));

    let approval = store
        .get_approval("a1")
        .await
        .unwrap()
        .expect("approval stored");
    assert_eq!(approval.status, store::ApprovalStatus::Pending);

    let verify = handle_v1_audit_verify(&st).await;
    assert_eq!(verify.status, HttpStatus::Ok);
    assert!(verify.body.unwrap().ok);
}

#[tokio::test]
async fn approval_create_fails_closed_without_leaving_pending_approval() {
    let inner = Arc::new(InMemoryStore::default());
    let st = AppState::fail_closed().with_store(Arc::new(FailAudit {
        inner: inner.clone(),
    }));
    let resp = handle_v1_approvals(&st, create_req("a1")).await;
    assert_eq!(resp.status, HttpStatus::ServiceUnavailable);
    assert!(resp.fail_closed);

    let approval = inner
        .get_approval("a1")
        .await
        .unwrap()
        .expect("approval persisted");
    assert_ne!(
        approval.status,
        store::ApprovalStatus::Pending,
        "fail-closed create must not leave an unaudited pending approval"
    );
    assert_eq!(approval.status, store::ApprovalStatus::Expired);
    let events = inner.query_audit(AuditQuery::default()).await.unwrap();
    assert!(events.is_empty());

    // The expired approval cannot be approved afterwards.
    let healthy = AppState::fail_closed().with_store(inner.clone());
    let resolved =
        handle_v1_approval_resolve(&healthy, "a1", resolve_req("approve", "admin")).await;
    assert_eq!(resolved.status, HttpStatus::Conflict);
    let approval = inner.get_approval("a1").await.unwrap().unwrap();
    assert_eq!(approval.status, store::ApprovalStatus::Expired);
}

#[tokio::test]
async fn approval_resolve_retry_after_audit_failure_is_idempotent_for_same_decision() {
    let inner = Arc::new(InMemoryStore::default());
    inner
        .create_approval(store::ApprovalRecord {
            id: "a1".into(),
            task_id: "task-a".into(),
            tool: "act".into(),
            args_hash: "h".into(),
            status: store::ApprovalStatus::Pending,
            created_at: "1".into(),
            resolved_at: None,
            resolver: None,
        })
        .await
        .unwrap();

    let failing = AppState::fail_closed().with_store(Arc::new(FailAudit {
        inner: inner.clone(),
    }));
    let first = handle_v1_approval_resolve(&failing, "a1", resolve_req("approve", "admin")).await;
    assert_eq!(first.status, HttpStatus::ServiceUnavailable);
    let approval = inner.get_approval("a1").await.unwrap().unwrap();
    assert_eq!(approval.status, store::ApprovalStatus::Approved);
    assert_eq!(approval.resolver.as_deref(), Some("admin"));

    // Audit store recovers. A different decision still conflicts and writes nothing.
    let healthy = AppState::fail_closed().with_store(inner.clone());
    let different = handle_v1_approval_resolve(&healthy, "a1", resolve_req("deny", "admin")).await;
    assert_eq!(different.status, HttpStatus::Conflict);
    let other_resolver =
        handle_v1_approval_resolve(&healthy, "a1", resolve_req("approve", "other-admin")).await;
    assert_eq!(other_resolver.status, HttpStatus::Conflict);
    let events = inner.query_audit(AuditQuery::default()).await.unwrap();
    assert!(!events
        .iter()
        .any(|e| e.tool.as_deref() == Some("approval.resolve")));

    // Same decision and resolver completes the missing audit and returns Ok.
    let retry = handle_v1_approval_resolve(&healthy, "a1", resolve_req("approve", "admin")).await;
    assert_eq!(retry.status, HttpStatus::Ok);
    assert_eq!(retry.body.as_ref().unwrap().status, "approved");
    let events = inner.query_audit(AuditQuery::default()).await.unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.tool.as_deref() == Some("approval.resolve") && e.decision == "approved")
            .count(),
        1
    );

    // Once the resolve is audited, a further identical retry conflicts as a duplicate.
    let again = handle_v1_approval_resolve(&healthy, "a1", resolve_req("approve", "admin")).await;
    assert_eq!(again.status, HttpStatus::Conflict);
    let events = inner.query_audit(AuditQuery::default()).await.unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.tool.as_deref() == Some("approval.resolve"))
            .count(),
        1
    );
    let approval = inner.get_approval("a1").await.unwrap().unwrap();
    assert_eq!(approval.status, store::ApprovalStatus::Approved);
    let verify = handle_v1_audit_verify(&healthy).await;
    assert_eq!(verify.status, HttpStatus::Ok);
    assert!(verify.body.unwrap().ok);
}

#[tokio::test]
async fn approval_resolve_retry_still_fails_closed_when_audit_keeps_failing() {
    let inner = Arc::new(InMemoryStore::default());
    inner
        .create_approval(store::ApprovalRecord {
            id: "a1".into(),
            task_id: "task-a".into(),
            tool: "act".into(),
            args_hash: "h".into(),
            status: store::ApprovalStatus::Pending,
            created_at: "1".into(),
            resolved_at: None,
            resolver: None,
        })
        .await
        .unwrap();
    let failing = AppState::fail_closed().with_store(Arc::new(FailAudit {
        inner: inner.clone(),
    }));
    let first = handle_v1_approval_resolve(&failing, "a1", resolve_req("approve", "admin")).await;
    assert_eq!(first.status, HttpStatus::ServiceUnavailable);
    let retry = handle_v1_approval_resolve(&failing, "a1", resolve_req("approve", "admin")).await;
    assert_eq!(retry.status, HttpStatus::ServiceUnavailable);
    let approval = inner.get_approval("a1").await.unwrap().unwrap();
    assert_eq!(approval.status, store::ApprovalStatus::Approved);
}

#[tokio::test]
async fn policy_upsert_appends_audit_and_chain_verifies() {
    let st = state_with_store();
    let up = handle_v1_policies(
        &st,
        Some(PolicyUpsertRequest {
            id: "p1".into(),
            body: r#"{"allow":true}"#.into(),
            version: Some(1),
            active: Some(true),
            rule: None,
        }),
    )
    .await;
    assert_eq!(up.status, HttpStatus::Ok);

    let store = st.store.as_ref().unwrap();
    let events = store.query_audit(AuditQuery::default()).await.unwrap();
    assert!(events
        .iter()
        .any(|e| e.tool.as_deref() == Some("policy.upsert") && e.decision == "upserted"));
    let verify = handle_v1_audit_verify(&st).await;
    assert_eq!(verify.status, HttpStatus::Ok);
    assert!(verify.body.unwrap().ok);
}

#[tokio::test]
async fn policy_upsert_fails_closed_when_audit_append_fails() {
    let inner = Arc::new(InMemoryStore::default());
    let st = AppState::fail_closed().with_store(Arc::new(FailAudit { inner }));
    let resp = handle_v1_policies(
        &st,
        Some(PolicyUpsertRequest {
            id: "p1".into(),
            body: r#"{"allow":true}"#.into(),
            version: Some(1),
            active: Some(true),
            rule: None,
        }),
    )
    .await;
    assert_eq!(resp.status, HttpStatus::ServiceUnavailable);
    assert!(resp.fail_closed);
    assert!(resp
        .error
        .unwrap_or_default()
        .contains("audit append failed (fail-closed)"));
}

#[tokio::test]
async fn mutation_audit_chain_remains_verifiable_across_paths() {
    // Small provable hash-chain guarantee: mixed mutation audit appends preserve chain integrity.
    let st = state_with_store();
    let _ = handle_v1_tasks(&st, task_req("t1")).await;
    let _ = handle_v1_policies(
        &st,
        Some(PolicyUpsertRequest {
            id: "p1".into(),
            body: r#"{"allow":true}"#.into(),
            version: Some(1),
            active: Some(true),
            rule: None,
        }),
    )
    .await;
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
    let _ = handle_v1_approval_resolve(
        &st,
        "a1",
        ApprovalPathResolveRequest {
            action: Some("deny".into()),
            authenticated_identity: Some("admin".into()),
            now: Some(2),
            ..Default::default()
        },
    )
    .await;
    let _ = handle_v1_task_revoke(&st, "t1", TaskRevokeRequest::default()).await;

    let verify = handle_v1_audit_verify(&st).await;
    assert_eq!(verify.status, HttpStatus::Ok);
    let rep = verify.body.unwrap();
    assert!(
        rep.ok,
        "audit chain should verify after mixed mutations: {rep:?}"
    );
    assert!(rep.checked_events >= 4);
}

#[cfg(feature = "sha2")]
#[tokio::test]
async fn sha256_audit_anchor_returns_anchor_when_configured() {
    let st = state_with_store_sha256();
    let _ = handle_v1_tasks(&st, task_req("t1")).await;
    let _ = handle_v1_task_revoke(&st, "t1", TaskRevokeRequest::default()).await;

    let resp = handle_v1_audit_anchor(&st).await;
    assert_eq!(resp.status, HttpStatus::Ok);
    let body = resp.body.unwrap();
    assert_eq!(body.algorithm, "sha256");
    assert_eq!(body.anchor.len(), 64); // SHA-256 hex = 64 chars
    assert!(body.head_seq > 0);
    assert_eq!(body.head_hash.len(), 64);
}

#[tokio::test]
async fn sha256_audit_anchor_404_when_fnv_configured() {
    let mut st = state_with_store();
    st.config.audit_algorithm = Some("fnv".to_string()); // explicit legacy config (default is now sha256)
    let _ = handle_v1_tasks(&st, task_req("t1")).await;

    let resp = handle_v1_audit_anchor(&st).await;
    assert_eq!(resp.status, HttpStatus::NotFound);
    assert!(resp.fail_closed);
    assert!(resp.error.unwrap().contains("audit anchor unsupported"));
}

#[cfg(feature = "sha2")]
#[tokio::test]
async fn sha256_audit_chain_verifies_and_anchor_matches() {
    let st = state_with_store_sha256();
    let _ = handle_v1_tasks(&st, task_req("t1")).await;
    let _ = handle_v1_task_revoke(&st, "t1", TaskRevokeRequest::default()).await;

    // Get the anchor
    let anchor_resp = handle_v1_audit_anchor(&st).await;
    assert_eq!(anchor_resp.status, HttpStatus::Ok);
    let anchor = anchor_resp.body.unwrap().anchor;

    // Verify the chain against the anchor using core helpers
    // Store uses seq starting at 1; core expects seq starting at 0. Adjust by -1.
    let store = st.store.as_ref().unwrap();
    let events = store.query_audit(AuditQuery::default()).await.unwrap();
    let mut chain: Vec<scopegate_core::audit::AuditEntry> = Vec::with_capacity(events.len());
    for ev in &events {
        let prev_hash_bytes = ev.prev_hash.clone().unwrap_or_default();
        let prev_hash = if prev_hash_bytes.is_empty() {
            "genesis".to_string()
        } else {
            String::from_utf8(prev_hash_bytes.clone())
                .unwrap_or_else(|_| hex::encode(&prev_hash_bytes))
        };
        let hash_bytes = ev.hash.clone().unwrap_or_default();
        let hash = if hash_bytes.is_empty() {
            String::new()
        } else {
            String::from_utf8(hash_bytes.clone()).unwrap_or_else(|_| hex::encode(&hash_bytes))
        };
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

    // Chain should verify with SHA-256
    let verify_result = verify_sha256_chain_anchor(&chain, &anchor);
    assert!(
        verify_result.is_ok(),
        "sha256 chain anchor verification failed: {:?}",
        verify_result
    );
}

#[cfg(feature = "sha2")]
#[tokio::test]
async fn sha256_audit_anchor_detects_tamper() {
    let st = state_with_store_sha256();
    let _ = handle_v1_tasks(&st, task_req("t1")).await;

    let store = st.store.as_ref().unwrap();
    let events = store.query_audit(AuditQuery::default()).await.unwrap();
    let mut chain: Vec<scopegate_core::audit::AuditEntry> = Vec::with_capacity(events.len());
    for ev in &events {
        let prev_hash_bytes = ev.prev_hash.clone().unwrap_or_default();
        let prev_hash = if prev_hash_bytes.is_empty() {
            "genesis".to_string()
        } else {
            String::from_utf8(prev_hash_bytes.clone())
                .unwrap_or_else(|_| hex::encode(&prev_hash_bytes))
        };
        let hash_bytes = ev.hash.clone().unwrap_or_default();
        let hash = if hash_bytes.is_empty() {
            String::new()
        } else {
            String::from_utf8(hash_bytes.clone()).unwrap_or_else(|_| hex::encode(&hash_bytes))
        };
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

    let original_anchor = sha256_chain_anchor(&chain);
    assert_eq!(verify_sha256_chain_anchor(&chain, &original_anchor), Ok(()));

    // Tamper: change a decision
    chain[0].decision = "tampered".to_string();
    chain[0].hash = chain[0].compute_hash_with(&Sha256Hasher);
    // Chain should no longer verify against original anchor
    let result = verify_sha256_chain_anchor(&chain, &original_anchor);
    assert!(
        result.is_err(),
        "tampered chain should not verify against original anchor"
    );
}

#[tokio::test]
async fn fnv_configured_audit_chain_still_verifies() {
    // Explicit fnv (legacy) config should still work as before
    let mut st = state_with_store();
    st.config.audit_algorithm = Some("fnv".to_string());
    let _ = handle_v1_tasks(&st, task_req("t1")).await;
    let _ = handle_v1_task_revoke(&st, "t1", TaskRevokeRequest::default()).await;

    let verify = handle_v1_audit_verify(&st).await;
    assert_eq!(verify.status, HttpStatus::Ok);
    assert!(verify.body.unwrap().ok);

    // Anchor endpoint should 404 for fnv
    let anchor_resp = handle_v1_audit_anchor(&st).await;
    assert_eq!(anchor_resp.status, HttpStatus::NotFound);
}
