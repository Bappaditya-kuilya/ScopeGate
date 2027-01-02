//! Live Postgres integration tests for `PostgresStore` (PRD §8.5 S2, M8 scaffold).
//!
//! Env-gated on `SCOPEGATE_PG_URL`. When unset, every test prints a skip
//! notice and returns — no connection is attempted. The whole file compiles
//! out unless the `postgres-sqlx` feature is enabled, so default-feature
//! runs are unaffected.
//!
//! Validated against live PostgreSQL when `SCOPEGATE_PG_URL` is set;
//! skips green when unset.

#![cfg(feature = "postgres-sqlx")]

use std::env;

use store::{
    ApprovalQuery, ApprovalRecord, ApprovalStatus, AuditEvent, AuditQuery, BackendKind,
    PolicyRecord, PostgresStore, RateLimitSnapshotRecord, RevocationQuery, RevocationRecord, Store,
    StoreConfig, StoreError, TaintSnapshotQuery, TaintSnapshotRecord, TaskQuery, TaskRecord,
    ToolPinRecord,
};

const PG_URL_ENV: &str = "SCOPEGATE_PG_URL";

/// Tables created by the Postgres migrations (001_init, 002_tool_pins,
/// 003_rate_limit_snapshots), plus the migration tracking table.
const TABLES_TO_DROP: &[&str] = &[
    "policies",
    "tasks",
    "approvals",
    "audit_events",
    "revocations",
    "taint_snapshots",
    "tool_pins",
    "rate_limit_snapshots",
    "_schema_migrations",
];

/// Serializes live tests within this binary: every test resets the shared
/// database in setup, so parallel tests would drop each other's tables.
static PG_LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();

async fn pg_lock() -> tokio::sync::MutexGuard<'static, ()> {
    PG_LOCK
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await
}

/// Drops all known tables so repeated runs work against the same database.
async fn reset_schema(url: &str) {
    let pool = sqlx::PgPool::connect(url)
        .await
        .expect("postgres reset connect");
    for table in TABLES_TO_DROP {
        let sql = format!("DROP TABLE IF EXISTS {table} CASCADE");
        sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .execute(&pool)
            .await
            .expect("postgres reset drop table");
    }
    pool.close().await;
}

/// Connects to the live Postgres URL, resets the schema, applies migrations,
/// and returns the store plus the lock guard serializing this test binary.
/// Returns `None` (test skips) when `SCOPEGATE_PG_URL` is unset.
async fn connected_store() -> Option<(PostgresStore, String, tokio::sync::MutexGuard<'static, ()>)>
{
    let guard = pg_lock().await;
    let url = env::var(PG_URL_ENV).ok()?;
    let mut store = PostgresStore::new(StoreConfig {
        backend: BackendKind::Postgres,
        database_url: url.clone(),
        fail_closed_on_audit_error: true,
    })
    .expect("postgres store config");
    store.connect().await.expect("postgres connect");
    reset_schema(&url).await;
    let applied = store.migrate().await.expect("postgres migrate");
    assert!(
        !applied.is_empty(),
        "first migrate should apply migrations, got {applied:?}"
    );
    Some((store, url, guard))
}

#[ignore = "requires SCOPEGATE_PG_URL"]
#[tokio::test]
async fn pg_live_connect_migrate_remigrate_audit_and_restart_continuity() {
    let (store, url, _pg_guard) = match connected_store().await {
        Some(s) => s,
        None => {
            eprintln!(
                "SKIP pg_live_connect_migrate_remigrate_audit_and_restart_continuity: {PG_URL_ENV} is not set"
            );
            return;
        }
    };

    // Idempotent re-migrate: second run applies nothing.
    let applied = store.migrate().await.expect("postgres re-migrate");
    assert!(
        applied.is_empty(),
        "re-migrate must be idempotent, got {applied:?}"
    );

    // Health check on a connected pool.
    store.health_check().await.expect("postgres health check");

    // Audit append #1 + verify + query.
    let ev1 = store
        .append_audit_event(AuditEvent {
            ts: "2026-12-02T00:00:00Z".into(),
            decision: "allow".into(),
            task_id: Some("task-1".into()),
            tool: Some("tool.test".into()),
            ..Default::default()
        })
        .await
        .expect("postgres audit append #1");
    assert_eq!(ev1.seq, 1);
    assert!(ev1.hash.is_some());

    let report = store
        .verify_audit_chain()
        .await
        .expect("postgres verify chain #1");
    assert!(report.ok, "fresh chain must verify: {:?}", report.message);
    assert_eq!(report.checked_events, 1);

    let rows = store
        .query_audit(AuditQuery::default())
        .await
        .expect("postgres query audit");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].seq, 1);

    // Audit append #2 chains off #1.
    let ev2 = store
        .append_audit_event(AuditEvent {
            ts: "2026-12-02T00:00:01Z".into(),
            decision: "deny".into(),
            task_id: Some("task-1".into()),
            reason: Some("scoped".into()),
            ..Default::default()
        })
        .await
        .expect("postgres audit append #2");
    assert_eq!(ev2.seq, 2);
    assert_eq!(ev2.prev_hash.as_deref(), ev1.hash.as_deref());

    let report = store
        .verify_audit_chain()
        .await
        .expect("postgres verify chain #2");
    assert!(report.ok);
    assert_eq!(report.checked_events, 2);

    // Restart continuity: a fresh store handle on the same DB sees committed data.
    let mut store2 = PostgresStore::new(StoreConfig {
        backend: BackendKind::Postgres,
        database_url: url,
        fail_closed_on_audit_error: true,
    })
    .expect("postgres store #2 config");
    store2.connect().await.expect("postgres store #2 connect");
    let rows = store2
        .query_audit(AuditQuery::default())
        .await
        .expect("postgres store #2 query audit");
    assert_eq!(rows.len(), 2, "restart continuity: both events visible");
    let report = store2
        .verify_audit_chain()
        .await
        .expect("postgres store #2 verify");
    assert!(report.ok);
    assert_eq!(report.checked_events, 2);
}

#[ignore = "requires SCOPEGATE_PG_URL"]
#[tokio::test]
async fn pg_live_tasks_upsert_get_list() {
    let (store, _url, _pg_guard) = match connected_store().await {
        Some(s) => s,
        None => {
            eprintln!("SKIP pg_live_tasks_upsert_get_list: {PG_URL_ENV} is not set");
            return;
        }
    };

    store
        .upsert_task(TaskRecord {
            id: "t1".into(),
            token_id: "tok-a".into(),
            scopes: "[]".into(),
            budget: 1,
            expires_at: "x".into(),
            ..Default::default()
        })
        .await
        .expect("postgres upsert task t1");
    store
        .upsert_task(TaskRecord {
            id: "t2".into(),
            token_id: "tok-b".into(),
            scopes: "[]".into(),
            budget: 2,
            expires_at: "x".into(),
            ..Default::default()
        })
        .await
        .expect("postgres upsert task t2");

    let got = store
        .get_task("t1")
        .await
        .expect("postgres get task t1")
        .expect("task t1 exists");
    assert_eq!(got.token_id, "tok-a");
    assert_eq!(got.budget, 1);
    assert!(store
        .get_task("missing")
        .await
        .expect("postgres get missing task")
        .is_none());

    // Re-upsert replaces the stored row.
    store
        .upsert_task(TaskRecord {
            id: "t1".into(),
            token_id: "tok-a".into(),
            scopes: "[]".into(),
            budget: 9,
            expires_at: "y".into(),
            ..Default::default()
        })
        .await
        .expect("postgres re-upsert task t1");
    let got = store
        .get_task("t1")
        .await
        .expect("postgres get task t1 after re-upsert")
        .expect("task t1 exists after re-upsert");
    assert_eq!(got.budget, 9);
    assert_eq!(got.expires_at, "y");

    let tok_a = store
        .list_tasks(TaskQuery {
            token_id: Some("tok-a".into()),
            ..Default::default()
        })
        .await
        .expect("postgres list tasks tok-a");
    assert_eq!(tok_a.len(), 1);
    assert_eq!(tok_a[0].id, "t1");

    let all = store
        .list_tasks(TaskQuery::default())
        .await
        .expect("postgres list tasks all");
    assert_eq!(
        all.iter().map(|t| t.id.as_str()).collect::<Vec<_>>(),
        vec!["t1", "t2"]
    );
}
#[ignore = "requires SCOPEGATE_PG_URL"]
#[tokio::test]
async fn pg_live_list_tasks_paginates() {
    let (store, _url, _pg_guard) = match connected_store().await {
        Some(s) => s,
        None => {
            eprintln!("SKIP pg_live_list_tasks_paginates: {PG_URL_ENV} is not set");
            return;
        }
    };

    for i in 0..150 {
        store
            .upsert_task(TaskRecord {
                id: format!("t{i:03}"),
                token_id: "tok".into(),
                scopes: "[]".into(),
                budget: 1,
                expires_at: "x".into(),
                ..Default::default()
            })
            .await
            .expect("postgres seed task");
    }

    let page2 = store
        .list_tasks(TaskQuery {
            limit: Some(100),
            offset: Some(100),
            ..Default::default()
        })
        .await
        .expect("postgres list tasks page 2");
    assert_eq!(page2.len(), 50);
    assert_eq!(page2[0].id, "t100");

    let past_end = store
        .list_tasks(TaskQuery {
            limit: Some(100),
            offset: Some(150),
            ..Default::default()
        })
        .await
        .expect("postgres list tasks past end");
    assert!(past_end.is_empty());

    let all = store
        .list_tasks(TaskQuery::default())
        .await
        .expect("postgres list all tasks");
    assert_eq!(all.len(), 150);
}
#[ignore = "requires SCOPEGATE_PG_URL"]
#[tokio::test]
async fn pg_live_approvals_create_get_list_resolve_and_duplicate_conflict() {
    let (store, _url, _pg_guard) = match connected_store().await {
        Some(s) => s,
        None => {
            eprintln!(
                "SKIP pg_live_approvals_create_get_list_resolve_and_duplicate_conflict: \
                 {PG_URL_ENV} is not set"
            );
            return;
        }
    };

    let approval = ApprovalRecord {
        id: "ap1".into(),
        task_id: "task1".into(),
        tool: "echo".into(),
        args_hash: "h".into(),
        status: ApprovalStatus::Pending,
        created_at: "t".into(),
        ..Default::default()
    };
    let created = store
        .create_approval(approval.clone())
        .await
        .expect("postgres create approval");
    assert_eq!(created.status, ApprovalStatus::Pending);
    assert_eq!(
        store
            .get_approval("ap1")
            .await
            .expect("postgres get approval")
            .expect("approval ap1 exists")
            .tool,
        "echo"
    );

    let dup = store.create_approval(approval).await.unwrap_err();
    assert!(matches!(dup, StoreError::Conflict(_)), "{dup:?}");

    let listed = store
        .list_approvals(ApprovalQuery {
            task_id: Some("task1".into()),
            status: Some(ApprovalStatus::Pending),
            ..Default::default()
        })
        .await
        .expect("postgres list approvals pending");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, "ap1");

    let resolved = store
        .resolve_approval(
            "ap1",
            ApprovalStatus::Approved,
            Some("user".into()),
            "t2".into(),
        )
        .await
        .expect("postgres resolve approval");
    assert_eq!(resolved.status, ApprovalStatus::Approved);
    assert_eq!(resolved.resolver.as_deref(), Some("user"));
    assert_eq!(resolved.resolved_at.as_deref(), Some("t2"));

    let got = store
        .get_approval("ap1")
        .await
        .expect("postgres get resolved approval")
        .expect("approval ap1 exists after resolve");
    assert_eq!(got.status, ApprovalStatus::Approved);
}

#[ignore = "requires SCOPEGATE_PG_URL"]
#[tokio::test]
async fn pg_live_policies_upsert_get_active_deactivates_prior() {
    let (store, _url, _pg_guard) = match connected_store().await {
        Some(s) => s,
        None => {
            eprintln!(
                "SKIP pg_live_policies_upsert_get_active_deactivates_prior: {PG_URL_ENV} is not set"
            );
            return;
        }
    };

    assert!(store
        .get_active_policy()
        .await
        .expect("postgres get active policy on empty db")
        .is_none());

    store
        .upsert_policy(PolicyRecord {
            id: "p1".into(),
            version: 1,
            body: "a".into(),
            created_at: "t".into(),
            active: true,
        })
        .await
        .expect("postgres upsert policy p1");
    let active = store
        .get_active_policy()
        .await
        .expect("postgres get active policy p1")
        .expect("active policy p1 exists");
    assert_eq!(active.id, "p1");
    assert_eq!(active.version, 1);
    assert!(active.active);

    store
        .upsert_policy(PolicyRecord {
            id: "p2".into(),
            version: 2,
            body: "b".into(),
            created_at: "t".into(),
            active: true,
        })
        .await
        .expect("postgres upsert policy p2");
    let active = store
        .get_active_policy()
        .await
        .expect("postgres get active policy p2")
        .expect("active policy p2 exists");
    assert_eq!(active.id, "p2");
    assert_eq!(active.version, 2);
    assert_eq!(active.body, "b");
}

#[ignore = "requires SCOPEGATE_PG_URL"]
#[tokio::test]
async fn pg_live_revocations_record_list() {
    let (store, _url, _pg_guard) = match connected_store().await {
        Some(s) => s,
        None => {
            eprintln!("SKIP pg_live_revocations_record_list: {PG_URL_ENV} is not set");
            return;
        }
    };

    store
        .upsert_task(TaskRecord {
            id: "t1".into(),
            token_id: "tok".into(),
            scopes: "[]".into(),
            budget: 1,
            expires_at: "x".into(),
            ..Default::default()
        })
        .await
        .expect("postgres upsert task for revocation");
    store
        .record_revocation(RevocationRecord {
            id: "r1".into(),
            target_kind: "task".into(),
            target_id: "t1".into(),
            reason: Some("bad".into()),
            revoked_at: "now".into(),
            revoked_by: Some("sys".into()),
        })
        .await
        .expect("postgres record revocation");

    let task = store
        .get_task("t1")
        .await
        .expect("postgres get revoked task")
        .expect("task t1 exists");
    assert!(task.revoked);
    assert_eq!(task.revocation_reason.as_deref(), Some("bad"));

    let revs = store
        .list_revocations(RevocationQuery {
            target_id: Some("t1".into()),
            ..Default::default()
        })
        .await
        .expect("postgres list revocations");
    assert_eq!(revs.len(), 1);
    assert_eq!(revs[0].id, "r1");
    assert_eq!(revs[0].target_kind, "task");
    assert_eq!(revs[0].reason.as_deref(), Some("bad"));
    assert_eq!(revs[0].revoked_by.as_deref(), Some("sys"));

    let none = store
        .list_revocations(RevocationQuery {
            target_id: Some("missing".into()),
            ..Default::default()
        })
        .await
        .expect("postgres list revocations missing target");
    assert!(none.is_empty());
}

#[ignore = "requires SCOPEGATE_PG_URL"]
#[tokio::test]
async fn pg_live_taint_snapshots_record_list() {
    let (store, _url, _pg_guard) = match connected_store().await {
        Some(s) => s,
        None => {
            eprintln!("SKIP pg_live_taint_snapshots_record_list: {PG_URL_ENV} is not set");
            return;
        }
    };

    store
        .upsert_task(TaskRecord {
            id: "t2".into(),
            token_id: "tok".into(),
            scopes: "[]".into(),
            budget: 1,
            expires_at: "x".into(),
            ..Default::default()
        })
        .await
        .expect("postgres upsert task for taint snapshots");
    store
        .record_taint_snapshot(TaintSnapshotRecord {
            id: "s1".into(),
            task_id: Some("t2".into()),
            source: "broker".into(),
            labels: vec!["pii".into()],
            digest: Some("d".into()),
            created_at: "2026-01-01".into(),
        })
        .await
        .expect("postgres record taint snapshot s1");
    store
        .record_taint_snapshot(TaintSnapshotRecord {
            id: "s2".into(),
            task_id: Some("t2".into()),
            source: "broker".into(),
            labels: vec!["pii".into(), "x".into()],
            digest: None,
            created_at: "2026-01-02".into(),
        })
        .await
        .expect("postgres record taint snapshot s2");

    let task2 = store
        .get_task("t2")
        .await
        .expect("postgres get task after taint snapshots")
        .expect("task t2 exists");
    assert_eq!(task2.taint_snapshot_id.as_deref(), Some("s2"));

    let snaps = store
        .list_taint_snapshots(TaintSnapshotQuery {
            task_id: Some("t2".into()),
            ..Default::default()
        })
        .await
        .expect("postgres list taint snapshots");
    assert_eq!(snaps.len(), 2);
    assert_eq!(snaps[0].id, "s1");
    assert_eq!(snaps[0].labels, vec!["pii".to_string()]);
    assert_eq!(snaps[0].digest.as_deref(), Some("d"));
    assert_eq!(snaps[1].id, "s2");
    assert_eq!(snaps[1].labels.len(), 2);
}

#[ignore = "requires SCOPEGATE_PG_URL"]
#[tokio::test]
async fn pg_live_tool_pins_upsert_get() {
    let (store, _url, _pg_guard) = match connected_store().await {
        Some(s) => s,
        None => {
            eprintln!("SKIP pg_live_tool_pins_upsert_get: {PG_URL_ENV} is not set");
            return;
        }
    };

    let pin = ToolPinRecord {
        upstream_id: "upstream-1".into(),
        tool_name: "tool.test".into(),
        descriptor_hash: "hash-1".into(),
        descriptor_json: r#"{"name":"tool.test"}"#.into(),
        first_seen_at: "2026-12-02T00:00:00Z".into(),
        approved: true,
    };
    let saved = store
        .upsert_tool_pin(pin.clone())
        .await
        .expect("postgres upsert tool pin");
    assert_eq!(saved, pin);

    let got = store
        .get_tool_pin("upstream-1", "tool.test")
        .await
        .expect("postgres get tool pin")
        .expect("tool pin exists");
    assert_eq!(got, pin);
    assert!(store
        .get_tool_pin("upstream-1", "missing.tool")
        .await
        .expect("postgres get missing tool pin")
        .is_none());

    // Re-upsert on the same (upstream_id, tool_name) replaces the pin.
    let updated = ToolPinRecord {
        descriptor_hash: "hash-2".into(),
        approved: false,
        ..pin
    };
    store
        .upsert_tool_pin(updated.clone())
        .await
        .expect("postgres re-upsert tool pin");
    let got = store
        .get_tool_pin("upstream-1", "tool.test")
        .await
        .expect("postgres get tool pin after re-upsert")
        .expect("tool pin exists after re-upsert");
    assert_eq!(got, updated);
}

#[ignore = "requires SCOPEGATE_PG_URL"]
#[tokio::test]
async fn pg_live_rate_limit_snapshot_save_load_roundtrip() {
    let (store, url, _pg_guard) = match connected_store().await {
        Some(s) => s,
        None => {
            eprintln!(
                "SKIP pg_live_rate_limit_snapshot_save_load_roundtrip: {PG_URL_ENV} is not set"
            );
            return;
        }
    };

    assert!(store
        .load_rate_limit_snapshot()
        .await
        .expect("postgres load rate limit snapshot on empty db")
        .is_none());

    let rec = RateLimitSnapshotRecord {
        snapshot_json: r#"{"tokens":{"tok":{"total_calls":3,"budget_used":9}}}"#.into(),
        updated_at: "10".into(),
        ..Default::default()
    };
    let saved = store
        .save_rate_limit_snapshot_cas(&rec, 0)
        .await
        .expect("postgres save rate limit snapshot");
    assert_eq!(saved.snapshot_json, rec.snapshot_json);
    assert_eq!(saved.updated_at, rec.updated_at);
    assert_eq!(saved.version, 1); // first write bumps 0 -> 1

    let loaded = store
        .load_rate_limit_snapshot()
        .await
        .expect("postgres load rate limit snapshot")
        .expect("rate limit snapshot exists");
    assert_eq!(loaded.snapshot_json, rec.snapshot_json);
    assert_eq!(loaded.updated_at, rec.updated_at);
    assert_eq!(loaded.version, 1);

    // Restart continuity: a fresh store handle loads the committed snapshot.
    let mut store2 = PostgresStore::new(StoreConfig {
        backend: BackendKind::Postgres,
        database_url: url,
        fail_closed_on_audit_error: true,
    })
    .expect("postgres store #2 config");
    store2.connect().await.expect("postgres store #2 connect");
    let loaded2 = store2
        .load_rate_limit_snapshot()
        .await
        .expect("postgres store #2 load rate limit snapshot")
        .expect("rate limit snapshot exists on fresh handle");
    assert_eq!(loaded2, saved);
}

#[ignore = "requires SCOPEGATE_PG_URL"]
#[tokio::test]
async fn pg_live_audit_query_filters_pagination() {
    let (store, _url, _pg_guard) = match connected_store().await {
        Some(s) => s,
        None => {
            eprintln!("SKIP pg_live_audit_query_filters_pagination: {PG_URL_ENV} is not set");
            return;
        }
    };

    for (ts, decision, task_id) in [
        ("t1", "allow", "a"),
        ("t2", "deny", "a"),
        ("t3", "deny", "b"),
    ] {
        store
            .append_audit_event(AuditEvent {
                ts: ts.into(),
                decision: decision.into(),
                task_id: Some(task_id.into()),
                ..Default::default()
            })
            .await
            .expect("postgres audit append for filter test");
    }

    let report = store
        .verify_audit_chain()
        .await
        .expect("postgres verify chain for filter test");
    assert!(report.ok, "chain must verify: {:?}", report.message);
    assert_eq!(report.checked_events, 3);

    let deny = store
        .query_audit(AuditQuery {
            decision: Some("deny".into()),
            ..Default::default()
        })
        .await
        .expect("postgres query audit deny");
    assert_eq!(deny.len(), 2);
    assert_eq!(deny[0].seq, 2);
    assert_eq!(deny[1].seq, 3);

    let page = store
        .query_audit(AuditQuery {
            decision: Some("deny".into()),
            offset: Some(1),
            limit: Some(1),
            ..Default::default()
        })
        .await
        .expect("postgres query audit deny page");
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].task_id.as_deref(), Some("b"));
    assert_eq!(page[0].seq, 3);

    let first_two = store
        .query_audit(AuditQuery {
            limit: Some(2),
            ..Default::default()
        })
        .await
        .expect("postgres query audit first page");
    assert_eq!(first_two.len(), 2);
    assert_eq!(first_two[0].seq, 1);
    assert_eq!(first_two[1].seq, 2);
}

#[ignore = "requires SCOPEGATE_PG_URL"]
#[tokio::test]
async fn pg_live_audit_tamper_fails_verify() {
    let (store, url, _pg_guard) = match connected_store().await {
        Some(s) => s,
        None => {
            eprintln!("SKIP pg_live_audit_tamper_fails_verify: {PG_URL_ENV} is not set");
            return;
        }
    };

    store
        .append_audit_event(AuditEvent {
            ts: "t1".into(),
            decision: "allow".into(),
            task_id: Some("task-1".into()),
            ..Default::default()
        })
        .await
        .expect("postgres audit append before tamper #1");
    store
        .append_audit_event(AuditEvent {
            ts: "t2".into(),
            decision: "allow".into(),
            task_id: Some("task-1".into()),
            ..Default::default()
        })
        .await
        .expect("postgres audit append before tamper #2");
    let report = store
        .verify_audit_chain()
        .await
        .expect("postgres verify chain before tamper");
    assert!(report.ok);
    assert_eq!(report.checked_events, 2);

    // Tamper directly in Postgres, bypassing the store.
    let pool = sqlx::PgPool::connect(&url)
        .await
        .expect("postgres tamper connect");
    let res = sqlx::query("UPDATE audit_events SET hash = $1 WHERE seq = 1")
        .bind(vec![0xdeu8; 32])
        .execute(&pool)
        .await
        .expect("postgres tamper update");
    assert_eq!(res.rows_affected(), 1);
    pool.close().await;

    // Fail-closed config: a tampered chain is an integrity error, not Ok.
    let err = store.verify_audit_chain().await.unwrap_err();
    assert!(matches!(err, StoreError::Integrity(_)), "{err:?}");
}

#[ignore = "requires SCOPEGATE_PG_URL"]
#[tokio::test]
async fn pg_live_create_task_if_absent_rejects_duplicate_and_preserves_revoked() {
    let (store, _url, _pg_guard) = match connected_store().await {
        Some(s) => s,
        None => {
            eprintln!("SKIP pg_live_create_task_if_absent: {PG_URL_ENV} is not set");
            return;
        }
    };

    store
        .create_task_if_absent(TaskRecord {
            id: "t-atomic".into(),
            token_id: "tok-atomic".into(),
            scopes: r#"["tool.invoke"]"#.into(),
            budget: 3,
            expires_at: "z".into(),
            revoked: true,
            revocation_reason: Some("revoked-pg".into()),
            ..Default::default()
        })
        .await
        .expect("postgres create_task_if_absent initial");

    let conflict = store
        .create_task_if_absent(TaskRecord {
            id: "t-atomic".into(),
            token_id: "tok-other".into(),
            scopes: r#"["tool.admin"]"#.into(),
            budget: 99,
            expires_at: "later".into(),
            revoked: false,
            revocation_reason: None,
            ..Default::default()
        })
        .await
        .expect_err("duplicate create_task_if_absent must conflict");
    assert!(matches!(conflict, StoreError::Conflict(_)));

    let kept = store
        .get_task("t-atomic")
        .await
        .expect("postgres get t-atomic")
        .expect("t-atomic exists");
    assert!(kept.revoked);
    assert_eq!(kept.revocation_reason.as_deref(), Some("revoked-pg"));
    assert_eq!(kept.scopes, r#"["tool.invoke"]"#);
    assert_eq!(kept.token_id, "tok-atomic");
}
