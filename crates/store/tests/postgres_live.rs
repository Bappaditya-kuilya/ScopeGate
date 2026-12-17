//! Live Postgres integration tests for `PostgresStore` (PRD §8.5 S2, M8 scaffold).
//!
//! Env-gated on `SCOPEGATE_PG_URL`. When unset, every test prints a skip
//! notice and returns — no connection is attempted. The whole file compiles
//! out unless the `postgres-sqlx` feature is enabled, so default-feature
//! runs are unaffected.
//!
//! SCAFFOLD: not validated against a live PostgreSQL in this repo (none is
//! available here). S2 is NOT implemented: no multi-node runtime, no
//! HA/degraded-mode evidence, no live PostgreSQL here.

#![cfg(feature = "postgres-sqlx")]

use std::env;

use store::{AuditEvent, AuditQuery, BackendKind, PostgresStore, Store, StoreConfig};

const PG_URL_ENV: &str = "SCOPEGATE_PG_URL";

/// Connects to the live Postgres URL, applies migrations, returns the store.
/// Returns `None` (test skips) when `SCOPEGATE_PG_URL` is unset.
async fn connected_store() -> Option<(PostgresStore, String)> {
    let url = env::var(PG_URL_ENV).ok()?;
    let mut store = PostgresStore::new(StoreConfig {
        backend: BackendKind::Postgres,
        database_url: url.clone(),
        fail_closed_on_audit_error: true,
    })
    .expect("postgres store config");
    store.connect().await.expect("postgres connect");
    let applied = store.migrate().await.expect("postgres migrate");
    assert!(
        !applied.is_empty(),
        "first migrate should apply migrations, got {applied:?}"
    );
    Some((store, url))
}

#[tokio::test]
async fn pg_live_connect_migrate_remigrate_audit_and_restart_continuity() {
    let (store, url) = match connected_store().await {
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
