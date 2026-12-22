use std::sync::Arc;

use gateway::state::AppState;
use scopegate_core::audit::{verify_keyed_chain_with, AuditEntry, HmacSha256Hasher};
use store::InMemoryStore;

fn keyed_state() -> AppState {
    let store: Arc<dyn store::Store> = Arc::new(InMemoryStore::default());
    let mut state = AppState::fail_closed().with_store(store);
    state.config.audit_algorithm = Some("hmac-sha256".to_string());
    state.config.audit_key = Some(b"0123456789abcdef0123456789abcdef".to_vec());
    state
}

fn entry(seq: u64, prev_hash: &str, decision: &str) -> AuditEntry {
    AuditEntry {
        seq,
        ts: 1,
        task_id: "task".into(),
        tool: "tool.invoke".into(),
        decision: decision.into(),
        reason: "test".into(),
        args_digest: "digest".into(),
        result_digest: "digest".into(),
        prev_hash: prev_hash.into(),
        hash: "".into(),
        signature: None,
        metadata: Vec::new(),
    }
}

#[tokio::test]
async fn keyed_entries_are_signed_and_chain_verifies() {
    let state = keyed_state();
    let mut entries = vec![
        entry(0, "genesis", "allow"),
        entry(0, "", "allow"),
        entry(0, "", "deny"),
    ];
    state.seal_audit_entries(&mut entries).await.unwrap();
    // Every entry must be signed and chained to the previous hash.
    assert!(entries[0].signature.is_some());
    assert_eq!(entries[0].prev_hash, "genesis");
    assert_eq!(entries[1].prev_hash, entries[0].hash.as_str());
    assert_eq!(entries[2].prev_hash, entries[1].hash.as_str());

    // The keyed chain verifies end-to-end.
    assert!(
        verify_keyed_chain_with(
            &entries,
            &HmacSha256Hasher,
            b"0123456789abcdef0123456789abcdef"
        )
        .is_ok(),
        "keyed chain must verify"
    );

    // Persist and verify via the /v1/audit/verify endpoint.
    state.persist_audit_log(&mut entries).await.unwrap();
    let rep = gateway::api::handle_v1_audit_verify(&state).await;
    assert!(
        rep.body.as_ref().map(|r| r.ok).unwrap_or(false),
        "{:?}",
        rep.error
    );
}

#[tokio::test]
async fn keyed_verify_fails_closed_on_tamper() {
    let state = keyed_state();
    let mut entries = vec![entry(0, "genesis", "allow"), entry(0, "", "allow")];
    state.seal_audit_entries(&mut entries).await.unwrap();
    state.persist_audit_log(&mut entries).await.unwrap();

    // Tamper with the content of the first entry; the signature covers it.
    entries[0].decision = "tampered".into();
    assert!(
        verify_keyed_chain_with(
            &entries,
            &HmacSha256Hasher,
            b"0123456789abcdef0123456789abcdef"
        )
        .is_err(),
        "tampered chain must fail keyed verification"
    );
}

#[tokio::test]
async fn unsigned_entries_fail_keyed_verification() {
    let entries = vec![entry(0, "genesis", "allow")];
    // Do not seal; the entry has no signature. Keyed verification must fail closed.
    assert!(
        verify_keyed_chain_with(
            &entries,
            &HmacSha256Hasher,
            b"0123456789abcdef0123456789abcdef"
        )
        .is_err(),
        "unsigned entry must fail keyed verification"
    );
    // A wrong key must also fail.
    assert!(
        verify_keyed_chain_with(&entries, &HmacSha256Hasher, b"wrong-key").is_err(),
        "wrong key must fail keyed verification"
    );
}
