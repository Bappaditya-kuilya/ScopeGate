use std::sync::Arc;

use store::{ApprovalRecord, ApprovalStatus, InMemoryStore, Store, StoreError};

#[tokio::test]
async fn concurrent_double_resolve_exactly_one_wins() {
    let store = Arc::new(InMemoryStore::default());
    store
        .create_approval(ApprovalRecord {
            id: "ap-dbl".into(),
            task_id: "t-dbl".into(),
            tool: "gateway.health".into(),
            args_hash: "h".into(),
            status: ApprovalStatus::Pending,
            created_at: "1".into(),
            resolved_at: None,
            resolver: None,
        })
        .await
        .unwrap();

    let s1 = store.clone();
    let t1 = tokio::spawn(async move {
        s1.resolve_approval(
            "ap-dbl",
            ApprovalStatus::Approved,
            Some("node-a".into()),
            "2".into(),
        )
        .await
    });
    let s2 = store.clone();
    let t2 = tokio::spawn(async move {
        s2.resolve_approval(
            "ap-dbl",
            ApprovalStatus::Denied,
            Some("node-b".into()),
            "2".into(),
        )
        .await
    });

    let r1 = t1.await.unwrap();
    let r2 = t2.await.unwrap();
    let results = [
        (ApprovalStatus::Approved, &r1),
        (ApprovalStatus::Denied, &r2),
    ];
    let ok_count = results.iter().filter(|(_, r)| r.is_ok()).count();
    assert_eq!(ok_count, 1, "exactly one resolve must win: {r1:?} {r2:?}");
    for (_, r) in &results {
        if let Err(e) = r {
            assert!(
                matches!(e, StoreError::Conflict(_)),
                "loser must be Conflict, got {e:?}"
            );
        }
    }
    let (winner_status, _) = results.iter().find(|(_, r)| r.is_ok()).expect("one winner");
    let final_rec = store
        .get_approval("ap-dbl")
        .await
        .unwrap()
        .expect("approval retained");
    assert_eq!(
        final_rec.status, *winner_status,
        "final stored status must equal the winner"
    );
}
