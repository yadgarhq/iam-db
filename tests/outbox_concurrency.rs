//! The authentication outbox under concurrency (audit stage AU7), against a
//! real MariaDB (D69: panics rather than skips without one).
//!
//! Claim and ack run at READ COMMITTED (ADR-0513's mechanism). At the engine's
//! REPEATABLE READ, the claim's `UPDATE` scans the primary key with next-key
//! locks, and when fewer rows are claimable than `limit` it locks the supremum
//! gap. Every outbox `INSERT` then waits for the claim to commit. These tests
//! tell the two levels apart. The barrier pattern is task-db
//! `tests/concurrency.rs:100-140`.

mod db;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use db::*;
use tokio::sync::{oneshot, Barrier};
use tonic::{Code, Request};
use yadgar_iam_db::pb::yadgar::audit::v1::AuthKind;
use yadgar_iam_db::pb::yadgar::iamdb::v1::*;
use yadgar_iam_db::service::{IamDb, IAM_CALLER};

const ROUNDS: usize = 6;

fn failure_draft() -> AuthEventDraft {
    AuthEventDraft {
        kind: AuthKind::Login as i32,
        source_addr: Some("198.51.100.7".into()),
    }
}

async fn fail(svc: &IamDb) -> Result<String, tonic::Status> {
    svc.record_auth_failure_as(
        Some(IAM_CALLER),
        Request::new(RecordAuthFailureRequest {
            draft: Some(failure_draft()),
        }),
    )
    .await
    .map(|r| r.into_inner().id)
}

async fn claim(svc: &IamDb, limit: u32) -> Result<ClaimAuthEventsResponse, tonic::Status> {
    svc.claim_auth_events_as(
        Some(IAM_CALLER),
        Request::new(ClaimAuthEventsRequest {
            limit,
            lease_seconds: 60,
        }),
    )
    .await
    .map(|r| r.into_inner())
}

async fn ack(svc: &IamDb, claim_id: &str, ids: &[String]) -> Result<u32, tonic::Status> {
    svc.ack_auth_events_as(
        Some(IAM_CALLER),
        Request::new(AckAuthEventsRequest {
            claim_id: claim_id.into(),
            ids: ids.to_vec(),
        }),
    )
    .await
    .map(|r| r.into_inner().deleted)
}

fn ids_of(r: &ClaimAuthEventsResponse) -> Vec<String> {
    r.events.iter().map(|e| e.id.clone()).collect()
}

async fn outbox_ids(svc: &IamDb) -> BTreeSet<String> {
    sqlx::query_scalar::<_, String>("SELECT id FROM iam_auth_outbox")
        .fetch_all(svc.pool())
        .await
        .expect("read the outbox")
        .into_iter()
        .collect()
}

fn no_retryable(code: Code, what: &str) {
    assert!(
        code != Code::Unavailable && code != Code::Aborted,
        "{what} answered {code:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn four_racing_claims_are_disjoint_and_cover_every_row() {
    let svc = Arc::new(fresh("iamdb_outbox_race_claims").await);
    for round in 0..ROUNDS {
        sqlx::query("DELETE FROM iam_auth_outbox")
            .execute(svc.pool())
            .await
            .expect("empty the outbox");
        let mut all = BTreeSet::new();
        for _ in 0..40 {
            all.insert(fail(&svc).await.expect("seed"));
        }

        let gate = Arc::new(Barrier::new(4));
        let racers: Vec<_> = (0..4)
            .map(|_| {
                let svc = Arc::clone(&svc);
                let gate = Arc::clone(&gate);
                tokio::spawn(async move {
                    gate.wait().await;
                    claim(&svc, 10).await
                })
            })
            .collect();

        let mut union = BTreeSet::new();
        for racer in racers {
            let got = racer
                .await
                .expect("join")
                .unwrap_or_else(|e| panic!("round {round}: a racing claim failed: {e:?}"));
            for id in ids_of(&got) {
                assert!(union.insert(id), "round {round}: two claims share a row");
            }
        }
        assert_eq!(
            union, all,
            "round {round}: the claims must cover all 40 rows"
        );
    }
}

/// A claim held open after its `UPDATE` must not block an insert. The limit
/// (10) exceeds the claimable rows (2), so the scan reaches the supremum.
/// Under REPEATABLE READ the claim then holds the supremum gap and both
/// inserts wait for it; under READ COMMITTED there is no gap lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_insert_commits_while_a_claim_is_held_open() {
    let svc = Arc::new(fresh("iamdb_outbox_held_claim").await);
    let u1 = person(&svc, 1).await;
    fail(&svc).await.expect("seed 1");
    fail(&svc).await.expect("seed 2");

    let (updated_tx, updated_rx) = oneshot::channel::<()>();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let held = {
        let svc = Arc::clone(&svc);
        tokio::spawn(async move {
            svc.claim_auth_events_holding(
                ClaimAuthEventsRequest {
                    limit: 10,
                    lease_seconds: 60,
                },
                async move {
                    updated_tx.send(()).expect("signal");
                    release_rx.await.expect("release");
                },
            )
            .await
        })
    };
    updated_rx.await.expect("the claim ran its UPDATE");

    let within = Duration::from_secs(1);
    let failure = tokio::time::timeout(within, fail(&svc)).await;
    let success = tokio::time::timeout(
        within,
        svc.create_credential_as(
            Some(IAM_CALLER),
            Request::new(CreateCredentialRequest {
                user_id: u1.clone(),
                token_hash: vec![7; 32],
                label: "laptop".into(),
                auth_event: Some(failure_draft()),
                ..Default::default()
            }),
        ),
    )
    .await;

    release_tx.send(()).expect("release the claim");
    let claimed = held.await.expect("join").expect("the held claim commits");
    assert_eq!(claimed.events.len(), 2);

    failure
        .expect("RecordAuthFailure must commit within 1 s while a claim is held open")
        .expect("RecordAuthFailure");
    success
        .expect("CreateCredential must commit within 1 s while a claim is held open")
        .expect("CreateCredential");
    assert_eq!(outbox_ids(&svc).await.len(), 4);
}

/// One claimer, one acker of the previous round's claim, and two inserters,
/// behind a barrier, for six rounds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn claim_ack_and_inserts_race_with_no_retryable_answer_and_no_lost_row() {
    let svc = Arc::new(fresh("iamdb_outbox_race_mixed").await);
    for _ in 0..20 {
        fail(&svc).await.expect("seed");
    }
    let mut inserted: BTreeSet<String> = outbox_ids(&svc).await;
    let mut acked: BTreeSet<String> = BTreeSet::new();
    let mut previous: Option<ClaimAuthEventsResponse> = None;

    for round in 0..ROUNDS {
        let gate = Arc::new(Barrier::new(4));
        let claimer = {
            let (svc, gate) = (Arc::clone(&svc), Arc::clone(&gate));
            tokio::spawn(async move {
                gate.wait().await;
                claim(&svc, 10).await
            })
        };
        let acker = {
            let (svc, gate) = (Arc::clone(&svc), Arc::clone(&gate));
            let prev = previous.take();
            tokio::spawn(async move {
                gate.wait().await;
                match prev {
                    Some(p) => ack(&svc, &p.claim_id, &ids_of(&p))
                        .await
                        .map(|_| ids_of(&p)),
                    None => Ok(Vec::new()),
                }
            })
        };
        let inserters: Vec<_> = (0..2)
            .map(|_| {
                let (svc, gate) = (Arc::clone(&svc), Arc::clone(&gate));
                tokio::spawn(async move {
                    gate.wait().await;
                    fail(&svc).await
                })
            })
            .collect();

        let claimed = claimer.await.expect("join").unwrap_or_else(|e| {
            no_retryable(e.code(), "the claim");
            panic!("round {round}: claim failed: {e:?}")
        });
        let acked_ids = acker.await.expect("join").unwrap_or_else(|e| {
            no_retryable(e.code(), "the ack");
            panic!("round {round}: ack failed: {e:?}")
        });
        acked.extend(acked_ids);
        for i in inserters {
            let id = i.await.expect("join").unwrap_or_else(|e| {
                no_retryable(e.code(), "an insert");
                panic!("round {round}: insert failed: {e:?}")
            });
            inserted.insert(id);
        }
        previous = Some(claimed);
    }

    let left = outbox_ids(&svc).await;
    for id in &inserted {
        assert!(
            left.contains(id) || acked.contains(id),
            "row {id} is neither in the outbox nor in an acked claim"
        );
    }
    assert!(
        left.is_disjoint(&acked),
        "an acked row is still in the outbox"
    );
}
