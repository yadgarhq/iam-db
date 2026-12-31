//! The authentication outbox (audit stage AU7; D94, ADR-1697, ADR-1698),
//! against a real MariaDB (D69: panics rather than skips without one).
//!
//! iam-db stores one row per authentication outcome in `iam_auth_outbox`. A
//! success row is written in the credential's own transaction; a failure row
//! is a transaction of its own. iam's relay claims rows, sends them to
//! `audit`, and acks the ones `audit` stored. These tests are the AU7
//! criteria, one test or more each. The concurrency criteria are in
//! `tests/outbox_concurrency.rs`.

mod db;

use std::time::Duration;

use db::*;
use tonic::{Code, Request};
use yadgar_iam_db::pb::yadgar::audit::v1::{AuthKind, AuthOutcome};
use yadgar_iam_db::pb::yadgar::iamdb::v1::*;
use yadgar_iam_db::schema;
use yadgar_iam_db::service::{IamDb, IAM_CALLER};

const ID_PATTERN_PREFIX: &str = "yadgar:auth-event:";

/// `true` when `id` matches `^yadgar:auth-event:[0-9a-f-]{36}$`.
fn matches_id_pattern(id: &str) -> bool {
    id.strip_prefix(ID_PATTERN_PREFIX).is_some_and(|rest| {
        rest.len() == 36
            && rest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b'-')
    })
}

fn draft(kind: AuthKind, addr: Option<&str>) -> AuthEventDraft {
    AuthEventDraft {
        kind: kind as i32,
        source_addr: addr.map(str::to_string),
    }
}

/// `CreateCredential` for `user_id` under token `[token; 32]` with `auth_event`.
async fn mint_with(
    svc: &IamDb,
    user_id: &str,
    token: u8,
    expected: Option<u64>,
    auth_event: Option<AuthEventDraft>,
) -> Result<String, tonic::Status> {
    svc.create_credential_as(
        Some(IAM_CALLER),
        Request::new(CreateCredentialRequest {
            user_id: user_id.into(),
            token_hash: vec![token; 32],
            label: "laptop".into(),
            expected_credential_epoch: expected,
            auth_event,
            ..Default::default()
        }),
    )
    .await
    .map(|r| r.into_inner().credential_id)
}

async fn fail(svc: &IamDb, d: AuthEventDraft) -> Result<String, tonic::Status> {
    svc.record_auth_failure_as(
        Some(IAM_CALLER),
        Request::new(RecordAuthFailureRequest { draft: Some(d) }),
    )
    .await
    .map(|r| r.into_inner().id)
}

async fn claim(
    svc: &IamDb,
    limit: u32,
    lease: u32,
) -> Result<ClaimAuthEventsResponse, tonic::Status> {
    svc.claim_auth_events_as(
        Some(IAM_CALLER),
        Request::new(ClaimAuthEventsRequest {
            limit,
            lease_seconds: lease,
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

/// One outbox row: `(id, outcome, kind, user, addr)`.
type Row = (String, u8, u8, Option<String>, Option<String>);

async fn outbox(svc: &IamDb) -> Vec<Row> {
    sqlx::query_as(
        "SELECT id, outcome, kind, self_asserted_user_id, source_addr
           FROM iam_auth_outbox ORDER BY seq",
    )
    .fetch_all(svc.pool())
    .await
    .expect("read the outbox")
}

async fn outbox_count(svc: &IamDb) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM iam_auth_outbox")
        .fetch_one(svc.pool())
        .await
        .expect("count the outbox")
}

/// `n` failure rows, oldest first, and their ids.
async fn failures(svc: &IamDb, n: usize) -> Vec<String> {
    let mut ids = Vec::new();
    for _ in 0..n {
        ids.push(
            fail(svc, draft(AuthKind::Login, None))
                .await
                .expect("record"),
        );
    }
    ids
}

fn ids_of(r: &ClaimAuthEventsResponse) -> Vec<String> {
    r.events.iter().map(|e| e.id.clone()).collect()
}

// --- Criterion 1: the table and its migration --------------------------------

#[tokio::test]
async fn an_empty_database_boots_with_the_outbox_table_and_its_checks() {
    let svc = fresh("iamdb_outbox_table").await;
    let columns: Vec<(String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT column_name, column_type, is_nullable, collation_name
           FROM information_schema.columns
          WHERE table_schema = DATABASE() AND table_name = 'iam_auth_outbox'
          ORDER BY ordinal_position",
    )
    .fetch_all(svc.pool())
    .await
    .expect("columns");
    let shape: Vec<(&str, &str, &str)> = columns
        .iter()
        .map(|(n, t, null, _)| (n.as_str(), t.as_str(), null.as_str()))
        .collect();
    assert_eq!(
        shape,
        [
            ("seq", "bigint(20) unsigned", "NO"),
            ("id", "varchar(64)", "NO"),
            ("occurred_at", "datetime(6)", "NO"),
            ("kind", "tinyint(3) unsigned", "NO"),
            ("outcome", "tinyint(3) unsigned", "NO"),
            ("self_asserted_user_id", "varchar(160)", "YES"),
            ("source_addr", "varchar(45)", "YES"),
            ("claim_id", "varchar(64)", "YES"),
            ("claimed_until", "datetime(6)", "YES"),
        ]
    );
    // utf8mb4_bin is PAD SPACE on 11.8: "a" and "a " compare equal. Every
    // key or compared string column here is NO PAD.
    for (name, _, _, collation) in &columns {
        if let Some(c) = collation {
            assert_eq!(c, "utf8mb4_nopad_bin", "column {name}");
        }
    }

    let checks: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM information_schema.check_constraints
          WHERE constraint_schema = DATABASE() AND table_name = 'iam_auth_outbox'",
    )
    .fetch_one(svc.pool())
    .await
    .expect("checks");
    assert_eq!(
        checks, 4,
        "kind, outcome, user-by-outcome, non-empty address"
    );

    let unique_id: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM information_schema.statistics
          WHERE table_schema = DATABASE() AND table_name = 'iam_auth_outbox'
            AND column_name = 'id' AND non_unique = 0",
    )
    .fetch_one(svc.pool())
    .await
    .expect("index");
    assert_eq!(unique_id, 1, "id is UNIQUE");

    for bad in [
        "INSERT INTO iam_auth_outbox (id, occurred_at, kind, outcome) VALUES ('x1', NOW(6), 3, 2)",
        "INSERT INTO iam_auth_outbox (id, occurred_at, kind, outcome) VALUES ('x2', NOW(6), 1, 1)",
        "INSERT INTO iam_auth_outbox (id, occurred_at, kind, outcome, self_asserted_user_id)
           VALUES ('x3', NOW(6), 1, 2, 'u')",
        "INSERT INTO iam_auth_outbox (id, occurred_at, kind, outcome, source_addr)
           VALUES ('x4', NOW(6), 1, 2, '')",
    ] {
        assert!(
            sqlx::raw_sql(sqlx::AssertSqlSafe(bad))
                .execute(svc.pool())
                .await
                .is_err(),
            "a CHECK must refuse: {bad}"
        );
    }
}

#[test]
fn the_outbox_migration_is_appended_after_the_last_one_at_the_base() {
    // 22 follows 21, the last migration at the base. Later migrations (23,
    // `create_key_rotation`) come after it; `migrations_frozen` pins the set.
    let set = schema::migrations().expect("set");
    let versions = set.versions();
    let at = versions
        .iter()
        .position(|v| *v == 22)
        .expect("migration 22");
    assert_eq!(versions[at - 1], 21);
    let last = set.pending_after(21).next().expect("migration 22");
    assert_eq!(last.name, "create_auth_outbox");
}

// --- Criteria 2-5: the success row -------------------------------------------

#[tokio::test]
async fn named_test_a_a_login_success_writes_the_credential_and_one_outbox_row() {
    let svc = fresh("iamdb_outbox_success").await;
    let u1 = person(&svc, 1).await;
    mint_with(
        &svc,
        &u1,
        1,
        None,
        Some(draft(AuthKind::Login, Some("198.51.100.7"))),
    )
    .await
    .expect("mint");

    assert_eq!(credential_rows(&svc, &u1).await, 1);
    let rows = outbox(&svc).await;
    assert_eq!(rows.len(), 1);
    let (id, outcome, kind, user, addr) = &rows[0];
    assert_eq!(*outcome, AuthOutcome::Success as u8);
    assert_eq!(*kind, AuthKind::Login as u8);
    assert_eq!(user.as_deref(), Some(u1.as_str()));
    assert_eq!(addr.as_deref(), Some("198.51.100.7"));
    assert!(matches_id_pattern(id), "id {id:?}");
}

#[tokio::test]
async fn a_mint_with_no_auth_event_writes_no_outbox_row() {
    let svc = fresh("iamdb_outbox_unset").await;
    let u1 = person(&svc, 1).await;
    mint_with(&svc, &u1, 1, None, None).await.expect("mint");
    assert_eq!(credential_rows(&svc, &u1).await, 1);
    assert_eq!(outbox_count(&svc).await, 0);
}

#[tokio::test]
async fn a_moved_epoch_refuses_and_writes_neither_a_credential_nor_an_outbox_row() {
    let svc = fresh("iamdb_outbox_stale").await;
    let u1 = person(&svc, 1).await;
    set_password(&svc, &u1, GOOD_HASH).await;
    let read = stored_epoch(&svc, &u1).await;
    set_password(&svc, &u1, OTHER_HASH).await;
    assert_ne!(stored_epoch(&svc, &u1).await, read, "the epoch must move");

    let err = mint_with(
        &svc,
        &u1,
        1,
        Some(read),
        Some(draft(AuthKind::Login, Some("198.51.100.7"))),
    )
    .await
    .expect_err("a moved epoch is refused");
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert_eq!(credential_rows(&svc, &u1).await, 0);
    assert_eq!(outbox_count(&svc).await, 0);
}

#[tokio::test]
async fn a_failed_outbox_insert_rolls_the_credential_back_too() {
    let svc = fresh("iamdb_outbox_rollback").await;
    let u1 = person(&svc, 1).await;
    // THE TEST HOOK: a CHECK no row can pass, so the outbox INSERT fails after
    // the credential INSERT succeeded in the same transaction.
    sqlx::query("ALTER TABLE iam_auth_outbox ADD CONSTRAINT ck_test_refuse_all CHECK (kind = 99)")
        .execute(svc.pool())
        .await
        .expect("add the refusing check");

    let err = mint_with(&svc, &u1, 1, None, Some(draft(AuthKind::Login, None)))
        .await
        .expect_err("the outbox insert fails");
    assert_eq!(err.code(), Code::Unavailable);
    assert_eq!(
        credential_rows(&svc, &u1).await,
        0,
        "the credential rolled back"
    );
    assert_eq!(outbox_count(&svc).await, 0);
}

/// yaadgaar 1444: a MariaDB 1020 (`ER_CHECKREAD`, a snapshot conflict) runs the
/// outbox transaction again, like a 1213 (ADR-1616, `yadgar-store` v0.9.3's
/// `classify`). A trigger raises 1020 with `SIGNAL` on the first two inserts. A
/// MyISAM table counts the attempts because a rollback cannot undo its rows.
/// The third attempt commits, so the call answers OK where the local 1213-only
/// map answered `UNAVAILABLE` on the first.
#[tokio::test]
async fn a_1020_on_the_outbox_insert_runs_the_transaction_again() {
    let svc = fresh("iamdb_outbox_1020_retry").await;
    for stmt in [
        "CREATE TABLE test_1020_hits (n INT AUTO_INCREMENT PRIMARY KEY) ENGINE=MyISAM",
        "CREATE TRIGGER test_1020_bi BEFORE INSERT ON iam_auth_outbox FOR EACH ROW BEGIN \
           INSERT INTO test_1020_hits VALUES (NULL); \
           IF (SELECT COUNT(*) FROM test_1020_hits) <= 2 THEN \
             SIGNAL SQLSTATE 'HY000' SET MYSQL_ERRNO = 1020, MESSAGE_TEXT = 'Record has changed'; \
           END IF; \
         END",
    ] {
        sqlx::query(stmt)
            .execute(svc.pool())
            .await
            .expect("test hook");
    }
    fail(&svc, draft(AuthKind::Login, None))
        .await
        .expect("the third attempt commits");
    let hits: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM test_1020_hits")
        .fetch_one(svc.pool())
        .await
        .expect("hits");
    assert_eq!(hits, 3, "two refused attempts, then the one that commits");
    assert_eq!(outbox_count(&svc).await, 1);
}

// --- Criterion 6: the failure row --------------------------------------------

#[tokio::test]
async fn named_test_b_an_enrolment_failure_with_no_address_writes_one_failure_row() {
    let svc = fresh("iamdb_outbox_failure").await;
    let id = fail(&svc, draft(AuthKind::Enrol, None))
        .await
        .expect("record");
    let rows = outbox(&svc).await;
    assert_eq!(rows.len(), 1);
    let (stored, outcome, kind, user, addr) = &rows[0];
    assert_eq!(stored, &id);
    assert!(matches_id_pattern(stored), "id {stored:?}");
    assert_eq!(*outcome, AuthOutcome::Failure as u8);
    assert_eq!(*kind, AuthKind::Enrol as u8);
    assert_eq!(*user, None);
    assert_eq!(*addr, None);
}

// --- Criteria 7-9: claim and ack ---------------------------------------------

#[tokio::test]
async fn a_claim_takes_the_oldest_rows_in_order_and_the_next_claim_the_rest() {
    let svc = fresh("iamdb_outbox_claim").await;
    let ids = failures(&svc, 5).await;

    let first = claim(&svc, 3, 60).await.expect("claim 1");
    assert_eq!(ids_of(&first), ids[..3]);
    assert!(!first.claim_id.is_empty());
    assert_eq!(first.pending, 5);
    let e = &first.events[0];
    assert_eq!(e.outcome, AuthOutcome::Failure as i32);
    assert_eq!(e.kind, AuthKind::Login as i32);
    assert!(e.occurred_at.is_some());

    let second = claim(&svc, 3, 60).await.expect("claim 2");
    assert_eq!(ids_of(&second), ids[3..]);
    assert_ne!(second.claim_id, first.claim_id);

    let third = claim(&svc, 3, 60).await.expect("claim 3");
    assert!(third.events.is_empty());
}

#[tokio::test]
async fn an_ack_deletes_only_its_own_claims_ids() {
    let svc = fresh("iamdb_outbox_ack").await;
    failures(&svc, 3).await;
    let c = claim(&svc, 3, 60).await.expect("claim");
    let ids = ids_of(&c);

    assert_eq!(ack(&svc, "yadgar:claim:other", &ids).await.expect("ack"), 0);
    assert_eq!(ack(&svc, &c.claim_id, &ids[..2]).await.expect("ack"), 2);

    let left: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT id, claim_id FROM iam_auth_outbox")
            .fetch_all(svc.pool())
            .await
            .expect("read");
    assert_eq!(left, [(ids[2].clone(), Some(c.claim_id.clone()))]);
}

#[tokio::test]
async fn an_ack_with_no_ids_deletes_nothing() {
    let svc = fresh("iamdb_outbox_ack_empty").await;
    failures(&svc, 1).await;
    let c = claim(&svc, 1, 60).await.expect("claim");
    assert_eq!(ack(&svc, &c.claim_id, &[]).await.expect("ack"), 0);
    assert_eq!(outbox_count(&svc).await, 1);
}

#[tokio::test]
async fn an_expired_lease_is_claimed_again_and_the_old_claim_acks_nothing() {
    let svc = fresh("iamdb_outbox_lease").await;
    failures(&svc, 2).await;
    let old = claim(&svc, 10, 1).await.expect("claim");
    tokio::time::sleep(Duration::from_secs(2)).await;

    let new = claim(&svc, 10, 60).await.expect("claim again");
    assert_eq!(ids_of(&new), ids_of(&old));
    assert_ne!(new.claim_id, old.claim_id);
    assert_eq!(
        ack(&svc, &old.claim_id, &ids_of(&old)).await.expect("ack"),
        0
    );
    assert_eq!(outbox_count(&svc).await, 2);
}

// --- Criterion 13: bounds -----------------------------------------------------

#[tokio::test]
async fn a_claim_outside_its_bounds_is_invalid_argument() {
    let svc = fresh("iamdb_outbox_bounds").await;
    for (limit, lease) in [(0, 60), (501, 60), (10, 0), (10, 301)] {
        let err = claim(&svc, limit, lease).await.expect_err("out of bounds");
        assert_eq!(
            err.code(),
            Code::InvalidArgument,
            "limit {limit} lease {lease}"
        );
    }
    for (limit, lease) in [(1, 1), (500, 300)] {
        claim(&svc, limit, lease).await.expect("in bounds");
    }
}

#[tokio::test]
async fn a_malformed_address_writes_no_outbox_row_and_no_credential() {
    let svc = fresh("iamdb_outbox_addr").await;
    let u1 = person(&svc, 1).await;
    for addr in ["2001:DB8::1", "10.0.0.256", "", " 10.0.0.1"] {
        let err = fail(&svc, draft(AuthKind::Login, Some(addr)))
            .await
            .expect_err("a bad address on a failure");
        assert_eq!(err.code(), Code::InvalidArgument, "failure, {addr:?}");

        let err = mint_with(&svc, &u1, 1, None, Some(draft(AuthKind::Login, Some(addr))))
            .await
            .expect_err("a bad address on a success");
        assert_eq!(err.code(), Code::InvalidArgument, "success, {addr:?}");
    }
    assert_eq!(outbox_count(&svc).await, 0);
    assert_eq!(credential_rows(&svc, &u1).await, 0);

    // The display form is accepted, v4 and v6.
    fail(&svc, draft(AuthKind::Login, Some("2001:db8::1")))
        .await
        .expect("v6");
    fail(&svc, draft(AuthKind::Login, Some("10.0.0.1")))
        .await
        .expect("v4");
}

#[tokio::test]
async fn an_unspecified_kind_or_a_missing_draft_is_invalid_argument() {
    let svc = fresh("iamdb_outbox_kind").await;
    let u1 = person(&svc, 1).await;
    let err = fail(&svc, draft(AuthKind::Unspecified, None))
        .await
        .expect_err("kind");
    assert_eq!(err.code(), Code::InvalidArgument);
    let err = svc
        .record_auth_failure_as(
            Some(IAM_CALLER),
            Request::new(RecordAuthFailureRequest { draft: None }),
        )
        .await
        .expect_err("no draft");
    assert_eq!(err.code(), Code::InvalidArgument);
    let err = mint_with(&svc, &u1, 1, None, Some(draft(AuthKind::Unspecified, None)))
        .await
        .expect_err("kind on a success");
    assert_eq!(err.code(), Code::InvalidArgument);
    assert_eq!(outbox_count(&svc).await, 0);
    assert_eq!(credential_rows(&svc, &u1).await, 0);
}

#[tokio::test]
async fn every_new_rpc_refuses_a_caller_that_is_not_iam() {
    let svc = fresh("iamdb_outbox_gate").await;
    for caller in [None, Some("gateway-caller"), Some("audit-caller")] {
        let r = svc
            .record_auth_failure_as(
                caller,
                Request::new(RecordAuthFailureRequest {
                    draft: Some(draft(AuthKind::Login, None)),
                }),
            )
            .await;
        assert_eq!(r.expect_err("refused").code(), Code::PermissionDenied);
        let r = svc
            .claim_auth_events_as(
                caller,
                Request::new(ClaimAuthEventsRequest {
                    limit: 10,
                    lease_seconds: 60,
                }),
            )
            .await;
        assert_eq!(r.expect_err("refused").code(), Code::PermissionDenied);
        let r = svc
            .ack_auth_events_as(caller, Request::new(AckAuthEventsRequest::default()))
            .await;
        assert_eq!(r.expect_err("refused").code(), Code::PermissionDenied);
    }
    assert_eq!(outbox_count(&svc).await, 0);
}
