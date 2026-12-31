//! `RotateKeyIdentity` holds off BOTH `iam_user` insert paths for the whole
//! rotation (yaadgaar #168 step 2), against the real MariaDB named by
//! `YADGAR_TEST_DSN`.
//!
//! **HOW A TEST HOLDS A ROTATION OPEN.** The rotation locks every `iam_user`
//! row and the gaps between them first, and the marker row after. A test
//! transaction that already holds the marker row `FOR UPDATE` therefore parks
//! the rotation with its `iam_user` locks taken. While it is parked, a
//! `CreateUser` on either path must wait too; it completes only after the
//! rotation commits, and the rotation never rewrites the row it creates.
//!
//! Waits are observed in `information_schema.PROCESSLIST` (the fleet test
//! database grants `PROCESS` for it), never guessed with a sleep.

mod db;
mod rotate;

use std::sync::Arc;
use std::time::{Duration, Instant};

use db::*;
use rotate::*;
use sqlx::Connection;
use tonic::{Code, Request};
use yadgar_iam_db::pb::yadgar::common::v1::Scope;
use yadgar_iam_db::pb::yadgar::iamdb::v1::*;
use yadgar_iam_db::service::{IamDb, IAM_CALLER};

/// How many OTHER sessions on this test's database are executing a statement
/// that matches `pattern` (a `LIKE` pattern). Each test runs in its own
/// database, so it sees only the statements it started.
///
/// `PROCESSLIST`, not `INNODB_LOCK_WAITS`: a wait taken while the optimizer
/// reads a constant primary-key row (state `Statistics`) is not listed there
/// on MariaDB 11.4, measured while building this test.
async fn executing(svc: &IamDb, pattern: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM information_schema.PROCESSLIST
          WHERE db = DATABASE() AND id <> CONNECTION_ID() AND info LIKE ?",
    )
    .bind(pattern)
    .fetch_one(svc.pool())
    .await
    .expect("read the process list")
}

/// Wait until a statement matching `pattern` is executing, for up to 10 s.
async fn until_waiting(svc: &IamDb, pattern: &str) -> bool {
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end {
        if executing(svc, pattern).await >= 1 {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

/// A transaction holding the marker row `FOR UPDATE`.
async fn hold_marker(svc: &IamDb) -> sqlx::MySqlConnection {
    let mut conn = sqlx::MySqlConnection::connect_with(&svc.pool().connect_options())
        .await
        .expect("holder connection");
    sqlx::raw_sql("BEGIN")
        .execute(&mut conn)
        .await
        .expect("begin");
    sqlx::query("SELECT singleton FROM iam_key_identity WHERE singleton = 1 FOR UPDATE")
        .fetch_one(&mut conn)
        .await
        .expect("lock the marker row");
    conn
}

async fn commit(conn: &mut sqlx::MySqlConnection) {
    sqlx::raw_sql("COMMIT").execute(conn).await.expect("commit");
}

fn create_request(user_id: &str, blind: u8) -> CreateUserRequest {
    CreateUserRequest {
        external_id_blind_index: vec![blind; 32],
        external_id_ciphertext: b"created-during".to_vec(),
        display_name_ciphertext: b"display-during".to_vec(),
        user_id: user_id.into(),
        ..Default::default()
    }
}

/// Park a rotation behind the marker lock, start `create`, and prove the
/// create waits on `iam_user` until the rotation has committed.
async fn create_waits_for_the_rotation(svc: Arc<IamDb>, create: CreateUserRequest) {
    let rows = rows_for(&svc).await;
    let sent = rows.len() as u32;
    let mut holder = hold_marker(&svc).await;

    let rotating = {
        let svc = svc.clone();
        tokio::spawn(async move { rotate(&svc, request(stored(&K1), &K2, rows, "")).await })
    };
    assert!(
        until_waiting(&svc, "%FROM iam_key_identity%FOR UPDATE%").await,
        "the rotation waits on the marker lock"
    );

    let creating = {
        let svc = svc.clone();
        tokio::spawn(async move {
            svc.create_user_as(Some(IAM_CALLER), Request::new(create))
                .await
                .map(|r| r.into_inner())
        })
    };
    assert!(
        until_waiting(&svc, "INSERT INTO iam_user%").await,
        "the CreateUser waits on iam_user while the rotation holds its locks"
    );
    // An insert that is not blocked completes in milliseconds. Yield for
    // longer, then require that it is still waiting.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        executing(&svc, "INSERT INTO iam_user%").await >= 1 && !creating.is_finished(),
        "no row lands mid-rotation"
    );

    commit(&mut holder).await;
    let rotated = rotating.await.expect("join").expect("the rotation commits");
    assert_eq!(
        rotated, sent,
        "the row created after the rotation is not in it"
    );
    creating
        .await
        .expect("join")
        .expect("the CreateUser completes once the rotation commits");

    // The created row holds exactly what CreateUser wrote: no rotation touched it.
    let created = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT external_id_ciphertext FROM iam_user WHERE external_id_ciphertext = ?",
    )
    .bind(b"created-during".to_vec())
    .fetch_all(svc.pool())
    .await
    .expect("read");
    assert_eq!(created.len(), 1);
    assert_eq!(stored_marker(&svc).await, Some(K2.pair()));
}

#[tokio::test]
async fn the_rotation_blocks_the_minting_create_user_until_it_commits() {
    // The autocommit insert path (`identity.rs`).
    let svc = Arc::new(fresh("iam_db_rotl_mint").await);
    record(&svc, &K1).await;
    person(&svc, 1).await;
    person(&svc, 2).await;

    create_waits_for_the_rotation(svc, create_request("", 9)).await;
}

#[tokio::test]
async fn the_rotation_blocks_the_bootstrap_create_user_until_it_commits() {
    // The READ COMMITTED insert path (`identity/bootstrap.rs`): a declared
    // administrator with no `iam_user` row is pending, and the bootstrap
    // CreateUser inserts it.
    let svc = Arc::new(fresh("iam_db_rotl_boot").await);
    record(&svc, &K1).await;
    person(&svc, 1).await;
    let admin = format!("yadgar:user:{}", uuid::Uuid::now_v7());
    svc.sync_teams_as(
        Some(IAM_CALLER),
        Request::new(SyncTeamsRequest {
            scope: None::<Scope>,
            teams: vec![DeclaredTeam {
                name: "administrators".into(),
                member_user_ids: vec![admin.clone()],
            }],
        }),
    )
    .await
    .expect("declare a pending administrator");

    create_waits_for_the_rotation(svc, create_request(&admin, 9)).await;
}

#[tokio::test]
async fn a_row_inserted_before_the_rotation_locks_makes_it_abort() {
    // A CreateUser that commits while the rotation waits for the lock is a
    // row the caller never read: the rotation reads the CURRENT rows, not a
    // snapshot, and refuses ABORTED.
    let svc = Arc::new(fresh("iam_db_rotl_inflight").await);
    record(&svc, &K1).await;
    person(&svc, 1).await;
    let rows = rows_for(&svc).await;
    let before = snapshot(&svc).await;

    let mut inserter = sqlx::MySqlConnection::connect_with(&svc.pool().connect_options())
        .await
        .expect("inserter connection");
    sqlx::raw_sql("BEGIN")
        .execute(&mut inserter)
        .await
        .expect("begin");
    sqlx::query(
        "INSERT INTO iam_user (id, created_by, updated_by, external_id_blind_index,
                               external_id_ciphertext, display_name_ciphertext)
         VALUES (?, 'system', 'system', ?, 'c', 'd')",
    )
    .bind(format!("yadgar:user:{}", uuid::Uuid::now_v7()))
    .bind(vec![0x7Au8; 32])
    .execute(&mut inserter)
    .await
    .expect("an uncommitted insert");

    let rotating = {
        let svc = svc.clone();
        tokio::spawn(async move { rotate(&svc, request(stored(&K1), &K2, rows, "")).await })
    };
    assert!(
        until_waiting(&svc, "%FROM iam_user FOR UPDATE%").await,
        "the rotation waits on the uncommitted row"
    );
    commit(&mut inserter).await;

    let got = rotating.await.expect("join");
    assert_eq!(got.expect_err("refused").code(), Code::Aborted);
    let after = snapshot(&svc).await;
    assert_eq!(after.marker, before.marker, "nothing written");
    assert_eq!(after.rows[..1], before.rows[..], "nothing written");
}

#[tokio::test]
async fn the_rotation_of_an_empty_store_blocks_create_user_until_it_commits() {
    // yaadgaar #1476 item 4. An empty store holding marker K1, rotated under
    // `expect_stored` with empty rows: the `iam_user` read finds NO row, so
    // only its gap lock (on the supremum) holds a CreateUser off. The other
    // lock tests all seed rows first. THE ASSERTION THAT REDDENS when the read
    // takes no gap lock (READ COMMITTED, or no `FOR UPDATE`): "the CreateUser
    // waits on iam_user while the rotation holds its locks".
    let svc = Arc::new(fresh("iam_db_rotl_empty").await);
    record(&svc, &K1).await;

    create_waits_for_the_rotation(svc, create_request("", 9)).await;
}

#[tokio::test]
async fn two_concurrent_keyed_rotations_answer_one_commit_and_one_failed_precondition() {
    // yaadgaar #1476 item 6, ruling #776 (a). Two keyed rotations under
    // different keys each take a gap lock in the D9 ledger, then queue on the
    // `iam_user` rows. The first to reach its ledger INSERT waits on the
    // other's gap lock while the other waits on its rows: a deadlock (1213).
    // The victim runs again (ADR-1616: up to three times), now finds the new
    // marker, and is refused FAILED_PRECONDITION, the contract's code for "a
    // rotation already committed". THE ASSERTION THAT REDDENS without the
    // retry: the sorted codes, where the victim answers UNAVAILABLE.
    let svc = Arc::new(fresh("iam_db_rotl_deadlock").await);
    record(&svc, &K1).await;
    person(&svc, 1).await;
    person(&svc, 2).await;
    let rows = rows_for(&svc).await;
    let before = snapshot(&svc).await;
    let mut holder = hold_marker(&svc).await;

    let start = |key: &'static str| {
        let svc = svc.clone();
        let rows = rows.clone();
        tokio::spawn(async move { rotate(&svc, request(stored(&K1), &K2, rows, key)).await })
    };
    // The first parks on the marker with its ledger gap lock and its rows.
    let first = start("rot-a");
    assert!(
        until_waiting(&svc, "%FROM iam_key_identity%FOR UPDATE%").await,
        "the first rotation waits on the marker lock"
    );
    // The second parks on the rows with its own ledger gap lock.
    let second = start("rot-b");
    assert!(
        until_waiting(&svc, "%FROM iam_user FOR UPDATE%").await,
        "the second rotation waits on the iam_user rows"
    );
    commit(&mut holder).await;

    let mut codes = vec![
        first
            .await
            .expect("join")
            .map(|_| Code::Ok)
            .unwrap_or_else(|e| e.code()),
        second
            .await
            .expect("join")
            .map(|_| Code::Ok)
            .unwrap_or_else(|e| e.code()),
    ];
    codes.sort_by_key(|c| *c as i32);
    assert_eq!(codes, vec![Code::Ok, Code::FailedPrecondition]);

    // Exactly one rotation's writes: the new marker, and each row once.
    let after = snapshot(&svc).await;
    assert_eq!(after.marker, Some(K2.pair()));
    for (old, new) in before.rows.iter().zip(after.rows.iter()) {
        assert_eq!(new.version, old.version + 1, "{}", old.id);
        assert_eq!(new.blind, new_blind(&old.blind), "{}", old.id);
    }
}
