//! The ADR-1623 system user is never a TARGET user id (yaadgaar #1213, seeds
//! C23), against a real MariaDB.
//!
//! `yadgar:user:01938a6e-2c00-7000-8000-000000000001` owns every seeded row.
//! It is a well-formed uuidv7, so the format rule passes it. Before this
//! guard, `SyncTeams` stored it as a pending administrator and the F2
//! bootstrap `CreateUser` then created it, after which an enrolment, its
//! redemption and `CreateCredential` all succeeded and `ResolveCredential`
//! answered it as an administrator.
//!
//! The id is written here as a LITERAL, not read from
//! `yadgar_store::SYSTEM_USER_ID`: the test is an oracle for the constant the
//! code compares against, so it must not share that constant.
//!
//! The guard is on the target only. A test below proves the system user is
//! still accepted as `Scope.user_id` and as `unverified_actor`: under seeds
//! OR6 (a) it is the seeder's own scope on the content sync path.

mod db;

use db::*;
use tonic::{Code, Request, Status};
use yadgar_iam_db::pb::yadgar::common::v1::{Scope, UnverifiedActor};
use yadgar_iam_db::pb::yadgar::iamdb::v1::*;
use yadgar_iam_db::service::{IamDb, IAM_CALLER};

const U0: &str = "yadgar:user:01938a6e-2c00-7000-8000-000000000001";
const ADMINS: &str = "yadgar:team:administrators";

/// The refusal sentence, byte for byte as proto documents it.
const TAIL: &str =
    "names the system user that owns seeded rows (ADR-1623); it cannot log in or be enrolled";

fn user_id_refusal() -> String {
    format!("user_id {TAIL}")
}

fn uuid7() -> String {
    format!("yadgar:user:{}", uuid::Uuid::now_v7())
}

async fn sync_with(
    svc: &IamDb,
    scope: Option<Scope>,
    teams: &[(&str, &[&str])],
) -> Result<SyncTeamsResponse, Status> {
    svc.sync_teams_as(
        Some(IAM_CALLER),
        Request::new(SyncTeamsRequest {
            scope,
            teams: teams
                .iter()
                .map(|(name, members)| DeclaredTeam {
                    name: (*name).into(),
                    member_user_ids: members.iter().map(|m| (*m).to_string()).collect(),
                })
                .collect(),
        }),
    )
    .await
    .map(tonic::Response::into_inner)
}

async fn count(svc: &IamDb, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(svc.pool())
        .await
        .expect("count")
}

/// Every row a refused call must not have written.
async fn rows(svc: &IamDb) -> [i64; 7] {
    [
        count(svc, "SELECT COUNT(*) FROM iam_user").await,
        count(svc, "SELECT COUNT(*) FROM iam_team").await,
        count(svc, "SELECT COUNT(*) FROM iam_team_member").await,
        count(svc, "SELECT COUNT(*) FROM iam_team_member_pending").await,
        count(svc, "SELECT COUNT(*) FROM iam_enrolment").await,
        count(svc, "SELECT COUNT(*) FROM iam_credential").await,
        count(svc, "SELECT COUNT(*) FROM iam_password").await,
    ]
}

fn refused(got: Result<impl std::fmt::Debug, Status>, message: &str) {
    let err = got.expect_err("the system user must be refused");
    assert_eq!(err.code(), Code::InvalidArgument, "{err:?}");
    assert_eq!(err.message(), message);
}

/// A row for the system user written by SQL, as a store from before this
/// guard could hold one, and made a live member of `administrators`. The
/// defence-in-depth guards must refuse it although `live_user` would pass.
async fn legacy_system_user(svc: &IamDb) {
    sync_with(svc, None, &[("administrators", &[&uuid7()])])
        .await
        .expect("sync");
    sqlx::query(
        "INSERT INTO iam_user (id, created_by, updated_by, external_id_blind_index,
                               external_id_ciphertext, display_name_ciphertext, is_admin)
         VALUES (?, 'system', 'system', ?, 'c', 'd', 0)",
    )
    .bind(U0)
    .bind(vec![0xEEu8; 32])
    .execute(svc.pool())
    .await
    .expect("legacy system-user row");
    sqlx::query("INSERT INTO iam_team_member (team_id, user_id, added_by) VALUES (?, ?, 'system')")
        .bind(ADMINS)
        .bind(U0)
        .execute(svc.pool())
        .await
        .expect("legacy administrators member row");
}

#[tokio::test]
async fn the_f2_bootstrap_create_user_refuses_the_system_user() {
    let svc = fresh("iam_db_su_f2").await;
    // The pending row by SQL, because SyncTeams now refuses the id. Without
    // the row the predicate would answer `not_declared` and hide the guard.
    sync_with(&svc, None, &[("administrators", &[&uuid7()])])
        .await
        .expect("sync");
    sqlx::query("INSERT INTO iam_team_member_pending (team_id, user_id) VALUES (?, ?)")
        .bind(ADMINS)
        .bind(U0)
        .execute(svc.pool())
        .await
        .expect("pending system-user row");
    let before = rows(&svc).await;

    let got = svc
        .create_user_as(
            Some(IAM_CALLER),
            Request::new(CreateUserRequest {
                external_id_blind_index: vec![1; 32],
                external_id_ciphertext: b"ciphertext".to_vec(),
                display_name_ciphertext: b"display".to_vec(),
                user_id: U0.into(),
                ..Default::default()
            }),
        )
        .await;
    refused(got, &user_id_refusal());
    assert_eq!(rows(&svc).await, before, "a refusal writes nothing");
}

#[tokio::test]
async fn sync_teams_refuses_the_system_user_as_a_declared_administrator() {
    let svc = fresh("iam_db_su_sync_admins").await;
    let a = uuid7();
    let got = sync_with(&svc, None, &[("administrators", &[&a, U0])]).await;
    refused(
        got,
        &format!("teams[administrators].member_user_ids[1] {TAIL}"),
    );
    assert_eq!(rows(&svc).await, [0; 7], "the whole sync is refused");
}

#[tokio::test]
async fn sync_teams_refuses_the_system_user_in_any_team() {
    let svc = fresh("iam_db_su_sync_other").await;
    let a = uuid7();
    let got = sync_with(&svc, None, &[("administrators", &[&a]), ("other", &[U0])]).await;
    refused(got, &format!("teams[other].member_user_ids[0] {TAIL}"));
    assert_eq!(rows(&svc).await, [0; 7], "the whole sync is refused");
}

#[tokio::test]
async fn the_system_user_as_scope_or_actor_is_not_refused() {
    let svc = fresh("iam_db_su_scope").await;
    let a = uuid7();
    let got = sync_with(
        &svc,
        Some(Scope {
            user_id: U0.into(),
            ..Default::default()
        }),
        &[("administrators", &[&a])],
    )
    .await
    .expect("a system-user scope is not a target");
    assert_eq!(got.pending_administrator_user_ids, vec![a]);

    // The actor is recorded and never authorised on, so a system-user actor
    // on an ordinary target is not refused either.
    let b = person(&svc, 2).await;
    let actor = || Some(UnverifiedActor { user_id: U0.into() });
    svc.create_enrolment_as(
        Some(IAM_CALLER),
        Request::new(CreateEnrolmentRequest {
            user_id: b.clone(),
            secret_hash: vec![3; 32],
            expires_at: Some(at(3600)),
            unverified_actor: actor(),
            ..Default::default()
        }),
    )
    .await
    .expect("enrolment with a system-user actor");
    svc.create_credential_as(
        Some(IAM_CALLER),
        Request::new(CreateCredentialRequest {
            user_id: b,
            token_hash: vec![4; 32],
            label: "laptop".into(),
            unverified_actor: actor(),
            ..Default::default()
        }),
    )
    .await
    .expect("credential with a system-user actor");
}

#[tokio::test]
async fn create_enrolment_refuses_the_system_user_on_every_arm() {
    let svc = fresh("iam_db_su_enrol").await;
    legacy_system_user(&svc).await;
    let before = rows(&svc).await;
    // (require_zero_credential_admin, admin_from_team): the ordinary arm,
    // ADR-0656's bootstrap demand, and ADR-0966's declared-administrator arm.
    for (n, (demand, from_team)) in [(false, false), (true, false), (true, true)]
        .into_iter()
        .enumerate()
    {
        let got = svc
            .create_enrolment_as(
                Some(IAM_CALLER),
                Request::new(CreateEnrolmentRequest {
                    user_id: U0.into(),
                    secret_hash: vec![10 + n as u8; 32],
                    expires_at: Some(at(3600)),
                    require_zero_credential_admin: demand,
                    admin_from_team: from_team,
                    ..Default::default()
                }),
            )
            .await;
        refused(got, &user_id_refusal());
    }
    assert_eq!(rows(&svc).await, before, "a refusal writes nothing");
}

#[tokio::test]
async fn create_credential_refuses_the_system_user() {
    let svc = fresh("iam_db_su_credential").await;
    legacy_system_user(&svc).await;
    let before = rows(&svc).await;
    refused(mint(&svc, U0, 20, None).await, &user_id_refusal());
    assert_eq!(rows(&svc).await, before, "a refusal writes nothing");
}

#[tokio::test]
async fn set_password_refuses_the_system_user() {
    let svc = fresh("iam_db_su_password").await;
    legacy_system_user(&svc).await;
    let before = rows(&svc).await;
    let got = svc
        .set_password_as(
            Some(IAM_CALLER),
            Request::new(SetPasswordRequest {
                user_id: U0.into(),
                argon2id_hash: GOOD_HASH.into(),
                idempotency: None,
            }),
        )
        .await;
    refused(got, &user_id_refusal());
    assert_eq!(rows(&svc).await, before, "a refusal writes nothing");
}
