//! Migration 24: ids and claim keys compare byte for byte (yaadgaar #1491,
//! ADR-1808; the same class as task-db #1489 and project-db #1490).
//!
//! Before it, every id, id reference and claim-key column took the server
//! default collation, `utf8mb4_uca1400_ai_ci`. It is PAD SPACE and folds case,
//! so `'k'` and `'k '` were one claim key, and an id in another case, or with a
//! trailing space, matched the stored row.
//!
//! The behaviour tests go through the service, against a database the whole
//! set built. The shape test reads `information_schema`, so it also proves that
//! type, nullability and default survived the MODIFY. The upgrade tests build
//! at 23, write rows, and run the ordinary `apply` over them.

mod db;

use db::*;
use tonic::{Code, Request};
use yadgar_iam_db::pb::yadgar::common::v1::{Idempotency, SettingScope, SettingValue};
use yadgar_iam_db::pb::yadgar::iamdb::v1::*;
use yadgar_iam_db::schema;
use yadgar_iam_db::service::IAM_CALLER;
use yadgar_store::migrate::{LockOptions, MigrationError, MigrationSet};

/// The migration this file tests, and the head of the set.
const HEAD: u64 = 24;

/// `(table, column, COLUMN_TYPE, IS_NULLABLE, COLUMN_DEFAULT)` for every column
/// migration 24 moves. `COLUMN_DEFAULT` is as MariaDB 11.8 reports it: `None`
/// for a NOT NULL column with no default, `Some("''")` for `DEFAULT ''`, and
/// `Some("NULL")` for `NULL DEFAULT NULL`.
const MOVED: [(&str, &str, &str, &str, Option<&str>); 33] = [
    ("iam_user", "id", "varchar(96)", "NO", None),
    ("iam_user", "project_id", "varchar(255)", "NO", Some("''")),
    ("iam_user", "owner_user_id", "varchar(64)", "NO", Some("''")),
    ("iam_user", "team_id", "varchar(64)", "NO", Some("''")),
    ("iam_user", "created_by", "varchar(64)", "NO", None),
    ("iam_user", "updated_by", "varchar(64)", "NO", None),
    ("iam_password", "user_id", "varchar(96)", "NO", None),
    ("iam_team", "id", "varchar(96)", "NO", None),
    ("iam_team", "name", "varchar(255)", "NO", None),
    ("iam_team", "created_by", "varchar(64)", "NO", None),
    ("iam_team", "updated_by", "varchar(64)", "NO", None),
    ("iam_team_member", "team_id", "varchar(96)", "NO", None),
    ("iam_team_member", "user_id", "varchar(96)", "NO", None),
    ("iam_team_member", "added_by", "varchar(64)", "NO", None),
    ("iam_credential", "id", "varchar(96)", "NO", None),
    ("iam_credential", "user_id", "varchar(96)", "NO", None),
    ("iam_enrolment", "id", "varchar(96)", "NO", None),
    ("iam_enrolment", "user_id", "varchar(96)", "NO", None),
    (
        "iam_enrolment_redemption",
        "idempotency_key",
        "varchar(255)",
        "NO",
        None,
    ),
    (
        "iam_enrolment_redemption",
        "enrolment_id",
        "varchar(96)",
        "NO",
        None,
    ),
    (
        "iam_enrolment_redemption",
        "user_id",
        "varchar(96)",
        "NO",
        None,
    ),
    (
        "iam_rate_limit_override",
        "user_id",
        "varchar(96)",
        "NO",
        None,
    ),
    (
        "iam_rate_limit_override",
        "module",
        "varchar(255)",
        "NO",
        None,
    ),
    ("iam_org_setting", "name", "varchar(64)", "NO", None),
    (
        "iam_team_setting_override",
        "name",
        "varchar(64)",
        "NO",
        None,
    ),
    (
        "iam_team_setting_override",
        "team_id",
        "varchar(96)",
        "NO",
        None,
    ),
    (
        "iam_inherited_setting_write",
        "idempotency_key",
        "varchar(255)",
        "NO",
        None,
    ),
    (
        "iam_inherited_setting_write",
        "team_id",
        "varchar(96)",
        "YES",
        Some("NULL"),
    ),
    (
        "iam_inherited_setting_write",
        "name",
        "varchar(64)",
        "NO",
        None,
    ),
    (
        "iam_key_identity",
        "idempotency_key",
        "varchar(255)",
        "NO",
        Some("''"),
    ),
    (
        "iam_team_member_pending",
        "team_id",
        "varchar(96)",
        "NO",
        None,
    ),
    (
        "iam_team_member_pending",
        "user_id",
        "varchar(96)",
        "NO",
        None,
    ),
    (
        "iam_key_rotation",
        "idempotency_key",
        "varchar(255)",
        "NO",
        None,
    ),
];

/// `(constraint, child table, parent table)` for every foreign key migration 24
/// drops and adds again. Each one cascades on delete.
const FOREIGN_KEYS: [(&str, &str, &str); 9] = [
    ("fk_iam_password_user", "iam_password", "iam_user"),
    ("fk_iam_team_member_team", "iam_team_member", "iam_team"),
    ("fk_iam_team_member_user", "iam_team_member", "iam_user"),
    ("fk_iam_credential_user", "iam_credential", "iam_user"),
    ("fk_iam_enrolment_user", "iam_enrolment", "iam_user"),
    (
        "fk_iam_enrolment_redemption_enrolment",
        "iam_enrolment_redemption",
        "iam_enrolment",
    ),
    (
        "fk_iam_rate_limit_override_user",
        "iam_rate_limit_override",
        "iam_user",
    ),
    (
        "fk_iam_team_setting_override_team",
        "iam_team_setting_override",
        "iam_team",
    ),
    (
        "fk_iam_team_member_pending_team",
        "iam_team_member_pending",
        "iam_team",
    ),
];

/// A character column that stays on the table default, and why:
/// `iam_password.argon2id_hash` is a PHC string read back to `iam` and never
/// compared in SQL; `iam_credential.label` is human text.
const KEPT: [(&str, &str); 2] = [
    ("iam_password", "argon2id_hash"),
    ("iam_credential", "label"),
];

fn key(k: &str) -> Option<Idempotency> {
    Some(Idempotency { key: k.into() })
}

fn org_setting(value: SettingValue, k: &str) -> SetInheritedSettingRequest {
    SetInheritedSettingRequest {
        idempotency: key(k),
        scope: SettingScope::Org as i32,
        name: "owner_reads_own_record".into(),
        value: Some(value as i32),
        locked: Some(false),
        ..Default::default()
    }
}

async fn count(pool: &sqlx::MySqlPool, sql: &str) -> i64 {
    // AUDIT: `sql` is a literal in this file.
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_string()))
        .fetch_one(pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
}

// ------------------------------------------------------------ claim keys

/// `k` and `k ` are two claims in `iam_inherited_setting_write`. Under PAD
/// SPACE the second write was the first key's claim with another request, and
/// was refused INVALID_ARGUMENT.
#[tokio::test]
async fn setting_keys_differing_by_a_trailing_space_are_distinct_claims() {
    let svc = fresh("iam_db_m24_setting_space").await;
    for (value, k) in [(SettingValue::Off, "k"), (SettingValue::On, "k ")] {
        svc.set_inherited_setting_as(Some(IAM_CALLER), Request::new(org_setting(value, k)))
            .await
            .unwrap_or_else(|e| panic!("{k:?} is its own claim: {e:?}"));
    }
    // Each key replays its own request.
    for (value, k) in [(SettingValue::Off, "k"), (SettingValue::On, "k ")] {
        svc.set_inherited_setting_as(Some(IAM_CALLER), Request::new(org_setting(value, k)))
            .await
            .unwrap_or_else(|e| panic!("{k:?} replays: {e:?}"));
    }
    assert_eq!(
        count(
            svc.pool(),
            "SELECT COUNT(*) FROM iam_inherited_setting_write"
        )
        .await,
        2,
        "two keys, two claims"
    );
}

/// `K` is another claim than `k`: the old collation also folded case.
#[tokio::test]
async fn setting_keys_differing_by_case_are_distinct_claims() {
    let svc = fresh("iam_db_m24_setting_case").await;
    for (value, k) in [(SettingValue::Off, "k"), (SettingValue::On, "K")] {
        svc.set_inherited_setting_as(Some(IAM_CALLER), Request::new(org_setting(value, k)))
            .await
            .unwrap_or_else(|e| panic!("{k:?} is its own claim: {e:?}"));
    }
    assert_eq!(
        count(
            svc.pool(),
            "SELECT COUNT(*) FROM iam_inherited_setting_write"
        )
        .await,
        2
    );
}

/// `k` and `k ` are two redemption claims: the second redeems its own
/// enrolment rather than being refused as `k` reused with another secret.
#[tokio::test]
async fn redemption_keys_differing_by_a_trailing_space_are_distinct_claims() {
    let svc = fresh("iam_db_m24_redeem_space").await;
    let a = person(&svc, 1).await;
    let b = person(&svc, 2).await;
    enrol(&svc, &a, 11, false, 3600).await;
    enrol(&svc, &b, 12, false, 3600).await;

    let first = redeem(&svc, 11, GOOD_HASH, "k").await;
    let second = redeem(&svc, 12, GOOD_HASH, "k ").await;
    assert_eq!(first.outcome, RedeemOutcome::Redeemed as i32);
    assert_eq!(second.outcome, RedeemOutcome::Redeemed as i32, "{second:?}");
    assert_eq!(
        count(svc.pool(), "SELECT COUNT(*) FROM iam_enrolment_redemption").await,
        2
    );
}

/// The rotation ledger and the redemption ledger hold `k` and `k ` as two
/// rows, and a lookup of one finds only itself.
#[tokio::test]
async fn the_rotation_ledger_holds_k_and_k_space_apart() {
    let svc = fresh("iam_db_m24_rotation_space").await;
    for k in ["k", "k "] {
        sqlx::query(
            "INSERT INTO iam_key_rotation (idempotency_key, request_sha256, rows_rewritten)
             VALUES (?, REPEAT(CHAR(0), 32), 0)",
        )
        .bind(k)
        .execute(svc.pool())
        .await
        .unwrap_or_else(|e| panic!("{k:?} is its own row: {e}"));
    }
    let n: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM iam_key_rotation WHERE idempotency_key = 'k'")
            .fetch_one(svc.pool())
            .await
            .expect("count");
    assert_eq!(n, 1);
}

// ------------------------------------------------------------------- ids

/// The column itself: a stored id read back with a trailing space, or in
/// another case, finds no row.
#[tokio::test]
async fn a_variant_user_id_does_not_match_the_stored_row() {
    let svc = fresh("iam_db_m24_user_id").await;
    let id = person(&svc, 1).await;
    assert_ne!(id.to_uppercase(), id, "the id holds letters to upper-case");
    for variant in [id.clone(), format!("{id} "), id.to_uppercase()] {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM iam_user WHERE id = ?")
            .bind(&variant)
            .fetch_one(svc.pool())
            .await
            .expect("count");
        assert_eq!(n, i64::from(variant == id), "{variant:?}");
    }
}

/// Through the service: `SetPassword` on a variant of a live id names nobody,
/// so it is NOT_FOUND and writes no password. Under the old collation it set
/// the stored person's password.
#[tokio::test]
async fn set_password_on_a_variant_id_is_not_found_and_writes_nothing() {
    let svc = fresh("iam_db_m24_set_password").await;
    let id = person(&svc, 1).await;
    for variant in [format!("{id} "), id.to_uppercase()] {
        let refused = svc
            .set_password_as(
                Some(IAM_CALLER),
                Request::new(SetPasswordRequest {
                    user_id: variant.clone(),
                    argon2id_hash: GOOD_HASH.into(),
                    ..Default::default()
                }),
            )
            .await
            .expect_err("a variant id is another id");
        assert_eq!(refused.code(), Code::NotFound, "{variant:?}: {refused:?}");
    }
    assert_eq!(
        stored_hash(&svc, &id).await,
        None,
        "no password was written"
    );
    assert_eq!(
        count(svc.pool(), "SELECT COUNT(*) FROM iam_password").await,
        0
    );
}

// ----------------------------------------------------------------- shape

/// Every moved column is `utf8mb4` / `utf8mb4_nopad_bin`, keeps the type,
/// nullability and default migrations 1-23 gave it, and is not generated.
/// The columns deliberately kept stay on the table default.
#[tokio::test]
async fn every_id_and_key_column_is_nopad_bin_with_its_shape_kept() {
    let svc = fresh("iam_db_m24_shape").await;
    for (table, column, ty, nullable, default) in MOVED {
        let row: (String, String, String, String, Option<String>, String) = sqlx::query_as(
            "SELECT CHARACTER_SET_NAME, COLLATION_NAME, COLUMN_TYPE, IS_NULLABLE,
                    COLUMN_DEFAULT, IS_GENERATED
               FROM information_schema.COLUMNS
              WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?",
        )
        .bind(table)
        .bind(column)
        .fetch_one(svc.pool())
        .await
        .unwrap_or_else(|e| panic!("{table}.{column}: {e}"));
        assert_eq!(row.0, "utf8mb4", "{table}.{column} character set");
        assert_eq!(row.1, "utf8mb4_nopad_bin", "{table}.{column} collation");
        assert_eq!(row.2, ty, "{table}.{column} type");
        assert_eq!(row.3, nullable, "{table}.{column} nullability");
        assert_eq!(row.4.as_deref(), default, "{table}.{column} default");
        assert_eq!(row.5, "NEVER", "{table}.{column} is not generated");
    }
    for (table, column) in KEPT {
        let collation: String = sqlx::query_scalar(
            "SELECT COLLATION_NAME FROM information_schema.COLUMNS
              WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?",
        )
        .bind(table)
        .bind(column)
        .fetch_one(svc.pool())
        .await
        .unwrap_or_else(|e| panic!("{table}.{column}: {e}"));
        assert_ne!(collation, "utf8mb4_nopad_bin", "{table}.{column} stays");
    }
}

/// No character column outside `MOVED`, `KEPT` and the outbox (already nopad,
/// migration 22) exists: a new one has to be classified here.
#[tokio::test]
async fn every_character_column_is_classified() {
    let svc = fresh("iam_db_m24_census").await;
    let all: Vec<(String, String)> = sqlx::query_as(
        "SELECT TABLE_NAME, COLUMN_NAME FROM information_schema.COLUMNS
          WHERE TABLE_SCHEMA = DATABASE() AND CHARACTER_SET_NAME IS NOT NULL
            AND TABLE_NAME LIKE 'iam\\_%' AND TABLE_NAME <> 'iam_auth_outbox'
          ORDER BY TABLE_NAME, COLUMN_NAME",
    )
    .fetch_all(svc.pool())
    .await
    .expect("columns");
    for (table, column) in &all {
        let known = MOVED.iter().any(|m| m.0 == table && m.1 == column)
            || KEPT.iter().any(|k| k.0 == table && k.1 == column);
        assert!(known, "{table}.{column} is not classified");
    }
    assert_eq!(all.len(), MOVED.len() + KEPT.len());
}

// --------------------------------------------------------------- upgrade

/// This release's migrations 1-23, the store as the previous release left it.
fn through_23() -> MigrationSet {
    MigrationSet::new(
        schema::migrations()
            .expect("set")
            .pending_after(0)
            .filter(|m| m.version < HEAD)
            .cloned()
            .collect(),
    )
    .expect("the previous release's set")
}

async fn apply_full(pool: &sqlx::MySqlPool) -> Result<u64, MigrationError> {
    let lock = LockOptions::new(60).expect("60 seconds is a wait");
    yadgar_store::migrate::apply(pool, &schema::migrations().expect("set"), &lock).await
}

async fn ledger_head(pool: &sqlx::MySqlPool) -> u64 {
    count(
        pool,
        "SELECT CAST(MAX(version) AS SIGNED) FROM yadgar_schema_migrations",
    )
    .await as u64
}

const U: &str = "yadgar:user:0192f3a4-0000-7000-8000-0000000000a1";
const T: &str = "yadgar:team:core";
const E: &str = "yadgar:enrolment:0192f3a4-0000-7000-8000-0000000000e1";

/// One row in every table a foreign key joins, plus every claim table, as a
/// store at 23 holds them. `child_user` is the user id the password row names,
/// so a test can make it a case or space variant of [`U`].
async fn seed_at_23(pool: &sqlx::MySqlPool, child_user: &str) {
    let stmts = [
        format!(
            "INSERT INTO iam_user (id, created_by, updated_by, external_id_blind_index,
                                   external_id_ciphertext, display_name_ciphertext)
             VALUES ('{U}', 'system', 'system', REPEAT(CHAR(1), 32), 'c', 'd')"
        ),
        format!(
            "INSERT INTO iam_password (user_id, argon2id_hash) VALUES ('{child_user}', '{GOOD_HASH}')"
        ),
        format!(
            "INSERT INTO iam_team (id, name, created_by, updated_by)
             VALUES ('{T}', 'core', 'system', 'system')"
        ),
        format!("INSERT INTO iam_team_member (team_id, user_id, added_by) VALUES ('{T}', '{U}', 'system')"),
        format!(
            "INSERT INTO iam_credential (id, user_id, token_hash)
             VALUES ('yadgar:credential:c1', '{U}', REPEAT(CHAR(2), 32))"
        ),
        format!(
            "INSERT INTO iam_enrolment (id, user_id, secret_hash, expires_at, spent_at)
             VALUES ('{E}', '{U}', REPEAT(CHAR(3), 32), CURRENT_TIMESTAMP + INTERVAL 1 HOUR,
                     CURRENT_TIMESTAMP)"
        ),
        format!(
            "INSERT INTO iam_enrolment_redemption
                 (idempotency_key, secret_hash, enrolment_id, user_id)
             VALUES ('old-key', REPEAT(CHAR(3), 32), '{E}', '{U}')"
        ),
        format!(
            "INSERT INTO iam_rate_limit_override (user_id, module, kind, rate, burst)
             VALUES ('{U}', 'task', 1, 1.0, 1)"
        ),
        format!(
            "INSERT INTO iam_team_setting_override (name, team_id, value)
             VALUES ('owner_reads_own_record', '{T}', 1)"
        ),
        format!(
            "INSERT INTO iam_inherited_setting_write
                 (idempotency_key, scope, team_id, name, value, locked, clear_requested)
             VALUES ('set-key', 2, '{T}', 'owner_reads_own_record', 1, NULL, 0)"
        ),
        "INSERT INTO iam_key_identity (singleton, derivation_version, key_fingerprint,
                                       idempotency_key)
         VALUES (1, 1, 'fp', 'marker-key')"
            .to_string(),
        format!("INSERT INTO iam_team_member_pending (team_id, user_id) VALUES ('{T}', 'yadgar:user:later')"),
        "INSERT INTO iam_key_rotation (idempotency_key, request_sha256, rows_rewritten)
         VALUES ('rot-key', REPEAT(CHAR(0), 32), 1)"
            .to_string(),
    ];
    for stmt in stmts {
        // AUDIT: every value is a literal in this file.
        sqlx::raw_sql(sqlx::AssertSqlSafe(stmt.clone()))
            .execute(pool)
            .await
            .unwrap_or_else(|e| panic!("seed at 23: {stmt}: {e}"));
    }
}

/// `(table, rows)` after [`seed_at_23`]. `iam_org_setting` holds migration 12's
/// seed row; `iam_team_sync_lock` holds migration 21's.
const SEEDED: [(&str, i64); 15] = [
    ("iam_user", 1),
    ("iam_password", 1),
    ("iam_team", 1),
    ("iam_team_member", 1),
    ("iam_credential", 1),
    ("iam_enrolment", 1),
    ("iam_enrolment_redemption", 1),
    ("iam_rate_limit_override", 1),
    ("iam_org_setting", 1),
    ("iam_team_setting_override", 1),
    ("iam_inherited_setting_write", 1),
    ("iam_key_identity", 1),
    ("iam_team_member_pending", 1),
    ("iam_key_rotation", 1),
    ("iam_team_sync_lock", 1),
];

async fn rows(pool: &sqlx::MySqlPool, table: &str) -> i64 {
    // AUDIT: `table` is a literal in this file.
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT COUNT(*) FROM {table}")))
        .fetch_one(pool)
        .await
        .unwrap_or_else(|e| panic!("{table}: {e}"))
}

/// Over a database at 23 that holds rows, migration 24 applies, keeps every
/// row, every CHECK, every UNIQUE, and all nine foreign keys with their
/// cascade.
#[tokio::test]
async fn migration_24_keeps_the_rows_and_the_constraints() {
    let pool = empty("iam_db_m24_upgrade").await;
    migrate(&pool, &through_23()).await;
    seed_at_23(&pool, U).await;

    assert_eq!(apply_full(&pool).await.expect("migrate"), HEAD);
    assert_eq!(ledger_head(&pool).await, HEAD);

    for (table, n) in SEEDED {
        assert_eq!(rows(&pool, table).await, n, "{table} keeps its rows");
    }

    let checks: Vec<String> = sqlx::query_scalar(
        "SELECT CONSTRAINT_NAME FROM information_schema.CHECK_CONSTRAINTS
          WHERE CONSTRAINT_SCHEMA = DATABASE() ORDER BY CONSTRAINT_NAME",
    )
    .fetch_all(&pool)
    .await
    .expect("check constraints");
    for name in [
        "ck_iam_auth_outbox_addr",
        "ck_iam_auth_outbox_kind",
        "ck_iam_auth_outbox_outcome",
        "ck_iam_auth_outbox_user",
        "ck_iam_key_identity_singleton",
        "ck_iam_org_setting_value",
        "ck_iam_team_setting_override_value",
        "ck_iam_team_sync_lock_one",
    ] {
        assert!(checks.iter().any(|c| c == name), "{name} kept: {checks:?}");
    }

    let uniques: Vec<(String, String)> = sqlx::query_as(
        "SELECT DISTINCT TABLE_NAME, INDEX_NAME FROM information_schema.STATISTICS
          WHERE TABLE_SCHEMA = DATABASE() AND NON_UNIQUE = 0 AND INDEX_NAME <> 'PRIMARY'",
    )
    .fetch_all(&pool)
    .await
    .expect("unique keys");
    for (table, index) in [
        ("iam_user", "uq_iam_user_blind_index"),
        ("iam_team", "uq_iam_team_name"),
        ("iam_credential", "uq_iam_credential_token"),
        ("iam_enrolment", "uq_iam_enrolment_secret"),
        ("iam_auth_outbox", "uq_iam_auth_outbox_id"),
    ] {
        assert!(
            uniques.iter().any(|(t, i)| t == table && i == index),
            "{table}.{index} kept: {uniques:?}"
        );
    }

    for (name, child, parent) in FOREIGN_KEYS {
        let rule: (String, String, String) = sqlx::query_as(
            "SELECT TABLE_NAME, REFERENCED_TABLE_NAME, DELETE_RULE
               FROM information_schema.REFERENTIAL_CONSTRAINTS
              WHERE CONSTRAINT_SCHEMA = DATABASE() AND CONSTRAINT_NAME = ?",
        )
        .bind(name)
        .fetch_one(&pool)
        .await
        .unwrap_or_else(|e| panic!("{name} kept: {e}"));
        assert_eq!(
            rule,
            (child.into(), parent.into(), "CASCADE".into()),
            "{name}"
        );
    }

    let orphan =
        sqlx::query("INSERT INTO iam_password (user_id, argon2id_hash) VALUES (UPPER(?), 'h')")
            .bind(U)
            .execute(&pool)
            .await
            .expect_err("the foreign key refuses a case variant of a user id");
    assert!(
        orphan.to_string().contains("fk_iam_password_user"),
        "{orphan}"
    );

    let duplicate = sqlx::query(
        "INSERT INTO iam_user (id, created_by, updated_by, external_id_blind_index,
                               external_id_ciphertext, display_name_ciphertext)
         VALUES ('yadgar:user:dup', 'system', 'system', REPEAT(CHAR(1), 32), 'c', 'd')",
    )
    .execute(&pool)
    .await
    .expect_err("the blind index is still UNIQUE");
    assert!(
        duplicate.to_string().contains("uq_iam_user_blind_index"),
        "{duplicate}"
    );

    sqlx::query("DELETE FROM iam_team WHERE id = ?")
        .bind(T)
        .execute(&pool)
        .await
        .expect("delete the team");
    sqlx::query("DELETE FROM iam_user WHERE id = ?")
        .bind(U)
        .execute(&pool)
        .await
        .expect("delete the user");
    for table in [
        "iam_password",
        "iam_team_member",
        "iam_credential",
        "iam_enrolment",
        "iam_enrolment_redemption",
        "iam_rate_limit_override",
        "iam_team_setting_override",
        "iam_team_member_pending",
    ] {
        assert_eq!(
            rows(&pool, table).await,
            0,
            "{table}: the keys still cascade"
        );
    }
}

/// A password whose `user_id` matches its person only by case or by a
/// trailing space satisfied the foreign key under the default collation and
/// is an orphan under `utf8mb4_nopad_bin`. Migration 24 fails loudly on it,
/// the ledger stays at 23, and once the row is corrected a re-run applies.
#[tokio::test]
async fn a_child_matching_its_parent_only_by_case_or_space_fails_the_migration() {
    for (db, variant) in [
        ("iam_db_m24_gate_case", U.to_uppercase()),
        ("iam_db_m24_gate_space", format!("{U} ")),
    ] {
        let pool = empty(db).await;
        migrate(&pool, &through_23()).await;
        seed_at_23(&pool, &variant).await;

        let err = apply_full(&pool)
            .await
            .expect_err("an orphan refuses the foreign key's re-add");
        assert!(
            format!("{err:?}").contains("fk_iam_password_user"),
            "{variant:?}: {err:?}"
        );
        assert_eq!(
            ledger_head(&pool).await,
            23,
            "{variant:?}: 24 is not recorded"
        );

        sqlx::query("UPDATE iam_password SET user_id = ?")
            .bind(U)
            .execute(&pool)
            .await
            .expect("correct the row");
        assert_eq!(
            apply_full(&pool).await.expect("the re-run applies"),
            HEAD,
            "{variant:?}"
        );
        assert_eq!(rows(&pool, "iam_password").await, 1, "{variant:?}");
    }
}

/// DDL is not transactional: a boot can finish migration 24's statements and
/// stop before the ledger records 24. The next boot runs it again over the
/// moved columns and the re-added keys, and succeeds.
#[tokio::test]
async fn migration_24_is_safe_to_re_run() {
    let svc = fresh("iam_db_m24_rerun").await;
    sqlx::query("DELETE FROM yadgar_schema_migrations WHERE version = ?")
        .bind(HEAD)
        .execute(svc.pool())
        .await
        .expect("forget 24");
    assert_eq!(apply_full(svc.pool()).await.expect("re-run"), HEAD);
}
