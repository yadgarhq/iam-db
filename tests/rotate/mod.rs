//! Helpers shared by the `RotateKeyIdentity` targets.
//!
//! The NEW bytes of a row are derived from the row's own id and old blind
//! index, so a test can say what the store must hold after a rotation without
//! keeping the request around. A new blind index sets the top bit of every
//! byte of the old one: `person` writes indexes below 0x80, so no new index
//! collides with an old one.

// Each test target compiles its own copy of this module and uses a subset of it.
#![allow(dead_code)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use sqlx::mysql::MySqlPoolOptions;
use sqlx::Row;
use tonic::{Code, Request, Status};
use yadgar_iam_db::pb::yadgar::common::v1::Idempotency;
use yadgar_iam_db::pb::yadgar::iamdb::v1::rotate_key_identity_request::ExpectMarker;
use yadgar_iam_db::pb::yadgar::iamdb::v1::*;
use yadgar_iam_db::service::{IamDb, IAM_CALLER};

/// A key set, as the marker names it.
#[derive(Clone, Debug)]
pub struct Key {
    pub version: u32,
    pub fingerprint: Vec<u8>,
}

impl Key {
    pub fn pair(&self) -> (u32, Vec<u8>) {
        (self.version, self.fingerprint.clone())
    }

    fn marker(&self) -> KeyIdentityMarker {
        KeyIdentityMarker {
            derivation_version: self.version,
            key_fingerprint: self.fingerprint.clone(),
        }
    }
}

pub static K1: LazyLock<Key> = LazyLock::new(|| Key {
    version: 1,
    fingerprint: vec![0x11; 32],
});
pub static K2: LazyLock<Key> = LazyLock::new(|| Key {
    version: 1,
    fingerprint: vec![0x22; 32],
});

pub fn stored(key: &Key) -> ExpectMarker {
    ExpectMarker::ExpectStored(key.marker())
}

pub fn absent() -> ExpectMarker {
    ExpectMarker::ExpectAbsent(NoKeyIdentityMarker {})
}

pub fn request(
    expect: ExpectMarker,
    new: &Key,
    rows: Vec<KeyRotationRow>,
    key: &str,
) -> RotateKeyIdentityRequest {
    RotateKeyIdentityRequest {
        idempotency: match key.is_empty() {
            true => None,
            false => Some(Idempotency { key: key.into() }),
        },
        expect_marker: Some(expect),
        new_marker: Some(new.marker()),
        rows,
    }
}

pub async fn rotate(svc: &IamDb, req: RotateKeyIdentityRequest) -> Result<u32, Status> {
    svc.rotate_key_identity_as(Some(IAM_CALLER), Request::new(req))
        .await
        .map(|r| r.into_inner().rows_rewritten)
}

/// Record `key` on an EMPTY store, through `SetKeyIdentity`.
pub async fn record(svc: &IamDb, key: &Key) {
    let got = svc
        .set_key_identity_as(
            Some(IAM_CALLER),
            Request::new(SetKeyIdentityRequest {
                idempotency: None,
                key_fingerprint: key.fingerprint.clone(),
                derivation_version: key.version,
            }),
        )
        .await
        .expect("record the marker")
        .into_inner()
        .outcome();
    assert_eq!(got, KeyIdentityOutcome::Recorded);
}

pub fn new_ciphertext(id: &str) -> Vec<u8> {
    format!("new-ct:{id}").into_bytes()
}

pub fn new_display(id: &str) -> Vec<u8> {
    format!("new-dn:{id}").into_bytes()
}

pub fn new_blind(old: &[u8]) -> Vec<u8> {
    old.iter().map(|b| b | 0x80).collect()
}

/// One rotation row per stored `iam_user` row, by id: the stored bytes as
/// the expectation, and the derived new bytes.
pub async fn rows_for(svc: &IamDb) -> Vec<KeyRotationRow> {
    sqlx::query(
        "SELECT id, external_id_ciphertext, display_name_ciphertext, external_id_blind_index
           FROM iam_user ORDER BY id",
    )
    .fetch_all(svc.pool())
    .await
    .expect("read rows")
    .iter()
    .map(|row| {
        let id: String = row.get("id");
        let blind: Vec<u8> = row.get("external_id_blind_index");
        KeyRotationRow {
            external_id_ciphertext: new_ciphertext(&id),
            display_name_ciphertext: new_display(&id),
            external_id_blind_index: new_blind(&blind),
            expect_external_id_ciphertext: row.get("external_id_ciphertext"),
            expect_display_name_ciphertext: row.get("display_name_ciphertext"),
            expect_external_id_blind_index: blind,
            user_id: id,
        }
    })
    .collect()
}

/// The columns a rotation must leave alone.
#[derive(Clone, Debug, PartialEq)]
pub struct Untouched {
    pub created_epoch: i64,
    pub deleted_epoch: Option<i64>,
    pub is_admin: bool,
    pub created_by: String,
    pub updated_by: String,
    pub credential_epoch: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RowState {
    pub id: String,
    pub version: u64,
    pub updated_epoch: i64,
    pub ciphertext: Vec<u8>,
    pub display: Vec<u8>,
    pub blind: Vec<u8>,
    pub untouched: Untouched,
}

/// Everything a rotation can write: the marker and every `iam_user` row.
#[derive(Clone, Debug, PartialEq)]
pub struct Snapshot {
    pub marker: Option<(u32, Vec<u8>)>,
    pub rows: Vec<RowState>,
}

pub async fn stored_marker(svc: &IamDb) -> Option<(u32, Vec<u8>)> {
    sqlx::query("SELECT derivation_version, key_fingerprint FROM iam_key_identity")
        .fetch_optional(svc.pool())
        .await
        .expect("read marker")
        .map(|row| (row.get("derivation_version"), row.get("key_fingerprint")))
}

pub async fn snapshot(svc: &IamDb) -> Snapshot {
    let rows = sqlx::query(
        "SELECT id, version, external_id_ciphertext, display_name_ciphertext,
                external_id_blind_index, is_admin, created_by, updated_by, credential_epoch,
                CAST(UNIX_TIMESTAMP(updated_at) AS SIGNED) AS updated_epoch,
                CAST(UNIX_TIMESTAMP(created_at) AS SIGNED) AS created_epoch,
                CAST(UNIX_TIMESTAMP(deleted_at) AS SIGNED) AS deleted_epoch
           FROM iam_user ORDER BY id",
    )
    .fetch_all(svc.pool())
    .await
    .expect("read rows")
    .iter()
    .map(|row| RowState {
        id: row.get("id"),
        version: row.get("version"),
        updated_epoch: row.get("updated_epoch"),
        ciphertext: row.get("external_id_ciphertext"),
        display: row.get("display_name_ciphertext"),
        blind: row.get("external_id_blind_index"),
        untouched: Untouched {
            created_epoch: row.get("created_epoch"),
            deleted_epoch: row.get("deleted_epoch"),
            is_admin: row.get("is_admin"),
            created_by: row.get("created_by"),
            updated_by: row.get("updated_by"),
            credential_epoch: row.get("credential_epoch"),
        },
    })
    .collect();
    Snapshot {
        marker: stored_marker(svc).await,
        rows,
    }
}

pub async fn soft_delete(svc: &IamDb, user_id: &str) {
    sqlx::query("UPDATE iam_user SET deleted_at = CURRENT_TIMESTAMP WHERE id = ?")
        .bind(user_id)
        .execute(svc.pool())
        .await
        .expect("soft delete");
}

/// Move a row's `updated_at` back to 2001, so an advance is visible at the
/// column's one-second resolution.
pub async fn backdate(svc: &IamDb, user_id: &str) {
    sqlx::query("UPDATE iam_user SET updated_at = TIMESTAMP '2001-01-01 00:00:00' WHERE id = ?")
        .bind(user_id)
        .execute(svc.pool())
        .await
        .expect("backdate");
}

/// Each case is refused with `code`, and the store reads back unchanged.
pub async fn refuse_all(svc: &IamDb, cases: Vec<(&str, RotateKeyIdentityRequest)>, code: Code) {
    for (name, req) in cases {
        let before = snapshot(svc).await;
        let got = rotate(svc, req).await;
        let err = got.expect_err(name);
        assert_eq!(err.code(), code, "{name}: {err:?}");
        assert_eq!(
            snapshot(svc).await,
            before,
            "{name}: a refusal writes nothing"
        );
    }
}

/// A listener standing where the database would be. It accepts, counts and
/// drops every connection.
pub struct CountingStore {
    port: u16,
    connections: Arc<AtomicUsize>,
}

impl CountingStore {
    pub async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind a local port");
        let port = listener.local_addr().expect("a local address").port();
        let connections = Arc::new(AtomicUsize::new(0));
        let counted = connections.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                counted.fetch_add(1, Ordering::SeqCst);
                drop(socket);
            }
        });
        Self { port, connections }
    }

    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// The service under test, on a LAZY pool aimed at this listener.
    pub fn service(&self) -> IamDb {
        let pool = MySqlPoolOptions::new()
            .acquire_timeout(Duration::from_millis(300))
            .connect_lazy(&format!("mysql://stub:stub@127.0.0.1:{}/stub", self.port))
            .expect("a lazy pool");
        IamDb::new(pool)
    }
}
