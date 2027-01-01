//! Rotation: rewrite the key-bearing columns of EVERY `iam_user` row and
//! REPLACE the marker, in ONE transaction (ADR-0989; yaadgaar 168, 675). The
//! contract is stated in full on `RotateKeyIdentityRequest`; this header says
//! how this module holds it.
//!
//! **THE PROOF IS `iam`'s** (D72): this service holds no key and checks that
//! the proof covers the store AS IT IS, in the transaction that writes.
//!
//! **ORDER INSIDE THE TRANSACTION**, and each step's reason:
//!
//!  1. The D9 ledger, by key. FIRST, because after a commit the marker is the
//!     new one and the compare-and-swap would refuse a replay.
//!  2. Every `iam_user` row, `FOR UPDATE`, at REPEATABLE READ set for this
//!     transaction. The next-key locks cover every row AND every gap, so no
//!     `CreateUser` on either insert path (the autocommit mint in `identity`,
//!     the READ COMMITTED bootstrap) can insert until the commit. The locker's
//!     level is what decides the gap locks, not the inserter's.
//!  3. The marker compare-and-swap. Under `expect_absent` it IS the INSERT, a
//!     plain one with no `ON DUPLICATE KEY UPDATE`: a stored marker fails it
//!     on the singleton key and the call is refused FAILED_PRECONDITION. Under
//!     `expect_stored` the singleton is read `FOR UPDATE` and compared on BOTH
//!     fields.
//!  4. Coverage and the per-row compare-and-swap (ABORTED).
//!  5. The writes: each row with `version + 1` and `updated_at`, the marker
//!     (under `expect_stored`), the ledger row (keyed calls only). Commit.
//!
//! Every read is a LOCKING read, so the transaction never opens a snapshot.
//! A refusal returns before the commit, and the dropped transaction rolls back
//! the marker INSERT of step 3 with everything else: nothing is written.
//!
//! **1213 AND 1020 RUN THE WHOLE TRANSACTION AGAIN** (ADR-1616, ruling #776
//! (a); yaadgaar #1476 item 6), up to `DEADLOCK_RETRIES` times, then answer
//! UNAVAILABLE. Two keyed rotations deadlock on the D9 ledger's gap locks
//! (`two_concurrent_keyed_rotations_answer_one_commit_and_one_failed_precondition`).
//! The victim's next attempt finds the winner's marker and is refused
//! FAILED_PRECONDITION, the contract's code for a rotation that committed.

use std::collections::HashSet;

use prost::Message;
use yadgar_store::sqlstate::{classify, Contention, DEADLOCK_RETRIES};

use super::*;
use crate::pb::yadgar::iamdb::v1::rotate_key_identity_request::ExpectMarker;
use crate::service::identity::BLIND_INDEX_BYTES;

/// `iam_user.external_id_ciphertext` and `display_name_ciphertext` are
/// `VARBINARY(512)`, counted in bytes.
const CIPHERTEXT_BYTES: usize = 512;

/// A request that passed every rule decided from the request alone.
struct Checked {
    expected: Option<KeyIdentityMarker>,
    new: KeyIdentityMarker,
    rows: Vec<KeyRotationRow>,
    key: String,
    /// The D9 payload: the request with no key, its rows in id order.
    payload: Vec<u8>,
}

fn invalid(message: String) -> Status {
    Status::invalid_argument(message)
}

/// Every INVALID_ARGUMENT, before the store is touched.
fn checked(r: RotateKeyIdentityRequest) -> Result<Checked, Status> {
    let expected = match &r.expect_marker {
        None => {
            return Err(invalid(
                "expect_marker is unset; send expect_stored or expect_absent".into(),
            ))
        }
        Some(ExpectMarker::ExpectStored(m)) => {
            presented(&m.key_fingerprint, m.derivation_version)
                .map_err(|e| invalid(format!("expect_stored: {}", e.message())))?;
            Some(m.clone())
        }
        Some(ExpectMarker::ExpectAbsent(_)) => None,
    };
    let new = r
        .new_marker
        .clone()
        .ok_or_else(|| invalid("new_marker is unset".into()))?;
    presented(&new.key_fingerprint, new.derivation_version)
        .map_err(|e| invalid(format!("new_marker: {}", e.message())))?;
    if expected.as_ref() == Some(&new) {
        return Err(invalid(
            "new_marker equals expect_stored; the new keys are the old keys".into(),
        ));
    }
    if expected.is_none() && r.rows.is_empty() {
        return Err(invalid(
            "rows is empty under expect_absent; zero rows is no proof for a first marker".into(),
        ));
    }
    each_row(&r.rows)?;

    let mut canonical = r.clone();
    canonical.idempotency = None;
    canonical.rows.sort_by(|a, b| a.user_id.cmp(&b.user_id));
    Ok(Checked {
        expected,
        new,
        key: key_of(&r.idempotency)?,
        payload: canonical.encode_to_vec(),
        rows: r.rows,
    })
}

/// The per-row request rules: ids present and distinct byte for byte, as the
/// column judges them (migration 24), no empty field, each new value fits its
/// column, new blind indexes distinct (the column is UNIQUE).
fn each_row(rows: &[KeyRotationRow]) -> Result<(), Status> {
    let mut ids = HashSet::with_capacity(rows.len());
    let mut blinds = HashSet::with_capacity(rows.len());
    for (i, row) in rows.iter().enumerate() {
        if row.user_id.is_empty() {
            return Err(invalid(format!("rows[{i}].user_id is empty")));
        }
        if !ids.insert(row.user_id.as_str()) {
            return Err(invalid(format!("rows[{i}].user_id repeats an earlier row")));
        }
        for (name, value) in [
            (
                "expect_external_id_ciphertext",
                &row.expect_external_id_ciphertext,
            ),
            (
                "expect_display_name_ciphertext",
                &row.expect_display_name_ciphertext,
            ),
            (
                "expect_external_id_blind_index",
                &row.expect_external_id_blind_index,
            ),
            ("external_id_ciphertext", &row.external_id_ciphertext),
            ("display_name_ciphertext", &row.display_name_ciphertext),
            ("external_id_blind_index", &row.external_id_blind_index),
        ] {
            if value.is_empty() {
                return Err(invalid(format!("rows[{i}].{name} is empty")));
            }
        }
        if row.external_id_ciphertext.len() > CIPHERTEXT_BYTES
            || row.display_name_ciphertext.len() > CIPHERTEXT_BYTES
        {
            return Err(invalid(format!(
                "rows[{i}]: a new ciphertext is wider than its column can hold"
            )));
        }
        if row.external_id_blind_index.len() != BLIND_INDEX_BYTES {
            return Err(invalid(format!(
                "rows[{i}].external_id_blind_index is not {BLIND_INDEX_BYTES} bytes"
            )));
        }
        if !blinds.insert(row.external_id_blind_index.as_slice()) {
            return Err(invalid(format!(
                "rows[{i}].external_id_blind_index repeats an earlier row's new blind index"
            )));
        }
    }
    Ok(())
}

/// A stored row's key-bearing bytes.
struct Stored {
    ciphertext: Vec<u8>,
    display: Vec<u8>,
    blind: Vec<u8>,
}

/// Coverage and the per-row compare-and-swap: ABORTED on any difference.
fn covered(stored: &[(String, Stored)], rows: &[KeyRotationRow]) -> Result<(), Status> {
    let aborted = |why: &str| {
        Status::aborted(format!(
            "{why}; the rows are not the rows the caller read, nothing written"
        ))
    };
    if stored.len() != rows.len() {
        return Err(aborted(
            "rows does not name every iam_user row exactly once",
        ));
    }
    let by_id: std::collections::HashMap<&str, &Stored> =
        stored.iter().map(|(id, s)| (id.as_str(), s)).collect();
    for row in rows {
        let Some(s) = by_id.get(row.user_id.as_str()) else {
            return Err(aborted("an id in rows names no iam_user row"));
        };
        if s.ciphertext != row.expect_external_id_ciphertext
            || s.display != row.expect_display_name_ciphertext
            || s.blind != row.expect_external_id_blind_index
        {
            return Err(aborted(
                "a row's stored bytes differ from its expect fields",
            ));
        }
    }
    Ok(())
}

/// A new blind index equal to ANOTHER row's STORED one: INVALID_ARGUMENT, a
/// value that does not fit its UNIQUE column (yaadgaar #1476 item 1).
///
/// `each_row` compares the new values with each other only, so a crafted
/// cyclic swap (A takes B's index, B takes A's) passes it, and `covered`
/// passes it too. The rows are rewritten one at a time, so the first UPDATE
/// meets `uq_iam_user_blind_index` while the other row still holds the value.
/// Run after `covered`, so every stored row is a row of the request and the
/// check reads `stored`, already locked. A row that keeps its OWN index
/// collides with nothing and is accepted.
fn unclaimed(stored: &[(String, Stored)], rows: &[KeyRotationRow]) -> Result<(), Status> {
    let owner: std::collections::HashMap<&[u8], &str> = stored
        .iter()
        .map(|(id, s)| (s.blind.as_slice(), id.as_str()))
        .collect();
    for (i, row) in rows.iter().enumerate() {
        match owner.get(row.external_id_blind_index.as_slice()) {
            Some(id) if *id != row.user_id => {
                return Err(invalid(format!(
                    "rows[{i}].external_id_blind_index equals another row's stored blind index; \
                     the column is UNIQUE, nothing written"
                )))
            }
            _ => {}
        }
    }
    Ok(())
}

/// Why one attempt at the rotation stopped: a refusal for the caller, or a
/// store error that [`IamDb::rotation`] classifies before it answers.
enum Fault {
    Refused(Status),
    Store(sqlx::Error),
}

impl From<Status> for Fault {
    fn from(s: Status) -> Self {
        Self::Refused(s)
    }
}

impl From<sqlx::Error> for Fault {
    fn from(e: sqlx::Error) -> Self {
        Self::Store(e)
    }
}

/// The answer for a fault that is not retried. A store error goes through
/// `db()`, which logs it.
fn answer(fault: Fault) -> Status {
    match fault {
        Fault::Refused(s) => s,
        Fault::Store(e) => db(e),
    }
}

/// A failed row UPDATE. A unique violation is refused INVALID_ARGUMENT, as
/// `unclaimed` refuses it, and NEVER LOGGED (yaadgaar #1476 item 2): MariaDB's
/// message is "Duplicate entry '<blind index>'", and `db()` logs the message.
/// `user_conflict` in `identity` maps its own 1062 the same way. Under the
/// locks and after `unclaimed`, no UPDATE should meet one.
fn rewrite_failed(e: sqlx::Error) -> Fault {
    match e
        .as_database_error()
        .is_some_and(|d| d.is_unique_violation())
    {
        true => Fault::Refused(invalid(
            "a new external_id_blind_index collides with a stored one; the column is UNIQUE, \
             nothing written"
                .into(),
        )),
        false => Fault::Store(e),
    }
}

impl IamDb {
    pub(in crate::service) async fn rotate_markers(
        &self,
        r: RotateKeyIdentityRequest,
        deadline: Deadline,
        call: Call,
    ) -> Result<Response<RotateKeyIdentityResponse>, Status> {
        let outcome = match checked(r) {
            Ok(c) => self.rotation(&c, deadline).await,
            Err(refusal) => Err(refusal),
        };
        match outcome {
            Ok(rows_rewritten) => {
                call.finish(Outcome {
                    status: "OK",
                    rows: rows_rewritten,
                    ..Default::default()
                });
                Ok(Response::new(RotateKeyIdentityResponse { rows_rewritten }))
            }
            Err(refusal) => {
                call.fail(label(&refusal));
                Err(refusal)
            }
        }
    }

    /// ADR-1616's loop: an attempt that meets 1213 or 1020 runs again, up to
    /// `DEADLOCK_RETRIES` times; any other fault answers at once.
    async fn rotation(&self, c: &Checked, deadline: Deadline) -> Result<u32, Status> {
        let mut conn = self.acquire(deadline).await?;
        let mut retries = 0;
        loop {
            match attempt(&mut conn, c).await {
                Ok(rows_rewritten) => return Ok(rows_rewritten),
                Err(Fault::Store(e))
                    if classify(&e) == Some(Contention::Deadlock) && retries < DEADLOCK_RETRIES =>
                {
                    retries += 1;
                }
                Err(fault) => return Err(answer(fault)),
            }
        }
    }
}

/// One attempt, in its own transaction. A fault drops the transaction, which
/// rolls back everything it wrote.
async fn attempt(conn: &mut crate::service::conn::Conn, c: &Checked) -> Result<u32, Fault> {
    let mut tx = conn.begin(Isolation::RepeatableRead).await?;

    // STEP 1: D9. The empty string is not a key.
    if !c.key.is_empty() {
        if let Some(answer) = replayed(&mut tx, c).await? {
            return Ok(answer);
        }
    }

    // STEP 2: every row, soft-deleted included, and every gap, locked.
    let stored = sqlx::query(
        "SELECT id, external_id_ciphertext, display_name_ciphertext, external_id_blind_index
           FROM iam_user FOR UPDATE",
    )
    .fetch_all(&mut *tx)
    .await?
    .iter()
    .map(|row| {
        Ok((
            row.try_get::<String, _>("id")?,
            Stored {
                ciphertext: row.try_get("external_id_ciphertext")?,
                display: row.try_get("display_name_ciphertext")?,
                blind: row.try_get("external_id_blind_index")?,
            },
        ))
    })
    .collect::<Result<Vec<_>, sqlx::Error>>()?;

    // STEP 3, then STEP 4: the codes in the contract's order.
    marker_swapped(&mut tx, c).await?;
    covered(&stored, &c.rows)?;
    unclaimed(&stored, &c.rows)?;

    // STEP 5.
    for row in &c.rows {
        sqlx::query(
            "UPDATE iam_user
                SET external_id_ciphertext = ?, display_name_ciphertext = ?,
                    external_id_blind_index = ?,
                    version = version + 1, updated_at = CURRENT_TIMESTAMP
              WHERE id = ?",
        )
        .bind(&row.external_id_ciphertext)
        .bind(&row.display_name_ciphertext)
        .bind(&row.external_id_blind_index)
        .bind(&row.user_id)
        .execute(&mut *tx)
        .await
        .map_err(rewrite_failed)?;
    }
    if c.expected.is_some() {
        // The singleton is locked and compared in STEP 3. The marker's
        // `idempotency_key` is cleared: it is `SetKeyIdentity`'s D9 payload,
        // and the old key must not replay against the new marker.
        sqlx::query(
            "UPDATE iam_key_identity
                SET derivation_version = ?, key_fingerprint = ?, idempotency_key = '',
                    recorded_at = CURRENT_TIMESTAMP
              WHERE singleton = 1",
        )
        .bind(c.new.derivation_version)
        .bind(&c.new.key_fingerprint)
        .execute(&mut *tx)
        .await?;
    }
    let rows_rewritten = c.rows.len() as u32;
    if !c.key.is_empty() {
        sqlx::query(
            "INSERT INTO iam_key_rotation (idempotency_key, request_sha256, rows_rewritten)
             VALUES (?, UNHEX(SHA2(?, 256)), ?)",
        )
        .bind(&c.key)
        .bind(&c.payload)
        .bind(rows_rewritten)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(rows_rewritten)
}

/// The D9 answer for a key already in the ledger: the original count for the
/// same payload, INVALID_ARGUMENT for another. `None`: not a replay.
async fn replayed(tx: &mut sqlx::MySqlTransaction<'_>, c: &Checked) -> Result<Option<u32>, Fault> {
    let Some(row) = sqlx::query(
        "SELECT request_sha256 = UNHEX(SHA2(?, 256)) AS same, rows_rewritten
           FROM iam_key_rotation
          WHERE idempotency_key = ? FOR UPDATE",
    )
    .bind(&c.payload)
    .bind(&c.key)
    .fetch_optional(&mut **tx)
    .await?
    else {
        return Ok(None);
    };
    match row.try_get::<bool, _>("same")? {
        true => Ok(Some(row.try_get("rows_rewritten")?)),
        false => Err(Fault::Refused(invalid(
            "this idempotency key was used with a different rotation; a repeated key carrying a \
             different payload is refused rather than replayed"
                .into(),
        ))),
    }
}

/// The marker compare-and-swap: FAILED_PRECONDITION when the stored marker is
/// not the one the caller named.
async fn marker_swapped(tx: &mut sqlx::MySqlTransaction<'_>, c: &Checked) -> Result<(), Fault> {
    let refused = |why: &str| {
        Status::failed_precondition(format!(
            "{why}; the marker is not the one the caller expected, nothing written"
        ))
    };
    let Some(expected) = &c.expected else {
        // INSERTED, NEVER UPSERTED: a stored marker fails this on the
        // singleton key.
        let attempt = sqlx::query(
            "INSERT INTO iam_key_identity
                 (singleton, derivation_version, key_fingerprint, idempotency_key)
             VALUES (1, ?, ?, '')",
        )
        .bind(c.new.derivation_version)
        .bind(&c.new.key_fingerprint)
        .execute(&mut **tx)
        .await;
        return match attempt {
            Ok(_) => Ok(()),
            Err(e)
                if e.as_database_error()
                    .is_some_and(|d| d.is_unique_violation()) =>
            {
                Err(refused("a marker is stored and the caller sent expect_absent").into())
            }
            Err(e) => Err(e.into()),
        };
    };
    // The singleton, found as the singleton (`marker`'s rule), locked FOR
    // UPDATE because this transaction rewrites it.
    let stored = sqlx::query(
        "SELECT derivation_version, key_fingerprint
           FROM iam_key_identity
          WHERE singleton = 1 FOR UPDATE",
    )
    .fetch_optional(&mut **tx)
    .await?;
    let Some(m) = stored else {
        return Err(refused("no marker is stored and the caller sent expect_stored").into());
    };
    let version: u32 = m.try_get("derivation_version")?;
    let fingerprint: Vec<u8> = m.try_get("key_fingerprint")?;
    match version == expected.derivation_version && fingerprint == expected.key_fingerprint {
        true => Ok(()),
        false => Err(refused("the stored marker differs from expect_stored").into()),
    }
}

#[cfg(test)]
mod tests;
