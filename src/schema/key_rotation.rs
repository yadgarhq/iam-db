//! Migration 23: the D9 ledger of `RotateKeyIdentity` (ADR-0989, yaadgaar 168).

use yadgar_store::migrate::Migration;

pub(super) fn key_rotation() -> Migration {
    Migration {
        version: 23,
        name: "create_key_rotation".into(),
        // D9 FOR `RotateKeyIdentity`: a replay under the same key answers the
        // original `rows_rewritten`, and the same key under a different payload
        // is refused. The payload is the WHOLE request (every row), so the
        // ledger keeps its SHA-256, computed by the engine (`SHA2`), not the
        // bytes: this process links no hash crate (D72, `Cargo.toml`).
        //
        // A TABLE OF ITS OWN, NOT A COLUMN ON `iam_key_identity`. That row's
        // `idempotency_key` is `SetKeyIdentity`'s D9 payload, and a rotation key
        // written there would replay as RECORDED on the wrong arm. One row per
        // keyed rotation that COMMITTED; a refusal and an unkeyed call write
        // none.
        sql: "CREATE TABLE iam_key_rotation (
                  idempotency_key  VARCHAR(255)  NOT NULL PRIMARY KEY,
                  request_sha256   BINARY(32)    NOT NULL,
                  rows_rewritten   INT UNSIGNED  NOT NULL,
                  rotated_at       TIMESTAMP     NOT NULL DEFAULT CURRENT_TIMESTAMP
              ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
            .into(),
    }
}
