//! Migration 22: the authentication outbox (audit stage AU7; D94, ADR-1697).
//!
//! iam writes one row per login or enrolment outcome here. A success row is
//! in the credential's own transaction; a failure row is a transaction of its
//! own. iam's relay claims rows through `ClaimAuthEvents`, sends each to
//! `audit` as a NATS request, and deletes it through `AckAuthEvents` only after
//! `audit` replies. iam-db never connects to the broker (ADR-1698).

use yadgar_store::migrate::Migration;

pub(super) fn auth_outbox() -> Migration {
    Migration {
        version: 22,
        name: "create_auth_outbox".into(),
        // `seq` IS THE CLAIM ORDER. A uuidv7 `id` is not in insert order under
        // concurrent inserts, so the claim orders by the auto-increment key.
        //
        // NO PAD on every string column (yaadgaar #1107). On MariaDB 11.8
        // `utf8mb4_bin` is PAD SPACE, so "x" and "x " compare equal: an ack by
        // `claim_id` or `id` must match the exact bytes the claim handed out.
        //
        // NO INDEX ON `claimed_until`, as the plan states. The claim's UPDATE
        // scans the primary key; it runs at READ COMMITTED, so a scanned row
        // that does not match is unlocked and no gap is held.
        //
        // The CHECKs are `audit-db`'s field rules, so a row `audit-db` would
        // refuse cannot reach the head of the outbox and hold its claim-mates.
        sql: "CREATE TABLE iam_auth_outbox (
                  seq                    BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
                  id                     VARCHAR(64) COLLATE utf8mb4_nopad_bin NOT NULL,
                  occurred_at            DATETIME(6) NOT NULL,
                  kind                   TINYINT UNSIGNED NOT NULL,
                  outcome                TINYINT UNSIGNED NOT NULL,
                  self_asserted_user_id  VARCHAR(160) COLLATE utf8mb4_nopad_bin NULL,
                  source_addr            VARCHAR(45) COLLATE utf8mb4_nopad_bin NULL,
                  claim_id               VARCHAR(64) COLLATE utf8mb4_nopad_bin NULL,
                  claimed_until          DATETIME(6) NULL,
                  UNIQUE KEY uq_iam_auth_outbox_id (id),
                  CONSTRAINT ck_iam_auth_outbox_kind CHECK (kind IN (1, 2)),
                  CONSTRAINT ck_iam_auth_outbox_outcome CHECK (outcome IN (1, 2)),
                  CONSTRAINT ck_iam_auth_outbox_user CHECK (
                      (outcome = 1 AND self_asserted_user_id IS NOT NULL)
                      OR (outcome = 2 AND self_asserted_user_id IS NULL)),
                  CONSTRAINT ck_iam_auth_outbox_addr CHECK (
                      source_addr IS NULL OR source_addr <> '')
              ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
            .into(),
    }
}
