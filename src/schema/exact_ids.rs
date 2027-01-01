//! Migration 24, in its own file like every migration since 19. It is appended
//! to the same list, and the append-never-edit rule of `schema.rs` binds it the
//! same way.

use yadgar_store::migrate::Migration;

/// **IDS AND CLAIM KEYS COMPARE BYTE FOR BYTE** (ADR-1808, yaadgaar #1491; the
/// same class as task-db's migration 12 and project-db's migration 10).
///
/// Before it, every table here took `DEFAULT CHARSET=utf8mb4` with no COLLATE,
/// so its id and key columns took the server default, `utf8mb4_uca1400_ai_ci`.
/// It is PAD SPACE and folds case and accents, so `'k'` and `'k '` were one
/// claim key, and an id in another case, or with a trailing space, matched the
/// stored row. `utf8mb4_nopad_bin` compares the bytes.
///
/// **WHAT MOVES:** every column compared as an id, an id reference, an actor or
/// a key. Ids and references: `iam_user.id`, `project_id`, `owner_user_id`,
/// `team_id`; `iam_team.id`; `user_id`, `team_id` and `enrolment_id` wherever
/// they appear; `iam_credential.id`, `iam_enrolment.id`. Actors: `created_by`,
/// `updated_by`, `added_by`. Claim keys: every `idempotency_key`. Keys by name:
/// `iam_team.name` (the team id is `yadgar:team:` and the name, and `SyncTeams`
/// admits only `^[a-z][a-z0-9-]{0,62}$`), `iam_rate_limit_override.module` (a
/// bucket key in the primary key), and the setting `name` in
/// `iam_org_setting`, `iam_team_setting_override` and
/// `iam_inherited_setting_write` (a closed set the code owns). Each keeps its
/// type, nullability and default.
///
/// **WHAT STAYS:** `iam_credential.label` is human text no query compares.
/// `iam_password.argon2id_hash` is a PHC string read back to `iam` and never
/// compared in SQL. The hashes and ciphertexts are already BINARY or
/// VARBINARY. `iam_auth_outbox` has been nopad since migration 22.
///
/// **NO DUPLICATE CAN APPEAR.** Every value the old collation held apart, the
/// new one holds apart too. Values it called equal were already one row in
/// every PRIMARY KEY and UNIQUE, so each stays unique.
///
/// **NO CHECK READS A MOVED COLUMN.** MariaDB copies each table and
/// re-validates every CHECK. The CHECKs here test integers (`singleton`,
/// `value`, `id` of the sync lock) or outbox columns, which do not move.
///
/// **THE NINE FOREIGN KEYS ARE DROPPED AND RE-ADDED, AND THAT IS THE RELEASE
/// GATE.** MariaDB refuses to change the collation of a column a foreign key
/// uses: error 1833 on the parent side, 1832 on the child side (measured on
/// 11.8.9). So every key goes first. Each parent
/// moves, then each child moves and takes its key back in the same ALTER. The
/// re-add validates every child byte for byte. A child whose reference matches
/// its parent only by case or by a trailing space satisfied the key under the
/// old collation and is an orphan now: the re-add fails with error 1452 and
/// boot refuses. No writer stores one: every writer binds the id it read or
/// minted. `MIGRATION_NOTES.md` carries the queries that must answer 0 first.
/// `foreign_key_checks` is never switched off: it is session state, and the
/// pool would hand the session on.
///
/// **SAFE TO RE-RUN, SO NO GUARD.** DDL is not transactional, so a boot can
/// stop between statements before the ledger records 24. `IF [NOT] EXISTS`
/// guards each key, and a MODIFY to the definition a column already has
/// succeeds again, so the next boot re-applies this cleanly. A failed run
/// leaves some keys dropped until a run succeeds; boot refuses meanwhile, so
/// no row is written without them.
///
/// **THE ARGOCD GATE HOLDS THIS RELEASE.** E4 (ADR-1099) admits no `ALTER
/// TABLE ... MODIFY` and no multi-statement migration, so the pin that carries
/// this needs a hand pin with a NEEDS-HUMAN ack.
pub(super) fn migration() -> Migration {
    Migration {
        version: 24,
        name: "exact_ids_and_claim_keys".into(),
        sql: SQL.into(),
    }
}

/// Migration 24's SQL. A constant rather than a literal in the function only
/// because the statements outgrow the function-size ceiling; the checksum is of
/// these bytes, so they are as frozen as any literal.
const SQL: &str = "ALTER TABLE iam_password DROP FOREIGN KEY IF EXISTS fk_iam_password_user;
              ALTER TABLE iam_team_member
                  DROP FOREIGN KEY IF EXISTS fk_iam_team_member_team,
                  DROP FOREIGN KEY IF EXISTS fk_iam_team_member_user;
              ALTER TABLE iam_credential DROP FOREIGN KEY IF EXISTS fk_iam_credential_user;
              ALTER TABLE iam_enrolment DROP FOREIGN KEY IF EXISTS fk_iam_enrolment_user;
              ALTER TABLE iam_enrolment_redemption
                  DROP FOREIGN KEY IF EXISTS fk_iam_enrolment_redemption_enrolment;
              ALTER TABLE iam_rate_limit_override
                  DROP FOREIGN KEY IF EXISTS fk_iam_rate_limit_override_user;
              ALTER TABLE iam_team_setting_override
                  DROP FOREIGN KEY IF EXISTS fk_iam_team_setting_override_team;
              ALTER TABLE iam_team_member_pending
                  DROP FOREIGN KEY IF EXISTS fk_iam_team_member_pending_team;
              ALTER TABLE iam_user
                  MODIFY id              VARCHAR(96)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL,
                  MODIFY project_id      VARCHAR(255) CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL DEFAULT '',
                  MODIFY owner_user_id   VARCHAR(64)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL DEFAULT '',
                  MODIFY team_id         VARCHAR(64)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL DEFAULT '',
                  MODIFY created_by      VARCHAR(64)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL,
                  MODIFY updated_by      VARCHAR(64)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL;
              ALTER TABLE iam_team
                  MODIFY id              VARCHAR(96)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL,
                  MODIFY name            VARCHAR(255) CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL,
                  MODIFY created_by      VARCHAR(64)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL,
                  MODIFY updated_by      VARCHAR(64)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL;
              ALTER TABLE iam_enrolment
                  MODIFY id              VARCHAR(96)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL,
                  MODIFY user_id         VARCHAR(96)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL,
                  ADD CONSTRAINT fk_iam_enrolment_user
                      FOREIGN KEY IF NOT EXISTS (user_id)
                      REFERENCES iam_user (id) ON DELETE CASCADE;
              ALTER TABLE iam_password
                  MODIFY user_id         VARCHAR(96)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL,
                  ADD CONSTRAINT fk_iam_password_user
                      FOREIGN KEY IF NOT EXISTS (user_id)
                      REFERENCES iam_user (id) ON DELETE CASCADE;
              ALTER TABLE iam_team_member
                  MODIFY team_id         VARCHAR(96)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL,
                  MODIFY user_id         VARCHAR(96)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL,
                  MODIFY added_by        VARCHAR(64)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL,
                  ADD CONSTRAINT fk_iam_team_member_team
                      FOREIGN KEY IF NOT EXISTS (team_id)
                      REFERENCES iam_team (id) ON DELETE CASCADE,
                  ADD CONSTRAINT fk_iam_team_member_user
                      FOREIGN KEY IF NOT EXISTS (user_id)
                      REFERENCES iam_user (id) ON DELETE CASCADE;
              ALTER TABLE iam_credential
                  MODIFY id              VARCHAR(96)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL,
                  MODIFY user_id         VARCHAR(96)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL,
                  ADD CONSTRAINT fk_iam_credential_user
                      FOREIGN KEY IF NOT EXISTS (user_id)
                      REFERENCES iam_user (id) ON DELETE CASCADE;
              ALTER TABLE iam_enrolment_redemption
                  MODIFY idempotency_key VARCHAR(255) CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL,
                  MODIFY enrolment_id    VARCHAR(96)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL,
                  MODIFY user_id         VARCHAR(96)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL,
                  ADD CONSTRAINT fk_iam_enrolment_redemption_enrolment
                      FOREIGN KEY IF NOT EXISTS (enrolment_id)
                      REFERENCES iam_enrolment (id) ON DELETE CASCADE;
              ALTER TABLE iam_rate_limit_override
                  MODIFY user_id         VARCHAR(96)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL,
                  MODIFY module          VARCHAR(255) CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL,
                  ADD CONSTRAINT fk_iam_rate_limit_override_user
                      FOREIGN KEY IF NOT EXISTS (user_id)
                      REFERENCES iam_user (id) ON DELETE CASCADE;
              ALTER TABLE iam_team_setting_override
                  MODIFY name            VARCHAR(64)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL,
                  MODIFY team_id         VARCHAR(96)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL,
                  ADD CONSTRAINT fk_iam_team_setting_override_team
                      FOREIGN KEY IF NOT EXISTS (team_id)
                      REFERENCES iam_team (id) ON DELETE CASCADE;
              ALTER TABLE iam_team_member_pending
                  MODIFY team_id         VARCHAR(96)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL,
                  MODIFY user_id         VARCHAR(96)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL,
                  ADD CONSTRAINT fk_iam_team_member_pending_team
                      FOREIGN KEY IF NOT EXISTS (team_id)
                      REFERENCES iam_team (id) ON DELETE CASCADE;
              ALTER TABLE iam_org_setting
                  MODIFY name            VARCHAR(64)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL;
              ALTER TABLE iam_inherited_setting_write
                  MODIFY idempotency_key VARCHAR(255) CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL,
                  MODIFY team_id         VARCHAR(96)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NULL DEFAULT NULL,
                  MODIFY name            VARCHAR(64)  CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL;
              ALTER TABLE iam_key_identity
                  MODIFY idempotency_key VARCHAR(255) CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL DEFAULT '';
              ALTER TABLE iam_key_rotation
                  MODIFY idempotency_key VARCHAR(255) CHARACTER SET utf8mb4
                                         COLLATE utf8mb4_nopad_bin NOT NULL";
