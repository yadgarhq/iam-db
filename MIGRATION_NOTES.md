# Migration notes

Commands for a human to run, and orderings a human must decide. Nothing here is
applied automatically.

## Migration 24: ids and claim keys move to `utf8mb4_nopad_bin` (yaadgaar #1491)

**The argocd gate holds this release.** E4 (ADR-1099) admits no `ALTER TABLE
... MODIFY` and no multi-statement migration. Max pins it by hand, with a
NEEDS-HUMAN ack. Nothing in this pull request touches argocd.

**What it does.** Migration 24 (`exact_ids_and_claim_keys`,
`src/schema/exact_ids.rs`) moves every id, id reference, actor and key column
to `CHARACTER SET utf8mb4 COLLATE utf8mb4_nopad_bin` (ADR-1808). It drops the
nine foreign keys, modifies the columns, then adds each key again. MariaDB
refuses a collation change on a foreign-key column: error 1833 on the parent
side, 1832 on the child side. So the drops are necessary. `foreign_key_checks` stays on.

**Release gate. Run this on the live store before the hand pin. Every row
must show 0.** Each row counts children that match their parent only by case
or by a trailing space. One such row makes that key's re-add fail with error
1452, and boot refuses.

```sql
SELECT 'fk_iam_password_user', COUNT(*) FROM iam_password c
  LEFT JOIN iam_user p ON BINARY p.id = BINARY c.user_id WHERE p.id IS NULL
UNION ALL
SELECT 'fk_iam_team_member_team', COUNT(*) FROM iam_team_member c
  LEFT JOIN iam_team p ON BINARY p.id = BINARY c.team_id WHERE p.id IS NULL
UNION ALL
SELECT 'fk_iam_team_member_user', COUNT(*) FROM iam_team_member c
  LEFT JOIN iam_user p ON BINARY p.id = BINARY c.user_id WHERE p.id IS NULL
UNION ALL
SELECT 'fk_iam_credential_user', COUNT(*) FROM iam_credential c
  LEFT JOIN iam_user p ON BINARY p.id = BINARY c.user_id WHERE p.id IS NULL
UNION ALL
SELECT 'fk_iam_enrolment_user', COUNT(*) FROM iam_enrolment c
  LEFT JOIN iam_user p ON BINARY p.id = BINARY c.user_id WHERE p.id IS NULL
UNION ALL
SELECT 'fk_iam_enrolment_redemption_enrolment', COUNT(*) FROM iam_enrolment_redemption c
  LEFT JOIN iam_enrolment p ON BINARY p.id = BINARY c.enrolment_id WHERE p.id IS NULL
UNION ALL
SELECT 'fk_iam_rate_limit_override_user', COUNT(*) FROM iam_rate_limit_override c
  LEFT JOIN iam_user p ON BINARY p.id = BINARY c.user_id WHERE p.id IS NULL
UNION ALL
SELECT 'fk_iam_team_setting_override_team', COUNT(*) FROM iam_team_setting_override c
  LEFT JOIN iam_team p ON BINARY p.id = BINARY c.team_id WHERE p.id IS NULL
UNION ALL
SELECT 'fk_iam_team_member_pending_team', COUNT(*) FROM iam_team_member_pending c
  LEFT JOIN iam_team p ON BINARY p.id = BINARY c.team_id WHERE p.id IS NULL;
```

No writer stores such a row: every writer binds the id it read or minted. A
non-zero count means a hand-written row. Set each one's reference to its
parent's exact id, or delete it, then run the query again.

**No CHECK gate is needed.** MariaDB re-validates every CHECK when it copies a
table. No CHECK in this schema reads a moved column: they test integers, or
`iam_auth_outbox` columns, which do not move. So no `NOT LIKE BINARY` gate
applies.

**Also check these. They do not stop the boot.** Each counts rows that the new
collation stops matching, or ids that are not the shape the service mints.
Expected: 0.

```sql
-- redemptions whose user_id (no foreign key) names its person only by case or space
SELECT COUNT(*) FROM iam_enrolment_redemption c
  LEFT JOIN iam_user p ON BINARY p.id = BINARY c.user_id WHERE p.id IS NULL;
-- pending members: user_id has no foreign key by design, so no gate
-- user and team ids that are not the lower-case prefix the service mints
SELECT COUNT(*) FROM iam_user WHERE id NOT LIKE BINARY 'yadgar:user:%';
SELECT COUNT(*) FROM iam_team WHERE id NOT LIKE BINARY 'yadgar:team:%';
-- team names SyncTeams would refuse (upper case or other characters)
SELECT COUNT(*) FROM iam_team WHERE name NOT REGEXP BINARY '^[a-z][a-z0-9-]{0,62}$';
```

**After a refused boot.** The ledger stays at 23. Some columns may already be
moved, and some foreign keys are dropped. Boot refuses, so no row is written
without them. Correct the rows the gate query finds, then restart the pods.
Migration 24 runs again (every statement is safe to re-run) and logs "schema at
migration 24".

**Cost.** Each `ALTER` that modifies a column copies its table under a metadata
lock; the nine `DROP FOREIGN KEY` statements are metadata only. Measured on the
CI image (`mariadb@sha256:2439dcd7…`, 11.8), in a container with 2 CPUs and
2 GiB, with 100,000 rows in each table. Each time is wall clock through the
client, which adds about 0.12 s per statement:

| Statement                                   | Seconds |
| ------------------------------------------- | ------: |
| 9 × `DROP FOREIGN KEY` (8 statements), each |    0.13 |
| `iam_user`                                  |    0.44 |
| `iam_team`                                  |    0.43 |
| `iam_enrolment` + key re-add                |    0.65 |
| `iam_password` + key re-add                 |    0.33 |
| `iam_team_member` + 2 key re-adds           |    0.53 |
| `iam_credential` + key re-add               |    0.67 |
| `iam_enrolment_redemption` + key re-add     |    0.52 |
| `iam_rate_limit_override` + key re-add      |    0.32 |
| `iam_team_setting_override` + key re-add    |    0.46 |
| `iam_team_member_pending` + key re-add      |    0.33 |
| `iam_org_setting`                           |    0.28 |
| `iam_inherited_setting_write`               |    0.51 |
| `iam_key_identity` (one row)                |    0.11 |
| `iam_key_rotation`                          |    0.32 |
| **Total, 24 statements**                    |    7.37 |

Without the client overhead the engine work is about 4.5 s. Writes to each
table wait while it is copied.

**No undo.** `yadgar-store` refuses to boot an older image against a store at
24, and there is no down migration. To go back, restore the database from a
backup taken before the pin.

**The Rust side moved with it.** `key_identity::same_row` folded ids the way
the old collation did (lower case, trailing spaces dropped) for
`AdoptKeyIdentity`'s duplicate check and `RotateKeyIdentity`'s duplicate,
coverage and blind-index checks. It is deleted: both arms now compare ids
byte for byte, as the column does. A request that names a stored id in another
case or with a trailing space is now FAILED_PRECONDITION (adopt) or ABORTED
(rotate), not INVALID_ARGUMENT, and not a match.
