//! `RotateKeyIdentity` (ADR-0989, yaadgaar #168 step 2, #675), against the real
//! MariaDB named by `YADGAR_TEST_DSN` (D69: panics rather than skips).
//!
//! One test per rule the contract states on `RotateKeyIdentityRequest`. Every
//! refusal test also asserts that NOTHING WAS WRITTEN: the marker and every
//! `iam_user` row read back exactly as they were before the call.
//!
//! The lock tests (both insert paths blocked for the whole rotation) are in
//! `tests/rotate_key_identity_locks.rs`.

mod db;
mod rotate;

use db::*;
use rotate::*;
use tonic::{Code, Request};
use yadgar_iam_db::pb::yadgar::iamdb::v1::*;
use yadgar_iam_db::service::IAM_CALLER;

// ---------------------------------------------------------------- success

#[tokio::test]
async fn expect_stored_rewrites_every_row_soft_deleted_included_and_replaces_the_marker() {
    let svc = fresh("iam_db_rot_ok").await;
    record(&svc, &K1).await;
    let ids = [
        person(&svc, 1).await,
        person(&svc, 2).await,
        person(&svc, 3).await,
    ];
    soft_delete(&svc, &ids[2]).await;
    let before = snapshot(&svc).await;

    let req = request(stored(&K1), &K2, rows_for(&svc).await, "rot-1");
    let got = rotate(&svc, req).await.expect("a covered rotation commits");

    assert_eq!(got, 3, "rows_rewritten is the number of rows sent");
    assert_eq!(
        stored_marker(&svc).await,
        Some(K2.pair()),
        "the marker names the new keys"
    );
    let after = snapshot(&svc).await;
    for (old, new) in before.rows.iter().zip(after.rows.iter()) {
        assert_eq!(old.id, new.id);
        assert_eq!(new.ciphertext, new_ciphertext(&old.id), "{}", old.id);
        assert_eq!(new.display, new_display(&old.id), "{}", old.id);
        assert_eq!(new.blind, new_blind(&old.blind), "{}", old.id);
        // Nothing else about the row changes.
        assert_eq!(new.untouched, old.untouched, "{}", old.id);
    }
}

#[tokio::test]
async fn each_rewritten_row_advances_its_version_and_its_updated_at() {
    let svc = fresh("iam_db_rot_version").await;
    record(&svc, &K1).await;
    let id = person(&svc, 1).await;
    // TIMESTAMP has one-second resolution, so move the clock back by hand.
    backdate(&svc, &id).await;
    let before = snapshot(&svc).await;

    rotate(&svc, request(stored(&K1), &K2, rows_for(&svc).await, ""))
        .await
        .expect("commits");

    let after = snapshot(&svc).await;
    assert_eq!(after.rows[0].version, before.rows[0].version + 1);
    assert!(
        after.rows[0].updated_epoch > before.rows[0].updated_epoch,
        "updated_at advanced: {} -> {}",
        before.rows[0].updated_epoch,
        after.rows[0].updated_epoch
    );
}

#[tokio::test]
async fn expect_absent_rotates_a_populated_store_with_no_marker_and_records_the_new_one() {
    // ADR-0989: a store with no marker (the ledger 1155 case) is rotated like
    // any other, and the rotation records the new marker.
    let svc = fresh("iam_db_rot_absent").await;
    person(&svc, 1).await;
    person(&svc, 2).await;

    let got = rotate(&svc, request(absent(), &K2, rows_for(&svc).await, "rot-a"))
        .await
        .expect("commits");

    assert_eq!(got, 2);
    assert_eq!(stored_marker(&svc).await, Some(K2.pair()));
}

#[tokio::test]
async fn a_new_marker_that_differs_only_in_derivation_version_is_accepted() {
    // ADR-0765's derivation migration: rewrite the stored marker on purpose.
    let svc = fresh("iam_db_rot_dv").await;
    record(&svc, &K1).await;
    person(&svc, 1).await;
    let next = Key {
        version: K1.version + 1,
        fingerprint: K1.fingerprint.clone(),
    };

    rotate(&svc, request(stored(&K1), &next, rows_for(&svc).await, ""))
        .await
        .expect("commits");

    assert_eq!(stored_marker(&svc).await, Some(next.pair()));
}

// ---------------------------------------------------------------- #675

#[tokio::test]
async fn an_empty_store_holding_marker_k1_rotates_to_k2_with_empty_rows() {
    // yaadgaar #675 (ruled 2026-11-07): under expect_stored the marker
    // compare-and-swap is the whole check.
    let svc = fresh("iam_db_rot_675_ok").await;
    record(&svc, &K1).await;

    let got = rotate(&svc, request(stored(&K1), &K2, Vec::new(), "rot-675"))
        .await
        .expect("an empty store that holds a marker can rotate");

    assert_eq!(got, 0, "rows_rewritten 0");
    assert_eq!(stored_marker(&svc).await, Some(K2.pair()));
}

#[tokio::test]
async fn empty_rows_under_expect_absent_is_invalid_argument_and_records_nothing() {
    // yaadgaar #675: zero rows is no proof, so a FIRST marker is never
    // recorded on it. SetKeyIdentity is the arm for an empty store.
    let svc = fresh("iam_db_rot_675_absent").await;

    let got = rotate(&svc, request(absent(), &K2, Vec::new(), "rot-675a")).await;

    assert_eq!(got.expect_err("refused").code(), Code::InvalidArgument);
    assert_eq!(stored_marker(&svc).await, None, "no marker recorded");
}

#[tokio::test]
async fn empty_rows_under_a_wrong_expect_stored_is_failed_precondition_and_keeps_the_marker() {
    // yaadgaar #675: with no rows the marker compare-and-swap is the WHOLE
    // check, so it must still refuse a marker that is not the stored one.
    // Every other mismatch test sends rows. MUTATION THAT REDDENS only this
    // test: the marker compare answering true whenever `rows` is empty.
    let svc = fresh("iam_db_rot_675_wrong").await;
    record(&svc, &K1).await;
    let other = Key {
        version: K1.version,
        fingerprint: vec![0x33; 32],
    };

    refuse_all(
        &svc,
        vec![
            (
                "other fingerprint, empty rows",
                request(stored(&other), &K2, Vec::new(), "rot-675w"),
            ),
            (
                "other fingerprint, empty rows, no key",
                request(stored(&other), &K2, Vec::new(), ""),
            ),
        ],
        Code::FailedPrecondition,
    )
    .await;
    assert_eq!(stored_marker(&svc).await, Some(K1.pair()), "k1 kept");
}

#[tokio::test]
async fn empty_rows_under_expect_stored_against_a_populated_store_is_aborted() {
    let svc = fresh("iam_db_rot_675_rows").await;
    record(&svc, &K1).await;
    person(&svc, 1).await;
    let before = snapshot(&svc).await;

    let got = rotate(&svc, request(stored(&K1), &K2, Vec::new(), "")).await;

    assert_eq!(got.expect_err("refused").code(), Code::Aborted);
    assert_eq!(snapshot(&svc).await, before, "nothing written");
}

// ---------------------------------------------------------------- INVALID_ARGUMENT

#[tokio::test]
async fn a_default_request_is_invalid_argument_and_opens_no_connection() {
    // Request faults are decided before the store is touched.
    let store = CountingStore::start().await;
    let svc = store.service();

    let got = svc
        .rotate_key_identity_as(Some(IAM_CALLER), Request::new(Default::default()))
        .await;

    assert_eq!(got.expect_err("refused").code(), Code::InvalidArgument);
    assert_eq!(store.connections(), 0);
}

#[tokio::test]
async fn a_fault_in_either_marker_is_invalid_argument_and_writes_nothing() {
    let svc = fresh("iam_db_rot_inv_marker").await;
    record(&svc, &K1).await;
    person(&svc, 1).await;
    let rows = rows_for(&svc).await;
    let empty_fp = Key {
        version: 1,
        fingerprint: Vec::new(),
    };
    let zero_dv = Key {
        version: 0,
        fingerprint: vec![9; 32],
    };
    let wide_fp = Key {
        version: 1,
        fingerprint: vec![9; 256],
    };
    let cases: Vec<(&str, RotateKeyIdentityRequest)> = vec![
        ("expect_marker unset", {
            let mut r = request(stored(&K1), &K2, rows.clone(), "");
            r.expect_marker = None;
            r
        }),
        ("new_marker unset", {
            let mut r = request(stored(&K1), &K2, rows.clone(), "");
            r.new_marker = None;
            r
        }),
        (
            "new_marker empty fingerprint",
            request(stored(&K1), &empty_fp, rows.clone(), ""),
        ),
        (
            "new_marker zero version",
            request(stored(&K1), &zero_dv, rows.clone(), ""),
        ),
        (
            "new_marker too wide",
            request(stored(&K1), &wide_fp, rows.clone(), ""),
        ),
        (
            "expect_stored empty fingerprint",
            request(stored(&empty_fp), &K2, rows.clone(), ""),
        ),
        (
            "expect_stored zero version",
            request(stored(&zero_dv), &K2, rows.clone(), ""),
        ),
        (
            "new_marker equal to expect_stored",
            request(stored(&K1), &K1, rows.clone(), ""),
        ),
    ];
    refuse_all(&svc, cases, Code::InvalidArgument).await;
}

#[tokio::test]
async fn a_fault_in_a_row_is_invalid_argument_and_writes_nothing() {
    let svc = fresh("iam_db_rot_inv_row").await;
    record(&svc, &K1).await;
    person(&svc, 1).await;
    person(&svc, 2).await;
    let rows = rows_for(&svc).await;
    let with = |edit: &dyn Fn(&mut Vec<KeyRotationRow>)| {
        let mut r = rows.clone();
        edit(&mut r);
        request(stored(&K1), &K2, r, "")
    };
    let cases: Vec<(&str, RotateKeyIdentityRequest)> = vec![
        ("empty user_id", with(&|r| r[0].user_id.clear())),
        (
            "duplicate user_id",
            with(&|r| r[1].user_id = r[0].user_id.clone()),
        ),
        (
            "empty expect_external_id_ciphertext",
            with(&|r| r[0].expect_external_id_ciphertext.clear()),
        ),
        (
            "empty expect_display_name_ciphertext",
            with(&|r| r[0].expect_display_name_ciphertext.clear()),
        ),
        (
            "empty expect_external_id_blind_index",
            with(&|r| r[0].expect_external_id_blind_index.clear()),
        ),
        (
            "empty external_id_ciphertext",
            with(&|r| r[0].external_id_ciphertext.clear()),
        ),
        (
            "empty display_name_ciphertext",
            with(&|r| r[0].display_name_ciphertext.clear()),
        ),
        (
            "empty external_id_blind_index",
            with(&|r| r[0].external_id_blind_index.clear()),
        ),
    ];
    refuse_all(&svc, cases, Code::InvalidArgument).await;
}

#[tokio::test]
async fn a_new_value_that_does_not_fit_its_column_is_invalid_argument_and_writes_nothing() {
    let svc = fresh("iam_db_rot_inv_fit").await;
    record(&svc, &K1).await;
    person(&svc, 1).await;
    let rows = rows_for(&svc).await;
    let with = |edit: &dyn Fn(&mut KeyRotationRow)| {
        let mut r = rows.clone();
        edit(&mut r[0]);
        request(stored(&K1), &K2, r, "")
    };
    let cases: Vec<(&str, RotateKeyIdentityRequest)> = vec![
        // VARBINARY(512): one byte over.
        (
            "external_id_ciphertext 513 bytes",
            with(&|r| r.external_id_ciphertext = vec![7; 513]),
        ),
        (
            "display_name_ciphertext 513 bytes",
            with(&|r| r.display_name_ciphertext = vec![7; 513]),
        ),
        // BINARY(32): a shorter value would be zero-padded, a longer one cut.
        (
            "external_id_blind_index 31 bytes",
            with(&|r| r.external_id_blind_index = vec![7; 31]),
        ),
        (
            "external_id_blind_index 33 bytes",
            with(&|r| r.external_id_blind_index = vec![7; 33]),
        ),
    ];
    refuse_all(&svc, cases, Code::InvalidArgument).await;
}

#[tokio::test]
async fn two_rows_with_the_same_new_blind_index_are_invalid_argument() {
    let svc = fresh("iam_db_rot_inv_blind").await;
    record(&svc, &K1).await;
    person(&svc, 1).await;
    person(&svc, 2).await;
    let mut rows = rows_for(&svc).await;
    rows[1].external_id_blind_index = rows[0].external_id_blind_index.clone();

    refuse_all(
        &svc,
        vec![("same new blind index", request(stored(&K1), &K2, rows, ""))],
        Code::InvalidArgument,
    )
    .await;
}

#[tokio::test]
async fn a_new_blind_index_equal_to_another_rows_stored_one_is_invalid_argument() {
    // THE CRAFTED CYCLIC SWAP (yaadgaar #1476 item 1): row A's new blind index
    // is row B's stored one, and the reverse. The new values are distinct from
    // each other and every row's bytes match, so only the stored values can
    // refuse it. Without that check the first UPDATE met the UNIQUE key and
    // answered UNAVAILABLE, outside the contract's refusal list. THE ASSERTION
    // THAT REDDENS: the code in `refuse_all`.
    let svc = fresh("iam_db_rot_inv_swap").await;
    record(&svc, &K1).await;
    person(&svc, 1).await;
    person(&svc, 2).await;
    let mut swap = rows_for(&svc).await;
    swap[0].external_id_blind_index = swap[1].expect_external_id_blind_index.clone();
    swap[1].external_id_blind_index = swap[0].expect_external_id_blind_index.clone();
    // One way only: A takes B's index, and B moves to a fresh one.
    let mut one_way = rows_for(&svc).await;
    one_way[0].external_id_blind_index = one_way[1].expect_external_id_blind_index.clone();

    // Refused BEFORE any UPDATE, on the stored values, and not by the UNIQUE
    // key's own refusal: the message names the rule.
    let err = rotate(&svc, request(stored(&K1), &K2, swap.clone(), ""))
        .await
        .expect_err("refused");
    assert!(
        err.message().contains("another row's stored blind index"),
        "{err:?}"
    );
    refuse_all(
        &svc,
        vec![
            ("cyclic swap", request(stored(&K1), &K2, swap, "")),
            ("one way", request(stored(&K1), &K2, one_way, "")),
        ],
        Code::InvalidArgument,
    )
    .await;
}

#[tokio::test]
async fn a_new_blind_index_equal_to_its_own_rows_stored_one_is_accepted() {
    // The rule is about ANOTHER row: a row that keeps its own index collides
    // with nothing.
    let svc = fresh("iam_db_rot_own_blind").await;
    record(&svc, &K1).await;
    person(&svc, 1).await;
    let mut rows = rows_for(&svc).await;
    rows[0].external_id_blind_index = rows[0].expect_external_id_blind_index.clone();
    assert_eq!(
        rotate(&svc, request(stored(&K1), &K2, rows, ""))
            .await
            .expect("commits"),
        1
    );
}

#[tokio::test]
async fn an_idempotency_key_wider_than_its_column_is_invalid_argument() {
    // `iam_key_rotation.idempotency_key` is VARCHAR(255), counted in
    // characters (yaadgaar #1476 item 3). A longer key failed at the ledger
    // INSERT, the LAST statement, and answered UNAVAILABLE on every retry. THE
    // ASSERTION THAT REDDENS without the bound: the code in `refuse_all`.
    let svc = fresh("iam_db_rot_inv_key").await;
    record(&svc, &K1).await;
    person(&svc, 1).await;
    let rows = rows_for(&svc).await;
    refuse_all(
        &svc,
        vec![
            (
                "256 characters",
                request(stored(&K1), &K2, rows.clone(), &"k".repeat(256)),
            ),
            (
                "256 two-byte characters",
                request(stored(&K1), &K2, rows.clone(), &"é".repeat(256)),
            ),
        ],
        Code::InvalidArgument,
    )
    .await;
    // 255 TWO-BYTE characters fit: the column counts characters, not bytes.
    let key = "é".repeat(255);
    let first = rotate(&svc, request(stored(&K1), &K2, rows.clone(), &key)).await;
    assert_eq!(first.expect("a key of 255 characters fits the column"), 1);
    let replay = rotate(&svc, request(stored(&K1), &K2, rows, &key)).await;
    assert_eq!(replay.expect("and replays"), 1);
}

// ---------------------------------------------------------------- FAILED_PRECONDITION

#[tokio::test]
async fn expect_stored_with_another_fingerprint_is_failed_precondition() {
    let svc = fresh("iam_db_rot_fp_fp").await;
    record(&svc, &K1).await;
    person(&svc, 1).await;
    let other = Key {
        version: K1.version,
        fingerprint: vec![0x33; 32],
    };
    let req = request(stored(&other), &K2, rows_for(&svc).await, "");
    refuse_all(
        &svc,
        vec![("other fingerprint", req)],
        Code::FailedPrecondition,
    )
    .await;
}

#[tokio::test]
async fn expect_stored_with_another_derivation_version_only_is_failed_precondition() {
    // The compare is on BOTH fields: a fingerprint-only compare passes this.
    let svc = fresh("iam_db_rot_fp_dv").await;
    record(&svc, &K1).await;
    person(&svc, 1).await;
    let other = Key {
        version: K1.version + 1,
        fingerprint: K1.fingerprint.clone(),
    };
    let req = request(stored(&other), &K2, rows_for(&svc).await, "");
    refuse_all(&svc, vec![("other version", req)], Code::FailedPrecondition).await;
}

#[tokio::test]
async fn expect_stored_against_a_store_with_no_marker_is_failed_precondition() {
    let svc = fresh("iam_db_rot_fp_none").await;
    person(&svc, 1).await;
    let req = request(stored(&K1), &K2, rows_for(&svc).await, "");
    refuse_all(&svc, vec![("no marker", req)], Code::FailedPrecondition).await;
    assert_eq!(stored_marker(&svc).await, None);
}

#[tokio::test]
async fn expect_absent_against_a_stored_marker_is_failed_precondition_and_never_overwrites() {
    // The marker is INSERTED under expect_absent, never upserted: an upsert
    // here would replace K1 with K2 and rewrite every row.
    let svc = fresh("iam_db_rot_fp_upsert").await;
    record(&svc, &K1).await;
    person(&svc, 1).await;
    let req = request(absent(), &K2, rows_for(&svc).await, "");
    refuse_all(
        &svc,
        vec![("marker present", req)],
        Code::FailedPrecondition,
    )
    .await;
    assert_eq!(
        stored_marker(&svc).await,
        Some(K1.pair()),
        "K1 is still stored"
    );
}

// ---------------------------------------------------------------- ABORTED

#[tokio::test]
async fn a_row_missing_from_rows_is_aborted() {
    let svc = fresh("iam_db_rot_ab_missing").await;
    record(&svc, &K1).await;
    person(&svc, 1).await;
    person(&svc, 2).await;
    let mut rows = rows_for(&svc).await;
    rows.pop();
    let req = request(stored(&K1), &K2, rows, "");
    refuse_all(&svc, vec![("row missing", req)], Code::Aborted).await;
}

/// `iam_user.id` compares byte for byte (migration 24), so an id in another
/// case, or with a trailing space, is ANOTHER id. As a second row beside the
/// stored id it is no duplicate (INVALID_ARGUMENT would judge it by a fold the
/// column no longer makes); it names no row, so the rows are not the rows the
/// caller read. As the only row, the same: under the old collation the fold in
/// Rust covered it and the UPDATE matched it.
#[tokio::test]
async fn a_case_or_space_variant_of_a_stored_id_is_aborted_and_writes_nothing() {
    let svc = fresh("iam_db_rot_ab_variant").await;
    record(&svc, &K1).await;
    person(&svc, 1).await;
    person(&svc, 2).await;
    let rows = rows_for(&svc).await;
    let with = |edit: &dyn Fn(&mut Vec<KeyRotationRow>)| {
        let mut r = rows.clone();
        edit(&mut r);
        request(stored(&K1), &K2, r, "")
    };
    let cases: Vec<(&str, RotateKeyIdentityRequest)> = vec![
        (
            "a second row naming the first by case",
            with(&|r| r[1].user_id = r[0].user_id.to_uppercase()),
        ),
        (
            "a second row naming the first with a pad",
            with(&|r| r[1].user_id = format!("{} ", r[0].user_id)),
        ),
    ];
    refuse_all(&svc, cases, Code::Aborted).await;

    let svc = fresh("iam_db_rot_ab_variant_only").await;
    record(&svc, &K1).await;
    person(&svc, 1).await;
    let rows = rows_for(&svc).await;
    let with = |edit: &dyn Fn(&mut Vec<KeyRotationRow>)| {
        let mut r = rows.clone();
        edit(&mut r);
        request(stored(&K1), &K2, r, "")
    };
    let cases: Vec<(&str, RotateKeyIdentityRequest)> = vec![
        (
            "the only row by case",
            with(&|r| r[0].user_id = r[0].user_id.to_uppercase()),
        ),
        (
            "the only row with a pad",
            with(&|r| r[0].user_id = format!("{} ", r[0].user_id)),
        ),
    ];
    refuse_all(&svc, cases, Code::Aborted).await;
}

#[tokio::test]
async fn an_id_that_names_no_row_is_aborted() {
    let svc = fresh("iam_db_rot_ab_unknown").await;
    record(&svc, &K1).await;
    person(&svc, 1).await;
    let mut rows = rows_for(&svc).await;
    let mut ghost = rows[0].clone();
    ghost.user_id = format!("yadgar:user:{}", uuid::Uuid::now_v7());
    ghost.external_id_blind_index = vec![0xF0; 32];
    rows.push(ghost);
    let req = request(stored(&K1), &K2, rows, "");
    refuse_all(&svc, vec![("unknown id", req)], Code::Aborted).await;
}

#[tokio::test]
async fn a_row_whose_stored_bytes_differ_from_its_expect_fields_is_aborted() {
    let svc = fresh("iam_db_rot_ab_bytes").await;
    record(&svc, &K1).await;
    person(&svc, 1).await;
    person(&svc, 2).await;
    let rows = rows_for(&svc).await;
    let with = |edit: &dyn Fn(&mut KeyRotationRow)| {
        let mut r = rows.clone();
        edit(&mut r[1]);
        request(stored(&K1), &K2, r, "")
    };
    let cases: Vec<(&str, RotateKeyIdentityRequest)> = vec![
        (
            "external_id_ciphertext changed",
            with(&|r| r.expect_external_id_ciphertext.push(b'x')),
        ),
        (
            "display_name_ciphertext changed",
            with(&|r| r.expect_display_name_ciphertext.push(b'x')),
        ),
        (
            "blind index changed",
            with(&|r| r.expect_external_id_blind_index[0] ^= 0xFF),
        ),
    ];
    refuse_all(&svc, cases, Code::Aborted).await;
}

// ---------------------------------------------------------------- ONE TRANSACTION

#[tokio::test]
async fn a_refusal_after_the_expect_absent_insert_leaves_no_marker_and_no_row_changed() {
    // Under expect_absent the marker INSERT is a write made before the
    // coverage check refuses. Only the transaction takes it back.
    let svc = fresh("iam_db_rot_tx").await;
    person(&svc, 1).await;
    person(&svc, 2).await;
    let mut rows = rows_for(&svc).await;
    rows[1].expect_display_name_ciphertext.push(b'x');

    refuse_all(
        &svc,
        vec![("row changed", request(absent(), &K2, rows, "rot-tx"))],
        Code::Aborted,
    )
    .await;
    assert_eq!(
        stored_marker(&svc).await,
        None,
        "the marker insert was rolled back"
    );
}

// ---------------------------------------------------------------- D9

#[tokio::test]
async fn a_replay_under_the_same_key_answers_the_original_count_and_writes_nothing() {
    let svc = fresh("iam_db_rot_d9_replay").await;
    record(&svc, &K1).await;
    person(&svc, 1).await;
    person(&svc, 2).await;
    let rows = rows_for(&svc).await;
    let first = request(stored(&K1), &K2, rows.clone(), "rot-d9");
    assert_eq!(rotate(&svc, first).await.expect("commits"), 2);
    let after_first = snapshot(&svc).await;

    // The same payload, rows in another order: order carries no meaning.
    let mut reordered = rows;
    reordered.reverse();
    let replay = request(stored(&K1), &K2, reordered, "rot-d9");
    assert_eq!(rotate(&svc, replay).await.expect("replays"), 2);
    assert_eq!(snapshot(&svc).await, after_first, "a replay writes nothing");
}

#[tokio::test]
async fn a_replayed_key_with_a_different_payload_is_invalid_argument() {
    let svc = fresh("iam_db_rot_d9_payload").await;
    record(&svc, &K1).await;
    person(&svc, 1).await;
    let rows = rows_for(&svc).await;
    rotate(&svc, request(stored(&K1), &K2, rows.clone(), "rot-d9p"))
        .await
        .expect("commits");

    let mut changed = rows;
    changed[0].display_name_ciphertext.push(b'!');
    let req = request(stored(&K1), &K2, changed, "rot-d9p");
    refuse_all(&svc, vec![("other payload", req)], Code::InvalidArgument).await;
}

#[tokio::test]
async fn a_fresh_key_after_a_commit_is_failed_precondition() {
    // A lost response retried under a FRESH key: the stored marker is now the
    // new one, so the marker compare-and-swap fails.
    let svc = fresh("iam_db_rot_d9_fresh").await;
    record(&svc, &K1).await;
    person(&svc, 1).await;
    let rows = rows_for(&svc).await;
    rotate(&svc, request(stored(&K1), &K2, rows.clone(), "rot-first"))
        .await
        .expect("commits");

    let again = request(stored(&K1), &K2, rows.clone(), "rot-second");
    refuse_all(&svc, vec![("fresh key", again)], Code::FailedPrecondition).await;
    // No key is no replay either.
    let unkeyed = request(stored(&K1), &K2, rows, "");
    refuse_all(&svc, vec![("no key", unkeyed)], Code::FailedPrecondition).await;
}

#[tokio::test]
async fn a_refusal_is_not_recorded_under_its_key() {
    let svc = fresh("iam_db_rot_d9_refusal").await;
    record(&svc, &K1).await;
    person(&svc, 1).await;
    let rows = rows_for(&svc).await;
    let mut wrong = rows.clone();
    wrong[0].expect_external_id_ciphertext.push(b'x');
    let got = rotate(&svc, request(stored(&K1), &K2, wrong, "rot-retry")).await;
    assert_eq!(got.expect_err("refused").code(), Code::Aborted);

    let got = rotate(&svc, request(stored(&K1), &K2, rows, "rot-retry")).await;
    assert_eq!(got.expect("a retry is evaluated afresh"), 1);
}
