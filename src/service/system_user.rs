//! The ADR-1623 system user is never a TARGET user id (yaadgaar #1213, seeds
//! C23). It owns every seeded row and must never log in.

use tonic::Status;

/// The tail of every system-user refusal, byte for byte as the proto states it
/// (yadgar.iamdb.v1 `CreateUserRequest.user_id` step 1a and the `SyncTeams`
/// REFUSALS). Each refusal puts the field it names in front of it.
pub(super) const SYSTEM_USER_REFUSAL: &str =
    "names the system user that owns seeded rows (ADR-1623); it cannot log in or be enrolled";

/// Whether `user_id` is the ADR-1623 system user, which owns every seeded row.
///
/// `yadgar_store::SYSTEM_USER_ID` is the one declaration of that id (ADR-1623,
/// "declared once"), and only this store compares against it: `iam` has no
/// `yadgar-store` dependency by design (D4).
pub(super) fn is_system_user(user_id: &str) -> bool {
    user_id == yadgar_store::SYSTEM_USER_ID
}

/// Refuse the system user as the TARGET `user_id` of a write that would give
/// it a login: a user row, an enrolment, a credential or a password
/// (yaadgaar #1213). `INVALID_ARGUMENT`, decided from the request alone.
///
/// **THE TARGET ONLY, NEVER THE CALLER.** The system user is the seeder's own
/// `Scope.user_id` on the content sync path (seeds OR6 (a)), and an
/// `unverified_actor` is recorded and never authorised on. Neither is passed
/// here.
///
/// The F2 `CreateUser` and `SyncTeams` are the front door: they are the only
/// ways an `iam_user` row with this id could be made. The guards on
/// `CreateEnrolment`, `CreateCredential` and `SetPassword` are defence in
/// depth for a store that already holds such a row.
pub(super) fn not_system_user(user_id: &str) -> Result<(), Status> {
    match is_system_user(user_id) {
        true => Err(Status::invalid_argument(format!(
            "user_id {SYSTEM_USER_REFUSAL}"
        ))),
        false => Ok(()),
    }
}
