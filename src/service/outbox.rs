//! The authentication outbox: `RecordAuthFailure`, `ClaimAuthEvents`,
//! `AckAuthEvents`, and the success row `CreateCredential` writes (audit stage
//! AU7; D94, ADR-1697, ADR-1698).
//!
//! **THE OUTBOX TAKES ONLY WHAT `audit-db` ACCEPTS.** Every draft is checked
//! against the `AuthEvent` field rules before any store work, as a backstop to
//! iam's own check. A row `audit-db` refuses gets no reply, so the relay stops
//! at it on every pass, and the rows claimed behind it never move.
//!
//! **CLAIM AND ACK RUN AT READ COMMITTED** (ADR-0513's mechanism, applied
//! outside its idempotency scope). `claimed_until` has no index, so the claim's
//! `UPDATE` scans the primary key. At REPEATABLE READ it takes a next-key lock
//! on every scanned row, and on the supremum when fewer rows are claimable than
//! `limit`. Every outbox `INSERT` then waits for the claim. At READ COMMITTED
//! there is no gap lock, and a scanned row that does not match is unlocked.
//!
//! **1213 AND 1020 ARE RETRIED, 1205 IS NOT** (ADR-1616, ADR-1776 (a)). A deadlock
//! or a snapshot conflict
//! retries the whole transaction up to [`DEADLOCK_RETRIES`] times, then
//! answers UNAVAILABLE. A lock wait timeout answers UNAVAILABLE at once.
//!
//! **NO ADDRESS IN ANY LOG OR LABEL** (D72). `source_addr` goes to this table
//! and nowhere else.

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;

use sqlx::MySqlConnection;
use yadgar_store::sqlstate::{classify, Contention};

use super::*;
use crate::pb::yadgar::audit::v1::{AuthEvent, AuthKind, AuthOutcome};

/// The most rows one claim may take.
const MAX_LIMIT: u32 = 500; // ADR-0569-EXCEPTION(CB): ClaimAuthEventsRequest.limit is 1..500 in iamdb.proto.
/// The longest lease one claim may hold, in seconds.
const MAX_LEASE_SECONDS: u32 = 300; // ADR-0569-EXCEPTION(CB): ClaimAuthEventsRequest.lease_seconds is 1..300 in iamdb.proto.
/// How many times a transaction that met 1213 or 1020 runs again.
const DEADLOCK_RETRIES: u32 = 3; // ADR-0569-EXCEPTION(CB): ADR-1616 fixes the retry count for every -db.
/// The widest `self_asserted_user_id`, in bytes (the column and `audit-db`).
const MAX_USER_BYTES: usize = 160; // ADR-0569-EXCEPTION(CB): the AuthEvent field rule, shared with audit-db.

const INSERT: &str = "INSERT INTO iam_auth_outbox
                          (id, occurred_at, kind, outcome, self_asserted_user_id, source_addr)
                      VALUES (?, NOW(6), ?, ?, ?, ?)";

const CLAIM: &str = "UPDATE iam_auth_outbox
                        SET claim_id = ?, claimed_until = NOW(6) + INTERVAL ? SECOND
                      WHERE claimed_until IS NULL OR claimed_until < NOW(6)
                      ORDER BY seq
                      LIMIT ?";

const CLAIMED: &str = "SELECT id, kind, outcome, self_asserted_user_id, source_addr,
                              CAST(FLOOR(UNIX_TIMESTAMP(occurred_at)) AS SIGNED) AS secs,
                              CAST(MICROSECOND(occurred_at) AS SIGNED) AS micros
                         FROM iam_auth_outbox
                        WHERE claim_id = ?
                        ORDER BY seq";

/// A draft that passed the `AuthEvent` field rules.
#[derive(Clone)]
pub(super) struct Draft {
    kind: i32,
    source_addr: Option<String>,
}

/// Check `draft` against the `AuthEvent` field rules, or refuse it.
///
/// `kind` is LOGIN or ENROL. `source_addr` is absent, or an address whose
/// `IpAddr` display form is the same text: `"2001:DB8::1"` re-renders as
/// `"2001:db8::1"`, so it is refused, and so is `""`.
pub(super) fn checked(draft: Option<&AuthEventDraft>) -> Result<Draft, Status> {
    let d = draft.ok_or_else(|| Status::invalid_argument("the auth-event draft is required"))?;
    let kind = match AuthKind::try_from(d.kind) {
        Ok(AuthKind::Login | AuthKind::Enrol) => d.kind,
        _ => {
            return Err(Status::invalid_argument(
                "auth-event kind must be LOGIN or ENROL",
            ))
        }
    };
    if let Some(addr) = &d.source_addr {
        let canonical = addr.parse::<IpAddr>().map(|ip| ip.to_string());
        if canonical.as_deref() != Ok(addr.as_str()) {
            return Err(Status::invalid_argument(
                "source_addr must be an IP address in its display form",
            ));
        }
    }
    Ok(Draft {
        kind,
        source_addr: d.source_addr.clone(),
    })
}

/// Refuse a success row's user outside 1 to [`MAX_USER_BYTES`] bytes.
fn checked_user(user_id: &str) -> Result<(), Status> {
    if user_id.is_empty() || user_id.len() > MAX_USER_BYTES {
        return Err(Status::invalid_argument(
            "an auth event's user must be 1 to 160 bytes",
        ));
    }
    Ok(())
}

/// The success row's draft for a `CreateCredential`, checked; `None` when
/// `auth_event` is unset, so no row is written, as at the base.
pub(super) fn success_draft(r: &CreateCredentialRequest) -> Result<Option<Draft>, Status> {
    let Some(d) = r.auth_event.as_ref() else {
        return Ok(None);
    };
    let draft = checked(Some(d))?;
    checked_user(&r.user_id)?;
    Ok(Some(draft))
}

/// Insert one outbox row on `conn` and return its id. `user` is the success
/// row's user; `None` writes a failure row.
pub(super) async fn insert(
    conn: &mut MySqlConnection,
    draft: &Draft,
    user: Option<&str>,
) -> Result<String, sqlx::Error> {
    let id = format!("yadgar:auth-event:{}", uuid::Uuid::now_v7());
    let outcome = match user {
        Some(_) => AuthOutcome::Success,
        None => AuthOutcome::Failure,
    };
    sqlx::query(INSERT)
        .bind(&id)
        .bind(draft.kind)
        .bind(outcome as i32)
        .bind(user)
        .bind(draft.source_addr.as_deref())
        .execute(conn)
        .await?;
    Ok(id)
}

/// Write the success row for `user` in the credential's transaction `tx`,
/// when `draft` is set, and commit. Dropping `tx` on an error rolls the
/// credential back with it, so neither row exists without the other (D25).
/// The share lock in the credential insert is a locking read, so the session's
/// default level serves.
pub(super) async fn commit_mint(
    mut tx: sqlx::MySqlTransaction<'_>,
    draft: Option<&Draft>,
    user: &str,
) -> Result<(), Status> {
    if let Some(draft) = draft {
        insert(&mut tx, draft, Some(user)).await.map_err(db)?;
    }
    tx.commit().await.map_err(db)
}

/// One attempt of a READ COMMITTED transaction's statements.
type Attempt<'c, T> = Pin<Box<dyn Future<Output = Result<T, sqlx::Error>> + Send + 'c>>;

/// What a held claim awaits after its `UPDATE` (the test seam only).
type Hold = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Whether `e` is a deadlock (1213) or a snapshot conflict (1020), by
/// `yadgar-store`'s shared `sqlstate::classify` (ADR-1616).
fn is_deadlock(e: &sqlx::Error) -> bool {
    classify(e) == Some(Contention::Deadlock)
}

/// Run `once` in a READ COMMITTED transaction on `conn` and commit. A 1213
/// rolls back and runs it again, up to [`DEADLOCK_RETRIES`] times. Any other
/// error, a 1205 included, answers through `db` at once.
async fn read_committed<T, F>(conn: &mut conn::Conn, mut once: F) -> Result<T, Status>
where
    F: for<'c> FnMut(&'c mut MySqlConnection) -> Attempt<'c, T>,
{
    let mut attempt = 0;
    loop {
        let mut tx = conn.begin(Isolation::ReadCommitted).await?;
        let result = match once(&mut tx).await {
            Ok(v) => tx.commit().await.map(|()| v),
            Err(e) => {
                // InnoDB already rolled a deadlock victim back; this ends the
                // client side of the transaction either way.
                let _ = tx.rollback().await;
                Err(e)
            }
        };
        match result {
            Ok(v) => return Ok(v),
            Err(e) if is_deadlock(&e) && attempt < DEADLOCK_RETRIES => attempt += 1,
            Err(e) => return Err(db(e)),
        }
    }
}

/// Fail `call` with `refusal` and hand the refusal back.
pub(super) fn refuse(call: Call, refusal: Status) -> Status {
    call.fail(label(&refusal));
    refusal
}

fn event(row: &sqlx::mysql::MySqlRow) -> Result<AuthEvent, sqlx::Error> {
    let micros: i64 = row.try_get("micros")?;
    Ok(AuthEvent {
        id: row.try_get("id")?,
        occurred_at: Some(prost_types::Timestamp {
            seconds: row.try_get("secs")?,
            // MICROSECOND() is 0..999999, so the product fits an i32.
            nanos: i32::try_from(micros * 1000).unwrap_or(0),
        }),
        kind: i32::from(row.try_get::<u8, _>("kind")?),
        outcome: i32::from(row.try_get::<u8, _>("outcome")?),
        self_asserted_user_id: row.try_get("self_asserted_user_id")?,
        source_addr: row.try_get("source_addr")?,
    })
}

/// The claim's statements, with `hold` awaited between the `UPDATE` and the
/// reads. Production passes `None`.
async fn claim_once(
    c: &mut MySqlConnection,
    claim_id: String,
    limit: u32,
    lease: u32,
    hold: Option<Hold>,
) -> Result<ClaimAuthEventsResponse, sqlx::Error> {
    sqlx::query(CLAIM)
        .bind(&claim_id)
        .bind(lease)
        .bind(limit)
        .execute(&mut *c)
        .await?;
    if let Some(hold) = hold {
        hold.await;
    }
    let events = sqlx::query(CLAIMED)
        .bind(&claim_id)
        .fetch_all(&mut *c)
        .await?
        .iter()
        .map(event)
        .collect::<Result<Vec<_>, _>>()?;
    let pending: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM iam_auth_outbox")
        .fetch_one(&mut *c)
        .await?;
    Ok(ClaimAuthEventsResponse {
        claim_id,
        events,
        pending: u64::try_from(pending).unwrap_or(0),
    })
}

impl IamDb {
    /// `RecordAuthFailure`: one FAILURE row with no user, in a transaction of
    /// its own. Not retried by iam, so it carries no idempotency key.
    pub(super) async fn record_failure(
        &self,
        r: RecordAuthFailureRequest,
        deadline: Deadline,
        call: Call,
    ) -> Result<Response<RecordAuthFailureResponse>, Status> {
        let draft = match checked(r.draft.as_ref()) {
            Ok(d) => d,
            Err(refusal) => return Err(refuse(call, refusal)),
        };
        let mut conn = self.acquire(deadline).await?;
        let id = read_committed(&mut conn, |c| {
            let draft = draft.clone();
            Box::pin(async move { insert(c, &draft, None).await })
        })
        .await;
        finish(call, id.map(|id| RecordAuthFailureResponse { id }), 1)
    }

    /// `ClaimAuthEvents`: lease up to `limit` of the oldest unclaimed or
    /// expired rows under a new `claim_id`, and hand them back in `seq` order.
    pub(super) async fn claim(
        &self,
        r: ClaimAuthEventsRequest,
        deadline: Deadline,
        call: Call,
    ) -> Result<Response<ClaimAuthEventsResponse>, Status> {
        self.claim_holding(r, deadline, call, None).await
    }

    /// **A TEST SEAM.** `ClaimAuthEvents` with no caller gate and no deadline,
    /// awaiting `hold` after the claim's `UPDATE` and before its commit.
    /// `tests/outbox_concurrency.rs` holds a claim open with it, to show that
    /// an outbox insert does not wait for a claim. No RPC reaches it.
    #[doc(hidden)]
    pub async fn claim_auth_events_holding(
        &self,
        r: ClaimAuthEventsRequest,
        hold: impl Future<Output = ()> + Send + 'static,
    ) -> Result<ClaimAuthEventsResponse, Status> {
        let call = Call::start(
            SERVICE,
            "ClaimAuthEvents",
            Kind::Write,
            tel(String::new(), ""),
        );
        self.claim_holding(r, Deadline::none(), call, Some(Box::pin(hold)))
            .await
            .map(Response::into_inner)
    }

    async fn claim_holding(
        &self,
        r: ClaimAuthEventsRequest,
        deadline: Deadline,
        call: Call,
        mut hold: Option<Hold>,
    ) -> Result<Response<ClaimAuthEventsResponse>, Status> {
        let (limit, lease) = (r.limit, r.lease_seconds);
        if !(1..=MAX_LIMIT).contains(&limit) || !(1..=MAX_LEASE_SECONDS).contains(&lease) {
            return Err(refuse(
                call,
                Status::invalid_argument("limit must be 1..500 and lease_seconds 1..300"),
            ));
        }
        let claim_id = format!("yadgar:auth-claim:{}", uuid::Uuid::now_v7());
        let mut conn = self.acquire(deadline).await?;
        // A retried attempt runs a fresh UPDATE; only the first one holds.
        let claimed = read_committed(&mut conn, |c| {
            Box::pin(claim_once(c, claim_id.clone(), limit, lease, hold.take()))
        })
        .await;
        let rows = claimed
            .as_ref()
            .map_or(0, |c| u32::try_from(c.events.len()).unwrap_or(u32::MAX));
        finish(call, claimed, rows)
    }

    /// `AckAuthEvents`: delete the named rows that this claim still holds. A
    /// row whose lease expired and was claimed again is not deleted.
    pub(super) async fn ack(
        &self,
        r: AckAuthEventsRequest,
        deadline: Deadline,
        call: Call,
    ) -> Result<Response<AckAuthEventsResponse>, Status> {
        if r.ids.len() > MAX_LIMIT as usize {
            return Err(refuse(
                call,
                Status::invalid_argument("an ack names at most 500 ids, one claim's worth"),
            ));
        }
        if r.ids.is_empty() || r.claim_id.is_empty() {
            return finish(call, Ok(AckAuthEventsResponse { deleted: 0 }), 0);
        }
        let mut conn = self.acquire(deadline).await?;
        let deleted = read_committed(&mut conn, |c| {
            let r = r.clone();
            Box::pin(async move {
                let mut q =
                    sqlx::QueryBuilder::new("DELETE FROM iam_auth_outbox WHERE claim_id = ");
                q.push_bind(&r.claim_id).push(" AND id IN (");
                let mut ids = q.separated(", ");
                for id in &r.ids {
                    ids.push_bind(id);
                }
                q.push(")");
                q.build().execute(c).await.map(|d| d.rows_affected())
            })
        })
        .await;
        let deleted = deleted.map(|n| AckAuthEventsResponse {
            deleted: u32::try_from(n).unwrap_or(u32::MAX),
        });
        let rows = deleted.as_ref().map_or(0, |d| d.deleted);
        finish(call, deleted, rows)
    }
}

/// Finish `call` with `rows` on success, or fail it with the status.
fn finish<T>(call: Call, result: Result<T, Status>, rows: u32) -> Result<Response<T>, Status> {
    match result {
        Ok(v) => {
            call.finish(Outcome {
                status: "OK",
                rows,
                ..Default::default()
            });
            Ok(Response::new(v))
        }
        Err(s) => Err(refuse(call, s)),
    }
}
