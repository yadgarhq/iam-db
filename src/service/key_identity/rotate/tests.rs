//! The rotation UPDATE's unique violation, held to the log (yaadgaar #1476
//! item 2). No request reaches it: `unclaimed` refuses every collision first,
//! under the locks. So the mapping is tested here, on a constructed error that
//! carries MariaDB's message shape.

use std::borrow::Cow;
use std::error::Error as StdError;
use std::sync::{Arc, Mutex};

use sqlx::error::{DatabaseError, ErrorKind};
use tonic::Code;

use super::{answer, rewrite_failed};

/// Stands for the blind index in MariaDB's "Duplicate entry" message.
const BLIND: &str = "BLIND-INDEX-BYTES-7f3a";

#[derive(Debug)]
struct Duplicate;

impl std::fmt::Display for Duplicate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl StdError for Duplicate {}

impl DatabaseError for Duplicate {
    fn message(&self) -> &str {
        "Duplicate entry 'BLIND-INDEX-BYTES-7f3a' for key 'uq_iam_user_blind_index'"
    }
    fn code(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed("23000"))
    }
    fn as_error(&self) -> &(dyn StdError + Send + Sync + 'static) {
        self
    }
    fn as_error_mut(&mut self) -> &mut (dyn StdError + Send + Sync + 'static) {
        self
    }
    fn into_error(self: Box<Self>) -> Box<dyn StdError + Send + Sync + 'static> {
        self
    }
    fn kind(&self) -> ErrorKind {
        ErrorKind::UniqueViolation
    }
}

#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("the sink").extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
    type Writer = Sink;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// **A UNIQUE VIOLATION ON THE ROTATION UPDATE IS INVALID_ARGUMENT AND LOGS
/// NO BLIND INDEX.** Routed through `db()`, the error was logged with
/// MariaDB's message, the index in it, and answered UNAVAILABLE, outside the
/// contract's refusal list. THE ASSERTIONS THAT REDDEN when `rewrite_failed`
/// hands the error to `db()`: both.
#[test]
fn a_unique_violation_on_the_rewrite_is_invalid_argument_and_logs_no_blind_index() {
    let sink = Sink::default();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(sink.clone())
        .finish();
    let status = tracing::subscriber::with_default(subscriber, || {
        answer(rewrite_failed(sqlx::Error::Database(Box::new(Duplicate))))
    });
    let log = String::from_utf8(sink.0.lock().expect("the sink").clone()).expect("utf-8");

    assert_eq!(status.code(), Code::InvalidArgument, "{status:?}");
    assert!(
        !log.contains(BLIND),
        "the log carries the blind index: {log}"
    );
    assert!(
        !status.message().contains(BLIND),
        "the status carries the blind index"
    );
}

/// Any other store error still answers through `db()`.
#[test]
fn another_store_error_on_the_rewrite_is_unavailable() {
    let status = answer(rewrite_failed(sqlx::Error::PoolTimedOut));
    assert_eq!(status.code(), Code::Unavailable);
}
