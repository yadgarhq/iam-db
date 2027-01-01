//! THE EXIT CHAIN, held at the binary (ledger 748): the two ways a running
//! `iam-db` is asked to stop both end in a drain and exit code 0. COPIED FROM
//! `yadgarhq/task`'s own `tests/exit_chain.rs` at `origin/main` (the task
//! canary, #70), NOT RE-DERIVED — see `tests/support/mod.rs`'s header for
//! what differs and why.
//!
//! **IN-FLIGHT CANARY.** This file does not see an in-flight call finishing.
//! The one binary test that holds a call across SIGTERM and asserts the caller
//! gets its answer is `yadgarhq/task`'s `sigterm_lets_an_in_flight_call_finish`
//! (task#87, merged; yaadgaar #318). It is the single canary, and it is not
//! copied here.
//!
//! The library tests prove the parts — `yadgar-lifecycle` that a signal
//! resolves `shutdown()` and that a changed file resolves `rotate::watch`,
//! `tests/assembly.rs` that the watch set holds the right files,
//! `tests/shutdown.rs` that a real SIGTERM drains the real listener this
//! repository builds. None of them can see `main.rs`'s `run()` and
//! `serve_until_drained` wiring those futures into the `select!` that stops
//! the server, OR that the binary reaches that `select!` at all — this
//! repository's `main` already probes the engine, migrates, and returns
//! `ExitCode` rather than a `Result` `main` prints with Debug (ledger 1257's
//! own card: "the `-db` mains are already `-> ExitCode`"), so what 748 adds
//! here is the harness that proves the SELECT, not the exit type. Only
//! running the binary can tell.
//!
//! **What each case kills, measured by mutating `src/main.rs`:**
//!
//! - Delete the `signals` binding AND its `select!` arm: no handler is ever
//!   installed, SIGTERM takes the kernel default, the status carries signal
//!   15 and no code, and [`sigterm_drains_and_exits_zero`]'s `Some(0)` is
//!   red.
//! - Delete the arm ONLY: the handler is installed when `shutdown()` is
//!   CALLED and tokio never removes it, so SIGTERM is swallowed and the
//!   server keeps serving. The exit wait's deadline fires; the test kills
//!   the child and fails.
//! - Delete the rotation arm: nothing polls the watcher, so
//!   [`a_rewritten_shared_document_drains_and_exits_zero`] never sees the
//!   CHANGED line and fails on its deadline.
//!
//! A failing drain is NOT one of these cases. `Drain::Overran` exits 0 by
//! design and `Drain::Finished(Err)` exits 1 under either shape of `main`, so
//! nothing about the drain's own outcome moves the code this file asserts.
//!
//! See `tests/support/mod.rs` for why each run is in its own mount namespace,
//! and for why this harness creates a fresh database on the real engine
//! named by `YADGAR_TEST_DSN` before every boot.

mod support;

use std::os::unix::process::ExitStatusExt;

use std::net::TcpListener;
use support::{describe, Booted, BOOT_DEADLINE, MARGIN, POLL, SPLAY_MAX};
use yadgar_lifecycle::DRAIN_BUDGET;

/// How many probed ports one round tries before it gives up. A port taken in
/// the gap between probe and bind is rare; five in a row is not a race.
const BIND_ATTEMPTS: usize = 5;

/// Case (i): kubelet's SIGTERM ends the process with 0.
///
/// The deadline is the drain's whole budget plus a margin, not less: an
/// `Overran` drain is a legal exit 0 that arrives one budget after the signal.
#[test]
fn sigterm_drains_and_exits_zero() {
    let mut iam_db = Booted::start();
    iam_db.wait_until_listening();

    iam_db.terminate();
    let status = iam_db.wait_for_exit("after SIGTERM", DRAIN_BUDGET + MARGIN);

    assert_eq!(
        status.code(),
        Some(0),
        "SIGTERM must drain and exit 0 ({}); signal 15 here means no handler was \
         installed",
        describe(Some(status))
    );
    assert_eq!(status.signal(), None);
    assert!(
        iam_db
            .seen()
            .iter()
            .any(|l| l.contains("draining in-flight requests") && l.contains("SIGTERM")),
        "the drain must name the signal that started it"
    );
}

/// Case (ii): a rewritten watched file ends the process with 0.
///
/// `shared.yaml` is the one watched file a cleartext deployment has. The
/// rewrite keeps the schedule valid and changes the bytes, which is all the
/// watcher compares.
#[test]
fn a_rewritten_shared_document_drains_and_exits_zero() {
    let mut iam_db = Booted::start();
    iam_db.wait_until_listening();

    iam_db.rewrite_shared(&format!(
        "{}# rotated by tests/exit_chain.rs\n",
        support::FIXTURE
    ));
    // One poll to notice, the splay, then the drain's whole budget.
    let deadline = POLL + SPLAY_MAX + DRAIN_BUDGET + MARGIN;
    let started = std::time::Instant::now();

    let changed = iam_db.wait_for_line("the watcher's CHANGED line", deadline, |l| {
        l.contains("have CHANGED on disk")
    });
    assert!(
        changed.contains("shared.yaml"),
        "the CHANGED line must name the file that changed: {changed}"
    );
    // TLS is off and `LISTEN_TLS_CLIENT_AUTH` is `off`, so the listener
    // reads neither a serving leaf nor a client CA: all four fingerprints
    // are reported, and reported as `none`.
    for field in [
        "\"serving_before\":\"none\"",
        "\"serving_after\":\"none\"",
        "\"client_before\":\"none\"",
        "\"client_after\":\"none\"",
    ] {
        assert!(
            changed.contains(field),
            "the CHANGED line must carry {field}: {changed}"
        );
    }

    let status = iam_db.wait_for_exit(
        "after the watched file changed",
        deadline.saturating_sub(started.elapsed()),
    );
    assert_eq!(
        status.code(),
        Some(0),
        "a rotation is not an error; it must drain and exit 0 ({})",
        describe(Some(status))
    );
}

/// Case (iii), yaadgaar #313: a listener that cannot bind ends the process on
/// its OWN, non-zero, naming the address and the OS reason.
///
/// NO SIGTERM IS SENT. `drain_within` used to await the stop signal alone, so
/// tonic's bind error (raised inside the spawned serving task) sat unread and
/// the pod idled, serving nothing, until kubelet's SIGTERM. A test that sent
/// that SIGTERM itself could not tell the two apart. Needs
/// `yadgar-lifecycle` with `Drain::Finished` returned at once.
#[test]
fn a_bind_failure_exits_non_zero_on_its_own_naming_the_listen_address() {
    let holder = TcpListener::bind("127.0.0.1:0").expect("a free port must be available to hold");
    let listen = holder
        .local_addr()
        .expect("a bound listener has an address")
        .to_string();

    let mut iam_db = Booted::start_with(&[("LISTEN", listen.clone())]);
    // The listener is bound BEFORE "iam-db listening" is logged (see
    // `serve_until_drained`), so a failed bind exits without ever logging it.
    // The exit wait therefore spans the probe and the migration as well.
    let status = iam_db.wait_for_exit("on its own after the bind failed", BOOT_DEADLINE);
    drop(holder);

    assert_eq!(status.signal(), None, "{}", describe(Some(status)));
    assert_eq!(
        status.code(),
        Some(1),
        "a failed bind must exit non-zero ({})",
        describe(Some(status))
    );
    let seen = iam_db.seen().join("\n");
    let line = seen
        .lines()
        .rfind(|l| l.starts_with("Error: "))
        .unwrap_or_else(|| panic!("no `Error: ` line: {seen}"));
    assert!(
        line.contains(&format!("LISTEN={listen}")),
        "the refusal must name the LISTEN address: {line}"
    );
    assert!(
        line.contains("Address already in use"),
        "the refusal must carry the OS reason, not just tonic's `transport error`: {line}"
    );
    assert!(
        !seen.contains("\"iam-db listening\""),
        "a failed bind must not log that the server is listening: {seen}"
    );
}

/// THE LINE MEANS THE PORT IS BOUND (yaadgaar #1389, the race write#14 fixed).
/// `iam-db listening` used to be logged before the server task was spawned, so
/// a client that connected the moment it read the line could get
/// `ConnectionRefused`. The race is narrow, so one boot proves little: boot
/// repeatedly and connect with NO retry each time.
#[test]
fn the_listening_line_is_never_logged_before_the_port_accepts_a_connection() {
    for round in 0..25 {
        // THE PORT IS PICKED BY PROBING, and a probe is dropped before the binary
        // binds: another process (a parallel test, the binary's own metrics bind
        // on `:0`) can take it in between (yaadgaar #1541). The binary logs the
        // configured address, so the bound port cannot be read back from the
        // line. A boot that loses the port exits at once with `Address already in
        // use`, never logging the line; that boot is retried on a new port. Only
        // a boot that logged the line reaches the connect below, which keeps
        // its no-retry assertion.
        let (listen, mut iam_db) = (0..BIND_ATTEMPTS)
            .find_map(|_| {
                let listen = {
                    let probe = TcpListener::bind("127.0.0.1:0").expect("a free port");
                    probe
                        .local_addr()
                        .expect("a bound port has an address")
                        .to_string()
                };
                let mut booted = Booted::start_with(&[("LISTEN", listen.clone())]);
                booted
                    .wait_until_listening_or_addr_in_use()
                    .then_some((listen, booted))
            })
            .unwrap_or_else(|| {
                panic!(
                    "round {round}: {BIND_ATTEMPTS} probed ports were each taken before the bind"
                )
            });
        // CLOSED BEFORE SIGTERM: an open connection holds the drain for its
        // whole budget, and 25 rounds of that is minutes.
        let connected = std::net::TcpStream::connect(&listen).map(drop);
        iam_db.terminate();
        iam_db.wait_for_exit("after SIGTERM", DRAIN_BUDGET + MARGIN);
        connected.unwrap_or_else(|e| {
            panic!("round {round}: the line was logged but {listen} refused: {e}")
        });
    }
}
