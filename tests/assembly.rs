//! WHICH FILES THIS DEPLOYMENT WATCHES — the half of ADR-0523's rotation
//! watcher that is this repository's own.
//!
//! The watcher's BEHAVIOUR is `yadgar-lifecycle`'s and is tested there, against
//! the atomic `..data` swap kubelet really performs: that a change ends the
//! watch, that an identical-bytes swap does not, that an unreadable mount is
//! survived, that the leaf rather than the issuer is what the gauge reports.
//! None of that is repeated here. What is here is the claim only this repository
//! can make: **an `iam-db` configured this way reads exactly these files, so
//! exactly these files are watched.**
//!
//! **THE MUTANT THIS FILE EXISTS TO KILL.** The watch set is one call in
//! `main.rs`, and no test in this repository spawns the binary — so a member
//! deleted from the list would compile, pass the whole suite, and ship a process
//! that would never notice that file rotating. Every case below goes through
//! [`yadgar_iam_db::rotate::watch_set`], the SAME function `main.rs` calls.
//!
//! **THREE OF THE FOUR MATERIALS ARE NOT TRANSPORT.** The database password is
//! not a certificate, the engine's CA is not one this process presents, and the
//! mounted configuration document (step 2a of the rotation-knob cut-over,
//! ADR-0569, ADR-0570) is not either; all three are read once at boot out of
//! mounts that rotate, and ADR-0523's rule is about provenance rather than
//! payload. A watch set admitting only TLS files would be EMPTY in the cleartext
//! deployment this estate runs today.
//!
//! CERTIFICATES ARE MINTED PER RUN, for the reason `tests/serve_tls.rs` gives: a
//! fixture key in the repository is a secret in the repository, and it expires
//! on a date nobody is watching.
//!
//! **NO METRICS RECORDER HERE, DELIBERATELY.** The gauge NAMES belong to
//! `yadgar-lifecycle` and are asserted there. What this file needs of the leaf
//! is that the RIGHT certificate was parsed, and `Inputs::not_after` answers
//! that without a recorder — so the metric is proved by the value it would
//! carry rather than by a second dev-dependency.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier, OnceLock};

use rcgen::{
    date_time_ymd, BasicConstraints, CertificateParams, CertifiedIssuer, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};

use yadgar_iam_db::rotate::{self, Configuration, Presented};
use yadgar_iam_db::serve::{self, ServerTls};
use yadgar_store::credentials::CredentialSource;
use yadgar_store::pool::{MySqlSslMode, PoolConfig};

/// The leaf's expiry, and the issuing authority's — DELIBERATELY DIFFERENT and
/// deliberately a decade apart. cert-manager writes the leaf first and the chain
/// after it, so an implementation that parsed the LAST certificate in the file
/// would report an expiry ten years out.
const LEAF_NOT_AFTER: i64 = 1_813_017_600; // 2027-06-15T00:00:00Z

/// One reading of the clock per PROCESS, so two runs that the OS gave the same
/// recycled pid do not name the same directories. It varies per run and never
/// within one, which is what leaves [`unique_name`] with exactly one varying
/// part.
fn run_id() -> u128 {
    static RUN: OnceLock<u128> = OnceLock::new();
    *RUN.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    })
}

/// The name of one temporary directory, unique within this process by
/// CONSTRUCTION.
///
/// **THE CLOCK IS NOT A UNIQUENESS SOURCE ACROSS THREADS, and this is measured
/// on this tree rather than assumed** (ledger 710, and ledger 681 for the
/// sibling in `tests/serve_tls.rs`). `Mount::new` and `configuration` each
/// named their directory with `pid` plus a fresh nanosecond reading. Every
/// test in this binary shares the pid and they run on threads, so two
/// concurrent calls collided whenever both readings landed on the same
/// nanosecond — and then one `Mount`'s `Drop` deleted a directory a sibling
/// test was still reading. A clock is a timestamp, not a nonce.
///
/// The counter is the ONLY part that varies within a run, which is what makes
/// the property assertable rather than merely likely.
fn unique_name(prefix: &str) -> String {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    format!(
        "{prefix}-{}-{}-{}",
        std::process::id(),
        run_id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

/// THE CONCURRENT PROPERTY, which is the one that reproduces the defect
/// (ledger 710, and ledger 681 for the sibling in `tests/serve_tls.rs`).
/// Cross-thread readings of `SystemTime::now()` repeat constantly; same-thread
/// ones do not, which is why only a threaded assertion can see it.
/// THE CREDENTIAL AS `main.rs` BUILDS IT: `DB_PASSWORD_FILE` named in the mount,
/// resolved through `yadgar-store`. The watch set takes the source itself, so
/// the file it watches is the one the store reports reading
/// (`CredentialSource::watched_files`, yaadgaar 274), not a path copied beside it.
fn secret_file(mount: &Mount) -> CredentialSource {
    CredentialSource::SecretFile(mount.at("password"))
}

/// A pool configuration whose only member that matters here is `ssl_ca`:
/// `PoolConfig::watched_files` reports it exactly when sqlx reads it. The other
/// fields are never read by the watch set.
fn pool(ssl_ca: Option<PathBuf>) -> PoolConfig {
    PoolConfig {
        host: "mariadb".into(),
        port: 3306,
        database: "fixture".into(),
        username: "fixture".into(),
        max_connections: 10,
        replicas: 2,
        engine_max_connections: 151,
        operator_reserve: 5,
        acquire_timeout: std::time::Duration::from_secs(7),
        idle_timeout: std::time::Duration::from_secs(120),
        max_lifetime: std::time::Duration::from_secs(900),
        ssl_mode: MySqlSslMode::VerifyIdentity,
        ssl_ca,
    }
}

/// THE STORE'S READ SET IS FOLDED IN WHOLE (yaadgaar 274). `yadgar-store` reads
/// the password and the engine's CA at boot, inside the library, where the
/// ADR-0523 gate cannot see the read. Every path its `watched_files()` reports
/// must be in the set; a `watch_set` that dropped either accessor would watch a
/// file list that no longer matches what the store read.
#[test]
fn every_file_the_store_read_at_boot_is_watched() {
    let mount = mount();
    let config = configuration(&schedule_document());
    let credential = secret_file(&mount);
    let pool = pool(Some(mount.at("db-ca.pem")));

    let inputs = rotate::watch_set(None, &credential, &pool, &config);

    let store_reads: Vec<&Path> = credential
        .watched_files()
        .into_iter()
        .chain(pool.watched_files())
        .collect();
    assert_eq!(store_reads.len(), 2, "the password and the engine CA");
    for path in store_reads {
        assert!(
            inputs.watched().contains(&path),
            "{} was read at boot by yadgar-store and is not watched",
            path.display()
        );
    }
}

#[test]
fn concurrent_names_are_all_distinct() {
    const THREADS: usize = 16;
    const PER_THREAD: usize = 2000;

    let start = Arc::new(Barrier::new(THREADS));
    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let start = Arc::clone(&start);
            std::thread::spawn(move || {
                start.wait();
                (0..PER_THREAD)
                    .map(|_| unique_name("yadgar-iam-db-assembly"))
                    .collect::<Vec<_>>()
            })
        })
        .collect();

    let all: Vec<String> = handles
        .into_iter()
        .flat_map(|h| h.join().unwrap())
        .collect();
    let distinct: HashSet<&String> = all.iter().collect();
    assert_eq!(
        distinct.len(),
        THREADS * PER_THREAD,
        "{} of {} names collided across {THREADS} threads",
        THREADS * PER_THREAD - distinct.len(),
        THREADS * PER_THREAD
    );
}

/// A directory that deletes itself, standing in for the mount.
struct Mount(PathBuf);

impl Mount {
    fn new(files: &[(&str, String)]) -> Self {
        let path = std::env::temp_dir().join(unique_name("yadgar-iam-db-assembly"));
        std::fs::create_dir_all(&path).unwrap();
        for (name, contents) in files {
            std::fs::write(path.join(name), contents).unwrap();
        }
        Self(path)
    }

    fn at(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Mount {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Everything a fully configured `iam-db` reads at boot.
///
/// `tls.pem` holds the leaf FOLLOWED BY the authority that issued it, which is
/// the shape cert-manager writes.
fn mount() -> Mount {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.not_after = date_time_ymd(2037, 6, 15);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "yadgar-iam-db assembly test authority");
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["iam-db".to_string()]).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.not_after = date_time_ymd(2027, 6, 15);
    params.distinguished_name.push(DnType::CommonName, "iam-db");
    let leaf = params.signed_by(&key, &ca).unwrap();

    Mount::new(&[
        ("tls.pem", format!("{}{}", leaf.pem(), ca.pem())),
        ("tls-key.pem", key.serialize_pem()),
        ("db-ca.pem", ca.pem()),
        // The authority a verifying listener checks its callers against (card
        // B-U5). Any PEM authority serves: this file is only hashed here.
        ("client-ca.pem", ca.pem()),
        // NOT A CERTIFICATE, and in the set for exactly the reason ADR-0523
        // gives: the process read it at boot, the chart mounts it as a DIRECTORY
        // so it can rotate, and it is baked into a pool that outlives every
        // reconnect. A TRAILING NEWLINE, because `kubectl create secret
        // --from-file` keeps the one an editor added.
        ("password", "sentinel-database-password\n".to_string()),
    ])
}

/// The listener's transport built the way a DEPLOYMENT builds it — out of the
/// variables, through this repository's `serve::from_lookup` — rather than by
/// assembling the struct. A test that bypassed `from_lookup` would leave the
/// reading of those names unproven.
fn listener(mount: &Mount) -> ServerTls {
    listener_with(mount, "off")
}

/// The same, in client-auth `mode`, with the fixture's client CA named — so
/// whether it is WATCHED is decided by the mode alone.
fn listener_with(mount: &Mount, mode: &str) -> ServerTls {
    let vars = [
        ("LISTEN_TLS_ENABLED", "1".to_string()),
        (
            "LISTEN_TLS_CERT_FILE",
            mount.at("tls.pem").display().to_string(),
        ),
        (
            "LISTEN_TLS_KEY_FILE",
            mount.at("tls-key.pem").display().to_string(),
        ),
        ("LISTEN_TLS_CLIENT_AUTH", mode.to_string()),
        (
            "LISTEN_TLS_CLIENT_CA_FILE",
            mount.at("client-ca.pem").display().to_string(),
        ),
    ];
    match serve::from_lookup(|key| {
        vars.iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.to_string())
    }) {
        Ok(Some(tls)) => tls,
        _ => panic!("TLS is enabled in this fixture and its configuration is complete"),
    }
}

fn watched(inputs: &rotate::Inputs) -> Vec<String> {
    let mut names: Vec<String> = inputs
        .watched()
        .into_iter()
        .map(|p| {
            Path::new(p)
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// The mounted document `yadgarhq/config` renders into the `shared` ConfigMap
/// (step 2a) — under its OWN root, never [`Mount`]'s, because the ConfigMap
/// lands in a directory separate from `Mount`'s in the real deployment and
/// nothing here should suggest otherwise.
fn configuration(body: &str) -> Configuration {
    let root = std::env::temp_dir().join(unique_name("yadgar-iam-db-assembly-config"));
    std::fs::create_dir_all(root.join("shared")).unwrap();
    std::fs::write(root.join("shared").join("shared.yaml"), body).unwrap();
    Configuration::under(root)
}

/// The one schedule body every fixture below reads, since none of these tests
/// is about the schedule's VALUES — only about which files are watched.
fn schedule_document() -> String {
    "tlsRotation:\n  pollSeconds: 17\n  splayMaxSeconds: 941\n".to_string()
}

#[test]
fn a_fully_configured_iam_db_watches_every_file_it_read() {
    let mount = mount();
    let listener = listener(&mount);
    let config = configuration(&schedule_document());

    let inputs = rotate::watch_set(
        Some(&listener),
        &secret_file(&mount),
        &pool(Some(mount.at("db-ca.pem"))),
        &config,
    );

    assert_eq!(
        watched(&inputs),
        vec![
            "db-ca.pem",
            "password",
            "shared.yaml",
            "tls-key.pem",
            "tls.pem"
        ],
        "five files were read at boot, so five files are watched — the fifth is the mounted \
         configuration document every service now joins to the watch set (step 2a)"
    );
    assert_eq!(
        inputs.watched().last().copied(),
        Some(config.path()),
        "the mounted configuration document is folded LAST into `Inputs::of`, and is read from \
         the exact path `Configuration` names — a basename match alone would not catch either \
         a fold-order regression or a `Configuration` pointed at the wrong root"
    );
    assert!(
        inputs.unread_at_boot().is_empty(),
        "every member of the set was readable when it was hashed"
    );
}

#[test]
fn the_private_key_is_watched_beside_its_certificate() {
    // BOTH HALVES, OR THE PAIR ROTATES HALF-WATCHED. kubelet swaps a mount
    // atomically, so a set holding only the certificate still fires on an
    // ordinary rotation — but a deployment that rewrites the key alone would
    // pass unnoticed, and this is the assertion that says so out loud.
    let mount = mount();
    let listener = listener(&mount);
    let config = configuration(&schedule_document());

    let inputs = rotate::watch_set(Some(&listener), &secret_file(&mount), &pool(None), &config);

    assert!(watched(&inputs).contains(&"tls-key.pem".to_string()));
    assert!(watched(&inputs).contains(&"tls.pem".to_string()));
}

/// ADR-0523 for the client CA (card B-U5): a verifying listener READ it at
/// boot, so it is watched; under `off` the listener never reads it, so it is
/// not — a CA named beside `off` restarting the pod on rotation would be a
/// restart for a file nothing uses.
#[test]
fn the_client_ca_is_watched_exactly_when_a_verifying_mode_reads_it() {
    let mount = mount();
    let config = configuration(&schedule_document());

    for (mode, want) in [("required", true), ("optional", true), ("off", false)] {
        let listener = listener_with(&mount, mode);
        let inputs = rotate::watch_set(Some(&listener), &secret_file(&mount), &pool(None), &config);
        assert_eq!(
            watched(&inputs).contains(&"client-ca.pem".to_string()),
            want,
            "clientAuth {mode}: the client CA must be watched exactly when it is read"
        );
    }
}

#[test]
fn the_leaf_is_what_the_expiry_gauge_would_carry_and_never_the_issuer() {
    // cert-manager writes the leaf FIRST and the chain after it. An
    // implementation that parsed the last certificate in the file would report an
    // expiry a decade out — a plausible number, and the wrong one.
    let mount = mount();
    let listener = listener(&mount);
    let config = configuration(&schedule_document());

    let inputs = rotate::watch_set(Some(&listener), &secret_file(&mount), &pool(None), &config);

    assert_eq!(
        inputs.not_after(Presented::Serving),
        Some(LEAF_NOT_AFTER),
        "the served leaf's expiry, not the authority's"
    );
}

#[test]
fn a_cleartext_iam_db_still_watches_its_database_password() {
    // **THE DEPLOYMENT THIS ESTATE ACTUALLY RUNS.** The listener's TLS is opt-in
    // and off by every chart default, so a watch set admitting only transport
    // material would be EMPTY here — and an empty set means `rotate::watch` never
    // resolves and nothing is watched at all.
    //
    // The password is the member with no other signal: it is read once and baked
    // into a pool that outlives every reconnect, so a rotated Secret breaks
    // nothing until some later reconnect, in a pod nobody is looking at.
    let mount = mount();
    let config = configuration(&schedule_document());

    let inputs = rotate::watch_set(None, &secret_file(&mount), &pool(None), &config);

    assert_eq!(watched(&inputs), vec!["password", "shared.yaml"]);
    assert!(
        !inputs.is_empty(),
        "a cleartext deployment must still be watching something"
    );
}

#[test]
fn an_unconfigured_engine_authority_contributes_nothing_rather_than_a_missing_file() {
    // `DB_SSL_CA_FILE` is optional — a deployment trusting the public web roots
    // names none. `Option<&Path>: Material` folds an absent one to nothing, so
    // there is no branch at the call site and no phantom path in the set.
    let mount = mount();
    let config = configuration(&schedule_document());

    let with = rotate::watch_set(
        None,
        &secret_file(&mount),
        &pool(Some(mount.at("db-ca.pem"))),
        &config,
    );
    let without = rotate::watch_set(None, &secret_file(&mount), &pool(None), &config);

    assert_eq!(watched(&with), vec!["db-ca.pem", "password", "shared.yaml"]);
    assert_eq!(watched(&without), vec!["password", "shared.yaml"]);
}

// ---------------------------------------------------------------------------
// THE CHART'S `mountPath` AND THE PATH THIS BINARY ACTUALLY READS MUST AGREE
// (STEP 2A).
//
// `yadgarhq/config`'s README states the safety property by name: "The mount
// path and that constant must agree. They disagree LOUDLY — a mismatch
// produces a refusal naming the path this process looked in." Naming the
// expected path a second time here would agree with itself for ever, so it is
// derived from `Configuration::mounted()` — the exact call `main.rs` makes —
// and a rename inside `yadgar-lifecycle` turns this red instead.
// ---------------------------------------------------------------------------

/// The template this service is deployed from, read at COMPILE TIME so this can
/// run in any environment `cargo test` does.
const DEPLOYMENT: &str = include_str!("../chart/templates/deployment.yaml");

#[test]
fn the_chart_mounts_the_shared_configmap_where_this_binary_looks_for_it() {
    let mounted = Configuration::mounted();
    let shared_dir = mounted
        .path()
        .parent()
        .expect("the mounted document has a parent directory")
        .display()
        .to_string();

    assert!(
        DEPLOYMENT
            .lines()
            .any(|line| line.trim() == format!("mountPath: {shared_dir}")),
        "yadgar_lifecycle::rotate::Configuration::mounted() reads {}, but no volumeMount in \
         this chart's deployment.yaml names {shared_dir} as its mountPath — a pod would exit \
         at boot naming a path this chart never mounts",
        mounted.path().display()
    );
}
