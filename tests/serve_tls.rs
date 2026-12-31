//! The serving TLS seam, proved by real handshakes.
//!
//! **A test that only shows "TLS was configured" passes against the broken
//! version of this change**, so nothing here inspects a `ServerTlsConfig`. Every
//! case stands the real listener up through [`yadgar_iam_db::serve::builder`],
//! dials it, and asserts on whether a request survived the transport.
//!
//! **The configuration travels the whole way.** Each case builds its
//! [`ServerTls`] through this repository's `serve::from_lookup`, so the same
//! reading of `LISTEN_TLS_*` under the chart key `tls` that a deployment
//! performs is what ends up on the wire — not a struct assembled by the test.
//!
//! **CLIENT VERIFICATION IS PROVED THE SAME WAY (card B-U5, ADR-0846).** The
//! listener is `yadgar_lifecycle::serve_tls`'s, and its own suite proves the
//! verifier in depth. What these cases prove is that THIS binary's wiring
//! reaches it: `required` refuses a caller presenting no certificate and
//! accepts one the configured authority signed; `off` asks for nothing. A
//! refusal is asserted at the REQUEST, not the connect — under TLS 1.3 the
//! server reads the client's certificate after the client thinks the handshake
//! is done.
//!
//! **ALPN is verified by consequence, and that is worth stating plainly.** tonic
//! pushes `h2` onto the server's ALPN list itself
//! (`tonic/src/transport/server/service/tls.rs`), and its channel connector
//! REFUSES a connection whose negotiated protocol is not `h2` unless
//! `assume_http2` was asked for — `tonic/src/transport/channel/service/tls.rs`,
//! the `H2NotNegotiated` arm. Nothing here sets `assume_http2`. So a gRPC
//! request that comes back `Unimplemented` over TLS is proof that `h2` was
//! negotiated: without it the client would have refused the connection. No
//! mutation of THIS repository's code can turn that assertion red, because the
//! server's ALPN list is tonic's; the assertion is a guard against a tonic
//! upgrade that drops it, not against a local mistake.
//!
//! CERTIFICATES ARE MINTED PER RUN. A fixture key committed to the repository is
//! a secret committed to the repository, and it expires on a date nobody is
//! watching.
//!
//! NOTE ON `localhost`: it is the one name that resolves without touching
//! `/etc/hosts`, and on this machine it resolves to BOTH `::1` and `127.0.0.1`.
//! `serve` therefore binds every address the name resolves to, on one port, so a
//! client that picks the other one is not talking to a closed port. That is a
//! property of the test rig, not of the service.

use std::collections::HashSet;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier, OnceLock};
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::codegen::{http, Service};
use tonic::transport::{Certificate, ClientTlsConfig, Endpoint, Identity};

use yadgar_iam_db::pb::yadgar::iamdb::v1::iam_db_service_server::IamDbServiceServer;
use yadgar_iam_db::serve::{self, ServeTlsError, ServerTls};
use yadgar_iam_db::service::IamDb;

/// The chart's shipped `server.limits` (ADR-1006), read through the same
/// `serve` seam `main` uses so a typo in a key name fails here too.
fn limits() -> serve::ServerLimits {
    serve::ServerLimits::from_lookup(serve::LISTEN, serve::LIMITS_CHART_KEY, |key| {
        match key {
            "LISTEN_MAX_CONCURRENT_STREAMS" => Some("256"),
            "LISTEN_KEEPALIVE_INTERVAL_SECS" => Some("30"),
            "LISTEN_KEEPALIVE_TIMEOUT_SECS" => Some("10"),
            "LISTEN_MAX_HEADER_LIST_BYTES" => Some("16384"),
            "LISTEN_MAX_CONNECTION_AGE_SECS" => Some("1800"),
            _ => None,
        }
        .map(str::to_string)
    })
    .expect("the chart's shipped limits are inside the library's ranges")
}

/// The name the test certificates are issued for, and the name the rig listens
/// on.
const SERVED_NAME: &str = "localhost";

/// A name NOTHING in `serve.rs` could have chosen for itself, used where the
/// question is whether the certificate on the wire came from the configured
/// FILE rather than from somewhere inside the implementation.
const SENTINEL_NAME: &str = "iam-db-served-this-and-nothing-else.invalid";

/// A certificate authority and one certificate it issued.
struct Pki {
    ca_pem: String,
    cert_pem: String,
    key_pem: String,
}

/// Mint a CA and a server certificate whose ONLY subject alternative name is
/// `san` — a DNS name, with no IP SAN.
fn pki(san: &str) -> Pki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "yadgar-iam-db test authority");
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![san.to_string()]).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.distinguished_name.push(DnType::CommonName, san);
    let cert = params.signed_by(&key, &ca).unwrap();

    Pki {
        ca_pem: ca.pem(),
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    }
}

/// A client authority and one CLIENT certificate it issued — the material a
/// caller presents when this listener verifies its callers.
struct ClientPki {
    ca_pem: String,
    cert_pem: String,
    key_pem: String,
}

/// Mint a client authority and a leaf carrying the `clientAuth` extended key
/// usage, the one a verifying listener accepts.
fn client_pki() -> ClientPki {
    client_pki_named("iam")
}

/// The same, with the leaf's common name chosen by the caller: the field the
/// caller gate reads (ledger 1629, ADR-0972).
fn client_pki_named(common_name: &str) -> ClientPki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "yadgar-iam-db test client authority");
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![common_name.to_string()]).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    let cert = params.signed_by(&key, &ca).unwrap();

    ClientPki {
        ca_pem: ca.pem(),
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    }
}

/// A file that deletes itself, so a certificate and a key can be handed over as
/// PATHS — which is the only shape [`ServerTls`] accepts, and the reason it
/// accepts it (D80).
struct TempPem(PathBuf);

/// One reading of the clock per PROCESS, so two runs that the OS gave the same
/// recycled pid do not name the same files. It varies per run and never within
/// one, which is what leaves [`unique_name`] with exactly one varying part.
fn run_id() -> u128 {
    static RUN: OnceLock<u128> = OnceLock::new();
    *RUN.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    })
}

/// The name of one temporary PEM, unique within this process by CONSTRUCTION.
///
/// **THE CLOCK IS NOT A UNIQUENESS SOURCE ACROSS THREADS, and this is measured
/// on this tree rather than assumed.** The name used to be `pid` plus a fresh
/// nanosecond reading. Every test in this binary shares the pid and they run on
/// threads, so two concurrent calls collide whenever both readings land on the
/// same nanosecond — and then one `TempPem`'s `Drop` deletes a path a sibling
/// test is still reading. A clock is a timestamp, not a nonce (ledger 681).
///
/// The counter is the ONLY part that varies within a run, which is what makes
/// the property assertable rather than merely likely.
fn unique_name() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    format!(
        "yadgar-iam-db-{}-{}-{}.pem",
        std::process::id(),
        run_id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

/// The SEQUENTIAL property, and it is a mutation guard rather than a
/// reproduction — stated plainly because the distinction was measured. It
/// PASSES against the clock-based name this change replaces: same-thread
/// readings advance by tens of nanoseconds and never repeat, so a sequential
/// assertion cannot see the defect.
///
/// MUTATION: replace `fetch_add(1, ..)` with `load(..)` and this fails on every
/// run.
#[test]
fn two_temporary_names_are_never_the_same_name() {
    assert_ne!(unique_name(), unique_name());

    let many: HashSet<String> = (0..1000).map(|_| unique_name()).collect();
    assert_eq!(many.len(), 1000, "1000 names must be 1000 distinct names");
}

/// THE CONCURRENT PROPERTY, which is the one that reproduces the defect, and it
/// is the failing test this fix was written against. Cross-thread readings of
/// `SystemTime::now()` repeat constantly; same-thread ones do not, which is why
/// only a threaded assertion can see it.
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
                (0..PER_THREAD).map(|_| unique_name()).collect::<Vec<_>>()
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

impl TempPem {
    fn with(contents: &str) -> Self {
        let path = std::env::temp_dir().join(unique_name());
        // `create_new`, not `fs::write`. Silence is what made the old collision
        // expensive: two tests shared a path, one deleted it, and the other
        // failed somewhere else entirely — as a missing file, or as a negative
        // fixture that had been overwritten with valid material. If a name is
        // ever reused, this panics and names the file instead.
        let mut file = std::fs::File::options()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap_or_else(|e| panic!("{} already exists or cannot be made: {e}", path.display()));
        file.write_all(contents.as_bytes()).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempPem {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Build the settings the way a DEPLOYMENT builds them — out of the
/// variables — rather than by assembling the struct directly. A test that
/// bypassed `from_lookup` would leave the reading of those names unproven.
fn configured(cert: &Path, key: &Path) -> ServerTls {
    configured_with(cert, key, "off", None)
}

/// The same, with a client-auth mode and, for a verifying one, the client CA.
fn configured_with(cert: &Path, key: &Path, mode: &str, client_ca: Option<&Path>) -> ServerTls {
    let mut vars: Vec<(String, String)> = vec![
        ("LISTEN_TLS_ENABLED".to_string(), "1".to_string()),
        (
            "LISTEN_TLS_CERT_FILE".to_string(),
            cert.display().to_string(),
        ),
        ("LISTEN_TLS_KEY_FILE".to_string(), key.display().to_string()),
        ("LISTEN_TLS_CLIENT_AUTH".to_string(), mode.to_string()),
    ];
    if let Some(ca) = client_ca {
        vars.push((
            "LISTEN_TLS_CLIENT_CA_FILE".to_string(),
            ca.display().to_string(),
        ));
    }
    match serve::from_lookup(move |k| vars.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())) {
        Ok(Some(tls)) => tls,
        _ => panic!("a flag, a certificate, a key and a mode are a complete TLS configuration"),
    }
}

/// The builder's outcome, with a refusal reduced to its kind and the sentence
/// `main` prints. Asserting on those rather than on the error value keeps every
/// message here static (the error enum names certificates and keys).
fn refusal(tls: &ServerTls) -> Option<(&'static str, String)> {
    match serve::builder(Some(tls), &limits()) {
        Ok(_) => None,
        Err(e) => {
            let kind = match &e {
                ServeTlsError::Unreadable { .. } => "unreadable",
                ServeTlsError::Unusable { .. } => "unusable",
                ServeTlsError::ClientCaEmpty { .. } => "client-ca-empty",
                _ => "other",
            };
            Some((kind, serve::refusal(&e)))
        }
    }
}

/// Stand the service's own listener up on every address `SERVED_NAME` resolves
/// to, and return the shared port.
///
/// `Routes::default()` answers every method with `Unimplemented`, which is all
/// that is needed: the question each test asks is whether a request reached the
/// server at all.
async fn serve(tls: Option<&ServerTls>) -> u16 {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((SERVED_NAME, 0))
        .await
        .unwrap()
        .collect();
    assert!(!addrs.is_empty(), "{SERVED_NAME} resolved to nothing");

    let (port, listeners) = bind_one_port_on_every_address(&addrs).await;
    for listener in listeners {
        spawn(listener, tls);
    }

    ready(port).await;
    port
}

/// How many ports to try before giving up on finding one free everywhere. The
/// count is NAMED rather than inlined so the panic below can state it; the
/// number is unchanged, because lowering it is a behaviour change with no
/// measurement behind it.
const BIND_ATTEMPTS: usize = 50;

/// One ephemeral port, bound on EVERY address the name resolves to.
///
/// **THE KERNEL PICKS THE PORT FOR ONE ADDRESS AND PROMISES NOTHING ABOUT THE
/// OTHERS.** Asking for an ephemeral port on `127.0.0.1` and then demanding that
/// same number on `::1` fails whenever a concurrently running test in this
/// binary was handed it there first — `EADDRINUSE` on the second bind, which the
/// old code turned into `.expect(..)`. It is a second, independent race in the
/// same rig, and it was measured firing on this tree, so fixing only the filed
/// defect would have left the suite flaky.
///
/// So the whole SET is acquired before anything is spawned, and a partial
/// acquisition is dropped and retried with a fresh port. Retrying is honest
/// here: the failure is another process holding a number, which the next number
/// does not have.
///
/// **RETRYING IS ONLY HONEST FOR A PORT SOMEBODY ELSE HOLDS.** Every other bind
/// error is permanent, so retrying one spends fifty ports to learn nothing and
/// then blames port exhaustion for it. The case that makes this concrete: on a
/// host with IPv6 disabled where `localhost` still resolves `::1`, every bind on
/// `::1` returns `EADDRNOTAVAIL`. So `AddrInUse` is retried and every other
/// error names the address it happened on — the form `yadgar-dial`'s
/// `tests/common/mod.rs` already carries, which this rig cited as its precedent
/// and then did not adopt (ledger 708).
async fn bind_one_port_on_every_address(addrs: &[SocketAddr]) -> (u16, Vec<TcpListener>) {
    for _ in 0..BIND_ATTEMPTS {
        let first = TcpListener::bind(addrs[0])
            .await
            .unwrap_or_else(|e| panic!("no free port on {}: {e}", addrs[0].ip()));
        let port = first.local_addr().unwrap().port();

        let mut listeners = vec![first];
        for addr in &addrs[1..] {
            match TcpListener::bind(SocketAddr::new(addr.ip(), port)).await {
                Ok(listener) => listeners.push(listener),
                // Dropping `listeners` releases the port on every address it was
                // taken on, so the next attempt starts from nothing held.
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => break,
                Err(e) => panic!("binding {} on port {port}: {e}", addr.ip()),
            }
        }
        if listeners.len() == addrs.len() {
            return (port, listeners);
        }
    }
    panic!(
        "no ephemeral port was free on all {} addresses in {BIND_ATTEMPTS} attempts",
        addrs.len()
    );
}

/// A PERMANENT bind failure on a LATER address names that address, rather than
/// being spent as one of [`BIND_ATTEMPTS`] retries.
///
/// The failure is a real one rather than a mocked one: `192.0.2.0/24` is
/// TEST-NET-1, reserved for documentation and assigned to no interface, so
/// binding it returns `EADDRNOTAVAIL`. Against the `Err(_) => break` this
/// replaces, the case panicked with "no ephemeral port was free on all 2
/// addresses" — port exhaustion, which is the wrong diagnosis and the whole of
/// ledger 708.
#[tokio::test]
#[should_panic(expected = "binding 192.0.2.1")]
async fn a_permanent_failure_on_a_later_address_is_reported_not_retried() {
    let addrs = [
        SocketAddr::from(([127, 0, 0, 1], 0)),
        SocketAddr::from(([192, 0, 2, 1], 0)),
    ];
    bind_one_port_on_every_address(&addrs).await;
}

/// The same property on the FIRST address, which is a SEPARATE path through the
/// same function and the likelier one to meet a disabled address family:
/// `localhost` resolves `::1` AHEAD of `127.0.0.1` on this machine, so a host
/// with IPv6 off fails on `addrs[0]` before the loop is ever reached. That bind
/// used to carry `.expect("an ephemeral port on the first address")`, which
/// named no address and reported the wrong cause just as the loop did.
#[tokio::test]
#[should_panic(expected = "no free port on 192.0.2.1")]
async fn a_permanent_failure_on_the_first_address_is_reported_not_retried() {
    let addrs = [SocketAddr::from(([192, 0, 2, 1], 0))];
    bind_one_port_on_every_address(&addrs).await;
}

fn spawn(listener: TcpListener, tls: Option<&ServerTls>) {
    let mut server = serve::builder(tls, &limits()).expect("a usable certificate and key");
    let router = server.add_routes(tonic::service::Routes::default());
    tokio::spawn(async move {
        let _ = router
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await;
    });
}

/// Wait until the port accepts a TCP connection, rather than sleeping a guessed
/// interval.
async fn ready(port: u16) {
    for _ in 0..200 {
        if tokio::net::TcpStream::connect((SERVED_NAME, port))
            .await
            .is_ok()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the test server never accepted a connection on port {port}");
}

/// Send one gRPC request at `port` and report whether it ARRIVED.
///
/// `Ok` means the transport carried it: the handshake completed and the server
/// answered — with `Unimplemented`, which is a perfectly good answer to this
/// question. `Err` means it never got there, whether the connection or the
/// request is where it stopped.
async fn reach(port: u16, tls: Option<ClientTlsConfig>) -> Result<(), String> {
    let scheme = if tls.is_some() { "https" } else { "http" };
    let mut endpoint = Endpoint::from_shared(format!("{scheme}://{SERVED_NAME}:{port}"))
        .unwrap()
        .connect_timeout(Duration::from_secs(5));
    if let Some(tls) = tls {
        endpoint = endpoint.tls_config(tls).map_err(|e| format!("{e}"))?;
    }
    // LAZY, so there is exactly one place a failure can be observed. An eager
    // `connect` would report a refused handshake from a different call than the
    // one reporting a refused request, and every case here asks the same
    // question of both.
    let mut channel = endpoint.connect_lazy();

    let req = http::Request::builder()
        .version(http::Version::HTTP_2)
        .method("POST")
        .uri(format!(
            "{scheme}://{SERVED_NAME}/yadgar.iamdb.v1.IamDbService/Probe"
        ))
        .header("content-type", "application/grpc")
        .body(tonic::body::Body::empty())
        .unwrap();

    std::future::poll_fn(|cx| channel.poll_ready(cx))
        .await
        .map_err(|e| format!("{e}"))?;
    match tokio::time::timeout(Duration::from_secs(10), channel.call(req)).await {
        Err(_) => Err("the request timed out".to_string()),
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(format!("{e}")),
    }
}

fn trusting(ca_pem: &str, domain: &str) -> ClientTlsConfig {
    ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(ca_pem))
        .domain_name(domain)
}

/// The same client, presenting `client`'s certificate.
fn presenting(ca_pem: &str, client: &ClientPki) -> ClientTlsConfig {
    trusting(ca_pem, SERVED_NAME).identity(Identity::from_pem(&client.cert_pem, &client.key_pem))
}

/// THE PROPERTY THE WHOLE CAR EXISTS FOR: the listener speaks TLS, and a gRPC
/// request crosses it.
///
/// It is also the ALPN assertion. The client refuses any connection that does
/// not negotiate `h2` (`H2NotNegotiated`), and nothing here asks it to assume
/// HTTP/2 — so a server that offered no ALPN, or offered something else, would
/// fail this rather than serve a connection that answers nothing useful.
#[tokio::test]
async fn a_tls_client_reaches_a_server_built_with_tls() {
    let p = pki(SERVED_NAME);
    let cert = TempPem::with(&p.cert_pem);
    let key = TempPem::with(&p.key_pem);
    let port = serve(Some(&configured(cert.path(), key.path()))).await;

    assert_eq!(
        reach(port, Some(trusting(&p.ca_pem, SERVED_NAME))).await,
        Ok(())
    );
}

/// THE OTHER HALF of "it really is TLS". A cleartext client must not reach a
/// TLS listener — otherwise the case above could pass while the server had
/// quietly started in the clear and the client had quietly stopped verifying.
#[tokio::test]
async fn a_cleartext_client_cannot_reach_a_tls_server() {
    let p = pki(SERVED_NAME);
    let cert = TempPem::with(&p.cert_pem);
    let key = TempPem::with(&p.key_pem);
    let port = serve(Some(&configured(cert.path(), key.path()))).await;

    assert!(
        reach(port, None).await.is_err(),
        "cleartext against a TLS listener must fail"
    );
}

/// THE DEFAULT, unchanged. Nothing configured means the plaintext listener this
/// service has always had, and a client that expects one still finds it.
#[tokio::test]
async fn a_cleartext_client_reaches_a_server_built_without_tls() {
    let port = serve(None).await;
    assert_eq!(reach(port, None).await, Ok(()));
}

/// And the default really is plaintext, so the pair above cannot both start
/// passing because everything became TLS.
#[tokio::test]
async fn a_tls_client_cannot_reach_a_server_built_without_tls() {
    let p = pki(SERVED_NAME);
    let port = serve(None).await;

    assert!(
        reach(port, Some(trusting(&p.ca_pem, SERVED_NAME)))
            .await
            .is_err(),
        "TLS against a cleartext listener must fail"
    );
}

/// THE CERTIFICATE ON THE WIRE IS THE ONE AT THE CONFIGURED PATH, proved with a
/// name the implementation could not have chosen: the certificate is issued for
/// a sentinel, the client verifies against that sentinel, and only a server
/// presenting THAT FILE can satisfy it.
#[tokio::test]
async fn the_certificate_served_is_the_one_at_the_configured_path() {
    let p = pki(SENTINEL_NAME);
    let cert = TempPem::with(&p.cert_pem);
    let key = TempPem::with(&p.key_pem);
    let port = serve(Some(&configured(cert.path(), key.path()))).await;

    assert_eq!(
        reach(port, Some(trusting(&p.ca_pem, SENTINEL_NAME))).await,
        Ok(())
    );
}

/// A certificate from an authority the caller does not trust is what an impostor
/// presents. The connection has to fail, which is also what proves the client
/// side of every case above is doing real verification.
#[tokio::test]
async fn a_certificate_from_an_untrusted_authority_is_refused() {
    let served = pki(SERVED_NAME);
    let cert = TempPem::with(&served.cert_pem);
    let key = TempPem::with(&served.key_pem);
    let port = serve(Some(&configured(cert.path(), key.path()))).await;

    // A second authority, which issued nothing the server holds.
    let stranger = pki(SERVED_NAME);
    assert!(
        reach(port, Some(trusting(&stranger.ca_pem, SERVED_NAME)))
            .await
            .is_err(),
        "a certificate signed by an authority that is not trusted must be refused"
    );
}

/// THE FAILURE THAT MUST NOT DEGRADE, in the form an operator actually produces:
/// the mount did not happen, so the path names nothing.
///
/// `builder` must return an error naming the file. It must NOT return a server —
/// a server returned here is a PLAINTEXT listener carrying a TLS configuration
/// that failed, which is the whole defect this car removes.
#[tokio::test]
async fn a_certificate_path_that_cannot_be_read_is_an_error() {
    let missing = std::env::temp_dir().join("yadgar-iam-db-no-such-cert-6a17d4.pem");
    let key = TempPem::with("irrelevant, the certificate is checked first");
    let tls = configured(&missing, key.path());

    let Some((kind, message)) = refusal(&tls) else {
        panic!("a certificate path that does not exist must be refused, not served in cleartext");
    };
    assert_eq!(kind, "unreadable");
    assert!(
        message.contains(
            missing
                .to_str()
                .expect("the temporary directory is valid UTF-8")
        ),
        "the message must name the file the operator has to fix"
    );
}

/// The same for the key, and separately — an operator who mounted one and not
/// the other must be told WHICH.
#[tokio::test]
async fn a_key_path_that_cannot_be_read_is_an_error() {
    let p = pki(SERVED_NAME);
    let cert = TempPem::with(&p.cert_pem);
    let missing = std::env::temp_dir().join("yadgar-iam-db-no-such-key-6a17d4.pem");
    let tls = configured(cert.path(), &missing);

    let Some((kind, message)) = refusal(&tls) else {
        panic!("a key path that does not exist must be refused, not served in cleartext");
    };
    assert_eq!(kind, "unreadable");
    assert!(
        message.contains(missing.to_str().unwrap()) && message.contains("private key"),
        "the message must name the key file the operator has to fix"
    );
}

/// A file that exists and holds no certificate, or no key. Neither is a
/// listener, and neither may come back as one.
#[tokio::test]
async fn a_certificate_or_key_file_with_nothing_in_it_is_an_error() {
    let p = pki(SERVED_NAME);
    let good_cert = TempPem::with(&p.cert_pem);
    let good_key = TempPem::with(&p.key_pem);

    for contents in ["", "\n", "there is nothing PEM in this file\n"] {
        let empty = TempPem::with(contents);
        for tls in [
            configured(empty.path(), good_key.path()),
            configured(good_cert.path(), empty.path()),
        ] {
            assert!(
                refusal(&tls).is_some(),
                "a certificate or key file holding nothing must be refused at boot"
            );
        }
    }
}

/// THE MISMATCH. Two independent authorities, each with its own leaf: the
/// certificate of one paired with the private key of the other. Both files are
/// individually valid PEM, so nothing short of checking them TOGETHER notices.
///
/// AND THE REFUSAL HAS TO SAY WHAT WAS WRONG. tonic's own `Display` is the two
/// words `transport error`; the reason is one `source()` hop down, in rustls's
/// `keys may not be consistent`. `serve::refusal` is the ONE flattener `main`
/// prints a listener refusal through (ledger 590, 733), so asserting it here is
/// asserting what an operator reads. MUTATION: make `serve::refusal` return
/// `e.to_string()` and this goes red.
#[tokio::test]
async fn a_certificate_and_a_key_that_do_not_match_are_refused_naming_the_reason() {
    let one = pki(SERVED_NAME);
    let other = pki(SERVED_NAME);
    let cert = TempPem::with(&one.cert_pem);
    let key = TempPem::with(&other.key_pem);
    let tls = configured(cert.path(), key.path());

    let Some((kind, message)) = refusal(&tls) else {
        panic!("a key that does not match the certificate must be refused at boot");
    };
    assert_eq!(kind, "unusable");
    assert!(
        message.contains(cert.path().to_str().unwrap())
            && message.contains(key.path().to_str().unwrap()),
        "the message must name BOTH files, because either could be the wrong one"
    );
    assert!(
        message.contains("keys may not be consistent"),
        "the message must carry the layer under tonic's `transport error`"
    );
}

// ── CLIENT VERIFICATION, through this binary's wiring (card B-U5) ───────────

/// A listener in `mode`, verifying against `client_ca_pem` when one is given,
/// served on a fresh port. Returns the port and the server authority's PEM.
async fn verifying(mode: &str, client_ca_pem: Option<&str>) -> (u16, String) {
    let p = pki(SERVED_NAME);
    let cert = TempPem::with(&p.cert_pem);
    let key = TempPem::with(&p.key_pem);
    let ca = client_ca_pem.map(TempPem::with);
    let tls = configured_with(
        cert.path(),
        key.path(),
        mode,
        ca.as_ref().map(TempPem::path),
    );
    // `builder` reads every file EAGERLY, so the temporaries may go once the
    // listener is up — which `serve` waits for.
    (serve(Some(&tls)).await, p.ca_pem)
}

/// THE CONTROL THIS CARD ADDS. `required` refuses a caller that presents no
/// certificate — the request never reaches the service.
///
/// MUTATION: build the listener without `client_ca_root` (or with
/// `client_auth_optional(true)` for every mode) and this goes red.
#[tokio::test]
async fn required_refuses_a_caller_presenting_no_certificate() {
    let client = client_pki();
    let (port, server_ca) = verifying("required", Some(&client.ca_pem)).await;

    assert!(
        reach(port, Some(trusting(&server_ca, SERVED_NAME)))
            .await
            .is_err(),
        "a required listener must refuse a caller with no certificate"
    );
}

/// The other half: `required` ACCEPTS a caller whose certificate the
/// configured authority signed. Without it the case above could pass against a
/// listener that refused everybody.
#[tokio::test]
async fn required_accepts_a_caller_signed_by_the_configured_authority() {
    let client = client_pki();
    let (port, server_ca) = verifying("required", Some(&client.ca_pem)).await;

    assert_eq!(
        reach(port, Some(presenting(&server_ca, &client))).await,
        Ok(())
    );
}

/// And the authority is the CONFIGURED one: a caller whose certificate a
/// different authority signed is refused, so the case above is verification,
/// not "any certificate will do".
#[tokio::test]
async fn required_refuses_a_caller_signed_by_another_authority() {
    let client = client_pki();
    let stranger = client_pki();
    let (port, server_ca) = verifying("required", Some(&client.ca_pem)).await;

    assert!(
        reach(port, Some(presenting(&server_ca, &stranger)))
            .await
            .is_err(),
        "a certificate from an authority the listener does not trust must be refused"
    );
}

/// `optional` is a staging step: a caller presenting nothing still gets in.
#[tokio::test]
async fn optional_accepts_a_caller_presenting_no_certificate() {
    let client = client_pki();
    let (port, server_ca) = verifying("optional", Some(&client.ca_pem)).await;

    assert_eq!(
        reach(port, Some(trusting(&server_ca, SERVED_NAME))).await,
        Ok(())
    );
}

/// The other half of `optional`: a caller presenting a certificate the
/// configured authority signed is served. Without it the refusal case below
/// could pass against a listener that turns every presented certificate away.
#[tokio::test]
async fn optional_accepts_a_caller_signed_by_the_configured_authority() {
    let client = client_pki();
    let (port, server_ca) = verifying("optional", Some(&client.ca_pem)).await;

    assert_eq!(
        reach(port, Some(presenting(&server_ca, &client))).await,
        Ok(())
    );
}

/// `optional` waives the demand for a certificate, not the check of one that is
/// presented: a caller whose certificate a FOREIGN authority signed is refused,
/// as under `required`.
///
/// MUTATION: a listener that installs `client_ca_root` only for `required` (so
/// `optional` verifies nothing) turns this red (yaadgaar 620).
#[tokio::test]
async fn optional_refuses_a_caller_signed_by_another_authority() {
    let client = client_pki();
    let stranger = client_pki();
    let (port, server_ca) = verifying("optional", Some(&client.ca_pem)).await;

    assert!(
        reach(port, Some(presenting(&server_ca, &stranger)))
            .await
            .is_err(),
        "an optional listener must refuse a certificate its authority did not sign"
    );
}

/// `off` asks for no certificate, so the caller every hop runs today still
/// reaches the service — the value the chart's `ci/values.yaml` and B-P1's
/// parent fixture state.
#[tokio::test]
async fn off_serves_a_caller_presenting_no_certificate() {
    let (port, server_ca) = verifying("off", None).await;

    assert_eq!(
        reach(port, Some(trusting(&server_ca, SERVED_NAME))).await,
        Ok(())
    );
}

/// A client CA mount that holds nothing refuses at boot naming the path,
/// rather than building a verifier that can accept no one.
#[tokio::test]
async fn an_empty_client_ca_file_is_refused_naming_the_path() {
    let p = pki(SERVED_NAME);
    let cert = TempPem::with(&p.cert_pem);
    let key = TempPem::with(&p.key_pem);
    let ca = TempPem::with("");
    let tls = configured_with(cert.path(), key.path(), "required", Some(ca.path()));

    let Some((kind, message)) = refusal(&tls) else {
        panic!("an empty client CA file must be refused at boot");
    };
    assert_eq!(kind, "client-ca-empty");
    assert!(
        message.contains(ca.path().to_str().unwrap()),
        "the message must name the client CA file"
    );
}

// ---------------------------------------------------------------------------
// THE CALLER GATE, THROUGH THE REAL TRANSPORT (ledger 1629, ADR-0972 (1)).
//
// `tests/caller_gate.rs` proves the gate at the `_as` seam. These cases prove
// the other half: the verified peer chain reaches the handler through tonic, so
// the name the gate reads is the leaf the caller presented. `project` proved
// the same for its own gate.
// ---------------------------------------------------------------------------

/// The listener above, serving the REAL `IamDbService` rather than
/// `Routes::default()`. Its pool points at a closed port, so an admitted call
/// fails on the store and a refused one never gets there.
async fn serve_the_service(tls: &ServerTls) -> u16 {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((SERVED_NAME, 0))
        .await
        .unwrap()
        .collect();
    let (port, listeners) = bind_one_port_on_every_address(&addrs).await;
    for listener in listeners {
        let pool = sqlx::mysql::MySqlPoolOptions::new()
            .acquire_timeout(Duration::from_millis(300))
            .connect_lazy("mysql://gate:gate@127.0.0.1:1/gate")
            .expect("a lazy pool");
        let mut server =
            serve::builder(Some(tls), &limits()).expect("a usable certificate and key");
        let router = server.add_service(IamDbServiceServer::new(IamDb::new(pool)));
        tokio::spawn(async move {
            let _ = router
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await;
        });
    }
    ready(port).await;
    port
}

/// Call `GetKeyIdentity` with an empty request and return the `grpc-status`
/// the server answered with. A refusal is a trailers-only response, so the
/// status is on the headers; `None` means the call was not refused there.
async fn get_key_identity_status(
    port: u16,
    tls: ClientTlsConfig,
) -> Result<Option<String>, String> {
    let mut channel = Endpoint::from_shared(format!("https://{SERVED_NAME}:{port}"))
        .unwrap()
        .connect_timeout(Duration::from_secs(5))
        .tls_config(tls)
        .map_err(|e| format!("{e}"))?
        .connect_lazy();

    // ONE gRPC frame carrying the empty message: no compression, length zero.
    let frame = http_body_util::Full::new(tonic::codegen::Bytes::from_static(&[0, 0, 0, 0, 0]));
    let req = http::Request::builder()
        .version(http::Version::HTTP_2)
        .method("POST")
        .uri(format!(
            "https://{SERVED_NAME}/yadgar.iamdb.v1.IamDbService/GetKeyIdentity"
        ))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(tonic::body::Body::new(frame))
        .unwrap();

    std::future::poll_fn(|cx| channel.poll_ready(cx))
        .await
        .map_err(|e| format!("{e}"))?;
    match tokio::time::timeout(Duration::from_secs(10), channel.call(req)).await {
        Err(_) => Err("the request timed out".to_string()),
        Ok(Err(e)) => Err(format!("{e}")),
        Ok(Ok(resp)) => Ok(resp
            .headers()
            .get("grpc-status")
            .map(|v| v.to_str().unwrap_or("<not ascii>").to_string())),
    }
}

/// `PERMISSION_DENIED`'s wire value.
const PERMISSION_DENIED: &str = "7";

/// A leaf the configured authority signed, naming ANOTHER module, crosses the
/// handshake and is refused by the gate.
#[tokio::test]
async fn a_leaf_naming_another_module_is_refused_by_the_gate_over_tls() {
    let client = client_pki_named("task-caller");
    let p = pki(SERVED_NAME);
    let cert = TempPem::with(&p.cert_pem);
    let key = TempPem::with(&p.key_pem);
    let ca = TempPem::with(&client.ca_pem);
    let tls = configured_with(cert.path(), key.path(), "required", Some(ca.path()));
    let port = serve_the_service(&tls).await;

    assert_eq!(
        get_key_identity_status(port, presenting(&p.ca_pem, &client)).await,
        Ok(Some(PERMISSION_DENIED.to_string()))
    );
}

/// THE POSITIVE CONTROL: `iam`'s leaf passes the gate over the same transport.
/// The call then fails on the closed store, with any code but
/// `PERMISSION_DENIED`.
#[tokio::test]
async fn the_iam_leaf_passes_the_gate_over_tls() {
    let client = client_pki_named(yadgar_iam_db::service::IAM_CALLER);
    let p = pki(SERVED_NAME);
    let cert = TempPem::with(&p.cert_pem);
    let key = TempPem::with(&p.key_pem);
    let ca = TempPem::with(&client.ca_pem);
    let tls = configured_with(cert.path(), key.path(), "required", Some(ca.path()));
    let port = serve_the_service(&tls).await;

    let status = get_key_identity_status(port, presenting(&p.ca_pem, &client)).await;
    assert!(
        matches!(&status, Ok(s) if s.as_deref() != Some(PERMISSION_DENIED)),
        "iam's leaf must pass the gate, got {status:?}"
    );
}

/// `clientAuth: "off"` verifies no leaf, so no name reaches the gate, and the
/// gate refuses (ADR-0972 (1): fail closed).
#[tokio::test]
async fn an_off_listener_hands_the_gate_no_name_and_the_gate_refuses() {
    let p = pki(SERVED_NAME);
    let cert = TempPem::with(&p.cert_pem);
    let key = TempPem::with(&p.key_pem);
    let tls = configured_with(cert.path(), key.path(), "off", None);
    let port = serve_the_service(&tls).await;

    assert_eq!(
        get_key_identity_status(port, trusting(&p.ca_pem, SERVED_NAME)).await,
        Ok(Some(PERMISSION_DENIED.to_string()))
    );
}

// ---------------------------------------------------------------------------
// THE GATE ON EVERY RPC, NOT ONE (yaadgaar #190, ledger 1729).
//
// The cases above prove the transport half on `GetKeyIdentity` only. A trait
// method in `handlers.rs` that hands its `_as` twin anything but the name it
// read off the request — `Some(IAM_CALLER)`, say — passes them, and passes
// `tests/caller_gate.rs` too, because that suite drives the twins and never
// the trait methods. So the case below asks every RPC the contract declares.
// ---------------------------------------------------------------------------

/// The vendored contract this binary is generated from (`build.rs`).
const IAMDB_PROTO: &str = include_str!("../proto/yadgar/iamdb/v1/iamdb.proto");

/// Every RPC `IamDbService` declares, read from the vendored contract, so an
/// RPC added there is asked here with no edit to this file.
///
/// Refuses a streaming RPC rather than skipping it: the single empty frame
/// below is a unary request, and a case that silently left a verb out would be
/// the gap this one closes.
fn iamdb_rpcs() -> Vec<String> {
    let body = IAMDB_PROTO
        .split_once("service IamDbService {")
        .expect("the contract declares `service IamDbService`")
        .1;
    let body = &body[..body.find("\n}").expect("the service block closes")];
    let rpcs: Vec<String> = body
        .lines()
        .map(str::trim)
        .filter_map(|l| l.strip_prefix("rpc "))
        .map(|l| {
            assert!(
                !l.contains("stream "),
                "a streaming RPC needs its own case here: {l}"
            );
            l.split('(').next().unwrap().trim().to_string()
        })
        .collect();
    // The count the whole contract file declares, not the service block alone,
    // so a parse that stops early (a column-0 `}` inside the block) cannot lose
    // RPCs unseen. The contract has one service, so the two counts agree.
    let declared = IAMDB_PROTO
        .lines()
        .filter(|l| l.trim().starts_with("rpc "))
        .count();
    assert_eq!(
        rpcs.len(),
        declared,
        "the RPC list read from the contract lost or gained RPCs: {rpcs:?}"
    );
    assert!(
        rpcs.iter().any(|r| r == "GetKeyIdentity"),
        "the RPC list read from the contract looks wrong: {rpcs:?}"
    );
    rpcs
}

/// Call `rpc` with one empty frame and return the status the server answered
/// in its HEADERS. A refusal by the gate is a trailers-only response, so it is
/// there; `None` means the call was not refused before the body.
async fn rpc_status(
    port: u16,
    tls: ClientTlsConfig,
    rpc: &str,
) -> Result<Option<tonic::Status>, String> {
    let mut channel = Endpoint::from_shared(format!("https://{SERVED_NAME}:{port}"))
        .unwrap()
        .connect_timeout(Duration::from_secs(5))
        .tls_config(tls)
        .map_err(|e| format!("{e}"))?
        .connect_lazy();

    let frame = http_body_util::Full::new(tonic::codegen::Bytes::from_static(&[0, 0, 0, 0, 0]));
    let req = http::Request::builder()
        .version(http::Version::HTTP_2)
        .method("POST")
        .uri(format!(
            "https://{SERVED_NAME}/yadgar.iamdb.v1.IamDbService/{rpc}"
        ))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(tonic::body::Body::new(frame))
        .unwrap();

    std::future::poll_fn(|cx| channel.poll_ready(cx))
        .await
        .map_err(|e| format!("{e}"))?;
    match tokio::time::timeout(Duration::from_secs(10), channel.call(req)).await {
        Err(_) => Err("the request timed out".to_string()),
        Ok(Err(e)) => Err(format!("{e}")),
        Ok(Ok(resp)) => Ok(tonic::Status::from_header_map(resp.headers())),
    }
}

/// Whether `status` is the caller gate's refusal. Matched on the MESSAGE, not
/// on `PERMISSION_DENIED` alone: `CreateEnrolment`'s bootstrap-demand path
/// answers that code too (see `CALLER_REFUSED`'s doc), so the code by itself
/// cannot say the gate refused.
fn is_the_gate(status: &tonic::Status) -> bool {
    status.code() == tonic::Code::PermissionDenied
        && status.message().contains("iam-db admits only iam")
}

/// A listener verifying callers against `client`'s authority, serving the
/// real service.
async fn serve_verifying(client: &ClientPki, p: &Pki) -> (u16, TempPem, TempPem, TempPem) {
    let cert = TempPem::with(&p.cert_pem);
    let key = TempPem::with(&p.key_pem);
    let ca = TempPem::with(&client.ca_pem);
    let tls = configured_with(cert.path(), key.path(), "required", Some(ca.path()));
    (serve_the_service(&tls).await, cert, key, ca)
}

/// A leaf the configured authority signed, naming ANOTHER module, is refused
/// by the gate on EVERY RPC — and the refusal names that leaf, so the name
/// reached the gate from the handshake. The `iam` leaf is refused by the gate
/// on none of them: the positive control, without which a server refusing
/// everything would pass. An admitted call then fails on the closed store, or
/// on its own validation, with anything but the gate's refusal.
#[tokio::test]
async fn every_rpc_refuses_a_leaf_naming_another_module_and_admits_iam_s() {
    let p = pki(SERVED_NAME);
    let other = client_pki_named("task-caller");
    let iam = client_pki_named(yadgar_iam_db::service::IAM_CALLER);
    let (other_port, _o1, _o2, _o3) = serve_verifying(&other, &p).await;
    let (iam_port, _i1, _i2, _i3) = serve_verifying(&iam, &p).await;

    let mut failures = Vec::new();
    for rpc in iamdb_rpcs() {
        match rpc_status(other_port, presenting(&p.ca_pem, &other), &rpc).await {
            Ok(Some(s)) if is_the_gate(&s) && s.message().contains("\"task-caller\"") => {}
            got => failures.push(format!(
                "{rpc}: the gate did not refuse task-caller: {got:?}"
            )),
        }
        match rpc_status(iam_port, presenting(&p.ca_pem, &iam), &rpc).await {
            Ok(Some(s)) if is_the_gate(&s) => {
                failures.push(format!("{rpc}: the gate refused iam-caller: {s:?}"))
            }
            Ok(_) => {}
            Err(e) => failures.push(format!("{rpc}: iam-caller got no answer: {e}")),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
