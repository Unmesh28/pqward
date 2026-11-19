// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use common::{client, closes_within, negotiated, pki, plain, send_on, tls_connect, Echo};
use pqward_core::{Impersonation, Protection};
use pqward_proxy::{
    start, CertSource, Limits, Mode, Policy, ProxyConfig, Running, Upstream, UpstreamTls,
};
use pqward_scan::{scan_target, ScanOptions, Target};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_65,
};
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn temp_path(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let unique = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "pqward-mtls-{}-{unique}-{name}",
        std::process::id()
    ))
}

/// A certificate and its private key, as files.
#[derive(Clone)]
struct Pair {
    cert: PathBuf,
    key: PathBuf,
}

enum Use {
    Server,
    Client,
}

/// A private authority like the one `pqward pki init` makes.
struct Authority {
    params: CertificateParams,
    key: KeyPair,
    ca: PathBuf,
}

impl Authority {
    fn new() -> Authority {
        let key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, "Test private authority");
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = params.self_signed(&key).unwrap();
        let ca = temp_path("ca.pem");
        std::fs::write(&ca, cert.pem()).unwrap();
        Authority { params, key, ca }
    }

    /// Issue a certificate for `name`, valid from `from_days` to `to_days` from now.
    fn issue_dated(&self, name: &str, usage: Use, from_days: i64, to_days: i64) -> Pair {
        self.issue_between(
            name,
            usage,
            time::Duration::days(from_days),
            time::Duration::days(to_days),
        )
    }

    /// A client certificate that stops being valid `seconds` from now.
    fn issue_for_seconds(&self, name: &str, seconds: i64) -> Pair {
        self.issue_between(
            name,
            Use::Client,
            time::Duration::days(-1),
            time::Duration::seconds(seconds),
        )
    }

    fn issue_between(
        &self,
        name: &str,
        usage: Use,
        from: time::Duration,
        to: time::Duration,
    ) -> Pair {
        let key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
        let mut params =
            CertificateParams::new(vec![name.to_string(), "127.0.0.1".to_string()]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, name);
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now + from;
        params.not_after = now + to;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![match usage {
            Use::Server => ExtendedKeyUsagePurpose::ServerAuth,
            Use::Client => ExtendedKeyUsagePurpose::ClientAuth,
        }];
        let issuer = Issuer::from_params(&self.params, &self.key);
        let cert = params.signed_by(&key, &issuer).unwrap();
        let pair = Pair {
            cert: temp_path("cert.pem"),
            key: temp_path("key.pem"),
        };
        std::fs::write(&pair.cert, cert.pem()).unwrap();
        std::fs::write(&pair.key, key.serialize_pem()).unwrap();
        pair
    }

    fn issue(&self, name: &str, usage: Use) -> Pair {
        self.issue_dated(name, usage, -1, 30)
    }

    fn roots(&self) -> Arc<RootCertStore> {
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(&self.ca).unwrap() {
            roots.add(cert.unwrap()).unwrap();
        }
        Arc::new(roots)
    }

    /// A client that trusts this authority and presents `identity`, if any.
    fn client_tls(&self, identity: Option<&Pair>) -> ClientConfig {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![kx_group::X25519MLKEM768, kx_group::X25519];
        let builder = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(self.roots());
        match identity {
            None => builder.with_no_client_auth(),
            Some(pair) => builder
                .with_client_auth_cert(
                    CertificateDer::pem_file_iter(&pair.cert)
                        .unwrap()
                        .map(Result::unwrap)
                        .collect(),
                    PrivateKeyDer::from_pem_file(&pair.key).unwrap(),
                )
                .unwrap(),
        }
    }
}

/// An inbound proxy with a post-quantum certificate that asks every client for
/// a certificate from `clients`.
fn inbound_config(upstream: SocketAddr, server: &Pair, clients: &Authority) -> ProxyConfig {
    ProxyConfig {
        mode: Mode::Inbound,
        listen: "127.0.0.1:0".parse().unwrap(),
        upstream: Upstream::parse(&format!("http://{upstream}")).unwrap(),
        policy: Policy::Require,
        cert: CertSource::Files {
            cert: server.cert.clone(),
            key: server.key.clone(),
        },
        client_ca: Some(clients.ca.clone()),
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        upstream_tls: UpstreamTls::default(),
        limits: Limits::default(),
    }
}

struct Setup {
    authority: Authority,
    echo: Echo,
    proxy: Running,
}

async fn setup() -> Setup {
    let authority = Authority::new();
    let server = authority.issue("localhost", Use::Server);
    let echo = Echo::start().await;
    let proxy = start(inbound_config(echo.addr, &server, &authority))
        .await
        .unwrap();
    Setup {
        authority,
        echo,
        proxy,
    }
}

async fn status(proxy: SocketAddr, tls: ClientConfig) -> Result<u16, String> {
    send_on(&client(tls, false), proxy, "GET", "/", &[], b"")
        .await
        .map(|reply| reply.status)
}

/// Wait for a counter line to appear: the proxy records a refused handshake a
/// moment after the client has seen its own side finish.
async fn metric_appears(proxy: &Running, line: &str) -> bool {
    for _ in 0..100 {
        if proxy.metrics().render().contains(line) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

const REFUSED_ONCE: &str = "pqward_handshake_failures_total{reason=\"client_cert\"} 1\n";

/// The client was turned away, nothing reached the application, and it was counted.
async fn assert_refused(setup: &Setup, tls: ClientConfig) {
    let result = status(setup.proxy.addr, tls).await;
    assert!(result.is_err(), "served: {result:?}");
    assert!(
        metric_appears(&setup.proxy, REFUSED_ONCE).await,
        "{}",
        setup.proxy.metrics().render()
    );
    assert_eq!(setup.echo.requests.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn a_client_with_a_certificate_from_the_authority_is_served() {
    let setup = setup().await;
    let identity = setup.authority.issue("billing", Use::Client);
    let tls = setup.authority.client_tls(Some(&identity));

    assert_eq!(status(setup.proxy.addr, tls.clone()).await, Ok(200));
    assert_eq!(setup.echo.requests.load(Ordering::Relaxed), 1);

    let stream = tls_connect(setup.proxy.addr, tls).await.unwrap();
    assert_eq!(negotiated(&stream), "X25519MLKEM768");
    let (_, session) = stream.get_ref();
    assert_eq!(
        session.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
}

#[tokio::test]
async fn a_client_without_a_certificate_has_no_request_forwarded() {
    let setup = setup().await;
    let tls = setup.authority.client_tls(None);
    assert_refused(&setup, tls).await;
}

#[tokio::test]
async fn an_expired_client_certificate_is_refused() {
    let setup = setup().await;
    let identity = setup.authority.issue_dated("billing", Use::Client, -30, -1);
    let tls = setup.authority.client_tls(Some(&identity));
    assert_refused(&setup, tls).await;
}

#[tokio::test]
async fn a_client_certificate_that_is_not_valid_yet_is_refused() {
    let setup = setup().await;
    let identity = setup.authority.issue_dated("billing", Use::Client, 2, 30);
    let tls = setup.authority.client_tls(Some(&identity));
    assert_refused(&setup, tls).await;
}

#[tokio::test]
async fn a_client_certificate_from_another_authority_is_refused() {
    let setup = setup().await;
    let other = Authority::new();
    let identity = other.issue("billing", Use::Client);
    let tls = setup.authority.client_tls(Some(&identity));
    assert_refused(&setup, tls).await;
}

#[tokio::test]
async fn a_certificate_issued_for_server_use_is_refused_from_a_client() {
    let setup = setup().await;
    let identity = setup.authority.issue("billing", Use::Server);
    let tls = setup.authority.client_tls(Some(&identity));
    assert_refused(&setup, tls).await;
}

#[tokio::test]
async fn a_self_signed_client_certificate_is_refused() {
    let setup = setup().await;
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = CertificateParams::new(vec!["billing".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let pair = Pair {
        cert: temp_path("self.pem"),
        key: temp_path("self.key"),
    };
    std::fs::write(&pair.cert, cert.pem()).unwrap();
    std::fs::write(&pair.key, key.serialize_pem()).unwrap();
    let tls = setup.authority.client_tls(Some(&pair));
    assert_refused(&setup, tls).await;
}

#[tokio::test]
async fn a_scan_sees_post_quantum_key_exchange_and_a_post_quantum_certificate() {
    let setup = setup().await;
    let target = Target {
        host: "127.0.0.1".to_string(),
        port: setup.proxy.addr.port(),
        protocol: pqward_core::Protocol::Tls,
    };
    let options = ScanOptions {
        timeout: Duration::from_secs(5),
        concurrency: 1,
        probe_classical: true,
    };
    let report = scan_target(&target, &options).await;
    assert_eq!(report.recorded_traffic, Protection::Protected, "{report:?}");
    assert_eq!(report.impersonation, Impersonation::PostQuantum);
    let certificate = report.certificate.unwrap().value;
    assert_eq!(certificate.key_algorithm, "ML-DSA-65");
    assert_eq!(certificate.signature_algorithm, "ML-DSA-65");
}

#[tokio::test]
async fn a_client_that_cannot_check_post_quantum_signatures_is_counted_as_such() {
    let setup = setup().await;
    let identity = setup.authority.issue("billing", Use::Client);
    let mut tls = setup.authority.client_tls(Some(&identity));
    // What an older client looks like: it knows no ML-DSA signature scheme.
    let all = aws_lc_rs::default_provider().signature_verification_algorithms;
    let classical: Vec<_> = all
        .mapping
        .iter()
        .filter(|(scheme, _)| !format!("{scheme:?}").contains("ML_DSA"))
        .copied()
        .collect();
    assert!(classical.len() < all.mapping.len());
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![kx_group::X25519MLKEM768];
    provider.signature_verification_algorithms = WebPkiSupportedAlgorithms {
        all: all.all,
        mapping: Box::leak(classical.into_boxed_slice()),
    };
    tls = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(setup.authority.roots())
        .with_client_cert_resolver(tls.client_auth_cert_resolver.clone());

    assert!(status(setup.proxy.addr, tls).await.is_err());
    let line = "pqward_handshake_failures_total{reason=\"no_shared_signature\"} 1\n";
    assert!(
        metric_appears(&setup.proxy, line).await,
        "{}",
        setup.proxy.metrics().render()
    );
}

/// An outbound proxy whose upstream is `inbound`.
async fn outbound(inbound: &Running, authority: &Authority, identity: Option<&Pair>) -> Running {
    let config = ProxyConfig {
        mode: Mode::Outbound,
        listen: "127.0.0.1:0".parse().unwrap(),
        upstream: Upstream::parse(&format!("https://127.0.0.1:{}", inbound.addr.port())).unwrap(),
        policy: Policy::Require,
        cert: CertSource::None,
        client_ca: None,
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        upstream_tls: UpstreamTls {
            ca: Some(authority.ca.clone()),
            pin: None,
            client_cert: identity.map(|pair| pair.cert.clone()),
            client_key: identity.map(|pair| pair.key.clone()),
        },
        limits: Limits::default(),
    };
    start(config).await.unwrap()
}

const REQUEST: &str = "GET /orders HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

#[tokio::test]
async fn an_outbound_proxy_with_a_certificate_reaches_an_inbound_one_that_requires_it() {
    let setup = setup().await;
    let identity = setup.authority.issue("orders-sidecar", Use::Client);
    let sidecar = outbound(&setup.proxy, &setup.authority, Some(&identity)).await;

    let response = plain(sidecar.addr, REQUEST).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("GET /orders\n"), "{response}");
    assert_eq!(setup.echo.requests.load(Ordering::Relaxed), 1);
    assert_eq!(sidecar.upstream_leg(), "TLS 1.3, X25519MLKEM768, verified");
    // Nothing was refused on the way.
    assert_eq!(setup.proxy.metrics().snapshot().failures, 0);
}

#[tokio::test]
async fn an_outbound_proxy_without_a_certificate_answers_502_and_says_why() {
    let setup = setup().await;
    let sidecar = outbound(&setup.proxy, &setup.authority, None).await;

    // The handshake to the upstream finishes on our side before the upstream has
    // judged our (missing) certificate. The leg must not be called verified.
    assert_eq!(
        sidecar.upstream_leg(),
        "TLS, the upstream refused this proxy as a client"
    );

    let response = plain(sidecar.addr, REQUEST).await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert!(response.contains("client certificate"), "{response}");
    assert_eq!(setup.echo.requests.load(Ordering::Relaxed), 0);
    let metrics = sidecar.metrics().render();
    assert!(
        metrics.contains("pqward_upstream_errors_total{kind=\"client_cert\"} 1\n"),
        "{metrics}"
    );
    // The request's own handshake also finished on our side before the refusal.
    // That must not turn the description into "verified" either.
    assert_eq!(
        sidecar.upstream_leg(),
        "TLS, the upstream refused this proxy as a client"
    );
}

#[tokio::test]
async fn an_outbound_proxy_with_the_wrong_certificate_answers_502() {
    let setup = setup().await;
    let other = Authority::new();
    let identity = other.issue("orders-sidecar", Use::Client);
    let sidecar = outbound(&setup.proxy, &setup.authority, Some(&identity)).await;

    let response = plain(sidecar.addr, REQUEST).await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert_eq!(setup.echo.requests.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn a_reload_picks_up_a_new_authority() {
    let old = Authority::new();
    let new = Authority::new();
    let server = old.issue("localhost", Use::Server);
    let echo = Echo::start().await;
    let config = inbound_config(echo.addr, &server, &old);
    let proxy = start(config.clone()).await.unwrap();
    let old_client = old.issue("billing", Use::Client);
    let new_client = new.issue("billing", Use::Client);

    assert_eq!(
        status(proxy.addr, old.client_tls(Some(&old_client))).await,
        Ok(200)
    );
    assert!(status(proxy.addr, old.client_tls(Some(&new_client)))
        .await
        .is_err());

    let mut reloaded = config;
    reloaded.client_ca = Some(new.ca.clone());
    proxy.reload(&reloaded).unwrap();

    assert_eq!(
        status(proxy.addr, old.client_tls(Some(&new_client))).await,
        Ok(200)
    );
    assert!(status(proxy.addr, old.client_tls(Some(&old_client)))
        .await
        .is_err());
}

#[tokio::test]
async fn a_reload_can_stop_asking_for_client_certificates() {
    let authority = Authority::new();
    let server = authority.issue("localhost", Use::Server);
    let echo = Echo::start().await;
    let config = inbound_config(echo.addr, &server, &authority);
    let proxy = start(config.clone()).await.unwrap();
    assert!(status(proxy.addr, authority.client_tls(None))
        .await
        .is_err());

    let mut reloaded = config;
    reloaded.client_ca = None;
    proxy.reload(&reloaded).unwrap();
    assert_eq!(
        status(proxy.addr, authority.client_tls(None)).await,
        Ok(200)
    );
}

#[tokio::test]
async fn a_reload_with_an_unusable_authority_changes_nothing() {
    let authority = Authority::new();
    let server = authority.issue("localhost", Use::Server);
    let echo = Echo::start().await;
    let config = inbound_config(echo.addr, &server, &authority);
    let proxy = start(config.clone()).await.unwrap();

    let mut reloaded = config;
    reloaded.client_ca = Some(temp_path("nowhere.pem"));
    assert!(proxy.reload(&reloaded).is_err());
    // Still enforcing the authority it started with.
    assert!(status(proxy.addr, authority.client_tls(None))
        .await
        .is_err());
    let identity = authority.issue("billing", Use::Client);
    assert_eq!(
        status(proxy.addr, authority.client_tls(Some(&identity))).await,
        Ok(200)
    );
}

#[tokio::test]
async fn an_authority_file_that_cannot_be_used_stops_the_proxy_from_starting() {
    let authority = Authority::new();
    let server = authority.issue("localhost", Use::Server);
    let echo = Echo::start().await;

    let missing = temp_path("nowhere.pem");
    let empty = temp_path("empty.pem");
    std::fs::write(&empty, "").unwrap();
    let garbage = temp_path("garbage.pem");
    std::fs::write(
        &garbage,
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    )
    .unwrap();

    for path in [missing, empty, garbage] {
        let mut config = inbound_config(echo.addr, &server, &authority);
        config.client_ca = Some(path.clone());
        let Err(error) = start(config).await else {
            panic!("started with {}", path.display());
        };
        assert!(error.to_string().contains("client_ca"), "{error}");
    }
}

#[tokio::test]
async fn a_client_certificate_that_cannot_be_used_stops_the_proxy_from_starting() {
    let setup = setup().await;
    let identity = setup.authority.issue("orders-sidecar", Use::Client);
    let other = setup.authority.issue("someone-else", Use::Client);
    let missing = temp_path("nowhere.pem");

    let cases = [
        (missing.clone(), identity.key.clone(), "client_cert"),
        (identity.cert.clone(), missing, "client_key"),
        // A key that belongs to a different certificate.
        (identity.cert.clone(), other.key.clone(), "client_key"),
    ];
    for (cert, key, named) in cases {
        let config = ProxyConfig {
            mode: Mode::Outbound,
            listen: "127.0.0.1:0".parse().unwrap(),
            upstream: Upstream::parse(&format!("https://127.0.0.1:{}", setup.proxy.addr.port()))
                .unwrap(),
            policy: Policy::Require,
            cert: CertSource::None,
            client_ca: None,
            admin_listen: "127.0.0.1:0".parse().unwrap(),
            upstream_tls: UpstreamTls {
                ca: Some(setup.authority.ca.clone()),
                pin: None,
                client_cert: Some(cert),
                client_key: Some(key),
            },
            limits: Limits::default(),
        };
        let Err(error) = start(config).await else {
            panic!("started");
        };
        let text = error.to_string();
        assert!(text.contains(named), "{text}");
        assert!(!text.contains("PRIVATE KEY"), "{text}");
    }
}

fn config_error(text: &str) -> String {
    ProxyConfig::from_toml(text).unwrap_err().to_string()
}

#[test]
fn the_configuration_file_takes_the_new_keys() {
    let inbound = ProxyConfig::from_toml(
        "version = 1\nupstream = \"http://127.0.0.1:3000\"\ncert = \"a.pem\"\nkey = \"a.key\"\nclient_ca = \"ca.pem\"",
    )
    .unwrap();
    assert_eq!(inbound.client_ca, Some(PathBuf::from("ca.pem")));

    let outbound = ProxyConfig::from_toml(
        "version = 1\nmode = \"outbound\"\nupstream = \"https://orders.internal\"\n[upstream_tls]\nca = \"ca.pem\"\nclient_cert = \"me.pem\"\nclient_key = \"me.key\"",
    )
    .unwrap();
    assert_eq!(
        outbound.upstream_tls.client_cert,
        Some(PathBuf::from("me.pem"))
    );
    assert_eq!(
        outbound.upstream_tls.client_key,
        Some(PathBuf::from("me.key"))
    );
}

#[test]
fn an_inbound_proxy_may_present_a_client_certificate_to_its_upstream() {
    let config = ProxyConfig::from_toml(
        "version = 1\nupstream = \"https://app.internal\"\ndev_cert = true\n[upstream_tls]\nclient_cert = \"me.pem\"\nclient_key = \"me.key\"",
    )
    .unwrap();
    assert!(config.upstream_tls.client_cert.is_some());
}

#[test]
fn client_ca_is_refused_in_outbound_mode() {
    let error = config_error(
        "version = 1\nmode = \"outbound\"\nupstream = \"https://orders.internal\"\nclient_ca = \"ca.pem\"",
    );
    assert!(error.starts_with("client_ca:"), "{error}");
}

#[test]
fn a_client_certificate_needs_its_key_and_the_key_its_certificate() {
    let base = "version = 1\nmode = \"outbound\"\nupstream = \"https://orders.internal\"\n[upstream_tls]\n";
    let error = config_error(&format!("{base}client_cert = \"me.pem\""));
    assert!(error.contains("client_key"), "{error}");
    let error = config_error(&format!("{base}client_key = \"me.key\""));
    assert!(error.contains("client_cert"), "{error}");
}

#[test]
fn a_client_certificate_needs_an_https_upstream() {
    let error = config_error(
        "version = 1\nupstream = \"http://127.0.0.1:3000\"\ndev_cert = true\n[upstream_tls]\nclient_cert = \"me.pem\"\nclient_key = \"me.key\"",
    );
    assert!(error.contains("https://"), "{error}");
}

// ---- A session must not outlive what authenticated it ----

#[tokio::test]
async fn an_expired_certificate_cannot_come_back_by_resuming_an_earlier_session() {
    let setup = setup().await;
    let identity = setup.authority.issue_for_seconds("billing", 3);
    // One configuration, so the second connection has the first one's session
    // tickets and offers to resume.
    let tls = setup.authority.client_tls(Some(&identity));

    assert_eq!(status(setup.proxy.addr, tls.clone()).await, Ok(200));
    tokio::time::sleep(Duration::from_secs(5)).await;

    let later = status(setup.proxy.addr, tls).await;
    assert!(later.is_err(), "served after expiry: {later:?}");
    assert_eq!(setup.echo.requests.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn a_connection_ends_when_the_certificate_that_opened_it_expires() {
    let setup = setup().await;
    let identity = setup.authority.issue_for_seconds("billing", 3);
    let tls = setup.authority.client_tls(Some(&identity));
    let mut stream = tls_connect(setup.proxy.addr, tls).await.unwrap();

    stream
        .write_all(b"GET /first HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut buffer = [0u8; 4096];
    let read = stream.read(&mut buffer).await.unwrap();
    assert!(
        String::from_utf8_lossy(&buffer[..read]).starts_with("HTTP/1.1 200"),
        "the first request should be served"
    );

    // Well inside the 60-second idle limit: only the expiry can close it.
    let closed = closes_within(&mut stream, Duration::from_secs(8)).await;
    assert!(closed.is_some(), "still open after the certificate expired");
}

#[tokio::test]
async fn an_open_connection_does_not_outlive_a_change_of_authority() {
    let old = Authority::new();
    let new = Authority::new();
    let server = old.issue("localhost", Use::Server);
    let echo = Echo::start().await;
    let config = inbound_config(echo.addr, &server, &old);
    let proxy = start(config.clone()).await.unwrap();
    let identity = old.issue("billing", Use::Client);

    let mut stream = tls_connect(proxy.addr, old.client_tls(Some(&identity)))
        .await
        .unwrap();
    stream
        .write_all(b"GET /first HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut buffer = [0u8; 4096];
    let read = stream.read(&mut buffer).await.unwrap();
    assert!(String::from_utf8_lossy(&buffer[..read]).starts_with("HTTP/1.1 200"));

    let mut reloaded = config;
    reloaded.client_ca = Some(new.ca.clone());
    proxy.reload(&reloaded).unwrap();

    // The connection was made on the old authority's word. It is closed, not
    // left to serve whoever holds it.
    let closed = closes_within(&mut stream, Duration::from_secs(5)).await;
    assert!(closed.is_some(), "still open after the authority changed");
    assert_eq!(echo.requests.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn an_open_websocket_does_not_outlive_a_change_of_authority() {
    let old = Authority::new();
    let new = Authority::new();
    let server = old.issue("localhost", Use::Server);
    // An upstream that accepts the upgrade and then just holds the connection.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                let _ = stream.read(&mut buffer).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                    .await;
                while matches!(stream.read(&mut buffer).await, Ok(read) if read > 0) {}
            });
        }
    });
    let config = inbound_config(upstream, &server, &old);
    let proxy = start(config.clone()).await.unwrap();
    let identity = old.issue("billing", Use::Client);

    let mut stream = tls_connect(proxy.addr, old.client_tls(Some(&identity)))
        .await
        .unwrap();
    stream
        .write_all(
            b"GET /socket HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();
    let mut buffer = [0u8; 4096];
    let read = stream.read(&mut buffer).await.unwrap();
    assert!(
        String::from_utf8_lossy(&buffer[..read]).starts_with("HTTP/1.1 101"),
        "{}",
        String::from_utf8_lossy(&buffer[..read])
    );

    let mut reloaded = config;
    reloaded.client_ca = Some(new.ca.clone());
    proxy.reload(&reloaded).unwrap();
    let closed = closes_within(&mut stream, Duration::from_secs(5)).await;
    assert!(
        closed.is_some(),
        "the tunnel is still open after the authority changed"
    );
}

// ---- The default policy enforces it too ----

/// An inbound proxy with a classical server certificate and policy `prefer`,
/// asking clients for a certificate from the classical test authority. Classical
/// on purpose: TLS 1.2 and classical-only clients can complete a handshake with
/// it, so their refusal is about the client certificate and nothing else.
#[tokio::test]
async fn under_prefer_every_kind_of_client_needs_a_certificate() {
    use rustls::pki_types::pem::PemObject;
    let classical = pki();
    let echo = Echo::start().await;
    let mut config = common::config(echo.addr, &classical);
    assert_eq!(config.policy, Policy::Prefer);
    config.client_ca = Some(classical.ca.clone());
    let proxy = start(config).await.unwrap();

    let kinds: [(
        &str,
        Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
        bool,
    ); 3] = [
        ("post-quantum", vec![kx_group::X25519MLKEM768], false),
        ("classical", vec![kx_group::X25519], false),
        ("TLS 1.2", vec![kx_group::X25519], true),
    ];
    for (kind, groups, tls12_only) in kinds {
        let builder = |identity: bool| {
            let mut provider = aws_lc_rs::default_provider();
            provider.kx_groups = groups.clone();
            let versions: &[&rustls::SupportedProtocolVersion] = if tls12_only {
                &[&rustls::version::TLS12]
            } else {
                &[&rustls::version::TLS13]
            };
            let builder = ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(versions)
                .unwrap()
                .with_root_certificates(classical.roots.clone());
            if identity {
                builder
                    .with_client_auth_cert(
                        CertificateDer::pem_file_iter(&classical.cert)
                            .unwrap()
                            .map(Result::unwrap)
                            .collect(),
                        PrivateKeyDer::from_pem_file(&classical.key).unwrap(),
                    )
                    .unwrap()
            } else {
                builder.with_no_client_auth()
            }
        };
        let before = echo.requests.load(Ordering::Relaxed);
        let anonymous = status(proxy.addr, builder(false)).await;
        assert!(
            anonymous.is_err(),
            "{kind} client served without a certificate"
        );
        assert_eq!(echo.requests.load(Ordering::Relaxed), before, "{kind}");
        // And the same kind of client is served once it has one, so the refusal
        // above was about the certificate.
        assert_eq!(status(proxy.addr, builder(true)).await, Ok(200), "{kind}");
    }
}

#[tokio::test]
async fn a_tls_1_2_session_cannot_be_resumed_past_the_certificate_check() {
    use rustls::pki_types::pem::PemObject;
    let classical = pki();
    let echo = Echo::start().await;
    let mut config = common::config(echo.addr, &classical);
    config.client_ca = Some(classical.ca.clone());
    let proxy = start(config).await.unwrap();

    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![kx_group::X25519];
    let tls = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(classical.roots.clone())
        .with_client_auth_cert(
            CertificateDer::pem_file_iter(&classical.cert)
                .unwrap()
                .map(Result::unwrap)
                .collect(),
            PrivateKeyDer::from_pem_file(&classical.key).unwrap(),
        )
        .unwrap();
    for _ in 0..2 {
        let stream = tls_connect(proxy.addr, tls.clone()).await.unwrap();
        let (_, session) = stream.get_ref();
        assert_eq!(
            session.handshake_kind(),
            Some(rustls::HandshakeKind::Full),
            "a resumed session skips the certificate check"
        );
    }
}

// ---- Renewing the certificate the proxy presents ----

#[tokio::test]
async fn a_reload_picks_up_a_renewed_upstream_client_certificate() {
    let setup = setup().await;
    let stranger = Authority::new().issue("orders-sidecar", Use::Client);
    let sidecar = outbound(&setup.proxy, &setup.authority, Some(&stranger)).await;
    let response = plain(sidecar.addr, REQUEST).await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");

    // The same file names, now holding a certificate the upstream accepts.
    let renewed = setup.authority.issue("orders-sidecar", Use::Client);
    std::fs::copy(&renewed.cert, &stranger.cert).unwrap();
    std::fs::copy(&renewed.key, &stranger.key).unwrap();
    let config = ProxyConfig {
        mode: Mode::Outbound,
        listen: "127.0.0.1:0".parse().unwrap(),
        upstream: Upstream::parse(&format!("https://127.0.0.1:{}", setup.proxy.addr.port()))
            .unwrap(),
        policy: Policy::Require,
        cert: CertSource::None,
        client_ca: None,
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        upstream_tls: UpstreamTls {
            ca: Some(setup.authority.ca.clone()),
            pin: None,
            client_cert: Some(stranger.cert.clone()),
            client_key: Some(stranger.key.clone()),
        },
        limits: Limits::default(),
    };
    sidecar.reload(&config).unwrap();

    let response = plain(sidecar.addr, REQUEST).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert_eq!(sidecar.upstream_leg(), "TLS 1.3, X25519MLKEM768, verified");
}

#[tokio::test]
async fn a_reload_with_an_unusable_upstream_certificate_changes_nothing() {
    let setup = setup().await;
    let identity = setup.authority.issue("orders-sidecar", Use::Client);
    let sidecar = outbound(&setup.proxy, &setup.authority, Some(&identity)).await;
    let config = ProxyConfig {
        mode: Mode::Outbound,
        listen: "127.0.0.1:0".parse().unwrap(),
        upstream: Upstream::parse(&format!("https://127.0.0.1:{}", setup.proxy.addr.port()))
            .unwrap(),
        policy: Policy::Require,
        cert: CertSource::None,
        client_ca: None,
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        upstream_tls: UpstreamTls {
            ca: Some(setup.authority.ca.clone()),
            pin: None,
            client_cert: Some(identity.cert.clone()),
            client_key: Some(identity.key.clone()),
        },
        limits: Limits::default(),
    };
    std::fs::write(&identity.key, "not a key").unwrap();
    assert!(sidecar.reload(&config).is_err());
    // Still using the certificate it started with.
    let response = plain(sidecar.addr, REQUEST).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
}

#[tokio::test]
async fn an_inbound_proxy_refused_by_its_upstream_tells_outside_clients_nothing_about_it() {
    let setup = setup().await;
    // A second inbound proxy in front of the first, with no certificate to present.
    let front_pki = pki();
    let mut config = common::config(setup.proxy.addr, &front_pki);
    config.upstream =
        Upstream::parse(&format!("https://127.0.0.1:{}", setup.proxy.addr.port())).unwrap();
    config.upstream_tls.ca = Some(setup.authority.ca.clone());
    let front = start(config).await.unwrap();

    let reply = common::get(front.addr, &front_pki, "/").await;
    assert_eq!(reply.status, 502);
    assert!(
        !reply.text().contains("certificate"),
        "an outside client was told how the inside is set up: {}",
        reply.text()
    );
    // The operator still sees why.
    assert!(front
        .metrics()
        .render()
        .contains("pqward_upstream_errors_total{kind=\"client_cert\"} 1\n"));
}
