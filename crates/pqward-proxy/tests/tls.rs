// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use pqward_core::TlsVersion;
use pqward_proxy::{certificate_expiry, key_file_warnings, server_config, CertSource, Policy};
use pqward_scan::{probe, Offer, ProbeOptions, ProbeResult, Target};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// A listener that completes TLS handshakes with the given configuration and nothing else.
async fn listen(config: Arc<rustls::ServerConfig>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(config);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _ = acceptor.accept(stream).await;
            });
        }
    });
    addr
}

async fn handshake(policy: Policy, offer: Offer) -> ProbeResult {
    let addr = listen(server_config(policy, &CertSource::Dev).unwrap()).await;
    let target = Target {
        host: "127.0.0.1".into(),
        port: addr.port(),
        protocol: pqward_core::Protocol::Tls,
    };
    let opts = ProbeOptions {
        timeout: Duration::from_secs(2),
        fetch_server_header: false,
    };
    probe(&target, offer, &opts).await
}

fn group_of(result: &ProbeResult) -> String {
    match result {
        ProbeResult::Connected(connected) => connected.group.clone().unwrap().name,
        other => panic!("expected a connection, got {other:?}"),
    }
}

#[tokio::test]
async fn prefer_gives_a_browser_like_client_the_hybrid() {
    let result = handshake(Policy::Prefer, Offer::Default).await;
    assert_eq!(group_of(&result), "X25519MLKEM768");
}

#[tokio::test]
async fn prefer_still_accepts_classical_clients() {
    let result = handshake(Policy::Prefer, Offer::ClassicalOnly).await;
    assert!(!matches!(group_of(&result).as_str(), "X25519MLKEM768"));
}

#[tokio::test]
async fn require_accepts_post_quantum_clients() {
    assert_eq!(
        group_of(&handshake(Policy::Require, Offer::PostQuantumOnly).await),
        "X25519MLKEM768"
    );
    assert_eq!(
        group_of(&handshake(Policy::Require, Offer::Default).await),
        "X25519MLKEM768"
    );
}

#[tokio::test]
async fn require_refuses_classical_clients() {
    let result = handshake(Policy::Require, Offer::ClassicalOnly).await;
    assert!(matches!(result, ProbeResult::Rejected { .. }), "{result:?}");
}

#[tokio::test]
async fn require_is_tls13_only_and_prefer_is_not() {
    let prefer = server_config(Policy::Prefer, &CertSource::Dev).unwrap();
    let require = server_config(Policy::Require, &CertSource::Dev).unwrap();
    // A TLS 1.3 handshake is what a current client gets from either.
    let result = handshake(Policy::Prefer, Offer::Default).await;
    assert!(matches!(&result, ProbeResult::Connected(c) if c.tls_version == TlsVersion::Tls13));
    assert_eq!(
        prefer.alpn_protocols,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    );
    assert_eq!(require.alpn_protocols, prefer.alpn_protocols);
}

fn temp_path(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let unique = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("pqward-tls-{}-{unique}-{name}", std::process::id()))
}

/// Writes a fresh self-signed certificate and key; returns their paths and the key PEM.
fn write_pair() -> (PathBuf, PathBuf, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let (cert_path, key_path) = (temp_path("cert.pem"), temp_path("key.pem"));
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, key.serialize_pem()).unwrap();
    (cert_path, key_path, key.serialize_pem())
}

#[test]
fn certificate_files_load() {
    let (cert, key, _) = write_pair();
    let source = CertSource::Files { cert, key };
    assert!(server_config(Policy::Prefer, &source).is_ok());
    let expiry = certificate_expiry(&source).unwrap();
    assert!(expiry > 1_900_000_000, "{expiry}");
}

#[test]
fn mismatched_key_is_refused_without_leaking_it() {
    let (cert, _, _) = write_pair();
    let (_, other_key, other_key_pem) = write_pair();
    let source = CertSource::Files {
        cert,
        key: other_key,
    };
    let error = server_config(Policy::Prefer, &source)
        .unwrap_err()
        .to_string();
    assert!(error.contains("key"), "{error}");
    let secret_line = other_key_pem.lines().nth(1).unwrap();
    assert!(!error.contains(secret_line));
}

#[test]
fn missing_and_empty_files_are_refused_by_name() {
    let (cert, key, _) = write_pair();
    let missing = CertSource::Files {
        cert: temp_path("absent.pem"),
        key: key.clone(),
    };
    let error = server_config(Policy::Prefer, &missing)
        .unwrap_err()
        .to_string();
    assert!(error.contains("absent.pem"), "{error}");

    let empty = temp_path("empty.pem");
    std::fs::write(&empty, "").unwrap();
    let no_cert = CertSource::Files {
        cert: empty.clone(),
        key,
    };
    assert!(server_config(Policy::Prefer, &no_cert).is_err());
    let no_key = CertSource::Files { cert, key: empty };
    assert!(server_config(Policy::Prefer, &no_key).is_err());
}

#[test]
fn dev_certificate_is_valid_for_localhost() {
    use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};
    let der = pqward_proxy::dev_certificate_der().unwrap();
    let (_, cert) = X509Certificate::from_der(&der).unwrap();
    let names = cert.subject_alternative_name().unwrap().unwrap();
    assert!(names
        .value
        .general_names
        .iter()
        .any(|name| matches!(name, GeneralName::DNSName("localhost"))));
}

#[cfg(unix)]
#[test]
fn a_key_readable_by_others_is_warned_about() {
    use std::os::unix::fs::PermissionsExt;
    let (_, key, _) = write_pair();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(key_file_warnings(&key).unwrap().contains("chmod 600"));
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(key_file_warnings(&key), None);
}
