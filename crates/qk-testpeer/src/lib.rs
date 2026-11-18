//! In-process TLS peers for tests. Never used in a shipped binary.
//!
//! Setup failures panic: a test peer that cannot start should fail the test loudly.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, SupportedProtocolVersion};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;

/// A TLS record larger than this is treated as a post-quantum ClientHello.
const LARGE_HELLO_BYTES: usize = 600;

/// Which key-exchange groups the peer accepts.
pub enum Groups {
    PostQuantum,
    Classical,
    Both,
    Only(&'static dyn SupportedKxGroup),
}

/// Which TLS versions the peer accepts.
pub enum Versions {
    Tls13Only,
    Tls12Only,
    Both,
}

/// Which certificate the peer presents. Both are self-signed for `localhost` and `127.0.0.1`.
pub enum Cert {
    SelfSigned,
    Expired,
}

/// What the peer does with a connection.
pub enum Behavior {
    /// Answers any request with 200 and the given `Server` header.
    Http { server_header: Option<&'static str> },
    /// Completes the handshake, then never writes.
    Silent,
    /// First TLS record over 600 bytes: hold the socket open and send nothing. Otherwise `Http`.
    DropLargeClientHello,
    /// First TLS record over 600 bytes: close the connection without a reply. Otherwise `Http`.
    CloseLargeClientHello,
    /// Replies to any hello with a fatal `protocol_version` alert, then closes.
    AlertProtocolVersion,
    /// Writes an SMTP greeting in plaintext; no TLS.
    PlaintextBanner,
    /// Accepts TCP, never reads or writes.
    Hang,
}

pub struct Spec {
    pub groups: Groups,
    pub versions: Versions,
    pub cert: Cert,
    pub behavior: Behavior,
}

impl Default for Spec {
    fn default() -> Self {
        Spec {
            groups: Groups::Both,
            versions: Versions::Both,
            cert: Cert::SelfSigned,
            behavior: Behavior::Http {
                server_header: Some("nginx"),
            },
        }
    }
}

/// A running peer. The listener and every open connection stop when this is dropped.
pub struct Peer {
    pub addr: SocketAddr,
    /// The certificate the peer presents, DER encoded.
    pub cert_der: Vec<u8>,
    task: JoinHandle<()>,
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Clone, Copy)]
enum Mode {
    Http(Option<&'static str>),
    Silent,
    DropLargeClientHello,
    CloseLargeClientHello,
    AlertProtocolVersion,
    PlaintextBanner,
    Hang,
}

/// Start a peer on `127.0.0.1` with an OS-assigned port.
pub async fn spawn(spec: Spec) -> Peer {
    let (config, cert_der) = server_config(&spec);
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let mode = match spec.behavior {
        Behavior::Http { server_header } => Mode::Http(server_header),
        Behavior::Silent => Mode::Silent,
        Behavior::DropLargeClientHello => Mode::DropLargeClientHello,
        Behavior::CloseLargeClientHello => Mode::CloseLargeClientHello,
        Behavior::AlertProtocolVersion => Mode::AlertProtocolVersion,
        Behavior::PlaintextBanner => Mode::PlaintextBanner,
        Behavior::Hang => Mode::Hang,
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            connections.spawn(serve(stream, acceptor.clone(), mode));
        }
    });
    Peer {
        addr,
        cert_der,
        task,
    }
}

fn server_config(spec: &Spec) -> (ServerConfig, Vec<u8>) {
    let post_quantum: [&'static dyn SupportedKxGroup; 4] = [
        kx_group::X25519MLKEM768,
        kx_group::SECP256R1MLKEM768,
        kx_group::MLKEM1024,
        kx_group::MLKEM768,
    ];
    let classical: [&'static dyn SupportedKxGroup; 3] =
        [kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
    let kx_groups = match spec.groups {
        Groups::PostQuantum => post_quantum.to_vec(),
        Groups::Classical => classical.to_vec(),
        Groups::Both => post_quantum.into_iter().chain(classical).collect(),
        Groups::Only(group) => vec![group],
    };
    let versions: &[&'static SupportedProtocolVersion] = match spec.versions {
        Versions::Tls13Only => &[&rustls::version::TLS13],
        Versions::Tls12Only => &[&rustls::version::TLS12],
        Versions::Both => &[&rustls::version::TLS13, &rustls::version::TLS12],
    };
    let provider = CryptoProvider {
        kx_groups,
        ..aws_lc_rs::default_provider()
    };
    let (cert, key) = certificate(&spec.cert);
    let cert_der = cert.as_ref().to_vec();
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    (config, cert_der)
}

fn certificate(kind: &Cert) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params =
        rcgen::CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .unwrap();
    if matches!(kind, Cert::Expired) {
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2020, 1, 2);
    }
    let cert = params.self_signed(&key).unwrap();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    (cert.der().clone(), key_der)
}

async fn serve(mut stream: TcpStream, acceptor: TlsAcceptor, mode: Mode) {
    match mode {
        Mode::Hang => hold(stream).await,
        Mode::PlaintextBanner => {
            let _ = stream.write_all(b"220 mail.example ESMTP\r\n").await;
            let mut sink = [0u8; 1024];
            let _ = stream.read(&mut sink).await;
        }
        Mode::AlertProtocolVersion => {
            let mut sink = [0u8; 4096];
            let _ = stream.read(&mut sink).await;
            let _ = stream
                .write_all(&[0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x46])
                .await;
            let _ = stream.shutdown().await;
        }
        Mode::DropLargeClientHello => {
            if first_record_len(&stream).await > LARGE_HELLO_BYTES {
                hold(stream).await;
            } else {
                serve_tls(stream, acceptor, Mode::Http(Some("nginx"))).await;
            }
        }
        Mode::CloseLargeClientHello => {
            if first_record_len(&stream).await > LARGE_HELLO_BYTES {
                drop(stream);
            } else {
                serve_tls(stream, acceptor, Mode::Http(Some("nginx"))).await;
            }
        }
        Mode::Http(_) | Mode::Silent => serve_tls(stream, acceptor, mode).await,
    }
}

async fn serve_tls(stream: TcpStream, acceptor: TlsAcceptor, mode: Mode) {
    let Ok(mut tls) = acceptor.accept(stream).await else {
        return;
    };
    match mode {
        Mode::Silent => {
            let mut sink = [0u8; 1024];
            while matches!(tls.read(&mut sink).await, Ok(n) if n > 0) {}
            std::future::pending::<()>().await;
        }
        Mode::Http(server_header) => {
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                match tls.read(&mut chunk).await {
                    Ok(n) if n > 0 => request.extend_from_slice(&chunk[..n]),
                    _ => return,
                }
            }
            let server = server_header
                .map(|value| format!("Server: {value}\r\n"))
                .unwrap_or_default();
            let response = format!(
                "HTTP/1.1 200 OK\r\n{server}Content-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = tls.write_all(response.as_bytes()).await;
            let _ = tls.shutdown().await;
        }
        _ => {}
    }
}

/// Length field of the first TLS record, read without consuming it.
async fn first_record_len(stream: &TcpStream) -> usize {
    let mut header = [0u8; 5];
    for _ in 0..200 {
        match stream.peek(&mut header).await {
            Ok(5) => return usize::from(u16::from_be_bytes([header[3], header[4]])),
            Ok(0) | Err(_) => return 0,
            Ok(_) => tokio::time::sleep(Duration::from_millis(5)).await,
        }
    }
    0
}

async fn hold(stream: TcpStream) {
    let _stream = stream;
    std::future::pending::<()>().await;
}
