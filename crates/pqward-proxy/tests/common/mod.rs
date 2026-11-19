//! Shared helpers: a throwaway certificate authority, an echoing upstream, and clients.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Request, Response, Version};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use pqward_proxy::{CertSource, Limits, Policy, ProxyConfig, Upstream, UpstreamTls};
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

pub const BIG_BYTES: usize = 5 * 1024 * 1024;
pub const HUGE_BYTES: usize = 64 * 1024 * 1024;

fn temp_path(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let unique = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "pqward-proxy-{}-{unique}-{name}",
        std::process::id()
    ))
}

/// A private certificate authority and one server certificate it issued.
pub struct Pki {
    pub cert: PathBuf,
    pub key: PathBuf,
    pub ca: PathBuf,
    pub leaf_der: Vec<u8>,
    pub roots: Arc<RootCertStore>,
}

pub fn pki() -> Pki {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "pqward Test CA");
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);

    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf =
        rcgen::CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .unwrap()
            .signed_by(&leaf_key, &issuer)
            .unwrap();

    let (cert, key, ca) = (
        temp_path("cert.pem"),
        temp_path("key.pem"),
        temp_path("ca.pem"),
    );
    std::fs::write(&cert, leaf.pem()).unwrap();
    std::fs::write(&key, leaf_key.serialize_pem()).unwrap();
    std::fs::write(&ca, ca_cert.pem()).unwrap();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_cert.der().to_vec()))
        .unwrap();
    Pki {
        cert,
        key,
        ca,
        leaf_der: leaf.der().to_vec(),
        roots: Arc::new(roots),
    }
}

/// A plain HTTP upstream that echoes what it was sent.
pub struct Echo {
    pub addr: SocketAddr,
    pub requests: Arc<AtomicUsize>,
    /// The most requests that were being handled at the same moment.
    pub peak: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Echo {
    pub async fn start() -> Echo {
        Echo::start_on("127.0.0.1:0".parse().unwrap()).await
    }

    /// An echoing upstream that speaks TLS with the test certificate.
    pub async fn start_tls(pki: &Pki, classical_only: bool) -> Echo {
        Echo::serve(
            "127.0.0.1:0".parse().unwrap(),
            Some(upstream_tls(pki, classical_only)),
        )
        .await
    }

    pub async fn start_on(addr: SocketAddr) -> Echo {
        Echo::serve(addr, None).await
    }

    async fn serve(addr: SocketAddr, tls: Option<tokio_rustls::TlsAcceptor>) -> Echo {
        let mut listener = None;
        for _ in 0..50 {
            match TcpListener::bind(addr).await {
                Ok(bound) => {
                    listener = Some(bound);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
        let listener = listener.expect("could not bind the echo upstream");
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let current = Arc::new(AtomicUsize::new(0));
        let counter = requests.clone();
        let peak_seen = peak.clone();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let counter = counter.clone();
                let (current, peak_seen) = (current.clone(), peak_seen.clone());
                let tls = tls.clone();
                connections.spawn(async move {
                    let service = service_fn(move |request| {
                        let (counter, current, peak_seen) =
                            (counter.clone(), current.clone(), peak_seen.clone());
                        async move {
                            let now = current.fetch_add(1, Ordering::SeqCst) + 1;
                            peak_seen.fetch_max(now, Ordering::SeqCst);
                            let response = echo(request, counter).await;
                            current.fetch_sub(1, Ordering::SeqCst);
                            response
                        }
                    });
                    let http = hyper::server::conn::http1::Builder::new();
                    match tls {
                        None => {
                            let _ = http.serve_connection(TokioIo::new(stream), service).await;
                        }
                        Some(acceptor) => {
                            if let Ok(stream) = acceptor.accept(stream).await {
                                let _ = http.serve_connection(TokioIo::new(stream), service).await;
                            }
                        }
                    }
                });
            }
        });
        Echo {
            addr,
            requests,
            peak,
            task,
        }
    }

    /// Stop listening and drop every open connection.
    pub async fn stop(self) -> SocketAddr {
        self.task.abort();
        let _ = self.task.await;
        self.addr
    }
}

/// A response body that sends one chunk and then never finishes.
struct Stalling(bool);

impl hyper::body::Body for Stalling {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Infallible>>> {
        if self.0 {
            return std::task::Poll::Pending;
        }
        self.0 = true;
        std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(Bytes::from_static(
            b"first chunk\n",
        )))))
    }
}

/// A response body sent a little at a time: `left` chunks, one every 250 ms.
struct Trickle {
    left: u8,
    wait: std::pin::Pin<Box<tokio::time::Sleep>>,
}

impl hyper::body::Body for Trickle {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Infallible>>> {
        if self.left == 0 {
            return std::task::Poll::Ready(None);
        }
        if std::future::Future::poll(self.wait.as_mut(), cx).is_pending() {
            return std::task::Poll::Pending;
        }
        self.left -= 1;
        self.wait = Box::pin(tokio::time::sleep(Duration::from_millis(250)));
        std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(Bytes::from_static(
            b"drip\n",
        )))))
    }
}

type EchoBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

async fn echo(
    request: Request<Incoming>,
    counter: Arc<AtomicUsize>,
) -> Result<Response<EchoBody>, Infallible> {
    counter.fetch_add(1, Ordering::SeqCst);
    let path = request
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_default();
    if path == "/hang" {
        std::future::pending::<()>().await;
    }
    if path == "/slow" {
        tokio::time::sleep(Duration::from_millis(600)).await;
    }
    if path == "/stall-body" {
        return Ok(Response::new(Stalling(false).boxed()));
    }
    if path == "/trickle" {
        let body = Trickle {
            left: 10,
            wait: Box::pin(tokio::time::sleep(Duration::from_millis(250))),
        };
        return Ok(Response::new(body.boxed()));
    }
    let body = if path == "/big" {
        Bytes::from(vec![b'q'; BIG_BYTES])
    } else if path == "/huge" {
        Bytes::from(vec![b'q'; HUGE_BYTES])
    } else {
        let mut text = format!("{} {}\n", request.method(), path);
        for (name, value) in request.headers() {
            text.push_str(&format!("{}: {}\n", name, value.to_str().unwrap_or("?")));
        }
        text.push('\n');
        let mut bytes = text.into_bytes();
        bytes.extend_from_slice(&request.into_body().collect().await.unwrap().to_bytes());
        Bytes::from(bytes)
    };
    let mut response = Response::new(Full::new(body).boxed());
    let headers = response.headers_mut();
    headers.insert("x-upstream", "echo".parse().unwrap());
    headers.insert("x-hop", "yes".parse().unwrap());
    headers.insert("connection", "x-hop".parse().unwrap());
    Ok(response)
}

/// A proxy configuration for tests: ephemeral ports, the test certificate.
pub fn config(upstream: SocketAddr, pki: &Pki) -> ProxyConfig {
    ProxyConfig {
        mode: pqward_proxy::Mode::Inbound,
        listen: "127.0.0.1:0".parse().unwrap(),
        upstream: Upstream::parse(&format!("http://{upstream}")).unwrap(),
        policy: Policy::Prefer,
        cert: CertSource::Files {
            cert: pki.cert.clone(),
            key: pki.key.clone(),
        },
        client_ca: None,
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        upstream_tls: UpstreamTls::default(),
        limits: Limits::default(),
    }
}

/// A TLS client configuration that trusts the test authority.
pub fn client_tls(pki: &Pki, classical_only: bool) -> ClientConfig {
    if classical_only {
        client_tls_with(pki, vec![kx_group::X25519], false)
    } else {
        client_tls_with(pki, vec![kx_group::X25519MLKEM768, kx_group::X25519], false)
    }
}

/// A client that offers exactly these groups, in this order.
pub fn client_tls_with(
    pki: &Pki,
    groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    tls12_only: bool,
) -> ClientConfig {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = groups;
    let versions: &[&rustls::SupportedProtocolVersion] = if tls12_only {
        &[&rustls::version::TLS12]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };
    ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(pki.roots.clone())
        .with_no_client_auth()
}

/// The key-exchange group a finished handshake negotiated, by name.
pub fn negotiated(stream: &TlsStream<TcpStream>) -> String {
    let (_, session) = stream.get_ref();
    let group = session.negotiated_key_exchange_group().unwrap();
    format!("{:?}", group.name())
}

pub struct Reply {
    pub status: u16,
    pub version: Version,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl Reply {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

pub type TestClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>;

/// A client that keeps its connections open between requests.
pub fn client(tls: ClientConfig, http2: bool) -> TestClient {
    let builder = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_only();
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    let connector = if http2 {
        builder.enable_http2().wrap_connector(http)
    } else {
        builder.enable_http1().wrap_connector(http)
    };
    Client::builder(TokioExecutor::new()).build(connector)
}

/// Send one request through a fresh client.
pub async fn send(
    proxy: SocketAddr,
    tls: ClientConfig,
    http2: bool,
    method: &str,
    path: &str,
    body: &'static [u8],
) -> Result<Reply, String> {
    send_on(&client(tls, http2), proxy, method, path, &[], body).await
}

/// Send one request on an existing client, with extra headers.
pub async fn send_on(
    client: &TestClient,
    proxy: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &'static [u8],
) -> Result<Reply, String> {
    let mut request = Request::builder()
        .method(method)
        .uri(format!("https://{proxy}{path}"));
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let request = request.body(Full::new(Bytes::from_static(body))).unwrap();
    let response = client
        .request(request)
        .await
        .map_err(|e| format!("{e:?}"))?;
    let (parts, body) = response.into_parts();
    let body = body.collect().await.map_err(|e| e.to_string())?.to_bytes();
    Ok(Reply {
        status: parts.status.as_u16(),
        version: parts.version,
        headers: parts.headers,
        body,
    })
}

pub async fn get(proxy: SocketAddr, pki: &Pki, path: &str) -> Reply {
    send(proxy, client_tls(pki, false), false, "GET", path, b"")
        .await
        .unwrap()
}

/// Complete a TLS handshake and hand back the raw stream.
pub async fn tls_connect(
    proxy: SocketAddr,
    tls: ClientConfig,
) -> std::io::Result<TlsStream<TcpStream>> {
    let stream = TcpStream::connect(proxy).await?;
    let name = ServerName::try_from("127.0.0.1").unwrap();
    TlsConnector::from(Arc::new(tls))
        .connect(name, stream)
        .await
}

/// Write raw bytes over TLS and read until the server closes.
pub async fn raw(proxy: SocketAddr, pki: &Pki, request: &[u8]) -> String {
    let mut stream = tls_connect(proxy, client_tls(pki, false)).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response).await;
    String::from_utf8_lossy(&response).into_owned()
}

/// How long until the peer closes the stream, or `None` if it is still open at `limit`.
pub async fn closes_within<S: AsyncReadExt + Unpin>(
    stream: &mut S,
    limit: Duration,
) -> Option<Duration> {
    let started = std::time::Instant::now();
    let mut sink = [0u8; 1024];
    let read = tokio::time::timeout(limit, async {
        loop {
            match stream.read(&mut sink).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    })
    .await;
    read.ok().map(|()| started.elapsed())
}

/// Wait until the proxy reports no open client connections, or give up at `limit`.
pub async fn drained_within(proxy: &pqward_proxy::Running, limit: Duration) -> bool {
    let deadline = std::time::Instant::now() + limit;
    while std::time::Instant::now() < deadline {
        if proxy
            .metrics()
            .render()
            .contains("pqward_connections_active 0\n")
        {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

/// A TLS acceptor for an upstream, using the test certificate.
fn upstream_tls(pki: &Pki, classical_only: bool) -> tokio_rustls::TlsAcceptor {
    use rustls::pki_types::pem::PemObject;
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&pki.cert)
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(&pki.key).unwrap();
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = if classical_only {
        vec![kx_group::X25519, kx_group::SECP256R1]
    } else {
        vec![kx_group::X25519MLKEM768, kx_group::X25519]
    };
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

/// One plain HTTP/1.1 request over TCP; returns the whole response as text.
pub async fn plain(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response).await;
    String::from_utf8_lossy(&response).into_owned()
}
