// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;

use pqward_core::{Group, TlsVersion};
use pqward_proxy::{serve_admin, Metrics};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

async fn admin() -> (SocketAddr, watch::Sender<bool>) {
    admin_with(true).await
}

async fn admin_with(accepting: bool) -> (SocketAddr, watch::Sender<bool>) {
    let metrics = Arc::new(Metrics::default());
    metrics.handshake(Some(&Group::from_iana(0x11EC)), TlsVersion::Tls13);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = watch::channel(false);
    let accepting = Arc::new(std::sync::atomic::AtomicBool::new(accepting));
    tokio::spawn(serve_admin(listener, metrics, accepting, stopped));
    (addr, stop)
}

async fn raw(addr: SocketAddr, request: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response).await;
    String::from_utf8_lossy(&response).into_owned()
}

fn get(path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: admin\r\nConnection: close\r\n\r\n").into_bytes()
}

#[tokio::test]
async fn healthz_is_ok() {
    let (addr, _stop) = admin().await;
    let response = raw(addr, &get("/healthz")).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.ends_with("ok\n"));
}

#[tokio::test]
async fn metrics_are_served_as_text() {
    let (addr, _stop) = admin().await;
    let response = raw(addr, &get("/metrics")).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.to_lowercase().contains("content-type: text/plain"));
    assert!(response.contains("pqward_handshakes_total{group=\"X25519MLKEM768\""));
}

#[tokio::test]
async fn other_paths_and_methods_are_refused() {
    let (addr, _stop) = admin().await;
    assert!(raw(addr, &get("/config")).await.starts_with("HTTP/1.1 404"));
    let post = b"POST /healthz HTTP/1.1\r\nHost: admin\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi";
    assert!(raw(addr, post).await.starts_with("HTTP/1.1 405"));
}

#[tokio::test]
async fn an_oversized_header_is_refused() {
    let (addr, _stop) = admin().await;
    let request = format!(
        "GET /healthz HTTP/1.1\r\nHost: admin\r\nX-Padding: {}\r\nConnection: close\r\n\r\n",
        "a".repeat(100_000)
    );
    let response = raw(addr, request.as_bytes()).await;
    assert!(
        !response.starts_with("HTTP/1.1 200"),
        "{}",
        &response[..response.len().min(80)]
    );
}

#[tokio::test]
async fn it_stops_when_told() {
    let (addr, stop) = admin().await;
    stop.send(true).unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(TcpStream::connect(addr).await.is_err());
}

#[tokio::test]
async fn healthz_is_unhealthy_when_the_proxy_is_not_accepting() {
    let (addr, _stop) = admin_with(false).await;
    let response = raw(addr, &get("/healthz")).await;
    assert!(response.starts_with("HTTP/1.1 503"), "{response}");
    // Metrics stay available for diagnosis.
    assert!(raw(addr, &get("/metrics"))
        .await
        .starts_with("HTTP/1.1 200"));
}
