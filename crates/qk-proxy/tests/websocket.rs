// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{client_tls, closes_within, config, drained_within, pki, tls_connect, Pki};
use qk_proxy::{start, Running};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

/// An upstream that accepts an upgrade and then echoes every byte it is sent.
/// A request for `/no-upgrade` gets an ordinary 200 instead.
struct Upgrader {
    addr: SocketAddr,
    /// The head of the last request received.
    head: Arc<Mutex<String>>,
}

async fn upgrader() -> Upgrader {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let head = Arc::new(Mutex::new(String::new()));
    let seen = head.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let seen = seen.clone();
            tokio::spawn(async move {
                let request = read_head(&mut stream).await;
                *seen.lock().unwrap() = request.to_lowercase();
                if request.starts_with("GET /no-upgrade") {
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nplain\n")
                        .await;
                    return;
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
                    )
                    .await;
                let mut buffer = [0u8; 4096];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(read) if read > 0 => {
                            if stream.write_all(&buffer[..read]).await.is_err() {
                                return;
                            }
                        }
                        _ => return,
                    }
                }
            });
        }
    });
    Upgrader { addr, head }
}

/// Read up to and including the blank line that ends an HTTP head.
async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte).await {
            Ok(1) => head.push(byte[0]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&head).into_owned()
}

const UPGRADE: &[u8] = b"GET /ws HTTP/1.1\r\nHost: chat.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";

async fn open_tunnel(proxy: &Running, pki: &Pki) -> impl AsyncRead + AsyncWrite + Unpin {
    let mut stream = tls_connect(proxy.addr, client_tls(pki, false))
        .await
        .unwrap();
    stream.write_all(UPGRADE).await.unwrap();
    let head = read_head(&mut stream).await.to_lowercase();
    assert!(head.starts_with("http/1.1 101"), "{head}");
    assert!(head.contains("upgrade: websocket"), "{head}");
    assert!(head.contains("connection: upgrade"), "{head}");
    assert!(
        head.contains("sec-websocket-accept: s3pplmbitxaq9kygzzhzrbk+xoo="),
        "{head}"
    );
    stream
}

#[tokio::test]
async fn an_upgrade_is_tunnelled_and_bytes_flow_both_ways_unchanged() {
    let (pki, upstream) = (pki(), upgrader().await);
    let proxy = start(config(upstream.addr, &pki)).await.unwrap();
    let mut tunnel = open_tunnel(&proxy, &pki).await;

    let seen = upstream.head.lock().unwrap().clone();
    for expected in [
        "get /ws http/1.1",
        "upgrade: websocket",
        "connection: upgrade",
        "sec-websocket-key: dghlihnhbxbszsbub25jzq==",
        "sec-websocket-version: 13",
        "host: chat.example",
        "x-forwarded-for: 127.0.0.1",
    ] {
        assert!(seen.contains(expected), "missing {expected:?} in {seen}");
    }

    for message in [
        &b"ping-1"[..],
        &[0x00, 0xff, 0x81, 0x7e, 0x0d, 0x0a],
        &[b'z'; 70_000],
    ] {
        tunnel.write_all(message).await.unwrap();
        let mut echoed = vec![0u8; message.len()];
        tunnel.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, message);
    }
}

#[tokio::test]
async fn an_upstream_that_declines_the_upgrade_is_relayed_as_an_ordinary_response() {
    let (pki, upstream) = (pki(), upgrader().await);
    let proxy = start(config(upstream.addr, &pki)).await.unwrap();
    let mut stream = tls_connect(proxy.addr, client_tls(&pki, false))
        .await
        .unwrap();
    stream
        .write_all(b"GET /no-upgrade HTTP/1.1\r\nHost: a\r\nConnection: Upgrade, close\r\nUpgrade: websocket\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response).await;
    let response = String::from_utf8_lossy(&response);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.ends_with("plain\n"), "{response}");
    assert!(proxy
        .metrics()
        .render()
        .contains("quantumkit_tunnels_active 0\n"));
}

#[tokio::test]
async fn a_tunnel_keeps_its_connection_slot_until_it_closes() {
    let (pki, upstream) = (pki(), upgrader().await);
    let proxy = start(config(upstream.addr, &pki)).await.unwrap();
    let mut tunnel = open_tunnel(&proxy, &pki).await;
    tunnel.write_all(b"x").await.unwrap();
    let mut one = [0u8; 1];
    tunnel.read_exact(&mut one).await.unwrap();

    let metrics = proxy.metrics().render();
    assert!(
        metrics.contains("quantumkit_connections_active 1\n"),
        "{metrics}"
    );
    assert!(
        metrics.contains("quantumkit_tunnels_active 1\n"),
        "{metrics}"
    );

    drop(tunnel);
    assert!(drained_within(&proxy, Duration::from_secs(2)).await);
    assert!(proxy
        .metrics()
        .render()
        .contains("quantumkit_tunnels_active 0\n"));
}

#[tokio::test]
async fn a_quiet_tunnel_is_closed_at_its_idle_limit() {
    let (pki, upstream) = (pki(), upgrader().await);
    let mut cfg = config(upstream.addr, &pki);
    cfg.limits.tunnel_idle_timeout = Duration::from_secs(1);
    let proxy = start(cfg).await.unwrap();
    let mut tunnel = open_tunnel(&proxy, &pki).await;

    let closed = closes_within(&mut tunnel, Duration::from_millis(2500)).await;
    assert!(closed.is_some(), "the quiet tunnel was still open");
    assert!(closed.unwrap() >= Duration::from_millis(900), "{closed:?}");
    assert!(drained_within(&proxy, Duration::from_secs(2)).await);
}

#[tokio::test]
async fn a_busy_tunnel_outlives_the_ordinary_idle_limit() {
    let (pki, upstream) = (pki(), upgrader().await);
    let mut cfg = config(upstream.addr, &pki);
    cfg.limits.idle_timeout = Duration::from_secs(1);
    let proxy = start(cfg).await.unwrap();
    let mut tunnel = open_tunnel(&proxy, &pki).await;

    // Three seconds of occasional traffic: longer than the request idle limit.
    for round in 0..6u8 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        tunnel.write_all(&[round]).await.unwrap();
        let mut echoed = [0u8; 1];
        tunnel.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed[0], round);
    }
}

#[tokio::test]
async fn shutdown_closes_open_tunnels() {
    let (pki, upstream) = (pki(), upgrader().await);
    let proxy = start(config(upstream.addr, &pki)).await.unwrap();
    let mut tunnel = open_tunnel(&proxy, &pki).await;

    let started = std::time::Instant::now();
    proxy.shutdown().await;
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    assert!(closes_within(&mut tunnel, Duration::from_secs(2))
        .await
        .is_some());
}

#[tokio::test]
async fn only_websocket_upgrades_are_tunnelled() {
    let (pki, upstream) = (pki(), upgrader().await);
    let proxy = start(config(upstream.addr, &pki)).await.unwrap();
    let mut stream = tls_connect(proxy.addr, client_tls(&pki, false))
        .await
        .unwrap();
    // An attempt to switch the connection to cleartext HTTP/2.
    stream
        .write_all(b"GET /h2c HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\n\r\n")
        .await
        .unwrap();
    let _ = read_head(&mut stream).await;

    let seen = upstream.head.lock().unwrap().clone();
    assert!(seen.starts_with("get /h2c http/1.1"), "{seen}");
    for forbidden in ["upgrade:", "http2-settings", "connection: upgrade"] {
        assert!(
            !seen.contains(forbidden),
            "{forbidden} reached the upstream: {seen}"
        );
    }
    assert!(proxy
        .metrics()
        .render()
        .contains("quantumkit_tunnels_active 0\n"));
}
