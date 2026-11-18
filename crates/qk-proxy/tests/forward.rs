// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use common::{
    client_tls, closes_within, config, get, pki, raw, send, tls_connect, Echo, BIG_BYTES,
};
use http::Version;
use qk_proxy::{start, Policy};
use tokio::net::TcpStream;

#[tokio::test]
async fn get_and_post_pass_through_over_http1() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let proxy = start(config(upstream.addr, &pki)).await.unwrap();

    let reply = get(proxy.addr, &pki, "/hello?x=1").await;
    assert_eq!(reply.status, 200);
    assert_eq!(reply.version, Version::HTTP_11);
    assert!(
        reply.text().starts_with("GET /hello?x=1\n"),
        "{}",
        reply.text()
    );
    assert_eq!(reply.headers["x-upstream"], "echo");

    let reply = send(
        proxy.addr,
        client_tls(&pki, false),
        false,
        "POST",
        "/submit",
        b"payload",
    )
    .await
    .unwrap();
    assert_eq!(reply.status, 200);
    assert!(reply.text().starts_with("POST /submit\n"));
    assert!(reply.text().ends_with("\n\npayload"), "{}", reply.text());
}

#[tokio::test]
async fn get_and_post_pass_through_over_http2() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let proxy = start(config(upstream.addr, &pki)).await.unwrap();

    let reply = send(
        proxy.addr,
        client_tls(&pki, false),
        true,
        "GET",
        "/h2?y=2",
        b"",
    )
    .await
    .unwrap();
    assert_eq!(reply.status, 200);
    assert_eq!(reply.version, Version::HTTP_2);
    assert!(reply.text().starts_with("GET /h2?y=2\n"));
    assert!(reply.text().contains(&format!("\nhost: {}\n", proxy.addr)));

    let reply = send(
        proxy.addr,
        client_tls(&pki, false),
        true,
        "POST",
        "/h2",
        b"two",
    )
    .await
    .unwrap();
    assert!(reply.text().ends_with("\n\ntwo"));
}

#[tokio::test]
async fn forwarding_headers_are_set_and_hop_by_hop_headers_removed() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let proxy = start(config(upstream.addr, &pki)).await.unwrap();
    let request = concat!(
        "GET /headers HTTP/1.1\r\n",
        "Host: shop.example.com\r\n",
        "Connection: close, X-Secret-Hop\r\n",
        "X-Secret-Hop: 1\r\n",
        "Keep-Alive: timeout=5\r\n",
        "TE: trailers\r\n",
        "Proxy-Authorization: Basic abc\r\n",
        "Upgrade: websocket\r\n",
        "X-Forwarded-For: 203.0.113.9\r\n",
        "X-Forwarded-Proto: http\r\n",
        "X-Keep: yes\r\n\r\n"
    );
    let response = raw(proxy.addr, &pki, request.as_bytes()).await;
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    let head = head.to_lowercase();
    assert!(head.starts_with("http/1.1 200"), "{head}");
    assert!(head.contains("x-upstream: echo"));
    assert!(!head.contains("x-hop"), "{head}");

    for expected in [
        "host: shop.example.com\n",
        "x-forwarded-for: 203.0.113.9, 127.0.0.1\n",
        "x-forwarded-proto: https\n",
        "x-forwarded-host: shop.example.com\n",
        "x-keep: yes\n",
    ] {
        assert!(body.contains(expected), "missing {expected:?} in:\n{body}");
    }
    assert!(
        body.contains("\nforwarded: for=127.0.0.1;proto=https;host=shop.example.com\n"),
        "{body}"
    );
    for removed in [
        "x-secret-hop",
        "keep-alive:",
        "\nte:",
        "proxy-authorization",
        "upgrade:",
        "connection:",
        "x-forwarded-proto: http\n",
    ] {
        assert!(!body.contains(removed), "found {removed:?} in:\n{body}");
    }
}

#[tokio::test]
async fn a_large_response_arrives_intact() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let proxy = start(config(upstream.addr, &pki)).await.unwrap();
    let reply = get(proxy.addr, &pki, "/big").await;
    assert_eq!(reply.body.len(), BIG_BYTES);
    assert!(reply.body.iter().all(|&byte| byte == b'q'));
}

#[tokio::test]
async fn a_dead_upstream_is_502_and_the_proxy_recovers_with_it() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let proxy = start(config(upstream.addr, &pki)).await.unwrap();
    assert_eq!(get(proxy.addr, &pki, "/").await.status, 200);

    let upstream_addr = upstream.stop().await;
    let reply = get(proxy.addr, &pki, "/").await;
    assert_eq!(reply.status, 502);
    assert!(reply.text().contains("did not answer"), "{}", reply.text());
    assert!(proxy
        .metrics()
        .render()
        .contains("quantumkit_upstream_errors_total{kind=\"connect\"}"));

    let _restored = Echo::start_on(upstream_addr).await;
    assert_eq!(get(proxy.addr, &pki, "/").await.status, 200);
}

#[tokio::test]
async fn a_silent_upstream_is_504_within_the_timeout() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let mut cfg = config(upstream.addr, &pki);
    cfg.limits.upstream_timeout = Duration::from_secs(1);
    let proxy = start(cfg).await.unwrap();

    let started = std::time::Instant::now();
    let reply = get(proxy.addr, &pki, "/hang").await;
    assert_eq!(reply.status, 504);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    assert!(proxy
        .metrics()
        .render()
        .contains("quantumkit_upstream_errors_total{kind=\"timeout\"} 1"));
    assert_eq!(get(proxy.addr, &pki, "/").await.status, 200);
}

#[tokio::test]
async fn an_oversized_body_is_413_and_never_reaches_the_upstream() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let mut cfg = config(upstream.addr, &pki);
    cfg.limits.max_body_bytes = 10;
    let proxy = start(cfg).await.unwrap();

    let reply = send(
        proxy.addr,
        client_tls(&pki, false),
        false,
        "POST",
        "/",
        b"12345678901",
    )
    .await
    .unwrap();
    assert_eq!(reply.status, 413);
    assert_eq!(upstream.requests.load(Ordering::SeqCst), 0);

    let reply = send(
        proxy.addr,
        client_tls(&pki, false),
        false,
        "POST",
        "/",
        b"1234567890",
    )
    .await
    .unwrap();
    assert_eq!(reply.status, 200);
}

#[tokio::test]
async fn a_client_that_never_starts_tls_is_disconnected() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let mut cfg = config(upstream.addr, &pki);
    cfg.limits.handshake_timeout = Duration::from_secs(1);
    let proxy = start(cfg).await.unwrap();

    let mut stream = TcpStream::connect(proxy.addr).await.unwrap();
    let closed = closes_within(&mut stream, Duration::from_secs(2)).await;
    assert!(closed.is_some(), "connection was still open after 2 s");
    assert!(proxy
        .metrics()
        .render()
        .contains("quantumkit_handshake_failures_total{reason=\"timeout\"} 1"));
}

#[tokio::test]
async fn a_client_that_sends_no_request_is_disconnected() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let mut cfg = config(upstream.addr, &pki);
    cfg.limits.header_timeout = Duration::from_secs(1);
    let proxy = start(cfg).await.unwrap();

    let mut idle = tls_connect(proxy.addr, client_tls(&pki, false))
        .await
        .unwrap();
    assert!(closes_within(&mut idle, Duration::from_secs(2))
        .await
        .is_some());

    // Headers that never finish are cut off too.
    let mut slow = tls_connect(proxy.addr, client_tls(&pki, false))
        .await
        .unwrap();
    tokio::io::AsyncWriteExt::write_all(&mut slow, b"GET / HTTP/1.1\r\nHost: a\r\n")
        .await
        .unwrap();
    assert!(closes_within(&mut slow, Duration::from_secs(2))
        .await
        .is_some());
}

#[tokio::test]
async fn connections_over_the_limit_are_refused_and_counted() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let mut cfg = config(upstream.addr, &pki);
    cfg.limits.max_connections = 2;
    let proxy = start(cfg).await.unwrap();

    let first = tls_connect(proxy.addr, client_tls(&pki, false))
        .await
        .unwrap();
    let _second = tls_connect(proxy.addr, client_tls(&pki, false))
        .await
        .unwrap();
    let third = tls_connect(proxy.addr, client_tls(&pki, false)).await;
    assert!(third.is_err(), "a third connection was accepted");
    assert!(proxy
        .metrics()
        .render()
        .contains("quantumkit_connections_rejected_total 1"));

    drop(first);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(get(proxy.addr, &pki, "/").await.status, 200);
}

#[tokio::test]
async fn metrics_tell_post_quantum_and_classical_clients_apart() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let proxy = start(config(upstream.addr, &pki)).await.unwrap();
    for classical in [false, true] {
        let reply = send(
            proxy.addr,
            client_tls(&pki, classical),
            false,
            "GET",
            "/",
            b"",
        )
        .await
        .unwrap();
        assert_eq!(reply.status, 200);
    }
    let text = proxy.metrics().render();
    assert!(
        text.contains("group=\"X25519MLKEM768\",tls=\"1.3\",post_quantum=\"true\"} 1"),
        "{text}"
    );
    assert!(
        text.contains("group=\"X25519\",tls=\"1.3\",post_quantum=\"false\"} 1"),
        "{text}"
    );
    let snapshot = proxy.metrics().snapshot();
    assert_eq!((snapshot.total, snapshot.classical), (2, 1));
    assert_eq!(proxy.upstream_leg(), "plaintext on loopback");
}

#[tokio::test]
async fn require_turns_classical_clients_away_and_counts_them() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let mut cfg = config(upstream.addr, &pki);
    cfg.policy = Policy::Require;
    let proxy = start(cfg).await.unwrap();

    let classical = send(proxy.addr, client_tls(&pki, true), false, "GET", "/", b"").await;
    assert!(classical.is_err());
    assert_eq!(get(proxy.addr, &pki, "/").await.status, 200);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let text = proxy.metrics().render();
    assert!(
        text.contains("quantumkit_handshake_failures_total{reason=\"no_shared_group\"} 1"),
        "{text}"
    );
    assert_eq!(upstream.requests.load(Ordering::SeqCst), 1);
}
