// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use common::{
    client, client_tls, client_tls_with, closes_within, config, drained_within, get, negotiated,
    pki, raw, send, send_on, tls_connect, Echo, BIG_BYTES,
};
use http::Version;
use qk_proxy::{start, Policy};
use rustls::crypto::aws_lc_rs::kx_group;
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
        "X-Forwarded-Port: 80\r\n",
        "X-Forwarded-Ssl: off\r\n",
        "X-Real-IP: 6.6.6.6\r\n",
        "Forwarded: for=6.6.6.6;proto=http\r\n",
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
        "x-forwarded-for: 127.0.0.1\n",
        "x-real-ip: 127.0.0.1\n",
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
        "203.0.113.9",
        "6.6.6.6",
        "x-forwarded-port",
        "x-forwarded-ssl",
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

#[tokio::test]
async fn a_client_that_lists_classical_first_still_gets_the_hybrid() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let proxy = start(config(upstream.addr, &pki)).await.unwrap();
    for groups in [
        vec![kx_group::X25519, kx_group::X25519MLKEM768],
        vec![
            kx_group::SECP256R1,
            kx_group::X25519MLKEM768,
            kx_group::X25519,
        ],
        vec![kx_group::X25519, kx_group::SECP256R1MLKEM768],
    ] {
        let stream = tls_connect(proxy.addr, client_tls_with(&pki, groups, false))
            .await
            .unwrap();
        assert!(
            negotiated(&stream).contains("MLKEM768"),
            "{}",
            negotiated(&stream)
        );
    }
    // A client with nothing post-quantum to offer is still served under `prefer`.
    let stream = tls_connect(proxy.addr, client_tls(&pki, true))
        .await
        .unwrap();
    assert_eq!(negotiated(&stream), "X25519");
    // The server records a handshake just after the client sees it finish.
    for _ in 0..40 {
        if proxy.metrics().snapshot().total == 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let counts = proxy.metrics().snapshot();
    assert_eq!((counts.total, counts.classical), (4, 1));
}

#[tokio::test]
async fn tls12_clients_are_served_under_prefer_and_refused_under_require() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let tls12 = || client_tls_with(&pki, vec![kx_group::X25519, kx_group::SECP256R1], true);

    let prefer = start(config(upstream.addr, &pki)).await.unwrap();
    let reply = send(prefer.addr, tls12(), false, "GET", "/", b"")
        .await
        .unwrap();
    assert_eq!(reply.status, 200);
    assert!(prefer
        .metrics()
        .render()
        .contains("tls=\"1.2\",post_quantum=\"false\"} 1"));

    let mut cfg = config(upstream.addr, &pki);
    cfg.policy = Policy::Require;
    let require = start(cfg).await.unwrap();
    assert!(send(require.addr, tls12(), false, "GET", "/", b"")
        .await
        .is_err());
}

#[tokio::test]
async fn request_targets_that_are_not_paths_are_refused() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let proxy = start(config(upstream.addr, &pki)).await.unwrap();
    for request in [
        "OPTIONS * HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
        "POST * HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
        "CONNECT 127.0.0.1:80 HTTP/1.1\r\nHost: 127.0.0.1:80\r\nConnection: close\r\n\r\n",
    ] {
        let response = raw(proxy.addr, &pki, request.as_bytes()).await;
        assert!(
            response.starts_with("HTTP/1.1 400"),
            "{request:?} -> {response:?}"
        );
    }
    assert_eq!(upstream.requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn ambiguous_host_headers_are_refused() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let proxy = start(config(upstream.addr, &pki)).await.unwrap();
    let two = "GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\nConnection: close\r\n\r\n";
    assert!(raw(proxy.addr, &pki, two.as_bytes())
        .await
        .starts_with("HTTP/1.1 400"));
    let odd = b"GET / HTTP/1.1\r\nHost: a\xffb\r\nConnection: close\r\n\r\n";
    assert!(raw(proxy.addr, &pki, odd).await.starts_with("HTTP/1.1 400"));
    assert_eq!(upstream.requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn cookies_split_by_http2_are_joined_for_the_upstream() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let proxy = start(config(upstream.addr, &pki)).await.unwrap();
    let h2 = client(client_tls(&pki, false), true);
    let reply = send_on(
        &h2,
        proxy.addr,
        "GET",
        "/",
        &[("cookie", "a=1"), ("cookie", "b=2")],
        b"",
    )
    .await
    .unwrap();
    assert!(
        reply.text().contains("\ncookie: a=1; b=2\n"),
        "{}",
        reply.text()
    );
    assert_eq!(reply.text().matches("\ncookie:").count(), 1);
}

#[tokio::test]
async fn an_idle_connection_gives_its_slot_back() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let mut cfg = config(upstream.addr, &pki);
    cfg.limits.idle_timeout = Duration::from_secs(1);
    let proxy = start(cfg).await.unwrap();

    // HTTP/2 and HTTP/1.1 clients that made one request and keep the connection open.
    let h2 = client(client_tls(&pki, false), true);
    let h1 = client(client_tls(&pki, false), false);
    assert_eq!(
        send_on(&h2, proxy.addr, "GET", "/", &[], b"")
            .await
            .unwrap()
            .status,
        200
    );
    assert_eq!(
        send_on(&h1, proxy.addr, "GET", "/", &[], b"")
            .await
            .unwrap()
            .status,
        200
    );
    assert!(proxy
        .metrics()
        .render()
        .contains("quantumkit_connections_active 2\n"));

    assert!(
        drained_within(&proxy, Duration::from_millis(2500)).await,
        "idle connections were kept"
    );
    // The clients themselves are still alive and simply reconnect.
    assert_eq!(
        send_on(&h2, proxy.addr, "GET", "/", &[], b"")
            .await
            .unwrap()
            .status,
        200
    );
}

#[tokio::test]
async fn a_client_that_stops_reading_is_dropped() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let mut cfg = config(upstream.addr, &pki);
    cfg.limits.idle_timeout = Duration::from_secs(1);
    cfg.limits.upstream_timeout = Duration::from_secs(1);
    let proxy = start(cfg).await.unwrap();

    let mut stream = tls_connect(proxy.addr, client_tls(&pki, false))
        .await
        .unwrap();
    tokio::io::AsyncWriteExt::write_all(&mut stream, b"GET /huge HTTP/1.1\r\nHost: a\r\n\r\n")
        .await
        .unwrap();
    // Never read the 64 MiB answer.
    assert!(
        drained_within(&proxy, Duration::from_secs(4)).await,
        "a stalled reader kept its slot"
    );
    drop(stream);
}

#[tokio::test]
async fn an_upstream_that_stalls_mid_body_does_not_hold_the_client_forever() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let mut cfg = config(upstream.addr, &pki);
    cfg.limits.idle_timeout = Duration::from_secs(1);
    cfg.limits.upstream_timeout = Duration::from_secs(1);
    let proxy = start(cfg).await.unwrap();

    let mut stream = tls_connect(proxy.addr, client_tls(&pki, false))
        .await
        .unwrap();
    tokio::io::AsyncWriteExt::write_all(
        &mut stream,
        b"GET /stall-body HTTP/1.1\r\nHost: a\r\n\r\n",
    )
    .await
    .unwrap();
    let closed = closes_within(&mut stream, Duration::from_secs(4)).await;
    assert!(closed.is_some(), "the connection was still open after 4 s");
}

#[tokio::test]
async fn a_slow_upload_that_keeps_moving_is_not_cut_off() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let mut cfg = config(upstream.addr, &pki);
    cfg.limits.upstream_timeout = Duration::from_secs(1);
    let proxy = start(cfg).await.unwrap();

    let mut stream = tls_connect(proxy.addr, client_tls(&pki, false))
        .await
        .unwrap();
    let head =
        b"POST /upload HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nConnection: close\r\n\r\n";
    tokio::io::AsyncWriteExt::write_all(&mut stream, head)
        .await
        .unwrap();
    for byte in b"hello" {
        tokio::time::sleep(Duration::from_millis(500)).await;
        tokio::io::AsyncWriteExt::write_all(&mut stream, &[*byte])
            .await
            .unwrap();
    }
    let mut response = Vec::new();
    let _ = tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut response).await;
    let response = String::from_utf8_lossy(&response);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.ends_with("\n\nhello"), "{response}");
}

#[tokio::test]
async fn one_connection_cannot_flood_the_upstream() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let mut cfg = config(upstream.addr, &pki);
    cfg.limits.max_in_flight = 2;
    let proxy = start(cfg).await.unwrap();

    let h2 = client(client_tls(&pki, false), true);
    // Open the connection first so the six requests below share it.
    assert_eq!(
        send_on(&h2, proxy.addr, "GET", "/", &[], b"")
            .await
            .unwrap()
            .status,
        200
    );
    let mut requests = tokio::task::JoinSet::new();
    for _ in 0..6 {
        let (h2, addr) = (h2.clone(), proxy.addr);
        requests.spawn(async move {
            send_on(&h2, addr, "GET", "/slow", &[], b"")
                .await
                .unwrap()
                .status
        });
    }
    let mut statuses = requests.join_all().await;
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 200, 503, 503, 503, 503]);
    assert!(upstream.peak.load(Ordering::SeqCst) <= 2);
    assert!(proxy
        .metrics()
        .render()
        .contains("quantumkit_requests_shed_total 4\n"));
}

#[tokio::test]
async fn a_response_that_is_still_being_sent_does_not_count_as_idle() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let mut cfg = config(upstream.addr, &pki);
    cfg.limits.idle_timeout = Duration::from_secs(1);
    let proxy = start(cfg).await.unwrap();

    // A 2.5 s response on an HTTP/2 connection, then another request straight after.
    let h2 = client(client_tls(&pki, false), true);
    let slow = send_on(&h2, proxy.addr, "GET", "/trickle", &[], b"")
        .await
        .unwrap();
    assert_eq!(slow.body.len(), 50);
    assert_eq!(
        send_on(&h2, proxy.addr, "GET", "/", &[], b"")
            .await
            .unwrap()
            .status,
        200
    );

    // Both went over the one connection: the proxy never started closing it.
    assert_eq!(proxy.metrics().snapshot().total, 1);
}
