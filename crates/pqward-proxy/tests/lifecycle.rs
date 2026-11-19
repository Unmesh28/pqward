// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use common::{client_tls, config, get, pki, send, tls_connect, Echo};
use pqward_proxy::{start, CertSource, Policy, Upstream};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

#[tokio::test]
async fn a_request_in_flight_finishes_and_new_connections_are_refused() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let proxy = start(config(upstream.addr, &pki)).await.unwrap();
    let addr = proxy.addr;

    let tls = client_tls(&pki, false);
    let in_flight = tokio::spawn(async move { send(addr, tls, false, "GET", "/slow", b"").await });
    tokio::time::sleep(Duration::from_millis(150)).await;
    proxy.shutdown().await;

    let reply = in_flight.await.unwrap().unwrap();
    assert_eq!(reply.status, 200);
    assert!(TcpStream::connect(addr).await.is_err());
}

#[tokio::test]
async fn shutdown_does_not_wait_forever_for_a_stuck_client() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let mut cfg = config(upstream.addr, &pki);
    cfg.limits.shutdown_grace = Duration::from_secs(1);
    let proxy = start(cfg).await.unwrap();

    // A request whose body never arrives.
    let mut stuck = tls_connect(proxy.addr, client_tls(&pki, false))
        .await
        .unwrap();
    stuck
        .write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    let started = Instant::now();
    proxy.shutdown().await;
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
}

async fn served_leaf(addr: std::net::SocketAddr, tls: rustls::ClientConfig) -> Option<Vec<u8>> {
    let stream = tls_connect(addr, tls).await.ok()?;
    let (_, session) = stream.get_ref();
    Some(session.peer_certificates()?.first()?.as_ref().to_vec())
}

#[tokio::test]
async fn reload_serves_a_new_certificate_to_new_connections() {
    let (old, new, upstream) = (pki(), pki(), Echo::start().await);
    let cfg = config(upstream.addr, &old);
    let proxy = start(cfg.clone()).await.unwrap();
    assert_eq!(
        served_leaf(proxy.addr, client_tls(&old, false)).await,
        Some(old.leaf_der.clone())
    );

    let mut renewed = cfg;
    renewed.cert = CertSource::Files {
        cert: new.cert.clone(),
        key: new.key.clone(),
    };
    proxy.reload(&renewed).unwrap();
    assert_eq!(
        served_leaf(proxy.addr, client_tls(&new, false)).await,
        Some(new.leaf_der.clone())
    );
    assert_eq!(get(proxy.addr, &new, "/").await.status, 200);
}

#[tokio::test]
async fn a_broken_reload_keeps_the_old_certificate() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let cfg = config(upstream.addr, &pki);
    let proxy = start(cfg.clone()).await.unwrap();

    let mut broken = cfg;
    broken.cert = CertSource::Files {
        cert: pki.cert.clone(),
        key: PathBuf::from("/no/such/key.pem"),
    };
    let error = proxy.reload(&broken).unwrap_err().to_string();
    assert!(error.contains("key"), "{error}");
    assert_eq!(
        served_leaf(proxy.addr, client_tls(&pki, false)).await,
        Some(pki.leaf_der.clone())
    );
    assert_eq!(get(proxy.addr, &pki, "/").await.status, 200);
}

#[tokio::test]
async fn reload_can_tighten_the_policy() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let cfg = config(upstream.addr, &pki);
    let proxy = start(cfg.clone()).await.unwrap();
    assert!(
        send(proxy.addr, client_tls(&pki, true), false, "GET", "/", b"")
            .await
            .is_ok()
    );

    let mut strict = cfg;
    strict.policy = Policy::Require;
    proxy.reload(&strict).unwrap();
    assert_eq!(proxy.policy(), Policy::Require);
    assert!(
        send(proxy.addr, client_tls(&pki, true), false, "GET", "/", b"")
            .await
            .is_err()
    );
    assert_eq!(get(proxy.addr, &pki, "/").await.status, 200);
}

#[tokio::test]
async fn reload_refuses_changes_that_need_a_restart() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let cfg = config(upstream.addr, &pki);
    let proxy = start(cfg.clone()).await.unwrap();

    let mut moved = cfg;
    moved.upstream = Upstream::parse("http://127.0.0.1:1").unwrap();
    moved.policy = Policy::Require;
    let error = proxy.reload(&moved).unwrap_err().to_string();
    assert!(error.contains("restart"), "{error}");
    // Nothing from the refused reload was applied.
    assert_eq!(proxy.policy(), Policy::Prefer);
    assert_eq!(get(proxy.addr, &pki, "/").await.status, 200);
}
