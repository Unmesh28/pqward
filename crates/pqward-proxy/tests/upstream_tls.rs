// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::PathBuf;

use common::{config, get, pki, Pki};
use pqward_proxy::{spki_pin, start, ProxyConfig, Running, Upstream};
use pqward_testpeer::{spawn, Groups, Peer, Spec};

/// Write a DER certificate as a PEM file, for use as `upstream_tls.ca`.
fn pem_file(der: &[u8]) -> PathBuf {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let path = std::env::temp_dir().join(format!(
        "pqward-upstream-ca-{}-{}.pem",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, pem_encode(der)).unwrap();
    path
}

fn pem_encode(der: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut base64 = String::new();
    for chunk in der.chunks(3) {
        let bytes = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from(bytes[0]) << 16 | u32::from(bytes[1]) << 8 | u32::from(bytes[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                base64.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                base64.push('=');
            }
        }
    }
    let lines: Vec<&str> = base64
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

async fn proxy_to(peer: &Peer, pki: &Pki, tweak: impl FnOnce(&mut ProxyConfig)) -> Running {
    let mut cfg = config(peer.addr, pki);
    cfg.upstream = Upstream::parse(&format!("https://127.0.0.1:{}", peer.addr.port())).unwrap();
    tweak(&mut cfg);
    start(cfg).await.unwrap()
}

#[tokio::test]
async fn an_untrusted_upstream_is_refused_not_trusted() {
    let (pki, peer) = (pki(), spawn(Spec::default()).await);
    let proxy = proxy_to(&peer, &pki, |_| {}).await;
    assert_eq!(get(proxy.addr, &pki, "/").await.status, 502);
    assert!(proxy
        .metrics()
        .render()
        .contains("pqward_upstream_errors_total{kind=\"tls\"} 1"));
    assert_eq!(proxy.upstream_leg(), "TLS, not yet observed");
}

#[tokio::test]
async fn a_private_authority_makes_the_upstream_verified() {
    let (pki, peer) = (pki(), spawn(Spec::default()).await);
    let ca = pem_file(&peer.cert_der);
    let proxy = proxy_to(&peer, &pki, |cfg| cfg.upstream_tls.ca = Some(ca)).await;
    assert_eq!(get(proxy.addr, &pki, "/").await.status, 200);
    assert_eq!(proxy.upstream_leg(), "TLS 1.3, X25519MLKEM768, verified");
}

#[tokio::test]
async fn the_right_pin_makes_the_upstream_pinned() {
    let (pki, peer) = (pki(), spawn(Spec::default()).await);
    let pin = spki_pin(&peer.cert_der).unwrap();
    assert!(pin.starts_with("sha256:") && pin.len() == 71, "{pin}");
    let proxy = proxy_to(&peer, &pki, |cfg| cfg.upstream_tls.pin = Some(pin)).await;
    assert_eq!(get(proxy.addr, &pki, "/").await.status, 200);
    assert_eq!(proxy.upstream_leg(), "TLS 1.3, X25519MLKEM768, pinned");
}

#[tokio::test]
async fn a_wrong_pin_is_refused() {
    let (pki, peer) = (pki(), spawn(Spec::default()).await);
    let other = spawn(Spec::default()).await;
    let wrong = spki_pin(&other.cert_der).unwrap();
    let proxy = proxy_to(&peer, &pki, |cfg| cfg.upstream_tls.pin = Some(wrong)).await;
    assert_eq!(get(proxy.addr, &pki, "/").await.status, 502);
    assert_eq!(proxy.upstream_leg(), "TLS, not yet observed");
}

#[tokio::test]
async fn a_classical_upstream_is_reported_as_classical() {
    let pki = pki();
    let peer = spawn(Spec {
        groups: Groups::Classical,
        ..Spec::default()
    })
    .await;
    let ca = pem_file(&peer.cert_der);
    let proxy = proxy_to(&peer, &pki, |cfg| cfg.upstream_tls.ca = Some(ca)).await;
    assert_eq!(get(proxy.addr, &pki, "/").await.status, 200);
    assert_eq!(proxy.upstream_leg(), "TLS 1.3, X25519, verified");
}

#[test]
fn a_pin_is_none_for_garbage() {
    assert_eq!(spki_pin(&[]), None);
    assert_eq!(spki_pin(&[0x30, 0x03, 0x01, 0x01, 0xff]), None);
}

#[tokio::test]
async fn the_leg_stops_saying_verified_when_the_upstream_stops_answering() {
    let (pki, peer) = (pki(), spawn(Spec::default()).await);
    let pin = spki_pin(&peer.cert_der).unwrap();
    let proxy = proxy_to(&peer, &pki, |cfg| cfg.upstream_tls.pin = Some(pin)).await;
    assert_eq!(proxy.upstream_leg(), "TLS 1.3, X25519MLKEM768, pinned");

    drop(peer);
    proxy.refresh_upstream_leg().await;
    assert_eq!(proxy.upstream_leg(), "TLS, not yet observed");
}
