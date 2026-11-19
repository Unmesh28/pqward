mod common;

use common::{connected, opts};
use pqward_core::{GroupClass, TlsVersion};
use pqward_scan::{probe, Offer, ProbeResult, Target};
use pqward_testpeer::{spawn, Groups, Spec, Versions};
use rustls::crypto::aws_lc_rs::kx_group;

#[tokio::test]
async fn pq_only_offer_reports_hybrid_group() {
    let c = connected(Spec::default(), Offer::PostQuantumOnly).await;
    assert_eq!(c.group.unwrap().name, "X25519MLKEM768");
    assert_eq!(c.tls_version, TlsVersion::Tls13);
    assert!(c.leaf_cert_der.is_some());
}

#[tokio::test]
async fn pq_only_offer_reports_whichever_pq_group_the_server_has() {
    let spec = Spec {
        groups: Groups::Only(kx_group::SECP256R1MLKEM768),
        ..Spec::default()
    };
    let c = connected(spec, Offer::PostQuantumOnly).await;
    assert_eq!(c.group.unwrap().name, "SecP256r1MLKEM768");
}

#[tokio::test]
async fn default_offer_reports_classical_group_from_classical_server() {
    let spec = Spec {
        groups: Groups::Classical,
        ..Spec::default()
    };
    let group = connected(spec, Offer::Default).await.group.unwrap();
    assert_eq!(group.class, GroupClass::Classical);
}

#[tokio::test]
async fn classical_only_offer_never_negotiates_pq() {
    let group = connected(Spec::default(), Offer::ClassicalOnly)
        .await
        .group
        .unwrap();
    assert!(!group.is_post_quantum());
}

#[tokio::test]
async fn tls12_server_reports_tls12() {
    let spec = Spec {
        versions: Versions::Tls12Only,
        groups: Groups::Classical,
        ..Spec::default()
    };
    let c = connected(spec, Offer::Default).await;
    assert_eq!(c.tls_version, TlsVersion::Tls12);
}

#[tokio::test]
async fn host_name_target_connects() {
    let peer = spawn(Spec::default()).await;
    let target = Target {
        host: "localhost".into(),
        port: peer.addr.port(),
        protocol: pqward_core::Protocol::Tls,
    };
    let result = probe(&target, Offer::Default, &opts()).await;
    assert!(matches!(result, ProbeResult::Connected(_)));
}

#[tokio::test]
async fn cipher_suite_is_recorded() {
    let c = connected(Spec::default(), Offer::Default).await;
    let suite = c.cipher_suite.unwrap();
    assert!(
        suite.starts_with("TLS_AES_") || suite.starts_with("TLS_CHACHA20_"),
        "{suite}"
    );
}
