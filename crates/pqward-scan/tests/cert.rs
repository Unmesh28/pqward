mod common;

use common::connected;
use pqward_scan::{inspect, Offer};
use pqward_testpeer::{Cert, Spec};

#[tokio::test]
async fn self_signed_cert_connects_and_records_the_error() {
    let c = connected(Spec::default(), Offer::Default).await;
    assert_eq!(
        c.cert_error.as_deref(),
        Some("certificate is self-signed, so nothing vouches for this server")
    );
}

#[tokio::test]
async fn expired_cert_connects_and_records_expiry() {
    let spec = Spec {
        cert: Cert::Expired,
        ..Spec::default()
    };
    let c = connected(spec, Offer::Default).await;
    assert_eq!(c.cert_error.as_deref(), Some("certificate has expired"));
}

#[tokio::test]
async fn leaf_is_described() {
    let c = connected(Spec::default(), Offer::Default).await;
    let info = inspect(&c.leaf_cert_der.unwrap()).unwrap();
    assert_eq!(info.key_algorithm, "ECDSA P-256");
    assert_eq!(info.signature_algorithm, "ECDSA with SHA-256");
    assert!(!info.post_quantum);
    assert!(info.not_after.ends_with('Z'));
}

#[tokio::test]
async fn expiry_date_is_rfc3339() {
    let spec = Spec {
        cert: Cert::Expired,
        ..Spec::default()
    };
    let c = connected(spec, Offer::Default).await;
    let info = inspect(&c.leaf_cert_der.unwrap()).unwrap();
    assert_eq!(info.not_after, "2020-01-02T00:00:00Z");
}

#[test]
fn garbage_is_none_not_a_panic() {
    assert!(inspect(&[]).is_none());
    assert!(inspect(&[0x30, 0x82, 0xff, 0xff, 0x00]).is_none());
}
