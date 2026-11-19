// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Interoperability with independently implemented TLS servers.
//!
//! These need the peers in `tests/interop/` to be running, so they are ignored by
//! default. Run them with `tests/interop/run.sh`.

use std::time::Duration;

use pqward_core::{Protection, TargetReport, TlsVersion};
use pqward_scan::{scan_target, ScanOptions, Target};

async fn scan(port: u16) -> TargetReport {
    let target = Target {
        host: "127.0.0.1".into(),
        port,
        protocol: pqward_core::Protocol::Tls,
    };
    let options = ScanOptions {
        timeout: Duration::from_secs(5),
        concurrency: 1,
        probe_classical: true,
    };
    scan_target(&target, &options).await
}

#[tokio::test]
#[ignore = "needs tests/interop peers"]
async fn caddy_defaults_are_protected() {
    let report = scan(9441).await;
    assert_eq!(report.recorded_traffic, Protection::Protected, "{report:?}");
    assert_eq!(report.pq_group.unwrap().value.name, "X25519MLKEM768");
}

#[tokio::test]
#[ignore = "needs tests/interop peers"]
async fn nginx_defaults_are_protected() {
    let report = scan(9442).await;
    assert_eq!(report.recorded_traffic, Protection::Protected, "{report:?}");
    assert!(report.server_software.unwrap().value.contains("nginx"));
}

#[tokio::test]
#[ignore = "needs tests/interop peers"]
async fn nginx_with_classical_curves_is_not_protected() {
    let report = scan(9443).await;
    assert_eq!(
        report.recorded_traffic,
        Protection::NotProtected,
        "{report:?}"
    );
    assert!(report.fix.unwrap().starts_with("Upgrade to nginx"));
}

#[tokio::test]
#[ignore = "needs tests/interop peers"]
async fn nginx_tls12_only_is_not_protected_and_says_so() {
    let report = scan(9444).await;
    assert_eq!(
        report.recorded_traffic,
        Protection::NotProtected,
        "{report:?}"
    );
    assert_eq!(report.max_tls_version.unwrap().value, TlsVersion::Tls12);
    assert!(report.fix.unwrap().starts_with("Enable TLS 1.3 first"));
}

#[tokio::test]
#[ignore = "needs tests/interop peers"]
async fn go_defaults_are_protected() {
    let report = scan(9445).await;
    assert_eq!(report.recorded_traffic, Protection::Protected, "{report:?}");
    assert_eq!(report.pq_group.unwrap().value.name, "X25519MLKEM768");
}

#[tokio::test]
#[ignore = "needs tests/interop peers"]
async fn openssl_with_only_the_p256_hybrid_is_protected() {
    let report = scan(9446).await;
    assert_eq!(report.recorded_traffic, Protection::Protected, "{report:?}");
    assert_eq!(report.pq_group.unwrap().value.name, "SecP256r1MLKEM768");
}

#[tokio::test]
#[ignore = "needs tests/interop peers"]
async fn nginx_that_prefers_classical_is_not_protected_despite_supporting_pq() {
    let report = scan(9447).await;
    assert_eq!(
        report.recorded_traffic,
        Protection::NotProtected,
        "{report:?}"
    );
    assert_eq!(report.pq_group.unwrap().value.name, "X25519MLKEM768");
    assert_eq!(report.preferred_group.unwrap().value.name, "X25519");
    assert!(report
        .fix
        .unwrap()
        .starts_with("This server supports post-quantum key exchange but prefers"));
}

#[tokio::test]
#[ignore = "needs tests/interop peers"]
async fn pqward_proxy_in_front_of_go_is_protected_and_serves_older_clients() {
    let report = scan(9450).await;
    assert_eq!(report.recorded_traffic, Protection::Protected, "{report:?}");
    assert_eq!(report.pq_group.unwrap().value.name, "X25519MLKEM768");
    assert_eq!(report.classical_accepted, Some(true));
}

#[tokio::test]
#[ignore = "needs tests/interop peers"]
async fn pqward_proxy_with_require_accepts_nothing_classical() {
    let report = scan(9452).await;
    assert_eq!(report.recorded_traffic, Protection::Protected, "{report:?}");
    assert_eq!(report.classical_accepted, Some(false));
}

#[tokio::test]
#[ignore = "needs tests/interop peers"]
async fn pqward_proxy_with_certificates_from_pki_is_protected_on_both_questions() {
    // This listener turns away clients without a certificate. The scan has none,
    // and still sees what it needs: the handshake shows the key exchange and
    // the server's certificate before the server judges the client.
    let report = scan(9453).await;
    assert_eq!(report.recorded_traffic, Protection::Protected, "{report:?}");
    assert_eq!(
        report.impersonation,
        pqward_core::Impersonation::PostQuantum
    );
    let certificate = report.certificate.unwrap().value;
    assert_eq!(certificate.key_algorithm, "ML-DSA-65");
    assert_eq!(certificate.signature_algorithm, "ML-DSA-65");
    assert_eq!(report.classical_accepted, Some(false));
}

async fn scan_ssh(port: u16) -> TargetReport {
    let target = Target::parse(&format!("ssh://127.0.0.1:{port}")).unwrap();
    let options = ScanOptions {
        timeout: Duration::from_secs(5),
        concurrency: 1,
        probe_classical: true,
    };
    scan_target(&target, &options).await
}

#[tokio::test]
#[ignore = "needs tests/interop peers"]
async fn openssh_defaults_offer_post_quantum_key_exchange() {
    let report = scan_ssh(9422).await;
    assert_eq!(report.recorded_traffic, Protection::Protected, "{report:?}");
    let offered = report.ssh_kex.unwrap().value;
    assert!(
        offered.iter().any(|name| name == "mlkem768x25519-sha256"),
        "{offered:?}"
    );
    assert!(report
        .server_software
        .unwrap()
        .value
        .starts_with("OpenSSH_"));
}

#[tokio::test]
#[ignore = "needs tests/interop peers"]
async fn openssh_restricted_to_a_classical_key_exchange_is_not_protected() {
    let report = scan_ssh(9423).await;
    assert_eq!(
        report.recorded_traffic,
        Protection::NotProtected,
        "{report:?}"
    );
    assert!(report.fix.unwrap().starts_with("Upgrade the SSH server"));
}
