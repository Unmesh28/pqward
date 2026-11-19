use std::time::Duration;

use pqward_scan::{probe, Offer, ProbeOptions, ProbeResult, Stage, Target};
use pqward_testpeer::{spawn, Behavior, Groups, Spec, Versions};

fn opts() -> ProbeOptions {
    ProbeOptions {
        timeout: Duration::from_millis(800),
        fetch_server_header: false,
    }
}

async fn run(spec: Spec, offer: Offer) -> ProbeResult {
    let peer = spawn(spec).await;
    let target = Target {
        host: "127.0.0.1".into(),
        port: peer.addr.port(),
        protocol: pqward_core::Protocol::Tls,
    };
    probe(&target, offer, &opts()).await
}

#[tokio::test]
async fn classical_server_rejects_pq_only_offer() {
    let spec = Spec {
        groups: Groups::Classical,
        ..Spec::default()
    };
    let result = run(spec, Offer::PostQuantumOnly).await;
    assert!(matches!(result, ProbeResult::Rejected { .. }), "{result:?}");
}

#[tokio::test]
async fn tls12_only_server_rejects_pq_only_offer_rather_than_too_old() {
    let spec = Spec {
        versions: Versions::Tls12Only,
        groups: Groups::Classical,
        ..Spec::default()
    };
    let result = run(spec, Offer::PostQuantumOnly).await;
    assert!(matches!(result, ProbeResult::Rejected { .. }), "{result:?}");
}

#[tokio::test]
async fn protocol_version_alert_is_too_old_for_default_offer() {
    let spec = Spec {
        behavior: Behavior::AlertProtocolVersion,
        ..Spec::default()
    };
    let result = run(spec, Offer::Default).await;
    assert!(matches!(result, ProbeResult::TlsTooOld), "{result:?}");
}

#[tokio::test]
async fn protocol_version_alert_is_a_rejection_for_pq_only_offer() {
    let spec = Spec {
        behavior: Behavior::AlertProtocolVersion,
        ..Spec::default()
    };
    let result = run(spec, Offer::PostQuantumOnly).await;
    assert!(matches!(result, ProbeResult::Rejected { .. }), "{result:?}");
}

#[tokio::test]
async fn dropped_large_hello_times_out_in_handshake() {
    let spec = || Spec {
        behavior: Behavior::DropLargeClientHello,
        ..Spec::default()
    };
    let pq = run(spec(), Offer::PostQuantumOnly).await;
    assert!(
        matches!(
            pq,
            ProbeResult::TimedOut {
                during: Stage::Handshake
            }
        ),
        "{pq:?}"
    );
    let classical = run(spec(), Offer::ClassicalOnly).await;
    assert!(
        matches!(classical, ProbeResult::Connected(_)),
        "{classical:?}"
    );
}

#[tokio::test]
async fn plaintext_port_is_rejected_with_plain_wording() {
    let spec = Spec {
        behavior: Behavior::PlaintextBanner,
        ..Spec::default()
    };
    let result = run(spec, Offer::Default).await;
    assert!(
        matches!(&result, ProbeResult::Rejected { detail } if detail == "No TLS service answered on this port"),
        "{result:?}"
    );
}

#[tokio::test]
async fn closed_port_is_unreachable() {
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let target = Target {
        host: "127.0.0.1".into(),
        port,
        protocol: pqward_core::Protocol::Tls,
    };
    let result = probe(&target, Offer::Default, &opts()).await;
    assert!(
        matches!(result, ProbeResult::Unreachable { .. }),
        "{result:?}"
    );
}

#[tokio::test]
async fn unresolvable_host_is_unreachable() {
    let target = Target {
        host: "no-such-host.invalid".into(),
        port: 443,
        protocol: pqward_core::Protocol::Tls,
    };
    let result = probe(&target, Offer::Default, &opts()).await;
    assert!(
        matches!(
            result,
            ProbeResult::Unreachable { .. }
                | ProbeResult::TimedOut {
                    during: Stage::Connect
                }
        ),
        "{result:?}"
    );
}

#[tokio::test]
async fn connection_closed_without_a_tls_reply_is_aborted_not_rejected() {
    let spec = || Spec {
        behavior: Behavior::CloseLargeClientHello,
        ..Spec::default()
    };
    let pq = run(spec(), Offer::PostQuantumOnly).await;
    assert!(matches!(pq, ProbeResult::Aborted { .. }), "{pq:?}");
    let classical = run(spec(), Offer::ClassicalOnly).await;
    assert!(
        matches!(classical, ProbeResult::Connected(_)),
        "{classical:?}"
    );
}
