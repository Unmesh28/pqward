use std::time::{Duration, Instant};

use pqward_core::{Impersonation, Protection, UnknownReason};
use pqward_scan::{scan_target, scan_targets, ScanOptions, Target};
use pqward_testpeer::{spawn, Behavior, Groups, Peer, Spec};

fn opts() -> ScanOptions {
    ScanOptions {
        timeout: Duration::from_millis(700),
        concurrency: 8,
        probe_classical: true,
    }
}

fn t(peer: &Peer) -> Target {
    Target {
        host: "127.0.0.1".into(),
        port: peer.addr.port(),
        protocol: pqward_core::Protocol::Tls,
    }
}

#[tokio::test]
async fn end_to_end_states() {
    let hybrid = spawn(Spec::default()).await;
    let classical = spawn(Spec {
        groups: Groups::Classical,
        ..Spec::default()
    })
    .await;
    let dropper = spawn(Spec {
        behavior: Behavior::DropLargeClientHello,
        ..Spec::default()
    })
    .await;
    let report = scan_targets(&[t(&hybrid), t(&classical), t(&dropper)], &opts()).await;
    let states: Vec<_> = report.targets.iter().map(|r| r.recorded_traffic).collect();
    assert_eq!(
        states,
        [
            Protection::Protected,
            Protection::NotProtected,
            Protection::Unknown
        ]
    );
    assert_eq!(
        report.targets[2].unknown_reason,
        Some(UnknownReason::PqHandshakeDropped)
    );
    assert_eq!(report.schema_version, 1);
    assert_eq!(report.exit_code(), 1);
}

#[tokio::test]
async fn protected_target_carries_certificate_and_software_findings() {
    let peer = spawn(Spec::default()).await;
    let report = scan_target(&t(&peer), &opts()).await;
    assert_eq!(report.pq_group.unwrap().value.name, "X25519MLKEM768");
    assert_eq!(report.impersonation, Impersonation::NotYet);
    assert_eq!(
        report.certificate.unwrap().value.key_algorithm,
        "ECDSA P-256"
    );
    assert_eq!(
        report.certificate_error.as_deref(),
        Some("certificate is self-signed, so nothing vouches for this server")
    );
    assert_eq!(report.server_software.unwrap().value, "nginx");
    assert_eq!(report.classical_accepted, Some(true));
}

#[tokio::test]
async fn a_hanging_target_does_not_block_the_rest_and_order_is_kept() {
    let hang = spawn(Spec {
        behavior: Behavior::Hang,
        ..Spec::default()
    })
    .await;
    let ok = spawn(Spec::default()).await;
    let started = Instant::now();
    let report = scan_targets(&[t(&hang), t(&ok)], &opts()).await;
    assert_eq!(report.targets[0].target, t(&hang).to_string());
    assert_eq!(report.targets[0].recorded_traffic, Protection::Unknown);
    assert_eq!(report.targets[1].recorded_traffic, Protection::Protected);
    assert!(started.elapsed() < Duration::from_secs(4));
}

#[tokio::test]
async fn unreachable_target_makes_one_connection_attempt_round() {
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let target = Target {
        host: "127.0.0.1".into(),
        port,
        protocol: pqward_core::Protocol::Tls,
    };
    let report = scan_target(&target, &opts()).await;
    assert_eq!(report.unknown_reason, Some(UnknownReason::Unreachable));
}

#[tokio::test]
async fn zero_concurrency_still_scans() {
    let peer = spawn(Spec::default()).await;
    let options = ScanOptions {
        concurrency: 0,
        ..opts()
    };
    let report = scan_targets(&[t(&peer)], &options).await;
    assert_eq!(report.targets[0].recorded_traffic, Protection::Protected);
}

#[tokio::test]
async fn many_targets_keep_input_order_under_low_concurrency() {
    let peers = [
        spawn(Spec::default()).await,
        spawn(Spec::default()).await,
        spawn(Spec::default()).await,
        spawn(Spec::default()).await,
        spawn(Spec::default()).await,
    ];
    let targets: Vec<Target> = peers.iter().map(t).collect();
    let options = ScanOptions {
        concurrency: 2,
        ..opts()
    };
    let report = scan_targets(&targets, &options).await;
    let seen: Vec<String> = report.targets.iter().map(|r| r.target.clone()).collect();
    let expected: Vec<String> = targets.iter().map(Target::to_string).collect();
    assert_eq!(seen, expected);
}

#[tokio::test]
async fn closed_pq_hello_is_unknown_and_names_both_causes() {
    let peer = spawn(Spec {
        behavior: Behavior::CloseLargeClientHello,
        ..Spec::default()
    })
    .await;
    let report = scan_target(&t(&peer), &opts()).await;
    assert_eq!(report.recorded_traffic, Protection::Unknown);
    assert_eq!(
        report.unknown_reason,
        Some(UnknownReason::PqHandshakeAborted)
    );
    let fix = report.fix.unwrap();
    assert!(fix.contains("does not support post-quantum key exchange"));
    assert!(fix.contains("firewall or load balancer"));
}

#[tokio::test]
async fn report_names_the_address_that_was_assessed() {
    let peer = spawn(Spec::default()).await;
    let report = scan_target(&t(&peer), &opts()).await;
    assert_eq!(report.address, Some(peer.addr.to_string()));
}

#[tokio::test]
async fn hybrid_only_server_is_protected() {
    let peer = spawn(Spec {
        groups: Groups::PostQuantum,
        ..Spec::default()
    })
    .await;
    let report = scan_target(&t(&peer), &opts()).await;
    assert_eq!(report.recorded_traffic, Protection::Protected);
    assert_eq!(report.classical_accepted, Some(false));
}

#[tokio::test]
async fn the_classical_probe_can_be_left_out() {
    let peer = spawn(Spec::default()).await;
    let options = ScanOptions {
        probe_classical: false,
        ..opts()
    };
    let report = scan_target(&t(&peer), &options).await;
    assert_eq!(report.recorded_traffic, Protection::Protected);
    assert_eq!(report.classical_accepted, None);
}
