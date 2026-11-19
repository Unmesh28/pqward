#![allow(dead_code)]

use std::time::Duration;

use pqward_scan::{probe, Connected, Offer, ProbeOptions, ProbeResult, Target};
use pqward_testpeer::{spawn, Peer, Spec};

pub fn opts() -> ProbeOptions {
    ProbeOptions {
        timeout: Duration::from_secs(2),
        fetch_server_header: false,
    }
}

pub fn target(peer: &Peer) -> Target {
    Target {
        host: "127.0.0.1".into(),
        port: peer.addr.port(),
        protocol: pqward_core::Protocol::Tls,
    }
}

pub async fn connected(spec: Spec, offer: Offer) -> Connected {
    let peer = spawn(spec).await;
    match probe(&target(&peer), offer, &opts()).await {
        ProbeResult::Connected(connected) => connected,
        other => panic!("expected a connection, got {other:?}"),
    }
}

pub async fn connected_with_header(spec: Spec) -> Connected {
    let peer = spawn(spec).await;
    let opts = ProbeOptions {
        fetch_server_header: true,
        ..opts()
    };
    match probe(&target(&peer), Offer::Default, &opts).await {
        ProbeResult::Connected(connected) => connected,
        other => panic!("expected a connection, got {other:?}"),
    }
}
