mod common;

use std::time::{Duration, Instant};

use common::connected_with_header;
use pqward_testpeer::{Behavior, Spec};

#[tokio::test]
async fn reads_server_header() {
    let c = connected_with_header(Spec::default()).await;
    assert_eq!(c.server_header.as_deref(), Some("nginx"));
}

#[tokio::test]
async fn missing_server_header_is_none() {
    let spec = Spec {
        behavior: Behavior::Http {
            server_header: None,
        },
        ..Spec::default()
    };
    let c = connected_with_header(spec).await;
    assert_eq!(c.server_header, None);
}

#[tokio::test]
async fn non_http_tls_service_yields_none_within_the_limit() {
    let started = Instant::now();
    let spec = Spec {
        behavior: Behavior::Silent,
        ..Spec::default()
    };
    let c = connected_with_header(spec).await;
    assert_eq!(c.server_header, None);
    assert!(c.group.is_some());
    assert!(started.elapsed() < Duration::from_secs(5));
}
