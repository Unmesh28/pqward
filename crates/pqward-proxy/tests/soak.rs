// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! The two release-checklist tests from the design: sustained load, and an upstream
//! that keeps going away and coming back.

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use common::{client, client_tls, config, drained_within, pki, send_on, Echo, BIG_BYTES};
use pqward_proxy::start;

const WORKERS: usize = 16;
const REQUESTS_PER_WORKER: usize = 40;

#[tokio::test(flavor = "multi_thread")]
async fn sustained_mixed_load_is_served_and_leaves_nothing_behind() {
    let (pki, upstream) = (pki(), Echo::start().await);
    let mut cfg = config(upstream.addr, &pki);
    cfg.limits.idle_timeout = Duration::from_secs(1);
    let proxy = start(cfg).await.unwrap();
    let addr = proxy.addr;

    let mut workers = tokio::task::JoinSet::new();
    for worker in 0..WORKERS {
        // Half the workers speak HTTP/2, half HTTP/1.1; a quarter are classical clients.
        let http = client(client_tls(&pki, worker % 4 == 3), worker % 2 == 0);
        workers.spawn(async move {
            for request in 0..REQUESTS_PER_WORKER {
                let reply = match request % 4 {
                    0 => send_on(&http, addr, "POST", "/submit", &[], b"some request body").await,
                    1 => send_on(&http, addr, "GET", "/big", &[], b"").await,
                    _ => send_on(&http, addr, "GET", "/item?id=7", &[], b"").await,
                }
                .unwrap();
                assert_eq!(reply.status, 200);
                if request % 4 == 1 {
                    assert_eq!(reply.body.len(), BIG_BYTES);
                }
            }
        });
    }
    workers.join_all().await;

    let total = WORKERS * REQUESTS_PER_WORKER;
    assert_eq!(upstream.requests.load(Ordering::SeqCst), total);
    let metrics = proxy.metrics().render();
    assert!(
        metrics.contains(&format!("pqward_requests_total {total}\n")),
        "{metrics}"
    );
    assert!(
        metrics.contains("pqward_requests_shed_total 0\n"),
        "{metrics}"
    );
    assert!(
        !metrics.contains("pqward_upstream_errors_total{"),
        "{metrics}"
    );
    let counts = proxy.metrics().snapshot();
    assert_eq!(counts.failures, 0);
    assert!(counts.classical >= 1 && counts.classical < counts.total);

    // Every connection is released once its client goes quiet.
    assert!(
        drained_within(&proxy, Duration::from_secs(4)).await,
        "connections were left open"
    );
    proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upstream_that_keeps_flapping_never_takes_the_proxy_down() {
    let (pki, mut upstream) = (pki(), Some(Echo::start().await));
    let upstream_addr = upstream.as_ref().unwrap().addr;
    let proxy = start(config(upstream_addr, &pki)).await.unwrap();
    let http = client(client_tls(&pki, false), false);

    for cycle in 0..6 {
        for _ in 0..5 {
            let reply = send_on(&http, proxy.addr, "GET", "/", &[], b"")
                .await
                .unwrap();
            assert_eq!(reply.status, 200, "cycle {cycle}, upstream up");
        }
        upstream.take().unwrap().stop().await;
        for _ in 0..5 {
            let reply = send_on(&http, proxy.addr, "GET", "/", &[], b"")
                .await
                .unwrap();
            assert_eq!(reply.status, 502, "cycle {cycle}, upstream down");
        }
        upstream = Some(Echo::start_on(upstream_addr).await);
    }
    let reply = send_on(&http, proxy.addr, "POST", "/", &[], b"still here")
        .await
        .unwrap();
    assert_eq!(reply.status, 200);
    assert!(reply.text().ends_with("still here"));
    // Thirty requests were made while the upstream was down, and each one is
    // counted. Most find nothing listening ("connect"). A request can also go
    // out on a connection the proxy still held open, just as the upstream
    // closes it ("other"); which of the two a request meets is a matter of
    // timing, and both got a 502 above. Nothing else may be counted: no
    // timeout, and nothing about TLS.
    let metrics = proxy.metrics().render();
    let errors: Vec<(&str, u64)> = metrics
        .lines()
        .filter_map(|line| line.strip_prefix("pqward_upstream_errors_total{kind=\""))
        .filter_map(|rest| rest.split_once("\"} "))
        .map(|(kind, count)| (kind, count.parse().unwrap()))
        .collect();
    assert_eq!(
        errors.iter().map(|(_, count)| count).sum::<u64>(),
        30,
        "{errors:?}"
    );
    assert!(
        errors
            .iter()
            .all(|(kind, _)| matches!(*kind, "connect" | "other")),
        "{errors:?}"
    );
    proxy.shutdown().await;
}
