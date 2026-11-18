//! Runs the probes for each target and collects the reports.

use std::sync::Arc;
use std::time::Duration;

use qk_core::{ScanReport, TargetReport, UnknownReason, SCHEMA_VERSION};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::assess::assess;
use crate::probe::{probe, Offer, ProbeOptions, ProbeResult, Stage};
use crate::target::Target;

#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Applied to each connection attempt and each handshake.
    pub timeout: Duration,
    /// Most targets scanned at the same time. Zero is treated as one.
    pub concurrency: usize,
}

/// Scan one target.
///
/// The three handshakes run one after another so a scan never looks like a flood
/// to the server. If the first cannot even connect, the others are not attempted.
pub async fn scan_target(target: &Target, opts: &ScanOptions) -> TargetReport {
    let plain = ProbeOptions {
        timeout: opts.timeout,
        fetch_server_header: false,
    };
    let with_header = ProbeOptions {
        fetch_server_header: true,
        ..plain.clone()
    };

    let pq = probe(target, Offer::PostQuantumOnly, &plain).await;
    let no_connection = matches!(
        pq,
        ProbeResult::Unreachable { .. }
            | ProbeResult::TimedOut {
                during: Stage::Connect
            }
    );
    if no_connection {
        return assess(target, &pq, &pq, &pq);
    }
    let default = probe(target, Offer::Default, &with_header).await;
    let classical = probe(target, Offer::ClassicalOnly, &plain).await;
    assess(target, &pq, &default, &classical)
}

/// Scan many targets concurrently. The report lists them in input order.
pub async fn scan_targets(targets: &[Target], opts: &ScanOptions) -> ScanReport {
    let permits = Arc::new(Semaphore::new(opts.concurrency.max(1)));
    let mut tasks = JoinSet::new();
    for (index, target) in targets.iter().cloned().enumerate() {
        let permits = permits.clone();
        let opts = opts.clone();
        tasks.spawn(async move {
            // The semaphore is never closed, so this only fails if that changes;
            // scanning without the limit is then the safer outcome.
            let _permit = permits.acquire_owned().await.ok();
            (index, scan_target(&target, &opts).await)
        });
    }

    let mut reports: Vec<Option<TargetReport>> = vec![None; targets.len()];
    while let Some(joined) = tasks.join_next().await {
        if let Ok((index, report)) = joined {
            if let Some(slot) = reports.get_mut(index) {
                *slot = Some(report);
            }
        }
    }
    let targets = reports
        .into_iter()
        .zip(targets)
        .map(|(report, target)| {
            // A missing report means the task for that target failed internally.
            report.unwrap_or_else(|| {
                TargetReport::unknown(
                    target.to_string(),
                    UnknownReason::HandshakeFailed,
                    Some("internal error while scanning this target".to_string()),
                )
            })
        })
        .collect();
    ScanReport {
        schema_version: SCHEMA_VERSION,
        targets,
    }
}
