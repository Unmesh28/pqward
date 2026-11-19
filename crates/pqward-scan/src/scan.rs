//! Runs the probes for each target and collects the reports.

use std::sync::Arc;
use std::time::Duration;

use pqward_core::{ScanReport, TargetReport, UnknownReason, SCHEMA_VERSION};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::assess::assess;
use crate::probe::{probe_addresses, resolve, Offer, ProbeOptions, ProbeResult};
use crate::target::Target;

#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Applied to each connection attempt and each handshake.
    pub timeout: Duration,
    /// Most targets scanned at the same time. Zero is treated as one.
    pub concurrency: usize,
    /// Whether to also connect offering classical key exchange only, to learn if
    /// the server still accepts it. Turn off to avoid being counted by the server
    /// as a classical client; the report then leaves that question open.
    pub probe_classical: bool,
}

/// Scan one target.
///
/// The three handshakes run one after another, to one address, so a scan never
/// looks like a flood to the server. If the first cannot even connect, the others
/// are not attempted.
pub async fn scan_target(target: &Target, opts: &ScanOptions) -> TargetReport {
    let plain = ProbeOptions {
        timeout: opts.timeout,
        fetch_server_header: false,
    };
    let with_header = ProbeOptions {
        fetch_server_header: true,
        ..plain.clone()
    };

    if target.protocol == pqward_core::Protocol::Ssh {
        return scan_ssh(target, opts).await;
    }
    // Resolve once and make all three handshakes to one address. A name with
    // several addresses could otherwise answer each probe from a different server.
    let addresses = match resolve(target, opts.timeout).await {
        Ok(addresses) => addresses,
        Err(failure) => {
            let result = ProbeResult::from(failure);
            return assess(target, &result, &result, &result);
        }
    };
    let (pq, address) = probe_addresses(target, &addresses, Offer::PostQuantumOnly, &plain).await;
    let Some(address) = address else {
        return assess(target, &pq, &pq, &pq);
    };
    let pinned = [address];
    let (default, _) = probe_addresses(target, &pinned, Offer::Default, &with_header).await;
    let classical = if opts.probe_classical {
        probe_addresses(target, &pinned, Offer::ClassicalOnly, &plain)
            .await
            .0
    } else {
        ProbeResult::Skipped
    };

    let mut report = assess(target, &pq, &default, &classical);
    report.address = Some(address.to_string());
    report
}

/// Scan an SSH server: read the key exchanges it offers, and nothing more.
async fn scan_ssh(target: &Target, opts: &ScanOptions) -> TargetReport {
    let addresses = match resolve(target, opts.timeout).await {
        Ok(addresses) => addresses,
        Err(crate::probe::ConnectFailure::Unreachable(detail)) => {
            return crate::ssh::assess(target, crate::ssh::Outcome::Unreachable(detail))
        }
        Err(crate::probe::ConnectFailure::TimedOut) => {
            return crate::ssh::assess(target, crate::ssh::Outcome::ConnectTimedOut)
        }
    };
    let (outcome, address) = crate::ssh::probe(&addresses, opts.timeout).await;
    let mut report = crate::ssh::assess(target, outcome);
    report.address = address.map(|address| address.to_string());
    report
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
            report.unwrap_or_else(|| TargetReport {
                protocol: target.protocol,
                ..TargetReport::unknown(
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
