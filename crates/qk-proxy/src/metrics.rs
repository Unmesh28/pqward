//! Counters the operator uses to decide when `require` is safe to turn on.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use qk_core::{Group, TlsVersion};

type HandshakeKey = (String, String, bool);

/// Process-wide counters. Cheap to update from every connection.
#[derive(Debug, Default)]
pub struct Metrics {
    handshakes: Mutex<BTreeMap<HandshakeKey, u64>>,
    upstream_handshakes: Mutex<BTreeMap<HandshakeKey, u64>>,
    handshake_failures: Mutex<BTreeMap<String, u64>>,
    upstream_errors: Mutex<BTreeMap<String, u64>>,
    active: AtomicU64,
    rejected: AtomicU64,
    requests: AtomicU64,
    shed: AtomicU64,
    tunnels: AtomicU64,
}

/// The failure reason for a client that presented no acceptable certificate to a
/// listener that requires one.
pub(crate) const CLIENT_CERT_REFUSED: &str = "client_cert";

/// The numbers behind "how many clients would `require` turn away".
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Snapshot {
    /// Completed handshakes.
    pub total: u64,
    /// Of those, the ones without post-quantum key exchange.
    pub classical: u64,
    /// Handshakes that did not complete.
    pub failures: u64,
    /// Of those, clients turned away for lack of an acceptable certificate.
    pub client_cert_refusals: u64,
    /// TLS connections made to the upstream.
    pub upstream_total: u64,
    /// Of those, the ones without post-quantum key exchange.
    pub upstream_classical: u64,
}

/// A poisoned lock only means another thread panicked mid-update; the counts are
/// still the best available, so keep serving them.
fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Metrics {
    /// Record a completed handshake. A missing group counts as classical.
    pub fn handshake(&self, group: Option<&Group>, tls: TlsVersion) {
        let key = match group {
            Some(group) => (group.name.clone(), tls.to_string(), group.is_post_quantum()),
            None => ("unknown".to_string(), tls.to_string(), false),
        };
        *locked(&self.handshakes).entry(key).or_default() += 1;
    }

    /// Record a TLS connection made to the upstream.
    pub fn upstream_handshake(&self, group: Option<&Group>, tls: TlsVersion) {
        let key = match group {
            Some(group) => (group.name.clone(), tls.to_string(), group.is_post_quantum()),
            None => ("unknown".to_string(), tls.to_string(), false),
        };
        *locked(&self.upstream_handshakes).entry(key).or_default() += 1;
    }

    pub fn handshake_failure(&self, reason: &str) {
        *locked(&self.handshake_failures)
            .entry(reason.to_string())
            .or_default() += 1;
    }

    pub fn upstream_error(&self, kind: &str) {
        *locked(&self.upstream_errors)
            .entry(kind.to_string())
            .or_default() += 1;
    }

    pub fn connection_opened(&self) {
        self.active.fetch_add(1, Ordering::Relaxed);
    }

    pub fn connection_closed(&self) {
        // Saturating: a stray extra close must not wrap the gauge around.
        let _ = self
            .active
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |active| {
                Some(active.saturating_sub(1))
            });
    }

    pub fn connection_rejected(&self) {
        self.rejected.fetch_add(1, Ordering::Relaxed);
    }

    pub fn request(&self) {
        self.requests.fetch_add(1, Ordering::Relaxed);
    }

    pub fn tunnel_opened(&self) {
        self.tunnels.fetch_add(1, Ordering::Relaxed);
    }

    pub fn tunnel_closed(&self) {
        let _ = self
            .tunnels
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |open| {
                Some(open.saturating_sub(1))
            });
    }

    /// A request answered 503 because the in-flight limit was reached.
    pub fn request_shed(&self) {
        self.shed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> Snapshot {
        let classical = |handshakes: &BTreeMap<HandshakeKey, u64>| -> u64 {
            handshakes
                .iter()
                .filter(|((_, _, post_quantum), _)| !post_quantum)
                .map(|(_, count)| count)
                .sum()
        };
        let handshakes = locked(&self.handshakes);
        let upstream = locked(&self.upstream_handshakes);
        // Locked once: a second lock taken while the first guard is still alive
        // would wait on itself for ever.
        let failures = locked(&self.handshake_failures);
        Snapshot {
            total: handshakes.values().sum(),
            classical: classical(&handshakes),
            failures: failures.values().sum(),
            client_cert_refusals: failures.get(CLIENT_CERT_REFUSED).copied().unwrap_or(0),
            upstream_total: upstream.values().sum(),
            upstream_classical: classical(&upstream),
        }
    }

    /// The Prometheus text exposition of every counter.
    pub fn render(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "# HELP quantumkit_handshakes_total Completed TLS handshakes by negotiated key exchange.");
        let _ = writeln!(out, "# TYPE quantumkit_handshakes_total counter");
        for ((group, tls, post_quantum), count) in locked(&self.handshakes).iter() {
            let _ = writeln!(
                out,
                "quantumkit_handshakes_total{{group=\"{}\",tls=\"{}\",post_quantum=\"{post_quantum}\"}} {count}",
                escape(group),
                escape(tls)
            );
        }
        let _ = writeln!(out, "# HELP quantumkit_upstream_handshakes_total TLS connections made to the upstream by negotiated key exchange.");
        let _ = writeln!(out, "# TYPE quantumkit_upstream_handshakes_total counter");
        for ((group, tls, post_quantum), count) in locked(&self.upstream_handshakes).iter() {
            let _ = writeln!(
                out,
                "quantumkit_upstream_handshakes_total{{group=\"{}\",tls=\"{}\",post_quantum=\"{post_quantum}\"}} {count}",
                escape(group),
                escape(tls)
            );
        }
        let _ = writeln!(out, "# HELP quantumkit_handshake_failures_total TLS handshakes that did not complete, by reason.");
        let _ = writeln!(out, "# TYPE quantumkit_handshake_failures_total counter");
        for (reason, count) in locked(&self.handshake_failures).iter() {
            let _ = writeln!(
                out,
                "quantumkit_handshake_failures_total{{reason=\"{}\"}} {count}",
                escape(reason)
            );
        }
        let _ = writeln!(out, "# HELP quantumkit_upstream_errors_total Requests the upstream could not serve, by kind.");
        let _ = writeln!(out, "# TYPE quantumkit_upstream_errors_total counter");
        for (kind, count) in locked(&self.upstream_errors).iter() {
            let _ = writeln!(
                out,
                "quantumkit_upstream_errors_total{{kind=\"{}\"}} {count}",
                escape(kind)
            );
        }
        let _ = writeln!(
            out,
            "# HELP quantumkit_connections_active Client connections currently open."
        );
        let _ = writeln!(out, "# TYPE quantumkit_connections_active gauge");
        let _ = writeln!(
            out,
            "quantumkit_connections_active {}",
            self.active.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP quantumkit_tunnels_active Upgraded connections (WebSockets) currently open."
        );
        let _ = writeln!(out, "# TYPE quantumkit_tunnels_active gauge");
        let _ = writeln!(
            out,
            "quantumkit_tunnels_active {}",
            self.tunnels.load(Ordering::Relaxed)
        );
        let _ = writeln!(out, "# HELP quantumkit_connections_rejected_total Connections refused because the connection limit was reached.");
        let _ = writeln!(out, "# TYPE quantumkit_connections_rejected_total counter");
        let _ = writeln!(
            out,
            "quantumkit_connections_rejected_total {}",
            self.rejected.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP quantumkit_requests_total HTTP requests received."
        );
        let _ = writeln!(out, "# TYPE quantumkit_requests_total counter");
        let _ = writeln!(
            out,
            "quantumkit_requests_total {}",
            self.requests.load(Ordering::Relaxed)
        );
        let _ = writeln!(out, "# HELP quantumkit_requests_shed_total Requests answered 503 because the in-flight limit was reached.");
        let _ = writeln!(out, "# TYPE quantumkit_requests_shed_total counter");
        let _ = writeln!(
            out,
            "quantumkit_requests_shed_total {}",
            self.shed.load(Ordering::Relaxed)
        );
        out
    }
}

/// Escape a label value as the Prometheus text format requires.
fn escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// Read a [`Snapshot`] back from rendered metrics text. Lines that do not parse
/// are skipped: the text comes over the network from the admin port.
pub fn parse_snapshot(text: &str) -> Snapshot {
    let mut snapshot = Snapshot::default();
    for line in text.lines() {
        let Some((series, value)) = line.rsplit_once(' ') else {
            continue;
        };
        let Ok(count) = value.parse::<u64>() else {
            continue;
        };
        let classical = series.contains("post_quantum=\"false\"");
        if series.starts_with("quantumkit_handshakes_total{") {
            snapshot.total = snapshot.total.saturating_add(count);
            if classical {
                snapshot.classical = snapshot.classical.saturating_add(count);
            }
        } else if series.starts_with("quantumkit_upstream_handshakes_total{") {
            snapshot.upstream_total = snapshot.upstream_total.saturating_add(count);
            if classical {
                snapshot.upstream_classical = snapshot.upstream_classical.saturating_add(count);
            }
        } else if series.starts_with("quantumkit_handshake_failures_total{") {
            snapshot.failures = snapshot.failures.saturating_add(count);
            if series.contains(&format!("reason=\"{CLIENT_CERT_REFUSED}\"")) {
                snapshot.client_cert_refusals = snapshot.client_cert_refusals.saturating_add(count);
            }
        }
    }
    snapshot
}

#[cfg(test)]
mod tests {
    use qk_core::{Group, TlsVersion};

    use super::*;

    fn sample() -> Metrics {
        let metrics = Metrics::default();
        let hybrid = Group::from_iana(0x11EC);
        metrics.handshake(Some(&hybrid), TlsVersion::Tls13);
        metrics.handshake(Some(&hybrid), TlsVersion::Tls13);
        metrics.handshake(Some(&Group::from_iana(0x1D)), TlsVersion::Tls12);
        metrics.handshake_failure("no_shared_group");
        metrics
    }

    #[test]
    fn renders_prometheus_text() {
        let text = sample().render();
        assert!(text.contains("# TYPE quantumkit_handshakes_total counter\n"));
        assert!(text.contains(
            "quantumkit_handshakes_total{group=\"X25519MLKEM768\",tls=\"1.3\",post_quantum=\"true\"} 2\n"
        ));
        assert!(text.contains(
            "quantumkit_handshakes_total{group=\"X25519\",tls=\"1.2\",post_quantum=\"false\"} 1\n"
        ));
        assert!(
            text.contains("quantumkit_handshake_failures_total{reason=\"no_shared_group\"} 1\n")
        );
        assert!(text.contains("# TYPE quantumkit_connections_active gauge\n"));
        assert!(text.contains("quantumkit_connections_active 0\n"));
        assert!(text.contains("quantumkit_connections_rejected_total 0\n"));
        assert!(text.contains("quantumkit_requests_total 0\n"));
    }

    #[test]
    fn label_values_are_escaped() {
        let metrics = Metrics::default();
        metrics.handshake_failure("a\"b\\c\nd");
        assert!(metrics.render().contains("reason=\"a\\\"b\\\\c\\nd\"} 1\n"));
    }

    #[test]
    fn gauge_and_counters_move() {
        let metrics = Metrics::default();
        metrics.connection_opened();
        metrics.connection_opened();
        metrics.connection_closed();
        metrics.connection_rejected();
        metrics.request();
        metrics.upstream_error("timeout");
        let text = metrics.render();
        assert!(text.contains("quantumkit_connections_active 1\n"));
        assert!(text.contains("quantumkit_connections_rejected_total 1\n"));
        assert!(text.contains("quantumkit_requests_total 1\n"));
        assert!(text.contains("quantumkit_upstream_errors_total{kind=\"timeout\"} 1\n"));
    }

    #[test]
    fn snapshot_counts_classical_connections() {
        let snapshot = sample().snapshot();
        assert_eq!(
            snapshot,
            Snapshot {
                total: 3,
                classical: 1,
                failures: 1,
                client_cert_refusals: 0,
                upstream_total: 0,
                upstream_classical: 0,
            }
        );
    }

    #[test]
    fn a_snapshot_counts_clients_refused_for_their_certificate() {
        let metrics = sample();
        metrics.handshake_failure(CLIENT_CERT_REFUSED);
        metrics.handshake_failure(CLIENT_CERT_REFUSED);
        let snapshot = metrics.snapshot();
        assert_eq!((snapshot.failures, snapshot.client_cert_refusals), (3, 2));
        assert_eq!(parse_snapshot(&metrics.render()), snapshot);
    }

    #[test]
    fn a_snapshot_can_be_read_back_from_the_text() {
        let metrics = sample();
        assert_eq!(parse_snapshot(&metrics.render()), metrics.snapshot());
        assert_eq!(parse_snapshot("garbage\n# nothing"), Snapshot::default());
    }

    #[test]
    fn an_unknown_group_is_counted_as_classical() {
        let metrics = Metrics::default();
        metrics.handshake(None, TlsVersion::Tls12);
        assert_eq!(metrics.snapshot().classical, 1);
        assert!(metrics.render().contains("group=\"unknown\""));
    }
}
