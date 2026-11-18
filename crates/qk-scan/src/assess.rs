//! Turns the outcomes of the three probes into a report. Pure: no I/O.
//!
//! The rule throughout is that "not protected" needs evidence. A probe that never
//! got as far as a TLS answer proves nothing, so it yields "unknown".

use qk_core::{Finding, Impersonation, Protection, TargetReport, UnknownReason};

use crate::cert::inspect;
use crate::fix::fix_for;
use crate::probe::{Connected, ProbeResult, Stage};
use crate::target::Target;

/// Grade one target from its post-quantum-only, default and classical-only probes.
pub fn assess(
    target: &Target,
    pq: &ProbeResult,
    default: &ProbeResult,
    classical: &ProbeResult,
) -> TargetReport {
    let connected = |result: &ProbeResult| match result {
        ProbeResult::Connected(connected) => Some(connected.clone()),
        _ => None,
    };
    let pq_connected = connected(pq);
    let default_connected = connected(default);
    let classical_connected = connected(classical);
    let other_connected = default_connected.is_some() || classical_connected.is_some();
    let too_old =
        matches!(default, ProbeResult::TlsTooOld) || matches!(classical, ProbeResult::TlsTooOld);

    let pq_group = pq_connected
        .as_ref()
        .and_then(|connected| connected.group.clone())
        .filter(|group| group.is_post_quantum());

    let (recorded_traffic, unknown_reason) = if pq_group.is_some() {
        (Protection::Protected, None)
    } else if other_connected {
        match pq {
            ProbeResult::TimedOut {
                during: Stage::Handshake,
            } => (Protection::Unknown, Some(UnknownReason::PqHandshakeDropped)),
            ProbeResult::Rejected { .. } => (Protection::NotProtected, None),
            // The post-quantum probe never reached the TLS layer: no evidence either way.
            _ => (Protection::Unknown, Some(UnknownReason::Unreachable)),
        }
    } else if too_old {
        (Protection::Unknown, Some(UnknownReason::TlsTooOld))
    } else if matches!(
        pq,
        ProbeResult::Unreachable { .. }
            | ProbeResult::TimedOut {
                during: Stage::Connect
            }
    ) {
        (Protection::Unknown, Some(UnknownReason::Unreachable))
    } else {
        (Protection::Unknown, Some(UnknownReason::HandshakeFailed))
    };

    let detail = match unknown_reason {
        Some(UnknownReason::HandshakeFailed) => {
            [default, pq, classical]
                .into_iter()
                .find_map(|result| match result {
                    ProbeResult::Rejected { detail } => Some(detail.clone()),
                    _ => None,
                })
        }
        Some(UnknownReason::Unreachable) => {
            [pq, default, classical]
                .into_iter()
                .find_map(|result| match result {
                    ProbeResult::Unreachable { detail } => Some(detail.clone()),
                    _ => None,
                })
        }
        _ => None,
    };

    // Certificate facts come from whichever probe got one, preferring the browser-like offer.
    let with_certificate: Option<&Connected> =
        [&default_connected, &pq_connected, &classical_connected]
            .into_iter()
            .flatten()
            .next();
    let certificate = with_certificate
        .and_then(|connected| connected.leaf_cert_der.as_deref())
        .and_then(inspect);
    let impersonation = match &certificate {
        Some(info) if info.post_quantum => Impersonation::PostQuantum,
        Some(_) => Impersonation::NotYet,
        None => Impersonation::Unknown,
    };

    let mut report = TargetReport {
        target: target.to_string(),
        recorded_traffic,
        unknown_reason,
        detail,
        pq_group: pq_group.map(Finding::observed),
        preferred_group: default_connected
            .as_ref()
            .and_then(|connected| connected.group.clone())
            .map(Finding::observed),
        classical_accepted: match classical {
            ProbeResult::Connected(_) => Some(true),
            ProbeResult::Rejected { .. } => Some(false),
            _ => None,
        },
        max_tls_version: default_connected
            .as_ref()
            .map(|connected| Finding::observed(connected.tls_version)),
        impersonation,
        certificate: certificate.map(Finding::observed),
        certificate_error: with_certificate.and_then(|connected| connected.cert_error.clone()),
        server_software: default_connected
            .as_ref()
            .and_then(|connected| connected.server_header.clone())
            .map(Finding::inferred),
        fix: None,
    };
    report.fix = fix_for(&report);
    report
}

#[cfg(test)]
mod tests {
    use qk_core::{Evidence, Group, Protection, TlsVersion, UnknownReason};
    use TlsVersion::{Tls12, Tls13};

    use super::assess;
    use crate::probe::{Connected, ProbeResult, Stage};
    use crate::target::Target;

    fn conn(group: u16, version: TlsVersion, server: Option<&str>) -> ProbeResult {
        ProbeResult::Connected(Connected {
            tls_version: version,
            group: Some(Group::from_iana(group)),
            leaf_cert_der: None,
            cert_error: None,
            server_header: server.map(str::to_string),
        })
    }

    fn rej() -> ProbeResult {
        ProbeResult::Rejected {
            detail: "handshake failure".into(),
        }
    }

    fn t() -> Target {
        Target {
            host: "a.example".into(),
            port: 443,
        }
    }

    #[test]
    fn hybrid_server_is_protected_and_observed() {
        let r = assess(
            &t(),
            &conn(0x11EC, Tls13, None),
            &conn(0x11EC, Tls13, Some("Caddy")),
            &conn(0x1D, Tls13, None),
        );
        assert_eq!(r.target, "a.example:443");
        assert_eq!(r.recorded_traffic, Protection::Protected);
        let group = r.pq_group.unwrap();
        assert_eq!(group.value.name, "X25519MLKEM768");
        assert_eq!(group.evidence, Evidence::Observed);
        assert_eq!(r.classical_accepted, Some(true));
        assert_eq!(r.server_software.unwrap().evidence, Evidence::Inferred);
        assert_eq!(r.fix, None);
    }

    #[test]
    fn pure_mlkem_counts_as_protected() {
        let r = assess(
            &t(),
            &conn(0x0202, Tls13, None),
            &conn(0x1D, Tls13, None),
            &conn(0x1D, Tls13, None),
        );
        assert_eq!(r.recorded_traffic, Protection::Protected);
    }

    #[test]
    fn classical_nginx_gets_the_nginx_fix() {
        let r = assess(
            &t(),
            &rej(),
            &conn(0x1D, Tls13, Some("nginx/1.24.0")),
            &conn(0x1D, Tls13, None),
        );
        assert_eq!(r.recorded_traffic, Protection::NotProtected);
        assert_eq!(r.preferred_group.unwrap().value.name, "X25519");
        assert_eq!(
            r.fix.as_deref(),
            Some("Upgrade to nginx built with OpenSSL 3.5 or later; hybrid key exchange is then on by default.")
        );
    }

    #[test]
    fn other_software_gets_its_own_fix() {
        let fix = |server: Option<&str>| {
            assess(&t(), &rej(), &conn(0x1D, Tls13, server), &rej())
                .fix
                .unwrap()
        };
        assert!(fix(Some("Apache/2.4.58 (Ubuntu)")).starts_with("Upgrade to Apache httpd built"));
        assert!(fix(Some("Caddy")).starts_with("Upgrade to Caddy 2.10 or later"));
        assert!(fix(Some("Microsoft-IIS/10.0")).starts_with("Upgrade this server's TLS library"));
        assert!(fix(None).starts_with("Upgrade this server's TLS library"));
    }

    #[test]
    fn tls12_only_fix_starts_with_enable_tls13() {
        let r = assess(
            &t(),
            &rej(),
            &conn(0x17, Tls12, None),
            &conn(0x17, Tls12, None),
        );
        assert_eq!(r.recorded_traffic, Protection::NotProtected);
        assert_eq!(r.max_tls_version.unwrap().value, Tls12);
        assert!(r.fix.unwrap().starts_with(
            "Enable TLS 1.3 first; post-quantum key exchange needs it. Then: Upgrade"
        ));
    }

    #[test]
    fn dropped_pq_hello_is_unknown_not_unprotected() {
        let dropped = ProbeResult::TimedOut {
            during: Stage::Handshake,
        };
        let r = assess(&t(), &dropped, &dropped, &conn(0x1D, Tls13, None));
        assert_eq!(r.recorded_traffic, Protection::Unknown);
        assert_eq!(r.unknown_reason, Some(UnknownReason::PqHandshakeDropped));
        assert!(r.fix.unwrap().contains("firewall or load balancer"));
    }

    #[test]
    fn pq_probe_that_never_connected_is_unknown_not_unprotected() {
        let no_connect = ProbeResult::TimedOut {
            during: Stage::Connect,
        };
        let r = assess(
            &t(),
            &no_connect,
            &conn(0x1D, Tls13, None),
            &conn(0x1D, Tls13, None),
        );
        assert_eq!(r.recorded_traffic, Protection::Unknown);
        assert_eq!(r.unknown_reason, Some(UnknownReason::Unreachable));
    }

    #[test]
    fn too_old_unreachable_and_not_tls_are_unknown() {
        let unreachable = ProbeResult::Unreachable {
            detail: "refused".into(),
        };
        let too_old = assess(
            &t(),
            &rej(),
            &ProbeResult::TlsTooOld,
            &ProbeResult::TlsTooOld,
        );
        assert_eq!(too_old.recorded_traffic, Protection::Unknown);
        assert_eq!(too_old.unknown_reason, Some(UnknownReason::TlsTooOld));
        assert!(too_old.fix.unwrap().contains("TLS 1.1 or older"));

        let gone = assess(&t(), &unreachable, &unreachable, &unreachable);
        assert_eq!(gone.unknown_reason, Some(UnknownReason::Unreachable));
        assert_eq!(gone.fix, None);

        let not_tls = ProbeResult::Rejected {
            detail: "No TLS service answered on this port".into(),
        };
        let r = assess(&t(), &not_tls, &not_tls, &not_tls);
        assert_eq!(r.recorded_traffic, Protection::Unknown);
        assert_eq!(r.unknown_reason, Some(UnknownReason::HandshakeFailed));
        assert_eq!(
            r.detail.as_deref(),
            Some("No TLS service answered on this port")
        );
    }

    #[test]
    fn classical_rejection_is_recorded() {
        let r = assess(
            &t(),
            &conn(0x11EC, Tls13, None),
            &conn(0x11EC, Tls13, None),
            &rej(),
        );
        assert_eq!(r.classical_accepted, Some(false));
    }
}
