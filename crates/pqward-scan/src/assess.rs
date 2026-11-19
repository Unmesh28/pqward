//! Turns the outcomes of the three probes into a report. Pure: no I/O.
//!
//! Two rules decide every grade:
//!
//! * "Protected" describes what a client offering what current browsers offer
//!   actually gets. A server that can do post-quantum key exchange but hands such
//!   a client a classical one is not protected.
//! * "Not protected" needs an observed TLS answer. A probe that was cut off or
//!   never reached the TLS layer proves nothing, so it yields "unknown".

use pqward_core::{Finding, Impersonation, Protection, TargetReport, UnknownReason};

use crate::cert::{chain_is_post_quantum, inspect};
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
    let too_old =
        matches!(default, ProbeResult::TlsTooOld) || matches!(classical, ProbeResult::TlsTooOld);

    // What the server negotiated when offered nothing but post-quantum groups.
    let pq_group = pq_connected
        .as_ref()
        .and_then(|connected| connected.group.clone())
        .filter(|group| group.is_post_quantum());
    // What it chose from a browser-like offer.
    let preferred_group = default_connected
        .as_ref()
        .and_then(|connected| connected.group.clone());
    let browser_gets_pq = preferred_group
        .as_ref()
        .is_some_and(|group| group.is_post_quantum());

    let unknown = |reason| (Protection::Unknown, Some(reason));
    let (recorded_traffic, unknown_reason) = if browser_gets_pq {
        if pq_group.is_some() {
            (Protection::Protected, None)
        } else {
            // A server that just negotiated a post-quantum group would not then
            // fail to: the probes did not all reach the same thing.
            unknown(UnknownReason::Inconsistent)
        }
    } else if pq_group.is_some() {
        match default {
            // Capable, but a browser-like client is handed a classical group.
            ProbeResult::Connected(_) => (Protection::NotProtected, None),
            // It accepts post-quantum groups and refuses the browser-like offer:
            // nothing classical is on offer, so every connection it makes is protected.
            ProbeResult::Rejected { .. } => (Protection::Protected, None),
            _ => unknown(UnknownReason::Inconsistent),
        }
    } else if default_connected.is_some() || classical_connected.is_some() {
        match pq {
            ProbeResult::Rejected { .. } => (Protection::NotProtected, None),
            ProbeResult::TimedOut {
                during: Stage::Handshake,
            } => unknown(UnknownReason::PqHandshakeDropped),
            ProbeResult::Aborted { .. } => unknown(UnknownReason::PqHandshakeAborted),
            // The post-quantum probe never reached the TLS layer although the others did.
            _ => unknown(UnknownReason::Inconsistent),
        }
    } else if too_old {
        unknown(UnknownReason::TlsTooOld)
    } else if matches!(
        pq,
        ProbeResult::Unreachable { .. }
            | ProbeResult::TimedOut {
                during: Stage::Connect
            }
    ) {
        unknown(UnknownReason::Unreachable)
    } else {
        unknown(UnknownReason::HandshakeFailed)
    };

    let all_silent = [pq, default, classical].into_iter().all(|result| {
        matches!(
            result,
            ProbeResult::TimedOut {
                during: Stage::Handshake
            }
        )
    });
    let detail = match unknown_reason {
        Some(UnknownReason::HandshakeFailed) if all_silent => {
            Some("no reply to any TLS handshake".to_string())
        }
        Some(UnknownReason::HandshakeFailed) => {
            [default, pq, classical]
                .into_iter()
                .find_map(|result| match result {
                    ProbeResult::Rejected { detail } | ProbeResult::Aborted { detail } => {
                        Some(detail.clone())
                    }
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
    let leaf = with_certificate.and_then(|connected| connected.leaf_cert_der.as_deref());
    let certificate = leaf.and_then(inspect);
    let chain_post_quantum = match (leaf, with_certificate) {
        (Some(leaf), Some(connected)) => chain_is_post_quantum(leaf, &connected.intermediates_der),
        _ => false,
    };
    let impersonation = match &certificate {
        Some(_) if chain_post_quantum => Impersonation::PostQuantum,
        Some(_) => Impersonation::NotYet,
        None => Impersonation::Unknown,
    };

    let mut report = TargetReport {
        target: target.to_string(),
        protocol: pqward_core::Protocol::Tls,
        address: None,
        recorded_traffic,
        unknown_reason,
        detail,
        pq_group: pq_group.map(Finding::observed),
        preferred_group: preferred_group.map(Finding::observed),
        classical_accepted: match classical {
            ProbeResult::Connected(_) => Some(true),
            ProbeResult::Rejected { .. } => Some(false),
            _ => None,
        },
        note: None,
        max_tls_version: default_connected
            .as_ref()
            .map(|connected| Finding::observed(connected.tls_version)),
        cipher: default_connected
            .as_ref()
            .and_then(|connected| connected.cipher_suite.clone())
            .map(Finding::observed),
        impersonation,
        certificate: certificate.map(Finding::observed),
        certificate_error: with_certificate.and_then(|connected| connected.cert_error.clone()),
        server_software: default_connected
            .as_ref()
            .and_then(|connected| connected.server_header.clone())
            .map(Finding::inferred),
        ssh_kex: None,
        ssh_host_keys: None,
        fix: None,
    };
    report.fix = fix_for(&report);
    report
}

#[cfg(test)]
mod tests {
    use pqward_core::{Evidence, Group, Impersonation, Protection, TlsVersion, UnknownReason};
    use TlsVersion::{Tls12, Tls13};

    use super::assess;
    use crate::probe::{Connected, ProbeResult, Stage};
    use crate::target::Target;

    const PQ_SELF_SIGNED: &[u8] = include_bytes!("../tests/fixtures/mldsa65-self-signed.der");
    const PQ_KEY_CLASSICAL_ISSUER: &[u8] =
        include_bytes!("../tests/fixtures/mldsa65-signed-by-ecdsa.der");

    const HYBRID: u16 = 0x11EC;
    const PURE: u16 = 0x0202;
    const X25519: u16 = 0x1D;

    fn connected(group: u16, version: TlsVersion, server: Option<&str>) -> Connected {
        Connected {
            tls_version: version,
            group: Some(Group::from_iana(group)),
            cipher_suite: None,
            leaf_cert_der: None,
            intermediates_der: Vec::new(),
            cert_error: None,
            server_header: server.map(str::to_string),
        }
    }

    fn conn(group: u16, version: TlsVersion, server: Option<&str>) -> ProbeResult {
        ProbeResult::Connected(connected(group, version, server))
    }

    fn conn_with_cert(leaf: &[u8]) -> ProbeResult {
        ProbeResult::Connected(Connected {
            leaf_cert_der: Some(leaf.to_vec()),
            ..connected(HYBRID, Tls13, None)
        })
    }

    fn rej() -> ProbeResult {
        ProbeResult::Rejected {
            detail: "handshake failure".into(),
        }
    }

    fn aborted() -> ProbeResult {
        ProbeResult::Aborted {
            detail: "server closed the connection during the handshake".into(),
        }
    }

    fn handshake_timeout() -> ProbeResult {
        ProbeResult::TimedOut {
            during: Stage::Handshake,
        }
    }

    fn t() -> Target {
        Target {
            host: "a.example".into(),
            port: 443,
            protocol: pqward_core::Protocol::Tls,
        }
    }

    #[test]
    fn hybrid_server_is_protected_and_observed() {
        let r = assess(
            &t(),
            &conn(HYBRID, Tls13, None),
            &conn(HYBRID, Tls13, Some("Caddy")),
            &conn(X25519, Tls13, None),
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
    fn server_that_supports_pq_but_gives_browsers_classical_is_not_protected() {
        let r = assess(
            &t(),
            &conn(HYBRID, Tls13, None),
            &conn(X25519, Tls13, Some("nginx/1.30.6")),
            &conn(X25519, Tls13, None),
        );
        assert_eq!(r.recorded_traffic, Protection::NotProtected);
        assert_eq!(r.pq_group.unwrap().value.name, "X25519MLKEM768");
        assert_eq!(r.preferred_group.unwrap().value.name, "X25519");
        assert!(r.fix.unwrap().starts_with(
            "This server supports post-quantum key exchange but prefers a classical one."
        ));
    }

    #[test]
    fn pure_mlkem_alone_does_not_protect_browser_traffic() {
        // Browsers offer the hybrid, not pure ML-KEM, so they get the classical group.
        let r = assess(
            &t(),
            &conn(PURE, Tls13, None),
            &conn(X25519, Tls13, None),
            &conn(X25519, Tls13, None),
        );
        assert_eq!(r.recorded_traffic, Protection::NotProtected);
    }

    #[test]
    fn server_that_refuses_everything_but_pq_is_protected() {
        let r = assess(&t(), &conn(PURE, Tls13, None), &rej(), &rej());
        assert_eq!(r.recorded_traffic, Protection::Protected);
        assert_eq!(r.pq_group.unwrap().value.name, "MLKEM1024");
        assert_eq!(r.classical_accepted, Some(false));
    }

    #[test]
    fn pq_on_the_browser_like_probe_is_never_reported_as_no() {
        let r = assess(
            &t(),
            &rej(),
            &conn(HYBRID, Tls13, Some("nginx")),
            &conn(X25519, Tls13, None),
        );
        assert_eq!(r.recorded_traffic, Protection::Unknown);
        assert_eq!(r.unknown_reason, Some(UnknownReason::Inconsistent));
        assert!(r.fix.unwrap().starts_with("Scan again."));
    }

    #[test]
    fn pq_probe_alone_without_a_browser_like_answer_is_inconsistent() {
        let r = assess(
            &t(),
            &conn(HYBRID, Tls13, None),
            &handshake_timeout(),
            &conn(X25519, Tls13, None),
        );
        assert_eq!(r.recorded_traffic, Protection::Unknown);
        assert_eq!(r.unknown_reason, Some(UnknownReason::Inconsistent));
    }

    #[test]
    fn classical_nginx_gets_the_nginx_fix() {
        let r = assess(
            &t(),
            &rej(),
            &conn(X25519, Tls13, Some("nginx/1.24.0")),
            &conn(X25519, Tls13, None),
        );
        assert_eq!(r.recorded_traffic, Protection::NotProtected);
        assert_eq!(r.preferred_group.unwrap().value.name, "X25519");
        assert_eq!(
            r.fix.as_deref(),
            Some("Upgrade to nginx built with OpenSSL 3.5 or later; hybrid key exchange is then on by default. (Assumes nginx, named in the Server header, terminates TLS here.)")
        );
    }

    #[test]
    fn other_software_gets_its_own_fix() {
        let fix = |server: Option<&str>| {
            assess(&t(), &rej(), &conn(X25519, Tls13, server), &rej())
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
        let r = assess(
            &t(),
            &handshake_timeout(),
            &handshake_timeout(),
            &conn(X25519, Tls13, None),
        );
        assert_eq!(r.recorded_traffic, Protection::Unknown);
        assert_eq!(r.unknown_reason, Some(UnknownReason::PqHandshakeDropped));
        assert!(r.fix.unwrap().contains("firewall or load balancer"));
    }

    #[test]
    fn connection_closed_without_a_tls_reply_is_unknown_not_a_refusal() {
        let r = assess(&t(), &aborted(), &aborted(), &conn(X25519, Tls13, None));
        assert_eq!(r.recorded_traffic, Protection::Unknown);
        assert_eq!(r.unknown_reason, Some(UnknownReason::PqHandshakeAborted));
    }

    #[test]
    fn pq_probe_that_never_connected_is_unknown_not_unprotected() {
        let no_connect = ProbeResult::TimedOut {
            during: Stage::Connect,
        };
        let r = assess(
            &t(),
            &no_connect,
            &conn(X25519, Tls13, None),
            &conn(X25519, Tls13, None),
        );
        assert_eq!(r.recorded_traffic, Protection::Unknown);
        assert_eq!(r.unknown_reason, Some(UnknownReason::Inconsistent));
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
            &conn(HYBRID, Tls13, None),
            &conn(HYBRID, Tls13, None),
            &rej(),
        );
        assert_eq!(r.classical_accepted, Some(false));
    }

    #[test]
    fn fully_post_quantum_certificate_chain_is_impersonation_safe() {
        let probe = conn_with_cert(PQ_SELF_SIGNED);
        let r = assess(&t(), &probe, &probe, &rej());
        assert_eq!(r.impersonation, Impersonation::PostQuantum);
    }

    #[test]
    fn post_quantum_key_signed_by_a_classical_authority_is_not_yet_safe() {
        let probe = conn_with_cert(PQ_KEY_CLASSICAL_ISSUER);
        let r = assess(&t(), &probe, &probe, &rej());
        assert_eq!(r.impersonation, Impersonation::NotYet);
        let certificate = r.certificate.unwrap().value;
        assert_eq!(certificate.key_algorithm, "ML-DSA-65");
        assert_eq!(certificate.signature_algorithm, "ECDSA with SHA-256");
    }

    #[test]
    fn a_classical_intermediate_makes_the_chain_not_yet_safe() {
        let probe = ProbeResult::Connected(Connected {
            leaf_cert_der: Some(PQ_SELF_SIGNED.to_vec()),
            intermediates_der: vec![include_bytes!("../tests/fixtures/ecdsa-p256-ca.der").to_vec()],
            ..connected(HYBRID, Tls13, None)
        });
        let r = assess(&t(), &probe, &probe, &rej());
        assert_eq!(r.impersonation, Impersonation::NotYet);
    }

    #[test]
    fn software_specific_fixes_say_what_they_assume() {
        let fix = |server: &str| {
            assess(&t(), &rej(), &conn(X25519, Tls13, Some(server)), &rej())
                .fix
                .unwrap()
        };
        assert!(fix("Apache")
            .ends_with("(Assumes Apache httpd, named in the Server header, terminates TLS here.)"));
        assert!(fix("Caddy")
            .ends_with("(Assumes Caddy, named in the Server header, terminates TLS here.)"));
        assert!(!fix("Microsoft-IIS/10.0").contains("Assumes"));
    }

    #[test]
    fn silence_on_every_handshake_is_named() {
        let r = assess(
            &t(),
            &handshake_timeout(),
            &handshake_timeout(),
            &handshake_timeout(),
        );
        assert_eq!(r.unknown_reason, Some(UnknownReason::HandshakeFailed));
        assert_eq!(r.detail.as_deref(), Some("no reply to any TLS handshake"));
    }

    #[test]
    fn cipher_of_the_browser_like_probe_is_reported() {
        let default = ProbeResult::Connected(Connected {
            cipher_suite: Some("TLS_AES_128_GCM_SHA256".to_string()),
            ..connected(HYBRID, Tls13, None)
        });
        let r = assess(&t(), &conn(HYBRID, Tls13, None), &default, &rej());
        let cipher = r.cipher.unwrap();
        assert_eq!(cipher.value, "TLS_AES_128_GCM_SHA256");
        assert_eq!(cipher.evidence, Evidence::Observed);
    }

    #[test]
    fn generic_fix_offers_the_proxy() {
        let fix = assess(&t(), &rej(), &conn(X25519, Tls13, None), &rej())
            .fix
            .unwrap();
        assert!(fix.contains("pqward proxy --to"), "{fix}");
    }
}
