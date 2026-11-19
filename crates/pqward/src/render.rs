//! The plain-text report. Written for people who are not cryptographers:
//! two questions per target, each with what was seen and what to do.

use std::fmt::Write;

use pqward_core::{
    GroupClass, Impersonation, Protection, Protocol, ScanReport, TargetReport, TlsVersion,
    UnknownReason,
};

/// Width of the label column, and of the status column that follows it.
const LABEL_WIDTH: usize = 30;
const STATUS_WIDTH: usize = 10;

/// Render a report as plain text, without colour or terminal control codes.
pub fn render(report: &ScanReport) -> String {
    let mut out = String::new();
    for target in &report.targets {
        render_target(&mut out, target);
        out.push('\n');
    }
    let count = |state| {
        report
            .targets
            .iter()
            .filter(|target| target.recorded_traffic == state)
            .count()
    };
    let total = report.targets.len();
    let noun = if total == 1 { "target" } else { "targets" };
    let _ = writeln!(
        out,
        "Scanned {total} {noun}: {} protected, {} not protected, {} could not be assessed",
        count(Protection::Protected),
        count(Protection::NotProtected),
        count(Protection::Unknown),
    );
    out
}

fn render_target(out: &mut String, target: &TargetReport) {
    let _ = writeln!(out, "{}", target.target);
    if target.protocol == Protocol::Ssh {
        return render_ssh(out, target);
    }

    let (status, trailer) = match target.recorded_traffic {
        Protection::Protected => {
            let trailer = match &target.pq_group {
                Some(group) if group.value.class == GroupClass::PostQuantumHybrid => {
                    format!("hybrid key exchange {} (observed)", group.value.name)
                }
                Some(group) => {
                    format!("post-quantum key exchange {} (observed)", group.value.name)
                }
                None => "post-quantum key exchange (observed)".to_string(),
            };
            ("YES", trailer)
        }
        Protection::NotProtected => {
            let trailer = match (&target.pq_group, &target.preferred_group) {
                (Some(capable), Some(chosen)) => format!(
                    "supports {} but chooses {} when a client offers both (observed)",
                    capable.value.name, chosen.value.name
                ),
                (_, Some(group)) => {
                    format!("server only accepts {} (observed)", group.value.name)
                }
                (_, None) => {
                    "server refused every post-quantum key exchange pqward can offer (observed)"
                        .to_string()
                }
            };
            ("NO", trailer)
        }
        Protection::Unknown => {
            let reason = match target.unknown_reason {
                Some(UnknownReason::Unreachable)
                    if target
                        .detail
                        .as_deref()
                        .is_some_and(|detail| detail.contains("resolve")) =>
                {
                    "host name could not be resolved"
                }
                Some(UnknownReason::Unreachable) => "could not connect",
                Some(UnknownReason::TlsTooOld) => "server only speaks TLS 1.1 or older",
                Some(UnknownReason::PqHandshakeDropped) => "post-quantum handshake got no reply",
                Some(UnknownReason::PqHandshakeAborted) => {
                    "connection closed during the post-quantum handshake"
                }
                Some(UnknownReason::Inconsistent) => "answers differed between connections",
                Some(UnknownReason::HandshakeFailed) | None => {
                    target.detail.as_deref().unwrap_or("handshake failed")
                }
            };
            ("UNKNOWN", reason.to_string())
        }
    };
    status_line(out, "Recorded-traffic protection", status, &trailer);
    if target.recorded_traffic == Protection::Protected && target.classical_accepted == Some(true) {
        plain_line(
            out,
            "Older clients",
            "still get classical key exchange (observed)",
        );
    }

    let label = "Future-impersonation safety";
    let key = target
        .certificate
        .as_ref()
        .map(|certificate| &certificate.value);
    match (target.impersonation, key) {
        (Impersonation::PostQuantum, Some(key)) => {
            let trailer = format!("certificate is {} (observed)", key.key_algorithm);
            status_line(out, label, "YES", &trailer);
        }
        (Impersonation::NotYet, Some(key)) if key.post_quantum => {
            // A post-quantum key does not help while a classical signature vouches for it.
            let trailer = format!(
                "key is {} but the certificate chain is signed with a classical algorithm (observed)",
                key.key_algorithm
            );
            status_line(out, label, "NOT YET", &trailer);
        }
        (Impersonation::NotYet, Some(key)) => {
            let trailer = format!("certificate is {} (observed)", key.key_algorithm);
            status_line(out, label, "NOT YET", &trailer);
            let _ = writeln!(
                out,
                "{:indent$}Nothing to do: public certificate authorities do not issue post-quantum certificates yet.",
                "",
                indent = 2 + LABEL_WIDTH + STATUS_WIDTH
            );
        }
        _ => status_line(out, label, "UNKNOWN", "no certificate was seen"),
    }

    if let Some(problem) = &target.certificate_error {
        plain_line(out, "Certificate problem", &format!("{problem} (observed)"));
        let _ = writeln!(
            out,
            "{:indent$}The server's identity is unproven, so this result describes whatever answered.",
            "",
            indent = 2 + LABEL_WIDTH
        );
    }
    let tls12_only = target
        .max_tls_version
        .as_ref()
        .is_some_and(|version| version.value == TlsVersion::Tls12);
    if tls12_only {
        plain_line(
            out,
            "TLS version",
            "1.2 only: post-quantum key exchange needs TLS 1.3 (observed)",
        );
    }
    let aes_128 = target
        .cipher
        .as_ref()
        .is_some_and(|cipher| cipher.value.contains("AES_128"));
    if aes_128 {
        plain_line(
            out,
            "Symmetric cipher",
            "AES-128 (observed). Informational: AES-256 gives a wider margin.",
        );
    }
    if let Some(software) = &target.server_software {
        plain_line(
            out,
            "Server software",
            &format!("{} (inferred from Server header)", software.value),
        );
    }
    if let Some(fix) = &target.fix {
        plain_line(out, "Fix", fix);
    }
}

/// An SSH server. The questions are the same; what can be observed differs: the
/// server announces what it offers, and the client decides which one is used.
fn render_ssh(out: &mut String, target: &TargetReport) {
    match target.recorded_traffic {
        Protection::Protected => {
            let name = target
                .pq_group
                .as_ref()
                .map_or("unnamed", |group| group.value.name.as_str());
            status_line(
                out,
                "Recorded-traffic protection",
                "YES",
                &format!("post-quantum key exchange offered: {name} (observed)"),
            );
            if let Some(note) = &target.note {
                plain_line(out, "Chosen by", note);
            }
            if target.classical_accepted == Some(true) {
                plain_line(
                    out,
                    "Older clients",
                    "still get classical key exchange (observed)",
                );
            }
        }
        Protection::NotProtected => status_line(
            out,
            "Recorded-traffic protection",
            "NO",
            "server offers no post-quantum key exchange (observed)",
        ),
        Protection::Unknown => {
            let reason = match target.unknown_reason {
                Some(UnknownReason::Unreachable)
                    if target
                        .detail
                        .as_deref()
                        .is_some_and(|detail| detail.contains("resolve")) =>
                {
                    "host name could not be resolved"
                }
                Some(UnknownReason::Unreachable) => "could not connect",
                _ => target.detail.as_deref().unwrap_or("no SSH greeting"),
            };
            status_line(out, "Recorded-traffic protection", "UNKNOWN", reason);
        }
    }

    if let Some(host_keys) = &target.ssh_host_keys {
        status_line(
            out,
            "Future-impersonation safety",
            "NOT YET",
            &format!(
                "host keys offered: {} (observed)",
                host_keys.value.join(", ")
            ),
        );
        let _ = writeln!(
            out,
            "{:indent$}Nothing to do: no post-quantum host key type is standardized yet.",
            "",
            indent = 2 + LABEL_WIDTH + STATUS_WIDTH
        );
    }
    if let Some(software) = &target.server_software {
        plain_line(
            out,
            "Server software",
            &format!("{} (inferred from the SSH banner)", software.value),
        );
    }
    if let Some(fix) = &target.fix {
        plain_line(out, "Fix", fix);
    }
}

fn status_line(out: &mut String, label: &str, status: &str, trailer: &str) {
    let _ = writeln!(
        out,
        "  {label:<LABEL_WIDTH$}{status:<STATUS_WIDTH$}{trailer}"
    );
}

fn plain_line(out: &mut String, label: &str, text: &str) {
    let _ = writeln!(out, "  {label:<LABEL_WIDTH$}{text}");
}

#[cfg(test)]
mod tests {
    use pqward_core::{
        CertInfo, Finding, Group, Impersonation, Protection, ScanReport, TargetReport, TlsVersion,
        UnknownReason, SCHEMA_VERSION,
    };

    use super::render;

    fn report_with(targets: Vec<TargetReport>) -> ScanReport {
        ScanReport {
            schema_version: SCHEMA_VERSION,
            targets,
        }
    }

    fn cert(key_algorithm: &str) -> Option<Finding<CertInfo>> {
        Some(Finding::observed(CertInfo {
            key_algorithm: key_algorithm.to_string(),
            signature_algorithm: "RSA with SHA-256".to_string(),
            not_after: "2027-01-01T00:00:00Z".to_string(),
            post_quantum: key_algorithm.starts_with("ML-DSA"),
        }))
    }

    fn protected() -> TargetReport {
        TargetReport {
            recorded_traffic: Protection::Protected,
            unknown_reason: None,
            pq_group: Some(Finding::observed(Group::from_iana(0x11EC))),
            preferred_group: Some(Finding::observed(Group::from_iana(0x11EC))),
            max_tls_version: Some(Finding::observed(TlsVersion::Tls13)),
            impersonation: Impersonation::NotYet,
            certificate: cert("ECDSA P-256"),
            ..TargetReport::unknown("shop.example.com:443", UnknownReason::Unreachable, None)
        }
    }

    fn not_protected_nginx() -> TargetReport {
        TargetReport {
            recorded_traffic: Protection::NotProtected,
            unknown_reason: None,
            preferred_group: Some(Finding::observed(Group::from_iana(0x1D))),
            max_tls_version: Some(Finding::observed(TlsVersion::Tls13)),
            impersonation: Impersonation::NotYet,
            certificate: cert("RSA 2048"),
            server_software: Some(Finding::inferred("nginx/1.24.0".to_string())),
            fix: Some("Upgrade to nginx built with OpenSSL 3.5 or later; hybrid key exchange is then on by default.".to_string()),
            ..TargetReport::unknown("api.example.com:8443", UnknownReason::Unreachable, None)
        }
    }

    fn tls12_only() -> TargetReport {
        TargetReport {
            max_tls_version: Some(Finding::observed(TlsVersion::Tls12)),
            preferred_group: Some(Finding::observed(Group::from_iana(0x17))),
            certificate_error: Some("certificate has expired".to_string()),
            ..not_protected_nginx()
        }
    }

    fn dropped() -> TargetReport {
        TargetReport::unknown(
            "lb.example.com:443",
            UnknownReason::PqHandshakeDropped,
            None,
        )
    }

    fn too_old() -> TargetReport {
        TargetReport::unknown("old.example.com:443", UnknownReason::TlsTooOld, None)
    }

    fn unreachable() -> TargetReport {
        TargetReport::unknown("gone.example.com:443", UnknownReason::Unreachable, None)
    }

    fn not_tls() -> TargetReport {
        TargetReport::unknown(
            "mail.example.com:25",
            UnknownReason::HandshakeFailed,
            Some("No TLS service answered on this port".to_string()),
        )
    }

    #[test]
    fn renders_unprotected_target() {
        let out = render(&report_with(vec![not_protected_nginx()]));
        assert_eq!(
            out,
            "\
api.example.com:8443
  Recorded-traffic protection   NO        server only accepts X25519 (observed)
  Future-impersonation safety   NOT YET   certificate is RSA 2048 (observed)
                                          Nothing to do: public certificate authorities do not issue post-quantum certificates yet.
  Server software               nginx/1.24.0 (inferred from Server header)
  Fix                           Upgrade to nginx built with OpenSSL 3.5 or later; hybrid key exchange is then on by default.

Scanned 1 target: 0 protected, 1 not protected, 0 could not be assessed
"
        );
    }

    #[test]
    fn renders_protected_target() {
        let out = render(&report_with(vec![protected()]));
        assert!(out.contains(
            "  Recorded-traffic protection   YES       hybrid key exchange X25519MLKEM768 (observed)\n"
        ));
        assert!(!out.contains("  Fix "));
        assert!(!out.contains("  TLS version "));
        assert!(out.ends_with(
            "Scanned 1 target: 1 protected, 0 not protected, 0 could not be assessed\n"
        ));
    }

    #[test]
    fn pure_post_quantum_group_is_not_called_hybrid() {
        let report = TargetReport {
            pq_group: Some(Finding::observed(Group::from_iana(0x0202))),
            ..protected()
        };
        let out = render(&report_with(vec![report]));
        assert!(out.contains("YES       post-quantum key exchange MLKEM1024 (observed)\n"));
    }

    #[test]
    fn post_quantum_certificate_is_yes() {
        let report = TargetReport {
            impersonation: Impersonation::PostQuantum,
            certificate: cert("ML-DSA-65"),
            ..protected()
        };
        let out = render(&report_with(vec![report]));
        assert!(out.contains(
            "  Future-impersonation safety   YES       certificate is ML-DSA-65 (observed)\n"
        ));
        assert!(!out.contains("Nothing to do"));
    }

    #[test]
    fn tls12_and_certificate_problem_lines_appear_when_relevant() {
        let out = render(&report_with(vec![tls12_only()]));
        assert!(
            out.contains("  Certificate problem           certificate has expired (observed)\n")
        );
        assert!(out.contains(
            "  TLS version                   1.2 only: post-quantum key exchange needs TLS 1.3 (observed)\n"
        ));
        assert!(out.contains("NO        server only accepts secp256r1 (observed)\n"));
    }

    #[test]
    fn unknown_targets_say_why() {
        let out = render(&report_with(vec![
            dropped(),
            too_old(),
            unreachable(),
            not_tls(),
        ]));
        assert!(out.contains("UNKNOWN   post-quantum handshake got no reply\n"));
        assert!(out.contains("UNKNOWN   server only speaks TLS 1.1 or older\n"));
        assert!(out.contains("UNKNOWN   could not connect\n"));
        assert!(out.contains("UNKNOWN   No TLS service answered on this port\n"));
        assert!(out.ends_with(
            "Scanned 4 targets: 0 protected, 0 not protected, 4 could not be assessed\n"
        ));
    }

    #[test]
    fn handshake_failure_without_detail_has_a_fallback() {
        let report = TargetReport::unknown("x.example:443", UnknownReason::HandshakeFailed, None);
        let out = render(&report_with(vec![report]));
        assert!(out.contains("UNKNOWN   handshake failed\n"));
    }

    #[test]
    fn never_says_quantum_safe_and_never_emits_escape_codes() {
        for report in [
            protected(),
            not_protected_nginx(),
            tls12_only(),
            dropped(),
            too_old(),
            unreachable(),
            not_tls(),
        ] {
            let out = render(&report_with(vec![report])).to_lowercase();
            assert!(!out.contains("quantum-safe"));
            assert!(!out.contains("quantum safe"));
            assert!(!out.contains('\x1b'));
        }
    }

    #[test]
    fn empty_report_renders_only_the_summary() {
        assert_eq!(
            render(&report_with(vec![])),
            "Scanned 0 targets: 0 protected, 0 not protected, 0 could not be assessed\n"
        );
    }

    #[test]
    fn server_that_prefers_classical_is_explained() {
        let report = TargetReport {
            pq_group: Some(Finding::observed(Group::from_iana(0x11EC))),
            ..not_protected_nginx()
        };
        let out = render(&report_with(vec![report]));
        assert!(out.contains(
            "NO        supports X25519MLKEM768 but chooses X25519 when a client offers both (observed)\n"
        ));
    }

    #[test]
    fn protected_target_that_still_accepts_classical_says_so() {
        let accepts = TargetReport {
            classical_accepted: Some(true),
            ..protected()
        };
        let out = render(&report_with(vec![accepts]));
        assert!(out.contains(
            "  Older clients                 still get classical key exchange (observed)\n"
        ));

        let refuses = TargetReport {
            classical_accepted: Some(false),
            ..protected()
        };
        assert!(!render(&report_with(vec![refuses])).contains("Older clients"));
        assert!(!render(&report_with(vec![not_protected_nginx()])).contains("Older clients"));
    }

    #[test]
    fn new_unknown_reasons_are_worded() {
        let inconsistent =
            TargetReport::unknown("lb.example.com:443", UnknownReason::Inconsistent, None);
        let aborted = TargetReport::unknown(
            "fw.example.com:443",
            UnknownReason::PqHandshakeAborted,
            None,
        );
        let out = render(&report_with(vec![inconsistent, aborted]));
        assert!(out.contains("UNKNOWN   answers differed between connections\n"));
        assert!(out.contains("UNKNOWN   connection closed during the post-quantum handshake\n"));
    }

    #[test]
    fn post_quantum_key_with_a_classical_chain_is_not_yet_and_says_why() {
        let report = TargetReport {
            impersonation: Impersonation::NotYet,
            certificate: Some(Finding::observed(CertInfo {
                key_algorithm: "ML-DSA-65".to_string(),
                signature_algorithm: "ECDSA with SHA-256".to_string(),
                not_after: "2027-01-01T00:00:00Z".to_string(),
                post_quantum: true,
            })),
            ..protected()
        };
        let out = render(&report_with(vec![report]));
        assert!(out.contains(
            "NOT YET   key is ML-DSA-65 but the certificate chain is signed with a classical algorithm (observed)\n"
        ));
        assert!(!out.contains("Nothing to do"));
    }

    #[test]
    fn unresolved_host_is_named() {
        let report = TargetReport::unknown(
            "typo.example:443",
            UnknownReason::Unreachable,
            Some("could not resolve host name: no such host".to_string()),
        );
        let out = render(&report_with(vec![report]));
        assert!(out.contains("UNKNOWN   host name could not be resolved\n"));
    }

    #[test]
    fn certificate_problem_explains_the_consequence() {
        let out = render(&report_with(vec![tls12_only()]));
        assert!(out.contains(
            "  Certificate problem           certificate has expired (observed)\n                                The server's identity is unproven, so this result describes whatever answered.\n"
        ));
    }

    #[test]
    fn refusal_wording_is_limited_to_what_was_offered() {
        let report = TargetReport {
            preferred_group: None,
            ..not_protected_nginx()
        };
        let out = render(&report_with(vec![report]));
        assert!(out.contains(
            "NO        server refused every post-quantum key exchange pqward can offer (observed)\n"
        ));
    }

    #[test]
    fn aes_128_is_mentioned_as_information_only() {
        let aes128 = TargetReport {
            cipher: Some(Finding::observed("TLS_AES_128_GCM_SHA256".to_string())),
            ..protected()
        };
        let out = render(&report_with(vec![aes128]));
        assert!(out.contains(
            "  Symmetric cipher              AES-128 (observed). Informational: AES-256 gives a wider margin.\n"
        ));
        assert!(out.ends_with("1 protected, 0 not protected, 0 could not be assessed\n"));

        let aes256 = TargetReport {
            cipher: Some(Finding::observed("TLS_AES_256_GCM_SHA384".to_string())),
            ..protected()
        };
        assert!(!render(&report_with(vec![aes256])).contains("Symmetric cipher"));
    }

    fn ssh(kex: &[&str]) -> TargetReport {
        let names: Vec<String> = kex.iter().map(|name| name.to_string()).collect();
        let post_quantum: Option<String> = names
            .iter()
            .find(|name| name.contains("mlkem") || name.contains("sntrup"))
            .cloned();
        TargetReport {
            protocol: pqward_core::Protocol::Ssh,
            recorded_traffic: if post_quantum.is_some() {
                Protection::Protected
            } else {
                Protection::NotProtected
            },
            unknown_reason: None,
            pq_group: post_quantum.clone().map(|name| {
                Finding::observed(Group {
                    name,
                    iana_id: 0,
                    class: pqward_core::GroupClass::PostQuantumHybrid,
                })
            }),
            classical_accepted: Some(true),
            note: post_quantum.as_ref().map(|_| {
                "the client; OpenSSH 9.0 and later pick a post-quantum key exchange by default"
                    .to_string()
            }),
            impersonation: Impersonation::NotYet,
            server_software: Some(Finding::inferred("OpenSSH_10.0".to_string())),
            ssh_kex: Some(Finding::observed(names)),
            ssh_host_keys: Some(Finding::observed(vec![
                "ssh-ed25519".to_string(),
                "rsa-sha2-512".to_string(),
            ])),
            fix: post_quantum
                .is_none()
                .then(|| "Upgrade the SSH server.".to_string()),
            ..TargetReport::unknown("ssh://git.example.com:22", UnknownReason::Unreachable, None)
        }
    }

    #[test]
    fn renders_a_protected_ssh_server() {
        let out = render(&report_with(vec![ssh(&[
            "mlkem768x25519-sha256",
            "curve25519-sha256",
        ])]));
        assert_eq!(
            out,
            "\
ssh://git.example.com:22
  Recorded-traffic protection   YES       post-quantum key exchange offered: mlkem768x25519-sha256 (observed)
  Chosen by                     the client; OpenSSH 9.0 and later pick a post-quantum key exchange by default
  Older clients                 still get classical key exchange (observed)
  Future-impersonation safety   NOT YET   host keys offered: ssh-ed25519, rsa-sha2-512 (observed)
                                          Nothing to do: no post-quantum host key type is standardized yet.
  Server software               OpenSSH_10.0 (inferred from the SSH banner)

Scanned 1 target: 1 protected, 0 not protected, 0 could not be assessed
"
        );
    }

    #[test]
    fn renders_an_unprotected_ssh_server() {
        let out = render(&report_with(vec![ssh(&["curve25519-sha256"])]));
        assert!(
            out.contains("NO        server offers no post-quantum key exchange (observed)\n"),
            "{out}"
        );
        assert!(
            out.contains("  Fix                           Upgrade the SSH server.\n"),
            "{out}"
        );
        assert!(!out.contains("Chosen by"), "{out}");
        assert!(!out.contains("certificate"), "{out}");
    }

    #[test]
    fn renders_an_ssh_port_that_could_not_be_assessed() {
        let report = TargetReport {
            protocol: pqward_core::Protocol::Ssh,
            ..TargetReport::unknown(
                "ssh://old.example.com:22",
                UnknownReason::HandshakeFailed,
                Some("No SSH service answered on this port".to_string()),
            )
        };
        let out = render(&report_with(vec![report]));
        assert!(
            out.contains("UNKNOWN   No SSH service answered on this port\n"),
            "{out}"
        );
        assert!(!out.contains("certificate"), "{out}");
    }

    #[test]
    fn the_chosen_by_line_is_whatever_the_scan_concluded() {
        let report = TargetReport {
            note: Some("the client; no OpenSSH release supports these, so OpenSSH clients get a classical one".to_string()),
            ..ssh(&["mlkem768nistp256-sha256", "curve25519-sha256"])
        };
        let out = render(&report_with(vec![report]));
        assert!(out.contains(
            "  Chosen by                     the client; no OpenSSH release supports these, so OpenSSH clients get a classical one\n"
        ), "{out}");
        assert!(!out.contains("OpenSSH 9.0 and later"), "{out}");
    }
}
