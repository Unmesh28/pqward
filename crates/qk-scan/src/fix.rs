//! What to do about a finding. The wording is part of the product: it is read by
//! people who are not cryptographers, and it must not promise more than was observed.

use qk_core::{Protection, Protocol, TargetReport, TlsVersion, UnknownReason};

const NGINX: &str =
    "Upgrade to nginx built with OpenSSL 3.5 or later; hybrid key exchange is then on by default.";
const APACHE: &str = "Upgrade to Apache httpd built with OpenSSL 3.5 or later; hybrid key exchange is then on by default.";
const CADDY: &str = "Upgrade to Caddy 2.10 or later; hybrid key exchange is then on by default.";
const GENERIC: &str = "Upgrade this server's TLS library to one with X25519MLKEM768 support (OpenSSL 3.5+, Go 1.24+, Node.js 22.20+), or put a post-quantum proxy in front of it: quantumkit proxy --to <address of this server>";
const TLS13_FIRST: &str = "Enable TLS 1.3 first; post-quantum key exchange needs it. Then: ";
const HELLO_DROPPED: &str = "A post-quantum handshake to this server gets no reply while a classical one succeeds. A firewall or load balancer in front of it is probably dropping large TLS hello messages. Update or reconfigure that device, then scan again.";
const HELLO_ABORTED: &str = "The connection was closed without a TLS reply when only post-quantum key exchange was offered, while a classical handshake succeeds. Either this server does not support post-quantum key exchange and closes instead of refusing, or a firewall or load balancer in front of it rejects large TLS hello messages. Check the server's TLS library version first, then the devices in front of it.";
const PREFERS_CLASSICAL: &str = "This server supports post-quantum key exchange but prefers a classical one. Put X25519MLKEM768, the group browsers offer, first in its key-exchange group list.";
const INCONSISTENT: &str = "Scan again. If the answer keeps changing, the servers behind this name are not all configured the same way.";
const SSH_UPGRADE: &str = "Upgrade the SSH server to OpenSSH 9.0 or later; post-quantum key exchange is then on by default (ML-KEM from 9.9). If it is already that new, check that KexAlgorithms in sshd_config does not leave it out.";
const SSH_GENERIC: &str = "Enable a post-quantum key exchange on this SSH server (mlkem768x25519-sha256 or sntrup761x25519-sha512), or upgrade it to a version that has one.";
const TOO_OLD: &str = "This server only speaks TLS 1.1 or older, which is too old to assess. Upgrade it to TLS 1.3 first.";

/// The fix for a report, if there is something the operator can do.
pub(crate) fn fix_for(report: &TargetReport) -> Option<String> {
    if report.protocol == Protocol::Ssh {
        // The upgrade advice names OpenSSH only when the server said it is OpenSSH.
        let is_openssh = report
            .server_software
            .as_ref()
            .is_some_and(|software| software.value.starts_with("OpenSSH"));
        let advice = if is_openssh { SSH_UPGRADE } else { SSH_GENERIC };
        return (report.recorded_traffic == Protection::NotProtected).then(|| advice.to_string());
    }
    match (report.recorded_traffic, report.unknown_reason) {
        (Protection::NotProtected, _) if report.pq_group.is_some() => {
            Some(PREFERS_CLASSICAL.to_string())
        }
        (Protection::NotProtected, _) => {
            let software = report
                .server_software
                .as_ref()
                .map(|finding| finding.value.to_ascii_lowercase())
                .unwrap_or_default();
            // The Server header may name an origin behind the device that terminates
            // TLS, so a software-specific recipe states what it assumes.
            let (recipe, assumed) = if software.contains("nginx") {
                (NGINX, Some("nginx"))
            } else if software.contains("apache") {
                (APACHE, Some("Apache httpd"))
            } else if software.contains("caddy") {
                (CADDY, Some("Caddy"))
            } else {
                (GENERIC, None)
            };
            let recipe = match assumed {
                Some(name) => format!(
                    "{recipe} (Assumes {name}, named in the Server header, terminates TLS here.)"
                ),
                None => recipe.to_string(),
            };
            let tls12_only = report
                .max_tls_version
                .as_ref()
                .is_some_and(|finding| finding.value == TlsVersion::Tls12);
            Some(if tls12_only {
                format!("{TLS13_FIRST}{recipe}")
            } else {
                recipe
            })
        }
        (Protection::Unknown, Some(UnknownReason::PqHandshakeDropped)) => {
            Some(HELLO_DROPPED.to_string())
        }
        (Protection::Unknown, Some(UnknownReason::PqHandshakeAborted)) => {
            Some(HELLO_ABORTED.to_string())
        }
        (Protection::Unknown, Some(UnknownReason::Inconsistent)) => Some(INCONSISTENT.to_string()),
        (Protection::Unknown, Some(UnknownReason::TlsTooOld)) => Some(TOO_OLD.to_string()),
        _ => None,
    }
}
