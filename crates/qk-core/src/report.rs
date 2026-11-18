//! The scan report. Its JSON form is a public interface: changing it in an
//! incompatible way requires a new `SCHEMA_VERSION`.

use serde::Serialize;

use crate::{CertInfo, Group, Protocol, TlsVersion};

/// Version of the JSON report format.
pub const SCHEMA_VERSION: u32 = 1;

/// Whether a fact was seen directly or deduced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Evidence {
    /// Seen in a handshake QuantumKit performed.
    Observed,
    /// Deduced from something the server chose to say about itself.
    Inferred,
}

/// A reported fact together with how it is known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding<T> {
    pub value: T,
    pub evidence: Evidence,
}

impl<T> Finding<T> {
    pub fn observed(value: T) -> Self {
        Finding {
            value,
            evidence: Evidence::Observed,
        }
    }

    pub fn inferred(value: T) -> Self {
        Finding {
            value,
            evidence: Evidence::Inferred,
        }
    }
}

/// Can traffic recorded today be decrypted later by a quantum computer?
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Protection {
    /// A client that offers what current browsers offer gets a post-quantum key exchange.
    Protected,
    /// Such a client gets a classical key exchange: the server either refused every
    /// post-quantum group, or supports one but chose a classical group instead.
    NotProtected,
    /// The scan could not find out.
    Unknown,
}

/// Why a target could not be assessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownReason {
    Unreachable,
    TlsTooOld,
    /// A post-quantum handshake got no reply while a classical one succeeded.
    PqHandshakeDropped,
    /// A post-quantum handshake was cut off without a TLS reply while a classical one
    /// succeeded. Either the server or a device in front of it closed the connection.
    PqHandshakeAborted,
    /// The probes disagreed in a way one server would not, so no grade is safe to give.
    Inconsistent,
    HandshakeFailed,
}

/// Could someone with a quantum computer impersonate this server later?
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Impersonation {
    /// The certificate uses a post-quantum signature key.
    PostQuantum,
    /// The certificate uses a classical key.
    NotYet,
    Unknown,
}

/// Everything learned about one target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TargetReport {
    pub target: String,
    pub protocol: Protocol,
    /// The one address all three probes were made to. A host name with several
    /// addresses is assessed at this one only.
    pub address: Option<String>,
    pub recorded_traffic: Protection,
    pub unknown_reason: Option<UnknownReason>,
    /// What the failing handshake reported, when the reason alone is not enough.
    pub detail: Option<String>,
    /// Group negotiated when only post-quantum groups were offered.
    pub pq_group: Option<Finding<Group>>,
    /// Group the server chose from a browser-like offer.
    pub preferred_group: Option<Finding<Group>>,
    pub classical_accepted: Option<bool>,
    /// A qualifier the verdict needs to be read with. For SSH: which clients
    /// actually end up with the post-quantum key exchange.
    pub note: Option<String>,
    pub max_tls_version: Option<Finding<TlsVersion>>,
    /// Cipher suite the server chose from a browser-like offer.
    pub cipher: Option<Finding<String>>,
    pub impersonation: Impersonation,
    pub certificate: Option<Finding<CertInfo>>,
    pub certificate_error: Option<String>,
    pub server_software: Option<Finding<String>>,
    /// SSH only: every key exchange the server offers. In SSH the client's order
    /// of preference decides which one is used.
    pub ssh_kex: Option<Finding<Vec<String>>>,
    /// SSH only: the host key types the server offers.
    pub ssh_host_keys: Option<Finding<Vec<String>>>,
    pub fix: Option<String>,
}

impl TargetReport {
    /// A report for a target about which nothing could be established.
    pub fn unknown(
        target: impl Into<String>,
        reason: UnknownReason,
        detail: Option<String>,
    ) -> Self {
        TargetReport {
            target: target.into(),
            protocol: Protocol::Tls,
            address: None,
            recorded_traffic: Protection::Unknown,
            unknown_reason: Some(reason),
            detail,
            pq_group: None,
            preferred_group: None,
            classical_accepted: None,
            note: None,
            max_tls_version: None,
            cipher: None,
            impersonation: Impersonation::Unknown,
            certificate: None,
            certificate_error: None,
            server_software: None,
            ssh_kex: None,
            ssh_host_keys: None,
            fix: None,
        }
    }
}

/// The result of one scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanReport {
    pub schema_version: u32,
    pub targets: Vec<TargetReport>,
}

impl ScanReport {
    /// Process exit code: 0 all protected; 1 any not protected; 2 none
    /// unprotected but at least one could not be assessed.
    pub fn exit_code(&self) -> u8 {
        let any = |state| {
            self.targets
                .iter()
                .any(|target| target.recorded_traffic == state)
        };
        if any(Protection::NotProtected) {
            1
        } else if any(Protection::Unknown) {
            2
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(states: Vec<Protection>) -> ScanReport {
        ScanReport {
            schema_version: SCHEMA_VERSION,
            targets: states
                .into_iter()
                .map(|state| TargetReport {
                    recorded_traffic: state,
                    ..TargetReport::unknown("a.example:443", UnknownReason::Unreachable, None)
                })
                .collect(),
        }
    }

    #[test]
    fn exit_codes() {
        use Protection::{NotProtected, Protected, Unknown};
        assert_eq!(report(vec![Protected, Protected]).exit_code(), 0);
        assert_eq!(
            report(vec![Protected, Unknown, NotProtected]).exit_code(),
            1
        );
        assert_eq!(report(vec![Protected, Unknown]).exit_code(), 2);
        assert_eq!(report(vec![]).exit_code(), 0);
    }

    #[test]
    fn json_has_schema_version_and_snake_case() {
        let json = serde_json::to_value(report(vec![Protection::NotProtected])).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["targets"][0]["recorded_traffic"], "not_protected");
        assert_eq!(json["targets"][0]["unknown_reason"], "unreachable");
        assert_eq!(json["targets"][0]["impersonation"], "unknown");
    }

    #[test]
    fn finding_serializes_value_with_evidence() {
        let json = serde_json::to_value(Finding::inferred("nginx".to_string())).unwrap();
        assert_eq!(json["value"], "nginx");
        assert_eq!(json["evidence"], "inferred");
        assert_eq!(Finding::observed(1).evidence, Evidence::Observed);
    }

    #[test]
    fn new_unknown_reasons_and_address_serialize() {
        let aborted =
            TargetReport::unknown("a.example:443", UnknownReason::PqHandshakeAborted, None);
        let json = serde_json::to_value(&aborted).unwrap();
        assert_eq!(json["unknown_reason"], "pq_handshake_aborted");
        assert!(json["address"].is_null());
        assert_eq!(
            serde_json::to_value(UnknownReason::Inconsistent).unwrap(),
            "inconsistent"
        );
    }
}
