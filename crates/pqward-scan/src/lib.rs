//! Probes TLS endpoints and reports what was actually negotiated.

mod assess;
mod cert;
mod fix;
mod http;
mod probe;
mod scan;
mod ssh;
mod target;
mod verifier;

pub use assess::assess;
pub use cert::inspect;
pub use pqward_core::Protocol;
pub use probe::{probe, Connected, Offer, ProbeOptions, ProbeResult, Stage};
pub use scan::{scan_target, scan_targets, ScanOptions};
pub use target::{parse_list, Target, TargetError};

/// Entry points for the fuzz targets in `fuzz/`. Not part of the public interface.
#[doc(hidden)]
pub mod fuzzing {
    /// The `Server` header parser, as applied to an untrusted HTTP response head.
    pub fn server_header(response_head: &[u8]) -> Option<String> {
        crate::http::parse_server_header(response_head)
    }

    /// The SSH KEXINIT parser, as applied to a payload from an untrusted server.
    pub fn ssh_kexinit(payload: &[u8]) -> Option<(Vec<String>, Vec<String>)> {
        crate::ssh::parse_kexinit(payload)
    }

    /// The chain check, with the input as the leaf and as its only intermediate.
    pub fn chain_is_post_quantum(der: &[u8]) -> bool {
        crate::cert::chain_is_post_quantum(der, &[der.to_vec()])
    }
}
