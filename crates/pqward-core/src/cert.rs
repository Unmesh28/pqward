use serde::{Deserialize, Serialize};

/// What a server's leaf certificate says about its key and signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertInfo {
    /// For example `ECDSA P-256`, `RSA 2048`, `ML-DSA-65`.
    pub key_algorithm: String,
    /// The algorithm the issuer signed this certificate with.
    pub signature_algorithm: String,
    /// Expiry as an RFC 3339 UTC timestamp.
    pub not_after: String,
    /// True when the certificate's own key is a post-quantum signature key.
    pub post_quantum: bool,
}
