//! Encrypt data to a public key and sign data, with post-quantum algorithms.
//!
//! Four operations, each a single call:
//!
//! * [`seal`] encrypts for the holder of a private key; [`open`] decrypts.
//! * [`sign`] signs with a private key; [`verify`] checks the signature.
//!
//! Nothing here is a new cryptographic design. `seal` and `open` are HPKE
//! (RFC 9180) in base mode with the hybrid key encapsulation mechanism that
//! `draft-ietf-hpke-pq` registers as MLKEM768-X25519, from `hpke-rs` on libcrux.
//! `sign` and `verify` are ML-DSA-65 (FIPS 204) from AWS-LC.
//!
//! In libcrux, ML-KEM-768, X25519 and HKDF are formally verified. Its AES-GCM,
//! its SHA-3, the code that combines the two key exchanges and its random number
//! generator are not yet, by its own account; `hpke-rs` makes no such claim.
//!
//! # Preview
//!
//! `draft-ietf-hpke-pq` is not yet an RFC. The sealed format therefore carries a
//! version, and a later release may write a newer one. Signing is not affected:
//! ML-DSA-65 is a final standard.

mod format;
mod seal;
mod sign;

use std::fmt;

pub use seal::{generate_seal_key, open, seal, ENVELOPE_OVERHEAD, MAX_PLAINTEXT};
pub use sign::{generate_sign_key, sign, verify};
use zeroize::Zeroize;

/// A public key and the private key that goes with it, each in QuantumKit's
/// byte format. Give the public key to others; keep the private key secret.
#[derive(Clone)]
pub struct KeyPair {
    pub public: Vec<u8>,
    pub private: Vec<u8>,
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("public", &format_args!("{} bytes", self.public.len()))
            .field("private", &"<hidden>")
            .finish()
    }
}

impl Drop for KeyPair {
    fn drop(&mut self) {
        self.private.zeroize();
    }
}

/// Why an operation did not succeed. No variant carries key material.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The bytes are something else, such as a signing key where a seal key is needed.
    #[error("this is not {expected}")]
    WrongKind { expected: &'static str },
    #[error("format version {0} is newer than this release understands")]
    UnsupportedVersion(u8),
    #[error("algorithm 0x{0:04x} is not supported by this release")]
    UnsupportedAlgorithm(u16),
    #[error("the data is not well formed: {0}")]
    Malformed(&'static str),
    #[error("the data is larger than the one gibibyte this release seals in one piece")]
    TooLarge,
    /// Deliberately one error for every cause, so a failure says nothing about why.
    #[error("could not open: wrong key, wrong context, or the data was changed")]
    OpenFailed,
    #[error("the signature does not match this message and key")]
    VerifyFailed,
    #[error("the cryptographic library reported an internal error")]
    Internal,
}
