//! TLS for the client-facing listener: which key exchanges each policy offers, and
//! where the certificate comes from.

use std::path::Path;
use std::sync::Arc;

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{NamedGroup, ServerConfig, SupportedProtocolVersion};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::config::{CertSource, Policy};

/// Post-quantum groups, most widely deployed first.
pub(crate) const POST_QUANTUM: [&dyn SupportedKxGroup; 4] = [
    kx_group::X25519MLKEM768,
    kx_group::SECP256R1MLKEM768,
    kx_group::MLKEM1024,
    kx_group::MLKEM768,
];

pub(crate) const CLASSICAL: [&dyn SupportedKxGroup; 3] =
    [kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];

/// Why the listener's TLS could not be set up. Never contains key material.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum TlsError {
    #[error("{0}")]
    Invalid(String),
}

fn invalid(message: impl Into<String>) -> TlsError {
    TlsError::Invalid(message.into())
}

/// Build the listener's TLS configuration for a policy.
///
/// `require` offers post-quantum groups and TLS 1.3 only, so there is no
/// configuration under which it could complete a classical handshake.
pub fn server_config(policy: Policy, cert: &CertSource) -> Result<Arc<ServerConfig>, TlsError> {
    let (chain, key) = load(cert)?;
    build(policy == Policy::Require, chain, key)
}

fn build(
    post_quantum_only: bool,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>, TlsError> {
    let kx_groups: Vec<&'static dyn SupportedKxGroup> = if post_quantum_only {
        POST_QUANTUM.to_vec()
    } else {
        POST_QUANTUM.into_iter().chain(CLASSICAL).collect()
    };
    let versions: &[&'static SupportedProtocolVersion] = if post_quantum_only {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };
    let provider = CryptoProvider {
        kx_groups,
        ..aws_lc_rs::default_provider()
    };
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .map_err(|error| invalid(format!("TLS setup failed: {error}")))?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|error| {
            invalid(format!(
                "key: the private key cannot be used with this certificate ({error})"
            ))
        })?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// The listener's TLS state: the policy and the configurations that enforce it.
/// Kept together so a reload can never pair one policy with another's settings.
pub struct ListenerTls {
    pub policy: Policy,
    /// Used when the client offers no post-quantum group this build supports.
    /// Under `require` this is the post-quantum-only configuration too.
    fallback: Arc<ServerConfig>,
    post_quantum: Arc<ServerConfig>,
}

impl ListenerTls {
    pub fn new(policy: Policy, cert: &CertSource) -> Result<ListenerTls, TlsError> {
        let (chain, key) = load(cert)?;
        let post_quantum = build(true, chain.clone(), key.clone_key())?;
        let fallback = match policy {
            Policy::Require => post_quantum.clone(),
            Policy::Prefer => build(false, chain, key)?,
        };
        Ok(ListenerTls {
            policy,
            fallback,
            post_quantum,
        })
    }

    /// The configuration to finish a handshake with, given what the client offered.
    ///
    /// rustls chooses the key exchange in the client's order of preference, so a
    /// client that lists a classical group first would get it even though it also
    /// offers a hybrid. Whenever the client offers a post-quantum group at all,
    /// the handshake is therefore finished with post-quantum groups only.
    pub fn select(&self, offered: Option<&[NamedGroup]>) -> Arc<ServerConfig> {
        let offers_post_quantum = offered.is_some_and(|groups| {
            groups
                .iter()
                .any(|group| POST_QUANTUM.iter().any(|ours| ours.name() == *group))
        });
        if offers_post_quantum {
            self.post_quantum.clone()
        } else {
            self.fallback.clone()
        }
    }
}

fn load(
    cert: &CertSource,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), TlsError> {
    match cert {
        CertSource::None => Err(invalid(
            "cert: there is no certificate; outbound mode does not terminate TLS",
        )),
        CertSource::Dev => dev_pair(),
        CertSource::Files { cert, key } => {
            let chain = read_chain(cert)?;
            // The error from the PEM reader is not shown: nothing derived from the
            // contents of a key file belongs in a message.
            let key_der = PrivateKeyDer::from_pem_file(key).map_err(|_| {
                invalid(format!(
                    "key: cannot read a private key from {}",
                    key.display()
                ))
            })?;
            Ok((chain, key_der))
        }
    }
}

fn read_chain(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let unreadable = |error: &dyn std::fmt::Display| {
        invalid(format!("cert: cannot read {}: {error}", path.display()))
    };
    let chain = CertificateDer::pem_file_iter(path)
        .map_err(|error| unreadable(&error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| unreadable(&error))?;
    if chain.is_empty() {
        return Err(invalid(format!(
            "cert: {} contains no certificate",
            path.display()
        )));
    }
    Ok(chain)
}

fn dev_pair() -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), TlsError> {
    let failed =
        |error: rcgen::Error| invalid(format!("dev_cert: could not be generated: {error}"));
    let key = rcgen::KeyPair::generate().map_err(failed)?;
    let names = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    let cert = rcgen::CertificateParams::new(names)
        .map_err(failed)?
        .self_signed(&key)
        .map_err(failed)?;
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    Ok((vec![cert.der().clone()], key_der))
}

/// A freshly generated development certificate, DER encoded.
pub fn dev_certificate_der() -> Result<Vec<u8>, TlsError> {
    let (chain, _) = dev_pair()?;
    chain
        .first()
        .map(|cert| cert.as_ref().to_vec())
        .ok_or_else(|| invalid("dev_cert: could not be generated"))
}

/// When the listener's leaf certificate expires, in seconds since the Unix epoch.
/// `None` for a development certificate or an unreadable file.
pub fn certificate_expiry(cert: &CertSource) -> Option<i64> {
    let CertSource::Files { cert, .. } = cert else {
        return None;
    };
    let chain = read_chain(cert).ok()?;
    let (_, leaf) = X509Certificate::from_der(chain.first()?.as_ref()).ok()?;
    Some(leaf.validity().not_after.timestamp())
}

/// A warning if other users on this machine can read the private key file.
pub fn key_file_warnings(path: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).ok()?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Some(format!(
                "private key file {} is readable by other users (mode {mode:04o}); restrict it with: chmod 600 {}",
                path.display(),
                path.display()
            ));
        }
        None
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}
