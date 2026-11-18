//! The scan-only certificate verifier.
//!
//! A scan has to finish against a server whose certificate is invalid, so that the
//! invalid certificate can be reported as a finding. This verifier therefore lets the
//! handshake proceed whatever the certificate says. It must never be used to carry
//! application data: it is `pub(crate)`, and this file is the only place in the
//! workspace allowed to call `.dangerous()`.

use std::sync::{Arc, Mutex};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    SupportedProtocolVersion,
};

use crate::cert::expiry_timestamp;
use crate::probe::Offer;

/// Post-quantum groups offered, most widely deployed first.
const POST_QUANTUM: [&dyn SupportedKxGroup; 4] = [
    kx_group::X25519MLKEM768,
    kx_group::SECP256R1MLKEM768,
    kx_group::MLKEM1024,
    kx_group::MLKEM768,
];

const CLASSICAL: [&dyn SupportedKxGroup; 3] =
    [kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];

/// Runs the normal Web PKI checks, remembers a failure, and lets the handshake continue.
#[derive(Debug)]
pub(crate) struct RecordingVerifier {
    inner: Arc<WebPkiServerVerifier>,
    error: Mutex<Option<String>>,
}

impl RecordingVerifier {
    /// The certificate problem seen during the handshake, in plain language.
    pub(crate) fn take_error(&self) -> Option<String> {
        match self.error.lock() {
            Ok(mut error) => error.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        }
    }
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verdict = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        if let Err(error) = verdict {
            let text = describe(&error, end_entity, now);
            match self.error.lock() {
                Ok(mut slot) => *slot = Some(text),
                Err(poisoned) => *poisoned.into_inner() = Some(text),
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// A validation failure as one plain sentence. Expiry wins over an untrusted issuer,
/// so an expired self-signed certificate is reported as expired.
fn describe(error: &rustls::Error, end_entity: &CertificateDer<'_>, now: UnixTime) -> String {
    let expired_by_date = || {
        let now = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        expiry_timestamp(end_entity.as_ref()).is_some_and(|expiry| expiry < now)
    };
    let text = match error {
        rustls::Error::InvalidCertificate(reason) => match reason {
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
                "certificate has expired"
            }
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                "certificate is not valid yet"
            }
            _ if expired_by_date() => "certificate has expired",
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                "certificate does not match the host name"
            }
            CertificateError::UnknownIssuer => "certificate is not issued by a trusted authority",
            CertificateError::Revoked => "certificate has been revoked",
            _ => "certificate could not be validated",
        },
        _ => "certificate could not be validated",
    };
    text.to_string()
}

/// Build the client configuration for one probe.
pub(crate) fn client_config(
    offer: Offer,
) -> Result<(Arc<ClientConfig>, Arc<RecordingVerifier>), rustls::Error> {
    let kx_groups: Vec<&'static dyn SupportedKxGroup> = match offer {
        Offer::PostQuantumOnly => POST_QUANTUM.to_vec(),
        Offer::Default => std::iter::once(kx_group::X25519MLKEM768)
            .chain(CLASSICAL)
            .collect(),
        Offer::ClassicalOnly => CLASSICAL.to_vec(),
    };
    let versions: &[&'static SupportedProtocolVersion] = match offer {
        Offer::PostQuantumOnly => &[&rustls::version::TLS13],
        Offer::Default | Offer::ClassicalOnly => {
            &[&rustls::version::TLS13, &rustls::version::TLS12]
        }
    };
    let provider = CryptoProvider {
        kx_groups,
        ..aws_lc_rs::default_provider()
    };
    let provider = Arc::new(provider);
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|error| rustls::Error::General(error.to_string()))?;
    let verifier = Arc::new(RecordingVerifier {
        inner,
        error: Mutex::new(None),
    });
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    Ok((Arc::new(config), verifier))
}
