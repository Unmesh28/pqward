//! The scan-only certificate verifier.
//!
//! A scan has to finish against a server whose certificate is invalid, so that the
//! invalid certificate can be reported as a finding. This verifier therefore lets the
//! handshake proceed whatever the certificate says. It must never be used to carry
//! application data: it is `pub(crate)`, and this file is the only place in the
//! workspace allowed to call `.dangerous()`.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme, SupportedProtocolVersion};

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

#[derive(Debug)]
pub(crate) struct RecordingVerifier {
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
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
    let verifier = Arc::new(RecordingVerifier {
        algorithms: provider.signature_verification_algorithms,
    });
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    Ok((Arc::new(config), verifier))
}
