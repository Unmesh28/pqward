//! Public-key pinning for an upstream whose certificate will never validate, such
//! as a self-signed appliance.
//!
//! The verifier here accepts exactly one public key and nothing else. It narrows
//! trust; it is not a way to skip verification. Handshake signatures are still
//! checked, so the upstream must hold the private key for the pinned public key.

use std::sync::Arc;

use aws_lc_rs::digest::{digest, SHA256};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WantsClientCert;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, ConfigBuilder, DigitallySignedStruct, SignatureScheme,
    WantsVerifier,
};
use x509_parser::prelude::{FromDer, X509Certificate};

/// The pin of a certificate's public key: `sha256:` and the lower-case hexadecimal
/// SHA-256 of its SubjectPublicKeyInfo. `None` if the certificate does not parse.
pub fn spki_pin(cert_der: &[u8]) -> Option<String> {
    spki_digest(cert_der).map(|hash| format!("sha256:{}", hex(&hash)))
}

fn spki_digest(cert_der: &[u8]) -> Option<Vec<u8>> {
    let (_, cert) = X509Certificate::from_der(cert_der).ok()?;
    Some(digest(&SHA256, cert.public_key().raw).as_ref().to_vec())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(text.get(index..index + 2)?, 16).ok())
        .collect()
}

#[derive(Debug)]
struct PinVerifier {
    expected: Vec<u8>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let refused =
            || rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure);
        let actual = spki_digest(end_entity.as_ref()).ok_or_else(refused)?;
        aws_lc_rs::constant_time::verify_slices_are_equal(&actual, &self.expected)
            .map_err(|_| refused())?;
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

/// Finish a client configuration that trusts only the pinned public key.
pub(crate) fn pinned(
    builder: ConfigBuilder<ClientConfig, WantsVerifier>,
    pin: &str,
    algorithms: WebPkiSupportedAlgorithms,
) -> Result<ConfigBuilder<ClientConfig, WantsClientCert>, String> {
    let expected = pin
        .strip_prefix("sha256:")
        .and_then(unhex)
        .filter(|hash| hash.len() == 32)
        .ok_or_else(|| "upstream_tls.pin is not a sha256 pin".to_string())?;
    let verifier = Arc::new(PinVerifier {
        expected,
        algorithms,
    });
    Ok(builder
        .dangerous()
        .with_custom_certificate_verifier(verifier))
}

#[cfg(test)]
mod tests {
    use super::{hex, unhex};

    #[test]
    fn hex_round_trips() {
        assert_eq!(hex(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(unhex("00abff"), Some(vec![0x00, 0xab, 0xff]));
        assert_eq!(unhex("0"), None);
        assert_eq!(unhex("zz"), None);
        assert_eq!(unhex("é0"), None);
    }
}
