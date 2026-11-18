//! Describes a server's leaf certificate. The input comes from the network and is untrusted.

use qk_core::CertInfo;
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::public_key::PublicKey;

/// Describe a DER-encoded certificate, or `None` if it does not parse.
pub fn inspect(der: &[u8]) -> Option<CertInfo> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let key = cert.public_key();
    let key_oid = key.algorithm.algorithm.to_id_string();
    let key_algorithm = match key_oid.as_str() {
        "1.2.840.113549.1.1.1" => match key.parsed() {
            Ok(PublicKey::RSA(rsa)) => format!("RSA {}", rsa.key_size()),
            _ => "RSA".to_string(),
        },
        "1.2.840.10045.2.1" => {
            let curve = key
                .algorithm
                .parameters
                .as_ref()
                .and_then(|parameters| parameters.as_oid().ok())
                .map(|oid| oid.to_id_string());
            match curve.as_deref() {
                Some("1.2.840.10045.3.1.7") => "ECDSA P-256".to_string(),
                Some("1.3.132.0.34") => "ECDSA P-384".to_string(),
                Some("1.3.132.0.35") => "ECDSA P-521".to_string(),
                _ => "ECDSA".to_string(),
            }
        }
        "1.3.101.112" => "Ed25519".to_string(),
        "1.3.101.113" => "Ed448".to_string(),
        other => match ml_dsa_name(other) {
            Some(name) => name.to_string(),
            None => format!("unknown ({other})"),
        },
    };
    let signature_oid = cert.signature_algorithm.algorithm.to_id_string();
    let signature_algorithm = match signature_oid.as_str() {
        "1.2.840.113549.1.1.5" => "RSA with SHA-1".to_string(),
        "1.2.840.113549.1.1.10" => "RSA-PSS".to_string(),
        "1.2.840.113549.1.1.11" => "RSA with SHA-256".to_string(),
        "1.2.840.113549.1.1.12" => "RSA with SHA-384".to_string(),
        "1.2.840.113549.1.1.13" => "RSA with SHA-512".to_string(),
        "1.2.840.10045.4.3.2" => "ECDSA with SHA-256".to_string(),
        "1.2.840.10045.4.3.3" => "ECDSA with SHA-384".to_string(),
        "1.2.840.10045.4.3.4" => "ECDSA with SHA-512".to_string(),
        "1.3.101.112" => "Ed25519".to_string(),
        "1.3.101.113" => "Ed448".to_string(),
        other => match ml_dsa_name(other) {
            Some(name) => name.to_string(),
            None => format!("unknown ({other})"),
        },
    };
    Some(CertInfo {
        post_quantum: ml_dsa_name(&key_oid).is_some(),
        key_algorithm,
        signature_algorithm,
        not_after: rfc3339_utc(cert.validity().not_after.timestamp()),
    })
}

/// True only if the leaf and every intermediate the server presented use a
/// post-quantum key and carry a post-quantum signature.
///
/// One classical signature anywhere is enough for a forger: whoever can forge it
/// can issue themselves a certificate, whatever key the real leaf uses.
pub(crate) fn chain_is_post_quantum(leaf: &[u8], intermediates: &[Vec<u8>]) -> bool {
    std::iter::once(leaf)
        .chain(intermediates.iter().map(Vec::as_slice))
        .all(|der| {
            X509Certificate::from_der(der).is_ok_and(|(_, cert)| {
                let key = cert.public_key().algorithm.algorithm.to_id_string();
                let signature = cert.signature_algorithm.algorithm.to_id_string();
                ml_dsa_name(&key).is_some() && ml_dsa_name(&signature).is_some()
            })
        })
}

/// True when the certificate names itself as its own issuer.
pub(crate) fn is_self_issued(der: &[u8]) -> bool {
    X509Certificate::from_der(der)
        .is_ok_and(|(_, cert)| cert.subject().as_raw() == cert.issuer().as_raw())
}

/// Seconds since the Unix epoch at which the certificate expires.
pub(crate) fn expiry_timestamp(der: &[u8]) -> Option<i64> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    Some(cert.validity().not_after.timestamp())
}

/// FIPS 204 object identifiers.
fn ml_dsa_name(oid: &str) -> Option<&'static str> {
    match oid {
        "2.16.840.1.101.3.4.3.17" => Some("ML-DSA-44"),
        "2.16.840.1.101.3.4.3.18" => Some("ML-DSA-65"),
        "2.16.840.1.101.3.4.3.19" => Some("ML-DSA-87"),
        _ => None,
    }
}

/// Format seconds since the Unix epoch as `YYYY-MM-DDTHH:MM:SSZ`.
fn rfc3339_utc(timestamp: i64) -> String {
    let days = timestamp.div_euclid(86_400);
    let seconds = timestamp.rem_euclid(86_400);
    // Days-to-civil conversion for the proleptic Gregorian calendar.
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds / 3_600,
        seconds % 3_600 / 60,
        seconds % 60
    )
}

#[cfg(test)]
mod tests {
    use super::{chain_is_post_quantum, inspect, rfc3339_utc};

    const PQ_SELF_SIGNED: &[u8] = include_bytes!("../tests/fixtures/mldsa65-self-signed.der");
    const PQ_KEY_CLASSICAL_ISSUER: &[u8] =
        include_bytes!("../tests/fixtures/mldsa65-signed-by-ecdsa.der");
    const CLASSICAL_CA: &[u8] = include_bytes!("../tests/fixtures/ecdsa-p256-ca.der");

    #[test]
    fn describes_an_ml_dsa_certificate() {
        let info = inspect(PQ_SELF_SIGNED).unwrap();
        assert_eq!(info.key_algorithm, "ML-DSA-65");
        assert_eq!(info.signature_algorithm, "ML-DSA-65");
        assert!(info.post_quantum);
    }

    #[test]
    fn a_post_quantum_key_signed_classically_keeps_both_facts() {
        let info = inspect(PQ_KEY_CLASSICAL_ISSUER).unwrap();
        assert_eq!(info.key_algorithm, "ML-DSA-65");
        assert_eq!(info.signature_algorithm, "ECDSA with SHA-256");
        assert!(info.post_quantum);
    }

    #[test]
    fn a_chain_is_post_quantum_only_if_every_key_and_signature_is() {
        assert!(chain_is_post_quantum(PQ_SELF_SIGNED, &[]));
        assert!(chain_is_post_quantum(
            PQ_SELF_SIGNED,
            &[PQ_SELF_SIGNED.to_vec()]
        ));
        // Leaf key is post-quantum, but a classical authority signed it.
        assert!(!chain_is_post_quantum(PQ_KEY_CLASSICAL_ISSUER, &[]));
        // A classical certificate anywhere in the presented chain.
        assert!(!chain_is_post_quantum(
            PQ_SELF_SIGNED,
            &[CLASSICAL_CA.to_vec()]
        ));
        assert!(!chain_is_post_quantum(CLASSICAL_CA, &[]));
        // Anything that does not parse cannot be vouched for.
        assert!(!chain_is_post_quantum(PQ_SELF_SIGNED, &[vec![0x30, 0x00]]));
        assert!(!chain_is_post_quantum(&[], &[]));
    }

    #[test]
    fn formats_known_instants() {
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(951_827_696), "2000-02-29T12:34:56Z");
        assert_eq!(rfc3339_utc(4_102_444_799), "2099-12-31T23:59:59Z");
    }
}
