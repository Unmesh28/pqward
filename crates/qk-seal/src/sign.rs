//! `sign` and `verify`: ML-DSA-65 (FIPS 204).

use aws_lc_rs::signature::{
    KeyPair as _, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING,
};

use crate::format::{self, Kind};
use crate::{Error, KeyPair};

/// ML-DSA-65 in QuantumKit's formats.
const ALGORITHM: u16 = 0x0001;
const PUBLIC_KEY_LEN: usize = 1952;
const SIGNATURE_LEN: usize = 3309;

/// Make a key pair for `sign` and `verify`.
pub fn generate_sign_key() -> Result<KeyPair, Error> {
    let keys = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).map_err(|_| Error::Internal)?;
    let private = keys.to_pkcs8v1().map_err(|_| Error::Internal)?;
    Ok(KeyPair {
        public: format::encode(Kind::SignPublicKey, ALGORITHM, keys.public_key().as_ref()),
        private: format::encode(Kind::SignPrivateKey, ALGORITHM, private.as_ref()),
    })
}

/// Sign `message` with a private key from [`generate_sign_key`].
///
/// The signature is plain ML-DSA-65 over the message bytes, with the empty
/// context string, behind a seven-byte header. Any conforming ML-DSA verifier
/// can check it once the header is removed.
pub fn sign(private: &[u8], message: &[u8]) -> Result<Vec<u8>, Error> {
    let der = format::content(Kind::SignPrivateKey, ALGORITHM, private)?;
    let keys = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, der)
        .map_err(|_| Error::Malformed("the private key cannot be read"))?;
    let mut signature = vec![0u8; SIGNATURE_LEN];
    let written = keys
        .sign(message, &mut signature)
        .map_err(|_| Error::Internal)?;
    if written != SIGNATURE_LEN {
        return Err(Error::Internal);
    }
    Ok(format::encode(Kind::Signature, ALGORITHM, &signature))
}

/// Check that `signature` was made over exactly `message` by the private key
/// that goes with `public`. Returns `Ok(())` only if so.
pub fn verify(public: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
    let key = format::content(Kind::SignPublicKey, ALGORITHM, public)?;
    if key.len() != PUBLIC_KEY_LEN {
        return Err(Error::Malformed("the key is the wrong length"));
    }
    let signature = format::content(Kind::Signature, ALGORITHM, signature)?;
    if signature.len() != SIGNATURE_LEN {
        return Err(Error::Malformed("the signature is the wrong length"));
    }
    UnparsedPublicKey::new(&ML_DSA_65, key)
        .verify(message, signature)
        .map_err(|_| Error::VerifyFailed)
}
