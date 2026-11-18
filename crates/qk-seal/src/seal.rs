//! `seal` and `open`: HPKE (RFC 9180), base mode, single shot.

use hpke_rs::{Hpke, HpkePrivateKey, HpkePublicKey, Mode};
use hpke_rs_crypto::types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs_libcrux::HpkeLibcrux;

use crate::format::{self, Kind};
use crate::{Error, KeyPair};

/// MLKEM768-X25519, as registered by draft-ietf-hpke-pq (the X-Wing construction).
const KEM: u16 = 0x647a;
/// HKDF-SHA384.
const KDF: u16 = 0x0002;
/// AES-256-GCM.
const AEAD: u16 = 0x0002;
/// HPKE's `info` input: binds every envelope to this format.
const INFO: &[u8] = b"quantumkit seal preview 1";

/// Sizes fixed by the KEM (draft-ietf-hpke-pq: Npk, Nsk, Nenc).
const PUBLIC_KEY_LEN: usize = 1216;
const PRIVATE_KEY_LEN: usize = 32;
const ENCAPSULATION_LEN: usize = 1120;
/// The AES-GCM authentication tag.
const TAG_LEN: usize = 16;
/// Tag, version, KEM, KDF, AEAD: the part of the envelope that says how it was made.
const HEADER_LEN: usize = 11;
/// The most that is sealed in one piece: one gibibyte.
pub const MAX_PLAINTEXT: usize = 1024 * 1024 * 1024;
/// How much longer an envelope is than what it holds: the header, the length
/// field, the key encapsulation and the authentication tag.
pub const ENVELOPE_OVERHEAD: usize = HEADER_LEN + 2 + ENCAPSULATION_LEN + TAG_LEN;

fn hpke() -> Result<Hpke<HpkeLibcrux>, Error> {
    Hpke::try_new(
        Mode::Base,
        KemAlgorithm::XWingDraft06,
        KdfAlgorithm::HkdfSha384,
        AeadAlgorithm::Aes256Gcm,
    )
    .map_err(|_| Error::Internal)
}

/// Make a key pair for `seal` and `open`.
pub fn generate_seal_key() -> Result<KeyPair, Error> {
    let (private, public) = hpke()?
        .generate_key_pair()
        .map_err(|_| Error::Internal)?
        .into_keys();
    Ok(KeyPair {
        public: format::encode(Kind::SealPublicKey, KEM, public.as_slice()),
        private: format::encode(Kind::SealPrivateKey, KEM, private.as_slice()),
    })
}

fn header() -> [u8; HEADER_LEN] {
    let mut header = [0u8; HEADER_LEN];
    header[..4].copy_from_slice(Kind::Envelope.tag());
    header[4] = format::VERSION;
    header[5..7].copy_from_slice(&KEM.to_be_bytes());
    header[7..9].copy_from_slice(&KDF.to_be_bytes());
    header[9..11].copy_from_slice(&AEAD.to_be_bytes());
    header
}

/// HPKE's `aad` input: the header, which is a fixed length, then the context.
/// Both are therefore authenticated, and neither can be mistaken for the other.
fn associated_data(context: &[u8]) -> Vec<u8> {
    let mut aad = header().to_vec();
    aad.extend_from_slice(context);
    aad
}

/// Encrypt `plaintext` so that only the holder of the matching private key can
/// read it.
///
/// This keeps the data secret and detects any change to the envelope. It does
/// not say who made it: anyone with the public key can seal. To show where data
/// came from, [`sign`](crate::sign) it as well.
///
/// `context` is not secret and is not stored in the result. It ties the envelope
/// to a purpose (a file name, a record id): [`open`] succeeds only when given the
/// same bytes. Pass an empty slice if there is none.
pub fn seal(recipient_public: &[u8], plaintext: &[u8], context: &[u8]) -> Result<Vec<u8>, Error> {
    let key = format::content(Kind::SealPublicKey, KEM, recipient_public)?;
    if key.len() != PUBLIC_KEY_LEN {
        return Err(Error::Malformed("the key is the wrong length"));
    }
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(Error::TooLarge);
    }
    let (encapsulation, ciphertext) = hpke()?
        .seal(
            &HpkePublicKey::new(key.to_vec()),
            INFO,
            &associated_data(context),
            plaintext,
            None,
            None,
            None,
        )
        // The inputs were checked for kind and length, so what is left to fail
        // is a key whose contents are not a valid public key.
        .map_err(|_| Error::Malformed("the public key is not valid"))?;
    let encapsulation_len = u16::try_from(encapsulation.len()).map_err(|_| Error::Internal)?;

    let mut envelope = Vec::with_capacity(HEADER_LEN + 2 + encapsulation.len() + ciphertext.len());
    envelope.extend_from_slice(&header());
    envelope.extend_from_slice(&encapsulation_len.to_be_bytes());
    envelope.extend_from_slice(&encapsulation);
    envelope.extend_from_slice(&ciphertext);
    Ok(envelope)
}

/// Decrypt an envelope made by [`seal`], given the private key and the same
/// `context`.
///
/// Fails with [`Error::OpenFailed`] if the key is not the right one, the context
/// differs, or a single bit of the envelope was changed. Nothing is returned in
/// that case. Success means the envelope is intact and was sealed to this key;
/// it does not mean a particular person sealed it.
pub fn open(recipient_private: &[u8], envelope: &[u8], context: &[u8]) -> Result<Vec<u8>, Error> {
    let key = format::content(Kind::SealPrivateKey, KEM, recipient_private)?;
    if key.len() != PRIVATE_KEY_LEN {
        return Err(Error::Malformed("the key is the wrong length"));
    }

    let rest = format::expect(Kind::Envelope, envelope)?;
    let (kem, rest) = format::read_u16(rest)?;
    let (kdf, rest) = format::read_u16(rest)?;
    let (aead, rest) = format::read_u16(rest)?;
    for (found, supported) in [(kem, KEM), (kdf, KDF), (aead, AEAD)] {
        if found != supported {
            return Err(Error::UnsupportedAlgorithm(found));
        }
    }
    let (declared, rest) = format::read_u16(rest)?;
    if usize::from(declared) != ENCAPSULATION_LEN {
        return Err(Error::Malformed(
            "the key encapsulation is the wrong length",
        ));
    }
    let (encapsulation, ciphertext) = rest
        .split_at_checked(ENCAPSULATION_LEN)
        .ok_or(Error::Malformed("it ends early"))?;
    if ciphertext.len() < TAG_LEN {
        return Err(Error::Malformed("it ends early"));
    }

    hpke()?
        .open(
            encapsulation,
            &HpkePrivateKey::new(key.to_vec()),
            INFO,
            &associated_data(context),
            ciphertext,
            None,
            None,
            None,
        )
        .map_err(|_| Error::OpenFailed)
}
