//! The byte formats: a four-byte tag, a version, an algorithm, then the content.
//! This is the only part QuantumKit defines; it says what the bytes are and which
//! standard algorithm made them.

use crate::Error;

/// The format version this release reads and writes.
pub(crate) const VERSION: u8 = 1;
/// Bytes before the content of a key or signature: tag, version, algorithm.
pub(crate) const PREFIX_LEN: usize = 7;

/// What a piece of data is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    SealPublicKey,
    SealPrivateKey,
    Envelope,
    SignPublicKey,
    SignPrivateKey,
    Signature,
}

impl Kind {
    pub(crate) const fn tag(self) -> &'static [u8; 4] {
        match self {
            Kind::SealPublicKey => b"QKSP",
            Kind::SealPrivateKey => b"QKSS",
            Kind::Envelope => b"QKSE",
            Kind::SignPublicKey => b"QKVP",
            Kind::SignPrivateKey => b"QKVS",
            Kind::Signature => b"QKSG",
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Kind::SealPublicKey => "a seal public key",
            Kind::SealPrivateKey => "a seal private key",
            Kind::Envelope => "a sealed envelope",
            Kind::SignPublicKey => "a signing public key",
            Kind::SignPrivateKey => "a signing private key",
            Kind::Signature => "a signature",
        }
    }
}

/// Tag, version and algorithm, followed by the content.
pub(crate) fn encode(kind: Kind, algorithm: u16, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PREFIX_LEN + content.len());
    out.extend_from_slice(kind.tag());
    out.push(VERSION);
    out.extend_from_slice(&algorithm.to_be_bytes());
    out.extend_from_slice(content);
    out
}

/// Check the tag and version; return the bytes that follow them.
pub(crate) fn expect(kind: Kind, bytes: &[u8]) -> Result<&[u8], Error> {
    let wrong = Error::WrongKind {
        expected: kind.name(),
    };
    let (tag, rest) = bytes.split_at_checked(4).ok_or(wrong.clone())?;
    if tag != kind.tag() {
        return Err(wrong);
    }
    let (&version, rest) = rest
        .split_first()
        .ok_or(Error::Malformed("it ends early"))?;
    if version != VERSION {
        return Err(Error::UnsupportedVersion(version));
    }
    Ok(rest)
}

/// Read a big-endian 16-bit number; return it and the bytes that follow.
pub(crate) fn read_u16(bytes: &[u8]) -> Result<(u16, &[u8]), Error> {
    let (number, rest) = bytes
        .split_at_checked(2)
        .ok_or(Error::Malformed("it ends early"))?;
    Ok((u16::from_be_bytes([number[0], number[1]]), rest))
}

/// Check tag, version and the one supported algorithm; return the content.
pub(crate) fn content(kind: Kind, algorithm: u16, bytes: &[u8]) -> Result<&[u8], Error> {
    let (found, content) = read_u16(expect(kind, bytes)?)?;
    if found != algorithm {
        return Err(Error::UnsupportedAlgorithm(found));
    }
    Ok(content)
}
