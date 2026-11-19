//! Node.js bindings. Every function forwards to `pqward-seal`; nothing cryptographic
//! happens here. Argument types are checked in `index.js` before this is reached.
#![deny(clippy::unwrap_used, clippy::expect_used)]

use napi::bindgen_prelude::Buffer;
use napi::{Error, Result, Status};
use napi_derive::napi;

/// A public key and its private key, each as bytes in pqward's format.
#[napi(object)]
pub struct KeyPair {
    pub public_key: Buffer,
    pub private_key: Buffer,
}

fn failed(error: pqward_seal::Error) -> Error {
    Error::new(Status::GenericFailure, error.to_string())
}

fn pair(keys: pqward_seal::KeyPair) -> KeyPair {
    KeyPair {
        public_key: keys.public.clone().into(),
        private_key: keys.private.clone().into(),
    }
}

#[napi]
pub fn generate_seal_key() -> Result<KeyPair> {
    pqward_seal::generate_seal_key().map(pair).map_err(failed)
}

#[napi]
pub fn seal(public_key: Buffer, plaintext: Buffer, context: Buffer) -> Result<Buffer> {
    pqward_seal::seal(&public_key, &plaintext, &context)
        .map(Buffer::from)
        .map_err(failed)
}

#[napi]
pub fn open(private_key: Buffer, envelope: Buffer, context: Buffer) -> Result<Buffer> {
    pqward_seal::open(&private_key, &envelope, &context)
        .map(Buffer::from)
        .map_err(failed)
}

#[napi]
pub fn generate_sign_key() -> Result<KeyPair> {
    pqward_seal::generate_sign_key().map(pair).map_err(failed)
}

#[napi]
pub fn sign(private_key: Buffer, message: Buffer) -> Result<Buffer> {
    pqward_seal::sign(&private_key, &message)
        .map(Buffer::from)
        .map_err(failed)
}

/// `true` if the signature is valid, `false` if it is not. Throws only when the
/// key or signature is not what it should be at all.
#[napi]
pub fn verify(public_key: Buffer, message: Buffer, signature: Buffer) -> Result<bool> {
    match pqward_seal::verify(&public_key, &message, &signature) {
        Ok(()) => Ok(true),
        Err(pqward_seal::Error::VerifyFailed) => Ok(false),
        Err(other) => Err(failed(other)),
    }
}
