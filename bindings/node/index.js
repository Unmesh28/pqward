'use strict';

// QuantumKit for Node.js: seal, open, sign and verify with post-quantum algorithms.
//
// PREVIEW. seal and open use HPKE (RFC 9180) with the hybrid key encapsulation
// from draft-ietf-hpke-pq, which is not yet a final standard. sign and verify use
// ML-DSA-65, which is.
//
// All the work is done by the native module built from the same Rust code as the
// quantumkit command. This file only checks argument types.

const native = require('./quantumkit.node');

/** Accept a Buffer or any Uint8Array; refuse everything else by name. */
function bytes(value, name) {
  if (value instanceof Uint8Array) {
    return Buffer.isBuffer(value) ? value : Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  }
  throw new TypeError(`${name} must be a Buffer or Uint8Array`);
}

function optional(value, name) {
  return value === undefined ? Buffer.alloc(0) : bytes(value, name);
}

module.exports = {
  /** Make a key pair for seal and open: { publicKey, privateKey }. */
  generateSealKey: () => native.generateSealKey(),

  /** Encrypt `plaintext` for the holder of the private key matching `publicKey`. */
  seal: (publicKey, plaintext, context) =>
    native.seal(bytes(publicKey, 'publicKey'), bytes(plaintext, 'plaintext'), optional(context, 'context')),

  /** Decrypt an envelope. Throws if the key, the context or the data is wrong. */
  open: (privateKey, envelope, context) =>
    native.open(bytes(privateKey, 'privateKey'), bytes(envelope, 'envelope'), optional(context, 'context')),

  /** Make a key pair for sign and verify: { publicKey, privateKey }. */
  generateSignKey: () => native.generateSignKey(),

  /** Sign `message`. Returns the signature. */
  sign: (privateKey, message) => native.sign(bytes(privateKey, 'privateKey'), bytes(message, 'message')),

  /** True if `signature` is valid for `message` under `publicKey`, false if not. */
  verify: (publicKey, message, signature) =>
    native.verify(bytes(publicKey, 'publicKey'), bytes(message, 'message'), bytes(signature, 'signature')),
};
