/** QuantumKit for Node.js (preview). */

export interface KeyPair {
  publicKey: Buffer;
  privateKey: Buffer;
}

/** Make a key pair for `seal` and `open`. */
export function generateSealKey(): KeyPair;

/**
 * Encrypt `plaintext` so that only the holder of the private key matching
 * `publicKey` can read it. `context` is not secret and not stored; `open` needs
 * the same bytes.
 */
export function seal(publicKey: Uint8Array, plaintext: Uint8Array, context?: Uint8Array): Buffer;

/** Decrypt an envelope made by `seal`. Throws if the key, context or data is wrong. */
export function open(privateKey: Uint8Array, envelope: Uint8Array, context?: Uint8Array): Buffer;

/** Make a key pair for `sign` and `verify`. */
export function generateSignKey(): KeyPair;

/** Sign `message` with ML-DSA-65. */
export function sign(privateKey: Uint8Array, message: Uint8Array): Buffer;

/**
 * `true` if the signature is valid for this message and key, `false` if not.
 * Throws if the key or the signature is not usable at all (wrong kind or length).
 */
export function verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean;
