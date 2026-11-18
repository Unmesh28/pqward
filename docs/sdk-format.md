# QuantumKit SDK formats (preview 1)

This describes the bytes that `seal`, `open`, `sign` and `verify` read and write, in enough detail for an independent implementation. The Rust crate `qk-seal` is the reference; the command line and the Node.js and Python packages are wrappers around it.

## Status

`sign` and `verify` use ML-DSA-65 as standardized in FIPS 204. That part is final.

`seal` and `open` use HPKE (RFC 9180) with a key encapsulation mechanism defined in draft-ietf-hpke-pq, a working-group draft that is not yet an RFC. This format is therefore a preview. Every item carries a version byte. If the standard changes before it is published, a later release will keep reading version 1 and will write a newer version.

Nothing here is a new cryptographic construction. The only thing QuantumKit defines is the small header that says what the bytes are and which algorithms made them.

## Common layout

Every key, envelope and signature starts the same way. All integers are big-endian.

| Bytes | Meaning |
|---|---|
| 4 | Tag, ASCII |
| 1 | Format version, `0x01` |
| 2 or more | Algorithm identifiers, as below |
| rest | Content |

A reader must reject an unknown tag, version or algorithm, and any content of the wrong length.

| Tag | Item |
|---|---|
| `QKSP` | Seal public key |
| `QKSS` | Seal private key |
| `QKSE` | Sealed envelope |
| `QKVP` | Signing public key |
| `QKVS` | Signing private key |
| `QKSG` | Signature |

## Sealing

HPKE in base mode, single shot (RFC 9180, section 6.1), with this suite:

| Part | Value | Identifier |
|---|---|---|
| KEM | MLKEM768-X25519 (the X-Wing construction), as registered in draft-ietf-hpke-pq | `0x647a` |
| KDF | HKDF-SHA384 | `0x0002` |
| AEAD | AES-256-GCM | `0x0002` |

### Keys

| Item | Layout |
|---|---|
| Seal public key | `QKSP` `01` `647a` then the 1216-byte KEM public key |
| Seal private key | `QKSS` `01` `647a` then the 32-byte KEM private key, which is the seed the draft calls `skRm` (Nsk = 32) |

### Envelope

| Bytes | Meaning |
|---|---|
| 4 | `QKSE` |
| 1 | `01` |
| 2 | KEM identifier, `647a` |
| 2 | KDF identifier, `0002` |
| 2 | AEAD identifier, `0002` |
| 2 | Length of the KEM ciphertext, 1120 (`0460`) |
| 1120 | KEM ciphertext (HPKE `enc`) |
| rest | AEAD ciphertext, ending with the 16-byte tag |

The first 11 bytes, up to and including the AEAD identifier, are the header.

### HPKE inputs

| Input | Value |
|---|---|
| `info` | The 25 ASCII bytes `quantumkit seal preview 1` |
| `aad` | The 11-byte header, followed by the caller's context bytes |
| `psk`, `psk_id` | Not used |

The context is chosen by the caller and is not stored in the envelope. Because the header has a fixed length, header and context cannot be confused with each other. Opening fails unless the key, every header byte, the context and the ciphertext are all exactly right.

One envelope holds one message of at most 2^30 bytes.

## Signing

ML-DSA-65 (FIPS 204), pure mode, with the empty context string, over the message bytes as given. The algorithm identifier is `0x0001`.

| Item | Layout |
|---|---|
| Signing public key | `QKVP` `01` `0001` then the 1952-byte ML-DSA-65 public key |
| Signing private key | `QKVS` `01` `0001` then the private key as PKCS#8 DER. QuantumKit writes the seed-only form (a 32-byte seed; 54 bytes of DER in all). A reader should also accept the expanded-key form and the form holding both. |
| Signature | `QKSG` `01` `0001` then the 3309-byte ML-DSA-65 signature |

Remove the seven-byte header and what is left is a standard ML-DSA-65 public key or signature. Any conforming verifier accepts it: the test suite checks this with OpenSSL.

## What sealing does not do

Sealing keeps data secret and detects any change to the envelope. It does not identify who sealed it: anyone holding the public key can make a valid envelope. Where the origin of data matters, sign it as well.

## Implementation

`seal` and `open` are implemented with `hpke-rs` on libcrux. By libcrux's own account its ML-KEM-768, X25519 and HKDF are formally verified, and its AES-GCM, its SHA-3, the code combining the two key exchanges and its random number generator are not yet. The key encapsulation and HPKE key schedule are checked in the test suite against the vector published in draft-ietf-hpke-pq-05, Appendix A.5. The draft publishes no vector for the exact suite used here (HKDF-SHA384 with AES-256-GCM), so the complete envelope is checked only against QuantumKit's own vectors.

## Test vectors

`tests/sdk/vectors.json` holds one sealed envelope with its keys, context and plaintext, and one signature with its keys and message, all in hexadecimal. Sealing is randomized, so sealing the same plaintext again gives a different envelope; the one in the file must still open. `tests/sdk/run.sh` checks the vectors, and every pairing of sealer and opener, across Rust, the command line, Node.js and Python.
