# QuantumKit v0.3 (SDK preview) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let an application encrypt data to a public key and sign data, with post-quantum algorithms, through four functions (`seal`, `open`, `sign`, `verify`) in Rust, Node.js, Python and the command line.

**Architecture:** One Rust crate, `qk-seal`, does the work and defines the byte formats. `seal`/`open` are HPKE (RFC 9180) in base mode with the hybrid KEM MLKEM768-X25519, from the formally verified libcrux implementation via `hpke-rs`. `sign`/`verify` are ML-DSA-65 (FIPS 204) from aws-lc-rs. The Node and Python packages and the CLI are thin wrappers over that crate, so there is one implementation to review and the formats cannot drift.

**Tech Stack:** `hpke-rs` 0.8 with `hpke-rs-libcrux` (feature `draft-ietf-hpke-pq`), aws-lc-rs, `napi` (Node), `pyo3` with abi3 (Python).

**Spec:** `docs/superpowers/specs/2026-11-18-quantumkit-design.md`, roadmap row v0.3 and section 9 "Left to the builder" (HPKE crate and KEM identifier decided when this work starts).

**Execution:** native, no check-ins, as the owner asked.

## Why this is a preview

- The standard that puts post-quantum KEMs into HPKE, draft-ietf-hpke-pq, is a working-group draft (revision 05, July 2026), not an RFC. The KEM used here is the one that draft registers as MLKEM768-X25519, code point 0x647a.
- The implementation it is built on is formally verified but pre-1.0.
- So the sealed format is named `preview` and carries a version byte. If the standard changes, a later release reads version 1 and writes a new version. Nothing here is invented: HPKE, its `info` and `aad` inputs, and the KEM are used exactly as their specifications define. The only QuantumKit-specific part is a small header saying which algorithms were used.
- Signing has no such caveat: ML-DSA-65 is a final standard.

## Global Constraints

- Everything in earlier plans' Global Constraints still holds, with one change: `hpke-rs` and the `libcrux-*` crates are a second cryptographic backend, used only by `qk-seal` for HPKE. `ring`, RustCrypto `ml-kem`/`ml-dsa`, liboqs and OpenSSL stay banned. The MPL-2.0 licence (hpke-rs) is added to the allow-list.
- HPKE suite: mode Base, KEM MLKEM768-X25519 (0x647a), KDF HKDF-SHA384 (0x0002), AEAD AES-256-GCM (0x0002). `info` is the ASCII text `quantumkit seal preview 1`. `aad` is the 11-byte envelope header followed by the caller's context bytes.
- Formats, all integers big-endian, each beginning with a 4-byte tag and a version byte `0x01`:
  - seal public key: `QKSP` 01 kem(u16) key
  - seal private key: `QKSS` 01 kem(u16) key
  - sealed envelope: `QKSE` 01 kem(u16) kdf(u16) aead(u16) enc_len(u16) enc ciphertext
  - signing public key: `QKVP` 01 alg(u16 = 0x0001, ML-DSA-65) raw public key
  - signing private key: `QKVS` 01 alg(u16) PKCS#8 DER
  - signature: `QKSG` 01 alg(u16) raw signature
- A signature is plain ML-DSA-65 over the message bytes with an empty FIPS 204 context, so any conforming ML-DSA verifier can check it once the header is removed.
- Every parser rejects a wrong tag, an unknown version or algorithm, and a wrong length, with a specific error. A tampered envelope, wrong key or wrong context fails to open; a tampered message or signature fails to verify. No function panics on any input.
- Private keys are never printed, logged or put in an error message. The CLI writes private key files with mode 0600 and refuses to overwrite an existing file.
- `seal` works on a whole message in memory. Inputs over 1 GiB are refused.
- The words "preview" and the draft's name appear in the README section, the CLI help for `seal`, and each package's description.

## Review Focus

1. Opening with the right key but a different context, or an envelope whose header bytes were edited: must fail, not return plaintext. Test in Task 1.
2. Truncated or oversized inputs to every parser (keys, envelope, signature), including zero bytes and a huge declared `enc_len`: a clean error. Test in Task 1 and fuzzed in Task 5.
3. A key of one kind given where another is expected (a signing key to `seal`, a public key to `open`): a clear error naming what was expected. Test in Task 1.
4. The same vector must open and verify in Rust, Node, Python and the CLI. Test in Task 5.
5. `keygen` pointed at an existing private key file: refuses, and the existing key is untouched. Test in Task 2.

---

### Task 1: `qk-seal` crate

**Files:** `crates/qk-seal/{Cargo.toml,src/lib.rs,src/format.rs,src/seal.rs,src/sign.rs}`, `crates/qk-seal/tests/{roundtrip.rs,vectors.rs}`, `tests/sdk/vectors.json`

**Produces:**

```rust
pub struct KeyPair { pub public: Vec<u8>, pub private: Vec<u8> }
pub fn generate_seal_key() -> Result<KeyPair, Error>;
pub fn seal(recipient_public: &[u8], plaintext: &[u8], context: &[u8]) -> Result<Vec<u8>, Error>;
pub fn open(recipient_private: &[u8], envelope: &[u8], context: &[u8]) -> Result<Vec<u8>, Error>;
pub fn generate_sign_key() -> Result<KeyPair, Error>;
pub fn sign(private: &[u8], message: &[u8]) -> Result<Vec<u8>, Error>;
pub fn verify(public: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error>;
pub enum Error { WrongKind { expected: &'static str }, UnsupportedVersion(u8), UnsupportedAlgorithm(u16),
                 Malformed(&'static str), TooLarge, OpenFailed, VerifyFailed, Internal }
```

- [ ] Tests first: round trips (empty, small, 1 MiB); wrong key, wrong context, each header byte flipped, each region of the envelope flipped, truncation at every header boundary all fail to open; two seals of the same input differ; signatures verify, and fail on a changed message, changed signature, other key; every parser case in Review Focus 2 and 3; `Debug` of `KeyPair` shows no private bytes; a generated vector file round-trips and a frozen vector opens and verifies.
- [ ] An independent check of the signature format: OpenSSL (`openssl pkeyutl -verify`) verifies a signature made by `sign` over the same message, in an ignored test run by `tests/sdk/run.sh`.
- [ ] Implement. Commit `feat: seal, open, sign and verify (preview)`.

### Task 2: CLI

**Files:** `crates/quantumkit/src/{main.rs,sdk_cmd.rs}`, `crates/quantumkit/tests/sdk_cli.rs`

**Produces:** `quantumkit keygen seal|sign --public <PATH> --private <PATH>`; `quantumkit seal --to <PUBLIC> [--context <TEXT>] [--in <PATH>] [--out <PATH>]`; `quantumkit open --key <PRIVATE> [--context <TEXT>] [--in] [--out]`; `quantumkit sign --key <PRIVATE> [--in] [--out]`; `quantumkit verify --key <PUBLIC> --signature <PATH> [--in]`. Standard input and output by default. Exit 0 on success; 1 when `open` or `verify` fails; 64 on usage or file errors.

- [ ] Tests first: full round trip through files and through pipes; wrong context exits 1 with a plain reason and no output; `verify` exits 1 on a changed file; `keygen` refuses to overwrite and writes the private key with mode 0600; a key of the wrong kind is named in the error.
- [ ] Implement. Commit `feat: keygen, seal, open, sign and verify commands`.

### Task 3: Node.js package

**Files:** `bindings/node/{Cargo.toml,build.rs,src/lib.rs,index.js,index.d.ts,package.json,test/sdk.test.js,build.sh}`

**Produces:** `generateSealKey()`, `seal(publicKey, plaintext, context?)`, `open(privateKey, envelope, context?)`, `generateSignKey()`, `sign(privateKey, message)`, `verify(publicKey, message, signature)` returning a boolean; inputs and outputs are `Buffer`s; failures throw an `Error` with the Rust error's text.

- [ ] Tests first (`node --test`): round trips, failures throw, wrong argument types throw a `TypeError`.
- [ ] Implement with `napi`; `build.sh` builds the native module and places it as `quantumkit.node`. Commit `feat: Node.js package`.

### Task 4: Python package

**Files:** `bindings/python/{Cargo.toml,build.rs,src/lib.rs,pyproject.toml,tests/test_sdk.py,build.sh}`

**Produces:** module `quantumkit` with `generate_seal_key()`, `seal(public_key, plaintext, context=b"")`, `open(private_key, envelope, context=b"")`, `generate_sign_key()`, `sign(private_key, message)`, `verify(public_key, message, signature) -> bool`; `bytes` in and out; failures raise `ValueError`.

- [ ] Tests first (`python3 -m unittest`): the same cases as Node.
- [ ] Implement with `pyo3` (abi3, Python 3.9+). Commit `feat: Python package`.

### Task 5: Cross-language vectors, fuzzing, docs

- [ ] `tests/sdk/run.sh`: builds both packages; each of Rust, Node, Python and the CLI opens and verifies `tests/sdk/vectors.json`; what one seals or signs, each of the others opens or verifies; OpenSSL verifies a QuantumKit signature.
- [ ] Fuzz targets `seal_open` (arbitrary bytes as envelope and as keys) and `sign_verify` (arbitrary bytes as signature and keys); 60 s each without a crash.
- [ ] `docs/sdk-format.md`: the byte formats and the HPKE parameters, enough for an independent implementation. README: the SDK section, with the preview notice.
- [ ] `deny.toml`, CI (a job that runs `tests/sdk/run.sh`), static images still build. Version 0.3.0. Commit `feat: SDK vectors, fuzzing and docs`.
