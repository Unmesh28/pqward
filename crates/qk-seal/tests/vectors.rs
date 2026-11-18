// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Frozen vectors shared by every language binding, and an independent check of
//! the signature format against OpenSSL.

use std::path::PathBuf;

use qk_seal::{generate_seal_key, generate_sign_key, open, seal, sign, verify};
use serde_json::{json, Value};

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/sdk/vectors.json")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

fn field(vectors: &Value, section: &str, name: &str) -> Vec<u8> {
    unhex(vectors[section][name].as_str().unwrap())
}

#[test]
fn frozen_vectors_still_open_and_verify() {
    let vectors: Value =
        serde_json::from_str(&std::fs::read_to_string(vectors_path()).unwrap()).unwrap();
    assert_eq!(vectors["format"], "quantumkit-sdk-preview-1");

    let opened = open(
        &field(&vectors, "seal", "private_key"),
        &field(&vectors, "seal", "envelope"),
        &field(&vectors, "seal", "context"),
    )
    .unwrap();
    assert_eq!(opened, field(&vectors, "seal", "plaintext"));

    verify(
        &field(&vectors, "sign", "public_key"),
        &field(&vectors, "sign", "message"),
        &field(&vectors, "sign", "signature"),
    )
    .unwrap();
}

/// Regenerates the vector file. Run only when the format version changes:
/// `cargo test -p qk-seal --test vectors -- --ignored write_vectors`.
#[test]
#[ignore = "writes tests/sdk/vectors.json"]
fn write_vectors() {
    let (seal_keys, sign_keys) = (generate_seal_key().unwrap(), generate_sign_key().unwrap());
    let (plaintext, context, message) = (
        b"The quick brown fox jumps over the lazy dog.",
        b"quantumkit test vector",
        b"A message whose signature every binding must accept.",
    );
    let vectors = json!({
        "format": "quantumkit-sdk-preview-1",
        "note": "Hexadecimal. See docs/sdk-format.md. Sealing is randomised, so a new envelope will differ; this one must still open.",
        "seal": {
            "public_key": hex(&seal_keys.public),
            "private_key": hex(&seal_keys.private),
            "context": hex(context),
            "plaintext": hex(plaintext),
            "envelope": hex(&seal(&seal_keys.public, plaintext, context).unwrap()),
        },
        "sign": {
            "public_key": hex(&sign_keys.public),
            "private_key": hex(&sign_keys.private),
            "message": hex(message),
            "signature": hex(&sign(&sign_keys.private, message).unwrap()),
        },
    });
    let mut text = serde_json::to_string_pretty(&vectors).unwrap();
    text.push('\n');
    std::fs::write(vectors_path(), text).unwrap();
}

/// A QuantumKit signature is plain ML-DSA-65: an unrelated implementation accepts
/// it once the seven-byte headers are removed. Needs OpenSSL 3.5 or later.
#[test]
#[ignore = "needs an OpenSSL with ML-DSA; run by tests/sdk/run.sh"]
fn openssl_verifies_a_quantumkit_signature() {
    let keys = generate_sign_key().unwrap();
    let message = b"signed by QuantumKit, checked by OpenSSL";
    let signature = sign(&keys.private, message).unwrap();

    // SubjectPublicKeyInfo for ML-DSA-65 (OID 2.16.840.1.101.3.4.3.18) around the raw key.
    let mut spki = vec![
        0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
        0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
    ];
    spki.extend_from_slice(&keys.public[7..]);

    let dir = std::env::temp_dir().join(format!("qk-openssl-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = |name: &str| dir.join(name);
    std::fs::write(path("public.der"), &spki).unwrap();
    std::fs::write(path("message"), message).unwrap();
    std::fs::write(path("signature"), &signature[7..]).unwrap();

    let run = |message_file: &str| {
        std::process::Command::new("openssl")
            .args(["pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-rawin"])
            .arg("-inkey")
            .arg(path("public.der"))
            .arg("-in")
            .arg(path(message_file))
            .arg("-sigfile")
            .arg(path("signature"))
            .output()
            .unwrap()
    };
    let accepted = run("message");
    assert!(
        accepted.status.success(),
        "{}{}",
        String::from_utf8_lossy(&accepted.stdout),
        String::from_utf8_lossy(&accepted.stderr)
    );
    std::fs::write(path("other"), b"a different message").unwrap();
    assert!(
        !run("other").status.success(),
        "OpenSSL accepted a changed message"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
