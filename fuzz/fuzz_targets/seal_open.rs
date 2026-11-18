#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use qk_seal::KeyPair;

// An envelope, a public key or a private key from someone we do not trust.
// Nothing may panic, and nothing but a real envelope may open.
fuzz_target!(|data: &[u8]| {
    static KEYS: OnceLock<(KeyPair, Vec<u8>)> = OnceLock::new();
    let (keys, envelope) = KEYS.get_or_init(|| {
        let keys = qk_seal::generate_seal_key().unwrap();
        let envelope = qk_seal::seal(&keys.public, b"fuzz", b"").unwrap();
        (keys, envelope)
    });
    if data != envelope.as_slice() {
        assert!(qk_seal::open(&keys.private, data, b"").is_err());
    }
    let _ = qk_seal::open(data, envelope, b"");
    let _ = qk_seal::seal(data, b"x", b"");
    // The same real envelope under an arbitrary context must not open either.
    if !data.is_empty() {
        assert!(qk_seal::open(&keys.private, envelope, data).is_err());
    }
});
