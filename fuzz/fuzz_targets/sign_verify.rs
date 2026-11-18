#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use qk_seal::KeyPair;

// A signature, a public key or a private key from someone we do not trust.
// Nothing may panic, and nothing but the real signature may verify.
fuzz_target!(|data: &[u8]| {
    static KEYS: OnceLock<(KeyPair, Vec<u8>)> = OnceLock::new();
    let (keys, signature) = KEYS.get_or_init(|| {
        let keys = qk_seal::generate_sign_key().unwrap();
        let signature = qk_seal::sign(&keys.private, b"fuzz").unwrap();
        (keys, signature)
    });
    if data != signature.as_slice() {
        assert!(qk_seal::verify(&keys.public, b"fuzz", data).is_err());
    }
    if data != b"fuzz" {
        assert!(qk_seal::verify(&keys.public, data, signature).is_err());
    }
    let _ = qk_seal::verify(data, b"fuzz", signature);
    let _ = qk_seal::sign(data, b"fuzz");
});
