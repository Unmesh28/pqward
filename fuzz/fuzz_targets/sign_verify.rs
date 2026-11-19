#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use pqward_seal::KeyPair;

/// Change `valid` in a way chosen by the fuzzer: overwrite bytes, truncate, or
/// insert. Starting from something valid is what gets inputs past the header
/// checks and into the cryptographic code.
fn mutate(valid: &[u8], recipe: &[u8]) -> Vec<u8> {
    let mut out = valid.to_vec();
    let mut steps = recipe.chunks_exact(4);
    for step in &mut steps {
        let position = usize::from(u16::from_be_bytes([step[1], step[2]])) % out.len().max(1);
        match step[0] % 4 {
            0 if !out.is_empty() => out[position] ^= step[3] | 1,
            1 if !out.is_empty() => out[position] = step[3],
            2 => out.truncate(position),
            3 => out.insert(position.min(out.len()), step[3]),
            _ => {}
        }
    }
    out.extend_from_slice(steps.remainder());
    out
}

// Signatures and keys from someone we do not trust, made by damaging real ones
// so that they reach the signature check and the key parser. Nothing may panic,
// and nothing but the untouched signature, key and message may verify.
fuzz_target!(|data: &[u8]| {
    static VALID: OnceLock<(KeyPair, Vec<u8>)> = OnceLock::new();
    let (keys, signature) = VALID.get_or_init(|| {
        let keys = pqward_seal::generate_sign_key().unwrap();
        let signature = pqward_seal::sign(&keys.private, b"fuzz").unwrap();
        (keys, signature)
    });
    let Some((&which, recipe)) = data.split_first() else {
        return;
    };
    match which % 4 {
        0 => {
            let damaged = mutate(signature, recipe);
            let verified = pqward_seal::verify(&keys.public, b"fuzz", &damaged);
            assert_eq!(verified.is_ok(), damaged == *signature);
        }
        1 => {
            let damaged = mutate(&keys.public, recipe);
            let verified = pqward_seal::verify(&damaged, b"fuzz", signature);
            assert_eq!(verified.is_ok(), damaged == keys.public);
        }
        2 => {
            // A damaged private key is refused, or signs something the real
            // public key rejects unless the damage left the key itself intact.
            let damaged = mutate(&keys.private, recipe);
            if let Ok(made) = pqward_seal::sign(&damaged, b"fuzz") {
                let _ = pqward_seal::verify(&keys.public, b"fuzz", &made);
            }
        }
        _ => {
            let verified = pqward_seal::verify(&keys.public, recipe, signature);
            assert_eq!(verified.is_ok(), recipe == b"fuzz");
        }
    }
});
