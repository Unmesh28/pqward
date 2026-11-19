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

// Envelopes and keys from someone we do not trust, made by damaging real ones so
// that they reach decapsulation and the cipher. Nothing may panic, and nothing
// but the untouched envelope under the untouched key and context may open.
fuzz_target!(|data: &[u8]| {
    static VALID: OnceLock<(KeyPair, Vec<u8>)> = OnceLock::new();
    let (keys, envelope) = VALID.get_or_init(|| {
        let keys = pqward_seal::generate_seal_key().unwrap();
        let envelope = pqward_seal::seal(&keys.public, b"fuzz", b"context").unwrap();
        (keys, envelope)
    });
    let Some((&which, recipe)) = data.split_first() else {
        return;
    };
    match which % 4 {
        0 => {
            let damaged = mutate(envelope, recipe);
            let opened = pqward_seal::open(&keys.private, &damaged, b"context");
            assert_eq!(opened.is_ok(), damaged == *envelope);
        }
        1 => {
            let damaged = mutate(&keys.private, recipe);
            let opened = pqward_seal::open(&damaged, envelope, b"context");
            assert_eq!(opened.is_ok(), damaged == keys.private);
        }
        2 => {
            // A damaged public key either is refused or seals something the real
            // private key cannot open.
            let damaged = mutate(&keys.public, recipe);
            if let Ok(sealed) = pqward_seal::seal(&damaged, b"fuzz", b"context") {
                let opened = pqward_seal::open(&keys.private, &sealed, b"context");
                assert_eq!(opened.is_ok(), damaged == keys.public);
            }
        }
        _ => {
            let opened = pqward_seal::open(&keys.private, envelope, recipe);
            assert_eq!(opened.is_ok(), recipe == b"context");
        }
    }
});
