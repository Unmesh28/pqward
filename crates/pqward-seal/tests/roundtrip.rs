// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pqward_seal::{generate_seal_key, generate_sign_key, open, seal, sign, verify, Error, KeyPair};

const CONTEXT: &[u8] = b"invoice 2026-11";

#[test]
fn what_is_sealed_can_be_opened_with_the_private_key() {
    let keys = generate_seal_key().unwrap();
    for plaintext in [&b""[..], b"hello", &vec![0x5a; 1024 * 1024]] {
        let envelope = seal(&keys.public, plaintext, CONTEXT).unwrap();
        assert_eq!(open(&keys.private, &envelope, CONTEXT).unwrap(), plaintext);
        // Header (11), length (2), KEM ciphertext (1120), plaintext, tag (16).
        assert_eq!(envelope.len(), 11 + 2 + 1120 + plaintext.len() + 16);
    }
}

#[test]
fn key_and_envelope_formats_are_as_documented() {
    let keys = generate_seal_key().unwrap();
    assert_eq!(&keys.public[..7], b"PWSP\x01\x64\x7a");
    assert_eq!(&keys.private[..7], b"PWSS\x01\x64\x7a");
    assert_eq!(keys.public.len(), 7 + 1216);
    let envelope = seal(&keys.public, b"x", b"").unwrap();
    // Tag, version, KEM 0x647a, KDF 0x0002, AEAD 0x0002, enc length 1120.
    assert_eq!(&envelope[..13], b"PWSE\x01\x64\x7a\x00\x02\x00\x02\x04\x60");
}

#[test]
fn sealing_the_same_thing_twice_gives_different_envelopes() {
    let keys = generate_seal_key().unwrap();
    assert_ne!(
        seal(&keys.public, b"same", b"").unwrap(),
        seal(&keys.public, b"same", b"").unwrap()
    );
}

#[test]
fn the_wrong_key_or_context_does_not_open() {
    let (keys, other) = (generate_seal_key().unwrap(), generate_seal_key().unwrap());
    let envelope = seal(&keys.public, b"secret", CONTEXT).unwrap();
    assert_eq!(
        open(&other.private, &envelope, CONTEXT),
        Err(Error::OpenFailed)
    );
    assert_eq!(
        open(&keys.private, &envelope, b"another context"),
        Err(Error::OpenFailed)
    );
    assert_eq!(open(&keys.private, &envelope, b""), Err(Error::OpenFailed));
}

#[test]
fn any_changed_byte_stops_the_envelope_opening() {
    let keys = generate_seal_key().unwrap();
    let envelope = seal(&keys.public, b"some secret text", CONTEXT).unwrap();
    // Every header byte, then a sample across the KEM ciphertext, the data and the tag.
    let positions = (0..13)
        .chain((13..envelope.len()).step_by(97))
        .chain([envelope.len() - 1]);
    for position in positions {
        let mut changed = envelope.clone();
        changed[position] ^= 0x01;
        let result = open(&keys.private, &changed, CONTEXT);
        assert!(result.is_err(), "byte {position} could be changed");
    }
}

#[test]
fn truncated_and_padded_envelopes_are_refused() {
    let keys = generate_seal_key().unwrap();
    let envelope = seal(&keys.public, b"secret", CONTEXT).unwrap();
    for length in [
        0,
        3,
        4,
        5,
        7,
        11,
        12,
        13,
        14,
        1132,
        1133,
        envelope.len() - 1,
    ] {
        assert!(
            open(&keys.private, &envelope[..length], CONTEXT).is_err(),
            "length {length}"
        );
    }
    let mut padded = envelope.clone();
    padded.push(0);
    assert_eq!(
        open(&keys.private, &padded, CONTEXT),
        Err(Error::OpenFailed)
    );
}

#[test]
fn unknown_versions_and_algorithms_are_named() {
    let keys = generate_seal_key().unwrap();
    let envelope = seal(&keys.public, b"secret", b"").unwrap();
    let with = |position: usize, value: u8| {
        let mut changed = envelope.clone();
        changed[position] = value;
        open(&keys.private, &changed, b"")
    };
    assert_eq!(with(4, 2), Err(Error::UnsupportedVersion(2)));
    assert_eq!(with(6, 0x7b), Err(Error::UnsupportedAlgorithm(0x647b)));
    assert_eq!(with(8, 0x01), Err(Error::UnsupportedAlgorithm(0x0001)));
    assert_eq!(with(10, 0x03), Err(Error::UnsupportedAlgorithm(0x0003)));
    // A declared KEM ciphertext length that is not this KEM's.
    assert!(matches!(with(12, 0x61), Err(Error::Malformed(_))));
    assert!(matches!(with(11, 0xff), Err(Error::Malformed(_))));

    let mut future_key = keys.public.clone();
    future_key[4] = 9;
    assert_eq!(
        seal(&future_key, b"x", b""),
        Err(Error::UnsupportedVersion(9))
    );
}

#[test]
fn a_key_of_the_wrong_kind_is_named() {
    let (seal_keys, sign_keys) = (generate_seal_key().unwrap(), generate_sign_key().unwrap());
    let envelope = seal(&seal_keys.public, b"x", b"").unwrap();
    let signature = sign(&sign_keys.private, b"x").unwrap();

    let expected = |result: Result<Vec<u8>, Error>| match result {
        Err(Error::WrongKind { expected }) => expected,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        expected(seal(&sign_keys.public, b"x", b"")),
        "a seal public key"
    );
    assert_eq!(
        expected(seal(&seal_keys.private, b"x", b"")),
        "a seal public key"
    );
    assert_eq!(
        expected(open(&seal_keys.public, &envelope, b"")),
        "a seal private key"
    );
    assert_eq!(
        expected(open(&seal_keys.private, &signature, b"")),
        "a sealed envelope"
    );
    assert_eq!(
        expected(sign(&seal_keys.private, b"x")),
        "a signing private key"
    );
    assert_eq!(
        expected(sign(&sign_keys.public, b"x")),
        "a signing private key"
    );
    assert_eq!(
        verify(&seal_keys.public, b"x", &signature),
        Err(Error::WrongKind {
            expected: "a signing public key"
        })
    );
    assert_eq!(
        verify(&sign_keys.public, b"x", &envelope),
        Err(Error::WrongKind {
            expected: "a signature"
        })
    );
    for garbage in [&b""[..], b"QK", b"not a key at all", &[0u8; 5000]] {
        assert!(seal(garbage, b"x", b"").is_err());
        assert!(open(garbage, &envelope, b"").is_err());
        assert!(sign(garbage, b"x").is_err());
        assert!(verify(garbage, b"x", &signature).is_err());
        assert!(verify(&sign_keys.public, b"x", garbage).is_err());
    }
}

#[test]
fn keys_of_the_wrong_length_are_refused() {
    let keys = generate_seal_key().unwrap();
    let short = &keys.public[..keys.public.len() - 1];
    assert!(matches!(seal(short, b"x", b""), Err(Error::Malformed(_))));
    let mut long = keys.public.clone();
    long.push(0);
    assert!(matches!(seal(&long, b"x", b""), Err(Error::Malformed(_))));
}

#[test]
fn signatures_verify_and_any_change_is_detected() {
    let (keys, other) = (generate_sign_key().unwrap(), generate_sign_key().unwrap());
    assert_eq!(&keys.public[..7], b"PWVP\x01\x00\x01");
    assert_eq!(keys.public.len(), 7 + 1952);
    assert_eq!(&keys.private[..7], b"PWVS\x01\x00\x01");

    for message in [&b""[..], b"release 0.3.0", &vec![7u8; 100_000]] {
        let signature = sign(&keys.private, message).unwrap();
        assert_eq!(&signature[..7], b"PWSG\x01\x00\x01");
        assert_eq!(signature.len(), 7 + 3309);
        assert_eq!(verify(&keys.public, message, &signature), Ok(()));
        assert_eq!(
            verify(&other.public, message, &signature),
            Err(Error::VerifyFailed)
        );

        let mut changed_message = message.to_vec();
        changed_message.push(b'!');
        assert_eq!(
            verify(&keys.public, &changed_message, &signature),
            Err(Error::VerifyFailed)
        );

        for position in [7, 1000, signature.len() - 1] {
            let mut changed = signature.clone();
            changed[position] ^= 0x01;
            assert_eq!(
                verify(&keys.public, message, &changed),
                Err(Error::VerifyFailed)
            );
        }
        assert!(verify(&keys.public, message, &signature[..signature.len() - 1]).is_err());
    }
}

#[test]
fn printing_a_key_pair_does_not_reveal_the_private_key() {
    for keys in [generate_seal_key().unwrap(), generate_sign_key().unwrap()] {
        let shown = format!("{keys:?}");
        assert!(shown.contains("private: \"<hidden>\""), "{shown}");
        let KeyPair { private, .. } = &keys;
        let leaked = private[8..16]
            .iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        assert!(!shown.contains(&leaked), "{shown}");
    }
}

#[test]
fn errors_explain_themselves_without_secrets() {
    let text = |error: Error| error.to_string();
    assert_eq!(
        text(Error::OpenFailed),
        "could not open: wrong key, wrong context, or the data was changed"
    );
    assert_eq!(
        text(Error::VerifyFailed),
        "the signature does not match this message and key"
    );
    assert_eq!(
        text(Error::WrongKind {
            expected: "a seal public key"
        }),
        "this is not a seal public key"
    );
    assert_eq!(
        text(Error::UnsupportedVersion(2)),
        "format version 2 is newer than this release understands"
    );
}

#[test]
fn a_private_key_of_the_wrong_length_is_malformed_not_a_failed_open() {
    let keys = generate_seal_key().unwrap();
    let envelope = seal(&keys.public, b"x", b"").unwrap();
    assert_eq!(keys.private.len(), 7 + 32);
    for length in [7, 8, 7 + 31, 7 + 33, 7 + 64] {
        let mut wrong = keys.private.clone();
        wrong.resize(length, 0x11);
        assert_eq!(
            open(&wrong, &envelope, b""),
            Err(Error::Malformed("the key is the wrong length")),
            "length {length}"
        );
    }
}

#[test]
fn a_public_key_that_is_not_a_key_is_malformed_not_an_internal_error() {
    let keys = generate_seal_key().unwrap();
    for fill in [0x00, 0xff] {
        let mut bogus = keys.public.clone();
        bogus[7..].fill(fill);
        let result = seal(&bogus, b"x", b"");
        assert!(
            matches!(result, Ok(_) | Err(Error::Malformed(_))),
            "{result:?}"
        );
        assert_ne!(result, Err(Error::Internal));
    }
}

#[test]
fn the_size_limits_are_published() {
    assert_eq!(pqward_seal::MAX_PLAINTEXT, 1024 * 1024 * 1024);
    // Header 11, length 2, key encapsulation 1120, authentication tag 16.
    assert_eq!(pqward_seal::ENVELOPE_OVERHEAD, 1149);
    let keys = generate_seal_key().unwrap();
    assert_eq!(
        seal(&keys.public, b"", b"").unwrap().len(),
        pqward_seal::ENVELOPE_OVERHEAD
    );
}
