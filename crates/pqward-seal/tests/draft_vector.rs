// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! The key encapsulation mechanism `seal` uses, checked against the test vector
//! published in draft-ietf-hpke-pq-05 (Appendix A.5). This pins the dependency:
//! if a new version of the HPKE library stopped matching the draft, this fails.
//!
//! The draft has no vector for the exact suite `seal` uses (HKDF-SHA384 with
//! AES-256-GCM), so what is checked here is the KEM and the HPKE key schedule
//! with the suite the draft does publish.

use hpke_rs::{Hpke, HpkePrivateKey, Mode};
use hpke_rs_crypto::types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs_libcrux::HpkeLibcrux;
use serde_json::Value;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

#[test]
fn the_kem_matches_the_published_draft_vector() {
    let vector: Value =
        serde_json::from_str(include_str!("fixtures/draft-ietf-hpke-pq-05-a5.json")).unwrap();
    let field = |name: &str| unhex(vector[name].as_str().unwrap());
    // 25722 is 0x647a, the code point the draft registers for MLKEM768-X25519.
    assert_eq!(vector["kem_id"], "25722");

    let hpke = Hpke::<HpkeLibcrux>::try_new(
        Mode::Base,
        KemAlgorithm::XWingDraft06,
        KdfAlgorithm::HkdfSha256,
        AeadAlgorithm::ChaCha20Poly1305,
    )
    .unwrap();

    // The recipient key pair derives from the published seed.
    let (private, public) = hpke.derive_key_pair(&field("ikmR")).unwrap().into_keys();
    assert_eq!(public.as_slice(), field("pkRm"));
    assert_eq!(private.as_slice(), field("skRm"));
    assert_eq!(field("enc").len(), 1120);
    assert_eq!(field("pkRm").len(), 1216);

    // Decapsulation and the key schedule reproduce the published exporter value.
    let private = HpkePrivateKey::new(field("skRm"));
    let context = hpke
        .setup_receiver(&field("enc"), &private, &field("info"), None, None, None)
        .unwrap();
    assert_eq!(
        context.export(&field("exporter_context"), 32).unwrap(),
        field("exported_value")
    );

    // The first published ciphertext opens to the published plaintext.
    let first = &vector["encryptions"][0];
    let part = |name: &str| unhex(first[name].as_str().unwrap());
    let opened = hpke
        .open(
            &field("enc"),
            &private,
            &field("info"),
            &part("aad"),
            &part("ct"),
            None,
            None,
            None,
        )
        .unwrap();
    assert_eq!(opened, part("pt"));

    // A single changed bit in the encapsulation changes the outcome.
    let mut changed = field("enc");
    changed[0] ^= 1;
    assert!(hpke
        .open(
            &changed,
            &private,
            &field("info"),
            &part("aad"),
            &part("ct"),
            None,
            None,
            None
        )
        .is_err());
}
