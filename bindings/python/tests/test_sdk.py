"""Tests for the pqward Python package. Run with: python3 -m unittest discover -s tests"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pqward  # noqa: E402


class SealOpen(unittest.TestCase):
    def test_round_trip(self):
        public_key, private_key = pqward.generate_seal_key()
        self.assertIsInstance(public_key, bytes)
        self.assertEqual(public_key[:4], b"PWSP")
        context = b"invoice 2026-11"
        for plaintext in (b"", b"hello", bytes([7]) * 100000):
            envelope = pqward.seal(public_key, plaintext, context)
            self.assertEqual(envelope[:4], b"PWSE")
            self.assertEqual(pqward.open(private_key, envelope, context), plaintext)
        # The context is optional and defaults to empty.
        envelope = pqward.seal(public_key, b"x")
        self.assertEqual(pqward.open(private_key, envelope), b"x")
        self.assertEqual(pqward.open(private_key, envelope, context=b""), b"x")

    def test_wrong_key_context_or_data_fails(self):
        public_key, private_key = pqward.generate_seal_key()
        _, other_private = pqward.generate_seal_key()
        envelope = pqward.seal(public_key, b"secret", b"a")
        with self.assertRaisesRegex(ValueError, "could not open"):
            pqward.open(other_private, envelope, b"a")
        with self.assertRaisesRegex(ValueError, "could not open"):
            pqward.open(private_key, envelope, b"b")
        changed = bytearray(envelope)
        changed[-1] ^= 1
        with self.assertRaisesRegex(ValueError, "could not open"):
            pqward.open(private_key, bytes(changed), b"a")


class SignVerify(unittest.TestCase):
    def test_sign_and_verify(self):
        public_key, private_key = pqward.generate_sign_key()
        other_public, _ = pqward.generate_sign_key()
        message = b"release 0.3.0"
        signature = pqward.sign(private_key, message)
        self.assertEqual(len(signature), 7 + 3309)
        self.assertIs(pqward.verify(public_key, message, signature), True)
        self.assertIs(pqward.verify(public_key, b"release 0.3.1", signature), False)
        self.assertIs(pqward.verify(other_public, message, signature), False)


class Mistakes(unittest.TestCase):
    def test_a_key_of_the_wrong_kind_is_named(self):
        seal_public, seal_private = pqward.generate_seal_key()
        sign_public, _ = pqward.generate_sign_key()
        with self.assertRaisesRegex(ValueError, "not a seal public key"):
            pqward.seal(sign_public, b"x")
        with self.assertRaisesRegex(ValueError, "not a signing private key"):
            pqward.sign(seal_private, b"x")
        with self.assertRaisesRegex(ValueError, "not a signing public key"):
            pqward.verify(seal_public, b"x", b"0" * 10)

    def test_arguments_that_are_not_bytes_are_a_type_error(self):
        public_key, _ = pqward.generate_seal_key()
        for bad in ("a string", 42, None, [1, 2, 3]):
            with self.assertRaises(TypeError):
                pqward.seal(bad, b"x")
            with self.assertRaises(TypeError):
                pqward.seal(public_key, bad)
        with self.assertRaises(TypeError):
            pqward.seal(public_key, b"x", "context")
        with self.assertRaises(TypeError):
            pqward.verify(public_key, b"x")


class Vectors(unittest.TestCase):
    def test_the_shared_vectors_open_and_verify(self):
        path = os.path.join(os.path.dirname(__file__), "..", "..", "..", "tests", "sdk", "vectors.json")
        with open(path) as handle:
            vectors = json.load(handle)

        def field(section, name):
            return bytes.fromhex(vectors[section][name])

        opened = pqward.open(
            field("seal", "private_key"), field("seal", "envelope"), field("seal", "context")
        )
        self.assertEqual(opened, field("seal", "plaintext"))
        self.assertIs(
            pqward.verify(
                field("sign", "public_key"), field("sign", "message"), field("sign", "signature")
            ),
            True,
        )


if __name__ == "__main__":
    unittest.main()
