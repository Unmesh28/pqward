"""Tests for the QuantumKit Python package. Run with: python3 -m unittest discover -s tests"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import quantumkit  # noqa: E402


class SealOpen(unittest.TestCase):
    def test_round_trip(self):
        public_key, private_key = quantumkit.generate_seal_key()
        self.assertIsInstance(public_key, bytes)
        self.assertEqual(public_key[:4], b"QKSP")
        context = b"invoice 2026-11"
        for plaintext in (b"", b"hello", bytes([7]) * 100000):
            envelope = quantumkit.seal(public_key, plaintext, context)
            self.assertEqual(envelope[:4], b"QKSE")
            self.assertEqual(quantumkit.open(private_key, envelope, context), plaintext)
        # The context is optional and defaults to empty.
        envelope = quantumkit.seal(public_key, b"x")
        self.assertEqual(quantumkit.open(private_key, envelope), b"x")
        self.assertEqual(quantumkit.open(private_key, envelope, context=b""), b"x")

    def test_wrong_key_context_or_data_fails(self):
        public_key, private_key = quantumkit.generate_seal_key()
        _, other_private = quantumkit.generate_seal_key()
        envelope = quantumkit.seal(public_key, b"secret", b"a")
        with self.assertRaisesRegex(ValueError, "could not open"):
            quantumkit.open(other_private, envelope, b"a")
        with self.assertRaisesRegex(ValueError, "could not open"):
            quantumkit.open(private_key, envelope, b"b")
        changed = bytearray(envelope)
        changed[-1] ^= 1
        with self.assertRaisesRegex(ValueError, "could not open"):
            quantumkit.open(private_key, bytes(changed), b"a")


class SignVerify(unittest.TestCase):
    def test_sign_and_verify(self):
        public_key, private_key = quantumkit.generate_sign_key()
        other_public, _ = quantumkit.generate_sign_key()
        message = b"release 0.3.0"
        signature = quantumkit.sign(private_key, message)
        self.assertEqual(len(signature), 7 + 3309)
        self.assertIs(quantumkit.verify(public_key, message, signature), True)
        self.assertIs(quantumkit.verify(public_key, b"release 0.3.1", signature), False)
        self.assertIs(quantumkit.verify(other_public, message, signature), False)


class Mistakes(unittest.TestCase):
    def test_a_key_of_the_wrong_kind_is_named(self):
        seal_public, seal_private = quantumkit.generate_seal_key()
        sign_public, _ = quantumkit.generate_sign_key()
        with self.assertRaisesRegex(ValueError, "not a seal public key"):
            quantumkit.seal(sign_public, b"x")
        with self.assertRaisesRegex(ValueError, "not a signing private key"):
            quantumkit.sign(seal_private, b"x")
        with self.assertRaisesRegex(ValueError, "not a signing public key"):
            quantumkit.verify(seal_public, b"x", b"0" * 10)

    def test_arguments_that_are_not_bytes_are_a_type_error(self):
        public_key, _ = quantumkit.generate_seal_key()
        for bad in ("a string", 42, None, [1, 2, 3]):
            with self.assertRaises(TypeError):
                quantumkit.seal(bad, b"x")
            with self.assertRaises(TypeError):
                quantumkit.seal(public_key, bad)
        with self.assertRaises(TypeError):
            quantumkit.seal(public_key, b"x", "context")
        with self.assertRaises(TypeError):
            quantumkit.verify(public_key, b"x")


class Vectors(unittest.TestCase):
    def test_the_shared_vectors_open_and_verify(self):
        path = os.path.join(os.path.dirname(__file__), "..", "..", "..", "tests", "sdk", "vectors.json")
        with open(path) as handle:
            vectors = json.load(handle)

        def field(section, name):
            return bytes.fromhex(vectors[section][name])

        opened = quantumkit.open(
            field("seal", "private_key"), field("seal", "envelope"), field("seal", "context")
        )
        self.assertEqual(opened, field("seal", "plaintext"))
        self.assertIs(
            quantumkit.verify(
                field("sign", "public_key"), field("sign", "message"), field("sign", "signature")
            ),
            True,
        )


if __name__ == "__main__":
    unittest.main()
