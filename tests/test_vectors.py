# Copyright (c) 2026 Amr Hamdy
# SPDX-License-Identifier: MIT

"""Conformance: the published vectors must reproduce exactly."""

import base64
import json
import unittest
from pathlib import Path

from xzprv_pq import encoding, hybrid

VECTORS = Path(__file__).resolve().parent.parent / "vectors.json"


def load() -> dict:
    return json.loads(VECTORS.read_text(encoding="utf-8"))


def raw(value: str) -> bytes:
    return base64.b64decode(value)


class EncodingVectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.document = load()["encoding"]

    def test_the_kem_public_key_vector_reproduces(self) -> None:
        classical, post_quantum = (raw(part) for part in self.document["kem_public"]["components"])
        key = hybrid.KemPublicKey(classical=classical, post_quantum=post_quantum)
        self.assertEqual(encoding.encode_kem_public(key).hex(), self.document["kem_public"]["encoded"])

    def test_the_signing_public_key_vector_reproduces(self) -> None:
        classical, post_quantum = (
            raw(part) for part in self.document["signing_public"]["components"]
        )
        key = hybrid.SigningPublicKey(classical=classical, post_quantum=post_quantum)
        self.assertEqual(
            encoding.encode_signing_public(key).hex(), self.document["signing_public"]["encoded"]
        )

    def test_the_signature_vector_reproduces(self) -> None:
        classical, post_quantum = (raw(part) for part in self.document["signature"]["components"])
        value = hybrid.Signature(classical=classical, post_quantum=post_quantum)
        self.assertEqual(
            encoding.encode_signature(value).hex(), self.document["signature"]["encoded"]
        )

    def test_the_published_version_and_algorithms_are_the_implemented_ones(self) -> None:
        self.assertEqual(self.document["version"], encoding.VERSION)
        self.assertEqual(tuple(self.document["kem_public_algorithms"]), encoding.KEM_PUBLIC_ALGORITHMS)
        self.assertEqual(tuple(self.document["signing_algorithms"]), encoding.SIGNING_PUBLIC_ALGORITHMS)


class TranscriptVectorTests(unittest.TestCase):
    def test_the_combiner_vector_reproduces(self) -> None:
        document = load()["transcript"]
        parts = [raw(part) for part in document["parts"]]
        self.assertEqual(hybrid._combine(*parts).hex(), document["combine_sha256"])

    def test_the_labels_are_the_published_ones(self) -> None:
        labels = load()["transcript"]["labels"]
        self.assertEqual(labels["kem"].encode(), hybrid.KEM_LABEL)
        self.assertEqual(labels["sign"].encode(), hybrid.SIGN_LABEL)


class KemVectorTests(unittest.TestCase):
    def test_the_published_ciphertext_decapsulates_to_the_published_secret(self) -> None:
        document = load()["kem"]
        secret_key = hybrid.KemSecretKey(
            classical=raw(document["secret_key_classical"]),
            post_quantum=raw(document["secret_key_post_quantum"]),
            post_quantum_public=raw(document["secret_key_post_quantum_public"]),
        )
        ciphertext = hybrid.KemCiphertext(
            classical=raw(document["ciphertext"])[:32],
            post_quantum=raw(document["ciphertext"])[32:],
        )
        self.assertEqual(hybrid.kem_decapsulate(secret_key, ciphertext), raw(document["shared_secret"]))

    def test_the_published_public_key_is_the_one_the_secret_key_holds(self) -> None:
        document = load()["kem"]
        public = raw(document["public_key"])
        # The composite public key is X25519(32) then ML-KEM-768(1184), and the
        # ML-KEM half must be the one stored beside the secret key.
        self.assertEqual(public[32:], raw(document["secret_key_post_quantum_public"]))
        self.assertEqual(len(public), 32 + 1184)


class SignatureVectorTests(unittest.TestCase):
    def test_the_published_signature_verifies_and_its_digest_reproduces(self) -> None:
        document = load()["signature"]
        public_key = hybrid.SigningPublicKey(
            classical=raw(document["public_key"])[:32],
            post_quantum=raw(document["public_key"])[32:],
        )
        secret_key = hybrid.SigningSecretKey(
            classical=raw(document["secret_key_classical"]),
            post_quantum=raw(document["secret_key_post_quantum"]),
            classical_public=public_key.classical,
            post_quantum_public=public_key.post_quantum,
        )
        message = raw(document["message"])
        context = raw(document["context"])
        # ML-DSA signing in pqcrypto 1.0.0 is randomised, so the signature bytes
        # are not reproducible; verification and the bound digest are, and those
        # are what a conforming implementation has to match.
        published = raw(document["signature"])
        signature = hybrid.Signature(classical=published[:64], post_quantum=published[64:])
        self.assertTrue(hybrid.verify(public_key, message, signature, context))
        produced = hybrid.sign(message, secret_key, context)
        self.assertTrue(hybrid.verify(public_key, message, produced, context))
        self.assertEqual(
            hybrid._bound_message(public_key, message, context).hex(), document["bound_digest"]
        )

    def test_the_published_signature_fails_under_another_context(self) -> None:
        document = load()["signature"]
        public_key = hybrid.SigningPublicKey(
            classical=raw(document["public_key"])[:32],
            post_quantum=raw(document["public_key"])[32:],
        )
        signature_bytes = raw(document["signature"])
        signature = hybrid.Signature(
            classical=signature_bytes[:64], post_quantum=signature_bytes[64:]
        )
        self.assertFalse(
            hybrid.verify(public_key, raw(document["message"]), signature, b"other-context")
        )


if __name__ == "__main__":
    unittest.main()
