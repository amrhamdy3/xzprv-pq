# Copyright (c) 2026 Amr Hamdy
# SPDX-License-Identifier: MIT

"""Round trip, tamper rejection and negative controls for the hybrid prototype."""

import unittest
from unittest import mock

from xzprv_pq import hybrid


def alice_public_key_bytes(secret_key: hybrid.SigningSecretKey) -> bytes:
    return secret_key.post_quantum_public


class HybridKemTests(unittest.TestCase):
    def test_round_trip_recovers_the_same_secret(self) -> None:
        public_key, secret_key = hybrid.kem_generate()
        ciphertext, sender_secret = hybrid.kem_encapsulate(public_key)
        self.assertEqual(hybrid.kem_decapsulate(secret_key, ciphertext), sender_secret)

    def test_two_encapsulations_give_different_secrets(self) -> None:
        public_key, _secret_key = hybrid.kem_generate()
        _ct1, secret1 = hybrid.kem_encapsulate(public_key)
        _ct2, secret2 = hybrid.kem_encapsulate(public_key)
        self.assertNotEqual(secret1, secret2)

    def test_a_tampered_classical_ciphertext_gives_a_different_secret(self) -> None:
        public_key, secret_key = hybrid.kem_generate()
        ciphertext, sender_secret = hybrid.kem_encapsulate(public_key)
        tampered = hybrid.KemCiphertext(
            classical=bytes([ciphertext.classical[0] ^ 1]) + ciphertext.classical[1:],
            post_quantum=ciphertext.post_quantum,
        )
        self.assertNotEqual(hybrid.kem_decapsulate(secret_key, tampered), sender_secret)

    def test_a_tampered_post_quantum_ciphertext_does_not_yield_the_secret(self) -> None:
        public_key, secret_key = hybrid.kem_generate()
        ciphertext, sender_secret = hybrid.kem_encapsulate(public_key)
        tampered = hybrid.KemCiphertext(
            classical=ciphertext.classical,
            post_quantum=bytes([ciphertext.post_quantum[0] ^ 1]) + ciphertext.post_quantum[1:],
        )
        try:
            recovered = hybrid.kem_decapsulate(secret_key, tampered)
        except ValueError:
            # A refusal is fine, but it has to be this refusal: a wrong
            # exception type fails the test instead of passing it.
            return
        self.assertNotEqual(recovered, sender_secret)

    def test_the_wrong_secret_key_does_not_recover_the_secret(self) -> None:
        public_key, _secret_key = hybrid.kem_generate()
        _other_public, other_secret = hybrid.kem_generate()
        ciphertext, sender_secret = hybrid.kem_encapsulate(public_key)
        try:
            recovered = hybrid.kem_decapsulate(other_secret, ciphertext)
        except ValueError:
            return
        self.assertNotEqual(recovered, sender_secret)

    def test_the_combined_secret_binds_the_post_quantum_public_key(self) -> None:
        # If the public keys were dropped from the transcript, this test is the
        # only one that would notice.
        public_key, secret_key = hybrid.kem_generate()
        _other_public, other_secret = hybrid.kem_generate()
        ciphertext, sender_secret = hybrid.kem_encapsulate(public_key)
        swapped = hybrid.KemSecretKey(
            classical=secret_key.classical,
            post_quantum=secret_key.post_quantum,
            post_quantum_public=other_secret.post_quantum_public,
        )
        self.assertNotEqual(hybrid.kem_decapsulate(swapped, ciphertext), sender_secret)

    def test_the_combined_secret_binds_the_classical_public_key(self) -> None:
        public_key, secret_key = hybrid.kem_generate()
        _other_public, other_secret = hybrid.kem_generate()
        ciphertext, sender_secret = hybrid.kem_encapsulate(public_key)
        # Same post-quantum half, different classical half: if the classical
        # public key were not in the transcript, this would return the secret.
        swapped = hybrid.KemSecretKey(
            classical=other_secret.classical,
            post_quantum=secret_key.post_quantum,
            post_quantum_public=secret_key.post_quantum_public,
        )
        self.assertNotEqual(hybrid.kem_decapsulate(swapped, ciphertext), sender_secret)

    def test_the_longest_accepted_context_is_253_bytes(self) -> None:
        public_key, secret_key = hybrid.sign_generate()
        signature = hybrid.sign(b"payload", secret_key, b"x" * 253)
        self.assertTrue(hybrid.verify(public_key, b"payload", signature, b"x" * 253))

    def test_a_254_byte_context_is_refused_clearly(self) -> None:
        _public_key, secret_key = hybrid.sign_generate()
        with self.assertRaises(ValueError) as caught:
            hybrid.sign(b"payload", secret_key, b"x" * 254)
        self.assertIn("253", str(caught.exception))

    def test_a_stored_classical_public_key_that_does_not_match_is_refused(self) -> None:
        _public_key, secret_key = hybrid.sign_generate()
        _other_public, other_secret = hybrid.sign_generate()
        broken = hybrid.SigningSecretKey(
            classical=secret_key.classical,
            post_quantum=secret_key.post_quantum,
            classical_public=other_secret.classical_public,
            post_quantum_public=secret_key.post_quantum_public,
        )
        with self.assertRaises(ValueError):
            hybrid.sign(b"payload", broken)


class HybridSignatureTests(unittest.TestCase):
    def test_round_trip_verifies(self) -> None:
        public_key, secret_key = hybrid.sign_generate()
        signature = hybrid.sign(b"payload", secret_key)
        self.assertTrue(hybrid.verify(public_key, b"payload", signature))

    def test_a_different_message_fails(self) -> None:
        public_key, secret_key = hybrid.sign_generate()
        signature = hybrid.sign(b"payload", secret_key)
        self.assertFalse(hybrid.verify(public_key, b"payload!", signature))

    def test_a_tampered_classical_signature_fails(self) -> None:
        public_key, secret_key = hybrid.sign_generate()
        signature = hybrid.sign(b"payload", secret_key)
        tampered = hybrid.Signature(
            classical=bytes([signature.classical[0] ^ 1]) + signature.classical[1:],
            post_quantum=signature.post_quantum,
        )
        self.assertFalse(hybrid.verify(public_key, b"payload", tampered))

    def test_a_tampered_post_quantum_signature_fails(self) -> None:
        public_key, secret_key = hybrid.sign_generate()
        signature = hybrid.sign(b"payload", secret_key)
        tampered = hybrid.Signature(
            classical=signature.classical,
            post_quantum=bytes([signature.post_quantum[0] ^ 1]) + signature.post_quantum[1:],
        )
        self.assertFalse(hybrid.verify(public_key, b"payload", tampered))

    def test_another_key_does_not_verify(self) -> None:
        _public_key, secret_key = hybrid.sign_generate()
        other_public, _other_secret = hybrid.sign_generate()
        signature = hybrid.sign(b"payload", secret_key)
        self.assertFalse(hybrid.verify(other_public, b"payload", signature))


    def test_a_spliced_composite_key_does_not_verify(self) -> None:
        # The key-splice attack: Mallory's Ed25519 half with Alice's ML-DSA half,
        # presented as one identity, with each half's signature over the same
        # message. Binding both public keys into the signed digest is what stops
        # it; without that, this signature verifies.
        _alice_public, alice_secret = hybrid.sign_generate()
        mallory_public, mallory_secret = hybrid.sign_generate()
        alice_signature = hybrid.sign(b"payload", alice_secret)
        mallory_signature = hybrid.sign(b"payload", mallory_secret)
        spliced_key = hybrid.SigningPublicKey(
            classical=mallory_public.classical,
            post_quantum=alice_public_key_bytes(alice_secret),
        )
        spliced_signature = hybrid.Signature(
            classical=mallory_signature.classical,
            post_quantum=alice_signature.post_quantum,
        )
        self.assertFalse(hybrid.verify(spliced_key, b"payload", spliced_signature))

    def test_a_verifier_that_returns_false_is_honoured(self) -> None:
        public_key, secret_key = hybrid.sign_generate()
        signature = hybrid.sign(b"payload", secret_key)
        with mock.patch.object(hybrid.ml_dsa_65, "verify", return_value=False):
            self.assertFalse(hybrid.verify(public_key, b"payload", signature))

    def test_a_verifier_that_raises_is_honoured(self) -> None:
        public_key, secret_key = hybrid.sign_generate()
        signature = hybrid.sign(b"payload", secret_key)

        def explode(*_args, **_kwargs):
            raise hybrid.InvalidSignatureError("no")

        with mock.patch.object(hybrid.ml_dsa_65, "verify", side_effect=explode):
            self.assertFalse(hybrid.verify(public_key, b"payload", signature))

    def test_the_other_half_alone_is_not_enough(self) -> None:
        # The mirror of the test below: the ML-DSA half is valid for the message
        # and the Ed25519 half is the signature of a different message.
        public_key, secret_key = hybrid.sign_generate()
        good = hybrid.sign(b"payload", secret_key)
        other = hybrid.sign(b"other", secret_key)
        forged = hybrid.Signature(classical=other.classical, post_quantum=good.post_quantum)
        self.assertFalse(hybrid.verify(public_key, b"payload", forged))

    def test_a_malformed_signature_is_refused_not_crashed(self) -> None:
        public_key, _secret_key = hybrid.sign_generate()
        short = hybrid.Signature(classical=b"\x00" * 63, post_quantum=b"\x00" * 16)
        self.assertFalse(hybrid.verify(public_key, b"payload", short))

    def test_one_good_half_is_not_enough(self) -> None:
        # A classical-only forgery: the Ed25519 half is valid, the ML-DSA half is
        # the signature of a different message. The hybrid must refuse it.
        public_key, secret_key = hybrid.sign_generate()
        good = hybrid.sign(b"payload", secret_key)
        other = hybrid.sign(b"other", secret_key)
        forged = hybrid.Signature(classical=good.classical, post_quantum=other.post_quantum)
        self.assertFalse(hybrid.verify(public_key, b"payload", forged))


class CombinerConstructionTests(unittest.TestCase):
    """The combiner's own construction, pinned so a mutation cannot hide."""

    def test_the_combiner_uses_the_kem_label_and_length_prefixes(self) -> None:
        import hashlib

        parts = (b"first", b"second")
        expected = hashlib.sha256()
        expected.update(hybrid.KEM_LABEL)
        for part in parts:
            expected.update(len(part).to_bytes(4, "big"))
            expected.update(part)
        self.assertEqual(hybrid._combine(*parts), expected.digest())

    def test_the_two_labels_are_different(self) -> None:
        self.assertNotEqual(hybrid.KEM_LABEL, hybrid.SIGN_LABEL)

    def test_the_signed_digest_binds_the_keys_and_the_message(self) -> None:
        import hashlib

        key = hybrid.SigningPublicKey(classical=b"c" * 32, post_quantum=b"p" * 16)
        expected = hashlib.sha256()
        expected.update(hybrid.SIGN_LABEL)
        for part in (hybrid.DEFAULT_CONTEXT, key.classical, key.post_quantum, b"message"):
            expected.update(len(part).to_bytes(4, "big"))
            expected.update(part)
        self.assertEqual(
            hybrid._bound_message(key, b"message", hybrid.DEFAULT_CONTEXT), expected.digest()
        )

    def test_a_signature_under_one_context_does_not_verify_under_another(self) -> None:
        public_key, secret_key = hybrid.sign_generate()
        signature = hybrid.sign(b"payload", secret_key, b"context-one")
        self.assertTrue(hybrid.verify(public_key, b"payload", signature, b"context-one"))
        self.assertFalse(hybrid.verify(public_key, b"payload", signature, b"context-two"))

    def test_the_default_context_is_the_specified_one(self) -> None:
        self.assertEqual(hybrid.DEFAULT_CONTEXT, b"xzprv-pq-v1")


if __name__ == "__main__":
    unittest.main()
