# Copyright (c) 2026 Amr Hamdy
# SPDX-License-Identifier: MIT

"""Round trip, tamper rejection and negative controls for the hybrid prototype."""

import unittest

from xzprv_pq import hybrid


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
        except Exception:
            return
        self.assertNotEqual(recovered, sender_secret)

    def test_the_wrong_secret_key_does_not_recover_the_secret(self) -> None:
        public_key, _secret_key = hybrid.kem_generate()
        _other_public, other_secret = hybrid.kem_generate()
        ciphertext, sender_secret = hybrid.kem_encapsulate(public_key)
        try:
            recovered = hybrid.kem_decapsulate(other_secret, ciphertext)
        except Exception:
            return
        self.assertNotEqual(recovered, sender_secret)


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

    def test_one_good_half_is_not_enough(self) -> None:
        # A classical-only forgery: the Ed25519 half is valid, the ML-DSA half is
        # the signature of a different message. The hybrid must refuse it.
        public_key, secret_key = hybrid.sign_generate()
        good = hybrid.sign(b"payload", secret_key)
        other = hybrid.sign(b"other", secret_key)
        forged = hybrid.Signature(classical=good.classical, post_quantum=other.post_quantum)
        self.assertFalse(hybrid.verify(public_key, b"payload", forged))


if __name__ == "__main__":
    unittest.main()
