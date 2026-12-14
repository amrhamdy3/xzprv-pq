# Copyright (c) 2026 Amr Hamdy
# SPDX-License-Identifier: MIT

"""The canonical composite encodings: round trip and refusal."""

import unittest

from xzprv_pq import encoding, hybrid


def kem_public() -> hybrid.KemPublicKey:
    return hybrid.KemPublicKey(classical=b"c" * 32, post_quantum=b"p" * 1184)


def signing_public() -> hybrid.SigningPublicKey:
    return hybrid.SigningPublicKey(classical=b"e" * 32, post_quantum=b"m" * 1952)


class RoundTripTests(unittest.TestCase):
    def test_a_kem_public_key_round_trips(self) -> None:
        key = kem_public()
        self.assertEqual(encoding.decode_kem_public(encoding.encode_kem_public(key)), key)

    def test_a_kem_ciphertext_round_trips(self) -> None:
        value = hybrid.KemCiphertext(classical=b"c" * 32, post_quantum=b"t" * 1088)
        self.assertEqual(
            encoding.decode_kem_ciphertext(encoding.encode_kem_ciphertext(value)), value
        )

    def test_a_signing_public_key_round_trips(self) -> None:
        key = signing_public()
        self.assertEqual(
            encoding.decode_signing_public(encoding.encode_signing_public(key)), key
        )

    def test_a_signature_round_trips(self) -> None:
        value = hybrid.Signature(classical=b"s" * 64, post_quantum=b"q" * 3309)
        self.assertEqual(encoding.decode_signature(encoding.encode_signature(value)), value)

    def test_a_real_key_round_trips(self) -> None:
        key, _secret = hybrid.kem_generate()
        self.assertEqual(encoding.decode_kem_public(encoding.encode_kem_public(key)), key)

    def test_the_bytes_start_with_the_version_the_type_and_the_algorithms(self) -> None:
        data = encoding.encode_signing_public(signing_public())
        self.assertEqual(data[0], encoding.VERSION)
        self.assertEqual(data[1], encoding.TYPE_SIGNING_PUBLIC)
        self.assertEqual(int.from_bytes(data[2:4], "big"), encoding.ALG_ED25519)
        self.assertEqual(int.from_bytes(data[40:42], "big"), encoding.ALG_ML_DSA_65)

    def test_the_encoded_sizes_are_the_published_ones(self) -> None:
        kem = hybrid.KemPublicKey(classical=b"c" * 32, post_quantum=b"p" * 1184)
        ct = hybrid.KemCiphertext(classical=b"c" * 32, post_quantum=b"p" * 1088)
        key = signing_public()
        signature = hybrid.Signature(classical=b"s" * 64, post_quantum=b"q" * 3309)
        self.assertEqual(len(encoding.encode_kem_public(kem)), 1230)
        self.assertEqual(len(encoding.encode_kem_ciphertext(ct)), 1134)
        self.assertEqual(len(encoding.encode_signing_public(key)), 1998)
        self.assertEqual(len(encoding.encode_signature(signature)), 3387)


class RefusalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.encoded = encoding.encode_signing_public(signing_public())

    def test_an_unknown_version_is_refused(self) -> None:
        broken = bytes([encoding.VERSION + 1]) + self.encoded[1:]
        with self.assertRaises(ValueError):
            encoding.decode_signing_public(broken)

    def test_a_relabelled_component_is_refused(self) -> None:
        broken = bytearray(self.encoded)
        broken[1:3] = encoding.ALG_X25519.to_bytes(2, "big")
        with self.assertRaises(ValueError):
            encoding.decode_signing_public(bytes(broken))

    def test_a_truncated_component_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            encoding.decode_signing_public(self.encoded[:-10])

    def test_trailing_bytes_are_refused(self) -> None:
        with self.assertRaises(ValueError):
            encoding.decode_signing_public(self.encoded + b"\x00")

    def test_an_empty_component_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            encoding.encode_kem_public(hybrid.KemPublicKey(classical=b"", post_quantum=b"p"))

    def test_a_lying_length_prefix_is_refused(self) -> None:
        broken = bytearray(self.encoded)
        broken[5:9] = (10_000).to_bytes(4, "big")
        with self.assertRaises(ValueError):
            encoding.decode_signing_public(bytes(broken))

    def test_a_signature_does_not_parse_as_a_signing_public_key(self) -> None:
        signature = hybrid.Signature(classical=b"s" * 64, post_quantum=b"q" * 3309)
        with self.assertRaises(ValueError):
            encoding.decode_signing_public(encoding.encode_signature(signature))

    def test_a_signing_public_key_does_not_parse_as_a_signature(self) -> None:
        with self.assertRaises(ValueError):
            encoding.decode_signature(encoding.encode_signing_public(signing_public()))

    def test_a_component_of_the_wrong_length_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            encoding.encode_signing_public(
                hybrid.SigningPublicKey(classical=b"e" * 31, post_quantum=b"m" * 1952)
            )

    def test_too_short_a_blob_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            encoding.decode_signature(b"\x01\x00")


if __name__ == "__main__":
    unittest.main()
