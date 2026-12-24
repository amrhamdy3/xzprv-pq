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
        # Bytes 2 and 3 are the algorithm identifier of the first component. A
        # value that calls itself Ed25519 must not be parsed as X25519.
        broken = bytearray(self.encoded)
        broken[2:4] = encoding.ALG_X25519.to_bytes(2, "big")
        with self.assertRaises(ValueError) as caught:
            encoding.decode_signing_public(bytes(broken))
        self.assertIn("algorithm", str(caught.exception))

    def test_a_blob_with_the_wrong_type_byte_is_refused_even_when_its_lengths_fit(self) -> None:
        # A ciphertext relabelled as a public key. The lengths in this blob match
        # the KEM public key table, so the type byte is the only thing that can
        # refuse it; the post-quantum half is canonical, so nothing else fires.
        blob = (
            bytes([encoding.VERSION, encoding.TYPE_KEM_CIPHERTEXT])
            + encoding.ALG_X25519.to_bytes(2, "big")
            + (32).to_bytes(4, "big")
            + b"\x11" * 32
            + encoding.ALG_ML_KEM_768.to_bytes(2, "big")
            + (1184).to_bytes(4, "big")
            + b"\x22" * 1184
        )
        with self.assertRaises(ValueError) as caught:
            encoding.decode_kem_public(blob)
        self.assertIn("type", str(caught.exception))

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
        # Version and type are right, so this is refused by the component header
        # check rather than by either of them.
        with self.assertRaises(ValueError) as caught:
            encoding.decode_signature(b"\x01\x04")
        self.assertIn("header", str(caught.exception))


class PackArgumentTests(unittest.TestCase):
    """A pair this specification does not name is a ValueError, not a KeyError."""

    def test_an_unknown_algorithm_identifier_is_a_value_error(self) -> None:
        with self.assertRaises(ValueError) as caught:
            encoding._pack(
                encoding.TYPE_KEM_PUBLIC,
                (0x7777, encoding.ALG_ML_KEM_768),
                (b"a" * 32, b"b" * 1184),
            )
        self.assertIn("0x7777", str(caught.exception))

    def test_an_unknown_type_is_a_value_error(self) -> None:
        with self.assertRaises(ValueError):
            encoding._pack(0x77, encoding.KEM_PUBLIC_ALGORITHMS, (b"a" * 32, b"b" * 1184))


class PostQuantumCanonicalTests(unittest.TestCase):
    """A KEM public key that key generation could not have produced is a parse error."""

    def test_a_real_key_still_round_trips(self) -> None:
        key, _secret = hybrid.kem_generate()
        self.assertEqual(encoding.decode_kem_public(encoding.encode_kem_public(key)), key)

    def test_a_coefficient_at_the_modulus_is_refused(self) -> None:
        # 3329 = 0xd01 is the first value a canonical encoding cannot hold.
        body = b"\x01\x0d\x00" + b"\x22" * (1184 - 3)
        blob = encoding._pack(
            encoding.TYPE_KEM_PUBLIC, encoding.KEM_PUBLIC_ALGORITHMS, (b"\x11" * 32, body)
        )
        with self.assertRaises(ValueError) as caught:
            encoding.decode_kem_public(blob)
        self.assertIn("3329", str(caught.exception))
        with self.assertRaises(ValueError):
            encoding.encode_kem_public(
                hybrid.KemPublicKey(classical=b"\x11" * 32, post_quantum=body)
            )

    def test_an_all_zero_key_is_refused(self) -> None:
        with self.assertRaises(ValueError) as caught:
            encoding.encode_kem_public(
                hybrid.KemPublicKey(classical=b"\x11" * 32, post_quantum=b"\x00" * 1184)
            )
        # This blob also has an all-zero seed, so the message has to name the
        # vector for the test to mean what its name says.
        self.assertIn("all-zero vector", str(caught.exception))

    def test_an_all_zero_seed_is_refused(self) -> None:
        body = b"\x22" * 1152 + b"\x00" * 32
        with self.assertRaises(ValueError) as caught:
            encoding.encode_kem_public(
                hybrid.KemPublicKey(classical=b"\x11" * 32, post_quantum=body)
            )
        self.assertIn("all-zero seed", str(caught.exception))

    def test_a_truncated_key_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            encoding.encode_kem_public(
                hybrid.KemPublicKey(classical=b"\x11" * 32, post_quantum=b"\x22" * 1183)
            )


if __name__ == "__main__":
    unittest.main()
