# Copyright (c) 2026 Amr Hamdy
# SPDX-License-Identifier: MIT

"""The sealed container: it round trips, and every alteration is refused.

The tests that matter most here are the last three. A container that opens
after a byte of it changed is worse than no container, and a container that
opens after an attacker rewrote its classical half is exactly the
harvest-now-decrypt-later failure this format exists to prevent.
"""

import os
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519

from xzprv_pq import encoding, hybrid, vault

WALLET_BYTES = b'{"version":1,"seed":"a throwaway test seed","address":"test"}' * 64
BACKUP_BYTES = os.urandom(4096)


class SealedRoundTripTests(unittest.TestCase):
    def setUp(self) -> None:
        self.public_key, self.secret_key = hybrid.kem_generate()

    def test_a_wallet_file_round_trips_byte_for_byte(self) -> None:
        container = vault.seal(WALLET_BYTES, self.public_key, vault.KIND_WALLET)
        recovered = vault.open(container, self.secret_key, vault.KIND_WALLET)
        self.assertEqual(recovered, WALLET_BYTES)

    def test_a_backup_round_trips_byte_for_byte(self) -> None:
        container = vault.seal(BACKUP_BYTES, self.public_key, vault.KIND_BACKUP)
        recovered = vault.open(container, self.secret_key, vault.KIND_BACKUP)
        self.assertEqual(recovered, BACKUP_BYTES)

    def test_an_empty_file_round_trips(self) -> None:
        container = vault.seal(b"", self.public_key)
        self.assertEqual(vault.open(container, self.secret_key), b"")

    def test_the_container_carries_no_part_of_the_plaintext(self) -> None:
        secret_text = b"seed words that must never appear in the clear"
        container = vault.seal(secret_text, self.public_key)
        self.assertNotIn(secret_text, container)

    def test_two_seals_of_one_file_are_different_containers(self) -> None:
        first = vault.seal(BACKUP_BYTES, self.public_key)
        second = vault.seal(BACKUP_BYTES, self.public_key)
        self.assertNotEqual(first, second)
        self.assertNotEqual(first[vault.HEADER_LENGTH :], second[vault.HEADER_LENGTH :])
        self.assertEqual(vault.open(first, self.secret_key), vault.open(second, self.secret_key))

    def test_the_overhead_is_the_documented_constant(self) -> None:
        container = vault.seal(BACKUP_BYTES, self.public_key)
        self.assertEqual(len(container), len(BACKUP_BYTES) + vault.overhead_bytes())
        self.assertEqual(vault.overhead_bytes(), 2412)

    def test_the_header_lengths_match_the_composite_encoding(self) -> None:
        self.assertEqual(
            vault.KEM_PUBLIC_LENGTH, len(encoding.encode_kem_public(self.public_key))
        )
        ciphertext, _ = hybrid.kem_encapsulate(self.public_key)
        self.assertEqual(
            vault.KEM_CIPHERTEXT_LENGTH, len(encoding.encode_kem_ciphertext(ciphertext))
        )

    def test_a_sealed_file_on_disk_round_trips(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "wallet.backup.xzpq"
            written = vault.seal_file(path, BACKUP_BYTES, self.public_key, vault.KIND_BACKUP)
            self.assertEqual(written["plaintext_bytes"], len(BACKUP_BYTES))
            self.assertEqual(written["container_bytes"], path.stat().st_size)
            self.assertEqual(written["overhead_bytes"], vault.overhead_bytes())
            self.assertEqual(
                vault.open_file(path, self.secret_key, vault.KIND_BACKUP), BACKUP_BYTES
            )

    def test_describe_reads_the_header_without_a_key(self) -> None:
        container = vault.seal(BACKUP_BYTES, self.public_key, vault.KIND_BACKUP)
        described = vault.describe(container)
        self.assertEqual(described["kind"], "backup")
        self.assertEqual(described["aead"], "AES-256-GCM")
        self.assertEqual(described["kem"], "X25519 + ML-KEM-768")
        self.assertEqual(described["payload_bytes"], len(BACKUP_BYTES))


class RefusalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.public_key, self.secret_key = hybrid.kem_generate()
        self.container = vault.seal(BACKUP_BYTES, self.public_key, vault.KIND_BACKUP)

    def _flip(self, offset: int) -> bytes:
        data = bytearray(self.container)
        data[offset] ^= 0x01
        return bytes(data)

    def test_a_flipped_ciphertext_byte_is_refused(self) -> None:
        with self.assertRaises(vault.VaultError):
            vault.open(self._flip(vault.HEADER_LENGTH + 100), self.secret_key)

    def test_a_flipped_tag_byte_is_refused(self) -> None:
        with self.assertRaises(vault.VaultError):
            vault.open(self._flip(len(self.container) - 1), self.secret_key)

    def test_a_flipped_nonce_is_refused(self) -> None:
        with self.assertRaises(vault.VaultError):
            vault.open(self._flip(vault.HEADER_LENGTH - 1), self.secret_key)

    def test_a_relabelled_kind_is_refused(self) -> None:
        relabelled = bytearray(self.container)
        self.assertEqual(relabelled[9], vault.KIND_BACKUP)
        relabelled[9] = vault.KIND_WALLET
        with self.assertRaises(vault.VaultError):
            vault.open(bytes(relabelled), self.secret_key)

    def test_a_truncated_container_is_refused(self) -> None:
        for cut in (1, vault.TAG_SIZE, vault.HEADER_LENGTH, len(self.container) - 1):
            with self.assertRaises(vault.VaultError, msg=f"cut at {cut}"):
                vault.open(self.container[:cut], self.secret_key)

    def test_extra_trailing_bytes_do_not_open(self) -> None:
        with self.assertRaises(vault.VaultError):
            vault.open(self.container + b"\x00", self.secret_key)

    def test_a_wrong_magic_is_refused(self) -> None:
        with self.assertRaises(vault.VaultError):
            vault.open(self._flip(0), self.secret_key)

    def test_an_unknown_version_is_refused(self) -> None:
        data = bytearray(self.container)
        data[8] = 0x02
        with self.assertRaises(vault.VaultError):
            vault.open(bytes(data), self.secret_key)

    def test_an_unknown_aead_identifier_is_refused(self) -> None:
        data = bytearray(self.container)
        data[11] = 0x7F
        with self.assertRaises(vault.VaultError):
            vault.open(bytes(data), self.secret_key)

    def test_an_unknown_kind_is_refused(self) -> None:
        data = bytearray(self.container)
        data[9] = 0x7F
        with self.assertRaises(vault.VaultError):
            vault.open(bytes(data), self.secret_key)

    def test_a_wrong_recipient_key_is_refused_with_a_clear_reason(self) -> None:
        _, other_secret = hybrid.kem_generate()
        with self.assertRaises(vault.VaultError) as caught:
            vault.open(self.container, other_secret)
        self.assertIn("different recipient key", str(caught.exception))

    def test_a_wallet_container_is_not_opened_as_a_backup(self) -> None:
        wallet_container = vault.seal(WALLET_BYTES, self.public_key, vault.KIND_WALLET)
        with self.assertRaises(vault.VaultError) as caught:
            vault.open(wallet_container, self.secret_key, vault.KIND_BACKUP)
        self.assertIn("holds a wallet", str(caught.exception))

    def test_a_rewritten_classical_half_does_not_open(self) -> None:
        """The harvest-now-decrypt-later case, driven as an attacker would.

        An attacker with a quantum computer recovers the classical shared secret
        from any X25519 public key it likes, so it can replace the classical
        component of the ciphertext with a fresh key it holds the secret for.
        The result is still a valid encoding. It must still not open, because the
        key also needs the ML-KEM half that the attacker cannot touch.
        """

        parsed = vault.parse_header(self.container)
        attacker_key = x25519.X25519PrivateKey.generate()
        attacker_public = attacker_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        rewritten = hybrid.KemCiphertext(
            classical=attacker_public,
            post_quantum=parsed["kem_ciphertext"].post_quantum,
        )
        encoded = encoding.encode_kem_ciphertext(rewritten)
        # Same length, valid encoding, and the attacker knows this half's secret.
        rebuilt = (
            self.container[: vault.HEADER_LENGTH - vault.NONCE_SIZE - len(encoded)]
            + encoded
            + self.container[vault.HEADER_LENGTH - vault.NONCE_SIZE :]
        )
        self.assertEqual(len(rebuilt), len(self.container))
        self.assertEqual(vault.parse_header(rebuilt)["kem_ciphertext"], rewritten)
        with self.assertRaises(vault.VaultError):
            vault.open(rebuilt, self.secret_key)

    def test_the_published_composite_encoding_still_rejects_a_bad_component(self) -> None:
        data = bytearray(self.container)
        # The first algorithm identifier inside the KEM ciphertext: relabel the
        # classical half as ML-KEM, which the parser must refuse.
        offset = 16 + vault.KEM_PUBLIC_LENGTH + 4 + 2
        data[offset : offset + 2] = b"\x00\x02"
        with self.assertRaises(vault.VaultError):
            vault.open(bytes(data), self.secret_key)


class TypeTests(unittest.TestCase):
    def test_seal_requires_bytes(self) -> None:
        public_key, _ = hybrid.kem_generate()
        with self.assertRaises(TypeError):
            vault.seal("not bytes", public_key)  # type: ignore[arg-type]

    def test_seal_requires_a_hybrid_public_key(self) -> None:
        with self.assertRaises(TypeError):
            vault.seal(b"data", b"not a key")  # type: ignore[arg-type]

    def test_an_unknown_kind_cannot_be_sealed(self) -> None:
        public_key, _ = hybrid.kem_generate()
        with self.assertRaises(vault.VaultError):
            vault.seal(b"data", public_key, 0x09)


if __name__ == "__main__":
    unittest.main()
