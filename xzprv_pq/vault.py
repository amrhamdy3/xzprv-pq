# Copyright (c) 2026 Amr Hamdy
# SPDX-License-Identifier: MIT

"""Sealed containers: a wallet file or a backup, encrypted to a hybrid key.

The threat this answers, stated so the claim can be checked. A backup that
leaves the machine is a ciphertext somebody else may keep. If it opens with
X25519 alone, a machine running Shor's algorithm recovers the recipient key
from the public key the container itself carries, and reads the backup years
later without the owner ever learning it happened. Sealing to X25519 *and*
ML-KEM-768 removes that: the container opens only when both halves are broken.

What this does not answer, stated because it is what people assume it says:

* it is not a post-quantum wallet. Monero mainnet accepts Ed25519 signatures
  only and rejects a post-quantum signature, so no wallet can spend with one
  today, and nothing here changes that;
* a file encrypted from a passphrase gains nothing from ML-KEM. That key is
  attacked by guessing the passphrase, and AES-256 keeps about 128 bits against
  Grover, so the post-quantum half has nothing to add on that path. The gain
  here is specific to a backup sealed to a public key and stored somewhere
  another party can copy;
* it does not hide the fact that a backup exists, its size, or when it was
  made. The container's length reveals the plaintext length to within a byte.

Layout, all integers big-endian. Everything before the ciphertext is the
header, and the header is authenticated as the AEAD's associated data, so a
relabelled or edited header cannot be opened.

    offset  field
    0       magic "XZPQVLT1"                              8 bytes
    8       version, 0x01                                 1
    9       kind: 0x01 wallet, 0x02 backup                 1
    10      key derivation: 0x01 HKDF-SHA256               1
    11      AEAD: 0x01 AES-256-GCM                         1
    12      KEM public key length, 1230                    4
    16      KEM public key, composite encoding           1230
    1246    KEM ciphertext length, 1134                    4
    1250    KEM ciphertext, composite encoding           1134
    2384    nonce, random                                 12
    2396    ciphertext, then the 16-byte GCM tag

2396 bytes of header, 16 bytes of tag, so a sealed container is 2412 bytes
larger than the file it carries. The key is HKDF-SHA256 over the hybrid shared
secret, with the version, the kind and the AEAD in the info string, so a
container relabelled from wallet to backup derives a different key as well as
failing authentication. The nonce is random and a fresh key is derived for
every seal, because every seal makes a new ephemeral key and a new ML-KEM
encapsulation, so nonce reuse under one key cannot happen.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Union

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import encoding, hybrid

MAGIC = b"XZPQVLT1"
VERSION = 1

KIND_WALLET = 0x01
KIND_BACKUP = 0x02
KINDS = {KIND_WALLET: "wallet", KIND_BACKUP: "backup"}

KDF_HKDF_SHA256 = 0x01
AEAD_AES_256_GCM = 0x01

KDF_LABEL = b"xzprv-pq-vault-v1"
NONCE_SIZE = 12
TAG_SIZE = 16
KEY_SIZE = 32

# Fixed by encoding.py: 2 + 2*(2 + 4) + 32 + 1184, and 2 + 2*(2 + 4) + 32 + 1088.
KEM_PUBLIC_LENGTH = 1230
KEM_CIPHERTEXT_LENGTH = 1134
HEADER_LENGTH = (
    len(MAGIC) + 4 + 4 + KEM_PUBLIC_LENGTH + 4 + KEM_CIPHERTEXT_LENGTH + NONCE_SIZE
)


class VaultError(Exception):
    """A container that cannot be sealed, parsed or opened.

    One type for every refusal on this path on purpose: a caller that has to
    tell "wrong key" from "altered file" by exception class will get it wrong,
    and both answers are the same answer, which is that this container does not
    open.
    """


def overhead_bytes() -> int:
    """How much larger a container is than the file it carries."""

    return HEADER_LENGTH + TAG_SIZE


def _derive_key(secret: bytes, kind: int) -> bytes:
    info = KDF_LABEL + bytes([VERSION, kind, AEAD_AES_256_GCM])
    return HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=b"",
        info=info,
    ).derive(secret)


def _build_header(
    kind: int,
    recipient: hybrid.KemPublicKey,
    ciphertext: hybrid.KemCiphertext,
    nonce: bytes,
) -> bytes:
    if kind not in KINDS:
        raise VaultError(f"unknown container kind: {kind!r}")
    encoded_public = encoding.encode_kem_public(recipient)
    encoded_ciphertext = encoding.encode_kem_ciphertext(ciphertext)
    if len(encoded_public) != KEM_PUBLIC_LENGTH or len(encoded_ciphertext) != KEM_CIPHERTEXT_LENGTH:
        raise VaultError(
            "the encoded key material is not the length this container format fixes"
        )
    if len(nonce) != NONCE_SIZE:
        raise VaultError(f"a nonce must be {NONCE_SIZE} bytes")
    return b"".join(
        (
            MAGIC,
            bytes([VERSION, kind, KDF_HKDF_SHA256, AEAD_AES_256_GCM]),
            len(encoded_public).to_bytes(4, "big"),
            encoded_public,
            len(encoded_ciphertext).to_bytes(4, "big"),
            encoded_ciphertext,
            nonce,
        )
    )


def parse_header(container: bytes) -> dict:
    """Read the header without a key. Every field is checked, not assumed."""

    if not isinstance(container, (bytes, bytearray)):
        raise VaultError("a container is bytes")
    data = bytes(container)
    if len(data) < HEADER_LENGTH + TAG_SIZE:
        raise VaultError(
            f"too short to be a container: {len(data)} bytes, at least "
            f"{HEADER_LENGTH + TAG_SIZE} needed"
        )
    if data[: len(MAGIC)] != MAGIC:
        raise VaultError("not a sealed XZprv container: the magic does not match")
    version, kind, kdf, aead = data[8], data[9], data[10], data[11]
    if version != VERSION:
        raise VaultError(f"unsupported container version: {version}")
    if kind not in KINDS:
        raise VaultError(f"unknown container kind: {kind}")
    if kdf != KDF_HKDF_SHA256:
        raise VaultError(f"unknown key derivation identifier: {kdf}")
    if aead != AEAD_AES_256_GCM:
        raise VaultError(f"unknown AEAD identifier: {aead}")

    position = 12
    public_length = int.from_bytes(data[position : position + 4], "big")
    position += 4
    if public_length != KEM_PUBLIC_LENGTH:
        raise VaultError(
            f"the KEM public key length is {public_length}, this format fixes {KEM_PUBLIC_LENGTH}"
        )
    encoded_public = data[position : position + public_length]
    position += public_length
    ciphertext_length = int.from_bytes(data[position : position + 4], "big")
    position += 4
    if ciphertext_length != KEM_CIPHERTEXT_LENGTH:
        raise VaultError(
            f"the KEM ciphertext length is {ciphertext_length}, this format fixes "
            f"{KEM_CIPHERTEXT_LENGTH}"
        )
    encoded_ciphertext = data[position : position + ciphertext_length]
    position += ciphertext_length
    nonce = data[position : position + NONCE_SIZE]
    position += NONCE_SIZE
    if position != HEADER_LENGTH:  # pragma: no cover - the arithmetic above is fixed
        raise VaultError("the header is not the length this format fixes")

    # The encodings are parsed, not merely carried: a component of the wrong
    # algorithm or length is refused here rather than at decapsulation.
    try:
        public_key = encoding.decode_kem_public(encoded_public)
        kem_ciphertext = encoding.decode_kem_ciphertext(encoded_ciphertext)
    except Exception as exc:
        raise VaultError(f"the key material is not a valid composite encoding: {exc}") from exc

    return {
        "version": version,
        "kind": kind,
        "kind_name": KINDS[kind],
        "kdf": kdf,
        "aead": aead,
        "kem_public": public_key,
        "kem_ciphertext": kem_ciphertext,
        "nonce": nonce,
        "header": data[:HEADER_LENGTH],
        "header_length": HEADER_LENGTH,
        "payload_length": len(data) - HEADER_LENGTH - TAG_SIZE,
    }


def seal(
    plaintext: bytes,
    recipient: hybrid.KemPublicKey,
    kind: int = KIND_WALLET,
) -> bytes:
    """Encrypt a wallet file or a backup to a hybrid public key."""

    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError("the plaintext is bytes")
    if not isinstance(recipient, hybrid.KemPublicKey):
        raise TypeError("the recipient is a hybrid KEM public key")
    ciphertext, secret = hybrid.kem_encapsulate(recipient)
    nonce = os.urandom(NONCE_SIZE)
    header = _build_header(kind, recipient, ciphertext, nonce)
    sealed = AESGCM(_derive_key(secret, kind)).encrypt(nonce, bytes(plaintext), header)
    return header + sealed


def open(  # noqa: A001 - the name is the operation, and this module owns it
    container: bytes,
    recipient: hybrid.KemSecretKey,
    expect_kind: int | None = None,
) -> bytes:
    """Recover the file inside a container. Any alteration is a refusal."""

    parsed = parse_header(container)
    if expect_kind is not None and parsed["kind"] != expect_kind:
        raise VaultError(
            f"this container holds a {parsed['kind_name']}, not a "
            f"{KINDS.get(expect_kind, expect_kind)}"
        )
    if parsed["kem_public"].post_quantum != recipient.post_quantum_public:
        raise VaultError("this container is sealed to a different recipient key")
    try:
        secret = hybrid.kem_decapsulate(recipient, parsed["kem_ciphertext"])
    except Exception as exc:
        # A refusal here is the point: the classical half of the ciphertext may
        # be a valid X25519 public key that an attacker with a quantum computer
        # chose, and the ML-KEM half is what stops that being enough.
        raise VaultError(f"the container's key material was refused: {exc}") from exc
    key = _derive_key(secret, parsed["kind"])
    try:
        return AESGCM(key).decrypt(
            parsed["nonce"],
            bytes(container)[HEADER_LENGTH:],
            parsed["header"],
        )
    except InvalidTag as exc:
        raise VaultError(
            "the container did not authenticate: it was altered, or it was sealed to "
            "another key"
        ) from exc


def seal_file(
    path: Union[str, Path],
    plaintext: bytes,
    recipient: hybrid.KemPublicKey,
    kind: int = KIND_WALLET,
) -> dict:
    """Write a sealed container to a path and report what was written."""

    container = seal(plaintext, recipient, kind)
    target = Path(path)
    target.write_bytes(container)
    return {
        "path": str(target),
        "kind": KINDS[kind],
        "plaintext_bytes": len(plaintext),
        "container_bytes": len(container),
        "overhead_bytes": len(container) - len(plaintext),
    }


def open_file(
    path: Union[str, Path],
    recipient: hybrid.KemSecretKey,
    expect_kind: int | None = None,
) -> bytes:
    """Read a sealed container from a path and recover the file inside."""

    return open(Path(path).read_bytes(), recipient, expect_kind)


def describe(container: bytes) -> dict:
    """What a container says about itself, without a key and without opening it."""

    parsed = parse_header(container)
    return {
        "version": parsed["version"],
        "kind": parsed["kind_name"],
        "kdf": "HKDF-SHA256",
        "aead": "AES-256-GCM",
        "kem": "X25519 + ML-KEM-768",
        "payload_bytes": parsed["payload_length"],
        "container_bytes": len(bytes(container)),
    }
