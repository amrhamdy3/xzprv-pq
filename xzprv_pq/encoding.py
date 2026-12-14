# Copyright (c) 2026 Amr Hamdy
# SPDX-License-Identifier: MIT

"""Canonical encodings for the composite keys, ciphertexts and signatures.

A composite value has to commit to what it is: which version, which algorithms,
which components, in which order. Otherwise the bytes are ambiguous and two
implementations can disagree while both "work". Every encoding here is

    version(1) | algorithm id(2) per component | component length(4) + component

with the length in big-endian bytes, and the parser rejects anything that does
not match exactly: unknown version, unknown type, unknown algorithm, wrong
component count, a component whose length is not the one its algorithm requires,
truncated component, or trailing bytes.

The type byte is what stops one kind of value being read as another: a signature
and a signing public key use the same two algorithm identifiers, so without it a
signature would parse as a key.

Algorithm identifiers are fixed by this specification. They are not negotiable
at parse time: a parser that accepted any pair would let an attacker relabel a
weak half as a strong one.
"""

from __future__ import annotations

from . import hybrid

VERSION = 1

TYPE_KEM_PUBLIC = 0x01
TYPE_KEM_CIPHERTEXT = 0x02
TYPE_SIGNING_PUBLIC = 0x03
TYPE_SIGNATURE = 0x04

ALG_X25519 = 0x0001
ALG_ML_KEM_768 = 0x0002
ALG_ED25519 = 0x0010
ALG_ML_DSA_65 = 0x0011

KEM_PUBLIC_ALGORITHMS = (ALG_X25519, ALG_ML_KEM_768)
SIGNING_PUBLIC_ALGORITHMS = (ALG_ED25519, ALG_ML_DSA_65)

# The exact component length each identifier requires, per type. A parser that
# skipped this would accept a 31-byte key as canonical.
COMPONENT_LENGTHS = {
    (TYPE_KEM_PUBLIC, ALG_X25519): 32,
    (TYPE_KEM_PUBLIC, ALG_ML_KEM_768): 1184,
    (TYPE_KEM_CIPHERTEXT, ALG_X25519): 32,
    (TYPE_KEM_CIPHERTEXT, ALG_ML_KEM_768): 1088,
    (TYPE_SIGNING_PUBLIC, ALG_ED25519): 32,
    (TYPE_SIGNING_PUBLIC, ALG_ML_DSA_65): 1952,
    (TYPE_SIGNATURE, ALG_ED25519): 64,
    (TYPE_SIGNATURE, ALG_ML_DSA_65): 3309,
}

TYPE_NAMES = {
    TYPE_KEM_PUBLIC: "KEM public key",
    TYPE_KEM_CIPHERTEXT: "KEM ciphertext",
    TYPE_SIGNING_PUBLIC: "signing public key",
    TYPE_SIGNATURE: "signature",
}


def _pack(
    value_type: int, algorithms: tuple[int, ...], parts: tuple[bytes, ...]
) -> bytes:
    if len(algorithms) != len(parts):
        raise ValueError("every component needs an algorithm identifier")
    out = bytearray()
    out.append(VERSION)
    out.append(value_type)
    for algorithm, part in zip(algorithms, parts):
        if not part:
            raise ValueError("a component may not be empty")
        expected = COMPONENT_LENGTHS[(value_type, algorithm)]
        if len(part) != expected:
            raise ValueError(
                f"{TYPE_NAMES[value_type]} component 0x{algorithm:04x} must be "
                f"{expected} bytes, got {len(part)}"
            )
        out += algorithm.to_bytes(2, "big")
        out += len(part).to_bytes(4, "big")
        out += part
    return bytes(out)


def _unpack(
    data: bytes, value_type: int, algorithms: tuple[int, ...]
) -> tuple[bytes, ...]:
    if len(data) < 2:
        raise ValueError("too short to be a composite encoding")
    if data[0] != VERSION:
        raise ValueError(f"unknown encoding version {data[0]}")
    if data[1] != value_type:
        raise ValueError(
            f"expected a {TYPE_NAMES[value_type]} (type 0x{value_type:02x}), "
            f"found type 0x{data[1]:02x}"
        )
    offset = 2
    parts: list[bytes] = []
    for algorithm in algorithms:
        if offset + 6 > len(data):
            raise ValueError("truncated component header")
        found = int.from_bytes(data[offset : offset + 2], "big")
        if found != algorithm:
            raise ValueError(
                f"component expects algorithm 0x{algorithm:04x}, found 0x{found:04x}"
            )
        length = int.from_bytes(data[offset + 2 : offset + 6], "big")
        expected = COMPONENT_LENGTHS[(value_type, algorithm)]
        if length != expected:
            raise ValueError(
                f"{TYPE_NAMES[value_type]} component 0x{algorithm:04x} must be "
                f"{expected} bytes, got {length}"
            )
        offset += 6
        if offset + length > len(data):
            raise ValueError("truncated component")
        parts.append(data[offset : offset + length])
        offset += length
    if offset != len(data):
        raise ValueError("trailing bytes after the last component")
    return tuple(parts)


def encode_kem_public(key: hybrid.KemPublicKey) -> bytes:
    return _pack(TYPE_KEM_PUBLIC, KEM_PUBLIC_ALGORITHMS, (key.classical, key.post_quantum))


def decode_kem_public(data: bytes) -> hybrid.KemPublicKey:
    classical, post_quantum = _unpack(data, TYPE_KEM_PUBLIC, KEM_PUBLIC_ALGORITHMS)
    return hybrid.KemPublicKey(classical=classical, post_quantum=post_quantum)


def encode_kem_ciphertext(value: hybrid.KemCiphertext) -> bytes:
    return _pack(TYPE_KEM_CIPHERTEXT, KEM_PUBLIC_ALGORITHMS, (value.classical, value.post_quantum))


def decode_kem_ciphertext(data: bytes) -> hybrid.KemCiphertext:
    classical, post_quantum = _unpack(data, TYPE_KEM_CIPHERTEXT, KEM_PUBLIC_ALGORITHMS)
    return hybrid.KemCiphertext(classical=classical, post_quantum=post_quantum)


def encode_signing_public(key: hybrid.SigningPublicKey) -> bytes:
    return _pack(TYPE_SIGNING_PUBLIC, SIGNING_PUBLIC_ALGORITHMS, (key.classical, key.post_quantum))


def decode_signing_public(data: bytes) -> hybrid.SigningPublicKey:
    classical, post_quantum = _unpack(data, TYPE_SIGNING_PUBLIC, SIGNING_PUBLIC_ALGORITHMS)
    return hybrid.SigningPublicKey(classical=classical, post_quantum=post_quantum)


def encode_signature(value: hybrid.Signature) -> bytes:
    return _pack(TYPE_SIGNATURE, SIGNING_PUBLIC_ALGORITHMS, (value.classical, value.post_quantum))


def decode_signature(data: bytes) -> hybrid.Signature:
    classical, post_quantum = _unpack(data, TYPE_SIGNATURE, SIGNING_PUBLIC_ALGORITHMS)
    return hybrid.Signature(classical=classical, post_quantum=post_quantum)
