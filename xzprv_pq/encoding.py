# Copyright (c) 2026 Amr Hamdy
# SPDX-License-Identifier: MIT

"""Canonical encodings for the composite keys, ciphertexts and signatures.

A composite value has to commit to what it is: which version, which algorithms,
which components, in which order. Otherwise the bytes are ambiguous and two
implementations can disagree while both "work". Every encoding here is

    version(1) | algorithm id(2) per component | component length(4) + component

with the length in big-endian bytes, and the parser rejects anything that does
not match exactly: unknown version, unknown algorithm, wrong component count,
truncated component, or trailing bytes.

Algorithm identifiers are fixed by this specification. They are not negotiable
at parse time: a parser that accepted any pair would let an attacker relabel a
weak half as a strong one.
"""

from __future__ import annotations

from . import hybrid

VERSION = 1

ALG_X25519 = 0x0001
ALG_ML_KEM_768 = 0x0002
ALG_ED25519 = 0x0010
ALG_ML_DSA_65 = 0x0011

KEM_PUBLIC_ALGORITHMS = (ALG_X25519, ALG_ML_KEM_768)
SIGNING_PUBLIC_ALGORITHMS = (ALG_ED25519, ALG_ML_DSA_65)


def _pack(version: int, algorithms: tuple[int, ...], parts: tuple[bytes, ...]) -> bytes:
    if len(algorithms) != len(parts):
        raise ValueError("every component needs an algorithm identifier")
    out = bytearray()
    out.append(version)
    for algorithm in algorithms:
        out += algorithm.to_bytes(2, "big")
    for part in parts:
        if not part:
            raise ValueError("a component may not be empty")
        out += len(part).to_bytes(4, "big")
        out += part
    return bytes(out)


def _unpack(data: bytes, algorithms: tuple[int, ...]) -> tuple[bytes, ...]:
    expected_length = 1 + 2 * len(algorithms)
    if len(data) < expected_length:
        raise ValueError("too short to be a composite encoding")
    if data[0] != VERSION:
        raise ValueError(f"unknown encoding version {data[0]}")
    offset = 1
    for algorithm in algorithms:
        found = int.from_bytes(data[offset : offset + 2], "big")
        if found != algorithm:
            raise ValueError(
                f"component expects algorithm 0x{algorithm:04x}, found 0x{found:04x}"
            )
        offset += 2
    parts: list[bytes] = []
    for _ in algorithms:
        if offset + 4 > len(data):
            raise ValueError("truncated length prefix")
        length = int.from_bytes(data[offset : offset + 4], "big")
        offset += 4
        if length == 0:
            raise ValueError("a component may not be empty")
        if offset + length > len(data):
            raise ValueError("truncated component")
        parts.append(data[offset : offset + length])
        offset += length
    if offset != len(data):
        raise ValueError("trailing bytes after the last component")
    return tuple(parts)


def encode_kem_public(key: hybrid.KemPublicKey) -> bytes:
    return _pack(VERSION, KEM_PUBLIC_ALGORITHMS, (key.classical, key.post_quantum))


def decode_kem_public(data: bytes) -> hybrid.KemPublicKey:
    classical, post_quantum = _unpack(data, KEM_PUBLIC_ALGORITHMS)
    return hybrid.KemPublicKey(classical=classical, post_quantum=post_quantum)


def encode_kem_ciphertext(value: hybrid.KemCiphertext) -> bytes:
    return _pack(VERSION, KEM_PUBLIC_ALGORITHMS, (value.classical, value.post_quantum))


def decode_kem_ciphertext(data: bytes) -> hybrid.KemCiphertext:
    classical, post_quantum = _unpack(data, KEM_PUBLIC_ALGORITHMS)
    return hybrid.KemCiphertext(classical=classical, post_quantum=post_quantum)


def encode_signing_public(key: hybrid.SigningPublicKey) -> bytes:
    return _pack(VERSION, SIGNING_PUBLIC_ALGORITHMS, (key.classical, key.post_quantum))


def decode_signing_public(data: bytes) -> hybrid.SigningPublicKey:
    classical, post_quantum = _unpack(data, SIGNING_PUBLIC_ALGORITHMS)
    return hybrid.SigningPublicKey(classical=classical, post_quantum=post_quantum)


def encode_signature(value: hybrid.Signature) -> bytes:
    return _pack(VERSION, SIGNING_PUBLIC_ALGORITHMS, (value.classical, value.post_quantum))


def decode_signature(data: bytes) -> hybrid.Signature:
    classical, post_quantum = _unpack(data, SIGNING_PUBLIC_ALGORITHMS)
    return hybrid.Signature(classical=classical, post_quantum=post_quantum)
