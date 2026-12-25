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

The type byte pins what a value claims to be. A signature and a signing public
key use the same two algorithm identifiers, so a blob relabelled from one to the
other must not become eligible for the wrong parser. For values that were
encoded honestly the component-length table below already separates the four
types, so the type byte is the second line of defence rather than the only one;
it is checked anyway, because a value that says it is a ciphertext must not be
read as a public key even when its lengths happen to fit.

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

# ML-KEM-768 parameters, needed to tell a canonical public key from a byte string
# that merely has the right length. The encoded vector is three polynomials of
# 256 coefficients, packed two coefficients into every three bytes, so it is 1152
# bytes and the 32-byte seed follows it.
ML_KEM_MODULUS = 3329
ML_KEM_COEFFICIENTS = 768
ML_KEM_COEFFICIENT_BYTES = 1152


def _check_ml_kem_public(public: bytes) -> None:
    """Refuse an ML-KEM public key that key generation could not have produced.

    Two checks, both about canonical form:

    - every 12-bit coefficient must be below q. This is the modulus check FIPS
      203 describes. Without it two different byte strings decode to the same
      polynomial vector, and the one-valid-encoding promise in this module's
      docstring would be false for the post-quantum half.
    - neither the encoded vector nor the 32-byte seed may be all zeros. No seed
      produces either, so both are a parse error rather than a key: an all-zero
      half is what a zeroed buffer, a truncated field or a hand-rolled test key
      looks like, and accepting one means the failure surfaces later, either as
      a library exception at encapsulation or as a secret that never matches.

    What this does not do is prove the key belongs to anyone. That is the
    certification problem docs/spec.md section 6 states and does not solve.
    """

    expected = COMPONENT_LENGTHS[(TYPE_KEM_PUBLIC, ALG_ML_KEM_768)]
    if len(public) != expected:
        raise ValueError(
            f"an ML-KEM-768 public key must be {expected} bytes, got {len(public)}"
        )
    encoded = public[:ML_KEM_COEFFICIENT_BYTES]
    seed = public[ML_KEM_COEFFICIENT_BYTES:]
    if not any(encoded):
        raise ValueError("an ML-KEM public key may not encode an all-zero vector")
    if not any(seed):
        raise ValueError("an ML-KEM public key may not have an all-zero seed")
    for offset in range(0, ML_KEM_COEFFICIENT_BYTES, 3):
        low, middle, high = encoded[offset : offset + 3]
        first = low | ((middle & 0x0F) << 8)
        second = (middle >> 4) | (high << 4)
        if first >= ML_KEM_MODULUS or second >= ML_KEM_MODULUS:
            raise ValueError(
                "an ML-KEM public key coefficient must be below "
                f"{ML_KEM_MODULUS}, found {max(first, second)}"
            )


def _type_name(value_type: int) -> str:
    return TYPE_NAMES.get(value_type, f"type 0x{value_type:02x}")


def _component_length(value_type: int, algorithm: int) -> int:
    """The length this specification requires, or ValueError for a pair it does not name.

    The four public encoders only ever pass the pairs in COMPONENT_LENGTHS, so an
    unknown pair is a caller's mistake rather than a parsing outcome. It is still
    a ValueError, because that is the error this module documents for anything
    non-canonical, and a KeyError would say "bug" to whoever meets it next.
    """

    expected = COMPONENT_LENGTHS.get((value_type, algorithm))
    if expected is None:
        raise ValueError(
            f"a {_type_name(value_type)} has no component 0x{algorithm:04x}: "
            "that pair is not part of this specification"
        )
    return expected


def _pack(
    value_type: int, algorithms: tuple[int, ...], parts: tuple[bytes, ...]
) -> bytes:
    if len(algorithms) != len(parts):
        raise ValueError("every component needs an algorithm identifier")
    out = bytearray()
    out.append(VERSION)
    out.append(value_type)
    for algorithm, part in zip(algorithms, parts):
        expected = _component_length(value_type, algorithm)
        if len(part) != expected:
            raise ValueError(
                f"{_type_name(value_type)} component 0x{algorithm:04x} must be "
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
            f"expected a {_type_name(value_type)} (type 0x{value_type:02x}), "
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
        expected = _component_length(value_type, algorithm)
        if length != expected:
            raise ValueError(
                f"{_type_name(value_type)} component 0x{algorithm:04x} must be "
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
    _check_ml_kem_public(key.post_quantum)
    return _pack(TYPE_KEM_PUBLIC, KEM_PUBLIC_ALGORITHMS, (key.classical, key.post_quantum))


def decode_kem_public(data: bytes) -> hybrid.KemPublicKey:
    classical, post_quantum = _unpack(data, TYPE_KEM_PUBLIC, KEM_PUBLIC_ALGORITHMS)
    _check_ml_kem_public(post_quantum)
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
