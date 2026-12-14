# Copyright (c) 2026 Amr Hamdy
# SPDX-License-Identifier: MIT

"""Hybrid post-quantum primitives: classical plus ML-KEM and ML-DSA.

EXPERIMENTAL. This module is a prototype of the shape a post-quantum wallet
would need, not a security claim about any wallet. It never touches XMR or ZEC
keys, addresses or funds, and nothing in the public XZprv repository imports it.

The rule a hybrid scheme has to keep: the combined secret must be at least as
strong as its stronger half, and a break of either half must not hand over the
whole secret on its own. That is why both shared secrets, both ciphertexts and
both public keys go into one transcript hash instead of being concatenated and
hoped over.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from pqcrypto import InvalidSignatureError
from pqcrypto.kem import ml_kem_768
from pqcrypto.sign import ml_dsa_65

KEM_LABEL = b"xzprv-pq-hybrid-kem-v1"
SIGN_LABEL = b"xzprv-pq-hybrid-sign-v1"
# The FIPS 204 context string. It binds a signature to a purpose: a signature
# made under one context must not verify under another. This default is the one
# this specification names; a caller may pass another, and the context is also
# inside the digest both halves sign, so the Ed25519 half is bound too.
DEFAULT_CONTEXT = b"xzprv-pq-v1"
# FIPS 204 allows a context string of at most 255 bytes, but pqcrypto 1.0.0
# refuses 254 and 255 itself, so the limit this implementation can honour is 253.
# Checked on both sides, so a caller gets one clear error instead of a library
# failure that verification would report as a bad signature.
MAX_CONTEXT = 253


def _check_context(context: bytes) -> None:
    if not isinstance(context, (bytes, bytearray)):
        raise TypeError("the context must be bytes")
    if len(context) > MAX_CONTEXT:
        raise ValueError(f"a context string may be at most {MAX_CONTEXT} bytes")


def _combine(*parts: bytes) -> bytes:
    digest = hashlib.sha256()
    digest.update(KEM_LABEL)
    for part in parts:
        digest.update(len(part).to_bytes(4, "big"))
        digest.update(part)
    return digest.digest()


@dataclass(frozen=True)
class KemPublicKey:
    classical: bytes
    post_quantum: bytes

    def to_bytes(self) -> bytes:
        return self.classical + self.post_quantum


@dataclass(frozen=True)
class KemSecretKey:
    classical: bytes
    post_quantum: bytes
    post_quantum_public: bytes


@dataclass(frozen=True)
class KemCiphertext:
    classical: bytes
    post_quantum: bytes

    def to_bytes(self) -> bytes:
        return self.classical + self.post_quantum


def kem_generate() -> tuple[KemPublicKey, KemSecretKey]:
    """One classical X25519 keypair and one ML-KEM-768 keypair."""

    classical_sk = x25519.X25519PrivateKey.generate()
    classical_pk = classical_sk.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    pq_pk, pq_sk = ml_kem_768.keygen()
    return (
        KemPublicKey(classical=classical_pk, post_quantum=bytes(pq_pk)),
        KemSecretKey(
            classical=classical_sk.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            ),
            post_quantum=bytes(pq_sk),
            post_quantum_public=bytes(pq_pk),
        ),
    )


def kem_encapsulate(public_key: KemPublicKey) -> tuple[KemCiphertext, bytes]:
    """Encapsulate to both halves and combine them into one 32-byte secret."""

    ephemeral = x25519.X25519PrivateKey.generate()
    classical_ss = ephemeral.exchange(
        x25519.X25519PublicKey.from_public_bytes(public_key.classical)
    )
    classical_ct = ephemeral.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    pq_ct, pq_ss = ml_kem_768.encaps(public_key.post_quantum)
    ciphertext = KemCiphertext(classical=classical_ct, post_quantum=bytes(pq_ct))
    # The transcript carries both shared secrets, both ciphertexts and both
    # public keys, which is the CFRG hybrid-KEM / X-Wing shape: the secret is
    # bound to this encapsulation and to this pair of keys, not just to the keys.
    secret = _combine(
        classical_ss,
        bytes(pq_ss),
        ciphertext.classical,
        ciphertext.post_quantum,
        public_key.classical,
        public_key.post_quantum,
    )
    return ciphertext, secret


def kem_decapsulate(secret_key: KemSecretKey, ciphertext: KemCiphertext) -> bytes:
    """Recover the same combined secret. Any mismatch raises."""

    classical_sk = x25519.X25519PrivateKey.from_private_bytes(secret_key.classical)
    classical_ss = classical_sk.exchange(
        x25519.X25519PublicKey.from_public_bytes(ciphertext.classical)
    )
    pq_ss = ml_kem_768.decaps(secret_key.post_quantum, ciphertext.post_quantum)
    classical_pk = classical_sk.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    # Both sides bind the same six values: the two shared secrets, the two
    # ciphertexts and the two public keys. The decapsulator keeps its ML-KEM
    # public key with its secret key for exactly this reason.
    return _combine(
        classical_ss,
        bytes(pq_ss),
        ciphertext.classical,
        ciphertext.post_quantum,
        classical_pk,
        secret_key.post_quantum_public,
    )


@dataclass(frozen=True)
class SigningPublicKey:
    classical: bytes
    post_quantum: bytes

    def to_bytes(self) -> bytes:
        return self.classical + self.post_quantum


@dataclass(frozen=True)
class SigningSecretKey:
    classical: bytes
    post_quantum: bytes
    classical_public: bytes
    post_quantum_public: bytes


@dataclass(frozen=True)
class Signature:
    classical: bytes
    post_quantum: bytes

    def to_bytes(self) -> bytes:
        return self.classical + self.post_quantum


def sign_generate() -> tuple[SigningPublicKey, SigningSecretKey]:
    classical_sk = ed25519.Ed25519PrivateKey.generate()
    classical_pk = classical_sk.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    pq_pk, pq_sk = ml_dsa_65.keygen()
    return (
        SigningPublicKey(classical=classical_pk, post_quantum=bytes(pq_pk)),
        SigningSecretKey(
            classical=classical_sk.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            ),
            post_quantum=bytes(pq_sk),
            classical_public=classical_pk,
            post_quantum_public=bytes(pq_pk),
        ),
    )


def _bound_message(public_key: SigningPublicKey, message: bytes, context: bytes) -> bytes:
    """One digest over the label, both public keys and the message.

    Binding the keys is what stops a spliced composite key: without them,
    someone holding one half of Alice's key pair and the other half of Mallory's
    could present the pair as a single identity and reuse a signature from each.
    """

    digest = hashlib.sha256()
    digest.update(SIGN_LABEL)
    for part in (context, public_key.classical, public_key.post_quantum, message):
        digest.update(len(part).to_bytes(4, "big"))
        digest.update(part)
    return digest.digest()


def sign(
    message: bytes, secret_key: SigningSecretKey, context: bytes = DEFAULT_CONTEXT
) -> Signature:
    """Sign with both halves over the same bound message, under one context."""

    _check_context(context)
    # The stored classical public half is checked against the classical secret
    # rather than trusted: if they disagree, the signature would bind a key that
    # does not belong to the signer.
    derived = (
        ed25519.Ed25519PrivateKey.from_private_bytes(secret_key.classical)
        .public_key()
        .public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
    )
    if derived != secret_key.classical_public:
        raise ValueError(
            "the stored classical public key does not belong to this signing secret key"
        )
    own_key = SigningPublicKey(
        classical=derived, post_quantum=secret_key.post_quantum_public
    )
    bound = _bound_message(own_key, message, context)
    classical = ed25519.Ed25519PrivateKey.from_private_bytes(
        secret_key.classical
    ).sign(bound)
    pq = ml_dsa_65.sign(secret_key.post_quantum, bound, context)
    return Signature(classical=classical, post_quantum=bytes(pq))


def verify(
    public_key: SigningPublicKey,
    message: bytes,
    signature: Signature,
    context: bytes = DEFAULT_CONTEXT,
) -> bool:
    """Both halves must verify. One good half is not enough."""

    _check_context(context)
    bound = _bound_message(public_key, message, context)
    # The exceptions are named rather than caught broadly: a malformed key or
    # signature length is a refusal, and anything else is a bug that should not
    # be swallowed as a verification failure.
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(public_key.classical).verify(
            signature.classical, bound
        )
    except (InvalidSignature, ValueError, TypeError):
        return False
    try:
        accepted = ml_dsa_65.verify(
            public_key.post_quantum, bound, signature.post_quantum, context
        )
    except (InvalidSignature, InvalidSignatureError, ValueError, TypeError):
        return False
    # pqcrypto 1.0.0 returns None on success and raises InvalidSignatureError on
    # failure, so both contracts are honoured here. Only None or True is a
    # success: a falsy return such as 0, b"" or False is a refusal.
    return accepted is None or accepted is True


def sizes() -> dict[str, int]:
    """Raw component sums and the encoded sizes a caller actually transmits."""

    from . import encoding

    pk, sk = kem_generate()
    ct, secret = kem_encapsulate(pk)
    spk, ssk = sign_generate()
    sig = sign(b"size probe", ssk)
    return {
        "kem_public_key": len(pk.to_bytes()),
        "kem_secret_key": len(sk.classical) + len(sk.post_quantum) + len(sk.post_quantum_public),
        "kem_ciphertext": len(ct.to_bytes()),
        "kem_shared_secret": len(secret),
        "signing_public_key": len(spk.to_bytes()),
        "signing_secret_key": len(ssk.classical) + len(ssk.post_quantum)
        + len(ssk.classical_public) + len(ssk.post_quantum_public),
        "signature": len(sig.to_bytes()),
        "encoded_kem_public_key": len(encoding.encode_kem_public(pk)),
        "encoded_kem_ciphertext": len(encoding.encode_kem_ciphertext(ct)),
        "encoded_signing_public_key": len(encoding.encode_signing_public(spk)),
        "encoded_signature": len(encoding.encode_signature(sig)),
    }
