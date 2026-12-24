# Copyright (c) 2026 Amr Hamdy
# SPDX-License-Identifier: MIT

"""Hybrid post-quantum primitives: classical plus ML-KEM and ML-DSA.

EXPERIMENTAL. This module is a prototype of the shape a post-quantum wallet
would need, not a security claim about any wallet. It never touches wallet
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

# Component sizes fixed by FIPS 203 (ML-KEM-768) and FIPS 204 (ML-DSA-65). The
# encoding module pins the public ones; these are here because the checks below
# read a public key out of the middle of a secret key, which only works at these
# sizes. A different parameter set needs its own numbers, not these.
ML_KEM_768_PUBLIC = 1184
ML_KEM_768_SECRET = 2400
ML_KEM_768_CIPHERTEXT = 1088
ML_DSA_65_PUBLIC = 1952
ML_DSA_65_SECRET = 4032
ML_DSA_65_SIGNATURE = 3309
X25519_PUBLIC = 32
ED25519_PUBLIC = 32
ED25519_SIGNATURE = 64
# FIPS 204 puts tr = H(pk, 64) at this offset of the signing secret key.
ML_DSA_65_TR_OFFSET = 64


def _check_context(context: bytes) -> bytes:
    """Refuse a context this implementation cannot use, and return it as bytes.

    pqcrypto refuses a bytearray with a TypeError of its own, so a caller who
    followed the type check here would meet a library error that reads like a
    bad signature. Normalising once, here, keeps the two sides agreeing.
    """

    if not isinstance(context, (bytes, bytearray)):
        raise TypeError("the context must be bytes")
    if len(context) > MAX_CONTEXT:
        raise ValueError(f"a context string may be at most {MAX_CONTEXT} bytes")
    return bytes(context)


def _ml_kem_public_inside(secret: bytes) -> bytes:
    """The ML-KEM public key stored inside a FIPS 203 decapsulation key.

    The layout is dkPKE || ek || H(ek) || z, so the public key sits at a fixed
    offset from the end: 32 bytes of H(ek) and 32 bytes of z follow it. That is
    what makes the stored copy checkable instead of trusted.
    """

    if len(secret) != ML_KEM_768_SECRET:
        raise ValueError(
            f"an ML-KEM-768 secret key must be {ML_KEM_768_SECRET} bytes, "
            f"got {len(secret)}"
        )
    offset = ML_KEM_768_SECRET - ML_KEM_768_PUBLIC - 64
    return secret[offset : offset + ML_KEM_768_PUBLIC]


def _ml_dsa_public_digest(public: bytes) -> bytes:
    """The 64-byte digest of the public key that FIPS 204 stores in its secret key."""

    return hashlib.shake_256(public).digest(ML_DSA_65_TR_OFFSET)


def _check_signing_public_matches(secret_key: SigningSecretKey) -> None:
    """Refuse a signing secret key whose stored post-quantum public half is not its own.

    The classical half is checked the same way in `sign`, by deriving it from the
    classical secret. Without this the mismatch fails silently: the signature is
    made over a public key that is not the signer's, so it never verifies, and
    nothing raises to say why.
    """

    if len(secret_key.post_quantum) != ML_DSA_65_SECRET:
        raise ValueError(
            f"an ML-DSA-65 secret key must be {ML_DSA_65_SECRET} bytes, "
            f"got {len(secret_key.post_quantum)}"
        )
    if len(secret_key.post_quantum_public) != ML_DSA_65_PUBLIC:
        raise ValueError(
            f"an ML-DSA-65 public key must be {ML_DSA_65_PUBLIC} bytes, "
            f"got {len(secret_key.post_quantum_public)}"
        )
    stored = secret_key.post_quantum[
        ML_DSA_65_TR_OFFSET : ML_DSA_65_TR_OFFSET + 64
    ]
    if stored != _ml_dsa_public_digest(secret_key.post_quantum_public):
        raise ValueError(
            "the stored post-quantum public key does not belong to this signing secret key"
        )


def _combine(*parts: bytes) -> bytes:
    digest = hashlib.sha256()
    digest.update(KEM_LABEL)
    for part in parts:
        digest.update(len(part).to_bytes(4, "big"))
        digest.update(part)
    return digest.digest()


def _concat(value: str, *parts: tuple[str, bytes, int]) -> bytes:
    """Join a composite value's halves, refusing a half of the wrong length.

    This concatenation is not a wire format: `encoding` is, and it frames every
    component with its algorithm identifier and its length. This is the form the
    sizes and the test vectors are written in, and it must not be produced from a
    half of the wrong length, because the result would be a prefix of a valid
    value that a reader splitting at fixed offsets could take for one.
    """

    for label, part, expected in parts:
        if len(part) != expected:
            raise ValueError(
                f"a {value} needs a {label} half of {expected} bytes, got {len(part)}"
            )
    return b"".join(part for _label, part, _expected in parts)


@dataclass(frozen=True)
class KemPublicKey:
    classical: bytes
    post_quantum: bytes

    def to_bytes(self) -> bytes:
        return _concat(
            "KEM public key",
            ("classical", self.classical, X25519_PUBLIC),
            ("post-quantum", self.post_quantum, ML_KEM_768_PUBLIC),
        )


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
        return _concat(
            "KEM ciphertext",
            ("classical", self.classical, X25519_PUBLIC),
            ("post-quantum", self.post_quantum, ML_KEM_768_CIPHERTEXT),
        )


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
    """Encapsulate to both halves and combine them into one 32-byte secret.

    The classical half fails closed on a hostile public key: cryptography refuses
    a low-order point. ML-KEM accepts any 1184 bytes, so the degenerate all-zero
    half is refused here instead. The full canonicality check - every coefficient
    below q - lives in the parser, `encoding.decode_kem_public`, because it costs
    more than the encapsulation itself and belongs where bytes from elsewhere
    enter.
    """

    if not any(public_key.post_quantum):
        raise ValueError("an ML-KEM public key may not be all zeros")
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
    """Recover the combined secret the sender derived, or a different one.

    A tampered ciphertext does not raise. ML-KEM refuses an invalid ciphertext
    implicitly, by returning a pseudorandom secret instead of an error, so a
    modified ciphertext yields a different combined secret and this function has
    no way to tell the two apart. Nothing in the return value says whether the
    ciphertext was the sender's: a protocol built on this must confirm the
    secret out of band, with a key confirmation message or a check value in the
    first authenticated message, before it treats a handshake as complete. See
    the failure behaviour in docs/spec.md section 5.

    A secret key whose stored post-quantum public half is not the one inside its
    ML-KEM secret key does raise ValueError. That is a broken key, not a
    tampered ciphertext, and there is nothing to be gained by deriving a secret
    that can never match the sender's.
    """

    if _ml_kem_public_inside(secret_key.post_quantum) != secret_key.post_quantum_public:
        raise ValueError(
            "the stored post-quantum public key does not belong to this KEM secret key"
        )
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
        return _concat(
            "signing public key",
            ("classical", self.classical, ED25519_PUBLIC),
            ("post-quantum", self.post_quantum, ML_DSA_65_PUBLIC),
        )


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
        return _concat(
            "signature",
            ("classical", self.classical, ED25519_SIGNATURE),
            ("post-quantum", self.post_quantum, ML_DSA_65_SIGNATURE),
        )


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

    context = _check_context(context)
    _check_signing_public_matches(secret_key)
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

    context = _check_context(context)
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
