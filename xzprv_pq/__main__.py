# Copyright (c) 2026 Amr Hamdy
# SPDX-License-Identifier: MIT

"""One command a stranger can run: python3 -m xzprv_pq"""

from . import hybrid


def main() -> int:
    print("XZprv hybrid post-quantum prototype (experimental, not a wallet)")
    print()
    public_key, secret_key = hybrid.kem_generate()
    ciphertext, sender_secret = hybrid.kem_encapsulate(public_key)
    receiver_secret = hybrid.kem_decapsulate(secret_key, ciphertext)
    print(f"hybrid KEM   X25519 + ML-KEM-768   round trip: {sender_secret == receiver_secret}")

    tampered = hybrid.KemCiphertext(
        classical=bytes([ciphertext.classical[0] ^ 1]) + ciphertext.classical[1:],
        post_quantum=ciphertext.post_quantum,
    )
    try:
        bad = hybrid.kem_decapsulate(secret_key, tampered)
        print(f"tampered KEM ciphertext gives a different secret: {bad != sender_secret}")
    except Exception as exc:
        print(f"tampered KEM ciphertext refused: True ({type(exc).__name__})")

    signing_public, signing_secret = hybrid.sign_generate()
    signature = hybrid.sign(b"hello from XZprv", signing_secret)
    print(
        "hybrid sign  Ed25519 + ML-DSA-65   verify: "
        f"{hybrid.verify(signing_public, b'hello from XZprv', signature)}"
    )
    print(
        "tampered signature rejected: "
        f"{not hybrid.verify(signing_public, b'hello from XZprv', hybrid.Signature(classical=signature.classical, post_quantum=bytes([signature.post_quantum[0] ^ 1]) + signature.post_quantum[1:]))}"
    )
    print()
    print("sizes (bytes):")
    for name, value in hybrid.sizes().items():
        print(f"  {name:22} {value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
