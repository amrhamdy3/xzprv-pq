# Copyright (c) 2026 Amr Hamdy
# SPDX-License-Identifier: MIT

"""Trial demo: one command, one clear verdict.

This is what the prebuilt demo binaries run. It exercises the same library the
test suite does, prints PASS or FAIL for every check, and exits 0 only when all
of them passed. It touches no wallet, no key file, no network and no funds.
"""

from __future__ import annotations

import platform
import sys

from . import hybrid

BANNER = """\
==============================================================
 XZprv post-quantum prototype -- TRIAL DEMO BUILD
==============================================================
 This is a trial build of a research prototype. It is NOT a
 wallet. It holds no funds and no keys. It cannot send,
 receive or store XMR or ZEC. The keys below exist only in
 memory and are gone when this program exits.
=============================================================="""

FOOTER = """\
--------------------------------------------------------------
 What just happened: this build made a throwaway hybrid key,
 agreed a secret with itself, signed a fixed message, and
 checked that tampered inputs are refused. Nothing was saved
 and nothing touched a network.
--------------------------------------------------------------"""


class DemoFailure(Exception):
    """A check that did not hold."""


def check_kem_roundtrip() -> str:
    """X25519 + ML-KEM-768 agree on the same secret."""

    public_key, secret_key = hybrid.kem_generate()
    ciphertext, sender_secret = hybrid.kem_encapsulate(public_key)
    receiver_secret = hybrid.kem_decapsulate(secret_key, ciphertext)
    if sender_secret != receiver_secret:
        raise DemoFailure("the two sides derived different secrets")
    return f"{len(sender_secret)}-byte secret, both sides equal"


def check_kem_tamper() -> str:
    """A flipped bit in either half of the ciphertext is refused."""

    public_key, secret_key = hybrid.kem_generate()
    ciphertext, sender_secret = hybrid.kem_encapsulate(public_key)
    for half in ("classical", "post_quantum"):
        component = getattr(ciphertext, half)
        flipped = bytes([component[0] ^ 1]) + component[1:]
        tampered = hybrid.KemCiphertext(
            classical=flipped if half == "classical" else ciphertext.classical,
            post_quantum=flipped if half == "post_quantum" else ciphertext.post_quantum,
        )
        try:
            bad = hybrid.kem_decapsulate(secret_key, tampered)
        except Exception:
            continue
        if bad == sender_secret:
            raise DemoFailure(f"a tampered {half} ciphertext still gave the real secret")
    return "both halves rejected"


def check_sign_verify() -> str:
    """Ed25519 + ML-DSA-65 verify a signature they both produced."""

    public_key, secret_key = hybrid.sign_generate()
    message = b"hello from the XZprv post-quantum prototype"
    signature = hybrid.sign(message, secret_key)
    if not hybrid.verify(public_key, message, signature):
        raise DemoFailure("a valid signature did not verify")
    if hybrid.verify(public_key, message + b"!", signature):
        raise DemoFailure("a signature verified against a different message")
    return f"{len(signature.to_bytes())}-byte signature, verifies and stays bound to its message"


def check_sign_tamper() -> str:
    """A flipped bit in either half of the signature is refused."""

    public_key, secret_key = hybrid.sign_generate()
    message = b"hello from the XZprv post-quantum prototype"
    signature = hybrid.sign(message, secret_key)
    for half in ("classical", "post_quantum"):
        component = getattr(signature, half)
        flipped = bytes([component[0] ^ 1]) + component[1:]
        tampered = hybrid.Signature(
            classical=flipped if half == "classical" else signature.classical,
            post_quantum=flipped if half == "post_quantum" else signature.post_quantum,
        )
        if hybrid.verify(public_key, message, tampered):
            raise DemoFailure(f"a tampered {half} signature verified")
    return "both halves rejected"


def check_sizes() -> str:
    """The encoded sizes match the published numbers, so this is the real library."""

    expected = {
        "kem_public_key": 1216,
        "kem_ciphertext": 1120,
        "kem_shared_secret": 32,
        "signing_public_key": 1984,
        "signature": 3373,
        "encoded_kem_public_key": 1230,
        "encoded_kem_ciphertext": 1134,
        "encoded_signing_public_key": 1998,
        "encoded_signature": 3387,
    }
    measured = hybrid.sizes()
    wrong = {
        name: (expected[name], measured.get(name))
        for name in expected
        if measured.get(name) != expected[name]
    }
    if wrong:
        detail = ", ".join(f"{k}: expected {v[0]} got {v[1]}" for k, v in wrong.items())
        raise DemoFailure(detail)
    return "encoded KEM key 1230 B, ciphertext 1134 B, signature 3387 B"


CHECKS = (
    ("hybrid KEM keygen and agree (X25519 + ML-KEM-768)", check_kem_roundtrip),
    ("tampered KEM ciphertext refused", check_kem_tamper),
    ("hybrid signature sign and verify (Ed25519 + ML-DSA-65)", check_sign_verify),
    ("tampered signature refused", check_sign_tamper),
    ("measured sizes match the specification", check_sizes),
)


def main() -> int:
    print(BANNER)
    print()
    results = []
    for name, check in CHECKS:
        try:
            detail = check()
        except Exception as exc:  # a failing check must not print a traceback
            results.append((name, False, f"{type(exc).__name__}: {exc}"))
        else:
            results.append((name, True, detail))

    width = max(len(name) for name, _ in CHECKS)
    for index, (name, ok, detail) in enumerate(results, 1):
        verdict = "PASS" if ok else "FAIL"
        print(f"[{index}/{len(results)}] {name.ljust(width)}  {verdict}  {detail}")

    passed = sum(1 for _, ok, _ in results if ok)
    print()
    print(FOOTER)
    print()
    print(
        "environment: "
        f"{platform.system()} {platform.machine()}, Python {platform.python_version()}, "
        f"{sys.maxsize > 2**32 and '64-bit' or '32-bit'}"
    )
    print()
    if passed == len(results):
        print(f"DEMO RESULT: PASS ({passed} of {len(results)} checks)")
        print("Trial build of a prototype. Not a wallet. It holds no funds.")
        return 0
    print(f"DEMO RESULT: FAIL ({passed} of {len(results)} checks)")
    print("Please send this whole output back, including the environment line above.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
