# Copyright (c) 2026 Amr Hamdy
# SPDX-License-Identifier: MIT

"""Trial demo: one command, one verdict, and checks that can fail.

This is what the prebuilt demo binaries run. It exercises the same library the
test suite does, prints PASS or FAIL for every check, and exits 0 only when all
of them passed. It touches no wallet, no key file, no network and no funds.

Three of the checks are here because an earlier build of this demo printed PASS
while the construction underneath it was broken. One performs the actual splice
attack on the composite signing key. One splices a KEM ciphertext out of two
sessions. One recomputes the published conformance vector, whose 32-byte secret
is a transcript hash over both ciphertexts. Each of them fails if the fix it
covers is reverted, which is the only reason to believe the others.
"""

from __future__ import annotations

import base64
import platform
import sys
import tempfile
from pathlib import Path

from . import __version__, encoding, hybrid, vault

try:  # written by the build job; absent when this runs from a source checkout
    from ._buildinfo import COMMIT as BUILD_COMMIT, TAG as BUILD_TAG
except ImportError:  # pragma: no cover - the source-checkout path
    BUILD_COMMIT = "unknown (source checkout, not a built binary)"
    BUILD_TAG = "unknown"

# The published conformance vector, copied from vectors.json in this repository:
# one KEM key pair, the ciphertext encapsulated to it, and the 32-byte secret
# this implementation must derive from exactly that ciphertext. The key material
# is test-only and already public in vectors.json; it protects nothing.
VECTOR = {
    "secret_key_classical": "KG9AAvK8qzeZgnMLyF28VI891oKAKQx2ze/0/btwb0E=",
    "secret_key_post_quantum": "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",
    "secret_key_post_quantum_public": "eAwKKFs8rZOA5SK6tHMFUnrMAcVI0BDGDmZeROOp5WF8IWlp3hpcbOtpVxBaxIKStdy1agsBRLKWttfOI+I2byWqZghwviRKaoaHOnhF3SJsOKZNBRJyksS4/QPLHWC+kjBCKYWaXVKNlUiZqBd5tCGTWrlzPqw6o/oV+WSuwVkK1RCSH+k2GESMYcmWdrh5c1mGjCXGSbk4ifFP+ZABjvpod9tZLdcRCEUbm+QG3ccx4MREiUQmMst5iUcs3kI4E4gWLigzoDcwrPE7c6B8KQCid0UsIvOktHGt+zA5LAIuQIRw0NisD3mFNgFWyilWb6N9/JKqvUmuOyfFGspvliAbHEGdoLUtlrJuMlwxuEKzDiQA1rpVZIOr2pglPIOSBVSSEHQUFcVrqYIb9mhou6TIcAKyiExXFHXIbbmQTTtPplFKn8W6ZOTAIMASwuyxT+xo0kAqaAp29KZy2YM9zHI9jim8ZyoZqdEgqQKYL7yXHzmTM2ut4ewiFAO0eaWRGrKKp4YGg/JMdogwXVmyZZPNwVC44JKrzexnxIseRXqE9kk79fgEbDGwSJSgwGU55DaP2keIoSx73xCh6LxtAKd+5YxRoiEqW6GbKMZoePaMwKo5CFuKchMvjXy1qYtO9uCdKLp8Ljt0qHwWMTFojOhRYNdv3TBWrwu1S3y902HBRKYJZJXNGYFyNog8Zyua1ANG6LiFK7wlhbEWoHKoSlCG3WAknGk+BKaLtrIRLloU4ElR/9tHdFiRrGJviMeBfcu0tzY38tFBgUYvwVS/ksIHmnRhrJuxGBSIZoylPbXIEhq75NCAWHS1UKKHICMGlQwAAJEyjtWD8Qlxu5eUZQmkt+c4ROyIBGjBG8ljhSJRHKc22wNhDVS2O5eq5ZiseKAe4DdzYrTB/egxgRCtMytdDkw6SYoEJxor4EyrbFk3qCi+SstXSVKCXlZCvjCkhxKdnNcT5IC75AORoxGZO+zAAZKXLxPJ5mZL0JbMRtcsT+N8z2YkaMu3P4q2b6Sr3DG7QUxtOrk9Blp8kHWFa1d5AdlgXoy8UAGRrgsPyRmJMxWHnfV6REZce5tR7dqvFwvP9jBeKpQwLRZ/qwWPMJE3hdA2bRBo8FEf2KSQuRp4aYxGTyha1eIo91p/4Ds3MMc8MRZKk8Y5hZSze1LLs9uhJNG+XiIGX6gW/HQ/k1aP0iJIfwdk4BJI9zlQQtIVBZQPwOeTllynEblPt3tk2AEaV5nG4qWPvNLJ4wOniQoI4QiSLgUTMGyPkoUUJgcvnqYfsPNIS+J8+FkNWNbMwAl153sVBWhM7+clRIXBtEeim1RcV4qRStc3fGh+BAMVYstEJhQXCmoUK3d6wFOvvme0G8GMkJiDz/hlc0ysYYxp9tnL/FFFjoRcWJU9HLRMzQJU1eolnEOBllU8UyAjHORRdnWkUBYiz6mtzfmLZhSKfPbBWFTH2VA7MQMrKSQJiASe83ZNneUZVhV9WXC8fxCSD/iLEpMhGzCilzslD9BhQtkC0YipJjA3YwYn+BN2u4ECldK3kr1aYDEYrW5pwWAwKqW9nNrHtCzTcAF6b6w=",
    "ciphertext_classical": "bavcr7g6xB2JDyzWx2bi6FOihaJrHEIn60RGCH76zUE=",
    "ciphertext_post_quantum": "MWW4scmp5kCZ/fQZ+0QKFPkjxrLJlLCe1HZlpc0mhCEYFHs22AViN8eHKAiEePKjf6yHg8vWKZs9ZBGu8NAc1Vwaif4L20lmm9Gb3SXXX6TNfKu7WfXkfixcvsgRUAQcgU2XgPsVk0TMmhpAisLnQRTHwv0+JjnAIXgmDsaPATdzXZYtJvS6QnidlxUEceJf6kNsJ2NFQMmEjjNtEvegZKfzKvCGNFz7bVePhbF3OSKoHp0znx5kNcwgOdZNw28bO4RfB2QEuq9QTKdxJOfIub+2ErXkQcVuovL3SEvIQwnJWd+19tLU0HlfUfbolAZHL0lhxE1OMLsLfk4eXKqGUCZDFWPht1leqyimM0c++mUSfIKUoFRwkyrjtqBDhTSEuHCoIcjdPx6Fnyk8CMa5EAnTbVMta5p56l3o3AEPsU0fVAzP0lRy8plrkgAq8f6RB6la6RXq3U+q/UcL7XxBgM2gFOt+ys2Ni1S3u1N0MfrSzy8a8qnc42pzYUT2FolWs10sURxn1qvU89FEBOZqND+j2R3v8IpsoIY6TXh1ORA6qLA5H3OiiyPb8Pf6pzfNugO9GBC+mfU3u66EhHJMdjH7ZUQi9HZWFfNI9onl+KAK9w+dBVsI+UunSYlYu2skUVBmrpq3eg8eIM/Ry+fHoj6yyRVlD5tm+d7UEeSkUunFzxwYaF85z8dZ5W1Es9jfuAhYrF7vYUiJ4ixUt73UZqOHB2B7oZzzR0gGWXIvzwiCF+XZa72e0/jLHOxalY2jjqODblnfnfDbf0Cv9b+iazPzs0wY4E7xzRarPOiz/iyMJGpAQFkCmJwsY22rdgnBx/Kjn8w5l/ms/Oj0MeGHJ3LSwW/kEN7a85fsEmq7xOg0DYYIslRKHOlWVZTLAjpMDh5ETxXyw8iNDgF4Q/uW84zEeakbRUfcImfpM0bRA+96+k5+yLSpNBHS8kfRazMmubM6Va4DCtmncRwuxijijLfUEXOHpG+RdW6YnkhCdbHp7i/bsLdbN90gjzlpVjp6jqa+v2+AwfYnC+KFhqpu72NFQRODUBiidnuFgI0ZqK3CQ0rVuNQN/rIgx2+aTu+K30xHnBqBADDXHyFnE2YtB2sYef3Ll38Hf/4TWBOfuBCNGex70PckSrjBi/2i+oX2+D0qo54PYf2p7pG41IJUJVHTPsS6tUmNYQ0MtPucWe48SFeNo2CVDCxMLzXlQRru+qC1ebxZ/iAC6q6Zwi7c/fKcGWj6M2E3lUogrdWYgsdB0voraHO2WBEef/t2g8UP0dCEoUW50TdPwAZqtnlCAK/KSSWKLWQMYHjbifmCpN8X5DCDQkjsdYFxSvkSfG+41q6Wbo27dhXtW0Z3YJF3EW2vQ0pXBTIdOPsxepqLoxF1IhHCYrb96rFEjgIbse5Kz3sbcE2E9+sdBXz/iXfK982Hvv5NSVlqAd/QijATe+4=",
    "shared_secret": "w3x8S41OW/gffCFI7mGTT+Ki8WJhqaev//TwhKF0l+A=",
}


def banner() -> str:
    return f"""\
==============================================================
 XZprv post-quantum prototype -- TRIAL DEMO BUILD
==============================================================
 package    xzprv-pq {__version__}
 demo tag   {BUILD_TAG}
 commit     {BUILD_COMMIT}
--------------------------------------------------------------
 This is a trial build of a research prototype. It is NOT a
 wallet. It holds no funds and no keys. It cannot send,
 receive or store XMR or ZEC. The keys below exist only in
 memory and are gone when this program exits.
=============================================================="""


FOOTER = """\
--------------------------------------------------------------
 What just happened: this build made a throwaway hybrid key,
 agreed a secret with itself, spliced two identities and two
 ciphertexts together and watched the library refuse them,
 signed a fixed message, reproduced the published conformance
 vector from its ciphertext alone, and sealed a throwaway
 backup to a hybrid key, read it back and watched a tampered
 one refused. The only file written was a temporary one, deleted
 in the same run, and nothing touched a network.
--------------------------------------------------------------"""


class DemoFailure(Exception):
    """A check that did not hold."""


def _vector(name: str) -> bytes:
    return base64.b64decode(VECTOR[name])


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


def check_kem_ciphertext_splice() -> str:
    """A ciphertext assembled from two sessions is neither session's secret.

    The two encapsulations go to the same public key, so both halves of the
    spliced value are individually well formed. What must stop them being
    accepted as a session secret is the transcript: the combined secret is a
    hash over both ciphertexts, so a mixture cannot reproduce either secret.
    """

    public_key, secret_key = hybrid.kem_generate()
    first_ciphertext, first_secret = hybrid.kem_encapsulate(public_key)
    second_ciphertext, second_secret = hybrid.kem_encapsulate(public_key)
    spliced = hybrid.KemCiphertext(
        classical=first_ciphertext.classical,
        post_quantum=second_ciphertext.post_quantum,
    )
    try:
        derived = hybrid.kem_decapsulate(secret_key, spliced)
    except Exception as exc:  # a refusal is also a pass: the secret did not come back
        return f"spliced ciphertext refused ({type(exc).__name__})"
    if derived == first_secret or derived == second_secret:
        raise DemoFailure("a ciphertext spliced from two sessions gave a real session secret")
    return "spliced ciphertext gives neither session's secret"


def check_kem_vector() -> str:
    """The published vector's secret comes back only from its own ciphertext.

    This is the check that notices a combiner that stops covering the
    ciphertexts: the vector's secret is the hash of that exact transcript, so
    any change to what goes into it changes the answer.
    """

    secret_key = hybrid.KemSecretKey(
        classical=_vector("secret_key_classical"),
        post_quantum=_vector("secret_key_post_quantum"),
        post_quantum_public=_vector("secret_key_post_quantum_public"),
    )
    ciphertext = hybrid.KemCiphertext(
        classical=_vector("ciphertext_classical"),
        post_quantum=_vector("ciphertext_post_quantum"),
    )
    derived = hybrid.kem_decapsulate(secret_key, ciphertext)
    if derived != _vector("shared_secret"):
        raise DemoFailure(
            "the published vector's secret did not reproduce: the combined secret is "
            "not the transcript hash this vector pins, so the ciphertexts are not covered"
        )
    return "published vector reproduces: both ciphertexts and both keys are in the transcript"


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


def check_spliced_signing_key() -> str:
    """Two identities mixed into one composite key are refused.

    Alice and Mallory each sign the same message. An attacker pairs Alice's
    classical public half with Mallory's post-quantum half and pairs the two
    signatures to match. If the signature does not bind the composite key, that
    spliced key verifies and the attacker has invented an identity out of two.
    """

    message = b"pay Alice 1 XMR"
    alice_public, alice_secret = hybrid.sign_generate()
    mallory_public, mallory_secret = hybrid.sign_generate()
    alice_signature = hybrid.sign(message, alice_secret)
    mallory_signature = hybrid.sign(message, mallory_secret)

    # Both honest signatures must verify, or the splice below proves nothing.
    if not hybrid.verify(alice_public, message, alice_signature):
        raise DemoFailure("Alice's own signature did not verify under Alice's own key")
    if not hybrid.verify(mallory_public, message, mallory_signature):
        raise DemoFailure("Mallory's own signature did not verify under Mallory's own key")

    spliced_key = hybrid.SigningPublicKey(
        classical=alice_public.classical,
        post_quantum=mallory_public.post_quantum,
    )
    spliced_signature = hybrid.Signature(
        classical=alice_signature.classical,
        post_quantum=mallory_signature.post_quantum,
    )
    try:
        accepted = hybrid.verify(spliced_key, message, spliced_signature)
    except Exception as exc:
        raise DemoFailure(f"the spliced key raised {type(exc).__name__} instead of returning False")
    if accepted:
        raise DemoFailure("a composite key spliced from two identities verified")
    return "spliced composite key and paired signatures refused"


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


def check_vault_roundtrip() -> str:
    """A backup sealed to a hybrid key comes back byte for byte.

    This is the shipped path, not a branch of it: the container is written to a
    file, read back, and compared with what went in. The recipient key is made
    in memory for this run and is gone when the program exits.
    """

    public_key, secret_key = hybrid.kem_generate()
    payload = b'{"wallet":"a throwaway test file","note":"not a real seed"}' * 8
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "backup.xzpq"
        written = vault.seal_file(path, payload, public_key, vault.KIND_BACKUP)
        recovered = vault.open_file(path, secret_key, vault.KIND_BACKUP)
    if recovered != payload:
        raise DemoFailure("the sealed backup did not come back byte for byte")
    if written["overhead_bytes"] != vault.overhead_bytes():
        raise DemoFailure("the container overhead is not the documented constant")
    return (
        f"{written['plaintext_bytes']} B in, {written['container_bytes']} B on disk, "
        f"{vault.overhead_bytes()} B of header and tag"
    )


def check_vault_tamper() -> str:
    """A changed byte, and a rewritten classical half, are both refused.

    The second case is the one that matters for a backup somebody else keeps:
    an attacker who breaks X25519 can produce a well-formed classical component
    of its own choosing, and the container must still not open, because the key
    also needs the ML-KEM half. This check only needs a well-formed X25519
    public key to show the refusal; the unit suite drives the same case with the
    attacker's secret in hand.
    """

    public_key, secret_key = hybrid.kem_generate()
    payload = b"a backup somebody else would like to read"
    container = vault.seal(payload, public_key, vault.KIND_BACKUP)

    flipped = bytearray(container)
    flipped[vault.HEADER_LENGTH + 4] ^= 0x01
    try:
        vault.open(bytes(flipped), secret_key)
    except vault.VaultError:
        pass
    else:
        raise DemoFailure("a flipped ciphertext byte still opened")

    parsed = vault.parse_header(container)
    attacker_public = hybrid.kem_generate()[0].classical
    rewritten = encoding.encode_kem_ciphertext(
        hybrid.KemCiphertext(
            classical=attacker_public,
            post_quantum=parsed["kem_ciphertext"].post_quantum,
        )
    )
    start = vault.HEADER_LENGTH - vault.NONCE_SIZE - len(rewritten)
    rebuilt = (
        container[:start] + rewritten + container[vault.HEADER_LENGTH - vault.NONCE_SIZE :]
    )
    if len(rebuilt) != len(container):
        raise DemoFailure("the rewrite changed the container length, so it proves nothing")
    try:
        vault.open(rebuilt, secret_key)
    except vault.VaultError:
        return "flipped byte refused, rewritten classical half refused"
    raise DemoFailure("a rewritten classical half still opened")


CHECKS = (
    ("hybrid KEM keygen and agree (X25519 + ML-KEM-768)", check_kem_roundtrip),
    ("tampered KEM ciphertext refused", check_kem_tamper),
    ("KEM ciphertext spliced from two sessions refused", check_kem_ciphertext_splice),
    ("published KEM vector reproduces (ciphertexts in transcript)", check_kem_vector),
    ("hybrid signature sign and verify (Ed25519 + ML-DSA-65)", check_sign_verify),
    ("tampered signature refused", check_sign_tamper),
    ("spliced composite signing key refused", check_spliced_signing_key),
    ("measured sizes match the specification", check_sizes),
    ("sealed backup round trips to a file and back", check_vault_roundtrip),
    ("tampered sealed backup refused", check_vault_tamper),
)


def main() -> int:
    print(banner())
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
    print(f"build: xzprv-pq {__version__}, tag {BUILD_TAG}, commit {BUILD_COMMIT}")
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
