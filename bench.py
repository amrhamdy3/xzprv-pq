# Copyright (c) 2026 Amr Hamdy
# SPDX-License-Identifier: MIT

"""Timings and sizes for the hybrid prototype. Run: python3 bench.py"""

import statistics
import time

from xzprv_pq import hybrid

ROUNDS = 200


def timed(fn, rounds=ROUNDS, warmup=20):
    for _ in range(warmup):
        fn()  # warm up caches and the allocator before anything is measured
    samples = []
    for _ in range(rounds):
        start = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - start) * 1000.0)
    return statistics.median(samples)


def main() -> int:
    public_key, secret_key = hybrid.kem_generate()
    ciphertext, secret = hybrid.kem_encapsulate(public_key)
    signing_public, signing_secret = hybrid.sign_generate()
    signature = hybrid.sign(b"benchmark payload", signing_secret)

    rows = [
        ("kem keygen", timed(lambda: hybrid.kem_generate())),
        ("kem encapsulate", timed(lambda: hybrid.kem_encapsulate(public_key))),
        ("kem decapsulate", timed(lambda: hybrid.kem_decapsulate(secret_key, ciphertext))),
        ("sign keygen", timed(lambda: hybrid.sign_generate())),
        ("sign", timed(lambda: hybrid.sign(b"benchmark payload", signing_secret))),
        (
            "verify",
            timed(lambda: hybrid.verify(signing_public, b"benchmark payload", signature)),
        ),
    ]
    print(f"{'operation':22} {'median ms':>10}")
    for name, value in rows:
        print(f"{name:22} {value:10.3f}")
    print()
    print(f"{'size':22} {'bytes':>10}")
    for name, value in hybrid.sizes().items():
        print(f"{name:22} {value:10}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
