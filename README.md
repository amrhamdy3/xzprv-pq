# xzprv-pq

Experimental hybrid post-quantum primitives for XZprv: X25519 with ML-KEM-768
for key agreement, Ed25519 with ML-DSA-65 for signatures, both combined so a
break of either half does not hand over the whole secret.

**This is not a wallet and it is not a security claim.** It never touches XMR or
ZEC keys, addresses or funds. It exists to show, with tests and numbers, what a
post-quantum path would cost and where it would sit in a wallet that is not
post-quantum today. It is private while it is unfinished.

## Run it

```sh
python3 -m pip install -e .        # pqcrypto==1.0.0, cryptography==51.0.1
python3 -m xzprv_pq                # the demo: round trip, tamper rejection, sizes
python3 bench.py                   # timings and sizes, median of 200 runs
python3 -m unittest discover -s tests -t . -v
```

Measured on this machine (median of 200 runs, milliseconds):

| operation | ms |
| --- | --- |
| kem keygen | 0.080 |
| kem encapsulate | 0.116 |
| kem decapsulate | 0.130 |
| sign keygen | 0.218 |
| sign | 7.182 |
| verify | 0.240 |

| object | bytes |
| --- | --- |
| hybrid KEM public key | 1216 |
| hybrid KEM secret key | 3616 |
| hybrid KEM ciphertext | 1120 |
| shared secret | 32 |
| hybrid signing public key | 1984 |
| hybrid signing secret key | 4064 |
| hybrid signature | 3373 |

Signing is the expensive half: about 7 ms per signature, and 3.4 kB per
signature, against 64 bytes for Ed25519 alone. That is the real cost a wallet
would pay.

## What the tests prove

Eleven tests: KEM round trip, two encapsulations giving different secrets, a
tampered classical ciphertext and a tampered post-quantum ciphertext both
failing to reproduce the secret, the wrong secret key failing, signature round
trip, a different message rejected, each half tampered rejected, another key
rejected, and one good half not being enough (an Ed25519-valid, ML-DSA-invalid
forgery is refused).

## What it does not prove

See [docs/quantum-readiness.md](docs/quantum-readiness.md). Short version: this
does not make XMR or ZEC post-quantum, it is not wired to any wallet key, and
the primitives come from a third-party package rather than an audited wallet
implementation.

## Ownership and licence

MIT. Copyright (c) 2026 Amr Hamdy, who owns the project and all rights in it.
See `LICENSE`.
