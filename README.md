# xzprv-pq

A trial prototype of the post-quantum layer for XZprv: X25519 with ML-KEM-768
for key agreement, Ed25519 with ML-DSA-65 for signatures, both combined so a
break of either half does not hand over the whole secret.

**This is not a wallet. It holds no funds and no keys, and it is not a security
claim.** It never touches XMR or ZEC keys, addresses or funds. It exists to
show, with tests and numbers, what a post-quantum path would cost and where it
would sit in a wallet that is not post-quantum today. It is an unfinished
prototype: the public XZprv repository neither imports it nor depends on it.

Prebuilt trial binaries for Linux, Windows and macOS are attached to the
[v0.1.0-demo.3 release](https://github.com/amrhamdy3/xzprv-pq/releases/tag/v0.1.0-demo.3),
with SHA-256 checksums beside them and per-OS run steps in `DEMO.md`.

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
| kem keygen | 0.104 |
| kem encapsulate | 0.156 |
| kem decapsulate | 0.173 |
| sign keygen | 0.281 |
| sign | 9.955 |
| verify | 0.323 |

| object | bytes |
| --- | --- |
| hybrid KEM public key | 1216 raw, 1230 encoded |
| hybrid KEM secret key | 3616 raw, no encoding defined |
| hybrid KEM ciphertext | 1120 raw, 1134 encoded |
| shared secret | 32 |
| hybrid signing public key | 1984 raw, 1998 encoded |
| hybrid signing secret key | 6048 raw, no encoding defined |
| hybrid signature | 3373 raw, 3387 encoded |

"Encoded" is what a caller transmits: version, type, algorithm identifiers and
length prefixes add 14 bytes to the raw component sum. The specification defines
no secret-key encoding on purpose, so those rows have no encoded form.

Signing is the expensive half: about 10 ms per signature, and 3,387 encoded bytes
per signature, against 64 bytes for Ed25519 alone. That is the real cost a wallet
would pay. The signing secret key is larger than ML-DSA's own because it carries
both public keys, which the signed digest binds.

## Trial demo builds

Prebuilt trial binaries for Linux, Windows and macOS are attached to the
[v0.1.0-demo.3 release](https://github.com/amrhamdy3/xzprv-pq/releases/tag/v0.1.0-demo.3),
each built and run on its own operating system by
`.github/workflows/demo-builds.yml`, with SHA-256 checksums listed beside them.
`DEMO.md` has the per-OS run steps, the expected output, what each check proves
and what to send back if one fails. The binaries run the same ten checks as the
demo below, frozen with PyInstaller; they are not a wallet and hold no funds.

## Sealed wallet files and backups

`xzprv_pq/vault.py` seals a wallet file or a backup to a hybrid public key:
X25519 with ML-KEM-768 for the key agreement, HKDF-SHA256 to derive an AES-256-GCM
key, and the header authenticated as associated data. `docs/vault.md` is the
format, and the module docstring is enough to implement it. A sealed container is
2,412 bytes larger than the file it carries: 1,230 for the KEM public key, 1,134
for the ciphertext, and the rest for the header and the GCM tag.

The claim, stated so it can be checked: a backup sealed this way does not open
for an attacker who keeps a copy and later breaks X25519, because the key also
needs the ML-KEM-768 half. Two tests drive that case, one in the unit suite with
the attacker's secret in hand and one in the demo.

The claim it does not make: this is not a post-quantum wallet. Monero mainnet
accepts Ed25519 signatures only and rejects a post-quantum signature, so no
wallet can spend with one. A file encrypted from a passphrase also gains nothing
here, because that key is attacked by guessing the passphrase.

## Read the specification

`docs/spec.md` is enough to implement this from scratch: algorithms and their
identifiers, the canonical encodings, the transcript layout, the signature
construction, the failure behaviour and the assumptions. `vectors.json` carries
fixed inputs and expected outputs, and `tests/test_vectors.py` checks them.
`mutations.md` is the evidence for which properties a test actually holds, and
`docs/traceability.md` maps every claim in this file and in the note to a file,
a test or a measurement.

## What the tests cover

Seventy-eight tests. The KEM: round trip, two encapsulations giving different
secrets, a tampered classical and a tampered post-quantum ciphertext each
failing to reproduce the secret (asserting the exception type where one is
raised), the wrong secret key failing, and the transcript binding both public
keys: the post-quantum half by a direct test that swaps it and watches the
secret change, and the classical half by the conformance vector, because the
API cannot separate the classical half from the secret that derives it.

The signature: round trip, a different message rejected, each half tampered
rejected, another key rejected, both directions of the one-good-half forgery,
and the key-splice attack - one party's classical half with another party's
post-quantum half presented as one identity - which is refused because both
public keys are inside the signed digest. Two further tests pin the verifier's
contract: it honours a library that returns False and a library that raises.

What the tests do not cover is in the note: this is not an authenticated key
exchange, the composite key is not certified as a unit, and nothing here is
audited.

The sealed container: a wallet file and a backup each round trip byte for byte,
an empty file round trips, two seals of the same file differ, the container
carries no part of the plaintext, the header lengths match the composite
encoding, and a sealed file round trips through the filesystem. Fourteen
refusals then drive it: a flipped ciphertext byte, a flipped tag byte, a flipped
nonce, a relabelled kind, a truncated container at four cut points, a trailing
byte, a bad magic, an unknown version, an unknown AEAD identifier, an unknown
kind, a wrong recipient key, a wallet container opened as a backup, a
mislabelled algorithm inside the composite encoding, and a classical half
rewritten with an X25519 key the attacker holds the secret for. That last one is
the harvest-now-decrypt-later case: the rewrite is a valid encoding and it still
does not open, because the key also needs the ML-KEM half.

## What it does not prove

See [docs/quantum-readiness.md](docs/quantum-readiness.md). Short version: this
does not make XMR or ZEC post-quantum, it is not wired to any wallet key, and
the primitives come from a third-party package rather than an audited wallet
implementation.

## Ownership and licence

MIT. Copyright (c) 2026 Amr Hamdy, who owns the project and all rights in it.
See `LICENSE`.
