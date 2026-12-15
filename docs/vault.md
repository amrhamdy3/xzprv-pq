# Sealed containers: the wallet file and its backups

`xzprv_pq/vault.py` seals a file to a hybrid public key. It is the part of this
prototype that a wallet could ship: a wallet file, or a backup that leaves the
machine, encrypted so that a copy taken today does not open later.

Status: experimental, not audited, not a wallet. See `docs/quantum-readiness.md`
for what the prototype as a whole does and does not claim.

## 1. What it protects against, and what it does not

A backup that leaves the machine is a ciphertext somebody else may keep. If it
opens with X25519 alone, a machine running Shor's algorithm recovers the
recipient key from the public key the container itself carries, and reads the
backup years later without the owner ever learning it happened. Sealing to
X25519 **and** ML-KEM-768 removes that: the container opens only when both
halves are broken.

What it does not do, stated because these are the claims people assume:

- **It is not a post-quantum wallet.** Monero mainnet accepts Ed25519 signatures
  only and rejects a post-quantum signature, so no wallet can spend with one
  today. Nothing here changes that, and no part of this repository sends
  anything to a network.
- **A passphrase-encrypted file gains nothing here.** That key is attacked by
  guessing the passphrase, and AES-256 keeps roughly 128 bits against Grover,
  so the post-quantum half has nothing to add. The gain is specific to a backup
  sealed to a public key and stored where another party can copy it.
- **It hides the file, not the fact of the file.** The container's length
  reveals the plaintext length to within a byte, and nothing here hides when a
  backup was made.

## 2. Algorithms

| role | algorithm | identifier |
| --- | --- | --- |
| key agreement, classical | X25519 | `0x0001` in the composite encoding |
| key agreement, post-quantum | ML-KEM-768 | `0x0002` in the composite encoding |
| key derivation | HKDF-SHA256, 32-byte output | `0x01` |
| AEAD | AES-256-GCM, 96-bit nonce, 128-bit tag | `0x01` |

The shared secret is the transcript hash defined in `docs/spec.md` section 3,
which already covers both ciphertexts and both public keys, so a rewritten
classical half changes the secret rather than being ignored.

## 3. Container layout

All integers are big-endian. Everything before the ciphertext is the header, and
the header is the AEAD's associated data.

```
offset  field                                        bytes
0       magic "XZPQVLT1"                               8
8       version, 0x01                                  1
9       kind: 0x01 wallet, 0x02 backup                 1
10      key derivation: 0x01 HKDF-SHA256               1
11      AEAD: 0x01 AES-256-GCM                         1
12      KEM public key length, 1230                    4
16      KEM public key, composite encoding          1230
1246    KEM ciphertext length, 1134                    4
1250    KEM ciphertext, composite encoding          1134
2384    nonce, random                                12
2396    ciphertext, then the 16-byte GCM tag
```

Header 2,396 bytes, tag 16 bytes: a sealed container is **2,412 bytes** larger
than the file it carries. The key is `HKDF-SHA256(ikm = shared secret, salt =
empty, info = "xzprv-pq-vault-v1" || version || kind || AEAD id)`. Because the
kind is in the info string and in the associated data, a container relabelled
from wallet to backup both derives a different key and fails authentication.

A fresh ephemeral X25519 key and a fresh ML-KEM encapsulation are made for every
seal, so every container has its own key; the random nonce cannot repeat under a
key that is never reused.

A parser MUST reject: a container shorter than 2,412 bytes; a wrong magic; an
unknown version, kind, key-derivation identifier or AEAD identifier; a component
length that is not the one this table fixes; key material that is not a valid
composite encoding; and any change to the header, which the AEAD catches. A
container MUST NOT open when the recipient's key is not the one it names.

## 4. What the tests hold

`tests/test_vault.py`, 26 tests, all passing:

- nine round trips: a wallet file and a backup byte for byte, an empty file, a
  sealed file through the filesystem, no part of the plaintext inside the
  container, two seals of one file differing, the 2,412-byte overhead, the
  header lengths matching the composite encoding, and `describe()` reading the
  header without a key;
- fourteen refusals: a flipped ciphertext byte, tag byte and nonce; a relabelled
  kind; four truncation points; a trailing byte; a bad magic; an unknown
  version, AEAD identifier and kind; a wrong recipient key; a wallet container
  opened as a backup; a mislabelled algorithm inside the composite encoding; and
  a classical half rewritten with an X25519 key whose secret the attacker holds;
- three type checks on what `seal` accepts.

The classical-half rewrite is the harvest-now-decrypt-later case driven as an
attacker would drive it, and it is also one of the demo's ten checks, so a
prebuilt demo binary refuses it on the machine it runs on.

## 5. Where this plugs in

`vault.seal` and `vault.open` are the whole interface: bytes in, container out,
container and key in, bytes out. `seal_file` and `open_file` are the same thing
over a path. Nothing in this module knows what a wallet is, which is deliberate:
the wallet decides what it puts in the container, and this layer decides only
how the container is built and when it refuses to open.
