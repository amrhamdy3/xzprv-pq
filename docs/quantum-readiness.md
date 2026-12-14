# Quantum readiness

What a quantum computer would actually break, what a privacy coin has to worry
about beyond theft, what Monero and Zcash are doing, and what this prototype
does and does not change.

## What breaks

- **Shor's algorithm** breaks the public-key cryptography wallets run on:
  elliptic-curve key exchange and elliptic-curve signatures. A machine with
  enough stable qubits could recover a private key from a public key, and a
  spent transaction publishes what is needed to do it.
- **Grover's algorithm** halves the effective strength of symmetric primitives.
  A 256-bit hash or cipher keeps about 128 bits against it, which is why
  SHA-256 and AES-256 are not the emergency; signatures and key exchange are.

## Why a privacy coin has a second problem

For a transparent chain, the exposure is theft: someone who can derive your key
can spend. For a privacy chain there is a second, quieter exposure. Transactions
already on chain carry amounts and addresses encrypted to keys derived from the
recipient's keys. An adversary recording the chain today and able to derive
those keys later learns the amounts, the addresses and the graph of payments of
everything already recorded. That is **harvest now, decrypt later**: the loss is
retroactive privacy, and it happens even if every coin is spent safely before
the machine exists. A wallet that only worries about theft misses this entirely.

## Where Monero and Zcash actually are

Neither network has post-quantum signatures or post-quantum key exchange
activated today. Both publish their work through their own processes rather than
through a vendor claim, and anyone building on top of them should read those
sources directly:

- Monero: <https://www.getmonero.org> and the repository
  <https://github.com/monero-project/monero> (the research side is published by
  the Monero Research Lab).
- Zcash: <https://zips.z.cash> and the repository
  <https://github.com/zcash/zips> for proposals, plus
  <https://github.com/zcash/zcash> for implementation.

Privacy upgrades in flight on both projects (ring-signature replacements and
shielded-pool changes) are privacy work, not post-quantum work. Treating them as
post-quantum would be a category error, and this file does not.

## What this repository's prototype does

`xzprv-pq` builds and measures the two primitives a post-quantum wallet path
needs, with the property that matters most: **a hybrid must fail closed if
either half fails**. The KEM combines X25519 and ML-KEM-768 shared secrets and
both ciphertexts and both public keys into one transcript hash, which is the
CFRG hybrid-KEM / X-Wing shape: the secret is bound to that encapsulation, not
only to the keys. The signature requires both Ed25519 and ML-DSA-65 to verify.
The tests cover the case that matters most in both directions: a signature whose
classical half is valid and whose post-quantum half is not must be refused, and
so must the mirror image, and both are.

It also measures the cost honestly: about 10 ms to sign and 0.3 ms to verify
(median of 200 rounds on the machine this was written on), 3,373 bytes per
signature, 1,216 bytes per KEM public key, 1,120 bytes per ciphertext.

## What it does not do

- It does not make XMR or ZEC post-quantum. Neither chain would accept these
  signatures, and no address format in either network carries them.
- It is not wired to any wallet key, seed, address or transaction. It cannot
  spend, sign for, or read a wallet.
- The primitives come from `pqcrypto` 1.0.0 (Backbone Technologies,
  <https://github.com/backbone-hq/pqcrypto>, wheel SHA256
  `7068532dbc1225a9d668d59940bd96dc13f40175a757b2e31c69aa697781f4d0`) and
  `cryptography` 51.0.1, pinned exactly. The `ml_kem_768` module identifies
  itself as `MlKem768` and reports the FIPS 203 ML-KEM-768 sizes (public key
  1,184, secret key 2,400, ciphertext 1,088, shared secret 32 bytes). Those sizes
  are Kyber-768's as well, so the revision rests on the package's own
  identification and not on a size check. Using a library is not the same as an
  audited wallet implementation, and this prototype has not been audited.
- It says nothing about the size of the privacy exposure described above: the
  chain data already recorded stays exposed to a future quantum attacker
  whatever this code does.
- It is a KEM and a signature, not an authenticated key exchange. There is no key
  confirmation, no identity binding, and no session-transcript binding, so a
  protocol built on it would still have to supply all three.
- Python cannot zeroize. Secret keys live in ordinary `bytes` objects, which the
  interpreter may copy and the garbage collector may move or retain; a real
  implementation needs memory it can wipe.

## Mitigations this project can actually enforce today

These live in the public XZprv repository, are tested, and are the honest
answers available now:

1. **A fresh subaddress per receipt instead of address reuse.** Implemented and
   proven on a local RingCT chain: a second wallet pays into a derived address,
   the wallet is restored from its seed, and the recovered wallet must derive the
   same subaddress set with the same balance behind each address. Reuse is what
   makes a single key compromise retroactively link everything.
2. **Warnings when a view key or an address would be exposed.** A view key
   discloses every payment and balance to whoever holds it, so the wallet says so
   before it is shared. This is implemented and tested in the public repository
   (`xzprv/exposure.py`, `python3 -m xzprv exposure`), and the test console shows
   the same warnings under a run.
3. **A migration path, not a toggle.** The route a wallet would take is: hybrid
   keys alongside existing ones, new addresses that commit to them, an overlap
   window where both are accepted, then retirement of the classical-only path.
   That is a chain-level change and a wallet cannot do it alone, which is exactly
   why a "post-quantum mode" switch in a wallet would be dishonest.

## Not solved

- No post-quantum wallet exists here, and none can exist on XMR or ZEC until
  those networks carry the primitives.
- The harvest-now-decrypt-later exposure of already-recorded chain data is not
  mitigated by anything in this repository.
- Key migration is described, not implemented, and it cannot be implemented in a
  wallet alone.
