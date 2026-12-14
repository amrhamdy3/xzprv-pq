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

Zcash is further along than most summaries suggest, and Monero is not.

Zcash: **NU8 is active on public testnet** as of 11 December 2026, and it carries
the first post-quantum protection on the network, as set out in ZIP 280: a new
transparent address type secured by the hash-based Bonsai signature scheme, so
holding funds there does not depend on elliptic curves; version 7 transactions
with an extensible format; and Sapling closed to new funds. The mainnet activation height
is now set: ZIP 280 was updated on 13 December 2026 (zcash/zips PR 1569) to
activate NU8 at block **3,685,000**, expected around 03:15 UTC on 17 December
2026 at the 25-second target spacing. I checked that against the merged pull
request, not against a summary. Anyone reading this later should check the foundation's own
update rather than trusting this paragraph:
<https://zfnd.org/nu8-update/>.

Monero: no post-quantum signatures or key exchange are activated, and the work is
published through the project's own channels rather than a vendor claim. Anyone
building on top of either network should read those sources directly:

- Monero: <https://www.getmonero.org> and the repository
  <https://github.com/monero-project/monero> (the research side is published by
  the Monero Research Lab).
- Zcash: <https://zips.z.cash> and the repository
  <https://github.com/zcash/zips> for proposals (ZIP 280 is the NU8 one), plus
  <https://github.com/zcash/zcash> for implementation.

On Monero the work in flight (ring-signature replacements and shielded-pool
changes) is privacy work rather than post-quantum work. On Zcash that separation
no longer holds: NU8 is post-quantum work, and it closes Sapling to new funds
precisely to move users toward pools built for the post-quantum path.

## What the prototype does, and what its tests cover

This private `xzprv-pq` repository builds and measures the two primitives a post-quantum wallet path
needs, with the property that matters most, stated exactly: **the signature fails
closed if either half fails** - one good half is never enough - while **the KEM
does not fail closed**: a tampered ciphertext yields a different secret with no
error signal, so a protocol built on it has to confirm the secret before it
treats a handshake as complete. The KEM combines X25519 and ML-KEM-768 shared secrets and
both ciphertexts and both public keys into one transcript hash, which is the
CFRG hybrid-KEM / X-Wing shape: the secret is bound to that encapsulation, not
only to the keys. The signature requires both Ed25519 and ML-DSA-65 to verify.
The tests cover the case that matters most in both directions: a signature whose
classical half is valid and whose post-quantum half is not must be refused, and
so must the mirror image, and both are.

It also measures the cost honestly: about 10 ms to sign and 0.3 ms to verify
(median of 200 rounds on the machine this was written on). On the wire, in the
canonical encoding this specification defines, a signature is 3,387 bytes, a KEM
public key 1,230, a ciphertext 1,134 and a signing public key 1,998; the raw
component sums are 3,373, 1,216, 1,120 and 1,984, and the difference is the
version, type, algorithm and length bytes that make the value self-describing.

The specification is `docs/spec.md`, the conformance vectors are `vectors.json`,
the mutation evidence is `mutations.md`, and `docs/traceability.md` maps every
claim in this note to a file, a test or a measurement.

## What it does not do

- It does not make XMR or ZEC post-quantum. Neither chain would accept these
  signatures, and no address format in either network carries them.
- - Verification proves each half for the pair it is handed, which is not proof
  that the pair is one identity. A composite public key must be certified as a
  unit, bound into an address or a signed statement naming both halves; this
  prototype has no such encoding, so a wallet adopting it would need one.
- It is not wired to any wallet key, seed, address or transaction. It cannot
  spend, sign for, or read a wallet.
- The primitives come from `pqcrypto` 1.0.0 (Backbone Technologies,
  <https://github.com/backbone-hq/pqcrypto>, wheel SHA256
  `7068532dbc1225a9d668d59940bd96dc13f40175a757b2e31c69aa697781f4d0`) and
  `cryptography` 51.0.1, with the versions pinned (the wheel hash is recorded
  above, not a hash of every dependency). The `ml_kem_768` module identifies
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

1. **A fresh subaddress per receipt instead of address reuse.** This reduces
   linkability from reuse: one key compromise cannot retroactively join payments
   that were never sent to the same address. It does **not** mitigate
   harvest-now-decrypt-later, because the chain data is already recorded and a
   future attacker reads it regardless of how many addresses were used.
   Implemented and proven on a local RingCT chain in `xzprv/live/xmr_subaddress.py`,
   with the run recorded in `evidence/subaddress-recovery.json`: a second wallet
   pays into a derived address, the wallet is restored from its seed, and the
   recovered wallet must derive the same subaddress set with the same balance
   behind each address.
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
