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
both public keys into one transcript hash; the signature requires both Ed25519
and ML-DSA-65 to verify. The tests include the case that matters most: a
signature where the classical half is valid and the post-quantum half is not
must be refused, and it is.

It also measures the cost honestly: about 7 ms and 3.4 kB per signature, 1.2 kB
per KEM public key, 1.1 kB per ciphertext.

## What it does not do

- It does not make XMR or ZEC post-quantum. Neither chain would accept these
  signatures, and no address format in either network carries them.
- It is not wired to any wallet key, seed, address or transaction. It cannot
  spend, sign for, or read a wallet.
- The primitives come from `pqcrypto` 1.0.0 (wheel SHA256
  `7068532dbc1225a9d668d59940bd96dc13f40175a757b2e31c69aa697781f4d0`) and
  `cryptography` 51.0.1, pinned exactly. Using a library is not the same as an
  audited wallet implementation, and this prototype has not been audited.
- It says nothing about the size of the privacy exposure described above: the
  chain data already recorded stays exposed to a future quantum attacker
  whatever this code does.

## Mitigations this project can actually enforce today

These live in the public XZprv repository, are tested, and are the honest
answers available now:

1. **A fresh subaddress per receipt instead of address reuse.** Implemented and
   proven on a local RingCT chain: a second wallet pays into a derived address,
   the wallet is restored from its seed, and the recovered wallet must derive the
   same subaddress set with the same balance behind each address. Reuse is what
   makes a single key compromise retroactively link everything.
2. **Warnings when a view key or an address would be exposed.** A view key
   discloses every payment and balance to whoever holds it; the wallet should say
   so before it is shared, and this is a documented requirement rather than a
   silent behaviour.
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
