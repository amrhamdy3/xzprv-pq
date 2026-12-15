# Claim traceability

Every claim in `README.md` and `docs/quantum-readiness.md`, and where it comes
from. A claim with no file, test or measurement behind it is marked **unproven**
rather than left standing.

| claim | source of truth |
| --- | --- |
| the KEM combines X25519 and ML-KEM-768 shared secrets, both ciphertexts and both public keys into one transcript | `xzprv_pq/hybrid.py` (`_combine`, `kem_encapsulate`, `kem_decapsulate`); `docs/spec.md` §3; `test_the_combined_secret_binds_the_post_quantum_public_key`, `test_the_combiner_uses_the_kem_label_and_length_prefixes` |
| the ML-KEM shared secret is load-bearing in that transcript | `mutations.md` row 1 is killed by `test_the_published_ciphertext_decapsulates_to_the_published_secret`: with the secret removed, the published ciphertext no longer decapsulates to the published secret |
| the signature requires both halves | `xzprv_pq/hybrid.py` (`verify`); `test_a_tampered_post_quantum_signature_fails`, `test_a_tampered_classical_signature_fails`, `test_one_good_half_is_not_enough`, `test_the_other_half_alone_is_not_enough` |
| a spliced composite key is refused | `test_a_spliced_composite_key_does_not_verify`; killed mutation row "drop both public keys from the signed digest" |
| the signature is bound to a FIPS 204 context string | `xzprv_pq/hybrid.py` (`sign`, `verify`, `DEFAULT_CONTEXT`); `test_a_signature_under_one_context_does_not_verify_under_another`, `test_the_published_signature_fails_under_another_context` |
| composite values have one canonical encoding and parsers reject everything else | `xzprv_pq/encoding.py`; `tests/test_encoding.py` (ten refusal tests); `docs/spec.md` §2 |
| about 10 ms to sign and 0.3 ms to verify | `bench.py`, median of 200 rounds after warmup; the table in `README.md` is that run |
| the encoded sizes are 1,230 / 1,134 / 1,998 / 3,387 bytes | `encoding.py` `COMPONENT_LENGTHS`; `test_the_encoded_sizes_are_the_published_ones`; `hybrid.sizes()` reports both raw and encoded |
| 3,373-byte signature, 1,216-byte KEM public key, 1,120-byte ciphertext | `hybrid.sizes()`, `bench.py`, `vectors.json` `sizes` |
| a sealed backup opens only with both halves of the key agreement | `xzprv_pq/vault.py` (`open`); `test_a_rewritten_classical_half_does_not_open`, which drives it with the attacker's X25519 secret in hand; the demo's tenth check |
| a changed byte anywhere in a sealed container is refused | `xzprv_pq/vault.py` (`parse_header`, then the AEAD); `tests/test_vault.py`, fourteen refusal tests covering the ciphertext, the tag, the nonce, the kind, truncation, the magic, the version, the algorithm identifiers, the recipient key and a relabelled header |
| a sealed container costs 2,412 bytes over the file it carries | `vault.overhead_bytes()`; `test_the_overhead_is_the_documented_constant`; `docs/vault.md` section 3 |
| ML-KEM adds nothing to a passphrase-encrypted file | `xzprv_pq/vault.py` module docstring and `docs/vault.md` section 1: the gain is specific to a backup sealed to a public key, and the module does not implement a passphrase path at all |
| it is not wired to any wallet key, seed, address or transaction | nothing in the public XZprv repository imports this package; `make security` scans for secrets |
| the primitives come from pqcrypto 1.0.0 and cryptography 51.0.1 | `pyproject.toml`; the pqcrypto wheel hash is recorded in `docs/quantum-readiness.md` |
| the pinned wheel implements ML-KEM-768 and not an older Kyber draft | the package's own identification: `ALGORITHM == "MlKem768"` and the FIPS 203 sizes. Sizes alone cannot distinguish the two, which the note says |
| NU8 is active on public testnet with Bonsai signatures under ZIP 280 | <https://zfnd.org/nu8-update/>, 11 December 2026, read directly; `docs/quantum-readiness.md` |
| NU8 activates on mainnet at block 3,685,000, expected around 03:15 UTC on 17 December 2026 | zcash/zips pull request 1569, merged 2026-12-13T23:41:19Z, read through the GitHub API; `docs/quantum-readiness.md` |
| the post-quantum public half is bound into the KEM transcript by a direct test; the classical half is bound too but proven only by the conformance vector | `test_the_combined_secret_binds_the_post_quantum_public_key`; `test_the_published_ciphertext_decapsulates_to_the_published_secret` (the API cannot separate the classical half from the secret that derives it) |
| the signature binds both public keys | `test_a_spliced_composite_key_does_not_verify`, `test_the_signed_digest_binds_the_keys_and_the_message` |
| every mutation in `mutations.md` is killed by the test named for it | `mutations.py`, whose output is that table verbatim, and which refuses to run if the unmutated suite is not green |
| a fresh subaddress per receipt reduces linkability from reuse | `xzprv/live/xmr_subaddress.py` in the public repository; `evidence/subaddress-recovery.json` |
| subaddresses do not mitigate harvest-now-decrypt-later | stated as a limit, not a claim of protection; `docs/quantum-readiness.md` |
| the view-key and address warnings exist and are tested | `xzprv/exposure.py` and `tests/test_exposure.py` in the public repository |
| nothing here is audited | no audit exists; this table is the closest thing to a claim register |

## What is not claimed anywhere

Production readiness, a post-quantum wallet, protection of already-recorded chain
data, or that a composite key is a certified identity.
