# Claim traceability

Every claim in `README.md` and `docs/quantum-readiness.md`, and where it comes
from. A claim with no file, test or measurement behind it is marked **unproven**
rather than left standing.

| claim | source of truth |
| --- | --- |
| the KEM combines X25519 and ML-KEM-768 shared secrets, both ciphertexts and both public keys into one transcript | `xzprv_pq/hybrid.py` (`_combine`, `kem_encapsulate`, `kem_decapsulate`); `docs/spec.md` §3; `test_the_combiner_covers_both_public_keys`, `test_the_combiner_uses_the_kem_label_and_length_prefixes` |
| the ML-KEM shared secret is load-bearing in that transcript | `mutations.md` row 1 is killed by `test_the_published_ciphertext_decapsulates_to_the_published_secret`: with the secret removed, the published ciphertext no longer decapsulates to the published secret |
| the signature requires both halves | `xzprv_pq/hybrid.py` (`verify`); `test_a_tampered_post_quantum_signature_fails`, `test_a_tampered_classical_signature_fails`, `test_one_good_half_is_not_enough`, `test_the_other_half_alone_is_not_enough` |
| a spliced composite key is refused | `test_a_spliced_composite_key_does_not_verify`; killed mutation row "drop both public keys from the signed digest" |
| the signature is bound to a FIPS 204 context string | `xzprv_pq/hybrid.py` (`sign`, `verify`, `DEFAULT_CONTEXT`); `test_a_signature_under_one_context_does_not_verify_under_another`, `test_the_published_signature_fails_under_another_context` |
| composite values have one canonical encoding and parsers reject everything else | `xzprv_pq/encoding.py`; `tests/test_encoding.py` (eleven refusal tests in `RefusalTests`, five more in `PostQuantumCanonicalTests`); `docs/spec.md` §2 |
| about 10 ms to sign and 0.3 ms to verify | `bench.py`, median of 200 rounds after warmup; the table in `README.md` is that run |
| the encoded sizes are 1,230 / 1,134 / 1,998 / 3,387 bytes | `encoding.py` `COMPONENT_LENGTHS`; `test_the_encoded_sizes_are_the_published_ones`; `hybrid.sizes()` reports both raw and encoded |
| 3,373-byte signature, 1,216-byte KEM public key, 1,120-byte ciphertext | `hybrid.sizes()`, `bench.py`, `vectors.json` `sizes` |
| it is not wired to any wallet key, seed, address or transaction | nothing in the public XZprv repository imports this package; `make security` scans for secrets |
| the primitives come from pqcrypto 1.0.0 and cryptography 51.0.1 | `pyproject.toml`; the pqcrypto wheel hash is recorded in `docs/quantum-readiness.md` |
| the pinned wheel implements ML-KEM-768 and not an older Kyber draft | the package's own identification: `ALGORITHM == "MlKem768"` and the FIPS 203 sizes. Sizes alone cannot distinguish the two, which the note says |
| both public keys are bound into the KEM transcript | `test_the_combiner_covers_both_public_keys` pins it over the combiner directly; `test_the_published_ciphertext_decapsulates_to_the_published_secret` pins the whole six-part transcript end to end |
| the classical public key's place in the transcript is not proven by a direct test | limitation, stated: the half is derived from the classical secret and cannot be varied on its own through this API, so `test_the_combined_secret_binds_the_classical_public_key` shows only that a different classical secret gives a different secret. The conformance vector is the evidence for the binding |
| a secret key whose stored public half is not its own is refused rather than used | `xzprv_pq/hybrid.py` (`_ml_kem_public_inside`, `_ml_dsa_public_digest`, `_check_signing_public_matches`); `test_a_stored_kem_post_quantum_public_key_that_does_not_match_is_refused`, `test_a_stored_signing_post_quantum_public_key_that_does_not_match_is_refused`, `test_a_stored_classical_public_key_that_does_not_match_is_refused`; `docs/spec.md` §5 |
| a post-quantum public half that key generation could not have produced is a parse error, and an all-zero one is refused at encapsulation too | `xzprv_pq/encoding.py` (`_check_ml_kem_public`); `tests/test_encoding.py` (`PostQuantumCanonicalTests`); `hybrid.kem_encapsulate`; `test_encapsulating_to_an_all_zero_post_quantum_half_is_refused`; `docs/spec.md` §2 and §5 |
| the verifier refuses every falsy return from the library and accepts only the two documented successes | `hybrid.verify`; `test_every_falsy_verifier_return_is_a_refusal`, `test_the_two_documented_success_returns_are_accepted` |
| the demo's own checks fail on a bug instead of passing on it | `tests/test_demo.py`; `xzprv_pq/demo.py` (`check_kem_tamper`, `check_kem_ciphertext_splice` catch `ValueError` only) |
| the vectors are generated from this implementation, so they catch drift and not intent | `vectors.py`; stated as a limit in `docs/spec.md` §7 |
| the signature binds both public keys | `test_a_spliced_composite_key_does_not_verify`, `test_the_signed_digest_binds_the_keys_and_the_message` |
| every mutation in `mutations.md` is killed by the test named for it | `mutations.py`, whose output is that table verbatim, and which refuses to run if the unmutated suite is not green |
| a fresh subaddress per receipt reduces linkability from reuse | `xzprv/live/xmr_subaddress.py` in the public repository; `evidence/subaddress-recovery.json` |
| subaddresses do not mitigate harvest-now-decrypt-later | stated as a limit, not a claim of protection; `docs/quantum-readiness.md` |
| the view-key and address warnings exist and are tested | `xzprv/exposure.py` and `tests/test_exposure.py` in the public repository |
| nothing here is audited | no audit exists; this table is the closest thing to a claim register |

## What is not claimed anywhere

Production readiness, a post-quantum wallet, protection of already-recorded chain
data, or that a composite key is a certified identity.
