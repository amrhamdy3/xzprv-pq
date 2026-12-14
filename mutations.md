# Mutation evidence

Each row breaks one security property on purpose in a copy of the tree and runs
the whole suite there. The harness refuses to run at all if the unmutated suite
is not green, so a mutation that "fails" cannot be a pre-existing failure.
Regenerate with `python3 mutations.py`; this table is that output.

| mutation | result | test that killed it |
| --- | --- | --- |
| drop the post-quantum shared secret from the KEM combiner | killed | test_the_published_ciphertext_decapsulates_to_the_published_secret |
| drop both public keys from the KEM combiner | killed | test_the_combined_secret_binds_the_post_quantum_public_key |
| drop both public keys from the signed digest | killed | test_the_signed_digest_binds_the_keys_and_the_message |
| skip the post-quantum signature half | killed | test_a_tampered_post_quantum_signature_fails |
| skip the classical signature half | killed | test_a_signature_under_one_context_does_not_verify_under_another |
| remove the length prefixes from the combiner | killed | test_the_combiner_uses_the_kem_label_and_length_prefixes |
| swap the combiner's domain label | killed | test_the_combiner_uses_the_kem_label_and_length_prefixes |
| degrade the combiner to the classical half alone | killed | test_the_combiner_uses_the_kem_label_and_length_prefixes |

All 8 mutations are killed. No property in this table is
claimed without a test that dies when it is broken.

Two mutations are worth reading twice. Dropping the ML-KEM shared secret from
the combiner is caught by the conformance vector, because the published
ciphertext no longer decapsulates to the published secret. Skipping the
classical signature half is caught by the context test, because the classical
half is what binds the context inside the digest.
