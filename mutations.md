# Mutation evidence

Each row breaks one security property on purpose in a copy of the tree and runs
the whole suite there. A mutation that no test kills is a property this
repository does not verify, and it is listed as unproven rather than claimed.
Regenerate with `python3 mutations.py`.

| mutation | result | test that killed it |
| --- | --- | --- |
| drop the post-quantum shared secret from the KEM combiner | SURVIVED | - |
| drop both public keys from the KEM combiner | killed | test_the_combined_secret_binds_the_post_quantum_public_key |
| drop both public keys from the signed digest | killed | test_the_signed_digest_binds_the_keys_and_the_message |
| skip the post-quantum signature half | killed | test_a_tampered_post_quantum_signature_fails |
| skip the classical signature half | killed | test_a_different_message_fails |
| remove the length prefixes from the combiner | killed | test_the_combiner_uses_the_kem_label_and_length_prefixes |
| swap the combiner's domain label | killed | test_the_combiner_uses_the_kem_label_and_length_prefixes |
| degrade the combiner to the classical half alone | killed | test_the_combiner_uses_the_kem_label_and_length_prefixes |

## Unproven

One mutation survived, and the reason matters:

- **Dropping the ML-KEM shared secret from the KEM combiner.** The ML-KEM
  ciphertext is already in the same transcript, so tampering with the ciphertext
  changes the digest whether or not the shared secret is there, and every test
  that tampers with the ciphertext still passes. No honest test can separate the
  two inputs, because the ciphertext determines the secret. The shared secret is
  in the combiner because the CFRG construction puts it there, not because a
  test here proves it is load-bearing.

The length-prefix and domain-label mutations are killed by construction tests
that recompute the expected digest from the published layout, so those are
pinned rather than merely exercised.
