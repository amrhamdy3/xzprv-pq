# Mutation evidence

Each row breaks one security property on purpose in a copy of the tree and runs
the whole suite there. Every mutation names the test that must die, and the
harness reports "killed" only when that named test is among the failures; a
mutation that trips some other test is reported separately. The harness also
refuses to run if the unmutated suite is not green.

Regenerate with `python3 mutations.py`. This table is that output, pasted
verbatim.

| mutation | result | test that killed it |
| --- | --- | --- |
| drop the post-quantum shared secret from the KEM combiner | killed | test_the_published_ciphertext_decapsulates_to_the_published_secret |
| drop both public keys from the KEM combiner | killed | test_the_published_ciphertext_decapsulates_to_the_published_secret |
| drop both public keys from the signed digest | killed | test_the_signed_digest_binds_the_keys_and_the_message |
| skip the post-quantum signature half | killed | test_a_tampered_post_quantum_signature_fails |
| skip the classical signature half | killed | test_a_tampered_classical_signature_fails |
| remove the length prefixes from the combiner | killed | test_the_combiner_uses_the_kem_label_and_length_prefixes |
| swap the combiner's domain label | killed | test_the_combiner_uses_the_kem_label_and_length_prefixes |
| degrade the combiner to the classical half alone | killed | test_the_combiner_uses_the_kem_label_and_length_prefixes |
| trust the stored KEM post-quantum public half instead of checking it | killed | test_a_stored_kem_post_quantum_public_key_that_does_not_match_is_refused |
| trust the stored signing post-quantum public half instead of checking it | killed | test_a_stored_signing_post_quantum_public_key_that_does_not_match_is_refused |
| accept a falsy verifier return as success | killed | test_every_falsy_verifier_return_is_a_refusal |
| pass a bytearray context straight to the library | killed | test_a_bytearray_context_signs_and_verifies_like_bytes |
| remove the algorithm-identifier check in the parser | killed | test_a_relabelled_component_is_refused |
| remove the type-byte check in the parser | killed | test_a_blob_with_the_wrong_type_byte_is_refused_even_when_its_lengths_fit |
| remove the ML-KEM coefficient check | killed | test_a_coefficient_at_the_modulus_is_refused |
| remove the all-zero checks on an ML-KEM public key | killed | test_an_all_zero_key_is_refused |
| remove the all-zero seed check on an ML-KEM public key | killed | test_an_all_zero_seed_is_refused |
| accept an all-zero post-quantum half at encapsulation | killed | test_encapsulating_to_an_all_zero_post_quantum_half_is_refused |
| let to_bytes() serialise a half of the wrong length | killed | test_a_signature_with_an_empty_half_does_not_serialise |
| index the component-length table without a guard | killed | test_an_unknown_algorithm_identifier_is_a_value_error |
| swallow every exception in the demo's KEM tamper check again | killed | test_an_unexpected_error_is_not_swallowed_as_a_refusal |

All 21 mutations are killed by the test named for them.

Two rows are worth reading twice. Dropping the ML-KEM shared secret from the
combiner, or dropping both public keys, is caught by the conformance vector: the
published ciphertext no longer decapsulates to the published secret. That is why
the vector is worth having even though it is generated from this implementation.
Skipping the classical signature half makes `verify` return True outright, so the
tampered-classical and one-good-half tests fail rather than error.

Four rows exist because the mutation survived the suite before this change. The
algorithm-identifier check in the parser had no test behind it at all:
`test_a_relabelled_component_is_refused` wrote to bytes 1 and 2, which are the
type byte and half the algorithm field, so the type check refused the blob and
the algorithm check was never reached. The type-byte check looked like the thing
that stopped a signature being read as a key, and was not: every pair of the four
types already differs in component lengths, so it took a blob that relabels a
ciphertext as a public key with lengths that fit to give that check a test of its
own. The verifier's falsy contract was tested for `False` alone, so a mutation
that accepted `0` and `b""` as success passed everything. And the demo's two KEM
tamper checks caught every exception, so a decapsulation that raised on every
call still printed PASS for both of them; `tests/test_demo.py` now holds that.

The last two rows are about the Python objects rather than the wire format.
`to_bytes()` used to concatenate whatever the two halves were, so a signature
with a valid classical half and an empty post-quantum half serialised to a
64-byte prefix of a valid signature; it now refuses a half of the wrong length,
which is the same rule the canonical encoding already applied. And an unknown
algorithm identifier reaching the encoder raised `KeyError` rather than the
`ValueError` this module documents for anything non-canonical.
