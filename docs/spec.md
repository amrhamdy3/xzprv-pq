# XZprv hybrid primitives: version 1 specification

Enough to implement this from scratch and check it against `vectors.json`. Every
number here is fixed by `xzprv_pq/encoding.py` and `xzprv_pq/hybrid.py`, and every
vector is checked by `tests/test_vectors.py`.

Status: experimental, not audited, not a wallet. See `docs/quantum-readiness.md`.

## 1. Algorithms

| role | algorithm | identifier | sizes |
| --- | --- | --- | --- |
| key agreement, classical | X25519 | `0x0001` | public 32, secret 32 |
| key agreement, post-quantum | ML-KEM-768 | `0x0002` | public 1184, secret 2400, ciphertext 1088, shared secret 32 |
| signature, classical | Ed25519 | `0x0010` | public 32, secret 32, signature 64 |
| signature, post-quantum | ML-DSA-65 | `0x0011` | public 1952, secret 4032, signature 3309 |

Identifiers are part of the encoding and are not negotiable at parse time.

## 2. Encodings

All integers are big-endian. `version` is `0x01`.

```
composite = version(1) | alg(2) per component | (length(4) | bytes) per component
```

| value | components, in order |
| --- | --- |
| KEM public key | X25519 public, ML-KEM-768 public |
| KEM ciphertext | X25519 ephemeral public, ML-KEM-768 ciphertext |
| signing public key | Ed25519 public, ML-DSA-65 public |
| signature | Ed25519 signature, ML-DSA-65 signature |

A parser MUST reject: an unknown version; a component whose algorithm identifier
is not the one this table names for that position; a zero-length component; a
length prefix that runs past the end; a blob too short to hold the header; and
any trailing byte after the last component. There is exactly one valid encoding
of a given composite value.

## 3. Key agreement transcript

```
label_kem = "xzprv-pq-hybrid-kem-v1"
transcript = H( label_kem | len(ss_classical) | ss_classical
                          | len(ss_pq)        | ss_pq
                          | len(ct_classical)  | ct_classical
                          | len(ct_pq)         | ct_pq
                          | len(pk_classical)  | pk_classical
                          | len(pk_pq)         | pk_pq )
```

- `H` is SHA-256.
- `len(x)` is the byte length of `x` as a 4-byte big-endian integer.
- `ss_classical` is the X25519 shared secret; `ss_pq` is the ML-KEM shared
  secret; the ciphertexts and the static public keys are the ones above.
- The output is the 32-byte combined secret. Both sides compute it over the same
  six components; the decapsulator keeps its ML-KEM public key with its secret
  key so that it can.

This is the CFRG hybrid-KEM / X-Wing shape: the secret is bound to the
encapsulation and to the pair of keys, not only to the keys.

## 4. Signature

```
label_sign = "xzprv-pq-hybrid-sign-v1"
context    = the FIPS 204 context string, default "xzprv-pq-v1"
digest     = H( label_sign | len(context) | context
                           | len(pk_classical) | pk_classical
                           | len(pk_pq)        | pk_pq
                           | len(message)      | message )

signature  = Ed25519(sk_classical, digest) | ML-DSA-65(sk_pq, digest, context)
```

Verification succeeds only when **both** halves verify over that digest, with
that context. One good half is not enough. Binding both public keys into the
digest is what refuses a spliced composite key; binding the context is what
stops a signature made for one purpose from being replayed in another.

ML-DSA signing is randomised in pqcrypto 1.0.0, so signature bytes are not
reproducible; verification is. Ed25519 signing is deterministic.

## 5. Failure behaviour

- Decapsulation of a tampered ciphertext returns a different secret (ML-KEM's
  implicit rejection) or raises `ValueError`; it never returns the sender's
  secret.
- Verification returns `False` for a bad signature, a wrong key, a wrong
  message, a wrong context, or a malformed length. A library that raises
  `InvalidSignatureError` is also treated as a refusal.
- Encoding and decoding raise `ValueError` on anything that is not canonical.
- Nothing in this specification returns a partially valid result.

## 6. Security assumptions

1. X25519, ML-KEM-768, Ed25519 and ML-DSA-65 are as secure as their
   specifications claim, and the libraries implementing them here are correct.
2. SHA-256 is collision resistant and preimage resistant.
3. The composite public key is certified as a unit by whatever carries it: an
   address, a certificate or a signed statement naming both halves. **This
   specification defines no such certification.** Without one, an attacker can
   present a pair of halves as one identity, and the primitives cannot detect it.
4. Secret material is held in ordinary process memory. Python cannot zeroize, so
   a real deployment needs an implementation that can.

## 7. Test vectors

`vectors.json` carries fixed inputs and expected outputs: canonical encodings,
the transcript digest for fixed parts, one real KEM encapsulation with the secret
it produced, and one real signature with the digest it was made over.
`tests/test_vectors.py` checks each of them.
