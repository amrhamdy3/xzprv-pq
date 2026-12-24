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

All integers are big-endian.

```
composite = version(1) | type(1) | (alg(2) | length(4) | bytes) per component
```

`version` is `0x01`. `type` is `0x01` KEM public key, `0x02` KEM ciphertext,
`0x03` signing public key, `0x04` signature. The type byte is not decoration: a
signature and a signing public key use the same two algorithm identifiers, so
without it one parses as the other.

| value | components, in order |
| --- | --- |
| KEM public key | X25519 public, ML-KEM-768 public |
| KEM ciphertext | X25519 ephemeral public, ML-KEM-768 ciphertext |
| signing public key | Ed25519 public, ML-DSA-65 public |
| signature | Ed25519 signature, ML-DSA-65 signature |

Every component length is fixed by its algorithm and its type, and a parser MUST
check it:

| type | component lengths |
| --- | --- |
| KEM public key | 32, 1184 |
| KEM ciphertext | 32, 1088 |
| signing public key | 32, 1952 |
| signature | 64, 3309 |

Encoded sizes, which is what a caller transmits: KEM public key 1,230 bytes, KEM
ciphertext 1,134, signing public key 1,998, signature 3,387.

A parser MUST reject: an unknown version; an unknown or wrong type byte; a
component whose algorithm identifier is not the one this table names for that
position; a component whose length is not the one that identifier requires; a
zero-length component; a length prefix that runs past the end; a blob too short
to hold a component header; and any trailing byte after the last component.
There is exactly one valid encoding of a given composite value.

The KEM public key parser MUST also reject a post-quantum half that key
generation could not have produced: an encoded vector whose 12-bit coefficients
are not all below q = 3329, an all-zero vector, or an all-zero seed. The first
of those is the modulus check FIPS 203 describes, and without it two byte
strings decode to the same polynomial vector, which would make the
one-valid-encoding rule above false for that half. The encoder applies the same
three checks, so this implementation cannot emit such a key either. What none
of this proves is that the key belongs to anyone; that is the certification
problem in section 6.

**Secret keys are not encoded by this specification.** A composite secret key
would need its own type, its own length table and its own handling rules, and
publishing an encoding for secret material before it has one would invite
implementers to invent incompatible ones. If a later version defines one, it gets
a new version number.

`to_bytes()` on the Python objects is not a wire format and is not to be parsed.
It is the bare concatenation of the two components, with no version, type,
algorithm or length bytes, which is the form the size table and the test vectors
are written in. It refuses a component of the wrong length, so it cannot emit a
prefix of a valid value for a reader that splits at fixed offsets; the canonical
encoding above is the only form a caller may transmit or parse.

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

The assumption under it, stated rather than implied: the combined secret is
pseudorandom as long as at least one of the two halves is IND-CCA secure and
SHA-256 behaves as a pseudorandom function over this transcript. **No proof is
offered for this exact layout.** It follows the published construction closely
enough that the published analyses are the place to look, and an implementer
should treat that as the open question it is.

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

- **The signature fails closed.** Verification returns `False` for a bad
  signature, a wrong key, a wrong message, a wrong context, or a malformed
  length. A library that raises `InvalidSignatureError` is also a refusal, and a
  falsy return such as `0` or `False` is a refusal. Only `None` or `True` from
  the post-quantum verifier counts as success.
- **The KEM does not fail closed, and a caller must not read its output as
  success.** ML-KEM uses implicit rejection: decapsulating a tampered ciphertext
  returns a pseudorandom secret rather than raising, and the combined secret
  simply differs from the sender's. There is no error signal to check. A protocol
  built on this must confirm the secret out of band - a key confirmation message,
  or a check value in the first authenticated message - or it will treat a
  tampered handshake as a completed one. That confirmation has to be bound to the
  transcript and to both identities, or a confirmation replayed from another
  session is itself a completed handshake.
- Encoding and decoding raise `ValueError` on anything that is not canonical.
- **A broken secret key is not a tampered message, and it does raise.**
  `kem_decapsulate` and `sign` check the stored public half against the copy
  carried inside the secret key: an ML-KEM-768 decapsulation key contains its own
  public key, and an ML-DSA-65 signing key contains `tr = H(pk, 64)`. A mismatch
  raises `ValueError`. Without that check the failure is silent: decapsulation
  returns a secret that can never match the sender's, and signing produces a
  signature that can never verify, with nothing raised to say why.
- **Encapsulation refuses an all-zero post-quantum half.** The classical half
  already fails closed on a low-order point; ML-KEM accepts any 1184-byte key,
  so the degenerate case is refused in `kem_encapsulate` too. The full
  canonicality check is at the parser, `decode_kem_public`, which is where bytes
  from elsewhere enter, and at the encoder.
- The context string is limited to 253 bytes, checked in both `sign` and
  `verify`, so the two cannot disagree about a truncated context. FIPS 204 allows
  255; the library this implementation calls refuses 254 and 255, so 253 is the
  most that can be honoured here and a different implementation may accept more.
- No function here returns a partially valid result; the KEM case above is a
  different secret, not a partial one.

## 6. Security assumptions

1. X25519, ML-KEM-768, Ed25519 and ML-DSA-65 are as secure as their
   specifications claim, and the libraries implementing them here are correct.
2. SHA-256 is collision resistant and preimage resistant.
3. The context string is agreed out of band and is the same on both sides; a
   verifier that guesses it accepts a signature meant for another purpose.
4. The composite public key is certified as a unit by whatever carries it: an
   address, a certificate or a signed statement naming both halves. **This
   specification defines no such certification.** Without one, an attacker can
   present a pair of halves as one identity, and the primitives cannot detect it.
5. Secret material is held in ordinary process memory. Python cannot zeroize, so
   a real deployment needs an implementation that can.

## 7. Test vectors

`vectors.json` carries fixed inputs and expected outputs: canonical encodings,
the transcript digest for fixed parts, one real KEM encapsulation with the secret
it produced, and one real signature with the digest it was made over.
`tests/test_vectors.py` checks each of them.

Those vectors are generated by `vectors.py` from this implementation, so they pin
behaviour against accidental change and they let another implementation compare
its output. They are not an independent check: changing the combiner and
regenerating the file leaves the conformance tests green. `mutations.md` is the
file that answers that, by breaking one property at a time and naming the test
that dies.
