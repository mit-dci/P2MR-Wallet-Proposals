```
  BIP: ?
  Title: secp521r1 Key Derivation Profile
  Authors: TODO
  Status: Draft
  Type: Specification
  Assigned: ?
  License: CC0-1.0 OR MIT
```

## Abstract

This document defines a signing profile for keys derived on the secp521r1 curve, also known as P-521.

## Specification

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT", and "MAY" are to be interpreted as described in RFC 2119.

### Notation

This document uses the notation, constants, and encodings of BIP-??? (Schnorr Signatures for secp521r1), including the definitions of *n*, *G*, *int_from_bytes*, *scalar_to_bytes*, *scalar_from_bytes_nonzero_checked*, *point_to_bytes*, *point_from_bytes*, *is_infinite*, and *PubKey*.

- *I* refers to the *n_key* or *n_tweak* bytes read from the cXOF defined in BIP-??? (key derivation).

### Profile

| Field | Value |
| --- | --- |
| *alg_id* | 0x00000000 |
| *n_key* | 66 |
| *len_sk* | 66, the length of the serialized secret key |
| *len_pk* | 66, the length of the serialized public key |
| *ToKey(I)* | Defined in [ToKey](#tokey) |
| *PublicKey(sk)* | Defined in [PublicKey](#publickey) |

The profile has unhardened support.

| Field | Value |
| --- | --- |
| *n_tweak* | 66 |
| *TweakSecret(sk_par, I)* | Defined in [TweakSecret](#tweaksecret) |
| *TweakPublic(pk_par, I)* | Defined in [TweakPublic](#tweakpublic) |

Both public and secret key encoding include the header byte and are 66 bytes.

*ToKey*, *TweakSecret* and *TweakPublic* fail with probability below *2<sup>-262</sup>* per call.
An implementation MUST abort derivation if one of them fails.[^abort-on-failure]

### ToKey

Input:

- The pseudo random bytes *I*: a 66-byte array

The algorithm *ToKey(I)* is defined as:

- Let *d = int_from_bytes(I) mod 2<sup>521</sup>*; fail if *d = 0* or *d ≥ n*.
- Return *scalar_to_bytes(d)*.

### PublicKey

This function computes a public key from a secret key.

Input:

- The secret key *sk*: a 66-byte array

The algorithm *PublicKey(sk)* is defined as:

- Let *pk = PubKey(sk)*; fail if that fails.
- Return *pk*.

### TweakSecret

This function computes a child secret key from a parent secret key and pseudo random bytes read from the cXOF.

Input:

- The parent secret key *sk_par*: a 66-byte array
- The pseudo random bytes *I*: a 66-byte array

The algorithm *TweakSecret(sk_par, I)* is defined as:

- Let *d = scalar_from_bytes_nonzero_checked(sk_par)*; fail if that fails.
- Let *t = int_from_bytes(I) mod 2<sup>521</sup>*; fail if *t ≥ n* or *t = 0*.
- Let *d' = (d + t) mod n*; fail if *d' = 0*.
- Return *scalar_to_bytes(d')*.

### TweakPublic

This function computes a child public key from a parent public key and pseudo random bytes read from the cXOF.

Input:

- The parent public key *pk_par*: a 66-byte array
- The pseudo random bytes *I*: a 66-byte array

The algorithm *TweakPublic(pk_par, I)* is defined as:

- Let *P = point_from_bytes(pk_par)*; fail if that fails.
- Let *t = int_from_bytes(I) mod 2<sup>521</sup>*; fail if *t ≥ n* or *t = 0*.
- Let *Q = P + t⋅G*; fail if *is_infinite(Q)*.
- Return *point_to_bytes(Q)*.

## Test Vectors

TODO

## Reference Implementation

TODO

## Footnotes

[^abort-on-failure]: **Why abort instead of skipping to the next index?**  
    The internal functions fail only if *t ≥ n*, with probability ≈ *2<sup>-262</sup>*, or if the result is 0, with probability ≈ *2<sup>-521</sup>*.
    These probabilities are negligible.
