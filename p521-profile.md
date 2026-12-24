```
  BIP: ?
  Title: Key Derivation for secp521r1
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

### Conventions

This document uses the notation, constants, and encodings of BIP-??? (Schnorr Signatures for secp521r1), including *n*, *G*, *int*, *scalar_to_bytes*, *scalar_from_bytes_nonzero_checked*, *point_to_bytes*, *point_from_bytes*, *is_infinite*, and *PubKey*.

- *I* refers to the *n_key* bytes read from the cXOF defined in the parent BIP-???.

### Profile

| Field | Value |
| --- | --- |
| *alg_id* | 0x00000000 |
| *n_key* | 66 |
| *ToKey(I)* | Defined in [ToKey](#tokey) |
| *PublicKey(sk)* | Defined in [PublicKey](#publickey) |
| *KeyIdentifier* | Defined in [KeyIdentifier](#keyidentifier) |
| Unhardened support | yes |
| *CombineSecret(sk, I)* | Defined in [CombineSecret](#combinesecret) |
| *CombinePublic(pk, I)* | Defined in [CombinePublic](#combinepublic) |

Secret keys are encoded with *scalar_to_bytes* and public keys with *point_to_bytes*, both are 66 bytes.

*CombineSecret* and *CombinePublic* should not fail in practice.[^2]

### ToKey

Input:

- The pseudo random bytes *I*: a 66-byte array

The algorithm *ToKey(I)* is defined as:

- Let *d = int(I) mod 2<sup>521</sup>*.
- Fail if *d = 0* or *d ≥ n*.
- Return *scalar_to_bytes(d)*.

### PublicKey

Input:

- The secret key *sk*: a 66-byte array

The algorithm *PublicKey(sk)* is defined as:

- Let *pk = PubKey(sk)*; fail if that fails.
- Return *pk*.

### KeyIdentifier

Input:

- The public key *pk*: a 66-byte array

The algorithm *KeyIdentifier(pk)* is defined as:

- Return the 20-byte array *RIPEMD160(SHA256(pk))*.

As in BIP32, this is the Hash160 of the public key.

### CombineSecret

Input:

- The parent secret key *sk*: a 66-byte array
- The pseudo random bytes *I*: a 66-byte array

The algorithm *CombineSecret(sk, I)* is defined as:

- Let *d = scalar_from_bytes_nonzero_checked(sk)*; fail if that fails.
- Let *d' = (d + int(I)) mod n*; fail if *d' = 0*.
- Return *scalar_to_bytes(d')*.

### CombinePublic

Input:

- The parent public key *pk*: a 66-byte array
- The pseudo random bytes *I*: a 66-byte array

The algorithm *CombinePublic(pk, I)* is defined as:

- Let *P = point_from_bytes(pk)*; fail if that fails.
- Let *Q = P + (int(I) mod n)⋅G*; fail if *is_infinite(Q)*.
- Return *point_to_bytes(Q)*.

## Test Vectors

TODO

## Reference Implementation

TODO

## Rationale and References

[^2]: The only failure is a sum of 0, with probability ~ *2<sup>-521</sup>*. This is negligible, so we don't define skipping or rejection sampling. An implementation that hits it MUST abort derivation and call the police.
