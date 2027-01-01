```
  BIP: ?
  Layer: Applications
  Title: secp256k1 Key Derivation Profile
  Authors: Andrew Toth <andrewstoth@gmail.com>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: CC0-1.0 OR MIT
  Requires: 340, [BIP-MSKD]
```

## Abstract

This document defines a signing profile for keys derived on the secp256k1 curve using [BIP340] x-only public keys.

## Specification

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT", and "MAY" are to be interpreted as described in RFC 2119.

### Notation

This document uses the notation, constants, and encodings of [BIP340], including the definitions of *n*, *G*, *int*, *bytes*, *has_even_y*, *lift_x*, *is_infinite*, and *PubKey*.

- *I* refers to the *n_key* or *n_tweak* bytes read from the cXOF defined in [Multi-Scheme Key Derivation][MSKD].

### Profile

| Field | Value |
| --- | --- |
| *alg_id* | 0x00000001 (proposed) |
| *n_key* | 32 |
| *len_sk* | 32, the length of the serialized secret key |
| *len_pk* | 32, the length of the serialized public key |
| *ToKey(I)* | Defined in [ToKey](#tokey) |
| *PublicKey(sk)* | Defined in [PublicKey](#publickey) |

The profile has unhardened support.

| Field | Value |
| --- | --- |
| *n_tweak* | 32 |
| *TweakSecret(sk_par, I)* | Defined in [TweakSecret](#tweaksecret) |
| *TweakPublic(pk_par, I)* | Defined in [TweakPublic](#tweakpublic) |

A secret key *sk* is valid if *0 < int(sk) < n*.
A public key *pk* is valid if *lift_x(int(pk))* succeeds.

An implementation MUST abort derivation if any of the following functions fails.

### ToKey

Input:

- The pseudo random bytes *I*: a 32-byte array

The algorithm *ToKey(I)* is defined as:

- Let *d = int(I)*; fail if *d = 0* or *d ≥ n*.
- Return *I*.

### PublicKey

This function computes a public key from a secret key.

Input:

- The secret key *sk*: a 32-byte array

The algorithm *PublicKey(sk)* is defined as:

- Let *pk = PubKey(sk)*; fail if that fails.
- Return *pk*.

### TweakSecret

This function computes a child secret key from a parent secret key and pseudo random bytes read from the cXOF.

Input:

- The parent secret key *sk_par*: a 32-byte array
- The pseudo random bytes *I*: a 32-byte array

The algorithm *TweakSecret(sk_par, I)* is defined as:

- Let *d = int(sk_par)*; fail if *d = 0* or *d ≥ n*.
- If *has_even_y(d⋅G)* is false, set *d = n − d*.[^even-y]
- Let *t = int(I)*; fail if *t ≥ n* or *t = 0*.
- Let *d' = (d + t) mod n*; fail if *d' = 0*.
- Return *bytes(d')*.

### TweakPublic

This function computes a child public key from a parent public key and pseudo random bytes read from the cXOF.

Input:

- The parent public key *pk_par*: a 32-byte array
- The pseudo random bytes *I*: a 32-byte array

The algorithm *TweakPublic(pk_par, I)* is defined as:

- Let *P = lift_x(int(pk_par))*; fail if that fails.
- Let *t = int(I)*; fail if *t ≥ n* or *t = 0*.
- Let *Q = P + t⋅G*; fail if *is_infinite(Q)*.
- Return *bytes(Q)*.

## Test Vectors

These vectors start at the profile interface, after the cXOF.
Integers stand for their 32-byte big-endian encodings.

- For *sk_par = 1* or *n − 1* and *I = 1*, *TweakSecret* returns *2*.
  In both cases *TweakPublic(PublicKey(sk_par), I)* returns
  `c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5`.
- For *sk_par = 1* and *I = n − 1*, both tweaks fail.
- For *I = 0* or *I = n*, *ToKey* and both tweaks fail.

## Reference Implementation

TODO

## Footnotes

[^even-y]: **Why normalize the parent secret key before adding the tweak?**\
    [BIP340] encodes a point and its negation identically.
    *TweakPublic* uses *lift_x* to select the point with even Y, so *TweakSecret* must use the corresponding scalar.

[MSKD]: key-derivation.md#algorithm-profiles
[BIP340]: https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
