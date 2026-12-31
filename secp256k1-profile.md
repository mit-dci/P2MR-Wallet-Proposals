```
  BIP: ?
  Title: secp256k1 Key Derivation Profile for BIP340
  Authors: TODO
  Status: Draft
  Type: Specification
  Assigned: ?
  License: CC0-1.0 OR MIT
```

## Abstract

This document defines a [Multi-Scheme Key Derivation][MSKD] profile for [BIP340] x-only secp256k1 public keys.
It supports both hardened and unhardened derivation.

## Specification

The key word "MUST" is to be interpreted as described in RFC 2119.

### Notation

This document uses the notation and encodings of [BIP340].
*I* denotes the *n_key* or *n_tweak* bytes read from the cXOF defined in [MSKD].

### Profile

| Field | Value |
| --- | --- |
| *alg_id* | `0x00000001` (proposed) |
| *n_key* | 32 |
| *len_sk* | 32 |
| *len_pk* | 32 |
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

- Fail if *I* is not a valid secret key.
- Return *I*.

### PublicKey

- Return *PubKey(sk)*, failing if it fails.

### TweakSecret

[BIP340] encodes a point and its negation identically.
To match the even-Y point used by *TweakPublic*, normalize the parent secret before adding the tweak.

- Let *d = int(sk_par)*; fail if *d = 0* or *d ≥ n*.
- If *has_even_y(d⋅G)* is false, set *d = n − d*.
- Let *t = int(I)*; fail if *t = 0* or *t ≥ n*.
- Let *q = (d + t) mod n*; fail if *q = 0*.
- Return *bytes(q)*.

### TweakPublic

- Let *P = lift_x(int(pk_par))*; fail if that fails.
- Let *t = int(I)*; fail if *t = 0* or *t ≥ n*.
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

[MSKD]: key-derivation.md#algorithm-profiles
[BIP340]: https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
