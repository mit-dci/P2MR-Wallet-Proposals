```
  BIP: ?
  Layer: Applications
  Title: Stateless SHRINCS Key Derivation Profile
  Authors: Andrew Toth <andrewstoth@gmail.com>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: CC0-1.0 OR MIT
  Requires: 363, [BIP-MSKD]
```

## Abstract

This document defines a signing profile for [BIP363] SHRINCS keys with the stateful component disabled.

## Specification

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT", and "MAY" are to be interpreted as described in RFC 2119.

### Notation

This document uses the notation and encodings of [BIP363].

- *I* refers to the *n_key* bytes read from the cXOF defined in [Multi-Scheme Key Derivation][MSKD].

### Profile

> **Draft note:** This profile assumes the 48-byte public key format proposed in [SHRINCS #229][stateless-keygen] (option 1).
> [BIP363] does not yet specify how to generate or validate stateless-only keys.
> This profile must identify a single deterministic procedure before wallets can reproduce the same public key from a seed.

| Field | Value |
| --- | --- |
| *alg_id* | 0x00000002 (proposed) |
| *n_key* | 48 |
| *len_sk* | 48, the length of the serialized secret key |
| *len_pk* | 48 (provisional), the length of the serialized public key |
| *ToKey(I)* | Defined in [ToKey](#tokey) |
| *PublicKey(sk)* | Defined in [PublicKey](#publickey) |

The profile has no unhardened support.

The profile encodes the secret key as the 48-byte key-generation seed.[^seed]
Every 48-byte string is a valid profile secret key.
Signers MUST use only the stateless signing algorithm of [BIP363].

### ToKey

Input:

- The pseudo random bytes *I*: a 48-byte array

The algorithm *ToKey(I)* is defined as:

- Return *I*.

### PublicKey

This function computes a public key from a secret key.

Input:

- The secret key *sk*: a 48-byte array

The algorithm *PublicKey(sk)* is defined as:

- Run the [proposed stateless-only key generation procedure][stateless-keygen] with *sk* as the seed; fail if that fails.
- Return the serialized public key.

## Test Vectors

TODO

## Reference Implementation

TODO

## Footnotes

[^seed]: **Why use the seed as the secret key?**\
    Using the seed lets a wallet derive children without computing Merkle roots for intermediate keys.

[MSKD]: key-derivation.md#algorithm-profiles
[BIP363]: https://github.com/SHRINCS/bips/blob/19e39029f73ff8a1b096ec67798d8d9675955406/bip-0363.md
[stateless-keygen]: https://github.com/SHRINCS/shrincs-bip/issues/229
