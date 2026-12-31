```
  BIP: ?
  Title: Stateless SHRINCS Key Derivation Profile
  Authors: TODO
  Status: Draft
  Type: Specification
  Assigned: ?
  License: CC0-1.0 OR MIT
```

## Abstract

This document defines a [Multi-Scheme Key Derivation][MSKD] profile for [BIP363] SHRINCS keys with the stateful component disabled.
A wallet can reproduce each public key from its seed and derivation path without knowing an FXMSS tree structure.

## Specification

The key words "MUST" and "MUST NOT" are to be interpreted as described in RFC 2119.

### Notation

This document uses the notation, parameters, and functions of [BIP363].
*I* denotes the *n_key* bytes read from the cXOF defined in [MSKD].
`||` denotes byte concatenation.

### Profile

| Field | Value |
| --- | --- |
| *alg_id* | `0x00000002` (proposed) |
| *n_key* | 48 |
| *len_sk* | 48 |
| *len_pk* | 48 |
| *ToKey(I)* | Defined in [ToKey](#tokey) |
| *PublicKey(sk)* | Defined in [PublicKey](#publickey) |

This profile supports only hardened derivation.
The MSKD secret key is the 48-byte key-generation seed, not the 82-byte secret key returned by `shrincs_keygen`.
This lets a wallet derive children without computing either Merkle root for intermediate keys.

### ToKey

- Return *I* unchanged. Every 48-byte string is a valid profile secret key.

### PublicKey

Use the [BIP363 variant that disables the stateful component][disabled] with a fixed `sf_root` of 16 zero bytes.

- Split *sk* into three consecutive 16-byte strings `sk_seed`, `sk_prf`, and `pk_seed`, in that order.
- Compute `sl_root` as in `shrincs_keygen`:
  `xmss_node(sk_seed, 0, SPHX_XMSS_HEIGHT, pk_seed, SPHX_LAYER_COUNT - 1, 0)`.
- Return `pk_seed || sl_root || zeros(16)`.

On import, implementations MUST recompute the public key from the seed and reject any accompanying public key or cached roots that disagree.
Signers MUST use the stateless branch of [BIP363] with the same zero `sf_root` bound to the message.
They MUST NOT sign with the stateful component.

The zero root makes this convention visible to anyone who sees the public key.
A profile that derives a different `sf_root` from the same seed requires a distinct *alg_id* under [MSKD].

## Test Vectors

The following vector starts at the profile interface, after the cXOF.
All values are hexadecimal.

```text
I = ToKey(I)  = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f
PublicKey(I)  = 202122232425262728292a2b2c2d2e2f017bd5a63a0ec4689a6e7ab02a58182b00000000000000000000000000000000
```

## Reference Implementation

TODO

[MSKD]: key-derivation.md#algorithm-profiles
[BIP363]: https://github.com/SHRINCS/bips/blob/19e39029f73ff8a1b096ec67798d8d9675955406/bip-0363.md
[disabled]: https://github.com/SHRINCS/bips/blob/19e39029f73ff8a1b096ec67798d8d9675955406/bip-0363.md#disabling-a-signing-component
