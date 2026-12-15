# Hardened-Only Multi-Scheme Key Derivation

## Abstract

This document defines a minimal way to derive keys for multiple signature algorithms from a single seed. It restricts BIP32 to hardened derivation, selects the signature algorithm by a new  hardened path index. At the last BIP32 key converted into 64 bytes of psuedo random bytes with an HMAC construction modeled after [BIP85](https://github.com/bitcoin/bips/blob/master/bip-0085.mediawiki) that can be used to instantiate any signature algorithm.

## Background

[BIP32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki) defines a hierarchy of secp256k1 keys derived from a single seed. Its unhardened mode derives child public keys from a parent public key alone, which lets watch-only wallets (as well as other use cases) generate addresses without the private key.

Path standards built on BIP32 fix the tree layout for each output type and/or application specific use case. [BIP44](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki) defines the purpose, coin type, account, change and index levels. [BIP49](https://github.com/bitcoin/bips/blob/master/bip-0049.mediawiki), [BIP84](https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki) and [BIP86](https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki) reuse that layout for nested SegWit, native SegWit and Taproot outputs.

Other standards extend derivation on other elliptical curves and cryptographic constructions. [SLIP-10](https://github.com/satoshilabs/slips/blob/master/slip-0010.md) applies BIP32 to other elliptic curves and restricts ed25519 to hardened derivation. [EIP-2333](https://eips.ethereum.org/EIPS/eip-2333) derives BLS12-381 keys with hardened derivation only. [SLIP-21](https://github.com/satoshilabs/slips/blob/master/slip-0021.md) derives uniform symmetric keys by label rather than by index. No existing standard however, defines a hardened-only derivation for multiple signature algorithms.

[BIP85](https://github.com/bitcoin/bips/blob/master/bip-0085.mediawiki) derives other secrets, such as child mnemonics and raw keys, from a single seed. It derives a hardened BIP32 node at an application specific path and computes HMAC-SHA512 over that node's private key with the fixed tag.

New derivation constructions for post-quantum cryptographic schemes, such as [Project Eleven's construction](https://www.projecteleven.com/blog/generating-post-quantum-keypairs-from-a-single-24word-seed-phrase), apply BIP85 directly. They derive one static key per algorithm per seed and only support schemes whose keys do not exceed 64 bytes (i.e. the output of HMAC-SHA512).

## Design Rationale

- Wallets derive keys for new algorithms from their existing seed and existing BIP32 master key.
- Mostly compatible with existing BIP32 implementations. Every step is a unmodified hardened BIP32 step.
- Avoid defining specific derivation paths past what each algorithm.
- Keys derived for distinct cryptographic schemes have domain separation such that a leaked key for one scheme does not reveal the key for another scheme.
- The document is agnostic to the signature algorithms. It does not define how any algorithm turns key material into a key.

## Specification

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT", and "MAY" in this document are to be interpreted as described in RFC 2119.

This document uses language and conventions borrowed from BIP32 and BIP85.

### Derivation Path

```
m / X' / coin' / account' / alg' / ...
```

| Level | Meaning |
| --- | --- |
| `X'` | purpose // TODO |
| `coin'` | coin type, as in SLIP-44 |
| `account'` | account, as in BIP44 |
| `alg'` | the signing algorithm identifier |

This document defines the path up to and including `alg'`.
Wallets MAY derive further levels past `alg'`.  Wallet descriptors or [policies](https://github.com/bitcoin/bips/blob/master/bip-0388.mediawiki) MAY define them.
A wallet MAY use the `alg'` node itself as a static key, or derive more keys past it.

Every level, including every level past `alg'`, MUST be hardened.
Each step is BIP32 `CKDpriv` with no changes.
// TODO; what about the leaf step?

### Key Material

A leaf is any node at or after `alg'` is not used to derive any other child keys. It may be used as a key material for a specific signing algorithm. E.g 48 Bytes of HMAC-SHA512 output used to instantiate SLH-DSA / SHRINCS.

Let `k` be the secp256k1 private key of the leaf node.

```
key_material = HMAC-SHA512(key = tag, data = ser256(k))
```

`tag` is `"BIP???/" || alg_id`
`key_material` is 64 pseudo-random bytes.
The leaf's chain code is no longer used to derive any other keys.

### Algorithm Profiles

Each signature algorithm that uses this document MUST define the following:

- MUST specify its `alg_id`, a 31-bit integer unique among existing specified profiles.
- MUST specify how `key_material` deterministically becomes the algorithm's secret key.

Signing algorithms MAY define key expansion function if they need more than 64 bytes. The specifics of how to expand the key material is outside the scope of this document.

### Extended Keys

This document defines no new extended key format. Every node is a standard BIP32 xprv.

Public derivation is not supported. Wallets MUST NOT export extended public keys or public keys for any node under `m / X'`. See [Security Considerations](#security-considerations).

### Output Descriptors  - notes to be removed or spun off into a separate document

This section sketches how a descriptor could express these keys. `mr()` stands for a hypothetical P2MR descriptor(that does not exist yet), `pk()` for whatever the descriptor specification emits for a typed key, and `SHRINCS()` and `p521()` for two algorithm wrappers whose profiles use `alg_id` values `A` and `B`.

```
mr({
  pk(SHRINCS([beefcafe/X'/0'/0']xprv.../A'/*')),
  pk(p521([beefcafe/X'/0'/0']xprv.../B'/*'))
})
```

This example derives one level past `alg'`. Both leaves derive from one account xprv and share the index, so each address gets one fresh key per algorithm. A wallet MUST reject a descriptor whose wrapper does not match the `alg'` step that follows the account key.

There is no extended public key, so a watch-only wallet cannot expand this descriptor. It needs the leaf public keys for each address, exported by the signer.

#### Several keys of the same algorithm

An output can hold more than one key of the same algorithm. Both keys share the path up to `alg'` and then branch at a hardened key index before the address index.

```
mr({
  pk(SHRINCS([beefcafe/X'/0'/0']xprv.../A'/0'/*')),
  pk(SHRINCS([beefcafe/X'/0'/0']xprv.../A'/1'/*'))
})
```

The first key derives from `A'/0'` and the second from `A'/1'`.

## Rationale

### Why hardened only

Hardened derivation is the one mode every signing algorithm MUST supports, and BIP32 hardened derivation needs no homomorphic structure past the parent's private key. Restricting to it removes the need for any new derivation function.

### Why HMAC over the leaf key

a non-secp256k1 algorithm never receives the same key material that may also serve as a secp256k1 key. The HMAC separates the two domains, gives the algorithm 64 uniform bytes. Similar to BIP85, the leaf private key `k` is reduced mod the secp256k1 group order n. Since n is within `2^128` of `2^256`, the bias is about `2^-128` and the HMAC output does not inherit it in any useful way.

### Why an algorithm specific tag

The `alg'` index already separates algorithms by path. A tag per algorithm adds a second, independent layer of separation, so the same leaf never yields the same key material for two algorithms, even if a wallet pairs a path with the wrong algorithm.

It also binds the key material to this document, so it cannot double as a BIP85 output.

## Security Considerations

### Public keys under m / X'

Hardened derivation relies on HMAC-SHA512, not on the hardness of secp256k1 or DLP.

Weaknesses in ECC only matter if a public key under `m / X'` leaves the signer. An attacker who breaks secp256k1 and holds such a public key recovers its private key, then computes `key_material` for every leaf in the algorithm's path.

Its recommended that wallet software SHOULD NOT reveal public key material under `m / X'`.
And all public key material should be treated as sensitive or private key material.

### Misuse by secp256k1 wallets

An account xprv from this document is an ordinary xprv. A wallet unaware of this document could derive secp256k1 addresses from it. Those funds stay spendable, but they are not protected by the intended cryptograhpic algorithm.
Existing signers SHOULD explicitly reject requests from the path defined in this document.

## Backwards Compatibility

Seeds, BIP39 mnemonics, master keys, master fingerprints and the BIP32 extended key format are unchanged.
Only the key material step and the algorithm profiles are non-backwards compatible.

While this document is modeled after BIP85, it is not backwards compatible with it as it uses a different tag prefix, and different purpose path.

## Test Vectors

TODO

## Open Questions

- Should alg_id path be at the root most level? What are the tradeoffs?
- Whether the secp256k1 reduction mod `n` at every BIP32 step needs further analysis?
