# Hardened-Only Multi-Scheme Key Derivation

## Abstract

This document defines a minimal way to derive keys for multiple signature algorithms from a single seed. It restricts BIP32 to hardened derivation without the modular reduction step. The last BIP32 key is converted into 64 pseudo-random bytes with an HMAC construction modeled after [BIP85](https://github.com/bitcoin/bips/blob/master/bip-0085.mediawiki), keyed by a per-algorithm tag.

## Background

[BIP32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki) defines a hierarchy of secp256k1 keys derived from a single seed. Its unhardened mode derives child public keys from a parent public key alone, which lets watch-only wallets (as well as other use cases) generate addresses without the private key.

Path standards built on BIP32 fix the tree layout for each output type and/or application specific use case. [BIP44](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki) defines the purpose, coin type, account, change and index levels. [BIP49](https://github.com/bitcoin/bips/blob/master/bip-0049.mediawiki), [BIP84](https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki) and [BIP86](https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki) reuse that layout for nested SegWit, native SegWit and Taproot outputs.

Other standards extend derivation on other elliptic curves and cryptographic constructions. [SLIP-10](https://github.com/satoshilabs/slips/blob/master/slip-0010.md) applies BIP32 to other elliptic curves and restricts ed25519 to hardened derivation. [EIP-2333](https://eips.ethereum.org/EIPS/eip-2333) derives BLS12-381 keys with hardened derivation only. [SLIP-21](https://github.com/satoshilabs/slips/blob/master/slip-0021.md) derives uniform symmetric keys by label rather than by index. No existing standard, however, defines a hardened-only derivation for multiple signature algorithms.

[BIP85](https://github.com/bitcoin/bips/blob/master/bip-0085.mediawiki) derives other secrets, such as child mnemonics and raw keys, from a single seed. It derives a hardened BIP32 node at an application specific path and computes HMAC-SHA512 over that node's private key with the fixed tag.

New derivation constructions for post-quantum cryptographic schemes, such as [Project Eleven's construction](https://www.projecteleven.com/blog/generating-post-quantum-keypairs-from-a-single-24word-seed-phrase), apply BIP85 directly. They derive one static key per algorithm per seed and only support schemes whose keys do not exceed 64 bytes (i.e. the output of HMAC-SHA512).

## Design Rationale

- Wallets derive keys for new algorithms from their existing seed.
- Designed to be compatible with BIP32 capable wallets
- Keys derived for distinct cryptographic schemes have domain separation such that a leaked key for one scheme does not reveal the key for another scheme.
- The document is agnostic to the signature algorithms. It does not define how any algorithm turns key material into a key.

## Specification

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT", and "MAY" in this document are to be interpreted as described in RFC 2119.

This document uses language and conventions borrowed from BIP32 and BIP85.

### Master Key Generation

Every algorithm derives its own master node from the seed `S`, with a distinct HMAC key. Tagged by the algorithm id.

```
key_m      = "MSKD seed" || ser32(alg_id)
(I_L, I_R) = HMAC-SHA512(key = key_m, data = S)
k_m        = I_L
c_m        = I_R
```

The BIP32 secp256k1 tree is untouched and no algorithm tree derives from it.

### Derivation Path

// TODO: define new purpose path?

Wallets MUST only use hardened paths.
Wallet descriptors or [policies](https://github.com/bitcoin/bips/blob/master/bip-0388.mediawiki) MAY define which algorithms are used at the master level.

Every step is BIP32 hardened `CKDpriv` but crutially with the addition and modular reduction step removed.

```
I   = HMAC-SHA512(key = c_par, data = 0x00 || k_par || ser32(i))
k_i = I_L
c_i = I_R
```

`k_par` and `k_i` are 32 byte strings, not secp256k1 scalars. The BIP32 validity check on `I_L` does not apply.

// TODO; what about the leaf step?

### Key Material

A leaf is any node at or after `account'` that is not used to derive any other child keys. It may be used as key material for a specific signing algorithm. E.g. 48 bytes of HMAC-SHA512 output used to instantiate SLH-DSA / SHRINCS.

Let `k` be the 32 byte key of the leaf node.

```
key_material = HMAC-SHA512(key = tag, data = k)
```

`tag` is `"BIP???/" || alg_id`
`key_material` is 64 pseudo-random bytes.
The leaf's chain code is no longer used to derive any other keys.

### Algorithm Profiles

Each signature algorithm that uses this document MUST define the following:

- MUST specify its `alg_id`, a 31-bit integer unique among existing specified profiles.
- MUST specify how `key_material` deterministically becomes the algorithm's secret key.

Signing algorithms MAY define key expansion function if they need more than 64 bytes. The specifics of how to expand the key material is outside the scope of this document.

// TODO: do we want to specify hkdf expand here?

### Extended Keys

This document does not define a new extended key format. Every node is serialized in the BIP32 xprv format. The key field holds 32 pseudo-random bytes that are not necessarily a valid secp256k1 private key, so a BIP32 parser that checks the key range MAY reject it.

// TODO: reuse the xprv version bytes or define new ones?

Public derivation is not supported. Wallets MUST NOT export extended public keys or public keys for any node in an algorithm tree. See [Security Considerations](#security-considerations).

### Output Descriptors  - notes to be removed or spun off into a separate document

This section sketches how a descriptor could express these keys. `mr()` stands for a hypothetical P2MR descriptor (that does not exist yet), `pk()` for whatever the descriptor specification emits for a typed key, and `SHRINCS()` and `p521()` for two algorithm wrappers whose profiles use `alg_id` values `A` and `B`.

```
mr({
  pk(SHRINCS([beefcafe/X'/0'/0']xprv.../*')),
  pk(p521([beefcafe/X'/0'/0']xprv.../*'))
})
```

This example derives one level past `account'`. Each key derives from its own algorithm's master, and the wrapper selects which. Each address gets one fresh key per algorithm.

There is no extended public key, so a watch-only wallet cannot expand this descriptor. It needs the leaf public keys for each address, exported by the signer.

#### Several keys of the same algorithm

An output can hold more than one key of the same algorithm. Both keys share the path up to `account'` and then branch at a hardened key index before the address index.

```
mr({
  pk(SHRINCS([beefcafe/X'/0'/0']xprv.../0'/*')),
  pk(SHRINCS([beefcafe/X'/0'/0']xprv.../1'/*'))
})
```

The first key derives from `0'` and the second from `1'`.

## Rationale

### Why hardened only

Hardened derivation is the one mode every signing algorithm MUST support, and BIP32 hardened derivation needs no homomorphic structure past the parent's private key. Restricting to it removes the need for a derivation function per algorithm.

## Security Considerations

### Public keys in an algorithm tree

Hardened derivation relies on HMAC-SHA512, not on the hardness of secp256k1 or DLP.

Weaknesses in ECC only matter if a secp256k1 public key computed from a node in an algorithm tree leaves the signer. An attacker who breaks secp256k1 and holds such a public key recovers the node's key, then computes `key_material` for every leaf under it.

Wallet software SHOULD NOT reveal public key material for any node in an algorithm tree.
And all public key material should be treated as sensitive or private key material.

### Misuse by secp256k1 wallets

An account xprv from this document is an ordinary xprv. A wallet unaware of this document could derive secp256k1 addresses from it. It would derive children with the BIP32 addition and reduction, so its keys differ from the keys this document derives. Those funds stay spendable, but they are not protected by the intended cryptographic algorithm.
Existing signers SHOULD explicitly reject requests from the path defined in this document -- using the purpose defined above.

## Backwards Compatibility

Seeds, BIP39 mnemonics, the BIP32 master key, the BIP32 master fingerprint and the BIP32 extended key format are unchanged.
Existing purposes and paths are unaffected, because no algorithm tree derives from the BIP32 master.

The algorithm master keys, the derivation steps, the key material step and the algorithm profiles are not backwards compatible.
Wallets must be careful not to treat keys derived using this document as secp256k1 keys.

While this document is modeled after BIP85, it is not backwards compatible with it as it uses a different tag prefix, and different purpose path.

## Test Vectors

TODO

## Open Questions
