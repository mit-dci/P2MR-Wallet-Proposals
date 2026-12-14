```
  BIP: ?
  Title: Multi-Scheme Key Derivation
  Authors: TODO
  Status: Draft
  Type: Specification
  Assigned: ?
  License: CC0-1.0 OR MIT
```

## Abstract

This document standardizes key derivation for multiple signature algorithms from a single seed. Each signature algorithm derives its own hierarchical deterministic tree, from the seed with a domain separated tag.

Key derivation generalizes the parts specific to a signature algorithm, so each algorithm defines those parts in its own document.

## Background

[BIP32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki) defines a hierarchy of keys belonging to the secp256k1 group derived from a seed. Its public key derivation derives child public keys from a parent public key alone, which lets watch-only wallets (as well as other use cases) generate addresses without the private key.

Path standards built on BIP32 recommend tree layouts for each output type and/or application specific use case. [BIP44](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki) defines the purpose, coin type, account, change and index levels.
[BIP49](https://github.com/bitcoin/bips/blob/master/bip-0049.mediawiki), [BIP84](https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki) and [BIP86](https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki) use that layout for nested SegWit, native SegWit and Taproot outputs.

Other standards use BIP32 style derivation on other signing algorithms and cryptographic constructions. [SLIP-10](https://github.com/satoshilabs/slips/blob/master/slip-0010.md) applies BIP32 to other elliptic curves (e.g. ed25519) and gives each curve its own master key by keying the master HMAC with a per-curve string. [SLIP-21](https://github.com/satoshilabs/slips/blob/master/slip-0021.md) derives uniform symmetric keys by label rather than by child key index.

Newer multi-scheme derivation constructions, such as [Project Eleven's](https://www.projecteleven.com/blog/generating-post-quantum-keypairs-from-a-single-24word-seed-phrase), only derive keys for cryptographic schemes that do not have keys that exceed 64 bytes (i.e. the output of HMAC-SHA512) and separate the signing algorithm keys past the BIP44 account level. This means an exported secp256k1 account key or master key may leak the secrets of unrelated signing algorithms.

Other signing algorithms may not be compatible with BIP32 out of the gate. Some algorithms may require additional key material than what HMAC-SHA512 can produce (e.g. P-521). Others do not support public key derivation (e.g. hash-based digital signature algorithms). And lastly, group operations specific to secp256k1 may impose security concerns if used in combination with other algorithms. Users may need to create multiple disjoint spending paths that use different signing algorithms or hybrid spending paths using different signing algorithms.

This document generalizes BIP32 to address these concerns.

## Design Rationale

- Wallets derive keys for new algorithms from their existing seed.
- Standardize how keys are to be expanded.
- Some signing algorithms MAY support unhardened derivation, while others do not under the same wallet setup.
- One output can combine a static key, reused across addresses, with keys derived fresh per address. Nothing in this document precludes either.
- Keys derived for distinct cryptographic schemes MUST be domain separated such that a leaked key for one scheme does not impact another scheme.

## Specification

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT", and "MAY" are to be interpreted as described in RFC 2119.

As standard conversion functions, we assume:

- ser32(i): serialize a 32-bit unsigned integer i as a 4-byte sequence, most significant byte first.
- Variables postfixed with *_par* are parent related key material.
- "||" denotes concatenation.

### Overview

Every signing algorithm derives its own master key from the same seed. Each master node is domain separated using a tag specific to the signing algorithm.

This document does not assume specific cryptographic schemes. Instead, it generalizes parts of BIP32 that are specific to secp256k1.
Concretly, we remove the modular reduction step and any group arithmetic (functions [CKDpriv](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#private-parent-key--private-child-key) and [CKDpub](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#public-parent-key--public-child-key) in BIP32) and replace that with two generic combine steps.

Additionally, algorithms that require more than 64 bytes utilize HKDF-Expand to stretch the output to the required length.

```mermaid
flowchart TB
  S["BIP39 seed"]
  MS["SHRINCS master<br/>HMAC key = MSKD seed || alg_id"]
  MP["P-521 master<br/>HMAC key = MSKD seed || alg_id"]
  S2["X' / coin' / account' / change' / index'<br/>hardened"]
  P1["X' / coin' / account' / change / index<br/>unhardened"]
  S --> MS
  S --> MP
  MS --> S2
  MP --> P1
```

<small> Example of a supported derivation scheme with two hypothetically supported signing algorithms. One uses unhardened derivation and the other hardened. </small>

### The Expansion Function (E)

E is the HMAC-SHA512 invocation followed by HKDF-Expand as defined in ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)).

// TODO: tag the hmac as well? Even though Expand is tagged ?

```
E(key, info, data, n_key):
  PRK = HMAC-SHA512(key, data = data)
  OKM = HKDF-Expand-SHA512(PRK = PRK, info, L = n_key + 32)
I_L = first n_key bytes of E
I_R = last 32 bytes of E
```

*key* is the parent chain code, or the master key tag at the [master step](#master-key-generation).
*data* is the input key material encoded differently depending on the derivation step (master node, hardened, unhardened).
*n_key* is the desired output length.

E never interprets its output; it treats its output as opaque bytes.

// TODO: state why chaincode needs to stay 32 bytes!
// TODO: also do we need it anymore?

### Master Key Generation

Every algorithm derives its master from the seed, with a distinct HMAC key.

```
key_m      = "MSKD seed" || alg_id
info       = "MSKD master derivation" || alg_id
(I_L, I_R) = E(key_m, info, S, n_key)
sk_m       = I_L
c_m        = I_R
```

*(sk_m, c_m)* is the algorithm specific master extended secret key.

### Child Key Derivation

Let *(sk_par, cc_par)* be a parent node.

#### Hardened child, *i >= 2<sup>31</sup>*

```
info       = "MSKD hardened derivation" || alg_id
(I_L, I_R) = E(cc_par, info, sk_par || ser32(i), n_key)
sk_i       = CombineSecret(sk_par, I_L)
cc_i       = I_R
```

#### Unhardened child, *i < 2<sup>31</sup>*, only if the profile supports unhardened derivation

```
info       = "MSKD unhardened derivation" || alg_id
(I_L, I_R) = E(cc_par, info, pk_par || ser32(i), n_key)
pk_i       = CombinePublic(pk_par, I_L)
cc_i       = I_R
```

*CombinePublic(PublicKey(sk_par), I_L)* MUST equal *PublicKey(CombineSecret(sk_par, I_L))*.

*CombineSecret* and *CombinePublic* take as input pseudo random bytes from the HKDF-Expand step. Each SHOULD parse those bytes however it defines them.

<!-- and report an invalid result where its group has one. If any of them reports an invalid result, the wallet MUST skip index *i* and continue with *i + 1*, as in BIP32. -->

// TODO: would it be better if we error out instead of skipping? How does bip32 define this?

### Algorithm Profiles

A profile defines key derivation for one parameter set of one algorithm. Two parameter sets of the same algorithm that produce different public keys from the same secret MUST use different *alg_id* values.

Each profile MUST specify the following.

| Field | Meaning |
| --- | --- |
| *alg_id* | 1-byte identifier, unique per signing algorithm |
| *n_key* | Non-zero pseudo random bytes needed to generate a secret key |
| *PublicKey* | define how to convert secret key to public key |
| *CombineSecret* | Combine parent secret key material with output of PRF (E) of *n_key* length to create child secret key |
| Unhardened support | define *CombinePublic*, or "unsupported" |

// TODO: should an n_tweak be defined separately? If the combine tweak is a different size?
// TODO: further specify what these fields mean and if there are any constraints.
// TODO: mention any derivation node may use the keydata to represent a key specific to a signing algo. Should we specifically require algorithms to specify that?

### Key identifiers

Extended keys can be identified by the Hash160 (RIPEMD160 after SHA256) of the serialized public key.

The first 32 bits of the identifier are called the key fingerprint.

// TODO: open question: hashbased dsa's keygeneration may be expensive. In that case maybe fingerprint be made generic as well. What would SHRINCS use?

### Derivation Path

To distinguish between other derivation paths, specifically those that use secp256k1, we define a new BIP44 purpose path: X.
This document sets no restrictions for how keys are derived past the purpose step.

### Extended Key Serialization

This document defines a new extended key serialization and encoding.
An extended key serializes to the following bytes, in order.

| Bytes | Field | Notes |
| --- | --- | --- |
| 1 | version | |
| 1 | *alg_id* | Defined by the profile |
| 1 | depth | as in BIP32 |
| 4 | parent fingerprint | as in [Key Identifiers](#key-identifiers), *0x00000000* for an algorithm master |
| 4 | child number | *ser32(i)* for child index *i*, *0x00000000* for an algorithm master |
| 32 | chain code | |
| Variable | key data | Variable serialized key material |

The extended key is encoded with Bech32m ([BIP350](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki)) under the 1023-character limit that [BIP352](https://github.com/bitcoin/bips/blob/master/bip-0352.mediawiki) defines.

This document defines version 0. Future upgrades will require a new version.

We define the following human readable prefixes, which separate mainnet and testnet.

// TODO: Regtest? Signet?

| HRP | Network | Holds |
| --- | --- | --- |
| `xsk` | mainnet | extended secret key, any profile |
| `xpk` | mainnet | extended public key, profiles with unhardened support only |
| `txsk` | testnet | extended secret key, any profile |
| `txpk` | testnet | extended public key, profiles with unhardened support only |

#### Decoding rules

A decoder MUST reject the key if any of the following holds.

- The version is not *0x00*.
- The *alg_id* is unknown.
- The HRP is public and the profile has no unhardened support. Hardened-only profiles have no extended public key.
- The profile reports the key data as invalid.

## Backwards Compatibility

Seeds, BIP39 mnemonics, the BIP32 master key and the BIP32 master fingerprint are unchanged. Standardized purposes and paths are not affected. Older wallets SHOULD reject the new extended key types and cannot derive keys, by design.

## Signing Profile Registry

TODO Add table

## Open Questions

- Is the purpose level still needed now that the master HMAC key separates algorithms?
  - One option is to define a new bip for p2mr output types and specifies its kdf as this BIP.
- Remove the chaincode?
- Tagged SHA512 instead of HMAC-SHA512?
- Should key fingerprint be made general as well?

===== Everything past this point is notes and will be removed =======

### Recommended Layouts

These layouts are recommendations. A wallet records its layout in its descriptor or wallet policy.
<!-- 
#### Per-address keys

Keys that appear together in one address MUST use the same `account`, `change` and `index`, each in its own algorithm's tree.

```
hardened-only profiles     m / X' / coin' / account' / change' / index'
unhardened-capable         m / X' / coin' / account' / change  / index
``` -->

#### Mixed derived and static keys

E.g. a static hash-based key used in a fallback emergency key scenario plus per-address elliptic curve keys.
Assuming that the static hash-based cryptographic key is generally never used because it's cost-prohibitive, and the signer will continue to use unhardened derivation for the main use case, then this layout is recommended.

```
static (hash-based tree)   m / X' / coin' / account'
unhardened (EC tree)       m / X' / coin' / account' / change / index
```

Note that this layout does have privacy implications. In the worst case where the emergency leaf is revealed in multiple separate transactions, that would cluster outputs unambiguously. We can, however, add and drop a random value in the corresponding tapscript to prevent this clustering until the emergency leaf is used. // todo: cite conduition blog

#### Several keys of one algorithm in one output

Give each key its own pair of `change` values, using BIP389 multipath, for example `<0;1>` for the first key and `<2;3>` for the second. This follows BIP388.

### Descriptors and Wallet Policies

// Note: this section is mostly personal notes for myself to see how descriptors may work. And will be moved later to a separate document.

This section sketches how output descriptors and wallet policies could express these keys.
`mr()` stands for a P2MR descriptor that commits to a script tree with no internal key, and `pk()` stands for whatever the descriptor specification emits for a typed key.

Each key expression may carry its algorithm, either through an algorithm wrapper such as `shrincs()`, `p521()`, `hybrid(shrincs(), p521())` or through the *alg_id* in an algorithm extended key. A wallet MUST reject a key whose *alg_id* does not match its wrapper. The key origin fingerprint is the algorithm master fingerprint, so the wrapper is what tells a wallet which tree a fingerprint belongs to.

Per-address keys for both algorithms example.

```
mr({
  pk(shrincs([5ca1ab1e/X'/0'/0']xsk1.../<0';1'>/*')),
  pk(p521([d00dfeed/X'/0'/0']xpk1.../<0;1>/*))
})
```

Static SHRINCS key plus unhardened P-521. Every address could be derived from public data.

```
mr({
  pk(shrincs([5ca1ab1e/X'/0'/0']<48-byte SHRINCS public key>)),
  pk(p521([d00dfeed/X'/0'/0']xpk1.../<0;1>/*))
})
```

A hybrid leaf that requires both algorithms places both key expressions in the same leaf with the same `account`, `change` and `index`. How the leaf script combines them is out of scope.

Open questions:

- Whether raw public keys need a typed encoding of their own in BIP388 key information vectors.

## Rationale

### Why domain separate at the master node?

Domain separating each algorithm at the master node keeps every algorithm's tree independent of every other algorithm's keys, including the BIP32 secp256k1 tree. A break of secp256k1 together with an exported BIP32 xpub reveals nothing about any algorithm tree, because no algorithm tree derives from a secp256k1 key.

There is also no assurance that wallets currently have not exported a master level xpub -- although most hardware wallets blacklist specific paths. And a weakness in secp256k1 would potentially compromise future signature algorithms derived from the same seed.

### Why HKDF Expand?

TODO

### Why bech32m?

TODO

## Security Considerations

### extended public keys

TODO:  extended public keys using bip32 as is should be considered as sensitive as the private keys.

## Reference Implementation

TODO

## Test Vectors

TODO
