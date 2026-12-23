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

### Notation

- ser32(i): serialize a 32-bit unsigned integer i as a 4-byte sequence, most significant byte first.
- ser8(i): serialize an 8-bit unsigned integer i as a 1-byte sequence, most significant byte first.
// TODO: Does this need to be bigger (u32)? Give wiggle room for future unknown usecases.s
- Variables postfixed with *_par* are parent related key material.
- || denotes byte array concatenation.
- A string in double quotes denotes its UTF-8 encoding as a byte array.
- The function x[i:j], where x is a byte array and i, j ≥ 0, returns a (j - i)-byte array with a copy of the i-th byte (inclusive) to the j-th byte (exclusive) of x.
- The function *len(x)*, where *x* is a byte array, returns the length of *x* in bytes.
- The function *HMAC-SHA512(k, x)*, where *k* and *x* are byte arrays, returns the 64-byte HMAC ([RFC 2104](https://www.rfc-editor.org/rfc/rfc2104)) of *x* under key *k*, using SHA512.
- The function *HKDF-Expand(prk, info, l)*, where *prk* is a 64-byte array, *info* is a byte array, and *l* is an integer with *0 < l ≤ 255⋅64*, returns the *l*-byte output of HKDF-Expand ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)) of *prk* and *info*, using SHA512.
- *n_key* is the number of pseudo random bytes a profile needs to generate a secret key, an integer with *0 < n_key ≤ 255⋅64 - 32*.[^hkdf-expand-upper-bound]
- The function *E(key, info, data, n_key)*, where *key*, *info*, and *data* are byte arrays, returns the pair *(I_L, I_R)* of byte arrays of *n_key* and 32 length, as defined in [The Expansion Function](#the-expansion-function).
- The function *CombineSecret(sk_par, I_L)*, where *sk_par* is a secret key and *I_L* is a byte array of *n_key* length, returns the child secret key, as defined by the profile.
- The function *CombinePublic(pk_par, I_L)*, where *pk_par* is a public key and *I_L* is a byte array of *n_key* length, returns the child public key, as defined by the profile. Only profiles with unhardened support define it.

### Overview

Every signing algorithm derives its own master key from the same seed. Each master node is domain separated using a tag specific to the signing algorithm.

This document does not assume specific cryptographic schemes. Instead, it generalizes parts of BIP32 that are specific to secp256k1.
Concretly, we remove the modular reduction step and any group arithmetic (functions [CKDpriv](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#private-parent-key--private-child-key) and [CKDpub](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#public-parent-key--public-child-key) in BIP32) and replace that with two generic combine steps.

Additionally, algorithms that require more than 64 bytes utilize HKDF-Expand to stretch the output to the required length.

### The Expansion Function

Input:

- The key *key*: a byte array
- The info string *info*: a byte array
- The input data *data*: a byte array.
- The output length *n_key*: an integer with *0 < n_key ≤ 255⋅64 - 32*[^hkdf-expand-upper-bound]

The algorithm *E(key, info, data, n_key)* is defined as:

- Let *prk = HMAC-SHA512(key, data)*.
- Let *okm = HKDF-Expand(prk, info, n_key + 32)*.
- Let *I_L = okm[0:n_key]*.
- Let *I_R = okm[n_key:n_key + 32]*.
- Return *(I_L, I_R)*.

*key* is the parent chain code, or the master key tag at the [master step](#master-key-generation).
*data* is the input key material encoded differently depending on the derivation step (master node, hardened, unhardened).
*n_key* is the desired output length.

<!-- E never interprets its output; it treats its output as opaque bytes. -->

// TODO: state why chaincode needs to stay 32 bytes!
// TODO: also do we need it anymore?

### Master Key Generation

Every algorithm derives its master from the seed, with a distinct HMAC key.

Input:

- The seed *S*: a byte array with *16 ≤ len(S) ≤ 64*, as in BIP32
- The algorithm identifier *alg_id*: a 1-byte array, defined by the profile

The algorithm *MasterKeyGen(S, alg_id)* is defined as:

- Let *n_key* be the *n_key* of the profile for *alg_id*.
- Let *key_m = "MSKD seed" || alg_id*.
- Let *info = "MSKD master derivation" || alg_id*.
- Let *(I_L, I_R) = E(key_m, info, S, n_key)*.
- Let *sk_m = I_L*.
- Let *c_m = I_R*.
- Return *(sk_m, c_m)*.

*(sk_m, c_m)* is the algorithm specific master extended secret key.

### Child Key Derivation

#### CKDpriv: Hardened Child Key Derivation

Input:

- The algorithm identifier *alg_id*: a 1-byte array, defined by the profile
- The parent secret key *sk_par*: a secret key, defined by the profile
- The parent chain code *cc_par*: a 32-byte array
- The child index *i*: an integer with *0 ≤ i < 2<sup>32</sup>*

The algorithm *CKDpriv((sk_par, cc_par), i, alg_id)* is defined as:

- Let *n_key* be the *n_key* of the profile for *alg_id*.
- Fail if *i < 2<sup>31</sup>*.
- Let *info = "MSKD ckdpriv" || alg_id*.
- Let *(I_L, I_R) = E(cc_par, info, sk_par || ser32(i), n_key)*.
  // TODO: combinesecret should take as input the XOF and takes as much it needs
  // TODO: define seperate types for sk and pk

- Let *sk_i = CombineSecret(sk_par, I_L)*.
- Let *cc_i = I_R*.
- Return *(sk_i, cc_i)*.

#### CKDpub: Unhardened Child Key Derivation

Input:

- The algorithm identifier *alg_id*: a 1-byte array, defined by the profile
- The parent public key *pk_par*: a public key, defined by the profile
- The parent chain code *cc_par*: a 32-byte array
- The child index *i*: an integer with *0 ≤ i < 2<sup>32</sup>*

The algorithm *CKDpub((pk_par, cc_par), i, alg_id)* is defined as:

- Fail if the profile for *alg_id* has no unhardened support.
- Fail if *i ≥ 2<sup>31</sup>*.
- Let *n_key* be the *n_key* of the profile for *alg_id*.
- Let *info = "MSKD ckdpub" || alg_id*.
- Let *(I_L, I_R) = E(cc_par, info, pk_par || ser32(i), n_key)*.
- Let *pk_i = CombinePublic(pk_par, I_L)*.
- Let *cc_i = I_R*.
- Return *(pk_i, cc_i)*.

*CombinePublic(PublicKey(sk_par), I_L)* MUST equal *PublicKey(CombineSecret(sk_par, I_L))*.

<!-- *CombineSecret* and *CombinePublic* take as input pseudo random bytes from the HKDF-Expand step. Each SHOULD parse those bytes however it defines them. -->

<!-- and report an invalid result where its group has one. If any of them reports an invalid result, the wallet MUST skip index *i* and continue with *i + 1*, as in BIP32. -->

// TODO: would it be better if we error out instead of skipping? How does bip32 define this?

### Algorithm Profiles

A profile defines key derivation for one parameter set of one algorithm.
Two parameter sets of the same algorithm that produce different public keys from the same secret MUST use different *alg_id* values.

Each profile MUST specify the following.

| Field | Meaning |
| --- | --- |
| *alg_id* | 1-byte identifier, unique per signing algorithm |
| *n_key* | Non-zero pseudo random bytes needed to generate a secret key |
| *PublicKey* | define how to convert secret key to public key |
| *CombineSecret* | Combine parent secret key material with output of E of *n_key* length to create child secret key |
| *CombinePublic* | Combine parent public key material with output of E of *n_key* length to create child public key |
| Unhardened support | define *CombinePublic*, or "unsupported" |
| *KeyIdentifier* | define how to compute the 20-byte key identifier |

// TODO: should an n_tweak be defined separately? If the combine tweak is a different size?
// TODO: further specify what these fields mean and if there are any constraints.
// TODO: mention any derivation node may use the keydata to represent a key specific to a signing algo. Should we specifically require algorithms to specify that?

#### PublicKey

Input:

- The secret key *sk*: a secret key, defined by the profile

The algorithm *PublicKey(sk)* is defined by the profile. It returns the public key as a byte array.

#### CombineSecret

Input:

- The parent secret key *sk_par*: a secret key, defined by the profile
- The pseudo random bytes *I_L*: a byte array of *n_key* length, the first output of *E*

The function *CombineSecret(sk_par, I_L)* is defined by the profile. It returns the child secret key.
The function MAY fail. // TODO: what to do on failure conditions
// TODO: should we define the length of the input and output key length? is it always the same as n_key. For p521 this will not be the case

#### CombinePublic

Input:

- The parent public key *pk_par*: a public key, defined by the profile
- The pseudo random bytes *I_L*: a byte array of *n_key* length, the first output of *E*

The function *CombinePublic(pk_par, I_L)* is defined by the profile, only if the profile has unhardened support. It returns the child public key.
The function MAY fail. // TODO: what to do on failure conditions

### Key identifiers

The function *KeyIdentifier* is defined by the profile. It takes as input an extendable key and returns a 20-byte array[^generic-key-identifier]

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

- Remove the chaincode?
- Tagged SHA512 instead of HMAC-SHA512?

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

## Footnotes

[^hkdf-expand-upper-bound]: **Why is *n_key* at most *255⋅64 - 32*?**  
    HKDF-Expand outputs at most *255⋅HashLen* bytes, because its block counter is a single byte ([RFC 5869, Section 2.3](https://www.rfc-editor.org/rfc/rfc5869#section-2.3)); with SHA512 that is *255⋅64 = 16320* bytes.
    *E* requests *n_key + 32* bytes, the extra 32 bytes being the chain code, so *n_key* can be at most *16288*.

[^generic-key-identifier]: **Why not take the truncated hash of the public key**
    Generating the public key from secret key material may be computationally expensive for some signing algorithsm (e.g hash based digital signature).
