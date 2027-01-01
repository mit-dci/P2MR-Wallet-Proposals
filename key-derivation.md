```
  BIP: ?
  Title: Multi-Scheme Key Derivation
  Authors: Armin Sabouri <me@arminsabouri.com>
           Yuval Kogman <nothingmuch@woobling.org>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: CC0-1.0 OR MIT
```

> [!WARNING]
> **This is a preliminary draft.**
> The specification may still change in incompatible ways.
> Use it at your own risk.

## Abstract

This document standardizes key derivation for multiple signature algorithms from a single seed. Each signature algorithm derives its own hierarchical deterministic tree from the seed with a domain-separated tag.

Key derivation is generic over the parts specific to a signature algorithm, so each algorithm defines the generic components in its own document.

## Background and Motivation

[BIP32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki) defines a hierarchy of keys belonging to the secp256k1 group. Its public key derivation derives extended child public keys from just an extended parent public key, which lets e.g. watch-only wallets generate addresses without the private key. BIP32 arranges keys in a tree whose leaves serve as spending keys. Paths identify individual sub-trees or leaves in the tree.

Path standards built on BIP32 recommend tree layouts for each output type and/or application-specific use case. [BIP44](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki) defines the purpose, coin type, account, change and index levels.
[BIP49](https://github.com/bitcoin/bips/blob/master/bip-0049.mediawiki), [BIP84](https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki) and [BIP86](https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki) use that layout for nested SegWit, native SegWit and Taproot outputs.

Other standards use BIP32-style derivation to derive key material for additional use cases. [BIP85](https://github.com/bitcoin/bips/blob/master/bip-0085.mediawiki) derives child secret keys from a parent secret key (hardened derivation only) for many different applications.
[SLIP-10](https://github.com/satoshilabs/slips/blob/master/slip-0010.md) applies BIP32 to other elliptic curves (e.g. ed25519) and gives each curve its own master key by keying the master HMAC with a per-curve domain separator. [SLIP-21](https://github.com/satoshilabs/slips/blob/master/slip-0021.md) derives symmetric keys by label rather than by child key index.

Newer multi-scheme derivation constructions, such as [Project Eleven's](https://www.projecteleven.com/blog/generating-post-quantum-keypairs-from-a-single-24word-seed-phrase), use BIP85 to derive keys for each signing algorithm from the BIP32 master key.
However, BIP85 derives only hardened children, so algorithms that support unhardened derivation cannot use it to derive child public keys from a parent public key.

Hybrid spending conditions with improved security assumptions require new signature algorithms. These will have different key derivation requirements than secp256k1. In particular, secp521r1 requires 66 bytes for a private key, but BIP32's HMAC-SHA512 outputs 64 bytes. Although BIP85 defines variable-length key derivation, it requires SHA3.
New signature algorithms that support re-randomizable keys, which extended public keys require, do not share the group structure of secp256k1. Because each such signature algorithm has a distinct algebraic structure, extended public keys can only be defined per algorithm.

This document generalizes BIP32 to address these limitations.

## Design Goals

- Wallets should be able to derive keys for new algorithms from their existing seed.
- There should be a standard procedure for deriving keys longer than 64 bytes.
- Some signing algorithms may support unhardened derivation, while others do not. One wallet setup should support both kinds.
- Domain separation should isolate the keys of each cryptographic scheme, so that a leaked key for one does not impact another.
- Apart from the signature algorithms themselves, this specification should use only primitives already used in BIP32.
- This specification should not be specialized to any specific signing algorithm.

## Specification

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT", and "MAY" are to be interpreted as described in RFC 2119.

### Notation

- *ser32(i)*: serialize a 32-bit unsigned integer *i* as a 4-byte sequence, most significant byte first.
- *ser64(i)*: serialize a 64-bit unsigned integer *i* as an 8-byte sequence, most significant byte first.
- *hex(x)*: the Base 16 encoding of the byte array *x* as defined in [RFC 4648, Section 8](https://www.rfc-editor.org/rfc/rfc4648#section-8), with lowercase letters.
- The suffix *_par* denotes parent key material.
- *||* denotes byte array concatenation.
- A string in double quotes denotes its UTF-8 encoding as a byte array.
- The function *x[i:j]*, where *x* is a byte array and *i, j ≥ 0*, returns a *(j - i)*-byte array with a copy of the *i*-th byte (inclusive) to the *j*-th byte (exclusive) of *x*.
- The function *len(x)*, where *x* is a byte array, returns the length of *x* in bytes.
- Every function operates under one [algorithm profile](#algorithm-profiles). *alg_id*, *n_key*, *n_tweak*, *len_sk* and *len_pk* denote the fields of that profile.
- A hardened path step *j'* denotes *CKDsym* with child index *i = j*, and an unhardened path step *j* denotes *CKDpriv* or *CKDpub* with *i = j*.

### Overview

This specification derives an algorithm-specific root node from the seed, so that each algorithm has its own key hierarchy.

This construction diverges from BIP32 in the following ways:

- We replace the secp256k1-specific modular addition and reduction steps and group operations (functions [CKDpriv](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#private-parent-key--private-child-key) and [CKDpub](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#public-parent-key--public-child-key) in BIP32) with generic counterparts (functions [TweakSecret](#tweaksecret) and [TweakPublic](#tweakpublic)).
- This specification decouples unhardened and hardened derivation into separate, composable components.
- Unhardened derivation is optional and varies with the signing algorithm.
- Hardened derivation, now called symmetric derivation, uses only symmetric primitives, and does not use a chain code.[^no-hardened-chain-code]
- Key derivation uses a [customizable extendable output function (cXOF)](#cxof) for arbitrary key lengths.
- The chain code is 16 bytes instead of 32 bytes.[^why-16-byte-chain-code]
- We define a new serialization and encoding for extended private and public keys.[^why-bech32m]
- Child indices are 64-bit integers.[^why-64-bit-index]
- Distinct domain separation tags, rather than a bit in the index, distinguish hardened from unhardened children.[^hardened-by-tag]
- [Key identifiers](#key-identifiers) use the cXOF instead of HASH160.[^why-20-byte-identifier]

#### cXOF

This document uses xSHA256, defined in [BIP Schnorr signatures for secp521r1](https://github.com/BitcoinWaystone/bips/pull/3), as a customizable extendable output function (cXOF).[^xsha256-not-hkdf]

Input:

- The tag string *tag*: a string
- The input data *data*: a byte array, encoded differently depending on the derivation step
- The output length *l*: an integer with *1 ≤ l ≤ 2<sup>37</sup>*
- The optional salt *salt*: a 16-byte array

The algorithm *cXOF(tag, data, l, salt)* is defined as:

- Let *name = "BIP???/" || tag || "/" || hex(ser32(alg_id))*.
- If *salt* is given, let *data = salt || data*.
- Return *xSHA256<sub>name</sub>(data, l)*.

### Symmetric Key Derivation

Symmetric key derivation computes a secret key deterministically from pseudo random bytes read from the cXOF.
The secret key is the output of the cXOF parsed by a per-signing algorithm function *ToKey*.

#### Per Algorithm Master Key Generation

Every algorithm derives its master key from the seed. The algorithm identifier in the cXOF tag separates it from other master keys.[^master-domain-separation]

Input:

- The seed *S*: a byte array with *16 ≤ len(S) ≤ 64*, as in BIP32 sampled from a CSPRNG

The algorithm *MasterKeyGen(S)* is defined as:

- Let *sk_m = ToKey(cXOF("master-derivation", S, n_key))*.
- Return *sk_m*.

*sk_m* is the algorithm-specific master secret key.

#### CKDsym: Symmetric Child Key Derivation

This function derives a hardened child secret key from a parent secret key, for every profile.
It does not use a chain code.[^no-hardened-chain-code]
It MUST NOT be applied to a secret key derived by *CKDpriv*.

Input:

- The parent secret key *sk_par*: a *len_sk*-byte array
- The child index *i*: a 64-bit integer

The algorithm *CKDsym(sk_par, i)* is defined as:

- Let *sk_i = ToKey(cXOF("ckd-sym", sk_par || ser64(i), n_key))*.
- Return *sk_i*.

### Unhardened Key Derivation

Unhardened derivation requires re-randomizable keys, meaning anyone holding a public key and a tweak can compute the public key that matches the tweaked secret key.

Unhardened derivation starts from a parent secret key *sk* derived by [symmetric key derivation](#symmetric-key-derivation).
The first unhardened step MUST derive the chain code *cc* from *sk*, not from *PublicKey(sk)*, as [CKDpriv](#ckdpriv-unhardened-private-child-key-derivation) specifies.[^chain-code-from-secret]
The extended secret key of *sk* is *(sk, cc)* and its extended public key is *(PublicKey(sk), cc)*.

*CKDpriv* and *CKDpub* derive each child key by applying a [tweak](#tweak) to the parent key. The tweak is computed from the parent public key, the child index and the parent chain code.

All functions in this section MUST fail if the profile has no unhardened support.

#### Tweak

This function computes the tweak and the child chain code of an unhardened child from a parent public key, child index and chain code.

Input:

- The parent public key *pk_par*: a *len_pk*-byte array
- The parent chain code *cc_par*: a 16-byte array
- The child index *i*: a 64-bit integer

The algorithm *Tweak(pk_par, cc_par, i)* is defined as:

- Let *out = cXOF("tweak", pk_par || ser64(i), n_tweak + 16, cc_par)*.
- Let *I = out[0:n_tweak]*.
- Let *cc = out[n_tweak:n_tweak + 16]*.
- Return *(I, cc)*.

#### CKDpriv: Unhardened Private Child Key Derivation

This function derives an unhardened child extended secret key from a parent extended secret key.

Input:

- The parent secret key *sk_par*: a *len_sk*-byte array
- The parent chain code *cc_par*: a 16-byte array, MAY be absent only if *sk_par* was derived by [symmetric key derivation](#symmetric-key-derivation)
- The child index *i*: a 64-bit integer

The algorithm *CKDpriv((sk_par, cc_par), i)* is defined as:

- If *cc_par* is absent (first unhardened step):
  - Let *cc_par = cXOF("chain-code", sk_par, 16)*.
- Let *pk_par = PublicKey(sk_par)*.
- Let *(I, cc_i) = Tweak(pk_par, cc_par, i)*.
- Let *sk_i = TweakSecret(sk_par, I)*.
- Return *(sk_i, cc_i)*.

The corresponding extended public key of *(sk_i, cc_i)* is *(PublicKey(sk_i), cc_i)*.

#### CKDpub: Unhardened Public Child Key Derivation

This function derives an unhardened child extended public key from a parent extended public key.

Input:

- The parent public key *pk_par*: a *len_pk*-byte array
- The parent chain code *cc_par*: a 16-byte array
- The child index *i*: a 64-bit integer

The algorithm *CKDpub((pk_par, cc_par), i)* is defined as:

- Let *(I, cc_i) = Tweak(pk_par, cc_par, i)*.
- Let *pk_i = TweakPublic(pk_par, I)*.
- Return *(pk_i, cc_i)*.

### Algorithm Profiles

A profile defines key derivation for one parameter set of one algorithm.
Two parameter sets of the same algorithm that produce different public keys from the same secret MUST use different *alg_id* values.

Every function of a profile MUST use the same secret key encoding and the same public key encoding.
The functions of the profile MUST NOT fail. We leave it to the profile to handle failure conditions internally.

Each profile MUST specify the following.

| Field | Meaning |
| --- | --- |
| *alg_id* | 4-byte identifier, unique per signing algorithm |
| *n_key* | Number of bytes read from the cXOF for each secret key derived by [symmetric key derivation](#symmetric-key-derivation), greater than 0 |
| *len_sk* | Length of the secret key encoding in bytes |
| *len_pk* | Length of the public key encoding in bytes |
| *ToKey* | Define how to compute a *len_sk*-byte secret key from *n_key* bytes read from the cXOF |
| *PublicKey* | Define how to convert secret key to public key |

A profile has unhardened support if it specifies the following:

| Field | Meaning |
| --- | --- |
| *n_tweak* | Number of bytes read from the cXOF for each unhardened child key, greater than 0 |
| *TweakSecret* | Tweak the parent secret key with *n_tweak* bytes read from the cXOF to create the child secret key |
| *TweakPublic* | Tweak the parent public key with *n_tweak* bytes read from the cXOF to create the child public key |

#### ToKey

Input:

- The pseudo random bytes *I*: an *n_key*-byte array

The function *ToKey(I)* computes the secret key from the pseudo random bytes. It MUST return the serialized secret key as a *len_sk*-byte array.

#### PublicKey

Input:

- The secret key *sk*: a *len_sk*-byte array

The function *PublicKey(sk)* computes the public key from the secret key. It MUST return the serialized public key as a *len_pk*-byte array.

#### TweakSecret

Input:

- The parent secret key *sk_par*: a *len_sk*-byte array
- The pseudo random bytes *I*: an *n_tweak*-byte array

The function *TweakSecret(sk_par, I)* computes the child secret key from the parent secret key and the pseudo random bytes. It MUST return the serialized child secret key as a *len_sk*-byte array.

#### TweakPublic

Input:

- The parent public key *pk_par*: a *len_pk*-byte array
- The pseudo random bytes *I*: an *n_tweak*-byte array

The function *TweakPublic(pk_par, I)* computes the child public key from the parent public key and the pseudo random bytes. It MUST return the serialized child public key as a *len_pk*-byte array.

For every *sk_par* and *I*, *TweakPublic(PublicKey(sk_par), I)* MUST equal *PublicKey(TweakSecret(sk_par, I))*.

### Key Identifiers

A key identifier lets software match an extended key to its parent without re-deriving the child key.
The fingerprint of a key is the first 4 bytes of its identifier.[^why-20-byte-identifier]
A matching identifier does not establish that one key is the parent of another, and software MUST NOT rely on it alone.

The derivation step determines which identifier of the parent key the parent fingerprint uses.[^fingerprint-by-derivation]

| Child derived by | Parent identifier |
| --- | --- |
| *CKDsym* | *SecretKeyIdentifier(sk_par)* |
| *CKDpriv* or *CKDpub* | *PublicKeyIdentifier(pk_par)* |

An extended public key MUST carry the same parent fingerprint as its extended secret key.

#### SecretKeyIdentifier

This function computes a 20-byte key identifier from a secret key.

Input:

- The secret key *sk*: a *len_sk*-byte array

The algorithm *SecretKeyIdentifier(sk)* is defined as:

- Return *cXOF("secret-key-identifier", sk, 20)*.

#### PublicKeyIdentifier

This function computes a 20-byte key identifier from a public key.

Input:

- The public key *pk*: a *len_pk*-byte array

The algorithm *PublicKeyIdentifier(pk)* is defined as:

- Return *cXOF("public-key-identifier", pk, 20)*.

### Extended Key Serialization

This document defines a new extended key serialization and encoding.
An extended key serializes to the following bytes, in order.

| Bytes | Field | Notes |
| --- | --- | --- |
| 1 | version | |
| 4 | *alg_id* | Defined by the profile |
| 1 | depth | as in BIP32 |
| 4 | parent fingerprint | as in [Key Identifiers](#key-identifiers), *0x00000000* for an algorithm root node |
| 8 | child number | *ser64(i)* for child index *i*, *0x0000000000000000* for an algorithm root node |
| 16 | chain code | The chain code of the extended public key or extended secret key, 16 zero bytes for a symmetric secret key without a chain code |
| *len_sk* or *len_pk* | key data | The key, either public or secret |

A chain code MUST only be omitted when an extended secret key was derived by symmetric key derivation. If the next derivation step is *CKDpriv*, *CKDpriv* treats its chain code as absent and computes one.

The extended key is encoded with Bech32m ([BIP350](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki)) under the 1023-character limit that [BIP352](https://github.com/bitcoin/bips/blob/master/bip-0352.mediawiki) defines.[^why-bech32m]

This document defines version 0. Future upgrades will require a new version.[^why-1-byte-version]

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
- The decoder does not support the *alg_id*.
- The HRP is public and the profile has no unhardened support. Hardened-only profiles have no extended public key.
- The key data is not *len_sk* bytes for a secret HRP.
- The key data is not *len_pk* bytes for a public HRP.
- The HRP is public and the chain code is zero.
- The HRP is secret, the chain code is nonzero, and the profile has no unhardened support.
- The profile reports the key data as invalid.

## Backwards Compatibility

Seeds, BIP39 mnemonics, the BIP32 master key and the BIP32 master fingerprint are unchanged. Standardized purposes and paths are not affected. Older wallets will reject the new extended key types and cannot derive keys, by design.

A secp256k1 public key or a derivation path does not reveal whether it was derived with BIP32 or with this document. Standards that build on this document SHOULD identify the derivation scheme and alg_id explicitly, either with the extended key encoding defined here or with a dedicated field or expression, and SHOULD NOT infer them from the key type or path. Path standards SHOULD use a new BIP44 purpose rather than reuse one defined for BIP32.

// TODO: how should the bitcoin dev community maintain a registry of algorithm ids such that we stay compatible.

## Reference Implementation

TODO

## Test Vectors

TODO

## Acknowledgments

We thank Andrew Poelstra, Tim Ruffing, Pieter Wuille, Sjors Provoost, Mike Casey, Davidson Souza, Corey Fields, Ethan Heilman, jrakibi, bc1cindy, Lloyd Fournier and Andrew Toth for their feedback and suggestions.
Olaoluwa Osuntokun for their [secp521r1 key derivation proposal](https://delvingbitcoin.org/t/exploring-p-521-for-bitcoin-bip-32-schnorr-and-musig2/3723).
Conduition for kicking the tires on adding [SLH-DSA fallback option to HD wallets](https://hackmd.io/@conduition/HkyM7uJtZg).

## Footnotes

[^master-domain-separation]: **Why domain separate at the root node?**  
    Domain separation at the root node keeps each algorithm's key hierarchy independent of every other hierarchy, including existing BIP32 secp256k1 hierarchies.
    Without domain separation, a weakness in one algorithm's security assumption, an implementation flaw or a leaked root node with a chain code would compromise the keys of every algorithm.

[^why-bech32m]:
    Bech32m gives every extended key a human readable prefix that names its type and network, and a BCH checksum that detects errors.
    BIP32 gets prefixes such as `xpub` by choosing version bytes for a fixed 78-byte payload, but with variable length key data the leading Base58 characters change with the length.
    Base58 conversion also takes quadratic time in the input length, and its 4-byte checksum lacks the error detection guarantees of a BCH code.

[^why-1-byte-version]: **Why a 1-byte version instead of 4 bytes as in BIP32?**
    The 4 version bytes in BIP32 encode the network and key type, and set the Base58 prefix (e.g. `xpub`).
    The human readable prefix encodes the same information, so the version byte just identifies the serialization format.

[^xsha256-not-hkdf]: **Why is xSHA256 used instead of HKDF?**  
    HKDF ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)) with SHA-512 is a standard way to derive keys from secret inputs, but it is less efficient.
    It first calls HMAC to extract uniform randomness from a potentially biased input, then calls HMAC once per output block to expand the result to the desired length.
    Key derivation already starts from pseudo random input, so the extract step is redundant.
    HMAC also protects against length extension attacks, which is not necessary for key derivation.
    Each HMAC takes at least two calls of the SHA-512 compression function, whereas *xSHA256* computes one SHA256 tagged hash per output block.

[^why-20-byte-identifier]: **Why use cXOF for key identifiers?**  
    For compatibility with BIP32 software, the key identifier has the same 20-byte length.
    BIP32 uses HASH160, which requires RIPEMD-160 in addition to SHA256.
    Because the inputs of the key identifier hash will always be different, there is no reason to stay consistent with BIP32.
    The Bitcoin development community has largely moved past using RIPEMD-160, and the cXOF is already used for derivation, so using the cXOF for identifiers requires no additional primitive.

[^fingerprint-by-derivation]: **Why does the derivation type determine the parent fingerprint?**  
    Generating a public key may be computationally expensive for some signing algorithms (e.g. hash-based digital signatures), so *CKDsym* children use the parent secret key.
    Additionally, keys derived by *CKDsym* may be used for entirely different use cases, such as symmetric cryptography.
    *CKDpub* takes the parent public key as input, so *CKDpriv* also uses the parent public key to compute the same fingerprint.

[^no-hardened-chain-code]: **Why does hardened derivation not use a chain code?**  
    For unhardened derivation, knowledge of an extended public key confers the ability to derive all of the child public keys, whereas knowledge of just the public key does not.
    The chain code adds another layer of protection for the parent secret key by making the tweak unguessable without it.
    Anyone who knows the child secret key and the tweak can compute the parent secret key.
    Hardened derivation takes the parent secret key as input and derives the child secret key directly, instead of deriving a tweak and applying it to the parent secret key.
    A chain code therefore does not add any protection to symmetric key derivation.

[^why-16-byte-chain-code]: **Why 16 bytes for the chain code instead of 32 bytes as in BIP32?**  
    The shorter chain code saves 16 bytes per extended key and is sufficient for the 128-bit security target.

[^chain-code-from-secret]: **Why is the chain code derived from the secret key?**  
    A public key is revealed when its output is spent.
    A chain code computed from the public key would let anyone who sees it derive every unhardened child.

[^why-64-bit-index]: **Why a 64-bit child index instead of a 32-bit one?**  
    Off-chain protocols that update keys frequently may exceed *2<sup>31</sup>* children.
    With a 32-bit index such a protocol needs a second derivation level, which emulates one large index with two 31-bit indices.
    The 4 extra bytes per derivation step add negligible hashing cost.
    A constrained device can store 32-bit indices and set the other 32 bits to 0.

[^hardened-by-tag]:  
    Hardened and unhardened derivation are domain separated by different cXOF tags instead of the most significant bit of the child index. Both derivations use the full 64-bit index range.
