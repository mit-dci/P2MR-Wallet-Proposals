# Multi-Scheme Key Derivation Standard

## Abstract

This document standardizes key derivation for multiple signature algorithms from a single seed. Each signature algorithm gets its own key tree, forked from the seed with a domain separated tag. Derivation is HKDF over bytes, and every operation in a signature algorithm's group lives in that algorithm's profile, including algorithms that do not use elliptic curve cryptography.

## Background

[BIP32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki) defines a hierarchy of secp256k1 keys derived from a single seed. Its unhardened mode derives child public keys from a parent public key alone, which lets watch-only wallets (as well as other use cases) generate addresses without the private key.

Path standards built on BIP32 recommend tree layouts for each output type and/or application specific use case. [BIP44](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki) defines the purpose, coin type, account, change and index levels.
[BIP49](https://github.com/bitcoin/bips/blob/master/bip-0049.mediawiki), [BIP84](https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki) and [BIP86](https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki) use that layout for nested SegWit, native SegWit and Taproot outputs.

Other standards use BIP32 style derivation on other signing algorithms and cryptographic constructions. [SLIP-10](https://github.com/satoshilabs/slips/blob/master/slip-0010.md) applies BIP32 to other elliptic curves (e.g. ed25519) and gives each curve its own master key by keying the master HMAC with a per-curve string. [EIP-2333](https://eips.ethereum.org/EIPS/eip-2333) derives BLS12-381 keys with HKDF. [SLIP-21](https://github.com/satoshilabs/slips/blob/master/slip-0021.md) derives uniform symmetric keys by label rather than by child key index. [BIP85](https://github.com/bitcoin/bips/blob/master/bip-0085.mediawiki) derives other secrets from a BIP32 node with a tagged HMAC-SHA512.

New derivation constructions for post-quantum cryptographic schemes, such as [Project Eleven's construction](https://www.projecteleven.com/blog/generating-post-quantum-keypairs-from-a-single-24word-seed-phrase), only derive keys for post-quantum cryptographic schemes that do not have keys that exceed 64 bytes (i.e. the output of HMAC-SHA512).

[BIP360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) defines P2MR, an output that commits to a Merkle tree of script leaves. Each leaf sets its own spending condition, and different leaves MAY use different signature algorithms.

Newer signing algorithms may not be compatible with BIP32 out the gate. Some algorithms, may require additional key material than what HMAC-SHA512 can produce. Others may not support publick key derivation. And lastly, group operations specific to secp256k1 may impose security concerns if used in combinations with other algorithms. Users may need to support create multiple disjoin spending paths that use different signing algorithms or hybrid spending paths using different signing algorithms.

This document addresses generalizes BIP32 to support multiple signing algorithms.

## Design Rationale

- Wallets derive keys for new algorithms from their existing seed.
- The core derivation is hasbed based key derivation using HKDF. It performs no modular reduction and no group arithmetic.
- Key material can exceed one HMAC-SHA512 output.
- Some signing algorithms MAY support unhardened derivation, while others do not under the same wallet setup.
- One output can combine a static key, reused across addresses, with keys derived fresh per address. Nothing in this document precludes either.
- Keys derived for distinct cryptographic schemes MUST be domain separated such that a leaked key for one scheme does not reveal the key for another scheme.

## Specification

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT", and "MAY" are to be interpreted as described in RFC 2119.

This document does not assume specific cryptographic schemes. It is designed to be agnostic to the underlying cryptographic schemes. Each scheme plugs in through a profile that covers key derivation only.

This document uses language and conventions borrowed from BIP32.
Variables postfixed with `_par` are parent related key material.

### Overview

```mermaid
flowchart TB
  S["BIP39 seed"]
  B["BIP32 master (secp256k1)<br/>unchanged"]
  MS["SHRINCS master<br/>HMAC key = MSKD seed || alg_id"]
  MP["P-521 master<br/>HMAC key = MSKD seed || alg_id"]
  S1["X' / coin' / account'<br/>static key"]
  S2["X' / coin' / account' / change' / index'<br/>hardened"]
  P1["X' / coin' / account' / change / index<br/>unhardened"]
  S --> B
  S --> MS
  S --> MP
  MS --> S1
  MS --> S2
  MP --> P1
```

Every signing algorithm derives its own master key from the seed. Each master node is domain seperated using a distinct tag.
This document generalizes parts of BIP32 that are specific to secp256k1. Specifically, we remove the modular reduction step and any group arithmetic (functions CKDpriv and CKDpub in BIP32) and replace that with a generic combine step. Lastly, for algorithms that require more than 64 psuedo random bytes we use HKDF-Expand to stretch the output to the required length.

This docuemnt also specifies a new purpose level to seperate future use cases.

The BIP32 secp256k1 tree is untouched and no algorithm tree derives from it.

### The Expansion Function (E)

E is the HMAC-SHA512 step from BIP32 followed by HKDF-Expand ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)).

```
E(par_cc, alg_id, role, data, n):
  PRK = HMAC-SHA512(key = par_cc, data = data)
  OKM = HKDF-Expand-SHA512(PRK = PRK, info = "MSKD" || ser32(alg_id) || ser8(role), L = n + 32)
I_L = first n bytes of E
I_R = last 32 bytes of E
```

`key` is the parent chain code, or the master key string at the master step.
`data` is the input key material, encoded as the [role](#roles-todo-find-a-better-name) specifies.
`n` is the number of key bytes the step needs. set by each specific signature profile.

The HMAC-SHA512 step is the one BIP32 computes at every step, with the chain code as the key and the parent key and index as the message. HKDF-Expand then stretches that 64-byte output to any length the profile asks for, under an info string that binds the output to the algorithm and the role.

E never interprets its output. It performs no reduction modulo any group order.

// TODO: state why chaincode needs to stay 32 bytes!
// TODO: also do we need it anymore? Does it serve its original purpose.

#### Roles (TODO: find a better name)

A role names the step and defines how the step encodes its input into `data`.

`ser_sk` and `ser_pk` are signing algorithm specific secret and public key encodings.
`i` is the child index.
`S` is the seed, as in BIP32.

| `role` | Name | Used for | `data` |
| --- | --- | --- | --- |
| `0x00` | master | the master key | `S` |
| `0x01` | hardened | hardened child steps | `ser_sk(sk_par) \|\| ser32(i)` |
| `0x02` | unhardened | unhardened child steps | `ser_pk(pk_par) \|\| ser32(i)` |
<!-- | `0x03` | fingerprint | node fingerprints | empty | -->

### Master Key Generation

Every algorithm derives its master directly from the seed, with a distinct HMAC key.

```
key_m      = "MSKD seed" || ser32(alg_id)
(I_L, I_R) = E(key_m, alg_id, role=0x00, S, n_key)
sk_m       = ToKey(I_L)
c_m        = I_R
```

`(sk_m, c_m)` is the algorithm's master extended secret key. `ToKey` is defined by the profile.

// TODO: define what happens if `ToKey` reports the output as invalid at the master.

### Child Key Derivation

Let `(sk_par, cc_par)` be a parent node.

Hardened child, `i >= 2^31`.

```
(I_L, I_R) = E(cc_par, alg_id, role=0x01, ser_sk(sk_par) || ser32(i), n_key)
sk_i       = ToKey(I_L)
c_i        = I_R
```

The hardened child key is the profile's key built from fresh bytes. It does not depend on the parent key's algebra, so every profile supports hardened derivation.

Unhardened child, `i < 2^31`, only if the profile supports unhardened derivation.

```
pk_par     = PublicKey(sk_par)
(I_L, I_R) = E(cc_par, alg_id, role=0x02, ser_pk(pk_par) || ser32(i), n_tweak)
sk_i       = CombineSecret(sk_par, I_L)
pk_i       = CombinePublic(pk_par, I_L)
c_i        = I_R
```

`CombinePublic(PublicKey(sk_par), I_L)` MUST equal `PublicKey(CombineSecret(sk_par, I_L))`.

`ToKey`, `CombineSecret` and `CombinePublic` take as input pseudo random bytes from the HKDF-Expand step. Each SHOULD parse those bytes however it defines them and report an invalid result where its group has one. If any of them reports an invalid result, the wallet MUST skip index `i` and continue with `i + 1`, as in BIP32.

// TODO: would it be better if we error out instead of skipping?

### Algorithm Profiles

A profile defines key derivation for one parameter set of one algorithm and nothing else. Scripts, opcodes and descriptor syntax belong to their own specifications. Two parameter sets of the same algorithm that produce different public keys from the same secret MUST use different `alg_id` values.

Each profile MUST specify the following.

| Field | Meaning |
| --- | --- |
| `alg_id` | 31-bit identifier, unique in the registry |
| `n_key` | bytes `ToKey` consumes |
| `ToKey` | `n_key` pseudo random bytes to an algorithm secret key, or invalid |
| `ser_sk` | secret key encoding |
| `PublicKey` | secret key to public key |
| `ser_pk` | public key encoding |
| Unhardened support | `n_tweak`, `CombineSecret` and `CombinePublic`, or "unsupported" |

// TODO: should ntweak be defined seperately?
// TODO: does it make sense to always defeine CombineSecret, even for hardened only profiles?

### Fingerprints

A node's fingerprint is

```
PRK               = HMAC-SHA512(key = c, data = "")
Fingerprint(node) = HKDF-Expand-SHA512(PRK = PRK, info = "MSKD" || ser32(alg_id) || ser8(0x03), L = 4)
```

where `c` is the node's chain code. The fingerprint needs no key generation, so a hash-based node gets one without running its expensive key generation. It depends on the chain code alone, so a watch-only wallet that holds an algorithm extended public key computes the same fingerprint as the signer.

The fingerprint of an algorithm's master is that algorithm's master fingerprint. It differs from the BIP32 master fingerprint and from every other algorithm's master fingerprint, so a key origin MUST name the algorithm next to the fingerprint. See [Descriptors and Wallet Policies](#descriptors-and-wallet-policies).

### Derivation Path

Paths keep the BIP44 shape inside each algorithm's tree.

```
m / X' / coin' / account' / ...
```

- `X'` is the purpose. // TODO assign a value. 360'?
- `coin'` follows SLIP-44.
- `account'` follows BIP44.
- The levels past `account'` depend on the profile and on the wallet's use case. See [Recommended Layouts](#recommended-layouts).

Every level up to and including `account'` MUST be hardened, even if the signing algorithm supports unhardened derivation. Keys derived past `account'` MAY be unhardened if the profile supports it.

A path alone no longer identifies a key. The same path under two algorithms gives two unrelated keys. Wallets MUST carry the `alg_id` alongside every path they record.

## Backwards Compatibility

Seeds, BIP39 mnemonics, the BIP32 master key and the BIP32 master fingerprint are unchanged. Existing purposes and paths are unaffected, because no algorithm tree derives from the BIP32 master. Older wallets reject the new extended key types and cannot derive algorithm keys, by design.

## Algorithm Registry

| `alg_id` | Profile |
| --- | --- |

## Open Questions

- Should key origins in descriptors and PSBTs carry the algorithm master fingerprint, or the BIP32 master fingerprint as the wallet's identity plus `alg_id`? Hardware wallets identify themselves by the BIP32 master fingerprint today.
- Is the purpose level still needed now that the master HMAC key separates algorithms? It still separates output types inside one algorithm's tree.
- Should the master step accept the BIP32 master secret key instead of the seed, for signers that store only the master xprv?

Specifics:

- Bech32m guarantees its error detection only up to 90 characters, and these keys run longer. Consider a longer checksum, as in codex32 long codes.

===== Everything past this point is notes and will be removed =======

### WIP - Extended Key Serialization

// TODO: this section really increases the scope. Bech32m is a better fit if we want to keep a HRP. base58 is tougher to work with if the payload length is variable.

Extended keys are encoded in Bech32m. The human-readable part (HRP) tells a person whether the key is secret. The payload carries everything a wallet needs. Implementations MUST read the type and `alg_id` from the payload and MUST NOT infer them from the human-readable part.

| Type | HRP (mainnet / test) | Holds |
| --- | --- | --- |
| `0x01` signing algorithm secret | TODO, for example `xsk` / `tsk` | any node |
| `0x02` signing algorithm public | TODO, for example `xpk` / `tpk` | any node, profiles with unhardened support only |

Payload layout.

| Bytes | Field | Notes |
| --- | --- | --- |
| 1 | type | from the table above |
| 4 | `alg_id` | |
| 1 | depth | as in BIP32 |
| 4 | parent fingerprint | as in [Fingerprints](#fingerprints) |
| 4 | child number | as in BIP32 |
| 32 | chain code | |
| `L` | key data | `ser_sk` or `ser_pk` |

Wallets MUST reject an algorithm key whose `alg_id` it does not know.
Wallets MUST reject type `0x02` for a profile without unhardened support.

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

E.g A static hash-based key used in a fallback emergency key scenario plus per-address elliptic curve keys.
Assuming that the static hash-based cryptographic key is generally never used because its cost prohibitive, and signer will continue to use unhardened derivation for the main use case, then this layout is recommended.

```
static (hash-based tree)   m / X' / coin' / account'
unhardened (EC tree)       m / X' / coin' / account' / change / index
```

Note that this layout does have privacy implications. In the worst case where the emergency leaf is revealed in multiple separate transactions, that would cluster outputs unambiguously. We can, however, add and drop a random value in the corresponding tapscript to prevent this clustering until the emergency leaf is used. // todo: cite conduition blog

#### Several keys of one algorithm in one output

Give each key its own pair of `change` values, using BIP389 multipath, for example `<0;1>` for the first key and `<2;3>` for the second. This follows BIP388.

### Descriptors and Wallet Policies

// Note: this section is mostly personal notes for my self to see how descriptors may work. And will be move later to a separate document.

This section sketches how output descriptors and wallet policies could express these keys.
`mr()` stands for a P2MR descriptor that commits to a script tree with no internal key, and `pk()` stands for whatever the descriptor specification emits for a typed key.

Each key expression may carry its algorithm, either through an algorithm wrapper such as `shrincs()`, `p521()`, `hybrid(shrincs(), p521())` or through the `alg_id` in an algorithm extended key. A wallet MUST reject a key whose `alg_id` does not match its wrapper. The key origin fingerprint is the algorithm master fingerprint, so the wrapper is what tells a wallet which tree a fingerprint belongs to.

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

There is also no assurance that wallets currently have not exported a master level xpub -- although most hardware wallets blacklist specific paths. And a weakness in secp256k1 would potentialy comporimise future signature algorithms derived from the same seed.

### Why a role byte

The same chain code and key could otherwise feed a hardened and unhardened step. The role byte keeps those outputs independent. i.e a step's output can serve as another step's key.

## Security Considerations

### extended public keys

TODO:  extended public keys using bip32 as is should be considered as sensative as the private keys.

### Static stateful keys

A static SHRINCS key shares one stateful signing budget across every address in the account. Every signer of that account MUST coordinate the counter. A wallet restored from seed does not know the counter and MUST sign through the stateless path, as the SHRINCS specification requires.

## Test Vectors

TODO
