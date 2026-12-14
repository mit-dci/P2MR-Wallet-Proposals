# Multi-Scheme Key Derivation Standard

## Abstract

This document standardizes key derivation for multiple signature algorithms from a single seed. It defines a new extended key version whose semantics specify how to expand key material for a given signature algorithm, including algorithms that do not use elliptic curve cryptography.

## Background

[BIP32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki) defines a hierarchy of secp256k1 keys derived from a single seed. Its unhardened mode derives child public keys from a parent public key alone, which lets watch-only wallets (as well as other use cases) generate addresses without the private key.

Path standards built on BIP32 recommend tree layouts for each output type and/or application specific use case. [BIP44](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki) defines the purpose, coin type, account, change and index levels.
[BIP49](https://github.com/bitcoin/bips/blob/master/bip-0049.mediawiki), [BIP84](https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki) and [BIP86](https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki) use that layout for nested SegWit, native SegWit and Taproot outputs.

Other standards use BIP32 style derivation on other signing algorithms and cryptographic constructions. [SLIP-10](https://github.com/satoshilabs/slips/blob/master/slip-0010.md) applies BIP32 to other elliptic curves (e.g. ed25519). [EIP-2333](https://eips.ethereum.org/EIPS/eip-2333) derives BLS12-381 keys. [SLIP-21](https://github.com/satoshilabs/slips/blob/master/slip-0021.md) derives uniform symmetric keys by label rather than by child key index.

New derivation constructions for post-quantum cryptographic schemes, such as [Project Eleven's construction](https://www.projecteleven.com/blog/generating-post-quantum-keypairs-from-a-single-24word-seed-phrase), only derive keys for post-quantum cryptographic schemes that do not have keys that exceed 64 bytes (i.e. the output of HMAC-SHA512).

[BIP360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) defines P2MR, an output that commits to a Merkle tree of script leaves. Each leaf sets its own spending condition, and different leaves MAY use different signature algorithms. These algorithms MAY break two assumptions BIP32 makes.

- Lack of key re-randomization. Hash-based schemes such as SLH-DSA and SHRINCS have none, so they support only hardened derivation.
- More than 64 bytes. Some algorithms need more key material than one HMAC-SHA512 output. P-521, for example, needs 74 bytes to generate a FIPS 186-5 compliant scalar.

This document addresses both without requiring wallets to replace their seed or their backups.

## Design Rationale

- Wallets derive keys for new algorithms from their existing seed.
- Key material can exceed one HMAC-SHA512 output.
- Some signing algorithms MAY support unhardened derivation, while others do not under the same wallet setup.
- One output can combine a static key, reused across addresses, with keys derived fresh per address. Nothing in this document precludes either.
- Keys derived for distinct cryptographic schemes should have domain separation such that a leaked key for one scheme does not reveal the key for another scheme. P2MR design is built for redundancy and resilience against weak cryptographic constructions. I.e. if one cryptographic scheme is weakened the user can still sign with others. Under the same logic, if one extended key is leaked and the underlying cryptographic scheme is weakened, an adversary should not be able to derive keys for the other cryptographic schemes.

## Specification

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT", and "MAY" are to be interpreted as described in RFC 2119.

This document does not assume specific cryptographic schemes. It is designed to be agnostic to the underlying cryptographic schemes. Each scheme plugs in through a profile that covers key derivation only.

This document uses language and conventions borrowed from BIP32.
Variables postfixed wiht `_par` are parent related key material.

### Overview

```mermaid
flowchart TB
  M["Master (secp256k1)<br/>BIP32 from BIP39 seed"]
  A["m / X' / coin' / account'<br/>BIP32 hardened, secp256k1"]
  S["alg' = SHRINCS<br/>Convert"]
  P["alg' = P-521<br/>Convert"]
  S1["Static key<br/>(no children)"]
  S2["change' / index'<br/>hardened only"]
  P1["change / index<br/>unhardened or hardened"]
  M --> A
  A --> S
  A --> P
  S --> S1
  S --> S2
  P --> P1
```

Before `alg'` every node is an ordinary BIP32 node. The `alg'` step is the only place this document changes derivation.
Past `alg'` every node belongs to exactly one specific signing algorithm defined by its [profile](#algorithm-profiles).

### Derivation Path

```
m / X' / coin' / account' / alg' / ...
```

- `X'` is the purpose. // TODO assign a value. 360'?
- `coin'` follows SLIP-44.
- `account'` follows BIP44.
- `alg'` is the hardened index `2^31 + alg_id`, where `alg_id` comes from the algorithm's profile.
- The levels past `alg'` depend on the profile and on the wallet's use case. See [Recommended Layouts](#recommended-layouts).

Note every level before and including `alg'` MUST be hardened, even if the signing algorithm supports unhardened derivation. Keys derived past `alg'` MAY be unhardened if the profile support s it.

### The Expansion Function (E)

New signing algorithms may need key material larger than what is provided by BIP32.
We define a new expansion function E, that takes a parent chain code, an algorithm id, a role, and a data payload, and produces a key of variable length and a 32 byte chain code.

`c` is the parent chain code.
`data` is the parent key and the child index, encoded as the `role` table below specifies.
`n` is length of the key in bytes.

HKDF-Expand is defined in [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869).

The info domain seperator string is a concatenation of the string "MSKD", the algorithm id, the role, and the data, so no output of one derivation step can be used as the output of another.

```
E(c, alg_id, role, data, n) = HKDF-Expand-SHA512(PRK = c, info = "MSKD" || ser32(alg_id) || ser8(role) || data, L = n + 32)
I_L = first n bytes of E
I_R = last 32 bytes of E
```

// TODO: state why chaincode needs to stay 32 bytes!

// TODO: RFC 5869 asks for a PRK of at least HashLen (64 bytes for SHA-512) and `c` is 32 bytes. Either keep HKDF-Expand-SHA512 and state the exception, or switch to HKDF-Expand-SHA256, where a 32-byte PRK is in spec.

#### Roles (TODO: find a better name)

Different signing algorithms may have different key encodings. A role defines how to encode the parent key material with the child key index into the `data` field the [expansion function](#the-expansion-function-e).

`ser_sk` and `ser_pk` are signing algorithm specific secret and public key encodings.
`i` is the child index.

| `role` | Name | Used for | `data` |
| --- | --- | --- | --- |
| `0x00` | convert step | the `alg'` step | `ser256(sk_acct) \|\| ser32(i)` |
| `0x01` | hardened | hardened steps past `alg'` | `ser_sk(sk_par) \|\| ser32(i)` |
| `0x02` | unhardened | unhardened steps past `alg'` | `ser_pk(pk_par) \|\| ser32(i)` |

### Derivation at alg'

Every node before `alg'` is an ordinary BIP32 node, but new signing algorithms may need a key in its own format.

It replaces the BIP32 child derivation at the `alg'` level with E, and it outputs the algorithm's root extended key in place of a secp256k1 child.
Every later step for that signing algorithm derives from this root.

Let `(k_acct, c_acct)` be the secp256k1 secret key and chain code of the account node, and `i = 2^31 + alg_id`.

```
(I_L, I_R) = E(c_acct, alg_id, role=0x00, ser256(k_acct) || ser32(i), L_sk)
sk         = ToKey(I_L)
c          = I_R
```

The result `(sk, c)` is an algorithm specfic root extended secret key. `ToKey` is defined by the profile and must convert the expanded key material into the algorithm's secret key format.

// TODO: define what happens if `ToKey` reports the output as invalid.

// TODO: should ToKey always just take 32 bytes and expansion is defined by the profile?

### Derivation Past alg'

This section describes how to combine child key material with the output of E to derive a new key, specific to the signing algorithm.
We define two, non mutually exclusive function for combine.

- `CombineHardened` must specify how to take a parent secret key and derive new secret key material.
- if a profile supports unhardened derivation, it must specify:
  - `CombinePublic` to take a parent public key and derive new public key material.
  - `CombinedHardened` from above

Let `(sk_par, c_par)` be a parent node past `alg'`, and `pk_par = PublicKey(sk_par)`.

Hardened child, `i >= 2^31`, only if the profile supports hardened derivation.

```
(I_L, I_R) = E(c_par, alg_id, role=0x01, ser_sk(sk_par) || ser32(i), L_sk)
sk_i       = CombineHardened(sk_par, I_L)
c_i        = I_R
```

Unhardened child, `i < 2^31`, only if the profile supports unhardened derivation.

```
(I_L, I_R) = E(c_par, alg_id, role=0x02, ser_pk(pk_par) || ser32(i), L_pk)
sk_i       = CombinedHardened(sk_par, I_L)
pk_i       = CombinePublic(pk_par, I_L)
c_i        = I_R
```

`CombinePublic(PublicKey(sk_par), I_L)` MUST equal `PublicKey(CombinedHardened(sk_par, I_L))`. If a combine function reports an invalid result, the wallet MUST skip index `i` and continue with `i + 1`, as in BIP32.

// TODO: would it be better if we error out instead of skipping?

### Algorithm Profiles

A profile defines key derivation for one parameter set of one algorithm and nothing else. Scripts, opcodes and descriptor syntax belong to their own specifications. Two parameter sets of the same algorithm that produce different public keys from the same secret MUST use different `alg_id` values.

Each profile MUST specify the following.

| Field | Meaning |
| --- | --- |
| `alg_id` | 31-bit identifier, unique in the registry |
| `L_sk` | the serialized length of the secret key |
| `L_pk` | the serialized length of the public key |
| `ToKey` | pseudo random bytes to algo specific secret key |
| `PublicKey` | secret key to public key |
| Hardened support | `n_hardened` and `CombineHardened`, or "unsupported" |
| Unhardened support | `n_unhardened`, `CombinedHardened` and `CombinePublic`, or "unsupported" |
| `Fingerprint` | 4-byte identifier of a node, see [Fingerprints](#fingerprints) |

### Fingerprints

Nodes before and at the account level use the BIP32 fingerprint, the first 4 bytes of `HASH160(ser_P(pk))` over secp256k1. The master fingerprint in PSBT key origins and descriptors is therefore unchanged.

Nodes past `alg'` use the profile's `Fingerprint`.

- If the profile supports unhardened derivation, `Fingerprint` MUST be the first 4 bytes of hash160 of the serialized public key.
- Otherwise `Fingerprint` MUST be the first 4 bytes of `HASH160("MSKD-FP" || ser32(alg_id) || c)`, where `c` is the node's chain code. This avoids running an expensive key generation for intermediate hash-based nodes.

TODO decide whether the second rule is worth the asymmetry.

### WIP - Extended Key Serialization

// TODO: this section really increases the scope. Bech32m is a better fit if we want to keep a HRP. base58 is tougher to work with if the payload length is variable.

Extended keys are encoded in Bech32m. The human-readable part (HRP) tells a person whether the key is secret. The payload carries everything a wallet needs. Implementations MUST read the type and `alg_id` from the payload and MUST NOT infer them from the human-readable part.

| Type | HRP (mainnet / test) | Holds |
| --- | --- | --- |
| `0x01` signing algorithm secret | TODO, for example `xsk` / `tsk` | any node past `alg'` |
| `0x02` signing algorithm public | TODO, for example `xpk` / `tpk` | any node past `alg'`, profiles with unhardened support only |

Payload layout.

| Bytes | Field | Notes |
| --- | --- | --- |
| 1 | type | from the table above |
| 4 | `alg_id` | |
| 1 | depth | as in BIP32 |
| 4 | parent fingerprint | as in [Fingerprints](#fingerprints) |
| 4 | child number | as in BIP32 |
| 32 | chain code | |
| `L` | key data | |

Keys derived at or before account' and its secp256k1 public key SHOULD be treated as secret and MUST NOT leave the signer (see [Security Considerations](#security-considerations)).

Wallets MUST reject an algorithm key whose `alg_id` it does not know.
Wallets MUST reject type `0x02` for a profile without unhardened support.

## Backwards Compatibility

Seeds, BIP39 mnemonics, master keys and master fingerprints are unchanged. Existing purposes and paths are unaffected. Older wallets reject the new extended key types and cannot derive past `alg'`, by design.

## Algorithm Registry

| `alg_id` | Profile |
| --- | --- |

## Open Questions

- Can we delegate the key expansion to a specific algo or does it need to be defined as part of E
  - its possible to leave more of bip32 untouched and just feed 32 bytes?
  - Or is better to define the standard on how keys are meant to be expanded.

- Should we have a non-mutually exclusive document that is just BIP32 without hardened derivation
  - Does mod secp256k1_group_order bias the derived keys? 

- Should the algorithm specific path be at the master node? `m/alg'`?
  - Potentially more compatible and composable
  - Watch only functionality is per account by a composite descriptor with the public components under each alg' separately

Specifics:

- Bech32m guarantees its error detection only up to 90 characters, and these keys run longer. Consider a longer checksum, as in codex32 long codes.

===== Everything past this point is notes and will be removed

### Recommended Layouts

These layouts are recommendations. A wallet records its layout in its descriptor or wallet policy.

#### Per-address keys

Every algorithm gets fresh keys at every address. Keys that appear together in one address MUST use the same `change` and `index`.

```
hardened-only profiles     m / X' / coin' / account' / alg' / change' / index'
unhardened-capable         m / X' / coin' / account' / alg' / change  / index
```

#### Mixed derived and static keys

E.g A static hash-based key used in a fallback emergency key scenario plus per-address elliptic curve keys.
Assuming that the static hash-based cryptographic key is generally never used becauase its cost prohibitive, and signer will continue to use unhardened derivation for the main use case, then this layout is recommended.

```
static: m / X' / coin' / account' / alg'
unhardened-capable         m / X' / coin' / account' / alg' / change  / index
```

Note that this layout does have privacy implications. In the worst case where the emergency leaf is revealed in multiple seperate transactions, that would cluster outputs unambiguously. We can, however, add and drop a random value in the corresponding  tapscript to prevent this clustering until the emergency leaf is used. // todo: cite conduition blog

#### Several keys of one algorithm in one output

Give each key its own pair of `change` values, using BIP389 multipath, for example `<0;1>` for the first key and `<2;3>` for the second. This follows BIP388.

### Descriptors and Wallet Policies

// Note: this section is mostly personal notes for my self to see how descriptors may work. And will be move later to a seperate document.

This section sketches how output descriptors and wallet policies could express these keys.
`mr()` stands for a P2MR descriptor that commits to a script tree with no internal key, and `pk()` stands for whatever the descriptor specification emits for a typed key.

Each key expression MUST carry its algorithm, either through an algorithm wrapper such as `shrincs()`, `p521()`, `hybrid(shrincs(), p521())` or through the `alg_id` in an algorithm extended key.
A wrapper around an account key MUST be followed by the matching `alg'` step, and a wallet MUST reject a mismatch.

Per-address keys for both algorithms example.

```
mr({
  pk(shrincs([beefcafe/X'/0'/0']xak1.../0'/<0';1'>/*')),
  pk(p521([beefcafe/X'/0'/0']xak1.../1'/<0;1>/*))
})
```

Static SHRINCS key plus unhardened P-521. Every address could be derived from public data.

```
mr({
  pk(shrincs([beefcafe/X'/0'/0'/0']<48-byte SHRINCS public key>)),
  pk([beefcafe/X'/0'/0'/1']xpk1.../<0;1>/*)
})
```

The same as a BIP388 wallet policy.

```
template   mr({pk(@0),pk(@1/**)})
@0         shrincs([beefcafe/X'/0'/0'/0']<48-byte SHRINCS public key>)
@1         [beefcafe/X'/0'/0'/1']xpk1...
```

A hybrid leaf that requires both algorithms places both key expressions in the same leaf with the same `change` and `index`. How the leaf script combines them is out of scope.

Open questions:

- Whether raw public keys need a typed encoding of their own in BIP388 key information vectors.

## Rationale

### Why a role byte

The same `(c, sk)` pair could otherwise feed the convert step, a hardened step and an unhardened step. The role byte keeps those outputs independent, so no step's output can serve as another step's key.

### Why the algorithm is not encoded in the account key

An account key has no single algorithm. It becomes specific to an algorithm only at `alg'`. Algorithm keys past `alg'` do have one algorithm, so their serialization carries `alg_id` and a wallet cannot feed, for example, a SHRINCS node into P-521 key generation.

## Security Considerations

### Public keys before alg'

Hardened derivation before `alg'` relies on HMAC-SHA512, not on the hardness of secp256k1. The curve matters only if a public key before `alg'` leaves the signer. An attacker who breaks secp256k1 and holds the master xpub recovers the master secret and derives everything past it, including every post-quantum key.

- Wallets MUST NOT export public keys or extended public keys for any node before `alg'` under purpose `X'`.
- Account xpubs already exported under other purposes, such as `m/86'/0'/0'`, sit on hardened sibling branches and cannot reach `m/X'`.
- A previously exported master xpub breaks this guarantee. TODO decide whether to define an optional root at the BIP39 seed for wallets that can prove their master xpub never left the device.
- The master fingerprint is a hash and is safe to share.

### Isolation between algorithms

Algorithms branch at hardened `alg'` siblings and use distinct `alg_id` values in E. A leaked algorithm extended key, together with a break of that algorithm, exposes only keys at or below that node.

### Unhardened elliptic curve keys

As in BIP32, an algorithm extended public key together with any one of its unhardened child secret keys reveals the parent secret key. This holds classically. If the algorithm itself breaks, an exposed algorithm public key reveals every key derived beneath it.

### Static stateful keys

A static SHRINCS key shares one stateful signing budget across every address in the account. Every signer of that account MUST coordinate the counter. A wallet restored from seed does not know the counter and MUST sign through the stateless path, as the SHRINCS specification requires.

// OR other path based

## Test Vectors

TODO
