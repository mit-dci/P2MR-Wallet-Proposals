# Algorithm-Agnostic PSBT Signing Fields + P2MR

## Abstract

This document proposes additional fields and updates to roles for [BIP 174](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki) and [BIP 370](https://github.com/bitcoin/bips/blob/master/bip-0370.mediawiki) that let a Partially Signed Bitcoin Transaction (PSBT) carry public keys and signatures for any signature algorithm. Each field names its algorithm with an algorithm ID.

This document also defines a field for [P2MR (BIP 360)](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) leaf scripts.

## Motivation

[BIP 371](https://github.com/bitcoin/bips/blob/master/bip-0371.mediawiki) fields assume 32-byte x-only public keys and 64 or 65-byte Schnorr signatures. Other signature algorithms use public keys and signatures of other lengths, and those lengths vary by signing algorithm. These keys and signatures do not fit existing PSBT fields.

This document defines one set of fields that carries a public key and signature of any length, tagged with an alg ID.

A new algorithm needs an alg ID but does not need a seperate BIP to define new PSBT fields.

Lastly, P2MR spends need their own leaf script field, because a P2MR control block omits the internal key that the BIP 371 leaf script field expects.

## Specification

This document makes the following assumptions.

- `alg_id` is a 1-byte identifier for a signature algorithm.
- `pubkey` is the public key encoding that the algorithm with `alg_id` defines. Its length varies by algorithm and MUST be nonzero.
- `leaf_hash` is the 32-byte BIP 341 tapleaf hash, which P2MR uses unchanged.

A PSBT key already encodes the total length of its keydata. In every field below, `pubkey` is the only variable-length element of the keydata, so its length can be derived from the keydata length.

- For `<alg_id> <pubkey>`, `pubkey` spans keydata bytes 1 through the end.
- For `<alg_id> <pubkey> <leaf_hash>`, `pubkey` spans keydata bytes 1 through the final 32 bytes.

### Input fields

| Name | `<keytype>` | `<keydata>` | `<valuedata>` | Description | Versions Requiring Inclusion | Versions Requiring Exclusion | Versions Allowing Inclusion |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `PSBT_IN_ALG_KEY_ORIGIN` | TBD | `<1-byte alg_id> <pubkey bytes>` | `<compact size uint number of leaf hashes> <32-byte leaf_hash>* <4-byte master key fingerprint> <32-bit little endian uint path element>*` | The leaf hashes of the leaves the key appears in, followed by the master key fingerprint and the derivation path of the key. | | | 0, 2 |
| `PSBT_IN_ALG_SCRIPT_SIG` | TBD | `<1-byte alg_id> <pubkey bytes> <32-byte leaf_hash>` | `<signature>` | A signature from `pubkey` for the leaf with `leaf_hash`. | | | 0, 2 |
| `PSBT_IN_P2MR_LEAF_SCRIPT` | TBD | `<control block>` | `<script> <8-bit uint leaf version>` | A P2MR leaf script and the control block. | | | 0, 2 |

### Output fields

| Name | `<keytype>` | `<keydata>` | `<valuedata>` | Description | Versions Requiring Inclusion | Versions Requiring Exclusion | Versions Allowing Inclusion |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `PSBT_OUT_ALG_KEY_ORIGIN` | TBD | `<1-byte alg_id> <pubkey bytes>` | `<compact size uint number of leaf hashes> <32-byte leaf_hash>* <4-byte master key fingerprint> <32-bit little endian uint path element>*` | The leaf hashes of the leaves the key appears in, followed by the master key fingerprint and the derivation path of the key. | | | 0, 2 |

### P2MR control block

The `PSBT_IN_P2MR_LEAF_SCRIPT` keydata MUST:

- control block MUST have length `1 + 32 * m` for an integer `m` between 0 and 128 inclusive.
- least significant bit of the control byte MUST be 1.
- leaf version in the value MUST equal `control_byte & 0xfe`.

### Roles

This document inherits the existing PSBT roles from BIP 174 and BIP 370.

#### Updater

The updater adds `PSBT_IN_P2MR_LEAF_SCRIPT` for each P2MR leaf a signer may spend through.
It adds `PSBT_IN_ALG_KEY_ORIGIN` and `PSBT_OUT_ALG_KEY_ORIGIN` for each key whose origin it knows.

#### Signer

For each `PSBT_IN_ALG_KEY_ORIGIN` whose fingerprint matches its own, the signer

1. skips the key if it does not support `alg_id`,
2. derives the key along the path with the derivation scheme for `alg_id`,
3. skips the key if the derived public key does not equal `pubkey`,
4. verifies that each listed leaf has a matching `PSBT_IN_P2MR_LEAF_SCRIPT` whose control block and script commit to the input's witness program,
5. signs each listed leaf it agrees to sign with the algorithm for `alg_id`, and
6. adds `PSBT_IN_ALG_SCRIPT_SIG` keyed by the same `alg_id`, `pubkey`, and `leaf_hash`.

The signer applies steps 1 through 3 to `PSBT_OUT_ALG_KEY_ORIGIN` when it verifies that an output belongs to it.

#### Finalizer

For each P2MR input, the finalizer selects a leaf from `PSBT_IN_P2MR_LEAF_SCRIPT` whose `PSBT_IN_ALG_SCRIPT_SIG` signatures satisfy its script. It constructs `PSBT_IN_FINAL_SCRIPTWITNESS` from the signatures, the leaf script, and the control block. The finalizer then removes the fields this document defines, as BIP 174 specifies for other input fields.

### Compatibility

These are new fields added to the existing PSBT format. PSBT's extensible design means old software ignores the new fields.

## Rationale

### Why carry an alg ID?

A signer must know the signing algorithm to sign with. The alg ID unambiguously creates a mapping between the key and the the signing algoriths.

### Why no public key length prefix?

The PSBT key encoding already carries the keydata length, and the public key is the only variable-length element in the keydata.

### Why list leaf hashes in the key origin value?

A key that appears in several leaves gets one origin entry, as in BIP 371's `PSBT_IN_TAP_BIP32_DERIVATION`.

### Why a new P2MR leaf script field?

`PSBT_IN_TAP_LEAF_SCRIPT` takes a BIP 341 control block of length `33 + 32 * m`. A P2MR control block has length `1 + 32 * m`, and both lengths pass a BIP 371 length check. A BIP 371 parser therefore accepts a P2MR control block and reads the first Merkle path node as the internal key, so a separate field is needed to remove that ambiguity.

## Open questions

- Does a signature carry a sighash byte? Each algorithm's consensus rules decide whether the witness signature includes one and how `PSBT_IN_SIGHASH_TYPE` maps to it.

## Test vectors

TBD
