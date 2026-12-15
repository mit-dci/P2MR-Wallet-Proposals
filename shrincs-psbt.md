# SHRINCS PSBT

## Abstract

This document proposes additional fields and updates to roles for [BIP 174 PSBTv0](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki) and [BIP 370 PSBTv2](https://github.com/bitcoin/bips/blob/master/bip-0370.mediawiki) that let a Partial Signed Bitcoin Transaction (PSBT) carry SHRINCS data. The fields carry signatures and other metadata relevant to spending outputs that SHRINCS constrains.

## Motivation

Existing PSBT signature fields such as [Taproot PSBT fields (BIP 371)](https://github.com/bitcoin/bips/blob/master/bip-0371.mediawiki) assume 32-byte x-only keys and 64/65-byte Schnorr signatures. The SHRINCS signature algorithm does not offer a drop-in replacement for these existing fields.

In brief, SHRINCS signatures have variable length in some cases, and signers MAY require additional information that may not be available to them.

## Specification

This document makes the following assumptions.

- SHRINCS keys appear in some script tree construction (P2MR), and `leaf_hash` is the BIP 341 tapleaf hash.
- This document is agnostic to the leaf version.
- The consensus spec fixes `ctx` as a constant, so the PSBT does not carry it. ?

### Input fields

| Name | `<keytype>` | `<keydata>` | `<valuedata>` | Description | Versions Requiring Inclusion | Versions Requiring Exclusion | Versions Allowing Inclusion |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `PSBT_IN_SHRINCS_KEY_ORIGIN` | TBD | `<48-byte pubkey> <32-byte leaf_hash>` [^key-data] | <4 byte fingerprint> <32-bit little endian uint path element>* | The 4 byte master key fingerprint concatenated with the derivation path. The derivation path is represented as 32-bit little endian unsigned integer indexes concatenated with each other. | | | 0, 2 |
| `PSBT_IN_SHRINCS_SF_STRUCTURE` | TBD | `<48-byte pubkey>` | `<1-byte shape> <1-byte depth>` | The FXMSS tree structure the key was generated with. | | | 0, 2 |
| `PSBT_IN_SHRINCS_SF_SIG` | TBD | `<48-byte pubkey> <32-byte leaf_hash>` | `<signature>` | Stateful signature. Between 548-4619 bytes. Finalizers should remove this field after constructing `PSBT_IN_FINAL_SCRIPTWITNESS`. | | | 0, 2 |
| `PSBT_IN_SHRINCS_SL_SIG` | TBD | `<48-byte pubkey> <32-byte leaf_hash>` | `<signature>` | Stateless signature, exactly 5777 bytes. Finalizers should remove this field after constructing `PSBT_IN_FINAL_SCRIPTWITNESS`. | | | 0, 2 |

### Output fields

| Name | `<keytype>` | `<keydata>` | `<valuedata>` | Description | Versions Requiring Inclusion | Versions Requiring Exclusion | Versions Allowing Inclusion |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `PSBT_OUT_SHRINCS_KEY_ORIGIN` | TBD | `<48-byte pubkey> <32-byte leaf_hash>` | <4 byte fingerprint> <32-bit little endian uint path element>* | The 4 byte master key fingerprint concatenated with the derivation path. The derivation path is represented as 32-bit little endian unsigned integer indexes concatenated with each other. | | | 0, 2 |
| `PSBT_OUT_SHRINCS_SF_STRUCTURE` | TBD | `<48-byte pubkey>` | `<1-byte shape> <1-byte depth>` | Required to rebuild `sf_root` when verifying self-spend outputs. | | | 0, 2 |

### Roles

This document inherits the existing PSBT roles from BIP 174 and BIP 370.

#### Finalizer

The finalizer constructs the final script witness.
For every input with a `PSBT_IN_SHRINCS_SF_SIG` or `PSBT_IN_SHRINCS_SL_SIG` field, the finalizer should include the signature in the final script witness with the appropriate indicator byte.

If both fields are present, the finalizer may arbitrarily choose which one to include in the final script witness.

### Compatibility

These are new fields added to the existing PSBT format. PSBT's extensible design means old software ignores the new fields.

## Open questions

- Does P2MR require anything extra?
  - BIP 371 already defines `PSBT_IN_TAP_MERKLE_ROOT`.
- Does hypertree pruning change `sl_root`? If so, the origin field must carry the pruning parameters.
- One field set per scheme, or a generic PQ field keyed by (alg_id || pubkey)?
- What sets the `ctx` argument of `shrincs_sign`?

## Notes (to remove later)

- Can the updater include cached data for the signer? If so, this document should define fields for it.
- Signers can cache or generate the tree components needed for signing in many ways.
  - A (stateless) signer may need to authorize that it actually provided this cached representation.
- A BIP 388-style MAC offers a concise way to verify the cached data.
  - This may belong at a different layer. It needs further reading.

## Rationale

### Why not give the signer the stateful signing counter?

Doing so introduces an attack vector in which an updater tricks a signer into signing with a previous counter value.
Even if the signer authorizes the counter, a malicious updater can still replay an older counter.
SHRINCS recommends each signer solely responsible for maintaining its own state and this document operates within that recommendation.

### Why use the SHRINCS public key as the keytype?

A SHRINCS public key consists of 48 bytes, `pk_seed || sl_root || sf_root`, and uniquely identifies a SHRINCS key. Together with a tap leaf hash, it identifies which tapleaf the key appears in.

### Do signers pick their path at signing time?

Signers alone pick the stateful or stateless path at signing time. This document leaves all other application-specific preferences out of scope.

### Why provide the stateful tree structure?

SHRINCS recommends that signers persist the `sf_structure` tuple. If the signer receives it from elsewhere, it must come from a trusted source or the signer must validate it. Regenerating the tree can cause a signer to sign with an OTS key it has already used, which may result in forgery.

## References

TBD

## Test vectors

TBD

[^key-data]: `sl_root`, `sf_root` and `pk_seed` do not get separate fields, because they are slices of the 48-byte pubkey that the fields use as keydata.
