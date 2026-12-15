```  
  BIP: ????
  Title: Privacy considerations for migration to new script type
  Authors: Yuval Kogman <nothingmuch@woobling.org>
  Status: Draft
  Type: Informational
  License: BSD-2-Clause
```

## Abstract

Recommendations for minimizing privacy loss when migrating a wallet to a new script type.

## Motivation

Migration to a new script type can significantly degrade privacy due to wallet clustering concerns, particularly when expedited due to a security concern.

Simply sweeping all available UTXOs in a consolidation transaction reveals, through the common input ownership heuristic, also known as the multi input heuristic, that these coins are related, linking previous and future transactions to the same wallet and revealing its balance.

Such privacy leaks can be prevented or mitigated in a relatively straightforward manner.

## Specification

Migrating funds to a new script type necessitates spending the UTXOs which don't yet use the new script types. When constructing such transactions, adherence to the following rules can minimize privacy leaks.

The key word "SHOULD" in this document is to be interpreted as described in BCP 14 (RFC 2119 and RFC 8174) when written in uppercase.

### One spent `scriptPubKey` per transaction

UTXOs available for spending should be partitioned by their `scriptPubKey`s (addresses), and every transaction SHOULD only spend coins with the same address.

If there is more than one UTXO with a given address, they SHOULD be spent together, as otherwise new UTXOs that do not reuse addresses may still be linkable to each other by observing such transactions.

If non-minimal, the selected feerate SHOULD be randomized, since feerate selection can be used for wallet fingerprint.

### Metadata privacy leaks

Broadcast timing and transport level metadata such as IP addresses can still reveal information about shared ownership.

The transport level metadata concern can be mitigated by broadcasting over a privacy overlay network such as Tor.

The temporal fingerprinting concern can be mitigated by staggering broadcast. This can be bolstered by randomizing `nLocktime` and setting non-final `nSequence`, or by using BIP 68 relative time locking via `nSequence` for UTXOs that have been confirmed reccently enough. See also BIP 326 for mining incentive and privacy considerations of timelocking.

### Non-Interactive Aggregation via `SIGHASH_SINGLE | SIGHASH_ANYONECANPAY` (SegWit only)

When the previous rule results in 1-input 1-output transactions, which will be the case if address reuse has been successfully avoided, and so long as there is no requirement for stable txids (for example if relying on pre-signed transactions that spend the new output), it is possible to sign with `SIGHASH_SINGLE | SIGHASH_ANYONECANPAY`. This allows any party to aggregate such transactions together, sharing the per transaction overhead.

Note that `SIGHASH_SINGLE` precludes this kind of aggregation for legacy inputs, where `SIGHASH_SINGLE` implicitly commits to the position of the input/output pair.

In order to allow the 1-input 1-output pairs to be aggregated into a single transaction, the shared fields `nVersion` and `nLocktime` must have the same value, as these are committed to in the signature hash. This implies staggered `nLocktime` values can't be aggregated, as the corresponding signatures require the values to be different. Relative timelocks don't have this restriction as far as signature validity, but incentives are still for miners to aggregate them into the earliest possible block.

## UI/UX considerations

These recommendations do not require manual coin control, and can be completely opaque and automated. However, users should be informed of marginally higher cost, and the delays that these privacy enhancements incur.
