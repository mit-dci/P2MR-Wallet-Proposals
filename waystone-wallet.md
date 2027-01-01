```
  BIP: ?
  Layer: Applications
  Title: Single-Signer Waystone Wallet Construction
  Authors: Andrew Toth <andrewstoth@gmail.com>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: CC0-1.0
  Requires: 43, 44, 340, 363, [BIP-Waystone], [BIP-Wayscript], [BIP-Schnorr-secp521r1], [BIP-MSKD], [BIP-MSKD-P521], [BIP-MSKD-secp256k1], [BIP-MSKD-SHRINCS]
```

## Abstract

This document specifies how a single signer derives two-leaf [Waystone] Pay to Merkle Root (P2MR) outputs from a wallet seed.
The default leaf requires a [P-521] Schnorr signature.
The hybrid leaf requires a [Wayscript] hybrid signature combining [secp256k1][BIP340], P-521, and [SHRINCS][BIP363].

## Motivation

As [BIP 86's motivation] notes, many wallets and hardware signers rely on seed backups that omit derivation paths and scripts.
Although output descriptors can record this information, users who back up only a mnemonic phrase depend on wallets following the same conventions.
This proposal defines those conventions for single-signer Waystone wallets.

Using P-521 alone in the default leaf keeps routine spends small.
The hybrid leaf lets the signer migrate funds to an output requiring post-quantum signatures without revealing the default P-521 public key.

## Specification

The key word "MUST" is to be interpreted as described in [BCP 14] when it appears in all capitals.

### Public key derivation

Wallets MUST derive all four keys from the same seed using [Multi-Scheme Key Derivation][BIP-MSKD] (MSKD) and the profiles and paths below.
The paths follow [BIP44] with this BIP's number as the `purpose` per [BIP43] and an additional hardened `role` level distinguishing the default (0) and hybrid (1) leaves.

| Key | MSKD profile | Path |
| --- | --- | --- |
| `P_default` | [P-521][BIP-MSKD-P521] | `m / purpose' / coin_type' / account' / 0' / change / address_index` |
| `K` | [secp256k1 (x-only)][BIP-MSKD-secp256k1] | `m / purpose' / coin_type' / account' / 1' / change / address_index` |
| `P_hybrid` | [P-521][BIP-MSKD-P521] | `m / purpose' / coin_type' / account' / 1' / change / address_index` |
| `S` | [Stateless SHRINCS][BIP-MSKD-SHRINCS] | `m / purpose' / coin_type' / account' / 1'` |

The SHRINCS key `S` is the same for every receive and change address in the account.[^account-key]

Wallets MUST abort derivation if any step fails or if `P_default` and `P_hybrid` have the same x-coordinate.[^distinct-keys]

<!-- TODO: Confirm the profile identifiers, MSKD tag prefix, and this BIP's purpose number before finalizing test vectors. -->

### Output construction

The tree MUST contain exactly the following two version `0xc2` leaves:[^migration]

```text
default = <0x02 || P_default> OP_CHECKSIG
hybrid  = <0x43 || K || P_hybrid || S> OP_CHECKSIG
```

Each `<...>` denotes a single minimal push of the enclosed bytes, and `||` denotes byte concatenation.
Wallets MUST construct the scriptPubKey from these two leaves as specified in [Waystone][P2MR construction].

## Backward Compatibility

Wallets that do not implement this BIP will not discover these accounts when restoring from a seed.

## Test Vectors

TBD

## Copyright

This document is dedicated to the public domain under [CC0 1.0 Universal](https://creativecommons.org/publicdomain/zero/1.0/).

## Rationale

[^account-key]: **Why use one SHRINCS key per account?**\
    SHRINCS does not support public child derivation.
    With a single stateless SHRINCS public key `S` and the three extended public keys at the `role` level, a watch-only wallet can derive every address in the account without contacting the signer.
    Each address uses fresh `K` and `P_hybrid` keys, so the hybrid leaf hash revealed by a default spend varies by address.
    Hybrid spends reveal `S`, making them linkable within the account.

[^distinct-keys]: **Why compare x-coordinates rather than encoded public keys?**\
    Two P-521 points with the same x-coordinate are either identical or negatives of each other.
    A hybrid spend reveals `P_hybrid` and the default leaf hash, so in either case an observer could identify `P_default`.

[^migration]: **Why keep the default public key private during migration?**\
    If P-521 signatures become forgeable for known keys, anyone who knows `P_default` could construct a competing default spend before the migration confirms.

[BCP 14]: https://www.rfc-editor.org/info/bcp14
[BIP 86's motivation]: https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki#motivation
[BIP43]: https://github.com/bitcoin/bips/blob/master/bip-0043.mediawiki#purpose
[BIP44]: https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki
[BIP-MSKD]: key-derivation.md
[BIP-MSKD-P521]: https://github.com/mit-dci/P2MR-Wallet-Proposals/blob/aa590b676841c8a03da40dcf3ba18d481cc00c12/p521-profile.md
[BIP-MSKD-secp256k1]: secp256k1-profile.md
[BIP-MSKD-SHRINCS]: shrincs-profile.md
[BIP340]: https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
[BIP363]: https://github.com/SHRINCS/bips/blob/19e39029f73ff8a1b096ec67798d8d9675955406/bip-0363.md
[Waystone]: https://github.com/BitcoinWaystone/bips/blob/e656aaba7c9838165a531de302e754f3c4307cac/bip-waystone.md
[P2MR construction]: https://github.com/BitcoinWaystone/bips/blob/e656aaba7c9838165a531de302e754f3c4307cac/bip-waystone.md#constructing-and-spending-p2mr-outputs
[Wayscript]: https://github.com/BitcoinWaystone/bips/blob/4e627caf9271a343999ce7711e1ddbca647cccdd/bip-wayscript.md
[P-521]: https://github.com/BitcoinWaystone/bips/blob/32ad551193791e36c4aad572d3f42951129798d9/bip-schnorr-secp521r1.md
