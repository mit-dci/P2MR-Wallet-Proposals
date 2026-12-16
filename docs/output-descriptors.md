---
type: Chapter
title: Output Descriptors
description: Descriptors for P2MR leaf trees and keys of signature algorithms other than secp256k1.
status: draft
---

# Output Descriptors

Output descriptors ([BIP 380](https://github.com/bitcoin/bips/blob/master/bip-0380.mediawiki)) describe the scripts a wallet watches and spends, with the key origins and derivation paths of the keys in them. [P2MR (BIP 360)](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) commits to a tree of script leaves, and different leaves MAY use different signature algorithms. A descriptor for the new output type needs to express the leaf tree, keys of each signature algorithm, and key origins for keys that are not secp256k1 keys.

No proposal in this repository covers descriptors yet. [Hardened-Only Multi-Scheme Key Derivation](https://github.com/mit-dci/P2MR-Wallet-Proposals/pull/3) (#3) includes example descriptors.
