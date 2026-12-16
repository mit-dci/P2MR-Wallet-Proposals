---
type: Chapter
title: Key Derivation
description: Deriving keys for multiple signature algorithms from a single seed.
status: draft
---

# Key Derivation

Wallets derive keys from a single seed with [BIP 32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki), and path standards such as [BIP 44](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki), [BIP 84](https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki) and [BIP 86](https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki) fix the tree layout for each output type. BIP 32 child derivation uses secp256k1 group arithmetic, and each HMAC-SHA512 call gives 64 bytes of output. Other signature algorithms may need more key material, may not support public key derivation, and do not use the secp256k1 group. Migrating wallets derive keys for each algorithm from their existing seed, with keys of different algorithms domain separated from each other.

* [Multi-Scheme Key Derivation Standard](https://github.com/mit-dci/P2MR-Wallet-Proposals/pull/2) (#2) - Forks a key tree per signature algorithm from the seed and derives keys with HKDF, leaving each algorithm's group operations to that algorithm's profile.
* [Hardened-Only Multi-Scheme Key Derivation](https://github.com/mit-dci/P2MR-Wallet-Proposals/pull/3) (#3) - Restricts BIP 32 to hardened derivation, selects the algorithm by a path index, and converts the last key into 64 bytes of key material with a BIP 85 style HMAC.
