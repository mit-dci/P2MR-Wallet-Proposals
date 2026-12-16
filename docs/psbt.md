---
type: Chapter
title: PSBT
description: PSBT fields for signature algorithms other than secp256k1 and for P2MR leaf scripts.
status: draft
---

# PSBT

Wallets, signing devices and coordinators pass PSBTs between the creator, signer and finalizer roles. Fields from [BIP 174](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki) and [BIP 371](https://github.com/bitcoin/bips/blob/master/bip-0371.mediawiki) assume 32-byte x-only public keys and 64 or 65-byte Schnorr signatures, and the BIP 371 leaf script field expects a control block that carries an internal key, which a P2MR control block omits. Spending the new output type requires fields that carry public keys, signatures and key origins for each signature algorithm, and a leaf script field for P2MR.

* [Algorithm-Agnostic PSBT Signing Fields + P2MR](https://github.com/mit-dci/P2MR-Wallet-Proposals/pull/6) (#6) - Defines PSBT fields that carry a public key and signature of any length, tagged with an algorithm ID, and a field for P2MR leaf scripts.
* [SHRINCS PSBT](https://github.com/mit-dci/P2MR-Wallet-Proposals/blob/main/shrincs-psbt.md) - Defines PSBT fields for SHRINCS key origins, tree structure, and stateful and stateless signatures.
