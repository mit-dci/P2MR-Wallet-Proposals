---
type: Chapter
title: Privacy Considerations
description: Wallet clustering when spending older outputs to the new output type.
status: draft
---

# Privacy Considerations

Migrating to the new output type means spending outputs of older types. A transaction that spends many of a wallet's outputs together links them through the common input ownership heuristic and reveals the wallet's balance, and the timing and amounts of migration transactions can link a wallet's old outputs to its new ones. Wallets choose which outputs to spend together, when to broadcast, and how to construct each migration transaction.

* [Privacy considerations for migration to new script type](https://github.com/mit-dci/P2MR-Wallet-Proposals/pull/4) (#4) - Gives rules for constructing transactions that spend older outputs to a new script type, with the stated aim of minimizing privacy loss.
