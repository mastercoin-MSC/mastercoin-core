# Cost model: what a Mastercoin transfer costs, and why

An asset transfer on Mastercoin costs the Bitcoin fee for one
compact transaction — in a quiet fee market a few hundred
satoshis, well under a cent to a few cents. The same transfer as
an ERC-20 token transfer on Ethereum L1 typically costs dollars:
a plain ERC-20 transfer is roughly 50–65k gas of metered
execution. Dollar figures in this note are illustrative at
typical fee conditions, not guarantees.

## The structural difference

Mastercoin consumes only Bitcoin block space. A transfer is a
Bitcoin transaction carrying a compact payload (a Class C simple
send is 172–257 vB in this repository's own fee model,
[FEES.md](FEES.md), generated from `contrib/mastercoin/size.py`).
Validation is local re-computation by every node from Bitcoin
transaction data: there is no gas-metered execution and no
on-chain state rent. The only scarce resource a transfer pays
for is block space, paid once, at Bitcoin's fee rate.

Ethereum L1 charges for block space *plus* execution *plus*
persistent state, per operation, in gas. That is the whole
difference: one fee for space, versus a meter running on
computation and storage.

## Why Bitcoin — not Ethereum — as the global settlement clock

Fee math alone does not settle the choice of base layer, because
Ethereum beats Bitcoin on raw slot speed (~12 s vs. ~10 min), cheap
blob data availability, and native L1 ZK-proof verification (which
gives Ethereum rollups trustless forced exits today, whereas
Bitcoin's unilateral BTC exit remains an open gate under #306 and
BitVM — see [design/BATCHED-SETTLEMENT.md](design/BATCHED-SETTLEMENT.md)).

Mastercoin still uses **Bitcoin as the global settlement clock** for
three structural properties that optimize for a 50-year neutral base
rather than an evolving application VM:

1. **Ossification equals credible neutrality.** A settlement clock
   should not have a fast-moving governance roadmap. Bitcoin's
   conservatism makes its base rules exceptionally hard for any
   foundation, validator cartel, or jurisdiction to rewrite.
2. **Objective PoW ordering vs. PoS concentration.** Proof-of-Work
   ties history to thermodynamic cost with objective verification
   (no weak-subjectivity checkpoints), avoiding the institutional
   staking-pool and regulated block-builder concentration inherent
   in Proof-of-Stake.
3. **Minimal attack surface.** Keeping general-purpose computation
   off L1 insulates the settlement clock from VM bugs, global state
   bloat, and smart-contract MEV.

The practical synthesis is **Bitcoin as the immutable sovereign
clock, with Ethereum, Arbitrum, and Monero plugged in** via
non-custodial atomic swaps (`mastercoin-swap`) and unified wallet
rails — keeping Bitcoin's neutrality for canonical settlement while
still tapping faster chains and existing stablecoin liquidity.

## Caveats — part of the claim, not footnotes to it

- **Congestion narrows or erases the advantage.** Mastercoin
  inherits Bitcoin's fee market. In the 2023–24
  inscription-driven fee spikes, a single Bitcoin transaction
  could cost $10–30; at those levels a Mastercoin transfer is
  no cheaper than an Ethereum L1 transfer, and can be dearer.
  The advantage is structural, not guaranteed at every moment.
- **Ethereum L2s are cheaper still in quiet times** — but they
  settle on separate chains under bridges and sequencers.
  Mastercoin settles on Bitcoin itself, with no bridge
  custodian and no separate validator set. The comparison is
  price *and* trust bargain, not price alone.
- **The saving exists because the layer does less.**
  Mastercoin offers no general-purpose computation. Transfers,
  trades, distributions and pegs are deterministic parsing
  rules, not contracts executing on-chain. Anything that
  genuinely needs general computation cannot move here to save
  money; it was never the offer.
- **Chain fees are not the large part of the cost of moving
  value today.** The World Bank's measured average cost of
  sending $200 across borders is 6.36% (Q3 2025) — almost all
  of it intermediary rent, not chain fees. Mastercoin's chain
  cost is nearly negligible in calm markets; the expensive part
  it removes is the custodian in the middle.

## Relation to the rest of the design record

- [FEES.md](FEES.md) — measured vB sizes and satoshi fees per
  transaction type from `contrib/mastercoin/size.py`; the
  source of the sizes quoted above.
- Issue #70 — the value-proposition discussion this note
  supports.
- The same claim, with its evidence status tracked, is claim 13
  in `mastercoin-MSC/why-mastercoin-matters` (CLAIMS.md).
