# PQ Launch FAQ — Mastercoin Post-Quantum Tracks (#65 + #751)

Two different things are often conflated in discussion of Mastercoin's
post-quantum work. They are separate layers, with separate mechanisms,
separate evidence, and separate launch states. This FAQ keeps them apart.

## The two layers

### (a) The native Mastercoin layer — the everyday workhorse

Mastercoin's own layer-level post-quantum signatures are:

- **MCQR / hash-based consensus signatures** — authorization based on hash
  functions rather than elliptic-curve discrete logarithms.
- **Plonky3 STARK shielded transfers** — hash-based proof system for the
  shielded pool; no trusted setup, no curve assumptions.

This is the layer where everyday asset work is meant to happen: transfers
are instant and require **zero grinding**. If you hold or move a
Mastercoin-layer asset, this is the track that applies to you.

### (b) QSB / PQB (#65) — the Bitcoin L1 vault complement

The QSB construction (David & Bernardo Johnston) is narrower: a way to
lock and later spend a **Bitcoin L1 UTXO** with post-quantum resistance,
without any Bitcoin soft fork. It is a vault / proof-of-concept track that
complements the native layer; it is not the mechanism ordinary
Mastercoin-layer transfers use. Its spends are one-off, pre-computed
artefacts (including a CPU grinding step), which is exactly why it is not
the everyday path.

## What is actually proven, and where

### Signet — QSB spend (public, verifiable)

A BTC-only QSB spend is confirmed in **Signet block 336,864**:

- txid: `bd21b7c1cb17739dc79219deefd34b71049f0cb3f6c7cfdf3fb247f6fee4d855`
- size: 1,212 vB
- fee: 2,000 sats
- grind: 40 CPU trials
- funding lock address: `2NG7m6bH7EnDWxANes3Zhf15jFnmGRzmWWv`

Anyone can check this on a Signet explorer. It demonstrates the
construction end-to-end on a public network. It does **not** by itself
demonstrate a mainnet spend.

### Signet — shielded transfers (#767)

Live Signet shielded transactions are visible on signet.mastercoin.org:

- Shield: `aac37878…`, block 336583
- Transfer: `bd16d3aa…`, block 336585
- Unshield: `4371e359…`, block 336587

(Hashes abbreviated as published; look them up on the Signet explorer for
the full records.)

### Mainnet — #65

**Mainnet QSB txid: PENDING.**

No mainnet #65 transaction exists yet at the time of writing. When David
broadcasts it, the txid will be recorded here and can be checked with
`contrib/mastercoin/tools/verify_pq_launch.py --mainnet-qsb-txid <txid>`.
Any source claiming a mainnet #65 txid before that broadcast should be
treated as unverified.

## Honest limitations

- **Mainnet #751 (shielded PQ transfers) is gated on the #306 audit bar.**
  The shielded exit/pool work must clear the same independent-verdict bar
  as the rest of the shielded stack before activation. Signet evidence is
  rehearsal evidence, not a mainnet activation.
- **STARK proving times quoted from development builds are not release
  numbers.** Dev-profile prove times are substantially slower than
  `--release` builds; benchmark only against release builds when comparing.
- **Signet is not mainnet.** Both tracks above have public Signet
  evidence. Mainnet claims require mainnet transactions, and this document
  will only cite them once they exist on-chain.

## Verifying it yourself

`contrib/mastercoin/tools/verify_pq_launch.py` (stdlib-only Python)
checks the Signet QSB transaction above and, once broadcast, the mainnet
one:

```sh
# Signet QSB verification (online check against mempool.space/signet)
python3 contrib/mastercoin/tools/verify_pq_launch.py --online

# Mainnet, on launch day
python3 contrib/mastercoin/tools/verify_pq_launch.py --online \
    --mainnet-qsb-txid <txid> --json
```
