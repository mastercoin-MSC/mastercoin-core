# Mastercoin M4 Live Signet Run — 2026-12-11

Job: `20261211-1445-muse-mastercoin-signet-live-run`
Branch: `muse/20261211-1445-signet-live-run` off `maintained`
Repo head at setup: `d9aad5fedb6a35ca3fe5a3dfcc28af8bad5d7e34`
(`aa094f3d2`, the M1–M4 merge named in the job, verified as an ancestor of HEAD)
Node binary: Omni Core `v0.12.0.1` (`omnicored`, built in the Lenovo `D:\linux-ci` VM)

## Result summary

The M4 flow was proven end-to-end on a live chain: a quorum-signed (2-of-3)
`PoolCheckpoint` was anchored with `L1CheckpointAnchorer` as a 42-byte
`MSC1` OP_RETURN transaction, confirmed on-chain, and verified with
`L1AnchorVerifier` and the Qt proxy (`MastercoinQtProxy` /
`/wallet/checkpoint/verify`) against the confirmed transaction.

**Network used: 2-node CUSTOM signet (fallback), not the default signet.**
The reasons are documented under "Why the default signet could not be used"
below; both are defects in the current code found by this run, not test
infrastructure problems.

## Anchor evidence (custom signet)

- Custom signet genesis (OP_TRUE challenge, see deviations):
  `00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6`
- Nodes: node1 (miner/funder, RPC 18443, P2P 18444), node2 (independent
  verifying peer, RPC 18453, P2P 18455), both `omnicored` from this repo.
- 110 blocks mined to mature coinbase rewards (custom Python miner reusing
  `contrib/signet/miner` block construction; see deviations), then the
  anchor block plus one more: final height 112, tip
  `0000022a19cfa5d1775ddf102e95a45bd0968e3b111468fc1fab7cf502e96038`.
- Checkpoint: pool `sha256("signet-live-run-pool-20261211")`, epoch 1,
  state root `9d2c1f8101f70228f0b7fc1cc51ba2a7ca0e3771602e075b12286c62efc17602`
  (= `sha256("signet-live-run-state-epoch1-v1")`), signed by 2 of 3 freshly
  generated test operator Schnorr keys (keys kept out of the repo).
- **Anchor txid: `a43ff296dc4fac36c05e06dcd6676828b93c371639c62da66a1880761df5e61d`**
- OP_RETURN payload (40 B):
  `4d534331000000019d2c1f8101f70228f0b7fc1cc51ba2a7ca0e3771602e075b12286c62efc17602`
  (`MSC1` || epoch 1 || state root)
- Confirmed in block 111,
  block hash `0000004f4dd74950bcd14e6dc8d13cbc42f28102c44d417854e83dfdfcfc0865`,
  **2 confirmations** at verification time.
- Node2 independently synced to height 112 and returns the same anchor
  transaction from its own chain (`getrawtransaction` on node2 succeeded
  after a node2 restart; see deviations).

## Verifier output (against the live chain, node1 RPC)

```json
{
  "txid": "a43ff296dc4fac36c05e06dcd6676828b93c371639c62da66a1880761df5e61d",
  "confirmations": 2,
  "blockhash": "0000004f4dd74950bcd14e6dc8d13cbc42f28102c44d417854e83dfdfcfc0865",
  "block_height": 111,
  "verifier_ingested": [
    {"txid": "a43ff296dc4fac36c05e06dcd6676828b93c371639c62da66a1880761df5e61d",
     "epoch": 1,
     "state_root": "9d2c1f8101f70228f0b7fc1cc51ba2a7ca0e3771602e075b12286c62efc17602",
     "block_height": 111}
  ],
  "verify_checkpoint_matches_l1": true,
  "negative_wrong_root_matches": false,
  "negative_equivocation": "EquivocationError raised: Federation equivocation detected at epoch 1: anchored 9d2c1f81... (tx a43ff296...) != conflicting ac0d1b21... (tx eeeeeeee...)",
  "qt_proxy_verify": {"ok": true, "quorum_verified": true, "l1_anchor_verified": true,
                      "opreturn_hex": "4d534331000000019d2c1f8101f70228f0b7fc1cc51ba2a7ca0e3771602e075b12286c62efc17602"},
  "qt_proxy_negative_wrong_root": {"ok": false, "quorum_verified": false, "l1_anchor_verified": false,
                      "opreturn_hex": "4d53433100000001ac0d1b21d929e25d669cb260ce7e89eda5e9da7745f195a9cf4e70c0b20b5b31"}
}
```

- Positive: `L1AnchorVerifier.ingest_decoded_tx` decoded the confirmed anchor;
  `verify_checkpoint_matches_l1` returned `true` (epoch and state root match).
- Negative 1: querying the verifier with a wrong state root for epoch 1
  returned `false`.
- Negative 2 (equivocation): a conflicting root for epoch 1 was exercised via
  a **local conflicting fixture** (not broadcast, to avoid polluting the
  chain); `ingest_decoded_tx` raised `EquivocationError` as designed.
- Qt proxy: the proxy's `l1_verifier` ingested the real confirmed
  transaction, and `POST /wallet/checkpoint/verify` returned
  `ok=true, quorum_verified=true, l1_anchor_verified=true`. The same request
  with the wrong root returned `ok=false` on both checks.

## Why the default signet could not be used

1. **Omni consensus checkpoints fall back to mainnet on signet (fatal).**
   `src/omnicore/rules.cpp`, `ConsensusParams(network)`: any network string
   other than `main` / `test` / `regtest` falls back to
   `mainConsensusParams`. Signet therefore inherits the **mainnet** consensus
   checkpoints. At signet block 250000, `VerifyCheckpoint` compared the
   signet block hash `00000002d38fc984fa25a057930af276c00a001428bd68b8216f826d580a382f`
   against the mainnet checkpoint hash
   `000000000000003887df1f29024b06fc2200b55f8af8f35453d7be294df2d214` and the
   node shut itself down ("Shutting down due to failed checkpoint for
   block 250000"). Reproduced twice (2026-12-11 23:21 UTC at height ~250004
   and 2026-12-12 05:42 UTC after a restart/re-scan). A default-signet
   `omnicored` from this tree cannot sync past height 250000. During the
   same shutdown the process also terminated on a missing
   `MP_persist` directory (`std::filesystem_error`), a secondary robustness
   bug in the persistence path.
   Before the crash the default-signet node had synced to
   blocks 238068 / headers 334785 (verification progress 0.928).
2. **Faucet funding also failed** (moot given defect 1): the wallet address
   `tb1qs6a538h7runaxaksqejaggxfpjyj4qga74wvl8` was generated, but
   signetfaucet.com returned HTTP 522 (origin down) on GET and POST /claim
   (2026-12-11 ~21:43 UTC); alt.signetfaucet.com redirected to a third-party
   mirror and the mempool.space faucet is interactive-only.

## Second defect found: wallets do not survive a node restart

`loadwallet` fails for **every** wallet created by a previous node instance
in this build — verified with three wallets (the BDB `signet1445` wallet,
and SQLite descriptor wallets `minerw` and `testw` created natively by the
node itself): all fail with RPC error -18, "Wallet file verification
failed… Data is not in recognized format", and `listwalletdir` returns an
empty list despite valid `wallet.dat` files on disk. Wallets work only
inside the node instance that created them. This blocked the original
custom-signet design (challenge = a wallet address's P2WPKH script,
`001486bb…` then `0014f1c2…`): adopting a wallet-derived challenge requires
a restart, after which the challenge key's wallet can no longer be loaded.

## Deviations from the job spec

- **Network**: custom signet instead of default signet, per the job's own
  fallback clause, for the reasons above.
- **Challenge keys**: the custom signet uses an **OP_TRUE** challenge
  (`-signetchallenge=51`) instead of own challenge keys, because of the
  wallet-reload defect above (two wallet-derived challenges were attempted
  first). All checkpoint quorum keys are real, freshly generated Schnorr
  operator keys as specified; only block production is permissionless.
- **Block production**: `contrib/signet/miner` could not be used as-is —
  its `walletprocesspsbt` step fails ("PSBT signing failed") for an OP_TRUE
  challenge. Blocks were mined by a small Python driver that reuses the
  miner module's block construction (`create_coinbase`, `finish_block`,
  `bitcoin-util grind`) and supplies the trivially-satisfiable BIP325
  solution for OP_TRUE (empty scriptSig, empty witness stack). First
  attempt without the witness-commitment coinbase output was rejected
  (`bad-signet-blksig`); replicating `generate_psbt`'s construction fixed it.
- **Node2 sync**: block announcements from node1 did not advance node2
  (it stayed at height 0 while connected); node2 caught up on restart /
  reconnect both times and agrees on the tip. Not investigated further.
- **Fee rate**: the anchor broadcast needed an explicit fee rate
  (`feeRate` 0.00002 BTC/kvB in `fundrawtransaction`); fee estimation has
  no data on a fresh custom signet ("Fallbackfee is disabled").
- **State root**: derived as `sha256` of a run label (the PoC has no live
  pool state on signet yet), matching the M4 test-suite pattern.
- No `src/` changes, no merges, no PRs or GitHub comments, no mainnet
  anything, no real keys or funds. Test operator keys and the custom-signet
  fund wallet exist only inside the VM job workspace
  (`~/signet1445/custom/`), outside the repo.

## Timings (UTC)

- Default-signet node first launched 2026-12-11 21:41; by 23:05 UTC it was
  at blocks 238068 / headers 334785 (progress 0.928); it crashed at the
  block 250000 checkpoint at 23:21 UTC (first) and again at 05:42 UTC
  on 2026-12-12 after a restart (reproduction).
- Custom signet: nodes up 2026-12-12 ~06:21, 110 blocks mined ~06:24–06:28,
  anchor broadcast and confirmed (block 111) ~06:31, verifier + proxy
  checks immediately after; node2 cross-check after restart ~06:34.
