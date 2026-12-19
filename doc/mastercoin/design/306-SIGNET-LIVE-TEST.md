# #306 signet live test — design + run report (job 20261219-1140)

## 1. What this proves that the regtest drills could not — and what it still does not prove

The regtest drills (death drill, job 20261218-1547; PR #495's
`exit_l1_regtest_e2e`) proved the force-exit *mechanism*: the vault
script is consensus-valid, the holder exits alone after operator
death, the serializer's output mines, and the evidence producer
imports exactly once. But every regtest node mines what it is told
to mine. Regtest therefore cannot see the failure class that
actually bit the death drill — **mempool standardness**. The
drill harness's `0x00` OP_IF selector was consensus-valid and
would have mined on regtest forever; it only failed because the
drill happened to submit through `testmempoolaccept`-adjacent
paths. On a real network, a non-standard exit does not relay, and
a "guaranteed unilateral exit" that needs direct miner submission
is not guaranteed and not unilateral.

This test moves the **production** code — `force_exit` (#416 +
#494 rotation binding) and `exit_l1` (#495 serializer + evidence
producer) — onto default signet, where:

- `testmempoolaccept` / `sendrawtransaction` run the real
  standardness policy (MINIMALIF, dust, min-relay feerate,
  datacarrier size, script-standardness) of a node this job does
  not control the peers of;
- confirmations come from third-party signet block producers on
  BIP325 challenge timing (~10 min), not from `generatetoaddress`;
- the evidence producer scans a block this job did not create,
  against a best chain it cannot `invalidateblock` at will.

**Status of this run: BLOCKED at faucet funding (see §5).** The
node stands and syncs, the harness builds and is verified against
the green production test base, and the run is a single documented
command once a human completes one captcha-gated faucet claim. No
step was downgraded to regtest, and no gap was bridged quietly:
§3 lists five production gaps (G1–G5) and one disclosed deviation
(D1) that the design had to route around in the open. The gaps
are findings of this job, not footnotes — in particular G1 (the
CLTV delay is *not* a parameter in production code) and G3/G4
(there is no production cooperative serializer and no shipped
exit-wallet binary) bound what any signet run can prove today.

Even when funded and green, this test will still **not** prove:

- the real 26,208-block CLTV ladder semantics on a live network
  (D1 shortens the wait by construction; regtest proved the
  ladder arithmetic, signet proves the serializer bytes);
- an on-L1 rotation (cooperative spend of vault-A into vault-B),
  because no production code can serialize that spend (G3) —
  consequently the UTXO half of "stale exit must not pay" is
  unproven live; only the registry/ledger half runs;
- the shielded-note layer above the vault (M2 transfer → exit
  re-positioning), because production code contains no link
  between an in-pool transfer and `force_exit` re-binding (G5);
- fee-market behaviour under congestion (signet fees are ~floor);
- anything about mainnet activation (`FORCE_EXIT_ACTIVATION_BLOCK`
  remains `i32::MAX`).

## 2. Base used

Neither PR #494 nor PR #495 had merged when this job started, so
the test branch stacks them, in this order:

| Layer | Commit | Source |
|---|---|---|
| #416 head | `c8ffc66d40` | `muse/20261217-306-force-exit-build` |
| PR #495 (serializer + evidence) | `357b51d7b0` | `muse/20261219-0521-306-l1-serialization` (OPEN, base `muse/20261217-306-force-exit-build`) |
| PR #494 (rotation binding) | `8d87f3f1fb`, cherry-picked as `bbb699d37f` | `muse/20261219-0520-306-rotation-binding` (OPEN, base `main`; only its head commit was taken, skipping its main-merge noise — merge-base with #495 is exactly `c8ffc66d40`, so the cherry-pick is clean and content-identical) |
| This job | branch `muse/20261219-1140-306-signet-live-test` | adds only the harness + this report |

Verified on the stacked tree before any live work:
`cargo test -p mastercoin-shielded --test exit_l1 --test rotation_binding`
→ 10 passed + 6 passed, 0 failed.

Node binary: the seat's existing built daemon
`~/AI/Mastercoin/mastercoin-core/src/omnicored` ("Omni Core
version v0.12.0.1"), per the brief's "or an existing built daemon
in the seat's clones". The #306 changes are Rust-library-only, so
the daemon build does not affect what is under test; the harness
links the stacked Rust tree directly. (A parallel job,
20261219-1126-306-signet-e2e, is building a daemon from the test
branch; this job does not depend on it. The rotation evidence
pack, job 20261219-1136, is likewise untouched and not duplicated.)

## 3. Production gaps found (the design routes around them in the open)

- **G1 — the CLTV delay is not a parameter.** The brief states
  "the delay is a parameter"; in production code it is not.
  `VaultDescriptor::validate` (`force_exit.rs`) requires
  `cltv_height == funding_height + CLTV_INITIAL_DELAY (26_208)
  - rebind_count × 1_008`, and `::new` offers no override. A
  short-CLTV test vault cannot be constructed through production
  APIs — see deviation D1 (§4) for the disclosed workaround.
  Fix suggestion: a `#[cfg(test)]`-free, explicitly-named test
  constructor is *not* recommended for production code; instead,
  signet/test instances need the delay schedule to become a
  vault-instance parameter validated against a stated policy, or
  live-network exit tests will always need D1-style back-dating.
- **G2 — `plan_direct_pegin` cannot bind to a real funding tx.**
  It fabricates synthetic outpoints (`h(seed ‖ "fundingtx" ‖ i)`)
  and mints exit packages against them. The production-usable
  peg-in path is the one PR #495's regtest e2e already uses:
  `VaultDescriptor::new` → holder-built funding tx
  (`mastercoin-wire`/`-tx`) → `ExitPackage::new` against the
  real outpoint → `BindingRegistry::bind`. This harness uses
  exactly that and says so; `plan_direct_pegin` remains a
  planning model, and `assert_pegin_mints_exit_alongside` cannot
  be exercised against real UTXOs as written.
- **G3 — no cooperative-branch serializer.** Nothing in
  production code signs the vault's OP_IF (holder + 2-of-3)
  branch: `exit_l1` serializes only the unilateral exit, and
  `force_exit::verify_spend` is a pubkey-possession model.
  Consequences: an on-L1 rotation spend (old vault → rotated
  vault) cannot be built with production code, so (a) leg R runs
  at the registry layer against real outpoints, and (b) the
  UTXO half of the stale-exit negative ("must not pay") is not
  runnable — without a rotation spend, the old vault UTXO still
  exists and *would* pay A's exit after its CLTV. Hand-assembling
  the cooperative witness in the harness was considered and
  rejected: that is precisely the harness-mirror pattern this
  test exists to retire.
- **G4 — no exit-wallet binary.** `force_exit`/`exit_l1` have no
  caller outside the library and its tests: no match in
  `src/bin/*`, `wallet_daemon.rs`, `pool_server.rs`, or
  `operator.rs`. The "production exit wallet" of the brief is,
  today, the library functions `build_unilateral_exit` +
  `serialize_exit_tx` (+ `build_and_serialize_exit`). The harness
  calls those directly — production code, but there is no
  shipped CLI/daemon surface a real holder could run after
  operator death. That surface is the single most important
  missing piece between this test and a holder-usable exit.
- **G5 — no transfer → re-bind link.** The wallet daemon's M2
  transfer path never touches `BindingRegistry`, `ExitLedger`,
  or `accept_note` (grep: no production caller outside
  `force_exit`/`exit_l1`). "A transfers the note to B inside the
  layer" therefore cannot re-position B's exit through any
  production binary; leg R exercises #494's
  `plan_note_rotation`/`rebind`/`rotate`/`accept_note` as
  library calls over real signet outpoints instead.

## 4. Design (as built: `rust/crates/mastercoin-shielded/tests/exit_signet_live.rs`)

Parameters (stated, per the brief): denomination **10,000 sats**
(smallest production denomination; fits faucet limits); funding
fee 600 sats; exit fee rate default **2 sat/vB** (production fee
model: 180 vB × rate → fee 360, payout 8,640, CPFP anchor 1,000);
evidence depth default 2 confirmations.

**Deviation D1 (CLTV parameter):** descriptors are constructed
with `funding_height := tip_at_build + OFFSET − 26_208`, so
production validation yields `cltv = tip_at_build + OFFSET` with
`OFFSET = SIGNET306_CLTV_OFFSET_BLOCKS` (default **6 blocks**,
≈1 h on signet). Production code is unchanged and every script
and tx byte comes from production functions, but the descriptor's
`funding_height` field does not equal the true funding block.
Nothing in production code checks that field against the chain
(itself worth noting: `wallet_verify_vault` re-derives the script
from the descriptor, so a back-dated descriptor verifies). The
harness logs the deviation as its second EVIDENCE line with exact
numbers. Without D1 the run would wait ~182 days.

Steps, mapped to the brief:

1. **Node**: external signet `omnicored` (own datadir, §5); the
   harness never spawns or mines. **Funding**: holder A/B keys
   are deterministic signet-only test keys; running the harness
   without `REQUIRE_SIGNET306` prints A's `tb1` address and the
   required amount (≥ 20,600 sats in one UTXO) and exits.
2. **Vault instance**: two 10,000-sat vaults (A and B) in one
   peg-in tx, short CLTV via D1 as above.
3. **Peg-in**: `VaultDescriptor::new` → funding tx signed by A
   (`sign_p2wpkh_input`) → `testmempoolaccept` → broadcast →
   wait for third-party confirmation → `ExitPackage::new` +
   `registry.bind` (note issued against vault-A; vault-B is the
   post-transfer holder position, see step 4 note).
4. **Transfer / rotation binding (leg R)**: `plan_note_rotation`
   re-binds the note A→B (#494 `rebind` + `BindingRegistry::rotate`,
   rebind_count 1, CLTV one ladder step earlier); B runs
   `accept_note` (vault-script verification + binding proof +
   quorum checkpoint + live-UTXO check via `gettxout`). The
   rotated *descriptor* and the funded vault-B descriptor are
   deliberately kept as separate labeled artifacts (same note,
   same target outpoint, same nullifier; different ladder
   position/preimage) because G3 makes the on-L1 rotation spend
   unbuildable today.
5. **Operator death**: operators are `synthetic_pubkey`s; no
   operator secret ever exists in the harness process. Death is
   structural (stronger than process stop + key deletion) and is
   stated as such rather than simulated.
6. **Exit (leg E)**: B waits for `tip ≥ cltv + 1`, builds via
   `build_unilateral_exit`, serializes via `serialize_exit_tx`,
   strict-parses its own output (`parse_exit_transaction`), then
   the as-built bytes must pass signet `testmempoolaccept` with
   **no fix-ups**, broadcast, confirm, and reconcile
   (`gettxout`: vault spent; payout = denom − fee − anchor).
   Evidence: `scan_block_at_height` over the real exit block at
   stated depth → `import_scanned_exit` → note/nullifier spent.
7. **Negatives**: (i) stale A — after rotation,
   `registry.bound_note_for_vault(vault-A) == None` and the vault
   is superseded, so the evidence producer can never mint
   evidence for A's position (ledger half PASS by construction
   check; UTXO half NOT RUNNABLE, G3); pre-CLTV exit refused
   `CltvNotMature` wallet-side. (ii) B's second exit (fresh fee,
   distinct txid) must be refused by the node, and re-import
   must return `DoubleClaim`.

Pass criteria are asserted in-harness (exact payout arithmetic,
mempool acceptance of as-built bytes, both negatives); every step
emits an `EVIDENCE` line with txids/heights for the run log.

## 5. Run report (19 Dec 2026, Mac seat)

**Node: UP.** Fresh datadir in this job's work dir
(`signet-datadir/`, default signet, `-txindex=1`), daemon
v0.12.0.1 started 16:26 UTC. Sync observations:
headers 335,908; blocks 3,917 → 114,205 → 162,973
(verificationprogress 0.49) over the session — headers complete,
block download proceeding normally. Wallet `signet306` created;
faucet target addresses `tb1qc7sk44gz37fr0p05rfws4k8vcfgxhtkxzzskny`
(node wallet) and harness holder A
`tb1qts24luzx4ayq9fajawm72m8v0alethv8wj7um7`, holder B
`tb1q0nyezmd0nnscweymv0xfac9aqcvtsd55v0e39x` (printed by the
harness itself). The replay node and its datadir were never
touched.

**Funding: BLOCKED — precisely.** Every reachable default-signet
faucet is human-gated or down, verified 19 Dec 2026:

- `signetfaucet.com` — HTTP 522 (origin down), web UI and
  `/claim/<addr>` both dead.
- `alt.signetfaucet.com` — DNS/edge error 1002.
- `bitcoinsignetfaucet.com` — live, funded (6.37 sBTC), but
  `POST /tx` requires a Cloudflare Turnstile token:
  `{"error":"CAPTCHA validation failed"}` for a headless claim.
  Limits if a human claims: 1,000–10,000 sats/claim, 5 per
  IP/address per 24 h.
- `cinexa.net/signet-faucet` — live, captcha-gated claim endpoint.
- VerifiedX faucet — SMS verification. Babylon — Discord-gated.

A headless agent cannot legitimately pass Turnstile/SMS, so per
the brief the block is reported, **not** downgraded: no regtest
run was substituted and no signet txids exist yet. CLTV
parameter for the eventual run: OFFSET 6 blocks (D1 formula
above); base branches: §2.

**Harness verification completed offline:** compiles clean on
the stacked tree; no-env run prints funding instructions and
passes as a skip (same pattern as `exit_l1_regtest_e2e`);
underlying production suites green (§2). One compile fix was
needed during authoring (`BindingProof` field is `merkle` +
`network_tag`), no production code was modified by this job.

**To finish the run (human, ~2 minutes of faucet time):**

1. Claim 3 × 10,000 sats at https://bitcoinsignetfaucet.com to
   the node-wallet address above; wait one confirmation; send
   one consolidated 21,000-sat payment to holder A
   (`tb1qts24luzx4ayq9fajawm72m8v0alethv8wj7um7`) and note its
   txid/vout/value.
2. From `repo/rust`:
   `REQUIRE_SIGNET306=1 SIGNET306_RPC=127.0.0.1:38332
   SIGNET306_RPC_USER=signet306 SIGNET306_RPC_PASS=<datadir conf>
   SIGNET306_FUND_TXID=<txid> SIGNET306_FUND_VOUT=<vout>
   SIGNET306_FUND_VALUE_SATS=21000
   SIGNET306_EVIDENCE_FILE=../signet-evidence.txt
   cargo test -p mastercoin-shielded --test exit_signet_live -- --nocapture`
   Expected wall time ≈ funding conf (~10 min) + 6-block CLTV
   (~1 h) + exit conf + evidence depth (~20 min). Append the
   `EVIDENCE` lines (funding/exit txids, heights, payout) to
   this section and flip the status; stop the node afterwards
   with `bitcoin-cli`-equivalent RPC `stop` against the datadir.

## 6. Deliverable map

- Harness: `rust/crates/mastercoin-shielded/tests/exit_signet_live.rs`
  (production APIs only; header documents D1 + usage).
- This report: `doc/mastercoin/design/306-SIGNET-LIVE-TEST.md`.
- Branch `muse/20261219-1140-306-signet-live-test`, draft PR, no
  merge (per brief). The PR stacks #494/#495 commits because
  neither had merged; rebase the top two commits (harness +
  report) once they land.
