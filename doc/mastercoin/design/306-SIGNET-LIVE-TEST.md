# #306 signet live test — design + run report (jobs 20261219-1140 / 20261219-1750)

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

**Status: PASS on public signet (see §5).** Job 20261219-1140
was blocked at captcha-gated faucet funding; job 20261219-1750
(run 2, 19–20 Dec 2026) completed the full §4 sequence on the
merged stack (`main` incl. PRs #494/#495 + this harness) with
production APIs only: deposit, registry rotation binding,
unilateral exit accepted as-built by signet mempool policy,
third-party confirmation, evidence import, and both negatives.
Exit txid is
`bd6792750a0795f0de4067af4d0f1fce629f96b24707cf93d6a763f57494d652`
(height 335,959; exact reconciliation in §5). No step was
downgraded to regtest, and no gap was bridged quietly: §3 lists
five production gaps (G1–G5) and one disclosed deviation (D1)
that the design had to route around in the open. The gaps are
findings, not footnotes — in particular G1 (the CLTV delay is
*not* a parameter in production code) and G3/G4 (there is no
production cooperative serializer and no shipped exit-wallet
binary) bound what any signet run can prove today.

Even funded and green, this test still does **not** prove:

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

**Run-2 base (job 20261219-1750):** PR #495 merged
(`13030b91`) and PR #494 merged (`955a3318`, `main` head at run
time), so this branch was rebased onto `main@955a3318`; the
duplicate rotation-binding cherry-pick dropped automatically,
leaving exactly one commit (harness + this report) on top of
`main`. The same suites were re-verified on the rebased tree
(10 + 6 passed) and the harness no-env skip was confirmed before
the live run. The run therefore exercises the merged stack, not
the pre-merge stack above.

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

## 5. Run report (19–20 Dec 2026, Mac seat) — PASS

Job 20261219-1140 verified the harness offline and stopped at
captcha-gated funding (every reachable default-signet faucet
human-gated or down; no regtest was substituted). Job
20261219-1410 staged the fixed signet binary (job-1126 build,
incl. the signet checkpoint fix; the 1140 binary predates it
and crashed at block 250,000), an APFS clone of the 1140
datadir, and the run script, but died when its backgrounded
funding watch was killed with the session. Job 20261219-1750
(run 2) reused that staged binary, script, and datadir clone
(replay node never touched), rebased this branch onto
`main@955a3318` (§2), watched funding in the foreground, and
executed the §4 sequence end-to-end. Node: fixed `omnicored`
v0.12.0.1, default signet, `-txindex=1`, synced to 335,950
before funding discovery. Holder A
`tb1qts24luzx4ayq9fajawm72m8v0alethv8wj7um7`; holder B
`tb1q0nyezmd0nnscweymv0xfac9aqcvtsd55v0e39x`. Harness result:
`exit_signet_live ... ok` in 2,712.6 s (`DONE
total_secs=2712.6`; cargo test elapsed 2,713.05 s); node stopped
cleanly.

**Funding (holder A, 3 × 10,000 sats confirmed):**

| Faucet UTXO | Height | Sats |
|---|---|---|
| `2fbb76e563adcf30a5a1eb01600b1fc0592d63f074b9ff66857f762a4dc21680:0` | 335,926 | 10,000 |
| `7e2f597b54b7fe3ac4ed6805534feb82cf67253c36edbc17173ac70c4761e9cb:2` | 335,927 | 10,000 |
| `20ca36969691b73c794a5cb7663e1bff25f2b5f6281fb9e29609b5eb8d0af393:0` | 335,945 | 10,000 |

Consolidation (funding plumbing, production wire/tx APIs):
`d99b2e1ffcae670c5a0ec88bfed3a801420d88d5433bfb7efe6541b7eece2049`,
height 335,951 — 30,000 in = 21,000 (vout 0, the harness
funding UTXO) + 8,500 change + 500 fee. `testmempoolaccept`
allowed as built.

**Deposit (peg-in):**
`826ac98b5b47113378ef973e4465cf07e7ecd9284a86419de1bd2b46c121aea8`,
height 335,952 — spends consolidation vout 0 (21,000);
vout 0 = vault A 10,000 (P2WSH
`tb1qrwkamdt55p4lhkmlsfhd6ath0x3ufk7etukjwjmp5fsu0umh2dcq7w8ndq`),
vout 1 = vault B 10,000 (P2WSH
`tb1qsndgx5ezavygym50tx6t42t28ynaevsu56pnnp42la5jk8a7ygjqvkvje0`),
vout 2 = 400 change to A; fee 600. As-built bytes passed
signet `testmempoolaccept`; confirmed by third-party signet
producers. Both vaults were pre-funded in this one tx as
disclosed scaffolding: in production form a rotation spends
the old vault to fund the new one (the cooperative spend of
G3, §3), which no production serializer can build today —
pre-funding vault B here is **not** an on-L1 rotation (see
Rotation below). D1 as built: descriptor `funding_height=309,749`,
target CLTV 335,957 (tip at start 335,951 + OFFSET 6;
production constant 26,208 unchanged).

**Rotation (leg R):** registry-layer only — there is
deliberately **no L1 rotation txid**, because no production
code can serialize the cooperative spend (G3). Evidence:
`pegin_bound note->vaultA`; `rotation_bound note->vaultB
binding_index=0 stale_A_resolves=false superseded=true`;
`accept_note_B=ok` (vault script + binding proof + quorum
checkpoint verified); `negative1_stale_A registry_refused=true
utxo_half=NOT_RUNNABLE_GAP_G3`. Vault A outpoint
(`826ac98b…:0`) remains unspent on-chain, as G3 predicts; only
the registry/ledger half of "stale exit must not pay" is
proven live. Operator death was structural (synthetic
pubkeys; no operator secret ever existed in the process).
Pre-CLTV exit was refused wallet-side with `CltvNotMature`.

**Exit (leg E):**
`bd6792750a0795f0de4067af4d0f1fce629f96b24707cf93d6a763f57494d652`,
height 335,959 — spends vault B (`826ac98b…:1`, 10,000) after
CLTV maturity (locktime 335,957, sequence `0xfffffffe`,
vsize 243). Built by `build_unilateral_exit` +
`serialize_exit_tx`, strict-parsed, and accepted by signet
`testmempoolaccept` **as built, no fix-ups**, then broadcast
and confirmed by third-party producers. Evidence produced
from the real block
(`0000000f84184cf1a1ba037e36d13382b9c802bf832b81c2523fc7432072e8c1`,
2 confs) and imported exactly once (`import=ok
note_spent=true`); second exit
`db246baa550354975dc2d78301aa2b8dee7df8235412885c09faa03864210f65`
was refused by the node and re-import returned `DoubleClaim`.

**Exact reconciliation (sats, explorer cross-checked):**

- Consolidation: 10,000 + 10,000 + 10,000 = 21,000 + 8,500 +
  500 fee (= 30,000).
- Deposit: 21,000 = 10,000 (vault A) + 10,000 (vault B) + 400
  change + 600 fee.
- Exit: 10,000 (vault B in) = 8,640 payout to B + 1,000 CPFP
  anchor to B + 360 fee (vout 1 is the 0-value OP_RETURN exit
  marker). Vault B spent; payout + anchor at B confirmed.

Unspent after the run, by design: vault A (`826ac98b…:0`,
10,000; G3), holder-A change (8,500 + 400), holder-B exit
proceeds (8,640 + 1,000). Full `EVIDENCE` log:
`signet-evidence.txt` in the job work dir (heights above are
the harness's `tx_height` values, matching the explorer).

**Evidence tie-out (job 20261220-1146, docs completion):** §5
first landed in `a92a2e73cf` (job 20261219-1750; `job.log:35`
records that push). Verified in this job by two routes: GitHub
`ls-remote` for this branch and PR #514's `headRefOid` both
read `a92a2e73cf24bff63a1b59c16fe5a6cd79b2b246` (PR #514
CLOSED — this branch is the record). The tie-out below adds
per-fact evidence citations on top of that commit,
fast-forward, no rewrite. Where the job brief's facts and the
source files differed, the source files were followed.

- **Funding** — holder A
  `tb1qts24luzx4ayq9fajawm72m8v0alethv8wj7um7`, 30,000 sats
  confirmed across three 10,000-sat faucet claims:
  `run.log:119-121` (consolidation plan: three 10,000-sat
  UTXOs at that address), `scantxoutset.json`
  (`total_amount=0.00030000`; heights 335,926 / 335,927 /
  335,945), `job.log:14` (`FUNDED confirmed_total=30000
  (3x10000)`). `signet-evidence.txt` carries no funding line.
- **Peg-in** —
  `826ac98b5b47113378ef973e4465cf07e7ecd9284a86419de1bd2b46c121aea8`,
  confirmed height 335,952: `signet-evidence.txt:3-6`
  (`pegin_mempool_accepted`, `tx_height`, `pegin_confirmed`;
  same at `harness_run.log:22-26`). The two 10,000-sat vaults
  in that one tx are harness scaffolding
  (`exit_signet_live.rs`: funding outputs vault-A `DENOM` and
  vault-B `DENOM`; input `run.log:125` `FUND d99b…:0=21000`).
  Production form, stated alongside: a rotation spends the
  old vault to fund the new one (G3 cooperative spend).
- **Rotation** — note re-bound vaultA → vaultB; stale A no
  longer resolves; B accepted: `signet-evidence.txt:7-10`
  (`pegin_bound note->vaultA`; `rotation_bound note->vaultB
  binding_index=0 stale_A_resolves=false superseded=true`;
  `accept_note_B=ok (vault script + binding proof +
  checkpoint verified)`; `negative1_stale_A
  registry_refused=true`).
- **Operator condition** — this vault's operator pubkeys were
  synthetic; no operator secrets ever existed:
  `signet-evidence.txt:11`
  (`operator_death=structural_synthetic_pubkeys_no_secrets_exist`).
- **Exit** —
  `bd6792750a0795f0de4067af4d0f1fce629f96b24707cf93d6a763f57494d652`,
  confirmed height 335,959, spending vault B; locktime 335,957
  (D1-shortened CLTV): `signet-evidence.txt:1-2,49,52-54`.
  Payout 8,640, anchor 1,000, fee 360 — `signet-evidence.txt:54`
  (`denom 10000 - fee 360 - anchor 1000`). The `wait_cltv`
  target 335,958 at `signet-evidence.txt:13-48` is
  locktime + 1 (tip ≥ CLTV maturity), not a second CLTV.
- **Negative** — a second exit attempt was refused
  (`DoubleClaim`): `signet-evidence.txt:60`
  (`negative2_second_exit node_refused=true
  double_import=DoubleClaim`, second txid
  `db246baa…0f65`).
- **Runtime and mempool policy** — harness `DONE
  total_secs=2712.6`: `signet-evidence.txt:61` (cargo test
  elapsed 2,713.05 s at `harness_run.log:84`). Exit accepted
  by signet mempool policy as built:
  `signet-evidence.txt:50` / `harness_run.log:70`
  (`exit_mempool_accepted=true (signet policy, as-built
  bytes)`).

Discrepancies found (source files win, reported not smoothed):
the brief's runtime "2,712 s" truncates the source value
2,712.6 s (`DONE` line above; §5 previously rounded it to
2,713 s — corrected here); and the brief's premise that job
20261219-1750 was killed before pushing its results update is
contradicted by `job.log:35` and the remote head at
`a92a2e73cf` — §5 above was already landed, so this job
verifies and ties it out rather than re-landing it.

## 6. Deliverable map

- Harness: `rust/crates/mastercoin-shielded/tests/exit_signet_live.rs`
  (production APIs only; header documents D1 + usage).
- This report: `doc/mastercoin/design/306-SIGNET-LIVE-TEST.md`.
- Branch `muse/20261219-1140-306-signet-live-test` (PR #514),
  rebased onto `main@955a3318` in run 2 (§2), no merge (per
  brief).
