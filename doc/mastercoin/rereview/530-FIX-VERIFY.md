# Verify pack — PR #600, the #530 daemon-wiring rebase/fix (job 1920)

- **Purpose:** verdict-ready evidence for Muse's QA verdict. This pack
  declares no QA verdict of its own; it records what was pinned, run, and
  observed on this Mac seat. Nothing was posted on PR #600, and neither the
  PR nor its branch was modified.
- **Verify job:** `20261219-2060-mcb-verify-494-530` (this file's branch:
  `muse/20261219-2060-verify-494-530`, based on `origin/main`).
- **Fix job under review:** `20261219-1920-mcb-fix-530-daemon-wiring`
  (Lenovo seat).
- **Method:** fresh clone of `mastercoin-MSC/mastercoin-core`; PR found by
  its job branch under `origin/*` after `git fetch`; targeted tests only
  (no full suite on this Mac, per lane rules; GitHub Actions on the draft
  PR remains the tester of record). Test runs were executed in a
  disposable worktree at the pinned head (`/tmp/w530`), never on the PR
  branch itself.
- **Headline observation:** one of the PR's own targeted tests is **red at
  the pinned head** (defect D-530-1, §4). The library-level attack tests
  and this job's independent canonical probe pass (§2).

---

## 1. Pinned head and diff

| Item | Value |
|---|---|
| PR | [#600](https://github.com/mastercoin-MSC/mastercoin-core/pull/600), draft, OPEN — "fix(shielded): #530 daemon wiring slice 1 rebased onto main with Gemini 1740 critical fixes" |
| Branch | `muse/20261219-1920-530-daemon-wiring-rebase-fix` |
| Pinned head (exact) | `51d469c5a0e0df86c00ef3760fbb704a210efe88` |
| Merge base with `origin/main` | `084df34991e1…` (= current `origin/main` head; PR is based on the fetched main tip, no drift) |
| Commits in PR | 4: `80bb5383b2` (wire #306 force-exit into pool/bridge/wallet daemons, parked by default), `a880005aa3` (daemon-level e2e + design note), `28e515c227` (rebase + Gemini 530-F1..F3 and bridge-wedge fixes), `51d469c5a0` (adversarial tests for 530-F3 vault binding and bridge wedge). DCO `Signed-off-by` present. |
| Diff (base → head) | 11 files, +3656 / −207: `exit_wiring.rs` (new), `pool_server.rs`, `wallet_daemon.rs`, `l1_bridge.rs`, the three daemon bins (`mastercoin-shielded-{pool,bridge,wallet}.rs`), `lib.rs`, `tests/force_exit_daemon_e2e.rs` (new), `doc/mastercoin/design/FORCE-EXIT.md`, `doc/mastercoin/OPERATOR-CONFIG.md` |
| Activation constant | `FORCE_EXIT_ACTIVATION_BLOCK: i32 = i32::MAX` — unchanged (verified in the head source). Daemon vault path is additionally parked unless an operator set is explicitly configured (`ForceExitConfig`). |
| Dependency changes | None. No `Cargo.toml`/`Cargo.lock` in the diff; no outside crates added |

What the fix commits add on top of the original wiring (`80bb5383b2`):

- **530-F1 (exit double-spend):** `ShieldedPoolState::reject_exit_spent_ring_members`
  refuses any spend whose ring contains an exit-spent note, on the
  transfer, epoch-queue, swap lock, swap claim, and swap refund paths —
  an L1 force-exit imported at the pool now blocks the same note being
  spent in-pool (the M2 nullifier is unlinkable to the note, so the ring
  check is the fail-closed enforcement).
- **530-F2 (cross-network burn):** wallet exit building refuses a payout
  or anchor address whose network differs from the wallet's network.
- **530-F3 (vault binding):** the bridge refuses to register a vault
  intent whose address does not pay the descriptor's scriptPubKey
  (canonical-encoding check included), re-checks the deposit address
  against the descriptor at mint time, and the wallet refuses to finalize
  an exit package for a note it does not own unspent, for a funding
  outpoint the pool's binding does not name, or (when its L1 node is
  configured) for a funding UTXO that is missing, mis-valued, or paying
  the wrong script.
- **Bridge wedge fix:** deterministically non-mintable vault deposits
  (wrong amount, stale funding height, invalid descriptor, address not
  paying the descriptor) return `Ok(false)` and are recorded as handled,
  so one dust deposit to a vault address can no longer abort every later
  block scan; only transient pool failures still abort with `Err`.

## 2. Tests run by this verify job (at pinned head `51d469c5a0`)

### 2.1 Library tests (530-relevant filters)

```
cargo test -p mastercoin-shielded --lib -- vault_intent_530 claim_ derivation vault_address force_exit
```

Observed — **13 passed, 0 failed**, including:

```
test exit_wiring::tests::claim_wal_round_trip ... ok
test exit_wiring::tests::claim_descriptor_validates_and_window_enforced ... ok
test exit_wiring::tests::vault_address_is_p2wsh_for_network ... ok
test exit_wiring::tests::derivation_is_deterministic_and_domain_separated ... ok
test l1_bridge::vault_intent_530_tests::f3_vault_intent_refuses_address_not_paying_descriptor ... ok
test l1_bridge::vault_intent_530_tests::wedge_wrong_amount_vault_deposit_is_skipped_not_fatal ... ok
test force_exit::tests::attack_double_claim_and_bare_nullifier_refused ... ok
test force_exit::tests::attack_stale_exit_after_rotation_refused ... ok
...
```

`cargo check -p mastercoin-shielded --bins` also passes at the head (all
three daemon bins compile; warnings only, pre-existing).

The full `--lib` run in this sandbox reports 45 passed / 2 failed. Both
failures are `wallet_daemon::unified_addr_tests::*` cases panicking on
`bind 127.0.0.1:0: Operation not permitted`. This job re-ran the same
tests on an untouched `origin/main` worktree and observed the **same two
failures**, so they are a pre-existing sandbox restriction (localhost
binding), not a regression from this PR.

### 2.2 Canonical variant, run independently (530)

Throwaway probe written by this job (kept in `/tmp`; not part of the PR,
not committed anywhere), driven through the daemon wiring's pool state
(`ShieldedPoolState` with the force-exit path enabled, note pegged in
with a vault claim):

```
cargo test -p mastercoin-shielded --test verify2060_canonical_530
test canonical_daemon_refuses_exit_evidence_that_does_not_verify ... ok
```

Observed refusals, each leaving the note unspent and the spent sets
empty: (a) a forged nullifier that is not the pair-derived nullifier for
the bound (note, vault); (b) evidence against a vault with no bound note;
(c) the correct nullifier replayed against a different vault. The
control case (pair-derived nullifier for the bound vault) imports
exactly once, and a second import is refused. At the in-block layer, the
same refusal is implemented by `exit_l1::verify_and_import_scanned_exit`,
which re-fetches and re-parses the claimed block, requires its hash and
parent link to match the best chain, requires the transaction to be
present in that block and to spend the claimed vault UTXO, and requires
its single `MCEX` publication to equal the registry-derived nullifier
before `ExitLedger::import_confirmed_exit` is called. See defect D-530-2
for how these two layers are (and are not) connected at the daemon
endpoint.

### 2.3 Daemon end-to-end test at head — FAILS (see D-530-1)

```
cargo test -p mastercoin-shielded --test force_exit_daemon_e2e \
  daemon_vault_pegin_transfer_and_parked_gates -- --exact --nocapture
```

Observed:

```
l1_bridge: vault deposit cccc…:0 pays 90000 sats, vault denomination
is 100000 (skipping, never minting)

thread 'daemon_vault_pegin_transfer_and_parked_gates' panicked at
crates/mastercoin-shielded/tests/force_exit_daemon_e2e.rs:507:10:
90k into a 100k vault must abort the scan: (0, false)
test daemon_vault_pegin_transfer_and_parked_gates ... FAILED
```

Everything in the test before line 507 passed in this run (parked-pool
gates, vault preparation, two bindings reported by the pool, exit-package
finalization with the expected CLTV height, binding-proof verification
against the pool root, and the atomicity refusals minting nothing). The
test then panics at the stale wrong-amount assertion, so its later
sections — in-layer transfer, parked/enabled state-root comparison, and
WAL replay — were **not exercised** in this run.

### 2.4 Mutation check (530-F3)

In the disposable worktree, the scriptPubKey binding check was deleted
from `L1BridgeWatcher::register_btc_vault_intent` and the 530-F3 test
re-run:

```
failures:
    l1_bridge::vault_intent_530_tests::f3_vault_intent_refuses_address_not_paying_descriptor
test result: FAILED. 1 passed; 1 failed
```

The guard is load-bearing. The mutation was reverted, the same tests
were re-run green (2 passed), and the worktree was discarded; the PR
branch was never touched.

## 3. Security checklist (hard rules, 16 Dec 2026) — PR #600

| # | Item | Result | Reason / evidence |
|---|---|---|---|
| A | Adversarial attack tests, each showing a concrete attack refused | FAIL | Attack tests exist and the library-level ones pass (§2.1, §2.2, §2.4), but the PR's own daemon e2e targeted test is red at the pinned head (D-530-1). A PR whose targeted suite does not pass at head does not satisfy this item as delivered. |
| B1 | Balances belong to addresses; absolute CLTV | PASS | Vault claims bind a denomination and funding height; exit CLTV derives from the descriptor's ladder, and wallet finalization asserts the expected `cltv_height` in the e2e section that ran. No relative-timelock substitution was introduced. |
| B2 | Mainnet Omni ignores witness outputs; P2PKH/P2SH only | N/A | The wired vaults are Bitcoin L1 P2WSH vaults for the parked #306 force-exit design, not Omni class-B outputs; activation remains parked (`i32::MAX`) and slice 1 is exercised on regtest. No Omni output behaviour changes. |
| B3 | Reorgs roll back with the journal | PASS (with note) | Bridge mint keys and WAL replay are reorg-aware in the wiring, and WAL replay without a configured operator set fails closed. Note: pool-side spent-mark rollback for a reorged-out exit import depends on the `ExitLedger` journal discipline that lands with the #494 follow-up (PR #601), which is not in this PR's base; the two PRs are complementary here. |
| B4 | No replay of deposits/bundles/leaves | PASS | Bridge records handled mint keys (`minted_txids`) before advancing; pool exit import refuses a second import of the same exit (double-claim), confirmed by this job's probe (§2.2) and by the force-exit library attacks (§2.1). |
| B5 | Nullifiers bound to the note | PASS | Import derives the nullifier from the registry's bound (note, vault) pair and never accepts a caller-supplied note; forged, unbound, and cross-vault evidence are all refused (§2.2). 530-F1 extends this to in-pool spends via ring membership. |
| B6 | Anchors against real roots | PASS | The pool's binding proof is verified against the pool's binding root in the e2e section that ran; scanned-exit import re-derives block hash, parent link, and block contents before trusting any evidence (`verify_and_import_scanned_exit`). |
| B7 | Network bound | PASS | 530-F2 refuses cross-network payout/anchor addresses at exit building; `vault_address` is network-parameterised and the e2e asserts regtest (`bcrt1q`) vault addresses. |
| B8 | Untrusted counts capped before allocating | PASS | The claim WAL codec is fixed-length (`VAULT_CLAIM_WAL_LEN`, exact-length decode); HTTP handlers length-check hex fields before use. No count-sized allocation from untrusted input was found in the new wiring. |
| B9 | Reserve before broadcast | PASS | Notes mint only from confirmed L1 deposits observed by the bridge scan (wrong-amount and unconfirmed deposits mint nothing); peg-out exits are queued for batched dispatch rather than broadcast ahead of verification. |
| B10 | Bounds at 0, `i64::MAX`, `0xffff` | PASS | Funding-height window refuses future and over-lagged heights (`MAX_FUNDING_HEIGHT_LAG`); `vault_vout` is range-checked via `u32::try_from`; denominations are restricted to the ladder. |
| B11 | Exact script push encodings | PASS | Exit evidence is exactly `EXIT_MARKER \|\| 32-byte nullifier` (36 bytes), rebuilt and compared byte-for-byte at import; scanned import requires exactly one `MCEX` publication in the spending transaction. |
| B12 | Mutation check | PASS | Verified by this job (§2.4): deleting the 530-F3 scriptPubKey binding check fails its adversarial test. |
| C | No audit claims in PR descriptions or docs | PASS | Commit messages and the design-note addition describe wiring and tests only; no audit claim was found in the diff. (This pack likewise claims no audit.) |
| — | Quarantine / activation | PASS | `FORCE_EXIT_ACTIVATION_BLOCK = i32::MAX` unchanged; parked-by-default daemon behaviour preserved (parked pool answers force-exit routes with the ordinary 404, asserted in the e2e section that ran); no EVM/Arbitrum, QSB-mainnet, #38/#294 content; no new crates. |

## 4. Remaining defects and observations (530)

### D-530-1 — The PR's daemon e2e test is red at the pinned head (test defect)

`tests/force_exit_daemon_e2e.rs:497-507` still asserts the pre-fix
behaviour for a wrong-amount vault deposit — that `scan_and_mint_pegins`
aborts with an error containing "refusing to mint". The bridge-wedge fix
in the same PR changed that path to skip deterministically non-mintable
deposits (`Ok(false)`, recorded handled, never minted), and the bridge
now logs "skipping, never minting" instead. Result at head
`51d469c5a0`: the test panics with
`90k into a 100k vault must abort the scan: (0, false)` (§2.3). The
production behaviour matches the PR's stated wedge fix and its new unit
test (`wedge_wrong_amount_vault_deposit_is_skipped_not_fatal`, passing);
the e2e assertion was simply not updated. Because the panic aborts the
test, its remaining sections (in-layer transfer, parked-vs-enabled
state-root parity, WAL replay assertions) provide no passing evidence at
this head. This pack does not fix it (docs-only job); the repair belongs
on the PR branch: update the wrong-amount section to expect the handled
skip (`Ok`, zero minted) and re-run the full e2e.

### D-530-2 — The pool's exit-import endpoint trusts its admin caller for in-block verification

`POST /v2/force-exit/import-exit` (`pool_server.rs`,
`process_force_exit_import`) constructs `ConfirmedExitEvidence` from the
admin-supplied `vault_txid`/`vault_vout`/`nullifier` fields and calls
`ShieldedPoolState::import_confirmed_exit`. That call fully verifies the
evidence against the binding registry (bound vault, pair-derived
nullifier, exact `MCEX` payload — §2.2), but it does **not** itself check
that a confirmed block actually contains a transaction spending that
vault with that publication. The in-block verification exists in the
codebase (`exit_l1::verify_and_import_scanned_exit`, §2.2) but is not
wired into this endpoint; the endpoint's trust boundary is therefore the
admin bearer token plus the caller's honesty in having run the scanned
verification first. This matches the module's documented production
shape (evidence is constructed only from scanned confirmed transactions),
but as wired, a compromised or buggy admin caller can burn any bound
note by naming its vault outpoint with the (publicly derivable)
pair nullifier, without any exit having occurred on L1. The QA verdict
should weigh whether slice 1 accepts the admin-trust boundary or whether
the endpoint must take scanned evidence (block hash + txid) and run
`verify_and_import_scanned_exit` itself.

### Observations (no failure reproduced)

- **Received notes carry no exit coverage yet.** The e2e itself documents
  that a note received via in-layer transfer has no binding and no exit
  package; circulation-time rotation wiring does not exist yet. This is a
  known, parked design gap (activation is `i32::MAX`), recorded here so
  the verdict does not read the wiring as complete for transferred notes.
- **Doc churn.** `doc/mastercoin/OPERATOR-CONFIG.md` shows as a
  whole-file rewrite, but `git diff -w` reduces it to 9 changed lines
  (line-ending conversion plus updated source-line references). Harmless,
  but it inflates the PR's diffstat.
- **Cross-PR dependency.** The pool-side reorg rollback of imported exits
  (checklist B3 note) relies on PR #601's ledger journal; the two draft
  PRs are based independently on `origin/main` and will need the usual
  rebase care if both land.

## 5. Not run / not tested (530)

- Full test suite: **NOT TESTED** on this Mac (lane rule: targeted tests
  only; GitHub Actions on draft PR #600 is the tester of record — noting
  that D-530-1 predicts the daemon e2e job will be red there too, unless
  the CI test selection excludes it).
- `regtest_daemon_vault_exit_e2e` (the omnicored-backed section of the
  e2e file): **NOT TESTED** here — no local omnicored was started, per
  lane rules. The in-block scanned-import path is therefore evidenced by
  code inspection and the pool-state probe (§2.2), not by a mined-block
  run on this seat.
- Daemon e2e sections after line 507: not exercised (panic, §2.3).
- The public-signet node and `~/AI/mastercoin-replay` were not touched.
