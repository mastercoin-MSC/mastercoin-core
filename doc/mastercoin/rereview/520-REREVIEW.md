# Re-review pack — PR #520 (second lineage, re-run of failed job 1740)

- **QA verdict:** owned by Muse QA — **not declared in this pack.** This pack
  records evidence and defects only; nothing was posted on PR #520.
- **Reviewer lane:** Muse job `20261219-2158-muse-mastercoin-520-519-508-rereview`,
  different lineage from the PR author. Docs only — PR #520 and its branch were
  not modified and no code was changed.
- **Subject:** PR #520, binding shielded v3 deposit value to the observed L1
  output (issue #483), stacked on PR #519 (issue #482).

## 1. Pinned head and diff

| Item | Value |
|---|---|
| PR branch | `muse/20261219-1852-483-deposit-value-binding` |
| Pinned head (exact) | `40b49bb854279ae057228c20cd41ea8f6f0be450` (`origin/muse/20261219-1852-483-deposit-value-binding`) |
| Stack | `a46c96ddc6` (#482 leaf guard, = PR #519 head) then `40b49bb854` (#483 value binding); base `084df34991e1f84fb86fc325f4e3667ef629813e` (`origin/main`) |
| This PR's own diff (head vs `a46c96ddc6`) | 3 files, +470 / −11: `rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs` (+319/−9), `tests/shielded_v3_settlement_adversarial.rs` (+148/−1), `tests/shielded_v3_snapshot_allocation.rs` (+3/−1) |
| Cumulative diff vs `origin/main` | 3 files, +736 / −28 (includes the PR #519 leaf guard) |

**What the diff does (read in full).** `SettlementRegistryV3` gains
`observed_l1_deposits: BTreeMap<L1DepositId, (asset_id, amount)>`.
`observe_l1_deposit` records the watcher's attested `(asset_id, amount)` for an
outpoint, refusing asset 0, amount 0 and amounts above
`MAX_SHIELDED_V3_AMOUNT`, and refusing conflicting re-observation (identical
re-observation is idempotent). `check_bundle_against_registry` refuses a
deposit claim unless the referenced outpoint was observed and the bundle's
`asset_id` and `public_deposit_amount` equal the record exactly, and refuses a
positive deposit amount with no deposit id. Records are monotonic across
rollbacks and persisted in snapshots (fixed 48-byte entries, count capped
before allocating, duplicates and out-of-bounds values refused); snapshot load
also requires every settled journal deposit to have an observed record. Magic
bumps `MCS3REG3` → `MCS3REG4`. Wire crate only; no activation or consensus
change.

## 2. Tests — NOT TESTED on this seat

No `cargo`/`rustc` exists on this seat (checked `Get-Command cargo`,
`~/.cargo/bin`, `C:\Rust\bin` — all absent) and WSL cannot start in the
sandbox, so **no targeted test and no canonical attack variant was executed:
NOT TESTED.** GitHub Actions on PR #520 is the tester of record. Targeted
command for the tester of record:

```text
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-wire --test shielded_v3_settlement_adversarial --test shielded_v3_snapshot_allocation
```

Attack tests present in the diff (static reading only):
`l1_deposit_value_must_equal_observed_output_value` (over-claim, under-claim,
wrong-asset and never-observed deposits refused), conflicting re-observation
refused, and hostile snapshot-count cases. **Canonical attack variant for this
surface** has two halves: (i) *re-price* — claim more than the observed output
carries (the pre-fix mint-up-to-`i64::MAX` shape) — refused by exact equality;
(ii) *strand* — settle at outpoint `d1`, roll back, fee-bump the deposit to
`d2`, re-point the bundle to `d2` — by static trace of the stacked head this
half **fails**: the re-pointed bundle's sighash differs from the #519 leaf
pin, so it is refused, while `d1` is dead — see D-520-2. Neither half was run:
**NOT TESTED**.

## 3. Security checklist (Security Rules B, item by item)

**Rule A (adversarial attack tests): PASS for value attacks (present, not
run); FAIL for the strand variant.** Over/under-claim, wrong-asset,
unobserved and conflicting-re-observation attacks assert refusal. No test at
this head covers the post-reorg fee-bump re-point (D-520-2).

| # | Pitfall | Result | Reason |
|---|---|---|---|
| 1 | Balances are addresses; use absolute CLTV | N/A | Registry layer; no address balances or timelocks |
| 2 | Mainnet Omni ignores witness outputs; P2PKH/P2SH only | N/A | Deposit observation is by outpoint identity and value; no script construction. Which output types the *watcher* accepts on mainnet is watcher policy outside this PR (D-520-1) |
| 3 | Reorgs roll back with the journal | FAIL | Journal state rolls back, but observed records are deliberately monotonic and a deposit observed from a tx later orphaned by an L1 reorg is never withdrawn (D-520-3); combined with the leaf pin, a fee-bumped deposit strands (D-520-2) |
| 4 | No replay of deposits/bundles/leaves | PASS | Deposit ids stay single-use; identical re-observation changes nothing; retired leaf sighashes cannot re-settle a different bundle |
| 5 | Nullifiers/seeds bound to the note | PASS | Nullifier checks unchanged; value binding is additional. A re-pointed bundle keeps its nullifier, so one note cannot settle once per outpoint |
| 6 | Anchors checked against real roots | PASS | Anchor membership unchanged; refusals here are attributable to the value/leaf guards |
| 7 | Network bound and compared | PASS | Registry/bundle network match unchanged; sighash covers the network field |
| 8 | Untrusted counts capped before allocating | PASS | Observed-deposit count checked against remaining bytes at 48 bytes/entry before allocating; fixed-size entries; duplicates refused |
| 9 | Reserve before broadcast; never release on error | N/A | No broadcast path |
| 10 | Bounds at 0 / `i64::MAX` / `0xffff` | PASS | `observe_l1_deposit` and snapshot load refuse asset 0, amount 0 and amounts above `MAX_SHIELDED_V3_AMOUNT`; a claim of 2 against a 1-coin observed output is refused by exact equality. Pre-fix `i64::MAX` mint shape is closed for new bundles |
| 11 | Exact script push encodings | N/A | No script encodings in this layer |
| 12 | Mutation check | PASS (static) for value binding | Deleting the exact-equality check in `check_bundle_against_registry` makes the over-claim attack settle, failing `l1_deposit_value_must_equal_observed_output_value`. No mutation run was executed on this seat |

**Rule C (no audit claims): PASS.** Neither the commit message nor the diff
claims an audit or red-team result; it names the tests that exist. This pack
makes no such claim.

## 4. Defects reported (not fixed — docs-only job)

- **D-520-2 (high, FAIL #3, canonical variant).** The strand: at the stacked
  head, a bundle settled against deposit `d1` and rolled back has its WOTS+
  leaf pinned to the `d1` sighash (PR #519). If the depositor fee-bumps the
  deposit to `d2`, the re-pointed bundle changes sighash and the leaf guard
  refuses it; the `d1` bundle names a dead outpoint. The note is spendable by
  **neither** party, and no test at this head covers the scenario. The safe
  fix shape is a watcher-attested, injective, acyclic replacement link (both
  outpoints observed at equal asset/amount, neither live-consumed) that retires
  the replaced outpoint — never a blanket same-value outpoint swap, which
  would make the note spendable by **both**.
- **D-520-1 (trust assumption, by design).** The binding is exactly as strong
  as the watcher feed: whoever can call `observe_l1_deposit` defines ground
  truth for values. The fail-closed direction holds (a bad feed can strand or
  refuse, and conflicting re-observation is refused), but the PR does not
  authenticate the feed itself. That trust boundary must be accepted
  explicitly at verdict/activation time.
- **D-520-3 (medium, FAIL #3).** Observed records are monotonic across
  rollbacks by design, including across an *L1* reorg that orphans the
  observed deposit transaction itself. A bundle naming the orphaned outpoint
  can still settle against the stale record, because nothing withdraws an
  observation when its L1 tx dies. The registry layer cannot see L1 reorgs;
  the watcher contract must state who withdraws or supersedes an observation,
  and QA should not accept “monotonic forever” without it.
- **D-520-4 (low).** Snapshot load requires a settled journal deposit to have
  *an* observed record, but the journal stores no amount/asset, so a
  hand-crafted snapshot pairing a settled deposit with a *mismatched* observed
  record loads successfully. New bundles are still exact-checked; the gap is
  load-time consistency only.
- **D-520-5 (process/migration).** Snapshot magic `MCS3REG4` refuses `REG3`
  snapshots by design (fail closed, correctly — REG3 carries no value
  records). Deployments holding REG3 snapshots need a migration story at
  activation time; none is in scope here.

## 5. Recommendation for Muse QA (not a verdict)

The #483 value binding itself is sound as written — exact equality, fail-closed
observation, capped snapshot load — and closes the mint-up-to-`i64::MAX` shape
for new bundles. The stacked head nevertheless strands a fee-bumped deposit
after a reorg (D-520-2, the canonical variant), and the watcher trust and
L1-reorg-withdrawal contracts (D-520-1, D-520-3) need explicit acceptance.
All test evidence here is static: **NOT TESTED** on this seat (no Rust
toolchain).
