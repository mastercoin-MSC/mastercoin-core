# Re-review pack — PR #519 (second lineage, re-run of failed job 1741)

- **QA verdict:** owned by Muse QA — **not declared in this pack.** This pack
  records evidence and defects only; nothing was posted on PR #519.
- **Reviewer lane:** Muse job `20261219-2158-muse-mastercoin-520-519-508-rereview`,
  different lineage from the PR author. Docs only — PR #519 and its branch were
  not modified and no code was changed.
- **Subject:** PR #519, post-rollback WOTS+ leaf-reuse guard for
  `SettlementRegistryV3` (issue #482).

## 1. Pinned head and diff

| Item | Value |
|---|---|
| PR branch | `feat/482-settlement-wots-leaf-reuse-guard` |
| Pinned head (exact) | `a46c96ddc6766e1cc0f9fde8e0abe78decba0d90` (`origin/feat/482-settlement-wots-leaf-reuse-guard`) |
| PR base | `084df34991e1f84fb86fc325f4e3667ef629813e` (`origin/main`, also the merge-base) |
| Commits | 1: `a46c96ddc6` wire: enforce post-rollback WOTS+ leaf-reuse guard in SettlementRegistryV3 (#482), DCO `Signed-off-by` present |
| Diff vs base | 3 files, +267 / −18: `rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs` (+123/−10), `tests/shielded_v3_settlement_adversarial.rs` (+141/−6), `tests/shielded_v3_snapshot_allocation.rs` (+3/−2) |

**What the diff does (read in full).** `SettlementRegistryV3` gains
`orphaned_leaf_sighashes: BTreeMap<(owner_pq_root, leaf_index), bundle_sighash>`.
`rollback_to` inserts every rolled-back journal record's leaves with
`entry().or_insert(rec.sighash)` before truncating and rebuilding, so pins are
monotonic across rollbacks. `check_bundle_against_registry` computes the
bundle sighash (only when inputs and pins exist) and refuses any input leaf
whose pin differs from that sighash; the identical bundle re-settles.
Snapshots persist the pins as fixed 68-byte entries with the count checked
against remaining bytes before allocating, reject duplicate keys and
active-vs-pin sighash conflicts, and the magic bumps `MCS3REG2` → `MCS3REG3`
so pre-guard snapshots fail closed. Wire crate only; no activation, no
`src/` or consensus change.

## 2. Tests — NOT TESTED on this seat

No `cargo`/`rustc` exists on this seat (checked `Get-Command cargo`,
`~/.cargo/bin`, `C:\Rust\bin` — all absent) and WSL cannot start in the
sandbox, so **no targeted test and no canonical attack variant was executed:
NOT TESTED.** GitHub Actions on PR #519 is the tester of record. Targeted
command for the tester of record:

```text
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-wire --test shielded_v3_settlement_adversarial --test shielded_v3_snapshot_allocation
```

Attack tests present in the diff (static reading only):
`post_rollback_wots_leaf_cannot_sign_a_different_bundle` (same leaf, different
bundle after rollback refused; identical bundle re-settles) plus hostile
orphaned-count, duplicate-pin and conflicting-pin snapshot cases.
**Canonical attack variant for this surface** — settle a bundle, roll it back,
then present a *different* bundle reusing the freed leaf — is that first test
and asserts refusal. It was **NOT TESTED** here (not run). By static trace the
same trace also shows the honest boundary: only the identical sighash
re-settles, so a fee-bumped deposit re-pointed to a replacement outpoint
(different sighash) is refused on the pinned leaf — see D-519-2.

## 3. Security checklist (Security Rules B, item by item)

**Rule A (adversarial attack tests): PASS (present, not run).** The
post-rollback different-bundle attack names the abuse and asserts refusal
through the public API.

| # | Pitfall | Result | Reason |
|---|---|---|---|
| 1 | Balances are addresses; use absolute CLTV | N/A | Settlement-registry layer; no address balances or timelocks |
| 2 | Mainnet Omni ignores witness outputs; P2PKH/P2SH only | N/A | No L1 script/output construction in this crate path |
| 3 | Reorgs roll back with the journal | PASS | This is the reorg path: pins are taken at rollback, are monotonic across further rollbacks, and persist in snapshots. Boundary noted in D-519-2 |
| 4 | No replay of deposits/bundles/leaves | PASS | A rolled-back leaf replays only its identical sighash; any different bundle is refused |
| 5 | Nullifiers/seeds bound to the note | PASS | Nullifier checks unchanged and still gate settlement; the leaf pin is additional, not a substitute |
| 6 | Anchors checked against real roots | PASS | Bundles still settle only against registry-produced anchors; the guard does not weaken anchor checks |
| 7 | Network bound and compared | PASS | Registry/bundle network match unchanged; the sighash that pins leaves covers the network field |
| 8 | Untrusted counts capped before allocating | PASS | Orphaned-leaf count is checked against remaining bytes at 68 bytes/entry before the load loop; duplicates and conflicts fail closed |
| 9 | Reserve before broadcast; never release on error | N/A | No broadcast path |
| 10 | Bounds at 0 / `i64::MAX` / `0xffff` | PASS | Leaf indices are `u32` map keys with no arithmetic on untrusted values in the guard; amount bounds live in the deposit path (PR #520) |
| 11 | Exact script push encodings | N/A | No script encodings in this layer |
| 12 | Mutation check | PASS (static) | Deleting the pin comparison in `check_bundle_against_registry` makes the different-bundle attack settle, failing `post_rollback_wots_leaf_cannot_sign_a_different_bundle`. No mutation run was executed on this seat |

**Rule C (no audit claims): PASS.** Neither the commit message nor the diff
claims an audit or red-team result; it names the tests that exist. This pack
makes no such claim.

## 4. Defects reported (not fixed — docs-only job)

- **D-519-1 (low, design residue).** `orphaned_leaf_sighashes` grows
  monotonically with every rolled-back bundle and is never evicted; it is
  persisted in every snapshot. Growth is bounded by real rollback history (a
  pin requires first settling and being rolled back), but over a long-lived
  registry the map and snapshot size grow without bound. QA should note this
  before any activation relying on this layer.
- **D-519-2 (interaction, canonical-variant boundary).** At this head the pin
  admits only the identical sighash. If the rolled-back bundle's L1 deposit
  was fee-bumped (RBF) while orphaned, the honest re-pointed bundle has a
  different sighash and is refused, while the original names a dead outpoint —
  the note is spendable by neither party. Within PR #519 alone this is the
  safe direction (refusal, no double-spend), but combined with the deposit
  binding of PR #520 it strands the note; the stacked head is assessed in
  `520-REREVIEW.md` (D-520-2). Any relaxation must be attested and injective,
  never “any same-value outpoint”.
- **D-519-3 (process/migration).** Snapshot magic `MCS3REG3` refuses `REG2`
  snapshots by design (fail closed). Any deployment holding pre-guard
  snapshots needs a migration story at activation time; none is in scope here.

## 5. Recommendation for Muse QA (not a verdict)

The #482 gap as filed — a freed leaf reusable by a different bundle after
rollback — is enforced against at the pinned head by static reading, with the
audit-shaped adversarial test present in the diff. The open items are the
unbounded pin map (D-519-1), the fee-bump boundary that becomes the strand
when stacked with #520 (D-519-2), and migration (D-519-3). All test evidence
here is static: **NOT TESTED** on this seat (no Rust toolchain).
