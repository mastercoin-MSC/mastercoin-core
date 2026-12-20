# Fix-verify pack — 519 strand, WOTS+ leaf-reuse half (fix PR #591)

- **QA verdict:** owned by Muse QA — **not declared in this pack.** This
  file is the verdict-ready evidence pack for the #519 half of the fix;
  the #520 half has its own pack (`520-FIX-VERIFY.md`) against the same
  pinned head. Nothing was posted on PR #591.
- **Reviewer lane:** Muse verify job `20261219-2061-mcb-verify-508-519-520`
  (Mac seat). Docs only: PR #591 and its branch were not modified.
- **Subject under verify:** draft PR
  [#591](https://github.com/mastercoin-MSC/mastercoin-core/pull/591),
  "fix(shielded): close #519 x #520 post-reorg + fee-bumped deposit
  replacement note stranding", produced by fix job
  `20261219-1922-mcb-fix-519-520-strand`. PR #519 in this numbering is
  the earlier draft carrying the #482 fix (post-rollback WOTS+ leaf
  reuse); PR #591 rebases that work onto current `main` together with
  the #520/#483 work and adds the interaction fix. This is the first
  real verification of the line: the earlier second-lineage reviews
  (jobs 1740-1742) produced no output.

---

## 1. Pinned head and diff

| Item | Value |
|---|---|
| Fix PR | #591, draft, OPEN, base `main` (covers #519 and #520; this pack covers the #519/#482 half) |
| Fix branch | `muse/20261219-1922-519-520-reorg-feebump-strand-fix` |
| Pinned head (exact) | `be131e96bdf9a37f9ff582906445e45bce965aa0` (`origin/muse/20261219-1922-519-520-reorg-feebump-strand-fix` at fetch time) |
| Commits | `a46c96ddc6` enforce post-rollback WOTS+ leaf-reuse guard (#482); `40b49bb854` bind v3 deposit value to observed L1 output (#483); `be131e96bd` unstrand fee-bumped deposit replacements after reorg (#482 x #483) |
| Diff vs `origin/main` (`084df34991`) | 3 files, +1254 / −28: `rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs`, `tests/shielded_v3_settlement_adversarial.rs`, `tests/shielded_v3_snapshot_allocation.rs` |
| Issue closed by this half | #482 (activation gate, settlement R1): after a rollback, a freed WOTS+ leaf could be reused by a *different* bundle; documented, not enforced |

## 2. The defect and the fix, as verified in the tree

WOTS+ keys are one-time: reusing one leaf index for two different
sighashes destroys the scheme's security. Before the fix, rolling the
settlement registry back freed every leaf the rolled-back bundles had
used, and a *different* bundle could then settle on the same
`(owner_pq_root, leaf_index)` — exactly the reuse #482 records.

At the pinned head, `SettlementRegistryV3` keeps
`orphaned_leaf_sighashes`: a monotonic (never-cleared-on-rollback,
snapshot-persisted) map from `(owner_pq_root, leaf_index)` to the
bundle sighash that leaf signed before the rollback. After a rollback,
that leaf may re-settle only a bundle whose sighash is the pinned one
(or, after the #482 x #483 interaction fix verified in the 520 pack, a
re-pointed variant down an attested deposit-replacement chain — every
other signed field identical by construction). Any different bundle is
refused, and refusals leave the registry untouched. The snapshot magic
was bumped (`MCS3REG5`; REG3/REG4 snapshots fail closed on bad magic)
so a pre-guard snapshot cannot be loaded without its pins.

## 3. Tests run on this seat (targeted only)

Rust 1.100.1, workspace `rust/Cargo.toml`, at pinned head `be131e96bd`,
foreground, fix branch left unmodified afterwards.

| Command | Result |
|---|---|
| `cargo test -p mastercoin-wire --test shielded_v3_settlement_adversarial --test shielded_v3_snapshot_allocation` | **12 passed, 0 failed** (11 + 1) |

Cases covering this half: `post_rollback_wots_leaf_cannot_sign_a_different_bundle`
(same leaf, different bundle, post-rollback — refused; the identical
bundle still re-settles), `a_leaf_index_cannot_be_aliased_to_look_unused`,
`partial_rollback_frees_only_the_dropped_bundles`,
`a_bad_second_input_leaves_the_registry_untouched`,
`every_signed_field_is_covered_by_the_signature`,
`a_damaged_snapshot_never_loads_as_a_different_length`, and the hostile
snapshot-count allocation test.

**Canonical variant (job-specified strand test), run as a throwaway
probe** (`tests/zz_probe_strand.rs`, created, run, deleted; shared with
the 520 pack): a note settled against deposit `d1`, rolled back (leaf
pinned to the `d1` bundle), then re-presented re-pointed down an
attested chain `d1 -> d2 -> d3`. The mid-chain (`d2`) and retired
(`d1`) variants were refused on the pinned leaf, the live-end (`d3`)
variant settled, and a second settle of the same bundle was refused.
Probe result: `1 passed; 0 failed`. The pre-attestation refusal left
the registry byte-identical (`assert_eq` on the cloned registry), so
the failed attempt did not burn the leaf or the note — the exit path
survived the refusal.

Full suites were **not** run (job rules); GitHub Actions on draft
PR #591 is the tester of record. CI conclusions for the pinned head
were not inspected from this seat.

## 4. Security checklist (item by item)

**Rule A — adversarial attack tests.** **PASS.**
`post_rollback_wots_leaf_cannot_sign_a_different_bundle` is the
audit-shaped case (same leaf, different bundle, post-rollback) and it
asserts refusal through the public API; the fee-bump test's redirected
bundle (output re-pointed to a different owner) is likewise refused on
the pinned leaf.

| # | Omni pitfall (Rule B) | Result | Reason |
|---|---|---|---|
| 1 | Balances belong to addresses; absolute CLTV | N/A | Settlement-registry layer; no address balances or timelocks in this diff |
| 2 | Mainnet Omni ignores witness outputs (P2PKH/P2SH only) | N/A | No L1 script/output construction in this crate path |
| 3 | Reorgs roll back with the journal | PASS | This *is* the reorg path: pins are taken at rollback, are monotonic across further rollbacks, and persist in snapshots (save/reload re-test inside `fee_bumped_deposit_replacement_resettles_after_reorg` and the damaged-snapshot test) |
| 4 | No replay of deposits/bundles/leaves | PASS | A rolled-back leaf replays only its identical sighash; deposit outpoints stay single-use (`the_same_note_deposited_twice_is_spendable_exactly_twice` bounds the honest case at exactly the deposit count) |
| 5 | Nullifiers bound to the note | PASS | Nullifier derivation unchanged; the leaf guard is additional to, not instead of, nullifier checks — a different bundle fails on the pin even before value/nullifier accounting, and same-bundle replay after settle fails on the spent nullifier/deposit |
| 6 | Anchors against real roots | PASS | Bundles still settle only against the registry's current tree root; all probe/PR bundles were built against the pre-spend anchor so refusals are attributable to the leaf guard, not anchor drift |
| 7 | Network bound | PASS | Registry is network-bound (`new_with_network`); sighash covers the network field (`every_signed_field_is_covered_by_the_signature`) |
| 8 | Untrusted counts capped before allocating | PASS | Snapshot counts remain capped (`hostile_counts_do_not_cause_large_allocations` passes; entry sizes are fixed-byte formats), and the new persisted maps serialize as exact fixed-size entries |
| 9 | Reserve before broadcast | N/A | No broadcast path |
| 10 | Bounds at 0, `i64::MAX`, `0xffff` | PASS (for this half) | Leaf indices are `u32` map keys with no arithmetic on untrusted values in the guard; amount bounds live in the deposit path (see 520 pack) |
| 11 | Exact script push encodings | N/A | No script encodings in this layer |
| 12 | Mutation check | PASS | The PR tests carry explicit mutation notes (e.g. deleting the pin or the attestation requirement makes the asserted refusals settle and the tests fail). No dedicated mutation run was performed on this seat |

**Quarantine.** Wire crate only; no EVM/Arbitrum, no QSB activation,
no #38/#294/#306 surfaces, `FORCE_EXIT_ACTIVATION_BLOCK` untouched (it
lives in another crate and is not in this diff). No outside crates. No
audit claim in the PR body or this pack.

## 5. Remaining defects and open items for Muse QA

- **D-519-1 (design residue, low).** `orphaned_leaf_sighashes` grows
  monotonically with every rolled-back bundle and is never evicted; it
  is persisted in every snapshot. Growth is bounded by actual rollback
  history (an attacker cannot create pins without first settling and
  being rolled back), but over a long-lived registry the map and
  snapshot size grow without bound. Acceptable for reference code;
  QA should note it before any activation that relies on this layer.
- **D-519-2 (interaction, by design — QA to confirm).** The pin admits
  one exception beyond the identical sighash: re-pointed variants down
  an attested deposit-replacement chain (the strand fix). The exception
  is narrow (all other signed fields identical by construction, chain
  attested and injective), and the redirected-bundle attack is refused
  in tests — but it is a deliberate widening of #482's "identical
  bundle only" rule, and a verdict on #519 alone should acknowledge it.
- **D-519-3 (process).** Full-suite/CI status for `be131e96bd` not
  confirmed from this seat (targeted runs only, §3).

## 6. Recommendation for Muse QA (not a verdict)

The #482 gap as filed — freed leaf reusable by a different bundle
after rollback — is enforced against at the pinned head, with the
audit-shaped adversarial test passing and the guard surviving
snapshot persistence. The open items are the unbounded pin map
(D-519-1), the acknowledged replacement-chain exception (D-519-2),
and the usual CI corroboration (D-519-3).
