# Fix-verify pack — 520 strand, deposit-binding half (fix PR #591)

- **QA verdict:** owned by Muse QA — **not declared in this pack.** This
  file is the verdict-ready evidence pack for the #520 half of the fix,
  including the #519 x #520 interaction (the strand itself); the
  leaf-guard half has its own pack (`519-FIX-VERIFY.md`) against the
  same pinned head. Nothing was posted on PR #591.
- **Reviewer lane:** Muse verify job `20261219-2061-mcb-verify-508-519-520`
  (Mac seat). Docs only: PR #591 and its branch were not modified.
- **Subject under verify:** draft PR
  [#591](https://github.com/mastercoin-MSC/mastercoin-core/pull/591),
  "fix(shielded): close #519 x #520 post-reorg + fee-bumped deposit
  replacement note stranding", produced by fix job
  `20261219-1922-mcb-fix-519-520-strand`. PR #520 in this numbering is
  the earlier draft carrying the #483 fix (bind deposit value to the
  L1 output). This is the first real verification of the line: the
  earlier second-lineage reviews (jobs 1740-1742) produced no output.

---

## 1. Pinned head and diff

| Item | Value |
|---|---|
| Fix PR | #591, draft, OPEN, base `main` (covers #519 and #520; this pack covers the #520/#483 half and the strand interaction) |
| Fix branch | `muse/20261219-1922-519-520-reorg-feebump-strand-fix` |
| Pinned head (exact) | `be131e96bdf9a37f9ff582906445e45bce965aa0` (`origin/muse/20261219-1922-519-520-reorg-feebump-strand-fix` at fetch time) |
| Commits | `a46c96ddc6` WOTS+ leaf-reuse guard (#482); `40b49bb854` bind v3 deposit value to observed L1 output (#483); `be131e96bd` unstrand fee-bumped deposit replacements after reorg (#482 x #483) |
| Diff vs `origin/main` (`084df34991`) | 3 files, +1254 / −28: `rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs`, `tests/shielded_v3_settlement_adversarial.rs`, `tests/shielded_v3_snapshot_allocation.rs` |
| Issue closed by this half | #483 (activation gate, settlement R2): a settled bundle's deposit value was not bound to the L1 output it claimed |

## 2. The defect, the strand, and the fix, as verified in the tree

Two individually sound guards stranded a note when combined:

1. **#483 binding.** The registry now keeps watcher-observed L1 deposit
   records (`observe_l1_deposit`: outpoint -> exact `(asset_id,
   amount)`; conflicting re-observation, zero/over-max amounts and
   asset 0 refused). A bundle settles a deposit only when its claimed
   `asset_id` and `public_deposit_amount` equal the observed record
   exactly. The bundle itself can never create or alter the record.
2. **The strand (#482 x #483).** Suppose a deposit settles, an L1 reorg
   rolls the settlement back, and the depositor fee-bumps (RBF) the
   deposit transaction. The note is now mid-transfer: its WOTS+ leaf is
   pinned to a sighash naming the *replaced* outpoint `d1` (#482),
   while the only spendable deposit is the *replacement* outpoint `d2`
   whose value binding is keyed to `d2` (#483). Re-pointing the bundle
   to `d2` changes its sighash, so the leaf guard refuses it; keeping
   it at `d1` references a dead outpoint. Without a link, the note is
   spendable by **neither** party — and any naive relaxation (accept
   any same-value outpoint swap) would make it spendable against both
   the orphaned and the replacement transaction, i.e. by **both**.
3. **The fix.** `observe_l1_deposit_replacement(replaced, replacement)`
   records a watcher-attested link, failing closed unless both
   outpoints were already observed at the *same* `(asset_id, amount)`,
   neither is consumed by a live journal bundle, the link merges
   nothing (injective both ways) and closes no cycle; re-attesting the
   identical link is idempotent. Once linked, bundles naming `replaced`
   no longer settle (retired), and a pinned leaf additionally accepts
   the same bundle re-pointed anywhere down the chain
   (`replacement_predecessor_sighashes` — every other signed field
   identical by construction). Links persist in snapshots (magic
   bumped to `MCS3REG5`; older snapshots fail closed). A bad watcher
   feed can therefore strand a deposit but can never re-price or merge
   one — that fail-closed direction is the stated design.

**Note on the job's "DB-1 rotation ruling" wording.** No text named
DB-1 (rotation ruling) was found in the fetched repository, its docs,
or the issue tracker from this seat. The canonical strand variant was
therefore tested in its operational form — exactly-once spendability
with a surviving exit path, §3 — and QA should confirm that mapping
against the ruling's actual text.

## 3. Tests run on this seat (targeted only)

Rust 1.100.1, workspace `rust/Cargo.toml`, at pinned head `be131e96bd`,
foreground, fix branch left unmodified afterwards.

| Command | Result |
|---|---|
| `cargo test -p mastercoin-wire --test shielded_v3_settlement_adversarial --test shielded_v3_snapshot_allocation` | **12 passed, 0 failed** (11 + 1) |

Cases covering this half:
`deposit_claim_must_equal_the_observed_l1_output_value` (claimed value
must equal the observed output's value exactly);
`fee_bumped_deposit_replacement_resettles_after_reorg` (the full strand
scenario: settle at `d1`, roll back, observe `d2`, re-point refused
*before* attestation with the registry left untouched, retired `d1`
refused *after* attestation, redirected-to-Bob and 2-coin-overclaim
bundles refused on clones, honest re-point settles consuming only
`d2`, guard intact after snapshot save/reload plus a second rollback);
`deposit_replacement_attestation_fails_closed` (different-value
replacement, unobserved replacement, self-replacement, re-pointing,
merging, live-settlement replacement and cycles all refused; after a
chain `d1 -> d2 -> d3` only the live end funds the note);
`value_must_balance_exactly`.

**Canonical variant (job-specified), run as a throwaway probe**
(`tests/zz_probe_strand.rs`, created for this probe, run, then
deleted; shared with the 519 pack). One test walks the mid-transfer
note through both failure shapes:

- *Neither without an exit:* after rollback and fee-bump, the
  re-pointed bundle is refused before attestation **and** the refusal
  leaves the registry byte-identical to its pre-attempt clone — the
  note, leaf pin and deposit records all survive, so the exit path is
  intact rather than burned by the failed attempt.
- *Both:* after attesting `d1 -> d2 -> d3`, the retired `d1` bundle
  and the mid-chain `d2` bundle are both refused; only the live-end
  `d3` bundle settles; settling it a second time is refused; the
  registry records `d3` used and `d1`/`d2` never used. The note ends
  spendable exactly once, through the replacement.

Probe result: `1 passed; 0 failed`. (An earlier revision of the probe
failed at fixture setup — a deposit bundle with no L1 deposit id is
itself refused under the new binding — which independently confirms
unbacked deposits do not settle; the fixture was corrected to observe
its seed deposit, as the PR's own harness does.)

Full suites were **not** run (job rules); GitHub Actions on draft
PR #591 is the tester of record. CI conclusions for the pinned head
were not inspected from this seat.

## 4. Security checklist (item by item)

**Rule A — adversarial attack tests.** **PASS.** Each attack names a
concrete abuse and asserts refusal through the public API:
over-claiming a deposit's value, redirecting the re-pointed bundle's
output to a different owner, re-pricing via a different-value
replacement, merging two deposits into one replacement, replacing a
live settlement, closing a replacement cycle, and settling a retired
outpoint. Refusals assert the registry is unchanged where the test
clones it.

| # | Omni pitfall (Rule B) | Result | Reason |
|---|---|---|---|
| 1 | Balances belong to addresses; absolute CLTV | N/A | Note/registry layer; no address balances or timelocks in this diff |
| 2 | Mainnet Omni ignores witness outputs (P2PKH/P2SH only) | N/A | Deposit observation is by outpoint identity and value; no script construction here. (Which output types the *watcher* accepts on mainnet is watcher policy, outside this PR — see D-520-2) |
| 3 | Reorgs roll back with the journal | PASS | The strand scenario *is* a reorg: rollback pins the leaf, observed records and replacement links are monotonic across rollbacks, and the reloaded-from-snapshot registry re-passes the scenario after a second rollback |
| 4 | No replay of deposits/bundles/leaves | PASS | Retired outpoints never settle again; a consumed replacement cannot settle twice (probe §3); identical-link re-attestation is the only idempotent replay and it changes nothing |
| 5 | Nullifiers bound to the note | PASS | Nullifier checks unchanged and still gate settlement; the value/replacement guards are additional. A re-pointed bundle keeps its nullifier, so the same note cannot be settled once per chain link |
| 6 | Anchors against real roots | PASS | All scenario bundles are built against the live tree root; refusals are attributable to the value/leaf/link guards, and the anchor check itself is untouched |
| 7 | Network bound | PASS | Registry and bundles are network-bound (`ShieldedV3Network`; sighash covers the network field) |
| 8 | Untrusted counts capped before allocating | PASS | Snapshot entry formats are fixed-size and hostile counts refuse without large allocation (`shielded_v3_snapshot_allocation` passes); replacement-chain walking is over injective links with cycle refusal, so the predecessor walk terminates |
| 9 | Reserve before broadcast | N/A | No broadcast path |
| 10 | Bounds at 0, `i64::MAX`, `0xffff` | PASS | `observe_l1_deposit` refuses amount 0, amounts above `MAX_SHIELDED_V3_AMOUNT`, and asset 0, at both the API and the snapshot-load path; a bundle claiming 2 coins against a 1-coin observed output is refused. `i64::MAX`/`0xffff` field-width cases do not arise in these `u64`/`u32` fields beyond that cap |
| 11 | Exact script push encodings | N/A | No script encodings in this layer |
| 12 | Mutation check | PASS | The central test states its mutation sensitivity explicitly: deleting the attestation requirement or the leaf pin makes the pre-attestation refusal settle and fails the test. No dedicated mutation run was performed on this seat |

**Quarantine.** Wire crate only; no EVM/Arbitrum, no QSB activation,
no #38/#294/#306 surfaces, `FORCE_EXIT_ACTIVATION_BLOCK` untouched (not
in this diff). No outside crates. No audit claim in the PR body or
this pack.

## 5. Remaining defects and open items for Muse QA

- **D-520-1 (trust assumption, by design).** The binding is exactly as
  strong as the watcher feed: whoever can call `observe_l1_deposit` /
  `observe_l1_deposit_replacement` defines ground truth for values and
  links. The fail-closed direction is proven (a bad feed can strand,
  never re-price or merge), but the PR does not authenticate the feed
  itself — that trust boundary sits with the settlement node's watcher
  and must be accepted explicitly at verdict/activation time.
- **D-520-2 (open mapping).** The DB-1 rotation ruling's text was not
  found in the fetched repo or tracker (§2), so the canonical variant
  was verified in operational exactly-once form. If DB-1 imposes more
  than exactly-once spendability with a surviving exit (e.g. a timed
  or third-party exit), that residue is unverified here.
- **D-520-3 (residue shared with 519 pack).** Snapshot format bumped to
  `MCS3REG5`: pre-fix snapshots are refused by design (fail closed),
  so any deployment holding REG3/REG4 snapshots needs a migration
  story at activation time. None is in scope for this PR.
- **D-520-4 (process).** Full-suite/CI status for `be131e96bd` not
  confirmed from this seat (targeted runs only, §3).

## 6. Recommendation for Muse QA (not a verdict)

The strand is closed at the pinned head in both directions the job
names: the mid-transfer note is not spendable against the retired and
replacement deposits at once, and it is not left unspendable either —
the pre-attestation refusal preserves the registry untouched and the
attested live end of the chain settles, exactly once. A verdict should
explicitly accept the watcher trust boundary (D-520-1) and confirm the
DB-1 mapping (D-520-2).
