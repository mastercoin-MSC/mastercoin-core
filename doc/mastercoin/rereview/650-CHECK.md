# Second-lineage check — PR #650 canonical spent-registry slices 1–3 integration verification

**Type:** docs-only second-lineage check. No code was changed by this
job, and this document declares **no QA verdict** (Muse owns verdicts).

**Scope.** This check re-verifies, from a fresh clone and fresh
`origin` refs, the integration evidence pack in PR #650
(`doc/mastercoin/rereview/306-SPENT-REGISTRY-INTEGRATION.md`), which is
the integration evidence for the DB-1 canonical spent-registry repair:
slice 1 (PR #611), slice 2 (PR #620), slice 3 (PR #625). The repair
addresses the finding that `ExitLedger` and the shielded pool kept
separate spent-note registries with incompatible nullifiers, not wired
into the pool spend path (an L1-exit plus in-pool double-spend shape).
Quarantine held throughout: no EVM/Arbitrum work, no QSB mainnet
activation, no #38, #294, or #306 covenant prototypes were touched,
and every activation parameter is unchanged; activation stays parked.

**Headline result.** PR #650's branch archaeology, its three
load-bearing integration claims, and its defect list (D1–D10) all
re-verify — and its central blocker (D1: registration has no production
caller) is now confirmed by *execution*, not only by reading. But the
composed slice-3 head **does not compile**: slice 1 replaced the
`nullifiers` field with a `nullifiers()` method and missed one call
site, so on the pristine head the canonical attack is **NOT BUILT** and
cannot run at all. With a one-character throwaway-only shim
(`.nullifiers` → `.nullifiers()`), the attack tests pass 9/9 in both
orders, the `exit_l1` tests pass 14/14, both registry-bypass mutations
make their double-spend tests fail, and a bound-but-unregistered note
double-spends in **both** orders — exactly as #650's D1/D10 predict.
The pristine-head build failure is the one place where #650's evidence
does not support its wording (§4).

---

## 1. Re-pinned heads (two independent routes)

Route 1: fresh `git fetch origin '+refs/pull/*/head:refs/remotes/pr/*'`
in a fresh clone. Route 2: `gh pr view <n> --json headRefOid`. Both
routes agree on every row; `origin/main` is the common base.

| Role | PR | Head (full) | Branch |
|---|---|---|---|
| Integration pack under check | #650 | `4e9bb27c9863a60ffccbb869a3e507aa6eba98a2` | `muse/2327-306-spent-registry-integration` |
| Slice 1 | #611 | `d556ab24005fb300b931deb9b9f3f27f777a5ae0` | `muse/20261219-2055-306-spent-registry-slice1` |
| Slice 2 | #620 | `2570aec96e2f4ccc30834b353ad406858145dc7a` | `muse/2125-306-spent-registry-slice2` |
| Slice 3 | #625 | `3cf369706cfab700bfa49356dad49ab0e7b26eb0` | `muse/2155-306-spent-registry-slice3` |
| Base | — | `084df34991e1f84fb86fc325f4e3667ef629813e` (`origin/main`) | `main` |

Corroboration of #650 §1, all re-run here:

- Ancestry: `git merge-base --is-ancestor` passes for
  `main < slice1 < slice2 < slice3`; merge-bases are exactly
  `084df34991`, `d556ab2400`, `2570aec96e`. The stack is linear, so the
  composed tree is the slice-3 head — confirmed.
- DB-1 (PR #621) head re-pins to `d373631610f9ca238f065d56512fa0a6631cc62a`,
  matching #650; it is neither ancestor nor descendant of the slice
  stack (both `--is-ancestor` checks fail) — confirmed.
- Design plan (PR #607) head re-pins to
  `356b837dc3bd8341b8dd8a26e62b14b6e16cdbd4`, matching #650 — confirmed.
- Diff sizes match #650 exactly: `main→slice1` 9 files / +696 −55;
  `slice1→slice2` 2 files / +285 −20; `slice2→slice3` 5 files / +674 −18.
- Test counts match #650 §4: `canonical_spent_registry.rs` holds 3
  tests at slice 1, 6 at slice 2, 9 at slice 3; `tests/exit_l1.rs`
  holds 14 tests at slice 3 (counted with `grep -c '#[test]'` per head).

All `file:line` citations below are from the slice-3 head
(`3cf369706c`) unless tagged otherwise; paths are repo-relative.

## 2. Spot-check: #650's three most load-bearing claims

### Claim 1 — one canonical registry decides pool spendability (SUPPORTED)

`SpentRegistry` is a single struct owned by `ShieldedPoolState`
(`rust/crates/mastercoin-shielded/src/pool_server.rs:269-283`
definition, `:564` field, `:596` construction). It absorbed the pool's
former private sets: `spent_key_images` (`:271`) and the token form of
`pending_nullifiers` (`reserved_link_tokens`, `:276-278`); at
`origin/main` both were raw `BTreeSet` fields, and slice 1 deleted
them (verified in the slice-1 diff). Every pool spend entry point asks
only this registry:

- immediate submit — `apply_transfer_m2_inner` checks
  `is_key_image_spent_or_reserved` (`:911-916`) and records with
  `mark_pool_spent` (`:931-933`);
- queued epoch submit — `queue_transfer_m2` checks (`:879-884`) and
  reserves via `reserve_key_image` (`:890`); epoch flush replays
  against a cloned registry with reservations cleared (`:979-983`) and
  swaps it back atomically (`:1016`);
- adaptor-swap lock — `apply_swap_lock_inner` checks (`:1069-1077`)
  and marks (`:1101-1103`);
- the compatibility view `ShieldedPoolState::nullifiers()` delegates
  to the registry (`:668-670`).

The bridge is as #650 describes: three nullifier derivations remain
(exit pair-nullifier `force_exit.rs:557 derive_nullifier` over
commitment ‖ vault outpoint; pool key image `triptych.rs:45
compute_triptych_nullifier` from the holder's secret key; V3 HMAC
nullifier `mastercoin-wire/src/shielded_v3.rs:300 derive_nullifier_v3`),
bridged by the domain-separated link token
`key_image_link_token` (`pool_server.rs:205-210`,
`H("Mastercoin:306:KeyImageLink:v1" ‖ key_image)`), a lineage map keyed
by note commitment (`lineages: BTreeMap<[u8;33], LineageRecord>`,
`:281`) with reverse `token_to_lineage` (`:282`). `mark_pool_spent`
(`:324-338`) and `mark_l1_exit_spent` (`:460-477`) each write the other
path's spent facts in the same mutation. The V3 fence is a comment at
`shielded_v3.rs:293-299` (slice-1 diff), documentation only — as #650
says. `ExitLedger` still owns `spent_nullifiers`/`spent_notes`
(`force_exit.rs:1518-1528`) with a public writer
`import_confirmed_exit` (`:1660-1676`), and `plan_note_rotation` takes
`ledger: &ExitLedger` (`force_exit.rs:860-862`) and consults only
`ledger.is_note_spent`/`is_nullifier_spent` (`:1177-1179`) — so
"exactly one registry" holds only inside the canonical pool entry
points, by caller discipline. #650 states this precisely (its D3);
this check confirms it.

### Claim 2 — registration has no production caller, D1 (SUPPORTED, now executed)

`SpentRegistry::register_lineage` (`pool_server.rs:372-389`) and its
WAL-recording pool wrapper `register_bound_note` (`:679-695`) are the
only way a commitment↔token lineage enters the registry. A full-tree
search on the slice-3 head finds callers only in tests
(`canonical_spent_registry.rs:188`, `:290`, `:292`, `:305`, `:319`;
`tests/exit_l1.rs:550`, `:627`) and WAL replay (`pool_server.rs:1331`).
`peg_in`/`apply_pegin_inner` (`:818-858`) and the HTTP
`process_pegin` (`:1980`) mint pool notes with no vault or link-token
parameter, and `BindingRegistry::bind` plus `register_bound_note` are
two separate manual steps (test fixture
`canonical_spent_registry.rs:184-189`). The registry's own comment
agrees: "the peg-in-vault wiring that calls this in production is
Job 6" (`pool_server.rs:672-675`), and the outstanding list at
`:262-267` (DB-1 `Reserved`/confirm/abort, rotation token retirement,
bulk reorg unwind, peg-in bind, daemon e2e) confirms slices 1–3 never
claimed to include it. Execution evidence for D1 is in §3: a
bound-but-unregistered note double-spends in both orders.

### Claim 3 — the canonical attack is expressed in both orders, with reorg/WAL/queue coverage (SUPPORTED as written; execution in §3)

`tests/canonical_spent_registry.rs` on the slice-3 head contains
exactly the sequences #650 §4 describes: Direction A
`l1_exited_note_must_not_spend_in_pool` (`:197-246`, submit and queue
both refused, state root/notes/queue unchanged at `:243-245`, double
import refused at `:219-228`); Direction B
`pool_spent_note_must_not_exit_on_l1` (`:252-279`, ledger untouched);
both directions across WAL restart (`:327-365`, `:371-410`, the latter
deliberately against a fresh empty ledger); the queued-spend race
(`:416-455`); registration negatives and the unbound-note boundary
(`:284-320`); and slice-3 reorg rollback in both continuations
(`:462-547`, `:553-594`) plus rollback across restart (`:601-639`).
Slice-3 exit wiring matches #650: canonical entry
`import_confirmed_l1_exit` (`pool_server.rs:710-747`, registry
pre-check at `:723-726`, dual write at `:738-745`), scanned wrapper
`import_scanned_exit_canonical` (`exit_l1.rs:1000-1016`, refusals mapped
to `ExitL1Error::CanonicalRegistry`), per-exit rollback
`rollback_confirmed_l1_exit` (`pool_server.rs:769-804`) gated on the
pair-present rule `check_l1_exit_rollback` (`:490-522`), and WAL tags
`0x07`/`0x08`/`0x09` (`:51-58`) with exact-length replay arms
(`:1323-1353`) and unknown tags failing closed (`:1354`). No
bound-but-unregistered attack test exists (all fixtures register first
via `bind_note0`, `:181-191`) — #650's D10, confirmed.

## 3. Executed results (throwaway worktree on the slice-3 head)

Environment difference from #650: #650's sandbox had no Rust toolchain
(its §4/§7 "NOT TESTED / NOT BUILT" is accurate *for that seat*). This
seat has `cargo 1.100.1` / `rustc 1.100.1` via `~/.cargo/bin` (rustup;
not on the default `PATH`, which is why a bare `cargo` lookup fails).
All runs below were in a throwaway worktree at `3cf369706c`, removed
afterwards; nothing here changed the deliverable branch.

**Pristine head: NOT BUILT.** The first run,
`cargo test --manifest-path rust/Cargo.toml -p mastercoin-shielded
--test canonical_spent_registry --test exit_l1`, fails to compile:

```text
error[E0615]: attempted to take value of method `nullifiers` on type
`std::sync::MutexGuard<'_, ShieldedPoolState>`
    --> crates/mastercoin-shielded/src/pool_server.rs:1682:14
1682 |             .nullifiers
     |              ^^^^^^^^^^ method, not a field
help: use parentheses to call the method: `.nullifiers()`
```

Root cause (verified per-slice): at `origin/main` `nullifiers` was a
`BTreeSet` field and the `GET /v2/notes` handler read `st.nullifiers`
(slice-3 `:1681-1685`). Slice 1 replaced the field with the method
`nullifiers()` (`pool_server.rs:668-670`) and updated `state_root()`
(`:614-615`) and the checkpoint handler (`:1621`), but missed the
`/v2/notes` handler. The same missed site is present at the slice-1
(`:1453`), slice-2 (`:1535`), and slice-3 (`:1682`) heads, so **no
slice head compiles** and no test binary can run on any pristine head.
This is a new finding relative to #650 (see §4).

**With a throwaway-only one-character shim: attack passes both
orders.** Applying only `.nullifiers` → `.nullifiers()` at `:1682` in
the throwaway worktree (never committed anywhere) makes the crate
build, and the same command then reports:

```text
running 9 tests
test l1_exited_note_must_not_spend_in_pool ... ok
test pool_spent_note_must_not_exit_on_l1 ... ok
test l1_exit_survives_wal_replay_then_pool_spend_refused ... ok
test pool_spend_survives_wal_replay_then_l1_exit_refused ... ok
test queued_pool_spend_blocks_l1_exit_import ... ok
test registration_refusals_and_unbound_spend_still_works ... ok
test l1_exit_reorg_rollback_then_pool_spend_succeeds ... ok
test l1_exit_reorg_rollback_then_re_exit_succeeds ... ok
test l1_exit_rollback_survives_wal_replay ... ok
test result: ok. 9 passed; 0 failed

running 14 tests  (tests/exit_l1.rs, incl.
  canonical_import_refused_when_note_already_pool_spent,
  canonical_import_writes_pool_registry_and_reorg_rollback_unwrites_it)
test result: ok. 14 passed; 0 failed
```

So, for **registered** lineages, each second spend is refused by the
same canonical `SpentRegistry` in both orders (exit→pool and
pool→exit), across WAL restart, in the queued race, and after reorg
rollback — executed, on the shimmed tree. These results describe the
slice logic, not the pristine head, which remains NOT BUILT.

**Unregistered bound note: attack succeeds both orders (D1 executed).**
A throwaway probe test (created in the worktree, run, then deleted)
bound note 0 in `BindingRegistry` exactly as the canonical fixture
does but deliberately skipped `register_bound_note`, then attacked in
both orders. Both second spends were accepted:
`probe_unregistered_exit_first_then_pool_spend` observed the pool spend
return `Ok` after a confirmed L1 exit, and
`probe_unregistered_pool_first_then_exit` observed
`import_confirmed_l1_exit` return `Ok(true)` after a pool spend
(2 passed, where "pass" means the double-spend succeeded). This matches
the code: `mark_pool_spent` writes `spent_commitments` only on a
`token_to_lineage` hit (`pool_server.rs:329-337`),
`check_l1_exit_unspent`'s token checks are skipped when no lineage
exists (`:431-448`), and `mark_l1_exit_spent` inserts a spent link
token only when a lineage exists (`:469-475`). Registration is
load-bearing, and no production path performs it (§2, Claim 2).

**Mutation check: executed, both directions, restored.** With the shim
in place: (A) neutering `is_key_image_spent_or_reserved` to return
`false` ("bypass the canonical registry lookup") makes
`l1_exited_note_must_not_spend_in_pool` **fail** with `ATTACK
SUCCEEDED: L1-exited note spent in-pool` at
`canonical_spent_registry.rs:236`; (B) neutering
`check_l1_exit_unspent` to return `Ok(())` makes
`pool_spent_note_must_not_exit_on_l1` **fail** with `ATTACK SUCCEEDED:
pool-spent note exited on L1: true` at `:272`. Each mutation was
reverted (`git checkout`) before the next, the probe file was deleted,
and the worktree was verified pristine (`git status` clean) and then
removed. The mutation property #650 §5 item 12 claimed "by
construction, NOT RUN" therefore holds under execution — on the
shimmed tree.

No other tests were run (targeted runs only, per lane rules). No full
suite was run.

## 4. Claims in #650 that its evidence does not support

1. **"Slices 1–3 themselves compose cleanly" / "The blockers are at the
   production-wiring and DB-1 boundaries, not between the three
   slices" (gate statement and §1).** True as git ancestry (linear
   stack, zero merge conflicts — re-verified in §1), but not true as a
   build statement, and #650's evidence (reading plus test counts)
   could not distinguish the two. Slice 1 itself broke compilation of
   the crate (`pool_server.rs:1682` at slice 3; §3), so the composed
   tree its `file:line` evidence describes cannot be built or tested
   as-is. The fix is one character, but until it lands, "compose
   cleanly" overstates the integration state, and gate reason 3
   ("attack NOT TESTED … no `cargo`") understates the blocker: even
   *with* a toolchain, the attack does not run on the pristine head.
2. **Checklist item 12, "PASS by construction" (§5).** The test file
   does enumerate the critical increments (`canonical_spent_registry.rs:51-62`),
   so the "by construction" reading is fair, but labelling the item
   PASS in a pack whose §4 states no test ran anywhere is stronger
   than the pack's own evidence. This check executed both mutations
   (§3): the property holds, on the shimmed tree. On the pristine
   head the item is untestable (NOT BUILT), not PASS.
3. **Gate reason 3's framing that the missing toolchain is the reason
   the attack is untested.** Accurate for #650's seat, but incomplete
   as a property of PR #650's subject: the compile break above means
   the "host with a toolchain" command #650 prescribes (its §4/§7)
   fails before any test runs. A fix job following #650 alone would
   rediscover this; it is recorded here so it does not have to.

Everything else load-bearing in #650 re-verified: heads, ancestry,
diff sizes, test counts, the D1 production-wiring gap (now executed),
the DB-1 non-composition (PR #621 still writes `st.pending_nullifiers`,
a field slice 1 removed — re-verified by grep on all three heads), the
`state_root()` lineage gap (D6: `pool_server.rs:609-663` commits to raw
spent key images plus, only once `has_exit_facts()`, the pair/commitment
sets at `:620-632`; lineages, live/retired tokens, and reservations are
absent), the ledger-only writers and rotation gap (D3), the substring
error matching (D8), and the forward-only WAL tags (D9). No additional
unsupported integration claim was found.

## 5. Security checklist (item by item, slice-3 head)

Scope: slices 1–3 touch only the Rust shielded library
(`mastercoin-shielded`, one comment in `mastercoin-wire`). Items about
L1 Omni transaction construction are therefore mostly N/A; where an
item depends on unmerged production wiring it is marked FAIL with the
reason, not passed on intention. Verdicts describe the slice-3 tree as
written; build status (pristine NOT BUILT, §3) applies to every
"executed" remark below.

1. **Balances belong to addresses not coins; absolute CLTV not CSV —
   N/A.** No Omni balance, coin-selection, or timelock code changes in
   any slice. Spent facts are keyed by note commitment and key image
   inside the pool state machine. (Pre-existing vault code uses CLTV
   heights, e.g. `exit_l1.rs:88`, `:291`; untouched here.)
2. **Mainnet Omni ignores witness outputs; P2PKH/P2SH only, reject
   Exodus/lock/empty — N/A.** No L1 destination is constructed or
   changed. The only L1 objects consumed are exit evidence (spent
   vault outpoint plus OP_RETURN payload), verified at
   `force_exit.rs:1609-1617`. The payout/anchor script gate
   `is_standard_spendable_script` (`exit_l1.rs:217-228`, used at
   `:342-345`, `:523-531`) is pre-existing and untouched.
3. **Reorg/rollback of every credit — PASS (per-exit), with a stated
   gap.** Slice 3 rolls back one verified exit on both the ledger and
   the registry in one pool call (`rollback_confirmed_l1_exit`,
   `pool_server.rs:769-804`), refuses to resurrect pool-spent notes
   (`check_l1_exit_rollback`, `:490-522`), and WAL-records the rollback
   (`WAL_REC_L1_EXIT_ROLLBACK` `:58`, replay `:1344-1353`); executed
   green in `l1_exit_reorg_rollback_then_*` and
   `l1_exit_rollback_survives_wal_replay` (shimmed tree). Gap: bulk
   `unwind_to_height` does not exist (admitted at `:262-267`), so a
   deep reorg needs one scanner-reported rollback per exit.
4. **Replay of deposits/bundles/leaves — PASS for registered lineages;
   FAIL for bound-but-unregistered notes.** Double exit import, double
   pool spend, rollback-replay, and cross-path replay are all refused
   on the registered path (§3, 9/9 executed). Without registration
   neither direction is refused — executed in both orders (§3 probe) —
   and since no production registration exists yet, this item cannot
   pass for the wired system.
5. **Nullifiers/seeds bound to the note — PASS.** The pair-nullifier is
   derived from the registry-sourced bound (note, vault) pair, never
   from caller claims (`force_exit.rs:1606-1611`); the link token is a
   domain-separated hash of the note's own key image
   (`pool_server.rs:205-210`); registration refuses spent, reserved,
   duplicate, or cross-lineage tokens (`:347-367`).
6. **Anchors checked against real roots — FAIL (partial).** Exit
   imports anchor to the `BindingRegistry` and, in the scanned form, to
   the live best chain (`verify_scanned_exit`, `exit_l1.rs:1056-1074`).
   But the pool's `state_root()` — the value quorum checkpoints sign —
   does not commit to the lineage map, live/retired link tokens, or
   reservations (`pool_server.rs:609-663`), so a dropped or altered
   lineage registration is invisible to the checkpoint root (#650 D6,
   confirmed).
7. **Network bound and compared — N/A.** None of the slices adds or
   alters any network parameter, message, or chain binding.
8. **Untrusted counts capped before allocating — PASS for the new
   records.** The three new WAL records are fixed-size and
   length-checked exactly before any parse (`pool_server.rs:1324`,
   `:1334`, `:1345`); unknown tags fail closed (`:1354`). No
   count-driven allocation is introduced by the slices.
9. **Crash consistency (reserve before broadcast) — PASS, one narrow
   caveat.** Registration, exit-spent, and rollback all append their
   WAL record before mutating (`pool_server.rs:686-694`, `:730-745`,
   `:789-802`), and every refusal is pre-checked so it mutates neither
   side (`:419-450`, `:490-522`); executed green across WAL replay in
   both directions (§3). Caveat: the `ExitLedger` half of the dual
   write is caller-owned in-memory state with no WAL of its own,
   consistent only because its owner rebuilds it from an L1 rescan
   (#650 D5).
10. **Bounds at 0xffff / i64::MAX / zero — N/A.** No amount, property-id,
    or count arithmetic changes in the slices. Heights travel as
    explicit `u32` big-endian in the WAL/exit records
    (`pool_server.rs:735`, `:1339`).
11. **Exact script push encodings, OP_FALSE empty push, pinned
    preimage sizes — PASS for the touched surface.** The only encoding
    the slices rely on is the exit OP_RETURN, which must equal
    `EXIT_MARKER ‖ nullifier` byte-for-byte (`force_exit.rs:1612-1617`;
    canonical single-push form at `exit_l1.rs:231-241`, strict parse at
    `:243-253`). The exit preimage size stays pinned at
    `EXIT_PREIMAGE_LEN = 32` (`force_exit.rs:141`). No script template
    changed; the OP_FALSE empty-push selector is pre-existing witness
    code (`exit_l1.rs:395-398`), untouched.
12. **Mutation check (deleting a critical increment fails a test) —
    PASS under execution (shimmed tree); untestable on the pristine
    head.** Bypassing `is_key_image_spent_or_reserved` fails Direction
    A and bypassing `check_l1_exit_unspent` fails Direction B (§3,
    exact panic lines quoted there). Both mutations were restored. On
    the pristine head the crate does not compile, so the check cannot
    run there at all.

No audit or red-team language is claimed anywhere in this document:
it reports which tests exist and what was executed, nothing more.

## 6. What was run, and what was not

- **Re-pinned:** PRs #650/#611/#620/#625 (plus #621, #607, `main`) by
  fresh clone + `refs/pull/*` fetch and independently by `gh pr view`;
  ancestry, merge-bases, diff sizes, and test counts re-run (§1).
- **Executed (throwaway worktree at `3cf369706c`, removed):** pristine
  build attempt (fails, E0615 at `pool_server.rs:1682` — NOT BUILT);
  with a one-character throwaway-only shim, `canonical_spent_registry`
  9/9 and `exit_l1` 14/14 pass, including the canonical attack in both
  orders; two registry-bypass mutations each fail their double-spend
  test and were restored; a bound-but-unregistered probe double-spends
  in both orders (probe deleted, worktree verified pristine).
- **Not run:** no full test suite, no other crates, no daemon or L1
  regtest end-to-end (the attack harness is in-process by design,
  `canonical_spent_registry.rs:9-12`). Nothing was built or tested on
  the pristine slice heads beyond the failed compile above.
- **Deliverable:** this document only. No code, test, configuration, or
  activation parameter was changed on this job's branch.
