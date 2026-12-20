# #306 — Canonical spent-registry slices 1–3: integration verification

**Type:** docs-only integration verification pack. No code was changed by
this job, and this pack declares **no QA verdict** (Muse owns verdicts).

**Gate statement (read first).** On the evidence below, the DB-1 wiring
branch (`muse/2129-306-db1-provisional-surfacing`, [PR #621](https://github.com/mastercoin-MSC/mastercoin-core/pull/621))
**may not merge**. Three independent reasons, each sufficient:

1. It does not compose with slices 1–3: it is based on `main`, not on the
   slice stack, `git merge-tree` reports a content conflict in
   `pool_server.rs`, and its epoch-submit code writes
   `st.pending_nullifiers`, a field slice 1 removed (§6, defect D2).
2. Even on the composed slice 1–3 tree, the canonical exclusion only holds
   for notes whose key-image link token was registered, and no production
   code path registers one yet — registration is a manual library call
   that only tests make (§3, defect D1). A transfer made provisionally
   visible by DB-1 would therefore still be double-spendable against an
   L1 exit unless the missing peg-in bind wiring (the plan's Job 6) lands.
3. The canonical attack was **NOT TESTED** in this job: the sandbox has
   no `cargo` (`Get-Command cargo` finds nothing; there is no
   `~/.cargo/bin`), so no test binary ran here (§5). The attack tests
   exist and, by inspection, express both orders correctly, but this pack
   cannot report them passing.

Slices 1–3 themselves compose cleanly — they are a linear stack, so the
composed tree is exactly the slice-3 head (§1). The blockers are at the
*production-wiring* and *DB-1* boundaries, not between the three slices.

---

## 1. Branches, heads, and composition

Sources: `muse-code-jobs/auto-draft-prs.json` cross-checked against local
`origin/*` refs (the sandbox cannot reach github.com). In every row the
`origin/*` ref, the JSON `opened_sha`, and the JSON `last_sha` agree.

| Role | Branch | PR | Head |
|---|---|---|---|
| Design plan (job 2003) | `muse/20261219-2003-306-spent-registry-plan` | [#607](https://github.com/mastercoin-MSC/mastercoin-core/pull/607) | `356b837dc3bd8341b8dd8a26e62b14b6e16cdbd4` |
| Slice 1 (job 2055) | `muse/20261219-2055-306-spent-registry-slice1` | [#611](https://github.com/mastercoin-MSC/mastercoin-core/pull/611) | `d556ab24005fb300b931deb9b9f3f27f777a5ae0` |
| Slice 2 (job 2125) | `muse/2125-306-spent-registry-slice2` | [#620](https://github.com/mastercoin-MSC/mastercoin-core/pull/620) | `2570aec96e2f4ccc30834b353ad406858145dc7a` |
| Slice 3 (job 2155) | `muse/2155-306-spent-registry-slice3` | [#625](https://github.com/mastercoin-MSC/mastercoin-core/pull/625) | `3cf369706cfab700bfa49356dad49ab0e7b26eb0` |
| DB-1 wiring (job 2129) | `muse/2129-306-db1-provisional-surfacing` | [#621](https://github.com/mastercoin-MSC/mastercoin-core/pull/621) | `d373631610f9ca238f065d56512fa0a6631cc62a` |
| Base | `main` | — | `084df34991e1f84fb86fc325f4e3667ef629813e` |

Composition in dependency order, verified with
`git merge-base --is-ancestor` on each adjacent pair:

- slice 1 is one commit on `main` (`merge-base(main, slice1) = 084df34991`);
- slice 2 is one commit on slice 1 (`merge-base(slice1, slice2) = d556ab2400`);
- slice 3 is one commit on slice 2 (`merge-base(slice2, slice3) = 2570aec96e`);
- DB-1 is one commit on `main` and is **neither an ancestor nor a
  descendant** of the slice stack (both `--is-ancestor` checks fail).

So there is no three-way merge to perform between the slices: the
composed tree is slice 3 at `3cf369706c`. All `file:line` evidence below
is from a detached worktree checked out at that head during this job;
paths are relative to the repository root and line numbers are those of
the composed (slice-3) tree unless tagged otherwise. Diff sizes
(main→slice1, slice1→slice2, slice2→slice3): 9 files / +696 −55;
2 files / +285 −20; 5 files / +674 −18. All touches are under
`rust/crates/mastercoin-shielded/` plus a comment-only fence in
`rust/crates/mastercoin-wire/src/shielded_v3.rs:293-299`. None of the
touched shielded files (`pool_server.rs`, `force_exit.rs`, `exit_l1.rs`)
is one of the twelve mirrored `contrib/mastercoin/poc-rs` modules, and
`poc-rs/src/` contains no `pool*`/`force*`/`exit*` file, so no mirror
parity question arises at any slice boundary.

## 2. Question 1 — one canonical registry? one nullifier derivation?

**One canonical spent *decision* registry inside the pool: yes, for the
pool's own spend paths. Exactly one spent registry in the crate: no.
One nullifier derivation: no — by design there are three, bridged by a
fourth value.**

### What slice 1–3 build

`SpentRegistry` is a single struct owned by `ShieldedPoolState`
(`rust/crates/mastercoin-shielded/src/pool_server.rs:269-283` definition,
`:564` field, `:596` construction). It absorbed the pool's former
private sets: `spent_key_images` and the token form of
`pending_nullifiers` (`reserved_link_tokens`, `:276-278`), and every pool
spend entry point now asks it and only it:

- immediate submit — `apply_transfer_m2_inner` checks
  `is_key_image_spent_or_reserved` (`:911-916`) and records with
  `mark_pool_spent` (`:931-933`);
- queued epoch submit — `queue_transfer_m2` checks (`:879-884`) and
  reserves (`:890`), and the HTTP `process_epoch_submit` path does the
  same (`:2161`, `:2188`, `:2197`);
- HTTP immediate transfer — `process_transfer` checks (`:2063`, `:2091`)
  and marks (`:2108`);
- adaptor-swap lock — `apply_swap_lock_inner` checks (`:1069-1077`) and
  marks (`:1101-1103`);
- epoch flush replays queued transfers against a cloned registry with
  reservations cleared (`:979-983`) and swaps the whole registry back in
  atomically (`:1016`).

No pool spend path in the composed tree reads `ExitLedger`'s spent sets
or a leftover private nullifier field; the old field survives only as
the read-only compatibility view `ShieldedPoolState::nullifiers()`
delegating to the registry (`:668-670`).

### The derivations did not collapse into one

Three incompatible nullifier derivations remain, exactly as the
job-2003 plan describes, plus the bridge value the slices add:

| Derivation | Where | Input |
|---|---|---|
| Exit pair-nullifier (public) | `force_exit.rs:557` `derive_nullifier` | note commitment `[u8;33]` \|\| vault outpoint |
| Pool key image (secret) | `triptych.rs:45` `compute_triptych_nullifier` | holder's secret note spend key |
| V3 HMAC nullifier (bystander) | `shielded_v3.rs:293` @main `derive_nullifier_v3` | secret PRF seed \|\| commitment `[u8;32]` \|\| leaf position |
| Link token (new bridge) | `pool_server.rs:205-210` `key_image_link_token` | `H("Mastercoin:306:KeyImageLink:v1" \|\| key_image)` |

This is the intended shape, not an unfinished merge: because the key
image is secret-derived and the pair-nullifier is public, no single
derivation can serve both paths without destroying unlinkability (plan
§1.1 on the PR #607 branch). What the slices unify is the *registry*:
a lineage map keyed by the immutable note commitment
(`lineages: BTreeMap<[u8;33], LineageRecord>`, `pool_server.rs:281`)
with a reverse `token_to_lineage` map (`:282`), so either path's spend
writes spent facts that the other path's checks see
(`mark_pool_spent` `:324-338`; `mark_l1_exit_spent` `:460-477`). The V3
derivation stays fenced off — no pool code calls `derive_nullifier_v3`,
and slice 1 added a comment at its definition stating vault-bound notes
must not spend through it until a future job registers its link token
(`shielded_v3.rs:293-299` in the slice-1 diff). That fence is
documentation only; nothing enforces it in the type system (defect D3).

### But `ExitLedger` was demoted by convention, not removed

`ExitLedger` still owns its own `spent_nullifiers` / `spent_notes` sets
(`force_exit.rs:1518-1528`) and a public, fully functional writer
`ExitLedger::import_confirmed_exit` (`force_exit.rs:1660-1676`), plus a
public ledger-only scanned import `exit_l1::import_scanned_exit`
(`exit_l1.rs:975-984`) whose own comment states an exit imported
through it "does NOT block an in-pool spend of the same note"
(`exit_l1.rs:968-974`). Within the canonical pool entry points the
ledger is written only after the registry pre-check passes
(`pool_server.rs:723-745`), so the two cannot diverge *on those paths*;
but "exactly one registry" is a property of the caller's discipline,
not of the API surface. Two further exit-side consumers still consult
the ledger alone and never the canonical registry: rotation planning
(`plan_note_rotation` takes `ledger: &ExitLedger` at `force_exit.rs:862`
and checks `ledger.is_note_spent` / `is_nullifier_spent` at `:1177-1179`)
and the L1 harness (`force_exit.rs:1818-1834`). A note spent in-pool is
therefore invisible to rotation planning on the composed tree
(defect D3).

## 3. Question 2 — is each path actually called from the other?

**At library level, yes, in both directions. At production-wiring
level, no: the bind-time registration that makes the bridge work has
no production caller.**

Direction A (ledger/exit → pool). The canonical exit entry point is
`ShieldedPoolState::import_confirmed_l1_exit` (`pool_server.rs:710-747`):
it verifies evidence through the demoted ledger
(`verify_confirmed_exit`, `force_exit.rs:1576-1590` — registry-sourced
bound pair, derived pair-nullifier, exact `EXIT_MARKER || nullifier`
OP_RETURN at `:1606-1617`), pre-checks the registry
(`check_l1_exit_unspent`, `:723-726`), WAL-records, then writes both the
ledger audit record and `mark_l1_exit_spent` (`:738-745`). Slice 3 adds
the scanned-L1 wrapper `import_scanned_exit_canonical`
(`exit_l1.rs:1000-1016`), which runs the best-chain verification first
and maps registry refusals to `ExitL1Error::CanonicalRegistry`. After a
successful import, the lineage's live link token is in
`spent_link_tokens` (`pool_server.rs:469-474`), so every pool spend
check listed in §2 refuses the exited note's key image.

Direction B (pool → exit). `mark_pool_spent` marks the owning lineage
`Spent { how: PoolSpend }` and its commitment spent in the same
mutation that records the key image (`pool_server.rs:324-338`).
`check_l1_exit_unspent` then refuses a later exit import for that
commitment, for its pair-nullifier, for a spent live token, or — slice
2's queue-race fix — for a merely *reserved* (queued) live token
(`:424-447`). The pool spend path never writes the `ExitLedger`
directly; the exit path is "called from" the pool registry in the sense
that the registry, not the ledger, carries the pool-spent fact across a
restart (test `pool_spend_survives_wal_replay_then_l1_exit_refused`
deliberately uses a fresh, empty ledger and still gets the refusal,
`canonical_spent_registry.rs:371-410`).

The missing link is registration.
`SpentRegistry::register_lineage` (`pool_server.rs:372-389`) and its
WAL-recording pool wrapper `register_bound_note` (`:679-695`) are the
only way a commitment↔token lineage enters the registry, and in the
composed tree the only callers are the canonical-registry tests and WAL
replay (`:1323-1332`). `peg_in` / `apply_pegin_inner` (`:818-858`) and
the HTTP `process_pegin` (`:1980-2007`) mint pool notes without any
vault or link-token parameter, and `BindingRegistry::bind` (exit side)
and `register_bound_note` (pool side) are two separate manual steps —
the test fixture performs both explicitly, back to back, at
`canonical_spent_registry.rs:184-189`. The registry's own doc comment
states this plainly: "the peg-in-vault wiring that calls this in
production is Job 6" (`pool_server.rs:672-675`), and the outstanding
list at `:262-267` (DB-1 `Reserved`/confirm/abort, rotation token
retirement, bulk reorg unwind, peg-in bind, daemon e2e) confirms slices
1–3 never claimed to include it.

## 4. Question 3 — the canonical attack, both orders

**NOT TESTED in this job.** The composed checkout was feasible and was
created (detached worktree at `3cf369706c`, removed afterwards), but the
sandbox has no Rust toolchain: `cargo` is not on `PATH`, `Get-Command
cargo,rustc` finds neither, and there is no `~/.cargo/bin` directory.
The targeted command therefore never started a compiler:

```text
cargo test --release --manifest-path .composed-306\rust\Cargo.toml -p mastercoin-shielded --test canonical_spent_registry
cargo : The term 'cargo' is not recognized as the name of a cmdlet, function, script file, or operable program.
```

What can be stated from inspection is that the attack is expressed
exactly, in both orders, against the composed APIs, in
`rust/crates/mastercoin-shielded/tests/canonical_spent_registry.rs`
(3 tests at slice 1, 6 at slice 2, 9 at slice 3; `tests/exit_l1.rs`
holds 14 tests at slice 3):

- Direction A, exit first — `l1_exited_note_must_not_spend_in_pool`
  (`:197-246`): the same note's valid M2 spend (asserted at `:166-170`
  to present exactly the registered key image) is refused by both
  `submit_transfer_m2` and `queue_transfer_m2`, and the refusals leave
  notes, queue, and `state_root()` untouched (`:243-245`). A second
  import of the same exit is also refused (`:219-228`).
- Direction B, pool spend first — `pool_spent_note_must_not_exit_on_l1`
  (`:252-279`): the exit import is refused with "already spent", writes
  nothing to the ledger, and records no pair-nullifier.
- Both directions across WAL restart (`:327-365`, `:371-410`), the
  queued-spend race (`:416-455`), registration negatives and the
  unbound-note boundary (`:284-320`), and slice-3 reorg rollback in
  both continuations — spend-after-rollback (`:462-547`),
  re-exit-after-rollback (`:553-594`), rollback across restart
  (`:601-639`) — complete the set. The file header (`:51-62`) names the
  mutations that must each break a test.

Two inspection caveats keep this from being read as a pass:

1. Every attack fixture registers the lineage first (`bind_note0`,
   `:181-191`). There is **no test** for the bound-but-unregistered
   note, and by the code in §3 that attack still succeeds in both
   orders: `mark_l1_exit_spent` inserts a spent link token only when a
   lineage exists (`pool_server.rs:469-475`, with the limitation stated
   at `:452-459`), and `check_l1_exit_unspent`'s token checks are
   skipped when none does (`:431-448`), while `mark_pool_spent`
   inserts `spent_commitments` only on a `token_to_lineage` hit
   (`:329-337`). Registration is thus load-bearing and, per §3,
   currently manual.
2. The tests assert on error *substrings* ("already spent", "already
   queued", "rollback refused"), because the pool flattens
   `ForceExitError` into `String` via `format!("{e:?}")`
   (`pool_server.rs:719`, `:740`, `:777`, `:798`). That is consistent
   within the slices but means a future message rewording, not a
   behaviour change, can red the suite (defect D8).

The command a host with a toolchain should run, and the one the fix job
in §6 must report, is the same one quoted above (without the worktree
prefix, from the slice-3 head), plus the `exit_l1` test target. No
claim about their result is made here.

## 5. Security checklist (rule B), on the composed slice 1–3 tree

Scope note: slices 1–3 touch only the Rust shielded library
(`mastercoin-shielded`, one comment in `mastercoin-wire`). Items about
L1 Omni transaction construction are therefore mostly N/A; where an
item depends on the unmerged production wiring it is marked FAIL with
the reason, not passed on intention.

1. **Omni balances / absolute CLTV — N/A.** No Omni balance, script, or
   timelock code changes in any slice; spent facts are keyed by note
   commitment and key image inside the pool state machine.
2. **P2PKH/P2SH destinations, Exodus/lock/empty rejection — N/A.** No
   L1 destination is constructed or changed; the only L1 object the
   slices consume is exit evidence (a spent vault outpoint plus an
   OP_RETURN payload), verified at `force_exit.rs:1606-1617`.
3. **Reorgs and rollbacks — PASS (per-exit), with a stated gap.**
   Slice 3 rolls back one verified exit on both the ledger and the
   registry in one pool call
   (`rollback_confirmed_l1_exit`, `pool_server.rs:769-804`), refuses to
   resurrect pool-spent notes (`check_l1_exit_rollback`, `:490-522`),
   gates the scanned form on the exiting block actually having left
   the best chain (`exit_l1.rs:1039-1051`), and WAL-records the
   rollback so replay preserves it (`WAL_REC_L1_EXIT_ROLLBACK`,
   `pool_server.rs:58`, replay at `:1344-1353`). Bulk
   `unwind_to_height` does not exist yet (admitted at `:264-266`), so a
   deep reorg needs one scanner-reported rollback per exit.
4. **Replay — PASS for registered lineages; FAIL for
   bound-but-unregistered notes.** Double exit import, double pool
   spend, rollback-replay, and cross-path replay are all refused on
   the registered path (§4). Without registration neither direction
   is refused (defects D1/D10); since no production registration
   exists yet, this item cannot be passed for the wired system.
5. **Nullifiers/seeds bound to the note — PASS.** The pair-nullifier
   is derived from the registry-sourced bound (note, vault) pair, not
   from caller claims (`force_exit.rs:1606-1611`); the link token is a
   domain-separated hash of the note's own key image
   (`pool_server.rs:205-210`); registration refuses spent, reserved,
   duplicate, or cross-lineage tokens (`:347-367`).
6. **Anchors against real roots — FAIL (partial).** Exit imports are
   anchored to the `BindingRegistry` and, in the scanned form, to the
   live best chain (`exit_l1.rs:1056-1074`). But the pool's own
   `state_root()` — the value quorum checkpoints sign — commits only
   to raw spent key images plus, once any exit fact exists, the
   pair/commitment sets (`pool_server.rs:614-632`). It does **not**
   commit to the lineage map, live/retired link tokens, or
   reservations, so a dropped or altered lineage registration is
   invisible to the checkpoint root (defect D6).
7. **Network binding — N/A.** None of the slices adds or alters any
   network parameter, message, or chain binding.
8. **Caps before allocation on untrusted counts — PASS for the new
   records.** The three new WAL records are fixed-size and
   length-checked exactly before any parse (`pool_server.rs:1324`,
   `:1334`, `:1345`); unknown tags fail closed (`:1354`). No
   count-driven allocation is introduced.
9. **Crash consistency — PASS, one narrow caveat.** Registration,
   exit-spent, and rollback all append their WAL record *before*
   mutating (`pool_server.rs:686-694`, `:730-745`, `:789-802`), and
   every refusal is pre-checked so it mutates neither side
   (`:419-450`, `:490-522`). Caveat: the `ExitLedger` half of the dual
   write is caller-owned in-memory state with no WAL of its own; it is
   consistent only because its owner rebuilds it from an L1 rescan
   (defect D5).
10. **Bounds (0xffff, i64::MAX, zero, property 0) — N/A.** No amount,
    property-id, or count arithmetic changes; heights travel as
    explicit `u32` big-endian in the WAL/exit records
    (`pool_server.rs:735`, `:1339`).
11. **Exact script push encodings — PASS for the touched surface.**
    The only encoding the slices rely on is the exit OP_RETURN, which
    must equal `EXIT_MARKER || nullifier` byte-for-byte, nothing more
    appended (`force_exit.rs:1612-1617`). No script template changed.
12. **Mutation check — PASS by construction, NOT RUN here.** The test
    file enumerates the critical increments whose deletion must fail
    a named test (`canonical_spent_registry.rs:51-62`: the two spend
    checks, the import pre-check, the reserved-token check, each WAL
    append and replay arm, the rollback pair-present gate). This job
    could not execute the mutations (no toolchain, §4), so the claim
    rests on the test bodies as read.

No audit or red-team language was found in the slices' code or test
comments beyond naming the original RT-01 finding as design history
(`pool_server.rs:322`, `:454`); this pack adds none (rule C).

## 6. Defect list for the fix job (question 4)

Ordered by severity. D1–D2 block the DB-1 merge; D3–D4 are the precise
sense in which "one canonical registry / one derivation" is not yet
true; D5–D10 are boundary mismatches a fix job can take one by one. No
defect below requires reworking slices 1–3 internally — their types,
WAL keys, and error shapes compose with each other (see the boundary
notes after the list).

- **D1 (blocker) — registration has no production caller and is not
  atomic with binding.** `register_bound_note`
  (`pool_server.rs:679-695`) is called only by tests and WAL replay;
  `peg_in`/`process_pegin` mint notes with no link token; and
  `BindingRegistry::bind` + `register_bound_note` are separate manual
  steps (test fixture `canonical_spent_registry.rs:184-189`). Fix
  shape: one peg-in-vault entry point that binds in the
  `BindingRegistry` and registers the lineage in the `SpentRegistry`
  in a single call (WAL-recorded), refusing if either half refuses —
  the plan's Job 6. Until then the RT-01 double-spend is closed only
  for notes a caller remembered to register.
- **D2 (blocker) — the DB-1 branch does not compose with the slices.**
  `muse/2129-306-db1-provisional-surfacing` (`d373631610`) is based on
  `main`; `git merge-tree` of slice 3 × DB-1 conflicts in
  `pool_server.rs`, and DB-1's epoch-submit tail writes
  `st.pending_nullifiers` — a field slice 1 deleted in favour of
  `SpentRegistry::reserved_link_tokens`. DB-1 also implements only the
  *surfacing* half of the ruling (`TransferState` in `force_exit.rs`,
  provisional JSON fields on the two transfer responses); the registry
  half (lineage `Reserved{epoch}`/confirm/abort, rotation token
  retirement) exists in neither stack — `LineageState` has only
  `Unspent`/`Spent` (`pool_server.rs:223-228`), `generation` is always
  0 (`:382`), and `retired_link_tokens` is never populated (`:237-240`,
  `:385`). Fix shape: rebase DB-1 onto the slice-3 head, re-express
  its queue tail through `spent_registry.reserve_key_image`, and treat
  the registry lifecycle as its own job (plan Jobs 2/4) rather than
  reading the surfacing change as DB-1 enforcement.
- **D3 — a second spent registry remains callable, and rotation reads
  only it.** Public `ExitLedger::import_confirmed_exit`
  (`force_exit.rs:1660`) and `exit_l1::import_scanned_exit`
  (`exit_l1.rs:975`) write spent facts the pool never sees;
  `plan_note_rotation` checks the ledger alone
  (`force_exit.rs:862`, `:1177-1179`), so a pool-spent bound note is
  rotatable as far as that API knows. Fix shape: make the ledger-only
  writers crate-private (or `#[doc(hidden)]` harness-only) behind the
  canonical pool entry points, and thread a `SpentRegistry` (or a
  spent-check closure) into rotation planning.
- **D4 — "one nullifier derivation" is the wrong invariant and should
  not be aimed at.** Three derivations plus the link token remain
  (§2 table). The fix job's wording should track the plan's actual
  invariant — *one registry deciding spendability, every spend path
  registering its nullifier's link token at bind time* — and the V3
  fence (`shielded_v3.rs:293-299`) should become a type/API gate when
  V3 settlement is wired, since today it is a comment.
- **D5 — ledger/registry dual write is ordered but not transactional
  across owners.** `import_confirmed_l1_exit` WAL-appends, writes the
  caller's in-memory `ExitLedger`, then writes the registry
  (`pool_server.rs:730-745`; same shape for rollback `:789-802`). The
  "cannot refuse after the pre-check" argument holds under `&mut`, but
  a panic between the two writes leaves the ledger ahead of the
  registry until an L1 rescan rebuilds it. The registry-first
  direction is the safety-critical one and is WAL-backed, so severity
  is low; a fix job could make the ledger write a pure function of
  replay (drop the dual write for pool owners) rather than adding
  two-phase machinery.
- **D6 — `state_root()` does not commit to the lineage map.**
  Registrations, live tokens, retirements, and reservations are
  absent from the checkpoint root (`pool_server.rs:609-663`), and the
  exit-facts section is conditional (`has_exit_facts`, `:620`), which
  preserves pre-#306 roots but means the first exit also switches the
  root format — checkpoint consumers comparing across that boundary
  must know it. Fix shape: extend the root (versioned domain) to
  cover `(commitment, generation, live token, state)` per lineage.
- **D7 — no bulk reorg unwind.** Slice 3 rolls back one
  scanner-reported exit per call (admitted at `pool_server.rs:264-266`).
  A fix job adding `unwind_to_height` must reuse
  `check_l1_exit_rollback`'s pair-present eligibility so pool spends
  at/unrelated to the height are never resurrected.
- **D8 — error types flatten at the slice boundary.** Registry errors
  are `String` (`pool_server.rs:353-364`, `:427-445`); ledger errors
  cross as `format!("{e:?}")` of `ForceExitError` (`:719`, `:740`,
  `:777`, `:798`) and are re-wrapped as
  `ExitL1Error::CanonicalRegistry(String)`
  (`exit_l1.rs:1015`, `:1050`). Tests match substrings. A typed
  registry error enum would let the production wiring distinguish
  double-spend refusal from evidence failure without string matching.
- **D9 — WAL compatibility across slice boundaries is forward-only.**
  Tags `0x07`/`0x08` (slice 2) and `0x09` (slice 3) have no version
  negotiation (`pool_server.rs:51-58`); a pre-slice binary fails
  closed on them (`:1354`), which is safe, but a slice-1-era WAL
  replayed by slice 3 silently lacks the lineage/exit facts slice 1
  kept only in memory. Harmless if the stack merges and deploys as
  one unit — the fix job should state that constraint explicitly if
  the slices ever merge separately.
- **D10 — the canonical test matrix never attacks an unregistered
  bound note.** All nine tests register first
  (`canonical_spent_registry.rs:181-191`). The fix job for D1 must add
  both-orders attack tests that bind in the `BindingRegistry`
  *without* a separate manual registration call and show the second
  spend refused through the production entry point alone; on today's
  composed tree those tests would fail, which is the point.

Boundary notes (things checked that are *not* mismatches): storage
keys are consistent across slices — link tokens are `[u8;32]`,
commitments `[u8;33]`, key images `[u8;33]` everywhere, and the WAL
record layouts written at `pool_server.rs:687-691` / `:731-736` /
`:790-794` match the replay parses at `:1327-1328` / `:1337-1339` /
`:1348-1349` byte-for-byte, including record lengths 66/70/66. The
`VerifiedExit` triple (`force_exit.rs:1505-1509`) is the single shape
crossing the ledger→registry boundary in both import and rollback.
Types introduced by slice 1 (`SpentRegistry`, `LineageRecord`,
`LineageState`, `SpentHow`) are extended, not reshaped, by slices 2–3 —
`git diff` between adjacent slice heads shows no field rename or width
change, which is why the stack composes with zero conflict.

## 7. What was run, and what was not

- Branch/head archaeology: `auto-draft-prs.json` vs `origin/*` refs,
  `merge-base`/`--is-ancestor` on all adjacent pairs, `merge-tree` for
  slice 3 × DB-1 (conflict, §6 D2). A detached composed worktree at
  `3cf369706c` was created for line-level reading and removed.
- **NOT TESTED / NOT BUILT:** no `cargo` exists in the sandbox (§4),
  so neither the canonical attack tests nor any other Rust test ran.
  All behaviour statements above are from reading the composed tree;
  the two `cargo test` commands (targets `canonical_spent_registry`
  and `exit_l1`, package `mastercoin-shielded`, `--release`) are the
  minimum a host run or the fix job must report before any merge
  decision.
- No code, test, or configuration file was changed by this job; the
  only deliverable is this document. No QA verdict is declared.
