# QA evidence pack — PR #539 (#306 rotation re-binding)

- **Verdict:** **NEEDS-WORK** — the shipped logic is correct under this
  module's documented authority model and no double-spend path was found,
  but two of the PR's own acceptance claims are not yet earned on the
  record: holder "authority" is pubkey-identity presentation, not
  authentication (§2, claim C5), and the claimed reorg fail-closed
  behaviour has neither a test nor a defined rebuild procedure (§4, B3).
  Both fixes are small. Itemised follow-ups are in §6.
- **Reviewer:** Muse lane (`muse-ember-1.1`), independent QA pack; did not
  author PR #539, its branch, or any file it changes. Nothing was posted
  on PR #539; this file is the verdict of record for this job.
- **Job:** `20261219-1605-muse-mastercoin-539-qa-pack`.
- **Branch/workspace:** branch `muse/20261219-1605-539-qa-pack`; this file
  is the only change. Docs only — PR #539 and its branch were not modified.
- **Source of "PR body" claims:** this sandbox has no network/`gh` access
  (job guardrails), so the PR body text itself is not in local refs. The
  claims assessed in §2 are those in the two commit messages at the pinned
  head, which are the only PR-authored claim text available locally. If
  the GitHub PR body differs from them, §2/§6-F3 must be re-read against
  it. All `file:line` citations are at the pinned head unless marked
  "main baseline".

---

## 1. Pinned head and change set

| Item | Value |
|---|---|
| PR | #539, `muse/20261219-1531-306-rotation-rebinding` → `main`, opened by seat job `20261219-1531` |
| Pinned head (exact) | `2ef8289ad011f480972a86b9f4b962e4740f46b5` (`origin/muse/20261219-1531-306-rotation-rebinding`) |
| Head subject | `test(shielded): exact-peg, forged and double-exit rotation cases (#306)` |
| Parent | `48eb0f664d2c4a9bd1952459cad600312e5cf8fc` (`feat(shielded): rotation binding — re-bind a note to its rotated vault (#306)`) |
| PR base (merge-base) | `53b113058359c8475429d6c1fd13649643166210` (merge of PR #460) |
| Commits in PR | 2 (both carry DCO `Signed-off-by`; see note below) |
| Diff (base → head) | 3 files, **+893 / −1** |
| State on fetched `main` | Head is **not** an ancestor of `origin/main` (`39a1c6d154`, merge of PR #541): PR unmerged on fetched refs. `git diff 53b1130583 origin/main -- rust/crates/mastercoin-shielded/` is empty — main has not touched the shielded crate since the PR base, so no same-crate semantic conflict is pending |

Files by area:

- **Rust shielded library (1 file, modified):**
  `rust/crates/mastercoin-shielded/src/force_exit.rs` (+273/−1 net in the
  full diff stat; 1673 → 1942 lines). Adds `BindingRegistry::rotate`,
  `BindingRegistry::superseded_bindings` / `is_superseded_vault`,
  `plan_note_rotation` / `NoteRotation`, superseded checks in `bind` and
  `audit`, and module documentation. `plan_rotation` and
  `verify_rotation_outputs` bodies are unchanged (no diff hunk covers
  them; reused as-is).
- **Rust integration tests (1 file, new):**
  `rust/crates/mastercoin-shielded/tests/rotation_binding.rs` (608 lines,
  9 tests; §3).
- **Design doc (1 file, modified):** `doc/mastercoin/design/FORCE-EXIT.md`
  (+13): one paragraph under §9.5's pair-rule discussion (at head
  `FORCE-EXIT.md:258`) describing the in-place move.

Nothing else is touched: no `src/` (L1 consensus untouched, so
`AGENTS.md` rule 1 is satisfied trivially and this is a `rust/`-class
change), no `Cargo.toml`/`Cargo.lock` (std-only preserved, zero new
dependencies), no CI/workflow files. `force_exit.rs` is not one of the
twelve mirrored shielded modules and has no `poc-rs` counterpart at head
(`git ls-tree` of `contrib/mastercoin/poc-rs/src/` shows no
`force_exit.rs`), so mirror parity is not engaged by this change.

DCO note (non-blocking): both commits are signed, but the first commit's
sign-off identity is a `.local` host address
(`Antony Vo <antonyvo@Antonys-MacBook-Pro.local>`) while the second uses
the GitHub noreply address. Sign-off is present as required; provenance
of the first identity is weak. No action required beyond maintainer
preference.

## 2. Claim-by-claim verification

Verdicts: **SUPPORTED** (code at head does what the claim says),
**QUALIFIED** (true only under a stated narrowing the claim omits),
**CONTRADICTED** (code does the opposite).

### C1. Baseline defect: append-only registry made §9.4 circulation unimplementable

Commit `48eb0f664d` states the shipped registry refused re-binding with
`DoubleClaim` and `plan_rotation` returned only the L1 rotation "with no
note, no registry call and no exit package". **SUPPORTED.** At main
baseline `git grep` finds no `rotate`, `plan_note_rotation`, or
`superseded` in `force_exit.rs`; `bind` still refuses a second live
vault/note with `DoubleClaim` (two `DoubleClaim` returns in baseline
`bind`, retained at head `force_exit.rs:1105`); baseline `plan_rotation`
takes only `(old, new_outpoint, new_holder, new_preimage_hash)` and
returns `Rotation` — unchanged at head `force_exit.rs:802-810`. The
§9.4 requirement it blocked is at `FORCE-EXIT.md:573` (rotation by
spending into a fresh same-denomination vault naming the recipient).

### C2. `rotate` replaces the leaf in place: one note, one live binding, atomically

**SUPPORTED.** `BindingRegistry::rotate` (`force_exit.rs:1172`) runs all
checks before any mutation — spent set (`:1187-1189`), live-pair match
against `bound_note/bound_vault/bound_denom`, holder identity,
`verify_rotation_outputs`, denomination-vs-bound check, fresh-destination
check — then mutates in one infallible block: `leaves[idx] = new_leaf`
(`:1249`), live-index remove/insert, `bindings[idx] = ...` (`:1253`),
`superseded.push(...)` (`:1254`). Leaf index and `by_note` never change;
`binding_leaf` (`:963`) recomputes the leaf over the new outpoint with
the registry's `network_tag`. Because `rotate` takes `&mut self` and the
mutation block contains no `?`/fallible call, no observable state binds
the note twice or zero times. Test evidence: `rotation_binding.rs:63`
asserts stable index/count and that an old-pair proof no longer verifies
under the new root (`wallet_verify_binding` → `BindingMismatch`).

### C3. Superseded pair is audit-only history; superseded vault never live/importable/re-bindable

**SUPPORTED.** Superseded pairs live only in the `superseded` Vec
(accessor `:1024`, `is_superseded_vault` `:1028`), never in `by_vault`/
`by_note`; `bound_note_for_vault` (`:1042`) resolves live index only, and
confirmed-exit import sources its note exclusively from it (`:1595`), so
old-vault evidence fails with `BindingMismatch` and spends nothing
(test `:152`). Re-binding a superseded vault via `bind` is refused
(`:1121`), via `rotate` destination is refused (`:1235`), and `audit`
(`:1066`) now rejects any superseded vault present in the live index.
This matches spec `FORCE-EXIT.md:663` ("a spent vault backs nothing ever
again"). Minor scalability note (non-blocking): `is_superseded_vault` is
a linear scan called from `bind`/`rotate`/`audit`; acceptable at this
layer, worth an index if rotation counts grow large.

### C4. Spent set consulted: spent-before cannot rotate; old-vault exit refused after; new pair works exactly once

**SUPPORTED.** `rotate` refuses first under either spent key —
per-note set `is_note_spent` (`:1626`) or either pair nullifier
(`:1187-1189`) — before any other check. After rotation, import against
the old vault has no live pair (C3), L1 mining of the stale package
fails `BackingSpent` (old UTXO consumed by the rotation spend), and the
new package mines/imports once (`rotation_binding.rs:152`; second import
→ `DoubleClaim`). The mining path's per-note refusal is at
`force_exit.rs:1715-1716` (pre-existing, reused). One untested
defence-in-depth disjunct: no test pre-spends the *new* pair nullifier
then attempts rotation; the per-note check makes it redundant in every
reachable state found. Non-blocking.

### C5. "Rotation requires the old vault holder's authority (no operator-only re-binding)"

**QUALIFIED — the most important finding in this pack.** What the code
actually checks is byte equality between a caller-supplied
`authorizing_holder_pubkey` and `old_vault.holder_pubkey`
(`force_exit.rs:1213`; `MissingHolderSig` on mismatch), after
`old_vault.validate()?`. That refuses presentations of an operator key,
the recipient's key, or a stranger's key (test `:259` covers all three)
— **but the holder pubkey is public** (it sits in the vault descriptor
anyone can read), so any caller who copies it satisfies the check.
Nothing in `rotate`/`plan_note_rotation` proves possession of the
holder key or knowledge of the old holder's secret: `plan_note_rotation`
takes a *new* preimage chosen by the caller, never the old holder's
preimage or signature. By construction, an attacker who can invoke
`rotate` with request-supplied values — echoed victim holder pubkey,
attacker-chosen `expected_new_holder` = attacker, attacker-known new
preimage — moves the victim note's live binding onto an attacker vault
whose exit the attacker fully controls. That is position theft at API
level.

Why this is QUALIFIED rather than CONTRADICTED: the module documents
this modelling openly — "authority is modelled as pubkey-identity
possession, as in `SpendAttempt`/`QuorumCheckpoint`"
(`force_exit.rs:105-106`, repeated at `:509` and `:1151`), and
`SpendAttempt` likewise models holder signing as a boolean (`:512-545`).
The PR follows the established module convention and does not weaken any
existing check (`bind` on main has no authority check at all). And at the
pinned head `rotate`/`plan_note_rotation` have **no production caller**:
repository-wide grep finds them only in `force_exit.rs` itself and the
new tests; `BindingRegistry` is used by `exit_l1.rs` and tests, not yet
wired to a rotation call site in any binary. So today the echo attack is
latent, not live. It becomes live the moment a pool/wallet caller
forwards unauthenticated rotation requests into `rotate`.

The claim as worded ("requires the old vault holder's authority") still
overstates what is enforced, and `FORCE-EXIT.md:258`'s "authorized only
by the old vault's holder key (the same authority as the exit)" inherits
the same overstatement. Spec §9.4 (`FORCE-EXIT.md:594-599`) requires the
sender to verify rotation outputs in full before co-signing path 1 —
real co-signature over the exact transaction. Follow-up F1 (§6) records
the wiring gate this PR must state plainly.

### C6. New vault must name the stated holder and be exactly one verified step from the old

**SUPPORTED**, with one vacuous parameter. `rotate` calls the
pre-existing `verify_rotation_outputs` (`force_exit.rs:920-957`), which
validates both vaults, requires equal denominations (`:933`,
`InvalidDenomination`), exact holder + preimage-hash match
(`ScriptMismatch`), unchanged operators/funding, `rebind_count + 1`
(`:944`), and exactly one CLTV ladder step via i64 arithmetic (`:948`,
no u32 underflow wraps). `rotate` adds a second denomination equality
against the bound peg. Caveat: `rotate` passes
`&new_vault.exit_preimage_hash` as the expected hash, making that one
equality self-referential via the `rotate` entry point; it is
non-vacuous via `plan_note_rotation`, which constructs the vault from
`sha256(new_preimage)` and then `ExitPackage::new` re-verifies
`sha256(preimage) == vault.exit_preimage_hash` plus the pair nullifier
(`force_exit.rs:577-593`). Holder naming — the load-bearing check — is
enforced on both paths (test `:298`).

### C7. `plan_note_rotation` mints the fresh exit before touching the registry; failure moves nothing

**SUPPORTED.** Ordering at `force_exit.rs:870-910`: pure
`plan_rotation` → `ExitPackage::new` against the new vault → only then
`registry.rotate` (`:893`). Construction has no registry side effects,
and `rotate` checks before mutating (C2), so every failure path leaves
the old binding, root, and superseded history untouched. Tests assert
exactly this (root unchanged, `superseded_bindings()` empty,
`bound_vault_for_note` unchanged) after spent-note (`:222`),
unauthorised (`:259`), wrong-holder (`:298`), phantom-note and inflated
(`:493`) refusals through the planner entry point. `plan_rotation`
remains the pure L1 half (C1). Note the corollary limit: "before
touching the registry" does not cover the L1 side — the caller must not
broadcast the rotation spend until this function succeeds and the spend
is final (C9).

### C8. Second-commit acceptance cases (a), (c), (d)

**(a) Exact pegged payout after re-binding — SUPPORTED.**
`rebound_exit_pays_exactly_the_pegged_amount` (`rotation_binding.rs:448`)
rotates a pre-rotation 100_000-sat position and asserts the mined exit
payout is exactly `100_000 − 360 − CPFP_ANCHOR_SATS` with
fee+anchor+payout summing to the denomination (`:481-486`). Fee 360 is a
literal (180 vB × 2 sat/vB), not derived from the constant under test.

**(c) Forged re-bindings refused, move nothing — SUPPORTED.**
`forged_rebinding_never_deposited_or_inflated_is_refused` (`:493`):
a never-deposited phantom note gets `BindingMismatch` (no live pair to
move, C2's pair match); a 1_000_000-sat vault dressed as the rotation of
the bound 100_000-sat peg gets `InvalidDenomination` from
`verify_rotation_outputs` (`force_exit.rs:933`). Root/binding/history
asserted unchanged. This is a genuine value-inflation attack test, not
invalid-input filler: the inflated vault is well-formed and one valid
ladder step from its own (inflated) base.

**(d) Second-order double exit across the boundary — SUPPORTED.**
`double_exit_across_rotation_boundary_second_order_is_refused` (`:560`)
exits the old vault, then hand-crafts a *valid* package (correct
preimage hash, correct fresh pair nullifier) against a would-be rotated
vault. Only the per-note spent set can refuse it — and does
(`DoubleClaim`, `force_exit.rs:1715-1716`) — with the crafted backing
asserted untouched (`is_unspent`). The registry half (rotation under the
harness ledger) is likewise refused. This is the strongest test in the
file.

Label note: the second commit enumerates "(a) … (c) … (d)" with no (b).
The (a)–(d) list definition is not in local refs beyond the commit text;
nearest equivalents for a missing (b) are the first commit's old-vault
refusal (`:152`) and double-rotation (`:371`) tests. Flagged in F3
rather than guessed here.

### C9. Caller finality duty documented; reorg fails closed until rebuild

**QUALIFIED.** The documentation exists as claimed:
`plan_note_rotation`'s docstring (`force_exit.rs:859-868`) requires
waiting for finality (`rotation_is_final`, `ROTATION_CONFIRMATIONS = 6`
at `:139`, `:783-784` — both pre-existing) and states a reorg leaves the
binding pointing at a non-existent vault, exits failing closed, state to
be "rebuilt from the surviving tip". The fail-closed half is true *by
construction*: import needs a live binding whose vault exists; a phantom
vault has no UTXO to mine and its pair evidence resolves no live note;
the superseded vault stays non-importable (C3), so no exit can be
resurrected either way. What does **not** exist: any rollback/rebuild
mechanism or procedure in code (the registry is in-memory `Vec`/
`BTreeMap` state with no journal and no rebuild API), and no test
exercises a reorg. The holder is safe but stranded until an operator
manually rebuilds — liveness loss, not theft. The commit message's
plainer phrasing ("fails closed until binding state is rebuilt")
undersells that "rebuilt" is currently an undocumented manual procedure.
See checklist B3 (§4) and follow-up F2 (§6).

### C10. Test-count and suite-green claims

**CONTRADICTED on count; UNVERIFIED on green.** First commit claims
"Six tests in rotation_binding.rs"; the pinned head contains **nine**
`#[test]` functions (`:63, :152, :222, :259, :298, :371, :448, :493,
:560`) — six from the first commit plus (a)/(c)/(d) from the second. If
the GitHub PR body repeats "six", it is stale by three (F3). The claim
"Full mastercoin-shielded suite green outside the seat sandbox (two
pre-existing wallet_daemon socket-bind failures inside it, unrelated)"
**could not be verified here**: this sandbox has no `cargo`/`rustc`
(PATH lookup fails; `~/.cargo/bin/cargo.exe` absent), so no test was run
in this job. The claim is attributed, plausible, and exactly what the
host runner's targeted build/test must confirm (§5).

## 3. Test-by-test attack mapping

Per `SECURITY-CHECKLIST.md` §A, a test counts as an attack test only if
it attempts a concrete attack and the code refuses it. Feeding invalid
inputs that merely error does not count. Classification of the nine
tests in `rotation_binding.rs` at the pinned head:

1. **`rotation_moves_the_one_live_binding_and_mints_a_fresh_exit` (`:63`)
   — HAPPY PATH (mixed).** Primary purpose is the atomic move itself:
   stable index/count, history-only retirement, fresh pair nullifier,
   old proof dead under new root. Secondary assertions do refuse
   attacks — `bind` second-live, re-bind retired vault, bind live vault
   all `DoubleClaim` — but no attack is the test's subject. Does not
   count toward §A on its own; pins the C2/C3 invariants everything
   else relies on.
2. **`exit_against_old_vault_refused_after_rotation_new_vault_works` (`:152`)
   — ATTACK: superseded-exit replay.** Canonical attack: after rotation,
   present the stale pre-rotation exit (import evidence + L1 package)
   to extract the denomination a second time / from void backing.
   Refused at import (`BindingMismatch`, spends nothing), at mining
   (`BackingSpent`), and the genuine new exit double-mines/imports as
   `DoubleClaim`. Genuine attack test.
3. **`rotate_a_spent_note_is_refused_and_moves_nothing` (`:222`)
   — ATTACK: spent-note resurrection.** Canonical attack: exit a note,
   then rotate it to mint a second live exit for the same peg. Refused
   `DoubleClaim`; root, binding, history unchanged. Genuine attack test.
4. **`rotate_without_the_old_holders_authority_is_refused` (`:259`)
   — ATTACK (partial): unauthorised re-binding.** Operator key,
   recipient-alone key, and stranger key each refused
   `MissingHolderSig`, nothing moves. Genuine as far as it goes — but
   the canonical bypass under the identity model, *echoing the victim
   holder's public key*, is not attempted (it would succeed; C5). Count
   it as an attack test with a named coverage hole (F1).
5. **`rotate_to_a_vault_the_holder_does_not_control_is_refused` (`:298`)
   — ATTACK: recipient substitution.** Vault naming the attacker while
   the caller states holder-B refused `ScriptMismatch`; operator as
   stated recipient refused; unknown note / wrong old vault / same
   outpoint refused `BindingMismatch`. Genuine attack test. Smell: the
   same-outpoint assertion appears twice verbatim, and the doc comment
   promises a "back onto a live vault" case this test does not contain
   (covered instead at `:371`). Cleanup in F3.
6. **`rotate_twice_in_sequence_only_the_latest_binding_is_live` (`:371`)
   — ATTACK: history resurrection.** A→B→C chain; rotating back onto
   either retired vault (or the live one) refused; imports against A/B
   refused; only C exits on L1. Canonical attack: revive a retired
   backing after the chain has moved on. Genuine attack test.
7. **`rebound_exit_pays_exactly_the_pegged_amount` (`:448`)
   — VALUE-CONSERVATION (not an attack test).** Exact-payout assertion
   (C8a). Guards skim/inflation across re-binding numerically, but no
   adversary acts. Valuable; does not count toward §A.
8. **`forged_rebinding_never_deposited_or_inflated_is_refused` (`:493`)
   — ATTACK: forged binding / value inflation.** Phantom note and
   10×-inflated rotated vault both refused, nothing moves (C8c).
   Genuine attack test — both forgeries are well-formed objects, not
   malformed bytes.
9. **`double_exit_across_rotation_boundary_second_order_is_refused` (`:560`)
   — ATTACK: second-order double exit.** Hand-crafted *valid* package
   against a would-be rotated vault after the old vault already exited;
   refused by the per-note set alone, backing untouched (C8d). Genuine
   attack test; the strongest in the file.

**§A assessment: PASS.** Six of nine tests attempt concrete attacks
against a funded/bound position and show refusal with non-consumption
assertions (root unchanged, backing unspent, spent sets unchanged).
Named holes: the holder-key-echo presentation (C5/F1) and any reorg
recovery attempt (C9/F2) are unattempted — both are gaps in *coverage of
claims*, recorded as follow-ups, not silent passes.

## 4. SECURITY-CHECKLIST run

Checklist: `SECURITY-CHECKLIST.md` (approved 16 Dec 2026). §A assessed in
§3. §B items 1–12 below; §C last.

| Item | Verdict | Reason |
|---|---|---|
| A. Attack tests | **PASS** | 6 genuine attack tests with refusal + non-consumption assertions (§3); echo/reorg holes named, not hidden |
| B1. Address balances, not coins (absolute deadlines) | **N/A** | No refund/timelock logic added; vault CLTV ladder is pre-existing L1 script-level machinery, stepped only via reused `verify_rotation_outputs` (`force_exit.rs:948`) |
| B2. Destination address types | **N/A** | Concerns Omni mainnet token destinations in `src/`; this change touches no address handling — vault form is preserved by pre-existing `rebind`/`validate`/`ensure_usable` paths, unchanged |
| B3. Reorgs and rollbacks | **FAIL** | Fail-closed half holds by construction (C9), but nothing rolls back: registry is journal-less in-memory state, no rebuild API/procedure exists, and no reorg test exists. Inconsistent state does not self-heal; holder stranded until manual rebuild (safety kept, liveness lost). Follow-up F2 |
| B4. Replay and single use | **PASS** | Per-note spent set + pair nullifiers refuse replays across the boundary (tests `:152`, `:560`); superseded vaults never re-bindable (`:1121`, `:1235`); new pair imports/mines exactly once |
| B5. Nullifiers bound to the note | **PASS** | `derive_nullifier(note, vault)` binds both (`:557`); `ExitPackage::new`/`build_unilateral_exit` re-verify the pair (`:577-593`); fresh vault ⇒ fresh nullifier, per-note set still blocks the second spend |
| B6. Anchors vs real tree/accepted roots | **PASS** | Binding proofs verify against quorum-checkpoint root (`wallet_verify_binding`, test `:63`); old-pair proof fails under post-rotation root; import never trusts caller-supplied note (`:1595`) |
| B7. Network binding | **PASS** | `binding_leaf` commits to `network_tag` (`:963`); `rotate` recomputes with the registry's own tag (`:1245-1248` region → `:1249`). Coverage note: tests exercise tag 0 only |
| B8. Untrusted counts capped before allocating | **PASS** | No untrusted-length-driven allocation added; denominations come from validated registry state / `VaultDescriptor::validate`; `superseded.push` is one bounded record per successful rotation |
| B9. Crash consistency | **PASS** | Exit package minted before binding moves; all checks precede all mutation (C2/C7); a crash after L1 finality but before `rotate` is recoverable by re-running `plan_note_rotation` (old binding still live, checks still pass). Atomicity of any persistent registry store remains the future caller's duty — none exists at this layer yet |
| B10. Bounds (no overflow/wrap; literal boundary tests) | **PASS** | Denomination equality enforced twice (verify `:933` + bound-peg check); CLTV step in i64 (`:948`); fee uses checked mul (pre-existing, `:639`); tests use literals 100_000 / 1_000_000 / 360 (`rotation_binding.rs:481-486`) |
| B11. Exact script encodings | **N/A** | No script construction/encoding touched; `rebind` and exit-package construction are pre-existing paths reused unchanged |
| B12. Mutation check | **PASS** | Each new check has a refusing test that would fail if it were deleted: spent check → `:222`/`:560`; identity check → `:259`; holder-name/step check → `:298`; denomination check → `:493`; superseded-bind check → `:63`; fresh-destination check → `:371`. (New-pair-nullifier disjunct in `rotate` is the one untested defence-in-depth branch; C4) |
| C. No audit claims | **PASS** | Commit texts claim only that tests exist and what they check, plus suite-green (a test-run claim, allowed by §C). No "audited / red-team / Low findings" language. "Verdict follow-on N1" cites the prior #416 verdict; it does not claim results for this change |

## 5. CI state for the pinned head

**Not verified locally — stated plainly.** This sandbox cannot reach
github.com and `gh` was not used (job guardrails); git refs carry no
check-run records, so no conclusion (green/red/missing) for head
`2ef8289ad0` can be confirmed or denied from local evidence. No test was
executed in this job either (no `cargo`/`rustc` in the sandbox; §2-C10).
Anyone with GitHub access must read the checks on the PR record itself.

What local evidence **does** establish — which checks *should* exist,
from workflow definitions at the pinned head:

- **Rust Crates CI** (`.github/workflows/rust-crates.yml`): triggers on
  `pull_request` for `rust/**` paths — this PR touches `rust/**`, so it
  fires. Job runs `cargo test --manifest-path rust/Cargo.toml` (debug
  profile; `AGENTS.md` notes release is the fast profile for this
  workspace) across ubuntu/windows/macos, plus release binary builds.
  This is the workflow that exercises `rotation_binding.rs`. Expected;
  conclusion unknown locally.
- **Shielded Layer CI** (`.github/workflows/shielded-ci.yml`): triggers
  on all `pull_request`s but tests only `contrib/mastercoin/poc-rs` and
  Python suites. It does **not** exercise the new tests (poc-rs has no
  `force_exit.rs`; §1). Expected to run; irrelevant to the new code
  except as regression cover for mirrored modules (untouched here).
- **Linux CI / GUI CI:** path-gated (`test/**`-style triggers per the
  PR #516 pack's reading of `linux-ci.yml`); this PR touches neither
  `test/` nor `src/`, so neither is expected. Absence there is correct,
  not missing coverage.

**Missing evidence that must be attached before merge (F4):** the Rust
Crates CI conclusions for `2ef8289ad0` on all three OSes (or the host
runner's targeted `mastercoin-shielded` test output for the same SHA,
including the 9 `rotation_binding` tests and the disposition of the two
claimed pre-existing `wallet_daemon` socket-bind failures).

## 6. Recommended verdict

**NEEDS-WORK.** No defect was found in the shipped logic under the
module's own trust model: the atomic in-place move, spent-set exclusion,
superseded-vault retirement, exact-peg preservation, and second-order
double-exit refusal all check out in code and are pinned by genuine
attack tests (§2–§3). What blocks a clean PASS is that two of the PR's
acceptance claims outrun what is implemented or tested — holder
*authority* (identity presentation only) and reorg *recovery*
(documented duty, no mechanism, no test) — plus record hygiene (stale
test count) and missing CI evidence. Each follow-up below is a
self-contained job-sized item; F1 and F3 are wording-only, F2 is one
harness test plus a short procedure, F4 is evidence attachment.

- **F1 — Authority wording + wiring gate (docs; blocks any production
  caller, wording blocks merge).** Correct the overstatement in the PR
  body, `FORCE-EXIT.md:258`, and the `force_exit.rs` module/`rotate`
  docs: `rotate` verifies *presentation* of the old holder's pubkey
  (public, echoable — §2-C5), not holder authentication. State the gate
  explicitly: no production code may call `rotate`/`plan_note_rotation`
  on unauthenticated input; the wiring caller must first verify the old
  holder's path-1 co-signature over the exact rotation transaction with
  full output verification (§9.4, `FORCE-EXIT.md:594-599`), and must
  never forward a request-supplied pubkey as authority. Acceptance:
  grep finds no unqualified "holder's authority" claim for `rotate`;
  the gate sentence appears in `FORCE-EXIT.md` §9.4/9.5 area and in
  `rotate`'s docstring.
- **F2 — Reorg recovery test + rebuild procedure (one test + doc
  paragraph).** Add a harness test to `rotation_binding.rs`: rotate,
  simulate the L1 reorg unwinding the rotation (new vault UTXO gone,
  old vault restored), then assert (i) new-vault exit/import fail
  closed, (ii) old-vault exit/import *still* refused (superseded), and
  (iii) the documented rebuild step — fresh registry bound to the
  surviving vault, or re-run of `plan_note_rotation` from surviving
  state, whichever the procedure defines — restores exactly one working
  exit. Write that procedure into `FORCE-EXIT.md` and replace
  `plan_note_rotation`'s "must be rebuilt" with the concrete steps.
  Acceptance: test present and green in CI; procedure named in both
  places. Closes checklist B3's FAIL.
- **F3 — Record hygiene (PR body + one test file).** Fix the stale
  "Six tests" claim (nine at head; §2-C10) and resolve the missing (b)
  label (§2-C8) in the PR body. In
  `rotate_to_a_vault_the_holder_does_not_control_is_refused`
  (`rotation_binding.rs:298`), remove the duplicated same-outpoint
  assertion and either add the doc-comment-promised live-vault
  destination case or correct the comment. Acceptance: PR body counts
  and labels match the head; no duplicated assertion remains.
- **F4 — Evidence attachment (process).** Attach to the PR record: Rust
  Crates CI conclusions for pinned head `2ef8289ad0` (or host-runner
  targeted test output for the same SHA, §5), including disposition of
  the two claimed pre-existing `wallet_daemon` socket failures; and
  obtain the second independent QA verdict from a different lineage
  required for cryptographic changes (`CONTRIBUTING.md:298`) — this
  pack is one verdict and does not satisfy the two-verdict rule alone.
  Acceptance: conclusions/counts visible on the PR; second verdict
  posted.

With F1–F4 landed, this pack supports **PASS** on the pinned head (as
amended by F2/F3 commits, if any): the mechanism is sound, the attack
tests are genuine, and the two QUALIFIED claims become accurate,
tested statements. Nothing found here warrants FAIL, and no change to
`rotate`'s logic, `plan_rotation`, or `verify_rotation_outputs` is
indicated by this review.


