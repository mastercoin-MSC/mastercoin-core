# Verify pack — PR #633 (second-lineage re-review of packs #629 / #630 / #624)

- **Job:** `20261219-2260-mcb-verify-632-633` (Muse seat, Mac). Docs only;
  this file changes no code.
- **Purpose:** verdict-ready evidence for Muse's QA decision on PR #633.
  This pack states which checks were run and what was observed. It makes
  no audit or red-team claim and declares no QA verdict — Muse owns
  verdicts.
- **Date:** 19 Dec 2026. **Build status: NOT BUILT. Test status: NOT
  TESTED** (no build or test suite was run for this verify job; all
  checks below are static reads against `origin/*` refs plus the spot
  probes recorded verbatim).
- **Subject under review:** PR #633, branch
  `muse/2228-rereview-629-630-624`, head
  `eef0ad1600680d0c6498cb2c9d6898af785aefd6`, one docs-only commit adding
  `doc/mastercoin/rereview/REREVIEW-629-630-624.md` (130 insertions per
  `git diff --stat`; 129 newline-terminated lines, no trailing newline).
  It re-reviews verify packs PR #629 (for #623 + #618), PR #630 (for
  #620), and PR #624 (for #619 over #566).

## 1. Pins — REPRODUCE

Re-resolved live in this run (`git rev-parse origin/<ref>`):

| Item | PR #633 pin | This run | Result |
|---|---|---|---|
| `origin/main` | `084df34991e1f84fb86fc325f4e3667ef629813e` | same | REPRODUCES |
| #629 pack `muse/20261219-2161-verify-623-618` | `2449cf9af86f394f7724e772d67057d3d26919bf` | same | REPRODUCES |
| #630 pack `muse/20261219-2159-verify-620` | `bd239253dc3b9b60786c74ce521c35c7ce7a0bbb` | same | REPRODUCES |
| #624 pack `muse/20261219-2162-verify-619` | `b3b69d89dcedb90600782f8e52bace74d60d303c` | same | REPRODUCES |
| #620 head `muse/2125-306-spent-registry-slice2` | `2570aec96e2f4ccc30834b353ad406858145dc7a` | same | REPRODUCES |
| #623 head `muse/2130-271-wots-leaf-reuse-remaining` | `79f3be82ccf37a074807e01ccda1e84907dbdc52` | same | REPRODUCES |
| #618 head `muse/2128-1340-sendtomany-equivalence` | `8246b247857d8147ca0971d7533800143e8d33c6` | same | REPRODUCES |
| #619 head `muse/2126-566-verify-pack` | `2234267616373a1afb870373fd756df5bfb97f14` | same | REPRODUCES |
| #566 head `deepseek/20261219-1724-gap-code-3` | `743b14d57866ffe9ae6b386c3f233102b6dd17f1` | same | REPRODUCES |
| Upstream #1340 `upstream/fix-sendtomany-validation` | `0095e656fa6ec030fd08757c2e6452f7de5ecaa5` | same | REPRODUCES |

Pack shape also reproduces: #629 is one commit adding `618-VERIFY.md`
+ `623-VERIFY.md` (134 lines each, 268 insertions), #630 adds
`620-VERIFY.md` (183 lines), #624 adds `619-VERIFY.md` (199 lines);
no pack changes production code — REPRODUCES. `gh pr view` confirms
#633 head `eef0ad16…` (draft, base `main`), matching the commit above.

## 2. Blocking finding — the committed re-review file is truncated

**DOES NOT REPRODUCE (completeness).** The file as committed on
`eef0ad160` ends mid-word. Its final bytes are:

```text
- “No `src/` (C++) or consensus change; FORCE_EXIT activation untouched” —
  **CONFI
...[truncated 10961 chars]
```

The literal text `...[truncated 10961 chars]` is part of the committed
blob (7,026 bytes total), not a viewer artefact: `git show … | wc -c`
returns 7026 and the byte dump ends with that marker. Headings present
are only `## Pins`, `## 1. PR #630 …`, `### 1.1`, `### 1.2`, `### 1.3`.
There is **no §2 (PR #629 / #623 / #618) and no §3 (PR #624 / #619 /
#566) body** in the committed file.

Consequences:

- Every conclusion the PR #633 commit message attributes to those
  sections — “#629 WOTS+ `reserve_leaf` refusal CONFIRMED in
  `pq_hash.rs`”, “#618 SendToMany byte-equivalence independently
  re-derived (52/95 lines, identical)”, “#624 claim table and low
  GUI-only severity for #1332 CONFIRMED” — has **no supporting text in
  the PR as filed** and therefore cannot be verified from the PR. This
  verify job did not re-derive those three conclusions itself; they
  are recorded here as **UNVERIFIED — no evidence in the pack**, not as
  confirmed or refuted findings about #623/#618/#619.
- The truncation also cuts §1.3 mid-claim, so even the #630 section is
  incomplete as filed (see §3.3).
- A maintainer must not cite PR #633 as a second-lineage check of
  #629 or #624 until a successor commit restores the missing sections.
  The §1 (#630) material that *is* present does reproduce (§3).

For context only (not a substitute check): the packs PR #633 set out
to cover do exist at the pins above — #629's `623-VERIFY.md` describes
the `reserve_leaf` guard in `rust/crates/mastercoin-wire/src/pq_hash.rs`
and `618-VERIFY.md` tabulates the 52-line `interpret_SendToMany`
equivalence against upstream `0095e656…`; #624's `619-VERIFY.md` opens
“The #619 pack is accurate on every load-bearing claim.” Those are the
*packs'* statements; PR #633's independent re-derivation of them is
absent from its committed file.

## 3. Section 1 (#630 over #620) — spot-checks

File under review: `rust/crates/mastercoin-shielded/src/pool_server.rs`
at `2570aec9…`. Note PR #633 cites the path as
`crates/mastercoin-shielded/src/pool_server.rs` (missing the `rust/`
prefix) throughout; line numbers are otherwise exact.

### 3.1 D1 build-break (`pool_server.rs:1535`) — REPRODUCES

- `pool_server.rs:588` reads `pub fn nullifiers(&self) ->
  &BTreeSet<[u8; 33]>` — REPRODUCES.
- `pool_server.rs:1534-1538` still uses field syntax
  (`let nfs … = st.nullifiers.iter()…`) — REPRODUCES. With
  `nullifiers` now a method this is the `E0615` shape the #630 pack
  quotes; the #630 pack itself (`620-VERIFY.md:35,41`) cites the same
  lines and the same “breaks the whole crate, not a spend bug”
  framing.
- Compile failure end-to-end (full `E0615` + CI corroboration):
  **UNVERIFIED (NOT TESTED)** in both PR #633 and this job — no
  `cargo`/`rustc` on PATH here (`command -v cargo` → MISSING), so no
  compiler run was attempted. The stale line necessarily produces the
  error; the error text itself was not reproduced. PR #633 labels
  this UNVERIFIED with the same reason, which is honest.

### 3.2 Canonical-attack code shape — REPRODUCES; execution UNVERIFIED

- The six test names exist in
  `rust/crates/mastercoin-shielded/tests/canonical_spent_registry.rs`
  at `2570aec9…` (`l1_exited_note_must_not_spend_in_pool`,
  `pool_spent_note_must_not_exit_on_l1`,
  `l1_exit_survives_wal_replay_then_pool_spend_refused`,
  `pool_spend_survives_wal_replay_then_l1_exit_refused`,
  `queued_pool_spend_blocks_l1_exit_import`,
  `registration_refusals_and_unbound_spend_still_works`) — REPRODUCES
  as a set (file order differs from PR #633's list order; membership
  is identical). Existence of tests is stated, not an execution claim.
- `WAL_REC_REGISTER_LINEAGE = 0x07` at `:51`, `Vec::with_capacity(1 +
  33 + 32)` at `:607`, `append_wal_record` before `register_lineage`
  (`:611` before `:613-614`); `WAL_REC_L1_EXIT_SPENT = 0x08` at `:54`,
  `Vec::with_capacity(1 + 33 + 32 + 4)` at `:651`, appended at `:656`
  before the import/mark calls — REPRODUCES (record-before-mutate).
- `is_key_image_spent_or_reserved` defined at `:295`, call sites at
  `:744, :776, :934, :1916, :1944, :2014, :2041` — REPRODUCES exactly
  (`grep -n` in this run). Replay arms at `:1186`, `:1196` —
  REPRODUCES.
- The 6/6 pass count, three mutation-check failures, WAL-restart /
  `state_root` identity, and mirror-parity line: **UNVERIFIED (NOT
  TESTED)** here (no Rust toolchain), resting solely on the #630
  author's run. PR #633 marks them UNVERIFIED for the same reason —
  REPRODUCES as honest labelling; this verify job does not upgrade
  them to passes.

### 3.3 Other #630 claims

- “9 files, +963/−57” for `origin/main..2570aec9` — REPRODUCES
  (`git diff --stat`: 9 files, 963 insertions, 57 deletions).
- D2 rollback gap (“no `unwind_to_height`”): the *conclusion*
  REPRODUCES — no implementation exists; the string occurs only in a
  deferred-work comment in the diff (“outstanding (plan Jobs 2/4/6):
  … reorg `unwind_to_height`, signature-bound rotation, production
  wiring”). PR #633's wording “no unwind symbol exists in the slice-2
  diff” is imprecise (the identifier does appear, as future work) but
  its substance — no unwind behaviour, L1-exit spent mark survives a
  reorg, activation parked — matches the #630 pack's own FAIL row for
  checklist item 3. Flagged as a wording nit, not a false claim.
- The final §1.3 bullet (“No `src/` change; FORCE_EXIT activation
  untouched — **CONFI…”) is cut off by the §2 truncation and cannot be
  verified as written. The underlying fact was checked independently:
  the 9-file diff touches only `rust/` paths, no `src/` — REPRODUCES
  as a fact, **DOES NOT REPRODUCE as a completed claim in the filed
  pack** (sentence unfinished).

## 4. Security checklist (job items 1–12) — for PR #633 as filed

PR #633 changes one documentation file. No funds, consensus, bridge,
shielded-pool, HTLC/swap, reserve, or indexer code is touched, so the
checklist is N/A item by item. Subject-code observations from §3 are
evidence notes, not checklist passes for this PR.

| # | Item | Verdict | Reason |
|---|---|---|---|
| 1 | Balances belong to addresses not coins; absolute CLTV not CSV | N/A | Docs-only; no balance, address, or timelock code changed. |
| 2 | Mainnet Omni ignores witness outputs (P2PKH/P2SH only; reject Exodus/lock/empty) | N/A | Docs-only; no output parsing changed. |
| 3 | Reorg/rollback of every credit | N/A | Docs-only. Subject note: #620 slice-2 has no `unwind_to_height` implementation (§3.3); that gap belongs to #620, not to this re-review PR. |
| 4 | Replay of deposits/bundles/leaves | N/A | Docs-only. Subject replay arms at `pool_server.rs:1186,1196` were read, not executed (NOT TESTED). |
| 5 | Nullifiers/seeds bound to the note | N/A | Docs-only. Subject binding code was read (§3.2); no execution claim made. |
| 6 | Anchors checked against real roots | N/A | Docs-only; no anchor/root code changed or run. |
| 7 | Network bound and compared | N/A | Docs-only; no network code changed. |
| 8 | Untrusted counts capped before allocating | N/A | Docs-only. Subject WAL records are exact-length (66/70 bytes, §3.2) as read; no allocation behaviour tested. |
| 9 | Crash consistency — reserve before broadcast | N/A | Docs-only. Subject record-before-mutate ordering confirmed by read (§3.2); no crash test run. |
| 10 | Bounds at 0xffff / i64::MAX / zero | N/A | Docs-only; no bound or amount code changed. |
| 11 | Exact script push encodings; OP_FALSE empty push; pinned preimage sizes | N/A | Docs-only; no script encoding changed. |
| 12 | Mutation check — deleting a critical increment fails a test | N/A | Docs-only; no test added or run here. The #630 pack's mutation results rest on its author's run (UNVERIFIED here, §3.2). |

No audit or red-team claim is made in this pack. This verify job ran
no build and no tests: **NOT BUILT, NOT TESTED** throughout, except
the static `git`/`grep` reads quoted above.

## 5. Bottom line for the QA decision

- Pins: all reproduce. §1 (#630) code-shape claims: reproduce at
  `file:line`; every execution claim is honestly UNVERIFIED.
- **Blocker: the filed re-review is truncated** — §2/#629, §3/#624,
  and the tail of §1.3 are missing (literal truncation marker in the
  blob). PR #633 as filed is a partial #630-only re-read, not the
  three-pack second-lineage check its title and commit message
  describe. Recommend a successor commit restoring the full file
  before PR #633 is cited for #629/#624 coverage.
- This pack declares no QA verdict; Muse owns the verdict.
