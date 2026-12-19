# QA evidence pack — PR #529 (fix(shielded): verify scanned-exit evidence on-chain at import)

- **Verdict:** **NEEDS-WORK (narrow — tests and process only; no code defect found in the fix itself).**
  The P3 hole is closed correctly: `import_scanned_exit` now re-fetches and
  re-parses the claimed block and refuses forged evidence before any ledger
  write (§2–§3). Three things still block a clean PASS: (1) three new refusal
  branches have no import-level test, so mutation check B12 partially fails
  (§4–§5); (2) CI state for the pinned head could not be verified from this
  sandbox — no check result is confirmed green (§6); (3) the head commit
  carries no DCO `Signed-off-by` trailer (§6). §8 lists each follow-up as a
  self-contained, job-sized item. No production-code change is required.
- **Reviewer:** Muse lane (`muse-ember-1.1`), independent QA pack; did not
  author PR #529, its branch, or any file it changes. Nothing was posted on
  PR #529; this file is the verdict of record for this job.
- **Job:** `20261219-1649-muse-mastercoin-529-qa-pack`.
- **Branch/workspace:** branch `muse/20261219-1649-muse-mastercoin-529-qa-pack`
  (based on `origin/main` at `39a1c6d154`); this file is the only change.
  Docs only — PR #529 and its branch were not modified.
- **Evidence limits (material):** this sandbox has no network access to
  github.com and no Rust toolchain (`cargo`/`rustc` not found), so no test
  was executed here and no GitHub check-run was read. The PR body available
  locally is the head commit message (the branch is a single commit, §1);
  if the GitHub PR body carries additional text, it is not visible in the
  fetched refs and §2 covers the commit text only. Every line citation
  below is at the pinned head `616cdc6c45` unless marked "base".

---

## 1. Pinned head and change set

| Item | Value |
|---|---|
| PR | #529, `fix(shielded): verify scanned-exit evidence on-chain at import`, branch `muse/20261219-fix-import-scanned-exit` → `main` |
| Pinned head (exact) | `616cdc6c4531b051053e187cb0ce388de8f1cabd` (`origin/muse/20261219-fix-import-scanned-exit`) |
| Head subject | `fix(shielded): verify scanned-exit evidence on-chain at import` |
| Head parent / PR base | `53b113058359c8475429d6c1fd13649643166210` (merge of PR #460) |
| Commits in PR | 1 (single commit `616cdc6c45`, author/committer Antony Vo, 2026-12-19T14:25:21-05:00) |
| Diff (base → head) | 2 files, **+295 / −7** (`git diff --numstat`): `rust/crates/mastercoin-shielded/src/exit_l1.rs` +106/−7, `rust/crates/mastercoin-shielded/tests/exit_l1.rs` +189/−0 |
| Base drift | Fetched `origin/main` is now `39a1c6d154` (merge of PR #541). No commit in `53b1130583..origin/main` touches `rust/crates/mastercoin-shielded/` at all, so the PR rebases cleanly in substance; it is one merge behind the fetched tip. |

Change set by area (complete — `git diff --name-status` shows only these two
`M` files):

- **Library — importer verification (the fix):**
  `rust/crates/mastercoin-shielded/src/exit_l1.rs` `import_scanned_exit`
  (head lines 931–1060): insert re-fetch/re-parse and three on-chain checks
  before the single ledger write at line 1059; plus doc updates at lines
  35–46 (module header) and 931–953 (function doc). No error enum variant is
  added or changed (enum at lines 76–130 is untouched by the diff).
- **Tests — regression (the evidence):**
  `rust/crates/mastercoin-shielded/tests/exit_l1.rs` lines 651–838: helper
  `evidence_for` plus two new tests,
  `importer_refuses_forged_scanned_evidence` (665–766) and
  `importer_refuses_real_tx_with_wrong_nullifier` (773–838).
- **Untouched:** `force_exit.rs` (evidence type, registry, ledger writer),
  the scan producer (`scan_confirmed_block`/`scan_block_at_height`/
  `extract_exits`), the serializer, all parsers, `src/` (L1 C++), consensus
  parameters, `Cargo.toml`/dependencies, CI config, and docs outside this
  file. `exit_l1.rs` is not one of the twelve mirrored shielded modules
  listed in `AGENTS.md` and has no `poc-rs` counterpart at the head
  (`git ls-tree` shows `exit_l1` only under
  `rust/crates/mastercoin-shielded/`), so no mirror edit applies.

Callers of `import_scanned_exit` at the head (`git grep` on the pinned
tree): only tests — `tests/exit_l1.rs` (happy/double-import, reorg, two-exit,
and the two new tests) and `tests/exit_l1_regtest_e2e.rs` lines 419–446
(scanned-from-real-node imports, lines 386/403 produce the `ScannedExit`).
There is no production wallet caller in this tree yet; the blast radius is
the library API contract itself, exercised through the regtest harness.

## 2. Claim-by-claim verification

The PR body (head commit message) makes seven substantive claims. Each is
checked against the pinned tree.

**C1 — Pre-fix hole: the old importer "checked only that a real block hash
sat at the claimed height, never re-scanned the block … and never read
`scanned.txid`", so a lying caller could burn a victim's note with no
on-chain exit (PR #517 verdict pack, finding P3). — TRUE.**
Base `exit_l1.rs:932-961`: after the confirmation checks (939–959) the
function went straight to
`ledger.import_confirmed_exit(registry, Some(&scanned.evidence))` (base
line 960). `scanned.txid` is never read and `chain.raw_block` is never
called on this path (base `raw_block` uses are only in the scan producer,
base lines 860–921). The downstream writer
`ExitLedger::import_confirmed_exit` (`force_exit.rs:1313-1337`) verifies the
evidence against the registry (bound note 1323–1325, pair-derived nullifier
1326–1328, exact OP_RETURN 1329–1334) but cannot verify that any transaction
exists on-chain — `ConfirmedExitEvidence`'s fields are public
(`force_exit.rs:1205-1209`) and `ScannedExit`'s are public
(`exit_l1.rs:759-768`), so a caller could fabricate consistent evidence
from registry-public data. That is exactly the P3 shape the new test (f)
reproduces (§3).

**C2 — The importer now verifies before any ledger write, "reusing the
crate's existing error vocabulary". — TRUE.** All new refusals sit between
the pre-existing guards (head lines 961–981) and the sole writer call at
line 1059 (`ledger.import_confirmed_exit(registry, Some(&scanned.evidence))`,
identical to base line 960). Every error used is pre-existing: `Chain`
(986–989), `UnknownBlock` (989), `WrongBlock` (991–1001), `NotAnExitTx`
(1007–1043), `VaultOutpointMismatch` (1017), `ForceExit(BindingMismatch)`
via `From` (1022–1024; impl 144–148), `NullifierMismatch` (1045–1047),
`OpReturnMismatch` (1056–1058). The `ExitL1Error` enum (76–130) is not in
the diff.

**C3 — (1) `scanned.txid` must be present in the re-fetched, re-parsed block
whose hash is `scanned.block_hash` at `scanned.block_height` (parent
linkage included). — TRUE, with a coverage caveat.** Re-fetch by claimed
hash (986–989), `parse_block` (990; merkle-verified at 724–726, count-capped
at 708–710), fetched-bytes hash equality (991–993), parent check against
`block_hash_at_height(height-1)` (994–1002, skipped only at height 0),
then txid membership scan (1003–1009). The hash-at-height pin itself is
the pre-existing guard at 968–974. Caveat: no test exercises the
lying-chain-view paths (`WrongBlock` at 992/1000) — tests (d)/(e) in §3 hit
the pre-existing `ReorgedOut` guard at 973 and would pass on the old code
too. The parent/raw-hash checks are defense-in-depth over an honest chain
view (already pinned by 968–974 + 991); see §4.

**C4 — (2) That transaction must spend the vault outpoint the evidence
claims. — TRUE.** Head lines 1011–1018: `vault =
scanned.evidence.vault_outpoint`, then a full input scan with
`from_wire_outpoint` equality (195–200; txid + vout). Note the check is
"spends the claimed vault", exactly as worded — the importer does not
re-verify exit-script validity (signatures/CLTV) of the spending tx; it
relies on the tx being inside a best-chain block (hash-pinned at 968–974,
merkle-checked at 724–726), the same trust model as the scan producer
(`extract_exits`, 796–849). That is consistent layering, not a gap in the
claim as stated.

**C5 — (3) Its single MCEX nullifier must equal both the evidence nullifier
and the importer-derived pair nullifier, "and the rebuilt on-chain
observation must equal the presented evidence exactly". — TRUE.**
Bound note from the registry, never the caller: `bound_note_for_vault`
(1022–1024; defined `force_exit.rs:903-906`), derived here:
`derive_nullifier(&bound_note, &vault)` (1025; defined
`force_exit.rs:518-524`). Markers collected only from zero-value outputs
through the canonical parser `parse_mcex_opreturn` (1026–1031; parser
230–241 requires the exact 38-byte `OP_RETURN <36-byte push>` form).
Exactly-one enforced (1032–1044: zero → `NotAnExitTx`, multiple →
`NotAnExitTx`). Equality to both derived and evidence required (1045–1047).
Observation rebuilt from the published marker and compared whole
(1051–1058; `ConfirmedExitEvidence` equality covers vault, nullifier and
`nullifier_opreturn` bytes, `force_exit.rs:1204` derive). Caveat: the
multiple-marker branch (1039–1043), the `OpReturnMismatch` branch
(1056–1058), and the unbound-vault branch (1022–1024) have no import-level
test (§3–§4).

**C6 — "Refusals precede any spend; the honest scan → import path and all
pre-existing error cases (ReorgedOut, InsufficientConfirmations,
DoubleClaim) are unchanged." — TRUE by inspection, covered by pre-existing
tests.** No ledger mutation occurs before line 1059; the three checks only
read `chain`/`registry`. The success tail is byte-identical to base.
Pre-existing guards are untouched: `ReorgedOut` (965–974, same lines as
base 943–952), `InsufficientConfirmations` (975–981 = base 953–959),
`DoubleClaim` still from `mark_spent` check-before-insert via the writer
(`force_exit.rs:1282-1288`, called 1335; surfaced as
`ExitL1Error::ForceExit(DoubleClaim)`). Honest-path coverage:
`producer_happy_path_and_double_import_refused` (tests 421–448, double
import at 441–444), `producer_reorged_out_exit_not_importable` (497–527),
`producer_two_exits_one_block` (589–617), plus the regtest e2e imports
(`exit_l1_regtest_e2e.rs:419-446`). One precision note: no pre-existing
test imports through `import_scanned_exit` with insufficient confirmations
(the shallow test at tests 476–485 exercises the scan path); the claim
rests on identical code, which is sufficient here.

**C7 — Test coverage list; "Each refusal asserts the note stays unspent,
and the genuine scanned exit still imports afterwards." — SUBSTANTIALLY
TRUE, one wording overclaim.** Every listed case exists (§3 maps each).
The wording overclaim: the unspent assertions are cumulative, not
per-refusal — test 1 asserts once after all six refusals (tests 759–760)
and test 2 once after all three (835–837). Cumulatively this is actually
stronger than per-case asserts (the genuine import succeeding at 761–765
proves no earlier refusal burned the note), but "each refusal asserts" is
not literally what the code does. Cosmetic; recorded for accuracy.

**Module-doc residual pointer — UNVERIFIABLE locally.** Head lines 44–46
state the public-fields residual (`ConfirmedExitEvidence` fields still
permit out-of-band construction by other callers of
`import_confirmed_exit`) and point to "the PR body for the residual
finding". The locally visible PR text (commit message) contains no such
residual paragraph. If the GitHub PR body carries it, this is satisfied;
from fetched refs alone it cannot be confirmed (§8, F4). The residual
itself is accurately described: §7.

## 3. Attack-test mapping — what each new test actually exercises

Per `SECURITY-CHECKLIST.md` §A, an attack test must attempt a concrete
attack and show the code rejecting it; merely feeding invalid inputs does
not count. Both new tests use genuinely signed exit transactions
(`signed_exit_tx`, tests 395–406, via `build_and_serialize_exit`) mined
into merkle-valid blocks on an in-memory `FakeChain` (append 338–351,
`raw_block` 375–381), and a lying-caller model in which every
`ScannedExit`/`ConfirmedExitEvidence` field is attacker-chosen — realistic
because those fields are `pub` (head `exit_l1.rs:759-768`,
`force_exit.rs:1205-1209`). Nullifiers in the fixtures are the real
pair-derived values (`make_pkg` derives at tests line 65).

`importer_refuses_forged_scanned_evidence` (tests 665–766) — canonical
attack: **note-burning with fabricated evidence (P3)**. The attacker-label
is a caller who builds a `ScannedExit` from registry-public data and calls
the public import API to burn a victim note without any exit on-chain.
Both vaults have genuine exits in the same block (height 2, tests
677–698), so every refusal below occurs with a real exit present — the
attacker cannot win by pointing at a busy block either.

- (a) Forged txid `[0xAB;32]` on otherwise genuine evidence (704–710) →
  `NotAnExitTx`. Attack exercised: P3 burn with invented txid. **Counts.**
  Exercises new check (1) membership (head 1003–1009).
- (b) Coinbase txid of the genuine block claimed as the exit (712–720) →
  `VaultOutpointMismatch`. Attack exercised: **txid substitution — borrow
  a real in-block txid that spends no vault**. **Counts.** Exercises new
  check (2) (1011–1018); exact-error assert also pins the check's presence
  (§4).
- (c) Other vault's genuine exit txid claimed against this vault's
  evidence (722–729) → `VaultOutpointMismatch`. Attack exercised:
  **cross-vault evidence transplant — victim's note burned by proving a
  different pair's exit**. **Counts.** Exercises check (2) (and would fail
  check (3) as well, but (2) fires first — correct ordering).
- (d) Genuine hash at height−1 (731–735) → `ReorgedOut`; (e) parent hash
  at genuine height (737–740) → `ReorgedOut`. Failure exercised:
  **height/hash confusion**. These hit the *pre-existing* guard (head
  968–974) and pass on the old code unchanged — preserved-behavior checks,
  not new-code attack coverage. Recorded as such; they do not count toward
  the new checks.
- (f) Pure P3 shape: evidence built only from public data
  (`evidence_for(pkg.vault_outpoint, pkg.nullifier)`, tests 653–657)
  against an empty exit-free block with forged txid (742–755) →
  `NotAnExitTx`. Attack exercised: **the original PR #517 finding,
  verbatim**. **Counts.** Exercises check (1).
- Close-out (759–765): both victim note and nullifier asserted unspent,
  then the genuine scanned exit imports `Ok(true)` — proves refusals were
  non-consuming and the honest path survives six hostile claims on one
  ledger.

`importer_refuses_real_tx_with_wrong_nullifier` (773–838) — canonical
attack: **marker forgery inside a real vault spend**. The on-chain tx is a
real signed exit spending the victim vault, but its OP_RETURN publishes a
*different* note's nullifier (777–779, mutated output script over a signed
tx, mined at height 1). Registry binds only the victim pair (776).

- Variant 1 (802–811): evidence asserts the *correct* pair nullifier the
  tx never published → `NullifierMismatch`. Attack: **evidence/tx
  divergence — import the registry-consistent evidence on the strength of
  a tx that published something else**. **Counts.** Exercises the
  `published == derived` half (head 1045).
- Variant 2 (814–823): evidence repeats the tx's *wrong* nullifier →
  `NullifierMismatch`. Attack: **self-consistent lie — tx and evidence
  agree with each other but not with the registry pair**. **Counts.**
  Exercises the importer's own derivation (1022–1025, 1045); a caller-
  asserted nullifier alone is never accepted.
- Markerless vault spend (780–782, 825–834): real vault spend publishing a
  non-MCEX OP_RETURN (`6a 04 deadbeef`) → `NotAnExitTx`. Attack:
  **cooperative/rotation-style spend presented as an exit**. **Counts.**
  Exercises the zero-marker branch (1034–1038) and, implicitly, canonical-
  form strictness (parser 230–241).
- Close-out (835–837): victim note, victim nullifier and the other note's
  nullifier all asserted unspent.

Untested import branches (code inspected, no test): multiple MCEX markers
in the spending tx (1039–1043) — the scan-side equivalent is tested
(two-marker fixture tests 554–559, asserted `MultipleMarkers` at 574–581)
but the importer branch is not; evidence with correct nullifier but wrong
`nullifier_opreturn` bytes → `OpReturnMismatch` (1056–1058) — reachable
only via hand-built evidence (fields are `pub`), and any such evidence is
independently refused by the writer as `BindingMismatch`
(`force_exit.rs:1329-1334`); genuine tx with evidence asserting a wrong
nullifier (the mirror of variant 1) — refused by 1045 and independently by
the writer (1326–1328); unbound-vault evidence → `BindingMismatch`
(1022–1024); lying chain view → `WrongBlock` (991–1001). None is
exploitable past the downstream writer except the multiple-marker policy
choice itself (§4). §8 F1 closes these as tests.

## 4. Mutation reasoning (checklist B12)

"Deleting or reverting a critical check must make a test fail." Assessed
by inspection (no toolchain here to run mutations; each row states the
expected failing test):

| Mutation | Result | Caught by |
|---|---|---|
| Revert whole new block (old importer) | P3 burn succeeds | (a), (f), variant 1/2, markerless — all would import or error differently |
| Delete txid membership (1003–1009) | Forged txids accepted as far as they can go | (a), (f) expect `NotAnExitTx` |
| Delete vault-spend check (2) | (b) falls through to no-marker `NotAnExitTx`; (c) falls through to `NullifierMismatch` | (b), (c) exact-error asserts fail |
| Delete derived half of (3) | Variant 2 passes (3), rebuilt observation equals evidence, writer refuses `BindingMismatch` | Variant 2 expects `NullifierMismatch` — fails on error variant (security outcome unchanged, thanks to writer backstop) |
| Delete evidence half of (3) | Variant 1 still refused (`published != derived`); genuine-tx/wrong-evidence case refused by observation compare + writer | No new test fails — branch redundant with 1056–1058 and writer 1326–1334 |
| Accept first of multiple markers (1039–1043) | Two-marker vault spend publishing the pair nullifier first would import | **Nothing — mutation survives** (scan-side test does not touch import) |
| Delete observation compare (1051–1058) | Only hand-built inconsistent-opreturn evidence affected; writer refuses it anyway (`BindingMismatch`) | **Nothing — mutation survives** (but outcome still fail-closed) |
| Delete raw-hash (991) / parent (994–1002) checks | Honest `FakeChain`/`RpcChainView` unaffected; only a lying chain view differs | **Nothing — mutation survives** (defense-in-depth over pinned hash) |
| Delete unbound-vault refusal (1022–1024) | Compile/structure change; writer refuses unbound vault identically (`force_exit.rs:1323-1325`) | Nothing (redundant layer) |

Reading: every check that is load-bearing against the P3 attack family is
mutation-covered, mostly via exact leaked-error assertions — good
discipline. The surviving mutations are in defense-in-depth / redundant
branches whose removal does not open a burn (the writer backstops them),
except the multiple-marker policy, where removal silently changes an
ambiguity refusal into first-marker acceptance (still bounded to the pair's
own correct nullifier by checks (3) + writer). B12 verdict in §5 is
therefore a narrow FAIL: the *coverage* requirement ("deleting a critical
check must fail a test") is not met for three new branches.

## 5. SECURITY-CHECKLIST run (applicable items)

Checklist source: `SECURITY-CHECKLIST.md` (Muse Code jobs), approved
2026-12-16. This PR touches the shielded pool, so §A and every §B item are
considered; §C checks the PR text.

**A. Attack tests — PASS.** The PR adds two attack tests mapping to
concrete refused attacks: fabricated-evidence note-burning (P3 verbatim,
invented txid, coinbase/other-vault txid substitution) and marker forgery
inside a real vault spend (both evidence variants, markerless spend), each
closing with unspent assertions (§3). Caveat carried to B12: three refusal
branches lack import-level tests; (d)/(e) re-test a pre-existing guard.

**B1. Address balances, not coins (OP_CSV) — N/A.** Diff touches no
timelock, refund, or script path; the importer proves a vault input was
spent, it does not authorize spends.

**B2. Destination address types — N/A.** No payout/destination handling in
the diff; outputs are only scanned for the MCEX marker. (Serializer
spendable-script rules at head 204–214 are untouched.)

**B3. Reorgs and rollbacks — PASS.** Import re-validates against the
current best chain (hash-at-height 968–974, confirmations 975–981, parent
994–1002); a reorged-out exit is refused `ReorgedOut` before any write,
and every new refusal likewise precedes mutation (writer only at 1059).
Pre-existing reorg test (tests 497–527) plus new (d)/(e) cover the
height/hash confusion shapes. Note: `ExitLedger` is an in-memory library
type with no journal/rollback API — pre-existing design, unchanged here;
the fail-closed-on-reorg property this item needs at import is present.

**B4. Replay and single use — PASS.** Single-use still enforced solely by
`mark_spent` check-before-insert (`force_exit.rs:1282-1288`) through the
unchanged writer tail; double-import refused (tests 441–444). New checks
pin (txid, vault, nullifier) and add no alternate write path.

**B5. Nullifiers bound to the note — PASS.** Importer derives the pair
nullifier itself from the registry-bound note (1022–1025; derivation
`force_exit.rs:518-524`) and requires the published marker to equal it
(1045–1047). A fresh/wrong seed/nullifier for the same vault is refused —
wrong-nullifier test, both variants (§3).

**B6. Anchors — N/A.** No anchor roots or anchor amounts in the diff
(serializer anchor rules untouched).

**B7. Network binding — N/A.** The diff introduces no network-tagged data
and changes none. (`ScannedExit` carries no network field and the registry
network tag at `force_exit.rs:919-921` is not consulted on this path —
pre-existing posture, neither improved nor worsened here; the chain view
is the operator's own node connection.)

**B8. Untrusted counts capped — PASS.** New code parses no counts; it
consumes `parse_block`, which caps the tx count against available bytes
before allocating (708–710) and verifies the merkle root (724–726). The
marker vector is bounded by the already-parsed block's outputs.

**B9. Crash consistency — N/A.** No persistence, reserve, or broadcast in
the diff (in-memory ledger; single write at the end). The
uncertain-outcome half of the item — fail closed, spend nothing on
refusal — holds and is covered under B3/B4.

**B10. Bounds / overflow — PASS.** `block_height - 1` guarded by
`> 0` (994); `tip - height + 1` (`confirmations`, 786–788) is reached only
after `height > tip` refusal (965–967), so no underflow; payload lengths
pinned exactly (parser 231, `from_l1_observation` `force_exit.rs:1227`).
No amount arithmetic added. Pre-existing parser boundary test (truncations,
absurd count; tests 620–649) untouched.

**B11. Exact script encodings — PASS.** Marker recognized only in the
exact canonical form (230–241: 38 bytes, `OP_RETURN`, single 36-byte push,
`MCEX` prefix); rebuilt payload must byte-equal the evidence (1051–1058).
Non-canonical/markerless spends refused (markerless test, §3).

**B12. Mutation check — FAIL (narrow).** Load-bearing checks are
mutation-covered (§4 table, mostly via exact-error asserts), but deleting
the multiple-marker refusal, the observation compare, or the raw-hash/
parent checks fails no test. The latter two are redundant with the pinned
hash; the multiple-marker branch is a real policy branch with zero
import-level coverage. Fix is tests only (§8 F1).

**C. No audit claims — PASS (for the locally visible text).** The commit
message claims no audit/red-team result; it attributes P3 to the PR #517
verdict pack and describes tests by what they check. The only text that
cannot be checked against C locally is any additional GitHub PR-body
wording beyond the commit message (§6, F4).

## 6. CI state for the pinned head

**Not verifiable from this sandbox — stated plainly.** The sandbox cannot
reach github.com (no fetch, no `gh` use per job guardrails), the fetched
refs carry no check-run/status records, and there is no Rust toolchain
here to reproduce the run. What can be established locally:

- Applicable workflows at the head: **Rust Crates CI**
  (`.github/workflows/rust-crates.yml`) triggers on `pull_request` for
  `rust/**` paths and runs `cargo test --manifest-path rust/Cargo.toml`
  (debug profile) on ubuntu/windows/macos plus release builds — this is
  the job that executes `tests/exit_l1.rs`. **Shielded Layer CI**
  (`.github/workflows/shielded-ci.yml`) triggers on every `pull_request`
  but its Rust step covers only `contrib/mastercoin/poc-rs` (plus Python
  suites and bench sanity); it does not run this crate's tests.
- The regtest e2e (`tests/exit_l1_regtest_e2e.rs`) skips without an
  `omnicored` binary unless `REQUIRE_EXIT_L1_REGTEST=1` (header lines
  9–19 of that file); the Rust Crates CI job above builds no node binary,
  so the honest scan→import path against a live node is **not** a CI gate
  as configured — a local/host regtest run would be needed to confirm it.
- Pinned head is the current tip of `origin/muse/20261219-fix-import-scanned-exit`
  in fetched refs; there is no newer commit on the branch locally.
- DCO: the head commit message contains **no `Signed-off-by` trailer**
  (checked against the full message), while `AGENTS.md` requires DCO
  sign-off (`git commit -s`). Maintainer-authored, trivially amended —
  but as pinned, non-conforming.

Explicitly **unverified**: green/red/pending/missing status of every check
on `616cdc6c45`; whether the workspace test job passed on any OS; any
regtest e2e run. A PASS recommendation cannot rest on CI here (§8 F2/F3).

## 7. Residual risks and scope notes (not defects in this PR)

- **Direct `import_confirmed_exit` callers remain trusted.** The writer
  (`force_exit.rs:1313-1337`) verifies evidence against the registry but
  cannot verify on-chain existence; `ConfirmedExitEvidence` fields are
  `pub` (1205–1209). Any caller bypassing `import_scanned_exit` can still
  hand-build consistent evidence and burn a note. Disclosed at head
  `exit_l1.rs:44-46`; fixing it (sealed type / private fields) is a
  separate, larger job — out of scope for #529, whose P3 finding is
  specifically the scanned-import path.
- **Chain-view trust.** `tip_height`/`block_hash_at_height` are taken as
  the node's word (trait at head 547); the new code correctly distrusts
  `raw_block` bytes (re-hash + merkle + parent, 990–1002) but a fully
  lying chain view can still lie about tip/heights. Same trust model as
  the scan producer and the `RpcChainView` over a local `omnicored`
  (head 1062–1111); unchanged by this PR.
- **Tx validity by inclusion.** The importer proves the named tx is in the
  best-chain block, spends the vault, and publishes the pair nullifier; it
  does not re-verify the exit script/signatures (see C4). Under node
  consensus this is sound layering; under a fake chain view it is exactly
  as strong as the view. No change needed.
- **`confirmations_at_scan` is advisory.** Carried on `ScannedExit`
  (759–768), never read at import (pre-existing); import recomputes depth
  from the current tip (975–981). Correct as designed.

## 8. Recommended verdict and required follow-ups

**Verdict: NEEDS-WORK** — the P3 fix is correct and complete as code; the
remaining items are tests and process evidence. Once F1–F3 are done (F4
only if the GitHub body lacks the residual paragraph), this becomes a
PASS with no further code review needed beyond confirming the added tests
exercise the named branches. Each item is self-contained and job-sized;
none requires touching the importer logic.

- **F1 — Import-level branch tests (test-only, ~60 lines).** In
  `rust/crates/mastercoin-shielded/tests/exit_l1.rs`, add to the two new
  tests (or one new test): (i) a real vault-spending tx publishing **two**
  MCEX markers presented for import → expect `NotAnExitTx` (mirrors the
  scan-side two-marker fixture at tests 554–559) and note unspent;
  (ii) genuine exit tx + hand-built evidence with correct nullifier but
  corrupted `nullifier_opreturn` bytes (construct `ConfirmedExitEvidence`
  by struct literal) → expect `OpReturnMismatch` and note unspent;
  (iii) genuine exit tx + evidence asserting a different nullifier →
  expect `NullifierMismatch` and note unspent. Acceptance: each new
  branch (head 1039–1043, 1045, 1056–1058) fails its test if deleted;
  suite stays green.
- **F2 — CI confirmation for the pinned head.** On the host/GitHub side,
  confirm Rust Crates CI (workspace job, all OS legs) is green on
  `616cdc6c4531b051053e187cb0ce388de8f1cabd` (or its rebased successor) and
  record the check names/verdicts on the PR. Acceptance: named green
  checks on the exact head SHA, not on an ancestor.
- **F3 — DCO sign-off.** Amend/rebase the single PR commit with
  `git commit --amend -s` (message body unchanged) so the head carries
  `Signed-off-by:` per `AGENTS.md`. Acceptance: trailer present on the
  new head; diff otherwise identical (re-verify F2 on the new SHA).
- **F4 — Residual disclosure (conditional).** If the GitHub PR body does
  not already carry the public-fields residual finding that head
  `exit_l1.rs:44-46` points to, add one paragraph to the PR body naming
  it (direct `import_confirmed_exit` callers with hand-built
  `ConfirmedExitEvidence` remain trusted; sealed-type hardening is a
  separate job). Acceptance: body text matches the module-doc pointer;
  no code change.

No other follow-up is required. In particular: no importer logic change,
no error-vocabulary change, no scan-producer change, and no re-review of
`force_exit.rs` is needed for this PR.



