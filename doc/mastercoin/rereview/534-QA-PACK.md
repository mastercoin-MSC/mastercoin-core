# QA evidence pack — PR #534 (supply / PR #466 CI verification)

- **Subject PR:** #534 `test(shielded): verify PR #466 public supply check - first real test run and CI diagnosis`
- **Pinned head:** `62f9c82c78fdb7c231bbf94e107010ddff0b15b6` (branch `muse/20261219-1514-supply-466-ci-verify`, draft, base `main`)
- **Merge-base on `main`:** `53b113058359c8475429d6c1fd13649643166210` (merge of PR #460, 2026-12-19 12:51:16 -0500)
- **`main` at QA time:** `39a1c6d1544f59f6279cd823ffbdcb9e48ab308b` (merge of PR #541; 2 commits ahead of the PR base, disjoint file — see §2)
- **QA method:** code read + `git` archaeology + GitHub Actions logs for the pinned head. No Rust was executed in this QA job (Mac seat rule: no test suites; the crate does not compile — see §6 — so no test outcome on this head exists to execute anyway). Every "implemented" verdict below means *verified by reading*, not *observed passing*.
- **This pack's branch:** `muse/20261219-1612-534-qa-pack` (docs only; PR #534 untouched)

## Verdict (summary — detail in §9)

**FAIL for pinned head `62f9c82c`. Do not merge.**

Single most important finding: **the pinned head does not compile against `main`.** The supply-check commit is a textually clean cherry-pick of PR #466's `cca2e95669`, but PR #466 was stacked on a pre-hardening force-exit API with public `VaultDescriptor` fields; `main` sealed that API (`c8ffc66d40`). The harness writes to private fields (7× E0616 in CI, all three Workspace OSes red), and the exit check's descriptor reconstruction (`supply_check.rs:715`) is incompatible with the sealed API in a way a mechanical `()` fix cannot solve (§6, F1–F2). No supply-check test has ever run on this head. Co-critical: spec check E6 ("no vanished backing") is implemented as a pairing that provably can never fail (§7).

## 1. Change set (pinned head vs merge-base, three-dot)

Commits (`git log origin/main..62f9c82c`):

```
62f9c82c78 docs(rereview): PR #466 CI verification — stacked-base trigger diagnosis, test inventory (NOT TESTED in sandbox)
adbd0e2551 feat(shielded): public supply check — strongest verifiable supply invariant (row 3)
```

`adbd0e2551` parent is exactly the merge-base `53b1130583`. Diffstat:

```
 doc/mastercoin/design/SUPPLY-CHECK.md              | 289 +++++++
 doc/mastercoin/rereview/466-ci-verification.md     |  93 +++
 .../examples/supply_scenario.rs                    |  26 +
 .../src/bin/mastercoin-supply-check.rs             |  95 +++
 rust/crates/mastercoin-shielded/src/lib.rs         |   1 +
 .../crates/mastercoin-shielded/src/supply_check.rs | 979 ++++++++++++++++++++
 .../mastercoin-shielded/tests/supply_check_e2e.rs  | 154 +++
 7 files changed, 1637 insertions(+)
```

Additions only, zero deletions. `lib.rs` change is the single line `pub mod supply_check;` (`rust/crates/mastercoin-shielded/src/lib.rs:40` at pinned head). No workflow, `Cargo.toml`, or lockfile changes — the crate gains no new dependencies (imports in `supply_check.rs:29-38` are `std`, `mastercoin_wire::hex`, and in-crate/force-exit items only).

Main moved 2 commits past the PR base after the PR opened (`82a894171d` adds `doc/mastercoin/rereview/516-QA-PACK.md`, merged by `39a1c6d154` as PR #541). That file is disjoint from all 7 PR files, so updating the PR branch onto current `main` is conflict-free.

## 2. PR body claims — checked one by one

| # | Claim (PR #534 body / title) | Verdict | Evidence |
|---|---|---|---|
| B1 | Branch `muse/20261219-1514-supply-466-ci-verify`, head `62f9c82c…` | **True** | `gh pr view 534` headRefOid = `62f9c82c78fdb7c231bbf94e107010ddff0b15b6`; local `refs/pull/534/head` resolves to the same SHA |
| B2 | Two commits with the quoted subjects | **True** | §1 `git log`; subjects match (body's `ΓÇö` is an em-dash encoding glitch, cosmetic) |
| B3 | File table (7 files, 1637 insertions) | **True** | Three-dot diff vs merge-base reproduces the table exactly (§1) |
| B4 | "Draft only; do not merge without Antony" | **True** | PR `isDraft=true`, state OPEN, author `voantony` |
| B5 | Title: "first real test run" | **Misleading** | A run did occur (GHA, §8) — and it is the run that proves the head does not compile. No test passed on this head; the body itself correctly makes no pass claim |
| B6 | (Implied by `466-ci-verification.md`) tests NOT TESTED in sandbox, host/GHA is the signal | **True, and the signal is red** | `466-ci-verification.md:7-19`; GHA Workspace jobs fail at compile time (§8) |

The body contains no other substantive claims. Everything else checkable lives in the two carried-over docs, covered in §3–§5.

## 3. `SUPPLY-CHECK.md` claims vs code (design doc at pinned head)

Verified accurate by code read:

- **Denominations** `[10_000, 100_000, 1_000_000, 10_000_000]` — `force_exit.rs:93` (`DENOMINATIONS_SATS`); checker enforces membership at `supply_check.rs:522-527`.
- **48-byte MSC1 payload** `MSC1 ‖ pool_tag(8) ‖ epoch_u32_be ‖ state_root(32)` — `wal.rs:17-18,26,37` (encode) and `wal.rs:53-75` (decode, incl. legacy 40-byte form returning `tag=None`, which the checker's tag compare at `supply_check.rs:553-556` correctly rejects for a pool-bound view).
- **Binding leaf** `SHA256(0x02 ‖ note ‖ tx_hash ‖ vout_be ‖ denom_be ‖ network_tag)` (doc §3) — `force_exit.rs:844-858` (`binding_leaf`), byte-for-byte.
- **`BindingRegistry` one-note-one-vault** (`DoubleClaim`, both directions) — `force_exit.rs:958-978`; checker surfaces it at `supply_check.rs:500-509`. Registry state private, root via `force_exit.rs:988+`, depth-32 zero-padded Merkle (`merkle.rs:14` `MERKLE_DEPTH=32`, `merkle.rs:24,32`).
- **Anchor helpers** `anchor_binding_root` (`force_exit.rs:1113`), `quorum_checkpoint` (`force_exit.rs:1059`), `detect_equivocation` (`force_exit.rs:1128`) — all exist with the semantics the doc §3.1 E1/E2 describe.
- **Exit confirmation shape** `MCEX ‖ nullifier`, canonical v2 script, `derive_nullifier(note, vault)` pair — `force_exit.rs:103` (`EXIT_MARKER=b"MCEX"`), `force_exit.rs:580-625` (`build_unilateral_exit`), `force_exit.rs:399-421` (`witness_script`), `force_exit.rs:439+` (`wallet_verify_vault`: exact witness byte-equality + P2WSH scriptPubKey equality = the operator-only-path audit). Checker mirrors these at `supply_check.rs:398-446` (script parser), `:679-681` (pair), `:696-729` (wallet gate — broken, §6).
- **Unvaulted peg-in has no L1 lock to trace** (doc §1, R-scope) — `pool_server.rs:297-302` `peg_in(commitment, note_pk, envelope)` takes a bare commitment, no lock reference. Accurate.
- **Pool root hides counts/sums** (doc §1) — `pool_server.rs:244+` `state_root` hashes pool id + note-tree root + nullifier count + sorted nullifiers (`BTreeSet`, `pool_server.rs:197,249-251`). Doc omits the domain separator, the count, and the conditional swaps root — immaterial simplification.
- **Interior proofs** (R3): `verify_transfer_m2` exists (`shielded_m2.rs:595`); M2 commitment forms `C_out = v·A_out + r_v·G`, `A_out = H_asset + r_a·G` match `shielded_m2.rs:1-11` header. Accurate.
- **Wallet-side backstop** (R1): `accept_note` (`force_exit.rs:1149+`) requires `wallet_verify_vault` + anchored binding proof vs quorum checkpoint + unspent backing. Accurate. Production Schnorr attestation is `operator.rs:59` `verify_quorum` — the doc §3.1 E1 honestly states the *tool* only counts the published signer set (§7 below).
- **Rotation preserves denomination, steps CLTV down one ladder rung** (E6 premise) — `rebind` clones the descriptor changing holder/preimage/CLTV−1008 (`force_exit.rs:365+`); `verify_rotation_outputs` enforces same denomination/operators/funding (`force_exit.rs:792-837` region). Accurate as a premise; the E6 *implementation* does not use it (§7).
- **§6 arithmetic** (210k = 100k+100k+10k; payout 98,640 = 100,000 − 360 − 1,000): `decompose_denominations` greedy-rev (`force_exit.rs:645-660`) yields exactly those three vaults for 210,000; fee = `180 × fee_rate` (`force_exit.rs:603`, harness passes rate 2 → 360); anchor `CPFP_ANCHOR_SATS=1_000` (`force_exit.rs:98`). The quoted PASS/FAIL outputs are arithmetically consistent — but they cannot be regenerated from the pinned head (§6), so as *evidence for this head* they are stale.
- **Tool contract** (doc §5): public-view-v1 format matches the parser field-for-field (`supply_check.rs:111-212`; exit record = 12 fields, `:182-200`); exit codes 0/1/2 match the bin (`mastercoin-supply-check.rs:81-94`); read-only/no-keys/no-operator matches the bin (file/stdin in, stdout report out, `:63-89`).

Inaccurate or stale in `SUPPLY-CHECK.md` (doc fixes in F6):

- **§6 / e2e header: "bitcoind harness of PR #439 is not on this base" — false on the pinned base.** `test/functional/omni_forceexit_drill.py` is present at the merge-base (`git ls-tree 53b1130583`, added by `91ea0d15c6`). The defensible statement is "not used here because it needs a built `omnicored`", not "not present / divergent branch".
- **Header (line 8): "on top of draft PR #416 head `43438020…`" — stale.** The cherry-picked base is merged `main` @ `53b1130583`, whose force-exit API differs materially from `43438020` (§6). The doc never mentions the sealing change, which is exactly the change that breaks the code.
- **§3.3 PASS meaning overclaims E6** — "a lock that disappears…" cannot fail under the implementation (§7). The spec text and code disagree; at most one can ship.

## 4. `466-ci-verification.md` claims vs history (diagnosis doc at pinned head)

This doc is accurate in its archaeology and honest about its limits. Item by item:

- **Subject identity** (`cca2e95669` carried as `adbd0e2551` onto `53b1130583`): **true, with a material qualification the doc omits.** `git diff cca2e95669^ cca2e95669` vs `git diff adbd0e2551^ adbd0e2551` are identical except the `lib.rs` hunk offset/blob (`@@ -33` → `@@ -37`) — a clean *textual* cherry-pick. It is not a clean *semantic* port: `cca2e95669`'s parent `4343802092` predates the sealed-vault construction `c8ffc66d40` ("sealed vault construction (#306)", in `main`, not an ancestor of `4343802092` — verified with `git merge-base --is-ancestor`). §6 is the consequence.
- **NOT TESTED locally / exact host commands** (`466-ci-verification.md:7-19`): accurate self-report; the listed commands are the right ones (`cargo test -p mastercoin-shielded supply_check`, `--test supply_check_e2e`, full crate, `--bin mastercoin-supply-check`). Note the GHA Workspace job runs the broader `cargo test --manifest-path rust/Cargo.toml` (`rust-crates.yml` "Test rust/ workspace" step), which subsumes them.
- **Stacked-base trigger diagnosis** (zero check runs on #466): **confirmed directly**, stronger than the doc's inference. PR #466's base is `muse/20261217-306-force-exit-build` (GitHub API), head `cca2e95669…`. At `cca2e95669` all four workflows gated `pull_request` on `branches: [main, maintained]` — `git show cca2e95669:.github/workflows/rust-crates.yml` (`pull_request.branches` + `paths: rust/**`), `shielded-ci.yml`, `gui-ci.yml` (branches `main, maintained` + `ci/**` push), `linux-ci.yml` (branches + `paths: src/**, test/**, …`). A PR to the #306 branch matched none. Push triggers likewise required `main`/`maintained`. Diagnosis correct.
- **Fix already on `main` via PR #372** (`feb582dc86`, commits `dec3bd2575`, `2a0c9e4f7a`, `fa348887c9`, `315e3e7c83` removing `pull_request.branches`): **all five commits exist** with those subjects/dates (2026-12-16/17); PR #372 merged 2026-12-17T17:33Z. At the pinned head, `rust-crates.yml` `pull_request` has only `paths:` (`rust/**`, `contrib/mastercoin/poc-rs/**`, workflow file) and `shielded-ci.yml`/`gui-ci.yml` have unfiltered `pull_request` — verified by reading the files at `62f9c82c`. The doc's prediction ("a PR to `main` matches…; `linux-ci.yml` correctly skips") was borne out exactly: 7 check runs fired on #534, none from `linux-ci.yml` (§8).
- **"#416 reached `main` 2026-12-19 05:27"**: true (mergedAt 2026-12-19T10:27:46Z).
- **"`shielded-ci.yml` steps only run `contrib/mastercoin/poc-rs`"**: true at pinned head (cargo test/build on `poc-rs` + Python suites + benchmarks; the `rust/` workspace crate is never built there). Consequence the doc does not spell out: a green `shielded-tests` job is *zero* evidence about `mastercoin-shielded` — see §8.
- **"5 of 6 files" match `rust/**`** (`466-ci-verification.md:71`): wrong denominator — **5 of 7** files are under `rust/**`; the 2 docs are not. Nit, no consequence.
- **Omni-pitfalls checklist** (`466-ci-verification.md:78-91`): items 1–3, 7, 9, 11 N/A reasoning is sound for a read-only checker. Item 4 (double-bound rejected) — implemented (`supply_check.rs:500-509`), but never executed on this head. Item 5 (nullifier+note binding) — implemented (`:679-681`). Item 6 (roots recomputed) — implemented (`:550-569`). Item 8 (untrusted-byte caps) NOT VERIFIED — confirmed: the parser (`:111-212`) caps only exact hex *field* lengths (pool/note/tx keys); record counts, checkpoint signer counts, and exit `witness_script`/`script_pubkey` hex lengths are unbounded. Item 10 (boundary values) NOT VERIFIED — confirmed: no boundary tests exist (§5). Item 12 mutation NOT RUN — honestly reported. The doc's "no audit claims" (Security C) is respected in the doc itself; the overclaim is in `SUPPLY-CHECK.md` §3.3 (E6), not here.

## 5. Test inventory (pinned head, by reading — none executed)

Exactly 6 tests, matching the doc's table with correct line numbers (`fn` lines):

| Test | Location | Covers |
|---|---|---|
| `positive_scenario_passes` | `supply_check.rs:946` | Happy path: locked=bound=110,000, exited_backed=100,000 |
| `negative_scenario_fails` | `supply_check.rs:956` | Under-backed anchor (1,000,000 note vs 10,000 output) must FAIL |
| `view_roundtrips_through_text` | `supply_check.rs:972` | Render→parse round-trip |
| `peg_in_transfer_exit_passes_through_tool` | `tests/supply_check_e2e.rs:38` | Library + real bin, exit 0 / PASS |
| `under_backed_anchored_state_fails_through_tool` | `tests/supply_check_e2e.rs:60` | Library + real bin, exit 1 / FAIL |
| `double_bound_vault_fails` | `tests/supply_check_e2e.rs:82` | One vault, two notes (re-anchored) must FAIL |

Scenario construction (`supply_check.rs:787-937`): peg-in 210,000 at height 800,000 (`:797`), epoch-1 quorum checkpoint (`:821`), rotation of vault 0 to holder B via `plan_rotation`/`rebind` (`:828-848`), unilateral exit after `advance_to(cltv)` with operators killed (`:850-873`); negative variant re-anchors epoch 2 over a fraudulent set so the root still verifies (`:899-937`).

**Coverage gaps vs the spec's own check list (§7):** no test exercises E1 failures (bad pool tag, epoch mismatch, <2 signers, missing checkpoint), E2 root mismatch, E3 second-note-same-vault already covered but double-*note* only via registry, E6 vanished backing (and the code cannot fail it), X1 wrong-note/nullifier, X2 non-canonical or operator-only script, X3 early locktime / bad preimage, X4 value leak / zero payout, X5 duplicate exit/nullifier, equivocation detection, or any parser rejection (bad hex, duplicate `pool`, missing `operators`, oversize fields). The positive path is the only exercise of X1–X5. Pitfalls #8/#10 in the 466 doc already flag the parser/boundary halves of this; F4 lists the minimum additions.

## 6. Compile break — the sealed-API port (blocking)

Root cause, end to end:

1. At `4343802092` (PR #466's base), `VaultDescriptor` fields were all `pub` (`force_exit.rs:222-235` at that commit) and `wallet_verify_vault` checked only `ensure_usable` + witness/scriptPubKey byte-equality — no `validate()`. The supply-check code legitimately used field access everywhere, including a struct literal with `funding_height: 0, rebind_count: 0` (`supply_check.rs:715-724`), which works there because `witness_script()` ignores funding/denomination/rebind (`force_exit.rs:399-421`).
2. PR #416 as merged to `main` includes `c8ffc66d40` "sealed vault construction", which privatized every field (`force_exit.rs:254-267` at pinned head: bare `form`, `denomination_sats`, `holder_pubkey`, …), added public accessors (`force_exit.rs:287-314`, e.g. `denomination_sats()` `:290`, `cltv_height()` `:299`), a validating constructor `VaultDescriptor::new(form, denom, holder, ops, funding_height, preimage_hash)` that derives `cltv = funding + CLTV_INITIAL_DELAY` (26,208; `force_exit.rs:94,339-365`), a `validate()` enforcing the CLTV ladder `cltv == funding + 26,208 − rebind×1,008` (`force_exit.rs:318-338`), and made `wallet_verify_vault` call `expected.validate()` before comparing scripts (`force_exit.rs:439+`).
3. The cherry-pick carried the old-base code verbatim onto the sealed API. CI (ubuntu log, job `155926985945`; macOS log identical) fails the `mastercoin-shielded` lib target with **7× E0616** "field … of struct `VaultDescriptor` is private", all in the harness:

   ```
   supply_check.rs:812  pkg.vault.denomination_sats
   supply_check.rs:818  pkg.vault.denomination_sats
   supply_check.rs:836  rot.new_vault.denomination_sats
   supply_check.rs:841  rot.new_vault.denomination_sats
   supply_check.rs:860  rot.new_vault.cltv_height
   supply_check.rs:879  v.denomination_sats
   supply_check.rs:881  rot.new_vault.denomination_sats
   error: could not compile `mastercoin-shielded` (lib) due to 7 previous errors
   ```

4. **Fixing only those 7 sites will not compile, and fixing them naively will not pass.** By code read (inferred, not CI-observed — rustc reports the first-stage E0616s; the literal error is masked behind them):
   - The descriptor literal at `supply_check.rs:715-724` constructs `VaultDescriptor { form: …, denomination_sats: …, … }` from the sibling `supply_check` module — private fields, no accessor workaround exists for literals. It must be replaced (F2).
   - The obvious replacement `VaultDescriptor::new(…, funding_height = 0, …)` sets `cltv = 26,208`, but the parsed witness CLTV in the harness scenarios is 826,208 (peg-in at 800,000) or 825,200 (after one rebind step). `wallet_verify_vault → validate()` would then reject with `ScriptMismatch` (ladder check) and the witness bytes would differ anyway. On the old base this trap did not exist because there was no `validate()` call. Any correct fix must reconstruct a descriptor whose `witness_script()` byte-equals the presented script *and* passes `validate()` — e.g. derive `funding = parsed_cltv − CLTV_INITIAL_DELAY` (rebind-count 0 form; funding/rebind do not enter the witness script, so this reproduces the script exactly and satisfies the ladder), failing the exit check closed when `parsed_cltv < 26,208` or `::new` errors. F2 states this precisely.

Until F1+F2 land and Workspace CI goes green, **no statement of the form "the supply check passes/fails scenario X" is true of this head** — including the §6 outputs quoted in `SUPPLY-CHECK.md`, which accompany the carried patch and cannot be regenerated here.

## 7. Spec checks E1–E6 / X1–X5 vs implementation (code read)

All rows are *implemented-as-read*; none is *observed* (§6). `supply_check.rs` unless noted.

| Check | Status | Evidence / defect |
|---|---|---|
| E1 anchor authenticity | Implemented, spec-disclosed weakening | Decode + pool-tag equality `:550-556`, epoch equality `:557-559`, ≥2 *distinct operator* signers `:570-580`, missing checkpoint fails `:497-499`. But the view format carries signer *pubkeys without Schnorr signatures* (`:135-149`, doc §5), so E1 in the tool means "signer set looks right", never "attestation cryptographically valid" (production `operator.rs:59` does verify). PASS must not be cited as attestation proof |
| E2 root agreement + equivocation | Implemented | Cumulative registry rebuilt in epoch order `:483-493,500-546`; anchored root vs recomputed `:560-566`; pairwise `detect_equivocation` `:467-478`. Negative scenario proves the *interesting* subcase by construction (root verifies, values fail) — on paper only (§6) |
| E3 one note one vault | Implemented | `registry.bind` → `DoubleClaim` both directions `:501-509` (`force_exit.rs:958-978`); denomination membership `:522-527`. Caveat: `binding_by_vault` (`:463-464`) is a `BTreeMap::collect` — duplicate-vault bindings silently keep the last for exit-denomination lookup. Masked in practice because E3 already fails the epoch report; exit denomination can still be misreported in a FAIL report. Minor |
| E4 every binding locked at denom | Implemented | Exact UTXO value equality `:528-545`, missing UTXO fails `:529-533`, named "under-backed binding" `:536-542` |
| E5 locked = bound (live) | Implemented | Live sums over cumulative bindings ≤ epoch against the *final* UTXO view `:587-611` (spec §3 discloses final-view semantics); equality failure `:606-611`. Sums use `saturating_add` (`:596,598`) — overflow would saturate rather than fail explicitly; denom-membership + E4 failures still fire, so impact is cosmetic in reports. Minor |
| **E6 no vanished backing** | **FAIL — vacuous as implemented** | See proof below |
| X1 bound, paired, nullifier | Implemented | Binding exists `:670-672`, note match `:674-676`, `derive_nullifier` pair `:679-681` |
| X2 canonical script + wallet gate | **Broken (compile/semantics)** | Strict parser `:398-446` (exact opcodes, holder-match, no trailing bytes `:437-439`, CLTV push bounds `:412-420`) and operator-set equality `:699-702` are sound; the `wallet_verify_vault` gate `:725-729` is unreachable until F2 (reconstruction incompatible with sealed API) |
| X3 matured + opened | Implemented | `locktime ≥ cltv` `:703-707`; `SHA256(preimage) == hashlock` `:709-711` |
| X4 value conservation | Implemented | `checked_add` payout+anchor+fee == denomination `:733-743`; payout > 0 `:744-746` |
| X5 single claim | Implemented | Duplicate vault/nullifier exits `:664-669`; exited vault must be spent in view `:685-687` |

### E6 proof (why the global failure can never fire)

Code at `supply_check.rs:622-651`: `spent_denoms` = denominations of bindings whose UTXO record exists, is spent, and is not exited. `successor_denoms` = denominations of bindings whose UTXO record exists and whose vault is not exited — **with no unspent requirement, no distinctness from the spent binding itself, and no epoch ordering** (comment at `:619-621` says "another live/exited binding"; code excludes exited vaults entirely and includes the spent vaults themselves). Per denomination `d`: successor multiset ⊇ spent multiset (every spent-unexplained binding qualifies as its own successor), so `#spent(d) ≤ #successor(d)` always, the remove-one pairing at `:642-645` always finds a match, and the `backing vanished` push at `:646-650` is unreachable. QED: E6 is dead code.

Two concrete consequences:

- **Vanished backing passes.** One bound 100k vault spent with no exit and no successor (the dilution outcome E6 exists to catch): `spent=[100k]`, `successor=[100k]` (itself) → paired → no global failure. (Other checks may still pass it: the binding is not live, so E5 live sums exclude it on both sides.)
- **The positive scenario passes E6 for the wrong reason.** Rotated-out vault 0 (100k, spent, epoch 1) pairs with *itself* at successor index 0; the true successor (rotated vault, epoch 2) is excluded because it later exited (`!exited_vaults` filter). Even the intended cover story is inverted.

And even after a minimal distinctness fix, the spec's existential form ("paired with *a* successor of equal denomination") remains weak: any later same-denomination binding covers a vanished lock, linked or not — the view format has no rotation-linkage field to do better without a format extension. F3 requires at minimum distinct + later-epoch + exists-(unspent-or-validly-exited) candidates with remove-one pairing, plus a regression test; strengthening beyond existential cover is a spec decision for the author/Muse QA, flagged here not imposed.

### Other code-read notes (non-blocking)

- Parser panics: none found. Every `f[i]` access is length-guarded per record kind (`:121-201`); `WitnessCursor::take` is bounds-checked (`:379-384`); `render_public_view` indexes operators only when `len()==3` (`:220-227`). Harness `unwrap()`s (`:797,812,831…`) are generator-only.
- Parser robustness gaps (pitfall #8, confirmed): unbounded record counts (memory), unbounded signer lists (quadratic equivocation scan `:467-478` over checkpoints), unbounded exit witness/scriptPubKey hex (`:198-199`). A hostile or corrupt multi-GB view exhausts memory before any check runs. F5.
- CLTV parser accepts non-minimal script-number encodings (length ≤ 4, `:412-420`) that `push_script_num` (`force_exit.rs:226-241`, minimal) never emits. Fail-closed *once F2 lands*, because the wallet gate compares witness bytes exactly. No standalone finding.
- Within-epoch binding order is file order; a shuffled honest view fails E2 (fail-closed). Acceptable per spec's "publication order", worth one line in the doc (§5 already implies it).
- `network_tag` defaults to 0 in the bin (`mastercoin-supply-check.rs:34,38-47`); a non-zero-tag pool must pass `--network-tag` or every leaf/root check fails. Documented in usage; operational footgun only.

## 8. CI state for pinned head `62f9c82c`

7 check runs total (GitHub API `statusCheckRollup` + commit check-runs; all completed 2026-12-19T20:10:51Z–20:12:05Z):

| Workflow / job | Conclusion | Meaning for #534 |
|---|---|---|
| Rust Crates CI — Workspace (ubuntu-latest) `155926985945` | **FAILURE** | `cargo test rust/Cargo.toml` → E0616 compile errors (§6). Run [50534109007](https://github.com/mastercoin-MSC/mastercoin-core/actions/runs/50534109007) |
| Rust Crates CI — Workspace (windows-latest) `155926985831` | **FAILURE** | Same lib compile failure |
| Rust Crates CI — Workspace (macos-latest) `155926985840` | **FAILURE** | Same 7 E0616s (macOS log verified directly) |
| Rust Crates CI — poc-rs (ubuntu) `155926985640`, (windows) `155926985975` | SUCCESS | `contrib/mastercoin/poc-rs` crate only; does not build `mastercoin-shielded` |
| Shielded Layer CI — shielded-tests `155926985760` | SUCCESS | Runs `poc-rs` + Python suites only (`shielded-ci.yml`); **zero coverage of the new code** — must not be misread as supply-check evidence. Run [50534109012](https://github.com/mastercoin-MSC/mastercoin-core/actions/runs/50534109012) |
| Mastercoin-Qt GUI CI — build-and-test-qt `155926985424` | SUCCESS | Unrelated C++/Qt build; confirms unfiltered `pull_request` trigger works |
| Linux CI | *(did not run)* | Correct: `pull_request.paths` = `src/**, test/**, …` at pinned head; PR touches none. Confirms the 466 doc's trigger prediction |

Net: the PR's own crate fails to compile on every OS; every green check is a workflow that never builds the new code. There is no passing test evidence for `supply_check` on this head, and the failing step (`cargo test` on `rust/Cargo.toml`) never reaches test execution. PR #534: https://github.com/mastercoin-MSC/mastercoin-core/pull/534

## 9. Verdict and exact follow-up fixes

### Verdict: FAIL (pinned head `62f9c82c78fdb7c231bbf94e107010ddff0b15b6`) — do not merge

Why FAIL rather than NEEDS-WORK: the head cannot compile (objective, CI-proven on 3 OSes), and its headline security invariant E6 is vacuous as implemented (§7 proof) — the spec's §3.3 PASS meaning is false for this code. Those are correctness failures in the PR's own new code, not nits. The fixes below are bounded and localized, so a revised head can return for re-QA quickly; nothing here requires redesign (except the optional E6 strengthening decision noted in F3).

### Required fixes (all on a new head of PR #534's branch; update onto current `main` first — disjoint, §1)

- **F1 — harness accessor sites (compile).** In `rust/crates/mastercoin-shielded/src/supply_check.rs` harness: `:812` `pkg.vault.denomination_sats` → `pkg.vault.denomination_sats()`; `:818` same; `:836` `rot.new_vault.denomination_sats` → `…()`; `:841` same; `:860` `rot.new_vault.cltv_height` → `rot.new_vault.cltv_height()`; `:879` `v.denomination_sats` → `v.denomination_sats()`; `:881` `rot.new_vault.denomination_sats` → `…()`. (Accessors: `force_exit.rs:290,299`.)
- **F2 — X2 descriptor reconstruction (compile + semantics).** Replace the literal at `supply_check.rs:715-724` with `VaultDescriptor::new(VaultOuterForm::P2wsh, xr.denomination_sats, p.holder_pubkey, p.operator_pubkeys, funding, p.exit_preimage_hash)` where `funding = p.cltv_height.checked_sub(CLTV_INITIAL_DELAY)` (`CLTV_INITIAL_DELAY` is `pub`, `force_exit.rs:94`). On `checked_sub → None` or `::new → Err`, push an exit failure and skip the wallet gate (fail closed). Do **not** use `funding_height = 0`: `::new` would derive CLTV 26,208 and `wallet_verify_vault→validate()` (`force_exit.rs:318-338,439+`) would reject every real exit (harness CLTVs 826,208 / 825,200). Cleaner alternative if preferred: add a narrow `force_exit` reconstruction constructor — either way the acceptance test is F4's X2 cases passing through the real bin.
- **F3 — E6 successor pairing (correctness).** Rewrite the candidate set at `supply_check.rs:633-641`: a successor candidate for spent binding `B` (epoch `e`, denom `d`) must be a *distinct* binding `W ≠ B` with `W.epoch > e`, `W.denomination == d`, whose vault UTXO record exists and is unspent **or** spent-but-exited; keep remove-one pairing. Add regression test: positive view with one live vault flipped to spent and no exit/successor → global `backing vanished` failure (must FAIL overall); unmodified positive scenario still PASSes (rotated vault covered by the epoch-2 exited successor). Decide explicitly (spec text change if keeping existential cover) whether same-denomination-without-linkage cover is acceptable; if not, extend the view format with rotation linkage — do not silently keep §3.3's current wording over the weaker mechanism.
- **F4 — minimum test additions.** Through the real bin or library, each asserting overall FAIL/PASS as appropriate: E1 (wrong pool tag; <2 distinct signers; missing checkpoint), E2 (one-byte root tamper), E6 (F3 regression), X2 (mutated witness byte; operator-only variant script), X3 (locktime = CLTV−1; wrong preimage), X4 (payout+1; zero payout), X5 (duplicate exit record). Existing 6 tests must all pass on the new head — in particular `positive_scenario_passes` exercises F2 end-to-end (rotated CLTV 825,200 through `wallet_verify_vault`).
- **F5 — parser input caps (pitfall #8).** Bound total records and per-record decoded lengths in `parse_public_view` (`supply_check.rs:111-212`): cap counts (bindings/utxos/exits/checkpoints/signers) at stated maxima and bound `witness_script`/`script_pubkey` decoded size to a canonical-derived cap (the v2 witness is fixed-size apart from the CLTV push, `force_exit.rs:399-421`). Over-cap input must return `Err` (bin exit 2), never panic/OOM. Add one oversize/witness-garbage parser test.
- **F6 — doc corrections (same commit series).** `SUPPLY-CHECK.md`: header base line (merged `main`, sealed API — delete the stale `43438020` framing or mark historical); §6 + `tests/supply_check_e2e.rs:7-11` drill claim → "present on this base (`test/functional/omni_forceexit_drill.py`), not used here (needs built `omnicored`; `L1Harness` used instead)"; §3.3/E6 wording aligned to whatever F3 ships; regenerate §6 outputs on the new head or label them historical. `466-ci-verification.md:71`: "5 of 6 files" → "5 of 7 files"; qualify "(clean cherry-pick)" as textual-only with the §6 API break. PR title/body: drop or correct "first real test run" — the run's result was compile failure; state outcomes only after F7.
- **F7 — re-evidence.** Push the fixed head; require **Workspace (ubuntu/windows/macos) SUCCESS** including `supply_check` unit tests + `supply_check_e2e` (3 tests) + `cargo build --release … --bin mastercoin-supply-check`, and re-verify example exit codes (`positive` → 0/PASS, `negative` → 1/FAIL via the bin). Green `shielded-tests`/`poc-rs`/Qt jobs do not count (§8). Pin the new head SHA in a follow-up QA note; merge only on Muse QA PASS for that SHA. No `main` push, no ready-for-review flip without explicit instruction.

### What is already good (keep)

The design honesty in `SUPPLY-CHECK.md` §1/§4 (non-computability table, R1–R4 residuals, scope §7), the 466 trigger archaeology (§4), fail-closed parser/checker structure (exact-length fields, checked arithmetic on the X4 path, duplicate-UTXO detection `:459-461`), and the adversarial-test instinct (under-backed re-anchor, double-bound vault) are all sound. The repair is a port-fix plus one pairing fix plus tests — not a rewrite.

---
*QA pack for PR #534 pinned head `62f9c82c78fdb7c231bbf94e107010ddff0b15b6`. Docs only; PR #534 and its branch untouched. Verdict FAIL above is a recommendation — Muse owns the QA verdict.*
