# QA evidence pack — PR #533 (DB-1 options research: who does a circulated note exit to)

**Scope:** docs-only research brief. This pack checks every substantive
claim in PR #533's body and in its added document against the code at the
document's stated base and at current `origin/main`, classifies the tests
the brief relies on, runs the Omni-pitfalls checklist, and records CI
state. It does not modify PR #533 or its branch, and it does not declare
a QA verdict of record — Muse owns QA verdicts.

## 1. Pinned head and diff

| Item | Value |
|---|---|
| PR | [#533](https://github.com/mastercoin-MSC/mastercoin-core/pull/533) `DB-1 options research: who does a circulated note exit to` |
| Head branch | `deepseek/db1-options-research` |
| Pinned head SHA | `0d3e4677ae496f5aaa6035f08a1c7c6d29ec0066` (via `refs/pull/533/head`; matches `gh pr view`) |
| Merge ref | `4052290eb8bf47e4e70d27bca47406e8aa84e523` (`refs/pull/533/merge`) |
| Base | `main`; merge-base with current `origin/main` is `53b113058359c8475429d6c1fd13649643166210` — exactly the commit the document states it was written against |
| State at pack time | OPEN, draft, author `voantony`, created 2026-12-19T19:55:40Z |
| Commits ahead of base | 1 (`0d3e4677ae`, “DB-1 options research: who does a circulated note exit to”, Signed-off-by present) |

Full change set (`git diff --stat origin/main...origin/pr533`, base
`53b1130583`):

| Area | File | Change |
|---|---|---|
| Design research | `doc/mastercoin/design/DB1-OPTIONS-RESEARCH.md` | +859 lines (new file) |

That is the entire diff: one added Markdown file, no code, no tests, no
`src/` change, no config change. `git diff --check` on the range is
clean. Current `origin/main` (`39a1c6d154`) is two docs-only commits
past the document's base (the merged PR #516 QA pack);
`force_exit.rs` and `exit_l1.rs` are byte-identical between the base
and current `main` (verified by diff), so every line reference below
holds at both commits unless a draft branch is named.

Quarantine posture of the PR itself: the document proposes no code,
consensus, or crypto change (header, lines 4–8); activation discussion
keeps `FORCE_EXIT_ACTIVATION_BLOCK = i32::MAX` /
`NEVER_ACTIVATED_BLOCK` parked (document lines 248, 507, 517); BIP-118 /
BIP-119 / BIP-345 are discussed only as inactive primitives. No EVM,
QSB mainnet activation, #38, #294, or #306-covenant activation is
proposed. PASS on quarantine (see §5, mutation check).

## 2. PR body claims, checked one by one

The PR body (read via `gh pr view 533`) contains three substantive
claims. The document is the payload; its claims are checked in §3.

| # | Body claim | Verdict | Evidence |
|---|---|---|---|
| B1 | “DeepSeek pilot lane output for job 20261219-1446-deepseek-db1-options-research (model deepseek-flash)” | **UNVERIFIABLE from the repo** | The commit message repeats the same provenance (`0d3e4677ae`), but provenance is not provable from git/GitHub state. Nothing contradicts it. Recorded as unverified, not as failed. |
| B2 | “opencode exit 0; see logs/20261219-1446-deepseek-db1-options-research.opencode.jsonl” | **UNVERIFIABLE locally** | No `logs/` path and no `*.opencode.jsonl` exists in the PR tree (`git ls-tree -r origin/pr533` empty for both patterns). The log cited lives outside the repo (job runner logs). The pack therefore relies only on in-repo evidence; the exit-0 claim itself could not be confirmed or refuted here. |
| B3 | “Draft for Muse QA. Do not merge without Antony's tap.” | **TRUE** | PR #533 is OPEN and `isDraft=true` at pack time; head branch is `deepseek/db1-options-research`, not `main`. No merge action has been taken by this pack. |

No other substantive claim appears in the body (no test results, no
counts, no “closes” language). The document's own header claims —
“analysis-only research brief (docs only)”, “No code, consensus, or
crypto change is proposed or made here”, “No recommendation is made
here” — are all borne out by the diff (§1) and by the text (§3, claim
D18).

## 3. Document claims vs code

Method: every load-bearing `file:line` citation in
`DB1-OPTIONS-RESEARCH.md` was re-read at base `53b1130583` (identical
code at current `main`, §1). Draft-branch citations were re-read on
their named `origin/*` branches. “CONFIRMED” means the cited code says
what the document says it says.

| # | Document claim (section) | Verdict | Code evidence |
|---|---|---|---|
| D1 | `VaultDescriptor` holds holder key, operators, CLTV, preimage hash, funding height, `rebind_count` (§0.1) | CONFIRMED | `rust/crates/mastercoin-shielded/src/force_exit.rs:253-267` (struct fields read verbatim). |
| D2 | Canonical script is exactly two paths: cooperative holder+2-of-3, unilateral CLTV+preimage+holder (§0.1) | CONFIRMED | `force_exit.rs:395-421` (`witness_script`); doc-comment at `:240-244`. No third path exists in the builder. |
| D3 | Script validated at construction; `rebind` changes holder/hash, decrements CLTV, fails at floor (§0.1, §1.2) | CONFIRMED | `validate()` `force_exit.rs:319-362`; `rebind()` `:373-394` (`CltvScheduleExhausted` when `next <= floor`). Precision nit: with the shipped parameters exactly **23** rebinds succeed and the 24th is refused; the document's “about 24” (§1.2, §2.2) is within its own hedge and matches the #517 run, so this is a nit, not an error. |
| D4 | `plan_rotation` rotates; `verify_rotation_outputs` requires stated recipient, same denomination/operators/funding, one ladder step (§0.1) | CONFIRMED | `plan_rotation` `force_exit.rs:763-771`; `verify_rotation_outputs` `:792-834` (recipient + preimage hash must match stated expectation; operators, funding height, `rebind_count+1`, CLTV−step all enforced). |
| D5 | `BindingRegistry::bind` records one leaf per (note, vault, denomination), refuses second binding for note or vault; used for acceptance and confirmed-exit import; does not authorize L1 spend (§0.1, §0.2) | CONFIRMED | `bind()` `force_exit.rs:958-985` (`DoubleClaim` on either key; `MAX_BINDING_COUNT` cap checked before allocation); `binding_leaf` `:844-858`; `wallet_verify_binding` `:1071-1176`; import path `:1276-1337`. Spend authority is the script (D2), not the registry — correct as stated. |
| D6 | `ExitPackage` carries outpoint, descriptor, preimage, pair-derived nullifier, commitment (§0.3) | CONFIRMED | `force_exit.rs:526-555`; constructor re-derives nullifier and refuses mismatch (`BindingMismatch`). |
| D7 | Serializer signs only if holder secret matches `pkg.vault.holder_pubkey()` (`exit_l1.rs:334-338`), self-verifies at `:373` | CONFIRMED, exact | `rust/crates/mastercoin-shielded/src/exit_l1.rs:335-338` (`BadHolderKey`); self-verify `verify_ecdsa_der(pkg.vault.holder_pubkey(), …)` at `:373`. Line numbers in the document are exact. |
| D8 | Operator-only spend refused (§0.3, §1.3) | CONFIRMED | `verify_spend` `force_exit.rs:506` (`OperatorOnlyPath`); `:479-505` for both real paths. |
| D9 | In-layer transfer is not an exit re-bind on `main`; M2 path never touches `BindingRegistry`/`ExitLedger`/`accept_note` (PR #514 G5) (§0.4, §1.1) | CONFIRMED | `306-SIGNET-LIVE-TEST.md:133-140` on `origin/muse/20261219-1140-306-signet-live-test` states G5 verbatim. Consistent with D5 absence of any transfer caller on `main`. |
| D10 | Nullifier is pair-derived; exit publishes `MCEX \|\| nullifier` in the spending tx; `ExitLedger` keys `spent_notes` + `spent_nullifiers`, sources note from registry pair, ignores bare nullifier, refuses second exit as `DoubleClaim` (§1.3) | CONFIRMED | `derive_nullifier` `force_exit.rs:512-524`; `ExitLedger` design block `:1178-1193` (per-note set is load-bearing, pair set defence-in-depth); import `:1276-1365`. `nullifier_opreturn_script` single-push form at `exit_l1.rs:213-220`. |
| D11 | Deposit mints exit package alongside vault; hard gate refuses vault without package (§1.1) | CONFIRMED | `plan_direct_pegin` `force_exit.rs:672-717`; `assert_pegin_mints_exit_alongside` gate `:719-730`. (Caveat the document itself records at §5.6 / PR #517 G2: peg-in binds synthetic outpoints — packages are re-minted in harnesses. The document does not hide this.) |
| D12 | No Mastercoin consensus surface: header states “Consensus surface: none”; `FORCE_EXIT_ACTIVATION_BLOCK = i32::MAX`; `src/` grep empty (§1.4) | CONFIRMED | `force_exit.rs:42-46` (verbatim), `:89-91` (constant), test assertion `:1537`; `git grep -E "force_exit\|ForceExit\|VaultDescriptor\|MCEX" origin/main -- src/` returns no matches (exit 1). `NEVER_ACTIVATED_BLOCK` is `INT_MAX` at `src/omnicore/rules.h:15`. |
| D13 | PR #494 is open draft, not merged; `main` has no `rotate`/`plan_note_rotation`; #494 head `8d87f3f1fb` adds them ending at branch `force_exit.rs:1162` / `:860` (§0, §1.1) | CONFIRMED | `merge-base --is-ancestor origin/muse/20261219-0520-306-rotation-binding origin/main` → false; `grep` on `main`'s `force_exit.rs` for both names → no matches; on the #494 branch: `rotate` at `:1162`, `plan_note_rotation` at `:860`, `superseded_bindings` audit at `:1014`; head via `ls-remote` is `8d87f3f1fb443222372f145e63cdcee5a8e1074e`; `gh` shows #494 OPEN draft. Diff is 3 files +715/−1, matching the document's “+715/-1”. |
| D14 | PR #416 and PR #495 are merged into `main` (merges `2a709dd0b9`, `13030b9106`); PR #509 merged (`91ea0d15c6` head) (§0, §6.3) | CONFIRMED | All three merge commits are ancestors of base `53b1130583` (`merge-base --is-ancestor` → true); `gh` merge commits match (`2a709dd0b9`, `13030b9106`, `ae319445f6` merge of head `91ea0d15c6`). |
| D15 | PR #517 custom-signet run: 23 rotations A↔B + #494 rebind, CLTV −1,008 each, operators killed, **B exited** (tx `78e487b6…`, payout 98,640 + 1,000 anchor + 360 fee); probe 1 unrotated B refused `BadHolderKey`; probe 2 rotated A refused (§1.5, §2.5, §3.1) | CONFIRMED as recorded | Test header `exit_l1_signet_e2e.rs:1-40` on `origin/muse/20261219-306-signet-e2e` (custom signet `51`, own coinbases, “Never touches any replay/mainnet/public-signet datadir”); probe 1 at `:523-541`, probe 2 at `:630-653`; PR #517 body reports the same txids/heights/accounting and PASS. This pack did not re-run the signet harness (see §6); the claim checked here is that the record says what the document says it says — it does. |
| D16 | PR #514 public/default-signet run BLOCKED at faucet funding, no signet tx broadcast; PR #486 public leg likewise blocked (§3.2) | CONFIRMED | `306-SIGNET-LIVE-TEST.md:32` (“BLOCKED at faucet funding”) and §5 (`:212-245`) on the #514 branch; #514 G5 at `:133-140` (also D9). The document's correction of the job premise (“public-signet run exercised … exit” is unsupported) is accurate against these records. |
| D17 | PR #530 regtest e2e: after Alice→Bob in-layer transfer Bob's packages empty, no binding; exit executed is Alice's remaining vault (§0.4, §1.2, §3.3) | CONFIRMED | `force_exit_daemon_e2e.rs:545-567` on `origin/muse/20261219-1405-306-production-wiring` asserts `"packages":[]` and binding lookup error, with comment “THE GAP, observed”. Branch head `5fd27f9ef6` matches the document's §6.3 table; #530 is OPEN draft stacked on #494 per `gh`. |
| D18 | “No recommendation is made here”; evidence posture favours Option 1 on implementation, Option 2's goal on the narrow guarantee (§4) | CONFIRMED (textual) | Header line 20 and §4 closing paragraph state non-recommendation explicitly; the posture paragraph is scoped to implementation-vs-guarantee evidence and does not name a winner to implement. No covert recommendation found. |
| D19 | Serializer residuals: fee from hard-coded 180 vB vs ~242–243 vB actual; `import_scanned_exit` trusts caller-supplied evidence (§1.4, citing PR #526 challenge) | CONFIRMED as recorded in the challenge | `ADVERSARIAL-CHALLENGE-PR494-PR495.md:50-58` (180 vB at `force_exit.rs:600`, real ~243 vB) and `:69-74` (`import_scanned_exit` at `exit_l1.rs:932-961` never binds evidence to block contents) on `origin/deepseek/20261219-1206-494-495-challenge`. The document attributes these to the challenge rather than presenting them as its own findings — attribution is correct. |
| D20 | Supersession drill report on `main` says NOT RUN LIVE (§3.3) | CONFIRMED | `doc/mastercoin/evidence/306-SUPERSESSION-DRILL.md:1-22` on `main`: “NOT RUN LIVE in the session that wrote this report”, offline parity only. The document classifies it correctly as harness artifact, not run evidence. |
| D21 | Stock-Script impossibility core: script names a key, key knowledge cannot be revoked off-chain, only a confirmed UTXO spend voids the previous holder; no third option without an inactive covenant (§2.1 Routes/§5.3) | CONFIRMED as design-record statements | `EXIT-AS-PROPERTY.md:237-254,246-251,467-501,766-770` on `origin/muse/20261218-1841-exit-as-property` and `FORCE-EXIT.md:462-470,560-614` on `main` state exactly this. This is a design argument, not a code property; the document presents it as such and derives Routes A/B/C from the record without inventing a fourth mechanism. |
| D22 | §6.4 command log (merge-base checks, `src/` grep, `BadHolderKey` grep, `diff --check`) | CONFIRMED (re-run here) | Each command was re-run in this pack's checkout with the same result (§6 lists what ran). One exception: “`cargo` unavailable” describes the authoring environment (Windows/PowerShell lane), not this Mac — see §6. It is also true here (`cargo: command not found`), but for a different machine; recorded as coincidentally true, not as verified history. |

**Adverse findings in §3:** none that contradict a substantive claim.
Two precision nits (neither blocks): (a) “about 24 re-bindings”
(D3) — exactly 23 succeed under shipped parameters; (b) §1.2's table
cites “regtest death drill” for the never-moved row while §3.3
correctly scopes that drill as NOT RUN LIVE — a reader of §1.2 alone
could over-read it. Both are wording-level; the scoped statements
elsewhere in the same document are correct.

### §3.1 Guarantee-table soundness (the document's central claim)

The side-by-side (§4) and §1.2/§2.2 tables assert: under Option 1,
“exit is a property of every note” is **false** for in-layer-transferred
unrotated notes and true only for never-moved or confirmed-rotated
notes. This follows mechanically from D2+D7+D9+D17 and is the
document's load-bearing conclusion. It is **sound**: the vault script
(D2) pays only the named holder key; the serializer (D7) refuses any
other secret; no production path rebinds on transfer (D9); live
regtest observation shows the recipient unbound (D17) and the signet
probe shows the unrotated recipient refused (D15 probe 1). The
document does not overclaim Route A either: it states the guarantee
holds only *after* rotation confirmation, with the pre-confirmation
R-A3 window intact — consistent with D13's branch tests (§4).

## 4. Tests: what PR #533 adds, and what the tests it relies on actually exercise

**PR #533 adds no tests.** The diff is one Markdown file (§1). There is
therefore nothing to classify as “added by this PR”, and no test in
this PR can be credited as an attack test. What follows classifies the
pre-existing tests the document rests its attack-surface sections on,
using this pack's rule: a test counts as an *attack test* only if it
executes a canonical adversary action (attempted theft, sweep,
double-claim, unauthorized rebind, stale-instrument reuse) against the
real production functions and asserts refusal/integrity. Feeding
malformed inputs to a validator does not count.

| Test (location) | Canonical attack / failure actually exercised | Attack test? |
|---|---|---|
| `attack_operator_only_sweep_refused` (`force_exit.rs:1511-1538` on `main`) | Operators alone (3 signers, no holder) attempt to sweep the vault → `OperatorOnlyPath`; holder-less “cooperative” spend → `MissingHolderSig`; tampered witness script (extra byte) refused by wallet verify; Taproot/covenant outer forms fail closed. | **Yes** — real sweep attempt with maximum operator collusion, refused. The script-tamper arm is invalid-input rejection, subsidiary to the sweep arm. |
| `e2e_exit_with_all_operators_absent` (`force_exit.rs:1480-1509`) | Liveness: holder exits after CLTV with operators permanently dead. Negative arms: cooperative spend without quorum refused; pre-CLTV exit refused (`CltvNotMature`). | **No (liveness/happy-path)** with useful negative sub-checks. Correctly used by the document as existence evidence for Option 1's never-moved row, not as attack evidence. |
| CLTV-ladder exhaustion arm (`force_exit.rs:1736-1746`) | Repeated `rebind` must fail closed at the floor (`CltvScheduleExhausted`), never wrap or underflow. | **No** — boundary/failure-mode test. It proves the floor exists; it does not exercise an adversary. Document cites it correctly for the floor claim only. |
| `rotation_binding.rs` (PR #494 branch, 6 tests) | `exit_against_old_vault_refused_after_rotation_new_vault_works` (`:152`): stale previous-holder exit after rotation refused at import, new holder exits once — **attack (stale instrument)**. `rotate_without_the_old_holders_authority_is_refused` (`:259`): operator / recipient-alone / stranger each attempt to rebind another's note → `MissingHolderSig`, root unchanged — **attack (unauthorized rebind)**. `rotate_a_spent_note_is_refused…` (`:222`): rebind of an already-exited note refused — **attack (double-exit via rotation)**. `rotate_to_a_vault_the_holder_does_not_control…` (`:298`): redirect-to-attacker-vault refused — **attack (exit redirection)**. `rotation_moves_the_one_live_binding…` (`:63`) and `rotate_twice_in_sequence…` (`:371`): mechanism/lineage correctness. | **4 of 6 are genuine attack tests**; 2 are mechanism tests. The document's §1.3/§2.3 reliance on #494 for authorization and stale-exit claims is matched by real adversary arms, not input fuzzing. |
| PR #517 DB-1 probes (`exit_l1_signet_e2e.rs:523-541, 630-653`) | Probe 1: current note holder B *without rotation* attempts production exit → `BadHolderKey`. Probe 2: previous holder A against rotated vault → `BadHolderKey`. | **Yes (authorization-boundary probes)** — they execute the exact beneficiary-confusion adversary (right note, wrong key) through the production serializer on a live chain. These are the strongest evidence in the pack for §3.1. |
| PR #530 daemon e2e transfer arm (`force_exit_daemon_e2e.rs:545-567`) | Not an attack: observes that after a *legitimate* in-layer transfer the recipient has no package/binding. | **No** — gap observation. Cited correctly by the document as Option-1-behaviour evidence, not as an attack test. |

Net: the document's security sections rest on genuine attack tests
(operator sweep, unauthorized rebind, stale exit, wrong-key serializer
refusal) for each theft/redirect claim it makes. Where it cites
liveness or mechanism tests (operators-absent e2e, ladder floor), it
claims only liveness/floor properties. No overclaim found.

## 5. Omni-pitfalls checklist

PR #533 changes no code, so items are judged as: **N/A** = nothing in
this PR can trigger the pitfall; where the pitfall lives in the
pre-existing force-exit code the document describes, a spot-check
verdict on `main`'s code is given so the pack is not vacuous. FAIL
would require the document to misstate a safeguard or the PR to weaken
one; neither occurs.

| Pitfall | Verdict | Reason |
|---|---|---|
| Balances belong to addresses, not coins; absolute CLTV | **N/A to PR; PASS on spot-check** | No balance code touched. In the described module, exit authority is the vault's holder *key* (address-equivalent), never bearer possession of a note (D2/D7), and CLTV is an absolute block height (`tx_locktime < cltv_height` refused, `force_exit.rs:493-495`), decremented only by validated `rebind`. The document states both correctly. |
| Mainnet destinations P2PKH or P2SH only | **N/A to PR** | The Omni send-destination rule governs Omni transactions; this PR touches none, and shielded-exit payouts are L1 BTC scriptPubKeys, a different surface. For completeness: `is_standard_spendable_script` (`exit_l1.rs:200-211`) accepts P2PKH (25 B), P2SH (23 B), P2WPKH (22 B), P2WSH/P2TR (34 B) — broader than P2PKH/P2SH by design for L1 exits, pre-existing on `main`, not introduced or altered here. Not a finding against this PR. |
| Reorg rollback completeness | **N/A to PR** | No state machine, ledger, or indexer touched. The document's import discussion (D10/D19) correctly notes confirmed-evidence requirements; the known `import_scanned_exit` evidence-binding residual is pre-existing, attributed to the PR #526 challenge, and out of scope for a docs-only brief. |
| Replay binding | **N/A to PR; PASS on spot-check** | `binding_leaf` commits to note + vault outpoint + denomination + `network_tag` (`force_exit.rs:844-858`), so a binding cannot replay across networks or pairs. Document's binding description (D5) is consistent with this. |
| Nullifier–note binding | **N/A to PR; PASS on spot-check** | Nullifier is derived from the (note commitment, vault outpoint) pair and re-derived at package construction, exit building, and import (D10); `ExitLedger` additionally keys by note commitment so a second vault cannot mint a second exit for the same note. Document states this accurately (§1.3). |
| Anchor checks | **N/A to PR; PASS on spot-check** | Acceptance requires quorum-signed anchored root with ≥2 distinct expected operators and current epoch (`wallet_verify_binding`, `force_exit.rs:1071-1176`); unauthenticated/stale anchors refused. Document cites this range for “anchored acceptance proofs” (D5) — accurate. |
| Network binding | **N/A to PR; PASS on spot-check** | Binding leaf includes `network_tag` (above); checkpoint payload carries pool tag verified against expected pool (`force_exit.rs:1086-1092`). Vault descriptors themselves are network-agnostic hashes/keys; network separation lives at registry/checkpoint layer. No PR change. |
| Capped counts before allocation | **N/A to PR; PASS on spot-check** | `bind()` checks `leaves.len() >= MAX_BINDING_COUNT` → `CountTooLarge` before any push (`force_exit.rs:962-965`); denominations are a fixed 4-element set with remainder reported uncovered, never silently minted (`force_exit.rs:26-32,672-677`). Document's cost/count claims are consistent. |
| Crash consistency | **N/A to PR** | Docs-only; no persistence added or removed. The document itself flags (§5.6) that no production caller/wallet surface exists yet, so there is no crash-recovery claim to check. Pre-existing in-memory registry design is unchanged by this PR. |
| Amount bounds | **N/A to PR; PASS on spot-check** | `DENOMINATIONS_SATS = [10_000, 100_000, 1_000_000, 10_000_000]`; non-expressible amounts report `uncovered_remainder_sats` (D11); checked arithmetic throughout `rebind`/`plan_direct_pegin`. No bound is loosened by this PR. |
| Exact script push encodings | **N/A to PR; PASS on spot-check** | `push_bytes` uses direct-length pushes for 33/32-byte items; `push_script_num` emits minimal little-endian script numbers with sign-bit padding (`force_exit.rs:220-243`); exit OP_RETURN is a single direct 36-byte push `MCEX‖nullifier` (`exit_l1.rs:213-220`) and the parser rejects any other form. Witness uses the empty-vector MINIMALIF selector (`exit_l1.rs:380-382`). Document's script claims (D2) match the builders. |
| Mutation check | **PASS** | Diff is a single new file (§1); no existing file, test, config, or branch content is mutated. `git diff --check` clean. PR #533's own branch content beyond the base is exactly the one commit pinned in §1. |

No FAILs. The two N/A-with-broader-surface notes (destinations,
crash consistency) describe pre-existing `main` design, are not
introduced by PR #533, and are disclosed in-place above rather than
carried as findings against this PR.

## 6. CI state, and exactly what ran locally

**CI on the pinned head** `0d3e4677ae496f5aaa6035f08a1c7c6d29ec0066`
(via `gh pr checks 533` and the check-runs API, read at pack time):

| Check | Result | Run |
|---|---|---|
| `build-and-test-qt` | pass (1m45s) | [run 50532609972](https://github.com/mastercoin-MSC/mastercoin-core/actions/runs/50532609972/job/155922297677) |
| `shielded-tests` | pass (1m23s) | [run 50532609968](https://github.com/mastercoin-MSC/mastercoin-core/actions/runs/50532609968/job/155922297832) |

Both check-runs report `status=completed, conclusion=success`. The
legacy combined-status API reports `state=pending` with zero statuses;
that is an artifact of no legacy commit statuses being posted and does
not contradict the check-run results. For a docs-only diff, green CI
confirms the tree still builds and the shielded suite still passes at
this head; it says nothing about the document's prose, which is why
§3 exists.

**What ran locally in this pack (targeted checks only; no test suite
was executed on this Mac, per seat rules):**

- `git clone` + `git fetch origin` (all branches), branch creation from
  `origin/main`, `git fetch origin pull/533/head`.
- `git log` / `git diff --stat` / `git diff --name-status` /
  `git diff --check` on `origin/main...origin/pr533` and on the
  `53b1130583..origin/main` delta.
- `git merge-base --is-ancestor` for `2a709dd0b9`, `13030b9106`,
  `ae319445f6`, and the PR #494 branch tip, against both the document
  base and current `main`.
- Source re-reads (base = current `main` code, byte-identical):
  `force_exit.rs` (descriptor, script, validate/rebind, verify_spend,
  ExitPackage, BindingRegistry, ExitLedger, plan_direct_pegin, tests),
  `exit_l1.rs` (standard-script check, serializer, OP_RETURN form),
  `src/omnicore/rules.h` (parked activation constant).
- Draft-branch re-reads: PR #494 `force_exit.rs` + `rotation_binding.rs`,
  PR #517 `exit_l1_signet_e2e.rs` probes + header, PR #530
  `force_exit_daemon_e2e.rs` transfer arm, PR #514 live-test report,
  PR #526 challenge excerpts, `main` supersession-drill report.
- `git grep` for consensus-surface symbols under `src/` (no matches,
  re-run here); `ls-remote` for PR #494/#517 heads; `gh pr view` /
  `gh pr checks` / check-runs API for PRs #533, #494, #517, #514, #530,
  #463, #472, #497, #438, #486, #509, #526 and issue #306 (OPEN,
  11 comments — matches the document's §6.3).

**What could not be verified locally:**

- No Rust toolchain on this Mac (`cargo: command not found`), so no
  crate test was executed here. Test claims are verified by source
  inspection plus the pinned head's green `shielded-tests` CI above.
  The PR #517 signet run (2,065 s, custom signet) and PR #530 regtest
  e2e were **not re-run**; §3 confirms the records say what the
  document claims, not that the runs reproduce today.
- PR body provenance claims B1/B2 (§2): the cited opencode log is not
  in the repo and was not available to this seat.
- Live public-signet state: no signet node was consulted; the document's
  “blocked at faucet” conclusion (D16) rests on the #514/#486 records
  as written on 19 Dec 2026.

## 7. Recommended verdict

**Recommendation: PASS** — for what this PR is: a docs-only research
brief. Every substantive claim in the body that can be checked from
the repo checks out (B3 true; B1/B2 unfalsifiable provenance,
explicitly out of repo reach); every load-bearing claim in the
document (D1–D22) is confirmed against code at its stated base, which
is still byte-identical code on current `main`; the central guarantee
analysis (§3.1) follows mechanically from verified code; the cited
attack tests are genuine adversary tests (§4); the pitfalls checklist
shows no FAIL (§5); CI is green on the pinned head (§6); and the
quarantine holds (no activation, no consensus surface, no mutation).

This pack does not declare QA-passed — Muse owns QA verdicts. The
recommendation above is input to that verdict. Merging remains
Antony's tap, per the PR body.

**Non-blocking follow-up fixes** (wording only; none required for
correctness, listed so a future touch-up can sweep them):

1. *(Nit, document §1.2/§2.2)* Replace “about 24 re-bindings” with
   “23 re-bindings succeed; the 24th is refused at the floor” to match
   `rebind` arithmetic exactly (D3).
2. *(Nit, document §1.2 table)* Qualify “regtest death drill” in the
   never-moved row to “(#509 drill harness; report NOT RUN LIVE in
   authoring session — see §3.3)” so the table cannot be read as live
   evidence (D20).
3. *(Nit, PR body hygiene, future PRs)* Cite job logs by a path inside
   the repo or omit the log reference, so B2-style claims are checkable
   from the PR alone.

No NEEDS-WORK items. If Muse prefers to hold the brief until the two
nits are swept, they are self-contained one-line edits to
`doc/mastercoin/design/DB1-OPTIONS-RESEARCH.md` on the #533 branch —
but they do not change any conclusion, and this pack recommends
against holding a correct brief for them.
