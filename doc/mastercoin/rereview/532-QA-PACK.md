# QA evidence pack — PR #532 (HTLC refund mainnet destination rule, #382)

- **Verdict:** **PASS (recommended)** — every substantive claim in the PR body
  checks out against the pinned code, the underlying `omnicored` premise is
  verified in this repo's own consensus source (§3, C1), the claimed
  `27 passed` reproduced locally at the pinned head (§6), and three deliberate
  mutations of the new guard were all caught by the new tests (§6). One
  pre-existing, out-of-scope limitation is flagged prominently so the verdict
  is not over-read: on current mainnet parameters `omnicored` also refuses the
  P2TR lock *input* of this leg, so `OmniPropertyLeg` spends are not yet
  mainnet-visible end to end — that is the #353 P2SH leg's job on
  `feat/swap-omni-p2sh-leg-b`, not a defect in this diff (§5, O1).
- **Reviewer:** Muse lane (`muse-ember-1.1`), independent QA pack; did not
  author PR #532, its branch, or any file it changes. Nothing was posted on
  PR #532; this file is the evidence of record for this job. Muse owns the
  QA verdict; this pack recommends.
- **Job:** `20261219-1650-muse-mastercoin-532-qa-pack`.
- **Branch/workspace:** branch `muse/20261219-1650-muse-mastercoin-532-qa-pack`
  (from `origin/main` `39a1c6d1544f`); this file is the only change. Docs only —
  PR #532 and its branch were not modified.
- **Quarantine honoured:** no EVM/Arbitrum, no QSB mainnet activation, no #38,
  no #294, no #306 covenants touched or assessed. Mainnet witness activation
  remains `NEVER_ACTIVATED_BLOCK` (§3) — this pack verified that constant, it
  did not propose changing it.

---

## 1. Pinned head and change set

| Item | Value |
|---|---|
| PR | #532, `muse/20261219-1448-382-htlc-refund-dest` → `main`, draft, OPEN |
| Pinned head (exact) | `e73eb9c5a0a1ecaa53a1effe8a4c0ac7dd2bb09c` |
| Head identity (3 routes agree) | `refs/pull/532/head`, `origin/muse/20261219-1448-382-htlc-refund-dest`, and GitHub `headRefOid` all `e73eb9c5…` |
| PR base | `53b113058359c8475429d6c1fd13649643166210` (ancestor of fetched `origin/main` `39a1c6d1544f59f6279cd823ffbdcb9e48ab308b`; merge-base confirmed) |
| Commits in PR | 1 (`e73eb9c5`, DCO `Signed-off-by` present) |
| Additions/deletions | **+334 / −0** across 3 files (identical measured against PR base and against current `origin/main`) |

Files by area (all in `rust/crates/mastercoin-swap/`):

| File | Change | Area |
|---|---|---|
| `src/dest_rule.rs` | **new, +188** | destination classifier + mainnet validator + 4 unit tests |
| `src/omni_leg.rs` | +145 / −0 | validation calls in claim/refund templates + 3 integration tests |
| `src/lib.rs` | +1 | `pub mod dest_rule;` (line 16 at head) |

No other crate, no C++ (`src/omnicore`), no CI config, and no BTC-only leg
(`taproot_leg.rs`, `utxo_leg.rs`) is touched. All tests below were run in a
scratch worktree at the pinned head (`../scratch532`), never on the QA branch
checkout; mutations were reverted there and the scratch tree ended clean.

## 2. Claims checked

Each substantive PR-body claim is checked against the pinned head. Line
numbers are at `e73eb9c5` unless marked `origin/main`.

| # | PR-body claim | Verdict | Evidence |
|---|---|---|---|
| C1 | Mainnet `omnicored` ignores witness outputs; a SegWit/Taproot refund strands tokens at the lock while BTC reaches the maker | **True** | `src/omnicore/rules.cpp:250-251` (origin/main): mainnet `WITNESS_V0_BLOCK = WITNESS_V1_BLOCK = NEVER_ACTIVATED_BLOCK`; `IsAllowedOutputType` (`rules.cpp:579ff`) therefore never allows witness outputs on mainnet, and the parser skips them (`src/omnicore/omnicore.cpp:1013`). Refund template has exactly one non-`OP_RETURN` output (`omni_leg.rs:176-185`), so a witness refund dest leaves no selectable reference (§3). |
| C2 | New `dest_rule` module classifies P2PKH/P2SH/P2WPKH/P2WSH/P2TR/Other | **True** | `dest_rule.rs:23-36` (enum), `:55-64` (exact full-length opcode patterns). |
| C3 | On mainnet only P2PKH/P2SH accepted; testnet/signet/regtest unrestricted | **True** | `dest_rule.rs:75-95`: non-mainnet returns `Ok` at `:80-82`; mainnet accepts only `is_mainnet_omni_recognised()` (`:40-42`, `:84-86`), refuses witness *and* `Other` fail-closed with `InvalidProof` (`:87-94`). Matches consensus params: testnet/signet/regtest set `WITNESS_*_BLOCK = 0` (`rules.cpp:309-310, 366-367, 421-422`). |
| C4 | `refund_tx_template` refuses mainnet witness/Taproot refund dest before signing, so `build_refund` is covered | **True** | Check is first statement of `refund_tx_template` (`omni_leg.rs:149-157`). `build_refund` (`:295-316`) calls `refund_sighash()` (`:299` → template at `:192`) *before* `bip340_sign` (`:301`), and re-calls the template (`:307`). |
| C5 | Taker claim dest gets the same check; maker BTC change in a claim stays exempt | **True** | Claim check at `omni_leg.rs:81-91` on `claim_dest_script_pubkey` only. Change output reuses `refund_dest_script_pubkey` unchecked (`:108-118`) and is placed before the taker output (`:120-123`), so the highest-vout reference rule still selects the taker. |
| C6 | Scope: #353/#379 P2SH spends live on `feat/swap-omni-p2sh-leg-b` (fixed by PR #394), not on `main`; BTC-only legs untouched | **True** | `OmniP2shSpend` absent on `origin/main` (`git grep` empty); feat branch tip `f2c05f9b…` carries `omni_p2sh_spend.rs` with its own mainnet rule (`omni_p2sh_spend.rs:326,333,341`); PR #394 merged into `feat/swap-omni-p2sh-leg-b` 2026-12-18; PR #379's base is the same feat branch. Diffstat (§1) touches no BTC-only leg; `taproot_leg.rs:230-295` templates carry no Omni payload (single BTC output, no `OP_RETURN` send). |
| C7 | Tests: classifier vectors, mainnet accept/reject, non-mainnet unrestricted; omni_leg template + signed refund, claim rule + witness-change exemption; `27 passed` | **True** | Test bodies at `dest_rule.rs:134-187`, `omni_leg.rs:533-583`. Suite reproduced locally: **27 passed, 0 failed** (§6). Per-test attack naming in §4. |

One wording nuance on C5: at the PR base (`53b11305`) `omni_leg.rs` had *no*
destination validation at all (`git grep` empty), so the claim-side check is
new in this PR for this leg — exactly as the body says ("gets the same
check"). Early rejection is a bonus: `verify_lock` reaches the claim template
via `claim_sighash` (`omni_leg.rs:225`, `:139`), so a mainnet witness claim
dest fails at lock verification, not only at claim time.

## 3. Why the premise holds (checked in `omnicored` source, `origin/main`)

- Mainnet parameters never activate witness outputs:
  `WITNESS_V0_BLOCK = NEVER_ACTIVATED_BLOCK` and
  `WITNESS_V1_BLOCK = NEVER_ACTIVATED_BLOCK`
  (`src/omnicore/rules.cpp:250-251`, comment at `:249`).
  `IsAllowedOutputType` (`rules.cpp:579ff`) gates P2WPKH/P2WSH on
  `WITNESS_V0_BLOCK <= nBlock` and P2TR on `WITNESS_V1_BLOCK <= nBlock`, so
  both are false at every mainnet height. Testnet/signet/regtest set both to
  `0` (`rules.cpp:309-310, 366-367, 421-422`), which is why the PR's
  network-based exemption matches consensus exactly.
- The Class B/C parser (`src/omnicore/omnicore.cpp:1126ff`) only ever selects
  a reference from outputs that survived the `IsAllowedOutputType` filter
  (`:1010-1016`). A refund whose sole non-`OP_RETURN` output
  (`omni_leg.rs:176-185`) is P2WPKH/P2WSH/P2TR therefore yields no reference:
  tokens stay at the lock address while the BTC output still pays the maker.
  For a claim, a witness taker output is likewise invisible and the maker's
  P2PKH/P2SH change (when present) becomes the highest selectable candidate —
  the misroute the claim-side check prevents.
- The classifier's byte patterns are the exact scripts the wire helpers emit
  (`rust/crates/mastercoin-wire/src/script.rs:32-85`: P2PKH 25 B, P2SH 23 B,
  P2WPKH 22 B, P2WSH/P2TR 34 B), and each pattern additionally guards on full
  length (`dest_rule.rs:57-62`), so truncated/extended look-alikes fall to
  `Other` and are refused on mainnet.

### Bypass hunt (negative results matter)

- Only two production call sites exist: claim template (`omni_leg.rs:87-91`)
  and refund template (`:154-157`). `validate_omni*` appears nowhere else in
  the crate outside `dest_rule.rs` itself.
- Every signing path funnels through a template: `build_refund`
  (`:295-316`), `claim_with_secret` (`:244-266`, via `claim_sighash` `:252`
  and template `:260`), `refund_sighash` (`:191-198`), `verify_lock`
  (`:218-242`). There is no path that signs an `OmniPropertyLeg` transaction
  without re-running the check at signing time.
- `SimpleSend` construction exists only in `omni_leg.rs` (plus a doc comment
  in `live.rs:539`). Journal resume rebuilds the leg from stored dests
  (`live.rs:509-530`) with no validation at construction — but templates
  re-validate on first use, so a pre-PR mainnet witness journal now fails
  closed with `InvalidProof` instead of building a stranding refund. Empty
  stored dests (`live.rs:500-501`) are likewise refused on mainnet (empty →
  `Other`); on non-mainnet they behave exactly as before this PR.
- Struct fields are `pub` (`omni_leg.rs:47-61`), so a caller *can* mutate
  dests or `descriptor.network` (`taproot_leg.rs:83`) after construction.
  This does not bypass the rule in practice: validation re-reads the live
  fields on every template call, and the claim adaptor pre-signature binds
  the sighash (hence the outputs) and is re-verified in `verify_lock`
  (`:226-235`). An actor able to mutate fields in-process already holds the
  maker keys. Recorded as observation O3, not a finding against this diff.

## 4. Tests — what each one actually exercises

Canonical failure for this PR: **mainnet token stranding/misroute** — a
token-carrying spend whose only Omni-recognised reference is missing (refund:
tokens stay at lock) or wrong (claim: maker's change output is credited).

| Test (pinned head) | Exercises | Attack test? |
|---|---|---|
| `dest_rule::test_classify_standard_dest_scripts` (`dest_rule.rs:135-146`) | Classifier on 5 standard scripts + empty/OP_RETURN/truncated inputs | No — unit vectors incl. invalid inputs; pins exact-encoding behaviour |
| `dest_rule::test_mainnet_accepts_p2pkh_and_p2sh_refund` (`:149-156`) | Mainnet accept path for refund + claim roles | No — availability regression guard (must not over-refuse) |
| `dest_rule::test_mainnet_rejects_witness_and_taproot_refund` (`:159-172`) | Mainnet refusal of P2WPKH/P2WSH/P2TR + fail-closed `Other` | **Yes, at unit level** — the stranding destination set fed to the validator |
| `dest_rule::test_non_mainnet_preserves_witness_refund` (`:175-187`) | Testnet/signet/regtest accept all 5 kinds | No — over-blocking regression guard |
| `omni_leg::test_mainnet_refund_destination_rule` (`omni_leg.rs:534-553`) | Template *and* signed `build_refund()` refusal for witness dests; accept + sign for P2PKH/P2SH | **Yes — the #382 attack test**: proves refusal happens before signing a refund that would strand tokens |
| `omni_leg::test_mainnet_claim_destination_rule_and_witness_change` (`:556-568`) | Claim template refusal for witness taker dests; witness BTC-only change does not block claim | **Yes** — claim misroute to maker change, plus exemption guard |
| `omni_leg::test_non_mainnet_refund_allows_witness_destinations` (`:571-583`) | All 5 kinds × 3 non-mainnet networks through the template | No — over-blocking regression guard |

Honest limits: no new test pushes a signed spend through `omnicored` or a
script interpreter (contrast the #379 execution suite on the feat branch), and
the witness-change case asserts only that the last output is the taker dest
(`omni_leg.rs:567`) rather than re-running the in-file
`resolve_omni_class_c_reference` mirror (`:329ff`, exercised for the Signet
legacy path at `:446-447`). The security property of *this* diff — refusal
before signing — is directly tested; the crediting consequence is verified by
source reading (§3), not execution. Follow-ups F2/F3 (§7) close both gaps
without blocking this PR.

Pre-existing tests unaffected: legacy helper uses Signet with P2TR dests
(`omni_leg.rs:353-359, 385-387`) and the `utxo_leg` session test uses a Signet
Omni leg (`utxo_leg.rs:573-574`) — both stay green under the new rule, as the
local run confirms.

## 5. Omni-pitfalls checklist

Verdicts are for this diff at the pinned head; "N/A" means the surface does
not exist in the change, with the reason stated.

| Pitfall | Verdict | Reason (evidence) |
|---|---|---|
| Balances belong to addresses, not coins / absolute CLTV | **N/A** | No balance accounting or CLTV is added or altered. The refund still uses the pre-existing BIP-68 *relative* CSV (`omni_leg.rs:173`, sequence = `descriptor.refund_blocks`, bounded `1..=65535` at `taproot_leg.rs:104-106`). Destination validation is a pure predicate on the recipient script. |
| Mainnet destinations P2PKH/P2SH only | **PASS** | `dest_rule.rs:75-95` enforced in both token-carrying templates (`omni_leg.rs:87-91`, `:154-157`); sole `SimpleSend` paths (§3 bypass hunt); mutations M1/M2 caught (§6). BTC-only change exemption is correct: change carries no tokens and is never the highest selectable candidate while the taker output follows it (`:108-123`). |
| Reorg rollback completeness | **N/A** | No chain-state handling in the diff. The check is a pure function of stored fields re-evaluated on every template build, including after journal rebuild (`live.rs:509-530`), so there is no cached "validated" state a reorg could stale. |
| Replay binding | **N/A** | No transaction, signature, or sighash format change. Sighashes still commit to the full template (`omni_leg.rs:138-145`, `:191-198`); validation only *rejects* some templates earlier. |
| Nullifier–note binding | **N/A** | No shielded/note/nullifier surface in the diff (3 files in `mastercoin-swap`, none shielded). |
| Anchor checks | **N/A** | No anchor/Merkle-root input is added or altered. (`descriptor.merkle_root` use in the refund sighash is pre-existing and untouched.) |
| Network binding | **PASS** | Gate keys on `descriptor.network` (`omni_leg.rs:88`, `:155`) — the same field `TaprootLockDescriptor::derive` uses to encode the lock address (`taproot_leg.rs:98ff`, field at `:83`), so address network and validation network cannot diverge through the constructor. Non-mainnet exemption mirrors consensus activation (`rules.cpp:309-310, 366-367, 421-422`). Caveat: the field is `pub` (pre-existing pattern) — see O3. |
| Capped counts before allocation | **PASS** | Classifier is a slice pattern-match with constant length guards (`dest_rule.rs:55-64`); no count-driven allocation is introduced anywhere in the diff. |
| Crash consistency | **N/A** | Nothing persisted. Resume path (`live.rs:509-530`) rebuilds from the journal and re-validates via templates on first use — strictly more fail-closed than before (§3). |
| Amount bounds | **PASS** | Untouched: dust/fee underfunding checks remain immediately after validation (`omni_leg.rs:92-100`, `:158-166`), including the checked `fee_sats` addition. Validation-first ordering changes only which error surfaces first for a doubly-invalid leg. |
| Exact script push encodings | **PASS** | Full-length opcode framing for all five kinds (`dest_rule.rs:57-62`) matches wire-helper output byte-for-byte (`mastercoin-wire/src/script.rs:32-85`); truncated look-alikes classify `Other` and fail closed on mainnet (test at `dest_rule.rs:144-145`; mutation M3). P2SH-wrapped witness correctly classifies as P2SH: `omnicored` credits the P2SH scriptPubKey itself, so accepting it is right. |
| Mutation check | **PASS** | Three mutations in scratch (§6): deleting the refund validation, accepting P2TR on mainnet, and dropping the P2TR length guard were each caught by the new tests. |

### Observations (none blocks this PR)

- **O1 — sender-side mainnet gating is pre-existing and out of scope.**
  `omnicored` also gates *inputs*: a spend of the P2TR lock `Q` fails sender
  extraction on mainnet (`IsAllowedInputType`, `rules.cpp:520ff`; caller
  returns `-109` at `omnicore.cpp:978`). So `OmniPropertyLeg` spends are
  invisible to mainnet `omnicored` today regardless of destination — the
  P2SH lock on `feat/swap-omni-p2sh-leg-b` (#353, rule fixed there by #394)
  is the end-to-end mainnet path. This PR neither claims nor delivers
  end-to-end mainnet functionality; its rule is correct and necessary for
  whichever lock type carries the tokens, and harmless before then. Muse
  should not read a PASS here as "Omni swaps work on mainnet".
- **O2 — two implementations will coexist after the feat-branch merge.**
  `dest_rule.rs` (this PR) and the inline rule in `omni_p2sh_spend.rs:326-341`
  (feat branch) state the same policy separately. Dedup at merge time (F1).
- **O3 — `pub` descriptor/leg fields** allow in-process mutation of dests and
  `network` after construction (§3). Pre-existing pattern across the crate;
  validation re-reads live fields per template call, so no stale-cache bypass
  exists. Hardening (private fields / validated constructors) is a crate-wide
  follow-up, not a #532 fix.

## 6. CI state and exactly what ran locally

**CI (GitHub API, not local refs):** at re-check time the pinned head
`e73eb9c5…` showed all 7 checks `COMPLETED / SUCCESS` — `build-and-test-qt`,
`Workspace (ubuntu-latest)`, `Workspace (windows-latest)`,
`Workspace (macos-latest)`, `shielded-tests`, `Shielded Layer poc-rs
(ubuntu-latest)`, `Shielded Layer poc-rs (windows-latest)` (Rust Crates /
Shielded / Qt workflows). **What could not be verified locally:** local git
refs carry no CI state whatsoever; check *conclusions* above come from the
GitHub API (`statusCheckRollup`), and individual job logs were not fetched or
audited. No claim is made here about log contents.

**Targeted runs on this Mac (scratch worktree at pinned head only; no full
suites, per seat rules):**

| Run | Command | Result |
|---|---|---|
| Baseline (PR's exact command) | `cargo test --manifest-path rust/Cargo.toml -p mastercoin-swap --lib` | **27 passed; 0 failed; 0 ignored** (1.61 s test time) — reproduces C7 exactly |
| M1: delete refund validation call in `refund_tx_template` | same command | FAILED as expected: `test_mainnet_refund_destination_rule` (26 passed, 1 failed) |
| M2: `is_mainnet_omni_recognised` also accepts `P2tr` | same command | FAILED as expected: 3 tests (dest_rule reject, omni refund, omni claim) |
| M3: drop P2TR length guard in classifier | same command | FAILED as expected: `test_classify_standard_dest_scripts` (26 passed, 1 failed) |
| Post-revert re-run | same command | **27 passed; 0 failed**; scratch `git status` clean |

Nothing else was executed: no workspace-wide `cargo test`, no functional
tests, no `omnicored` run. The crediting consequence in §3 rests on source
reading of `rules.cpp`/`omnicore.cpp` at `origin/main`, not on execution
against a node.

## 7. Recommended verdict and follow-ups

**PASS (recommended).** At pinned head `e73eb9c5…` PR #532 does exactly what
its body claims, no more: it closes the #382 destination gap on the token-
carrying paths that exist on `main` (refund + claim), fail-closed, before
signing, with the BTC-only exemption correctly scoped. The premise is proven
in-repo (§3), tests reproduce and kill mutations (§4, §6), and GitHub CI is
green on the head (§6). Observations O1–O3 are pre-existing or merge-time
concerns; none is a defect in this diff.

Non-blocking follow-ups, each self-contained and job-sized:

- **F1 (at feat-branch merge):** reconcile the duplicate mainnet-destination
  rule — `dest_rule.rs` (this PR) vs inline checks in
  `omni_p2sh_spend.rs:326-341` — into one implementation, and remove
  `#[ignore]` from `test_mainnet_maker_witness_destination_refused` in the
  #379 execution suite with the suite green. Also revisit whether #532's
  "Closes #382" should close on merge or only once the feat branch lands.
- **F2 (hardening):** add execution-level coverage mirroring the #379
  harness — run signed claim/refund spends through a script interpreter plus
  an `omnicored` crediting model and assert the credited address (or refusal)
  for mainnet witness-destination cases.
- **F3 (trivial):** in `test_mainnet_claim_destination_rule_and_witness_change`
  (`omni_leg.rs:556-568`), additionally assert via
  `resolve_omni_class_c_reference` (`:329ff`) that the reference resolves to
  the taker dest when the maker change is a witness script.
- **F4 (separate issue, #353 umbrella):** track sender-side mainnet gating
  (O1) explicitly — confirm no mainnet deployment of `OmniPropertyLeg` until
  the P2SH leg merges, so the destination rule is not mistaken for end-to-end
  mainnet readiness.
