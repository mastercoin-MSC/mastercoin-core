# QA evidence pack — PR #543 (#306 holder-harm inventory)

- **Verdict:** **PASS** — the PR is docs-only and every substantive claim
  sampled in this review (in fact, every `file:line` citation in the
  inventory) resolves exactly against the code at its pinned base
  `53b1130583`, the harm count and rating split are arithmetically exact,
  and the "no production caller / fix branches unmerged" framing is
  verified by search. Two minor nits are recorded in §5; neither changes
  a rating, a code path, or the merge decision. One evidence limit is
  stated plainly: **no GitHub check-run result for the pinned head is
  present in this sandbox** (§4) — for a docs-only diff that touches no
  build input, that gap does not block the verdict.
- **Reviewer:** Muse lane (`muse-ember-1.1`), independent QA pack; did
  not author PR #543, its branch, or the inventory. Nothing was posted
  on PR #543; this file is the verdict of record for this job.
- **Job:** `20261219-1608-muse-mastercoin-543-qa-pack`.
- **Branch/workspace:** branch `muse/20261219-1608-543-qa-pack`; this
  file is the only change. Docs only — PR #543 and its branch were not
  modified.

---

## 1. Pinned head and diff

| Item | Value |
|---|---|
| PR | #543, `muse/20261219-1534-306-holder-harm` → `main`, opened by seat job `20261219-1534` |
| Pinned head (exact) | `0166e9db3ddf1f4b42d653059e150472cb128a6a` (`origin/muse/20261219-1534-306-holder-harm`) |
| Head subject | `docs(#306): holder-harm inventory for the merged shielded layer` |
| Head parent / PR base | `53b113058359c8475429d6c1fd13649643166210` (merge of PR #460) — confirmed as the exact single parent of the head |
| Commits in PR | 1 (single commit `0166e9db3d`, DCO `Signed-off-by` present) |
| Diff (base → head) | 1 file, **+456 / −0**: `doc/mastercoin/evidence/306-HOLDER-HARM-INVENTORY.md` only |

Change set by area (complete):

| Area | Files |
|---|---|
| Docs — evidence inventory | `doc/mastercoin/evidence/306-HOLDER-HARM-INVENTORY.md` (+456) |
| `src/` (L1 consensus/wallet) | — none |
| `rust/` (wire/shielded crates, daemons) | — none |
| `contrib/` (PoC, tools) | — none |
| Tests (unit/functional/adversarial) | — none added, none changed |
| CI/release configuration | — none |

The commit message's "Docs only; no code changed" claim is exact
(`git diff --numstat origin/main...<head>` = `456 0` on the one doc
file). The PR had not merged at fetch time: `origin/main` (`39a1c6d154`)
does not contain `0166e9db3d`, and no merge commit for it exists in the
fetched refs. This pack is therefore a pre-merge verdict, not a
retrospective one. Between the PR base (`53b1130583`) and fetched
`origin/main` (`39a1c6d154`), none of the inventory's cited source files
changed (`git diff --stat 53b1130583 origin/main` over `force_exit.rs`,
`exit_l1.rs`, `shielded_v3.rs`, `shielded_v3_settlement.rs`,
`pool_server.rs`, `l1_bridge.rs`, `wallet_daemon.rs` is empty), so every
citation below is exact both at the PR base and on `main` today.

**PR-body evidence limit.** This sandbox cannot reach `github.com`, so
the PR body's literal text could not be read here. Claim verification
in §2 covers (a) every substantive claim in the head commit message,
which enumerates the same claims the seat job filed (42 harms, 5/23/14,
scope files, residual gates, UNVERIFIED rule, docs-only), and (b) the
inventory document itself, claim by claim. If the live PR body asserts
anything beyond the commit message and the document, that residue is
**UNVERIFIED** from this sandbox and must be eyeballed on GitHub before
merge. Nothing in the commit message or the document contradicts the
code (see §2), so the risk from that residue is low but real.

---

## 2. Claim-by-claim verification against the code

All line numbers below were read at base `53b1130583` (identical on
fetched `origin/main` for every cited file, per §1). "Verified" means
the cited lines at the base commit show the mechanism the inventory
describes.

### 2.1 Commit-message claims

| # | Claim | Verdict | Evidence |
|---|---|---|---|
| C1 | Docs only; no code changed | **Verified** | §1 diff: 1 doc file, +456/−0 |
| C2 | Inventory states the layer "as merged on `main` at `53b1130583`", spanning `force_exit`/`exit_l1` (PR #416/#495), v3 settlement (PR #340), pooled M2 daemons | **Verified** | Head parent is exactly `53b1130583`; all named files exist at base (`force_exit.rs`, `exit_l1.rs`, `shielded_v3.rs`, `shielded_v3_settlement.rs`, `pool_server.rs`, `l1_bridge.rs`, `wallet_daemon.rs`, `operator.rs`, `wal.rs`, `shielded_m2.rs`); merge commits for #416/#495/#340 are ancestors of the base |
| C3 | 42 harms, rated 5 prevented / 23 partially mitigated / 14 open | **Verified** | Headings G1–G22, V23–V32, P33–P42 sequential with no gaps (42). Prevented: G1, G9, G17, V31, V32 (5). Open: G5, G10, G11, G14, G16, G19, G20, V23, V24, V29, P33, P34, P35, P37 (14). Remainder 23 partial |
| C4 | Each harm carries scenario, permitting/preventing `file:line`, rating, residual gate | **Verified** | All 42 entries follow the pattern; gates named are #482, #483, rotation re-binding, exit-wallet wiring (plus explicitly "none named" rows) |
| C5 | Unverified claims are marked UNVERIFIED | **Verified, with one nit** | `UNVERIFIED` tags present in G8, V25, P37 and the cross-cutting list. Nit: G15's history claim ("flagged at PR #495 merge") is asserted without a tag — see §5 |
| C6 | `force_exit`/`exit_l1` and the v3 registry have no production caller in any `src/bin` daemon on `main` | **Verified** | `git grep` at base over all `src/bin/` trees: zero hits for `force_exit`/`exit_l1`/`settle_bundle`/`SettlementRegistryV3`; the only non-test referrer is `exit_l1.rs`'s own `use crate::force_exit`. `wallet_verify_vault`/`accept_note` likewise have no caller in bins, `wallet_daemon.rs`, `pool_server.rs` or `l1_bridge.rs` |
| C7 | Fix commits for #482/#483/rotation/exit-wallet exist on unmerged branches and are not counted as mitigations | **Verified** | Branches `muse/20261219-1144-482-wots-leaf-reuse` (`2a5d828085`), `muse/20261219-1143-483-deposit-binding` (`54a730c67a`), `…-1531-306-rotation-rebinding`, `…-1532-306-exit-wallet-l1` exist in fetched refs; `git merge-base --is-ancestor <branch> 53b1130583` fails (exit 1) for #482/#483 — correctly excluded |
| C8 | Three most serious open harms are P33, V24 (#483), G11 | **Verified as stated** | Each mechanism confirmed in §2.2; the ranking is the inventory's judgment, honestly framed (V24 notes its own blast-radius bound; P33 is the only one affecting the shipped daemons today) |

### 2.2 Inventory mechanisms — decisive citations (all at base `53b1130583`)

**G layer (`force_exit.rs` / `exit_l1.rs`).** Constants:
`DENOMINATIONS_SATS=[10_000, 100_000, 1_000_000, 10_000_000]`
(`force_exit.rs:93`),
`CLTV_INITIAL_DELAY=26_208` (`:94`), `CPFP_ANCHOR_SATS=1_000` (`:98`),
`ROTATION_CONFIRMATIONS=6` (`:100`).

- **G1 Prevented** — two-path script, holder mandatory on both:
  cooperative `holder CHECKSIGVERIFY + 2-of-3` then unilateral
  `CLTV + SHA256 preimage + holder CHECKSIG`
  (`force_exit.rs:399-421`); modelled check refuses `OperatorOnly`
  (`:484-507`, `OperatorOnlyPath` at `:506`). Exact.
- **G2 Partial** — exact byte-equality refusal in `wallet_verify_vault`
  (`:439-460`, `ScriptMismatch` at `:447-453`); `accept_note` requires
  script+binding+unspent (`:1149-1176`). "No daemon calls them" per C6.
- **G5 Open** — `bind` refuses second note/vault binding with
  `DoubleClaim` (`:958-985`, checks at `:968-977`); no `rotate` method;
  `plan_rotation` returns only `{old_outpoint,new_outpoint,new_vault}`
  (`:763-771`); new vault fails at `bound_note_for_vault` (`:1323-1325`).
- **G6 Partial** — `IntraEpochMaliceUncovered` (`:734-754`);
  `verify_rotation_outputs` forces expected recipient (`:801-834`).
- **G7 Partial** — `rebind` fails closed `CltvScheduleExhausted`
  (`:371-394`). Nit: exact successful rebind count is 23, not ~24 (§5).
- **G8 Partial** — pair-derived nullifier (`:518-524`) + note-keyed
  exclusion `mark_spent` (`:1276-1292`) + `bind` (`:971-977`).
- **G9 Prevented** — no-evidence import ignored (`:1313-1320`); evidence
  must match bound pair exactly (`:1323-1336`). Exact.
- **G10 Open** — evidence fields public (`:1205-1209`);
  `from_confirmed_tx` trusts descriptor (`:1213-1219`);
  `import_scanned_exit` only re-checks block hash at height, never
  re-fetches/re-verifies inclusion (`exit_l1.rs:932-961`); module doc
  flags the residual itself (`exit_l1.rs:38-42`). Exact — this is the
  inventory faithfully reporting the code's own stated residue.
- **G11 Open** — signatures "modelled as possession of the attesting
  keys" (`:1046-1052`); `wallet_verify_binding` counts distinct listed
  keys, verifies no signature (`:1093-1100`). Contrast verified:
  `operator.rs:59-84` does real `verify_schnorr` over the checkpoint
  context. (Inventory's `:1059-1069` cites the constructor; the counted
  check at `:1093-1100` is also cited. Fair.)
- **G14 Open** — `ExitPackage` holds the 32-byte preimage (`:526-535`);
  seed-derived preimage only in planning helper (`:686`). Exact.
- **G15/G16** — fee `180 × max(rate,1)` (`:599-605`); serializer strict
  1-in/3-out (`exit_l1.rs:343-366`), computes `vsize` after signing,
  never reconciles fee-to-vsize (`:383-399`); dust `<546` refused
  (`exit_l1.rs:296-298`, `:506-508`); zero payout refused
  (`force_exit.rs:607-610`). G16 threshold arithmetic checks:
  `(10_000−1_000)/180 = 50` sat/vB exactly as stated.
- **G17 Prevented**, **G18 Partial** (remainder disclosed
  `:644-668`), **G19 Open** (synthetic funding hash `:695-696`),
  **G20 Open** (serializer unilateral-only `exit_l1.rs:317-403`;
  rotation planner-only `:763-790`), **G21 Partial** (scanner requires
  caller `min_confirmations ≥ 1`, `exit_l1.rs:857-897`; import re-checks
  chain `exit_l1.rs:946-960`; nothing enforces 6), **G22 Partial**
  (batch `:99`, P2WSH hash-hiding `:200-206`) — all exact as cited.
  G3's Track B citation also verified: `FORCE-EXIT.md` §10.8 is headed
  "Track B verdict: DEFER".

**V layer (`shielded_v3.rs` / `shielded_v3_settlement.rs`).**

- **V23 Open (#482)** — `rollback_to` clears `used_leaves` and rebuilds
  only from the surviving journal (`shielded_v3_settlement.rs:236-272`),
  so the leaf check (`:181-186`) passes for a different bundle reusing
  the leaf; the "identical bundle only" rule is doc-only
  (`:41-43`). Exact.
- **V24 Open (#483)** — `L1DepositId` is `(txid, vout)` only
  (`shielded_v3.rs:285-289`); `public_deposit_amount` is
  spender-supplied up to the `i64::MAX` bound (`:687-692`); a
  deposit-only bundle needs no signature and no L1 lookup through
  `verify_for_settlement`/`settle_bundle` (`shielded_v3_settlement.rs:479-506`,
  anchor check skipped for empty inputs at `:169`).
  Corroborated by the merged audit R2
  (`doc/mastercoin/rereview/SETTLEMENT-340-FIX-AUDIT.md:216-223`:
  "could therefore claim `public_deposit_amount` up to `i64::MAX` and
  mint that much shielded value"). Framing note (§5): the audit rates
  this Low/informational scope boundary; the inventory rates it Open
  at layer level while disclosing the no-caller bound. The mechanism
  is identical either way.
- **V25/V26 Partial** — rebuild clears then re-inserts from journal
  (`:245-269`); single-use checks sound while the journal stands
  (`:172-176`, `:220-222`). Exact.
- **V27 Partial** — `from_bytes` accepts journal commitments as
  accepted anchors without re-deriving sighashes (`:442-457`); caps/
  dedup reject hostile snapshots (`:347-395`, `:419-441`). Exact.
- **V28 Partial** — public-authorization scope limit documented
  (`shielded_v3.rs:805-812`); settlement entry refuses public-only
  paths (`shielded_v3_settlement.rs:479-506`). Exact.
- **V29 Open (minor)** — `validate()` bounds amount above, never
  refuses zero (`shielded_v3.rs:204-232`). Exact.
- **V30 Partial** — `2^20` leaves (`shielded_v3.rs:42`), append fails
  at capacity (`:402-405`), `record_bundle` stages atomically
  (`shielded_v3_settlement.rs:193-202`). Exact.
- **V31 Prevented** — `u128` accumulation, `i64::MAX` total cap, exact
  equality (`shielded_v3.rs:856-895`); per-note cap (`:166-170`). Exact.
- **V32 Prevented** — network mismatch refused
  (`shielded_v3_settlement.rs:166-168`); network byte in sighash
  (`shielded_v3.rs:773`). Exact.

**P layer (pooled M2 daemons).**

- **P33 Open** — pool verifies exits only for conservation
  (`shielded_m2.rs:690-696`) and `pool_server.rs` never reads
  `tx.exits` to queue a peg-out (zero hits at base; transfer apply at
  `pool_server.rs:341ff` appends note outputs only); wallet exposes
  only in-pool sends (`wallet_daemon.rs:917-976`; whole-file search
  finds no peg-out surface — only `/wallet/pegin-payload`); bridge
  `watch` only scans/mints peg-ins
  (`mastercoin-shielded-bridge.rs:286`); `queue_pegout*` /
  `flush_pegouts*` callers at base are tests only
  (`adversarial_fuzz_harness.rs`, `bridge_durable_state_e2e.rs`,
  `native_btc_sbtc_bridge_e2e.rs`, `privacy_full_stack_e2e.rs`). Exact.
- **P34 Open** — dequeue + persist before broadcast
  (`l1_bridge.rs:747-771`), sequential `?` sends (`:792-802`), `sent`
  list lost on `Err` (`:789-806`), frozen exits returned `blocked`,
  never re-queued (`:754-755`). Exact.
- **P35 Open** — `queue_pegout`/`queue_pegout_at_epoch` discard
  `save_state` errors (`:717-737`, `let _ =` at `:719`, `:736`). Exact.
- **P36 Partial** — POST-then-save windows (`:651-662`, `:693-704`);
  pool appends without dedup (`pool_server.rs:306-337`, on-curve check
  only at `:313-317`). Exact.
- **P37 Open** — unregistered sender skipped (`:636-638`), cursor
  advances past the height (`:707-710`); BTC intents keyed by exact
  address string (`:673-675`). Exact; format/case residue correctly
  tagged UNVERIFIED.
- **P38 Partial** — `rollback_to_height` never purges `minted_txids`
  (`:534-545`); walk-back detection (`:572-588`) bounded by 2,048-height
  pruning (`:500-508`; constant at `:321`); never mints below
  `max(1, min_confirmations)` (`:604-611`). Exact.
- **P39 Partial** — `POST /v2/pegin` bearer-gated
  (`pool_server.rs:1429`, `check_bearer` at `:1001`); pool checks
  on-curve only (`:313-317`). Exact.
- **P40 Partial** — no `--operator` ⇒ `coordinator = None`
  (`mastercoin-shielded-pool.rs:381-390`); `flush_epoch` then commits
  `attestations: Default::default()` (`pool_server.rs:475-480`). Exact.
- **P41 Partial** — `ingest_opreturn_payload` accepts any decodable
  payload (`l1_bridge.rs:1742-1755`); pool tag is a public truncated
  SHA-256 (`wal.rs:26-35`); no daemon caller found at base. Exact.
- **P42 Partial (minor)** — `saturating_add` balances
  (`wallet_daemon.rs:723`, `:737`). Exact.

**Tests added by this PR.** None. The PR diff contains no test file,
so the "canonical attack per test" exercise is empty by construction:
there is no new test that merely feeds invalid inputs, and no attack
test to credit either. Existing adversarial harnesses cited above
(e.g. `shielded_v3_settlement_adversarial.rs`,
`adversarial_fuzz_harness.rs`) predate the PR, are untouched by it,
and were used by this review only as caller evidence (C6/P33). A
docs-only inventory neither needs nor may claim attack-test coverage;
checklist item A is handled on that basis in §3.

---

## 3. SECURITY-CHECKLIST run (`SECURITY-CHECKLIST.md`, Antony 2026-12-16)

Verdicts apply to **this change set** (one markdown file, no code). The
"underlying `main`" column records what the inventory proves about the
merged code, so a FAIL there is pre-existing on `main` and gated by the
named follow-ups — it is not introduced by PR #543.

| Item | PR #543 | Underlying `main` (per inventory, verified §2) | Reason |
|---|---|---|---|
| A. Attack tests | **N/A** | — | Docs-only PR touches no funds/consensus/bridge/shielded code and adds no tests; A binds code PRs. Inventory describes attacks but claims no test coverage |
| B1. Address balances, OP_CSV vs absolute CLTV | **N/A** | Vault layer uses absolute CLTV heights (`force_exit.rs:411-412`, `:493-496`) — no OP_CSV refund path claimed | No code changed; inventory's G1/G3 treatment consistent |
| B2. Destination address types (P2PKH/P2SH, reject Exodus/lock/empty) | **N/A** | Exit serializer refuses non-standard payout/anchor scripts (`exit_l1.rs:325-330`) | No code changed |
| B3. Reorgs/rollbacks fail closed | **N/A** | **FAIL on `main`** — V23 Open (#482), V25/V26 Partial, P38 Partial | Inventory correctly reports the failures; fix gated to #482/bridge hardening, not this PR |
| B4. Replay / single use | **N/A** | **FAIL on `main`** — V23/V25 (leaf/deposit resurrection after rollback) | Correctly reported; gated to #482 |
| B5. Nullifiers/seeds bound to note | **N/A** | PARTIAL — pair-derived nullifiers + note-keyed exclusion (G8); bare-nullifier burn prevented (G9) | No code changed |
| B6. Anchors checked against real tree/roots | **N/A** | **FAIL on `main`** — V27 forged snapshot, P41 forged `MSC1` roots, G11 forged checkpoints | Correctly reported; G11 gated to exit-wallet wiring |
| B7. Network binding | **N/A** | PASS in v3 layer (V32 Prevented) | No code changed |
| B8. Untrusted counts capped before allocating | **N/A** | PASS for v3 snapshots (V27 caps verified at `shielded_v3_settlement.rs:347-395`) | No code changed |
| B9. Crash consistency (persist before broadcast, fail closed) | **N/A** | **FAIL on `main`** — P34 drop-on-error, P35 ignored save errors, P36 double-mint window | Correctly reported as Open/Partial; latent today via P33 |
| B10. Bounds (overflow, zero, `i64::MAX`, literal boundary tests) | **N/A** | PARTIAL — conservation prevented (V31); zero-amount open (V29); fee-boundary open (G16) | No code changed; no boundary tests added or claimed |
| B11. Exact script encodings / pinned preimage sizes | **N/A** | PASS for canonical vault script (G1/G2 exact-equality, preimage 32 B at `force_exit.rs:102`) | No code changed |
| B12. Mutation check (deleting a check fails a test) | **N/A** | — | No code or tests changed; nothing to mutate |
| C. No audit claims in PR text | **PASS** | — | Commit message and inventory claim no audit/red-team results; they enumerate code checks and tag unverified residues UNVERIFIED. Sole nit: G15's untagged PR-#495 history claim (§5) — a provenance gap, not an audit claim |

No item FAILs **for this change set**. The FAILs above are findings
about merged code that the inventory exists to surface; merging the
inventory neither creates nor hides them, and each carries its gate.

---

## 4. CI state for the pinned head

**What could not be verified locally:** this sandbox cannot reach
`github.com` (no `gh`, no fetch), and local refs carry no check-run
records. Whether any check actually ran, passed, or is pending on
`0166e9db3d` is therefore **UNVERIFIED here** and must be read on
GitHub. What local refs do establish is the trigger surface at the PR
base (`53b1130583`):

| Workflow | Trigger at base | Expected on this diff |
|---|---|---|
| Rust Crates CI (`.github/workflows/rust-crates.yml:6-15`) | PR paths: `rust/**`, `contrib/mastercoin/poc-rs/**`, workflow file | **Not triggered** — diff is `doc/**` only |
| Linux CI (`.github/workflows/linux-ci.yml:16-23`) | PR paths: `src/**`, `test/**`, build files | **Not triggered** |
| Shielded Layer CI (`.github/workflows/shielded-ci.yml`) | `pull_request:` unfiltered | **Triggered** — poc-rs unit tests, Python M1–M8 + tools suites, bench sanity; none consume `doc/mastercoin/evidence/`, so expected green, but the run itself is unverified locally |
| GUI / Guix / Release workflows | No PR trigger matching this diff (push/release-oriented at base) | **Not triggered** |

Net: at most one workflow (Shielded Layer CI) is expected to have run;
its result cannot be confirmed from this sandbox. Because the diff
touches no build input of any suite, a red result there would indicate
pre-existing `main` breakage rather than a PR #543 regression — but
that inference must not substitute for reading the actual run on
GitHub before merge.

---

## 5. Findings, nits, and verdict

**Blocking findings: none.** Every citation checked (~90 ranges across
all 42 harms) is exact at the base; the counts, scope, no-caller and
unmerged-fix framing, and all five "Prevented" ratings hold. The 14
Open harms are accurately reported failures of merged code with named
gates — they are the inventory's subject matter, not defects in the PR.

Non-blocking nits (exact follow-up fixes, each job-sized; none gates
this merge):

1. **G7 off-by-one wording.** With `CLTV_INITIAL_DELAY=26_208`,
   `CLTV_DECREMENT_STEP=1_008`, floor `2_016` (`force_exit.rs:94-96`)
   and refusal at `next <= floor` (`:382-384`), exactly **23** rebinds
   succeed; the 24th lands on the floor and is refused. Fix: change
   G7's "~24 re-bindings" to "23 successful rebinds (the 24th is
   refused at the floor)". One-line docs edit on the PR branch.
2. **G15 untagged history claim.** "Already flagged at PR #495 merge
   and not fixed there" is consistent with the code state at base
   (180-vB assumption present, no reconciliation) but its provenance
   (which #495 thread/commit) is not cited and not tagged UNVERIFIED,
   unlike the inventory's other residues. Fix: cite the PR #495
   thread or tag the clause UNVERIFIED. One-line docs edit.
3. **V24 severity framing vs merged audit.** The inventory ranks V24
   among the three most serious open harms; the merged R2 audit rates
   the same mechanism Low/informational as a module scope boundary.
   Both agree on the mechanism and the inventory discloses the
   no-production-caller bound, so this is a framing difference, not an
   error. Optional fix: add one sentence to V24 acknowledging the R2
   rating and stating the layer-level basis for the higher ranking.

**Recommended verdict: PASS.** Merge may proceed on green-suite + QA
terms for a docs-only PR (the Shielded Layer CI run and the live PR
body text should still be eyeballed on GitHub, per §1/§4 — that is
final pre-merge hygiene, not a defect in the change). The three nits
above can ride a later docs touch; none changes a rating or a gate.

**Most important finding of this review:** the inventory's central
framing is verified and matters — on `main` today, pooled-note holders
have **no working peg-out path in any shipped daemon** (P33:
`queue_pegout*`/`flush_pegouts*` have test-only callers, the pool never
queues exits, the wallet exposes no peg-out), and the force-exit layer
that would fix it is library-only with modelled-not-real checkpoint
signatures (G11). PR #543 documents that honestly; the follow-up work
it gates on (exit-wallet wiring first) is where holder safety will
actually be decided.




