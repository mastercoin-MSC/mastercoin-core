# #592 refreshed holder-harm inventory — fix-scoping pack for the items still open

**What this pack is.** A docs-only fix-scoping pack. It reads the refreshed
holder-harm inventory in PR #592 at its pinned head, takes every item that
inventory lists as still open, checks whether PR #613, PR #626 or the PR #653
scoping pack already covers it, and scopes the smallest fix for each item that
none of those three covers: severity and holder-harm mechanism, affected code
at current `main` with `file:line`, the fix shape, the canonical attack test
the fix must ship with, and an estimated size (S/M/L). It ends with a
recommended filing order. It changes no code, changes no activation
parameter, and declares no QA verdict (Muse owns verdicts). It makes no audit
claim: it reports which checks and tests exist in code, nothing more.

**Build/test honesty.** NOT BUILT and NOT TESTED by this job. Docs only; no
test was executed. Every citation below was read at the pinned refs in §1 on
this checkout. Where a test is named as existing, it was read in source, not
run.

---

## 1. Pins, provenance, and how "listed as still open" was enumerated

All refs were re-pinned from a fresh fetch of `origin` in this workspace
(20 Dec 2026). PR states below were re-checked against GitHub at pin time.

| Ref | Commit | What it is |
|---|---|---|
| `origin/main` (this branch's base) | `084df34991e1f84fb86fc325f4e3667ef629813e` | Current main; also the PR #543 merge commit and the base PR #592 refreshed against |
| PR #592 head (source inventory) | `266b1ace7d78e83638c389dd3a16b7223e0a4d86` on `muse/20261219-1932-480-holder-harm-refresh` | Draft, OPEN. Adds `doc/mastercoin/design/HOLDER-HARM.md` (the refreshed inventory, 350 lines) |
| PR #613 head | `c09720581d9e42e6d17b20b35f7549e1000a3135` | Draft, OPEN. Two commits: C30 Schnorr attestations, C8 frozen peg-outs |
| PR #626 head | `bdb974f5c5b8a140502c2444dff65143a518daab` | Draft, OPEN. Three commits: C30, C8, C1/C6. Superset stack of #613 |
| PR #653 head (scoping pack) | `97b5293b93953d68397d9a000d040b1abe8d6222` | Draft, OPEN. Adds `doc/mastercoin/rereview/306-CENSUS-OPEN-C1-C6-C8-C30.md` scoped to C1/C6/C8/C30 |
| PR #543 (merged inventory) | merged at `084df34991`; head `0166e9db3ddf1f4b42d653059e150472cb128a6a` | Adds `doc/mastercoin/evidence/306-HOLDER-HARM-INVENTORY.md` on `main` (42 harms: 5 prevented, 23 partially mitigated, 14 open) |
| Privilege census (PR #484) | `bbb13a88bf488c84fa17cd9cbd3f92a692778a27` | Draft, OPEN. Defines census items C1–C30 in `doc/mastercoin/design/PRIVILEGE-CENSUS.md` on that branch |

**Enumeration rule.** PR #592 is an axiom-level inventory (six rows:
theft, trapping, dilution, sweeping, exposure, betrayal by update). It
states its own deference rule: where it overlaps the merged PR #543 granular
inventory, #543 prevails and is "the authoritative harm count and gate
list". An item therefore counts as *listed as still open by #592* when
either (a) #592 names the item and its authoritative #543 rating is **Open**,
or (b) #592 itself lists the item as outstanding outside the G/V/P numbering
(census findings C1–C30 as a set with named examples, the fuzz campaign, the
supply check, the Row 6 incident). Every G/V/P id #592 names (24 ids), every
census id it names, and every non-G/V/P outstanding item it names appears in
the coverage mapping in §2, so nothing it lists is silently dropped.
Partially-mitigated and prevented items are mapped too, with their residue
disposition; full fix scopes in §3 are for items rated Open (plus the named
census items C2/C3/C15, which have no G/V/P rating of their own) that the
three coverage PRs do not cover. C16 is mapped and explicitly not scoped
(§2.4, quarantine).

**Two stale cross-links, corrected at current main.** The #543 inventory was
written against `main` at `53b1130583`; two merges landed between that base
and current `main` that change two of the items #592 carries forward as open:
PR #494 (rotation binding, `8d87f3f1fb`, merged `955a331835`) added
`BindingRegistry::rotate` and `plan_note_rotation`, and PR #529
(`616cdc6c45`, merged `b58b89e860`) made `import_scanned_exit` re-fetch and
re-verify scanned exits on-chain. §2.2 records both. All `file:line`
citations in §3 are at current `main` (`084df34991`), re-read in this
checkout; several line numbers differ from the #543 text for this reason.

**Headline result.** Of the open items #592 lists, four are already covered
by #613/#626/#653 and are excluded in §2.1 (one line each). Two are already
fixed at library level on `main` by merged PRs outside that set (§2.2). The
genuinely uncovered open items are scoped in §3: V24, P33, G10 (residue),
G20, G14, G16, G19, C2, C3/P40, C15, and — from the #543 Open set #592
incorporates by deference but does not name — V23, V29, P35, P37. That is
14 code items (§3.1–§3.14), plus the Row 3 fuzz process item (§3.15). None of them needs a new design from scratch except V24,
whose fix shape is gated by open issue #483.

---

## 2. Coverage mapping

### 2.1 Covered by #613 / #626 / #653 — excluded (one line each)

- **C1 ≈ P39 (unbacked pool mint):** covered partial by #626 `bdb974f5c5` (deposit-id binding + replay refusal) and scoped by #653 §2.5 (WAL-persistence residue; invented-id residue needs a maintainer design decision). Not re-scoped here.
- **C6 (reserve-send authority):** covered partial by #626 `bdb974f5c5` (pre-RPC guards) and scoped by #653 §3.5 (pin/narrow send API + multisig-custody runbook). Not re-scoped here.
- **C8 ≈ P34 (frozen/mid-flush peg-out loss):** covered complete-for-the-claim by #613 `c09720581d` / #626 `4de9ab8462` and scoped by #653 §4.4 (landing checklist only). Not re-scoped here; P35 (same queue, different defect) is scoped in §3.13.
- **C30 = G11 (forged binding checkpoints):** covered complete-for-the-claim by #613 `e6a98186b1` / #626 `9d477bdf3d` and scoped by #653 §5.4 (landing checklist; precondition for exit-wallet wiring). Not re-scoped here.

All four fixes sit on unmerged draft branches and, per #653 §1/§4.4/§5.4,
#626's head does not compile until the separate build-fix (`bf13823809`) lands
with it. "Covered" above therefore means *scoped and drafted*, not *on main*:
on current `main` all four items remain open exactly as #653 §2–§5 verify.

### 2.2 Already fixed at library level on current main by other merged PRs

- **G5 (rotation cannot re-bind):** fixed on `main` by merged PR #494 —
  `BindingRegistry::rotate` (`force_exit.rs:1162`) atomically moves the one
  live binding, `plan_note_rotation` (`force_exit.rs:860`) mints the fresh
  exit package before the binding moves, and `tests/rotation_binding.rs`
  covers the move, spent-note refusal, and authority refusal. The residue
  #592's Row 4 points at is the missing L1 cooperative/rotation transaction
  builder, scoped below as G20 (§3.4). No new G5 job is filed.
- **G10 (forged exit evidence), scanned path:** fixed on `main` by merged
  PR #529 — `import_scanned_exit` (`exit_l1.rs:954`) re-fetches the claimed
  block, checks hash/parent linkage, tx inclusion, the vault-spending input,
  and the single MCEX nullifier against the registry-derived nullifier
  before any ledger write; `importer_refuses_forged_scanned_evidence`
  (`tests/exit_l1.rs:665`) is the attack test on `main`. The residue scoped
  in §3.3 is the direct public import API, which the scanned fix does not
  seal.

### 2.3 Every G/V/P id #592 names — rating and disposition

Ratings are #543's (authoritative per #592's own rule), re-checked at current
`main` where §3 cites them. "Scoped" means a full fix scope in §3.

| Item | #543 rating | Disposition |
|---|---|---|
| G1 operator-only vault theft | Prevented | Not open. Script-level prevention holds on `main` (`wallet_verify_vault` at `force_exit.rs:478`; modelled spend check `verify_spend` at `force_exit.rs:518`). No fix scoped. |
| G2 non-canonical vault accepted by wallet | Partially mitigated | Residue closes only when a wallet caller exists: `wallet_verify_vault` (`force_exit.rs:478`) and `accept_note` (`force_exit.rs:1410`) have no caller in any `src/bin` daemon or wallet daemon on `main` (searched). Filed as part of the wallet-accept wiring in §3.5/§3.7, gated on C30 landing (§2.1). No standalone job. |
| G3 quorum-death CLTV delay (~6 months) | Partially mitigated | Accepted design latency: `CLTV_INITIAL_DELAY = 26_208` (`force_exit.rs:133`) is the price of supersession safety; an early-exit leaf is deferred design (Track B), not a code defect. No fix scoped; usability residue is exit-wallet wiring (§3.5). |
| G4 operator refusal of admission/rotation/peg-out | Partially mitigated | Bounded by CLTV unilateral exit (`force_exit.rs:518` `verify_spend`). Live-service liveness residue closes with the cooperative builder (§3.4) and peg-out wiring (§3.2). No standalone job. |
| G5 rotation cannot re-bind | Open (at #543 base) | Fixed on `main` by #494 — see §2.2. Residue scoped as G20 (§3.4). |
| G6 intra-epoch previous-holder collusion | Partially mitigated | `Exposure::IntraEpochMaliceUncovered` (`force_exit.rs:780-791`) and `rotation_is_final` (`force_exit.rs:783`, 6 confirmations at `:139`) already name and bound the window; it closes when rotation is actually executed by the §3.4 builder. No standalone job. |
| G8 same note exited under two vaults | Partially mitigated | Correct within one registry/ledger (`bind` `force_exit.rs:1095`; per-note spent set in `import_confirmed_exit` `force_exit.rs:1574`). Multi-instance sync after a partition remains UNVERIFIED — no sync caller exists on `main`. Wiring requirement recorded in §3.5; no standalone job. |
| G10 forged exit evidence burns a note | Open | Scanned path fixed on `main` by #529 (§2.2). Direct-import residue scoped in §3.3. |
| G11 forged quorum checkpoints | Open | Covered by #613/#626/#653 as C30 — §2.1. |
| G13 one vault bound to two notes | Partially mitigated | In-registry refusal holds (`bind`, `force_exit.rs:1095`); forged-checkpoint half closes when C30 lands (§2.1); funded-vault half closes with §3.7. No standalone job. |
| G14 exit package / preimage loss | Open | Scoped in §3.5. |
| G16 smallest denomination cannot exit at high fees | Open | Scoped in §3.6. |
| G19 synthetic outpoints mistaken for funded vaults | Open | Scoped in §3.7. |
| G20 no cooperative/rotation builder | Open | Scoped in §3.4. |
| G22 vault existence/denomination leakage | Partially mitigated | Disclosed cost: fixed denominations (`force_exit.rs:132`), batching (`VAULT_BATCH_SIZE`, `force_exit.rs:138`), P2WSH hash-hiding. Quantification is draft design (§2.5); no build job scoped (covenant-prototype quarantine). |
| P33 pooled peg-out unwired | Open | Scoped in §3.2. |
| P39 token-holder unbacked mint | Partially mitigated | Covered as C1 — §2.1. |
| P40 empty-attestation epochs | Partially mitigated | Scoped with C3 in §3.9. |
| V24 deposit value not bound to L1 output | Open | Scoped in §3.1 (gate issue #483, OPEN). |
| V25 L1 deposit id resurrected by rollback | Partially mitigated | `rollback_to` clears `used_l1_deposits` (`shielded_v3_settlement.rs:247`); tombstoning deposit ids across rollback is included in the §3.11 (#482-family) scope. No standalone job. |
| V26 rollback resurrects spent notes | Partially mitigated | Rebuild from surviving journal is exact (`shielded_v3_settlement.rs:236-272`); missing finality-depth discipline is a wiring-time rule recorded in §3.11. No standalone job. |
| V27 forged snapshot injects notes | Partially mitigated | `from_bytes` (`shielded_v3_settlement.rs:311`) accepts journal commitments without provenance re-derivation; snapshot is trusted local state. Recorded as accepted-at-wiring (snapshot must be authenticated before any daemon trusts it); no standalone job. |
| V31 amount overflow | Prevented | `u128` accumulation with `i64::MAX` caps (`shielded_v3.rs:856-895`). Not open. |
| V32 cross-network replay | Prevented | Network mismatch refused (`shielded_v3_settlement.rs:166-168`), network byte in sighash. Not open. |

### 2.4 Census ids #592 names (Row 1)

#592 names the census as a set (C1–C30, PR #484) and individually: C1, C2,
C3, C8, C15, C16, C30. Dispositions: C1 §2.1; C8 §2.1; C30 §2.1; C2 scoped
§3.8; C3 scoped with P40 in §3.9; C15 scoped §3.10; **C16 (activation /
deactivation upgrade switch): no fix scoped by design** — `mainnet
AUTHORITY_ROTATION_BLOCK = NEVER_ACTIVATED_BLOCK` (`rules.cpp:285`, verified
at current `main`), retired features are refused on mainnet
(`rules.cpp:624-627` region; #592 Row 6 records merged PR #125), and this
job's lane rules park every activation parameter unchanged. Filing a C16
code fix would mean touching activation, which is quarantined; the correct
disposition is *keep parked*, with any future activation a separate
maintainer decision. The remaining census ids (C4, C5, C7, C9–C14,
C17–C29) are not individually listed in #592; they are mapped in §2.6.

### 2.5 Non-G/V/P outstanding items #592 itself lists

| Item (#592 location) | Fresh state | Disposition |
|---|---|---|
| Fuzz harness built, OOM fix in draft, campaign not run (Row 3; PRs #467/#473) | #467 draft OPEN (`6618661d63`); #473 draft OPEN (`826413d6c5` at pin time) | Scoped briefly in §3.15: land the #473 allocation cap, then run the campaign. Process job, not a holder-harm code fix. |
| Public supply check implemented, not activated (Row 3; PR #466) | Draft OPEN (`cca2e95669` at pin time) | No activation scoped (parked). Next step is a maintainer merge decision on the draft as a non-activated check; until then Row 3's "implemented, not activated" stands. No code scope here. |
| Live consensus-hash incident; fast-sync issue open, oracle values held (Row 6; issue #425) | Issue #425 OPEN; #449 CLOSED (re-verified) | Not a shielded-layer code item in #592's rows; no fix scoped here. Track #425. The held oracle values must stay held until the cross-check closes. |
| R1/R2 round-two constructions + Scenario A ordering registry: design drafts, nothing built (Row 5; PRs #438/#464 and companions) | Drafts OPEN per #592, unchanged at pin time for the heads #592 cites | No build job scoped: #306 covenant prototypes are quarantined in this lane and activation stays parked. Row 5 remains the least-closed row by design until a maintainer lifts the quarantine. |
| Death-drill harness still an open draft (Row 2; PR #439) | Draft OPEN (`a5c4be65ab` at pin time) | Evidence infrastructure, not a harm. The merged supersession death-drill test on `main` is the checkable evidence (per #592 Row 2). No fix scoped. |
| Privilege census itself unmerged (Row 1; PR #484) | Draft OPEN (`bbb13a88bf`) | Docs merge decision; Row 1's unqualified claim stays contradicted until it merges. Included in the filing order (§5) as step 0 context, not a code scope. |

### 2.6 Neighbour annex — items #592 incorporates by deference, or does not list

These are not individually named in #592, but a reader following #592's
deference to #543 will meet them; each gets a one-line disposition so the
coverage mapping is complete. Full scopes are given only where the item is
#543-Open and uncovered (§3.11–§3.14).

- **V23 (WOTS+ leaf reuse after rollback, #482):** Open in #543, gate issue
  #482 OPEN — scoped §3.11.
- **V29 (zero-amount notes):** Open (minor) in #543 — scoped §3.12.
- **P34 (bridge flush drops exits):** Open in #543 but identical root to
  census C8 — covered, §2.1.
- **P35 (queue-time `save_state` errors swallowed):** Open in #543 —
  scoped §3.13.
- **P37 (unregistered-sender deposit stranded):** Open in #543 — scoped
  §3.14.
- **G7, G12, G15, G18, G21, V28, V30, P36, P38, P41, P42:** Partially
  mitigated in #543 and not named in #592. No fix scoped here. Residue gates
  as recorded in #543: rotation/exit-wallet wiring (G7/G12/G15/G18/G21),
  API discipline at wiring (V28), successor-tree migration (V30), pool-side
  peg-in dedup half now covered partial as C1 (§2.1; crash-window half is
  #653 §2.5's WAL job), bridge reorg hardening (P38), do-not-wire anchor
  verifier (P41), wallet balance saturation (P42).
- **Census C4 (pub pool state / unkeyed WAL), C9 (unkeyed bridge state
  SHA-256):** local-process surfaces in #484 §1; not individually listed in
  #592. Keying the WAL/state files is a real hardening candidate but is a
  separate census-pack job, not scoped here.
- **C5 (intent registration overwrite), C7 (queue_pegout without burn
  proof):** overlap P37 (§3.14) and P33 (§3.2) respectively; the queue
  authority half of C7 must be closed by the P33 wiring job carrying a
  pool-verified burn/exit record, not a bare caller assertion.
- **C10–C14 (wallet/desktop/MCP/QSB-RPC/HORS local custodial surfaces):**
  local-custodial powers in #484 §1; not individually listed in #592 and
  outside the shielded holder-harm rows' pooled/vault paths. No scope here;
  they belong in a census follow-up pack if the maintainer wants them filed.
- **C17–C19 (crowdsale close, dev vesting, pegged-asset oracle set):**
  consensus-governance surfaces, FEATURE_PEGGED parked at NEVER on mainnet;
  activation-adjacent and quarantined with C16. No scope here.
- **C20–C24 (sponsor relay, escrow draft/finalize, DLC oracle, Monero
  adapter leg):** separate crates/surfaces in #484 §1, not individually
  listed in #592. No scope here.
- **C25 = V24, C26 = V23/V26/V27, C29 = G6:** duplicate numbering of items
  already mapped above.
- **C27/C28 (PR-#416-only scan-cursor and verifier items):** describe a
  draft branch that has since merged in different form; #653 §1 records the
  same correction. Not treated as closed, and not scoped here — there is no
  such code on current `main` to fix.

---

## 3. Scoped fixes for the genuinely uncovered open items

Severity scale: **Critical** = untethered mint or loss of backing for many
holders if the path is reachable; **High** = one holder's backing trapped,
burned, or spendable by another party; **Medium** = trapping/delay under
stated conditions or a bounded subset of holders; **Low** = no dilution,
bounded waste. Where a path has no production caller on `main`, the severity
is stated for the path *as wired*, and the latent status is named — the harm
activates exactly when wiring lands, which is the moment these fixes must
already be in.

### 3.1 V24 — v3 deposit value is not bound to its L1 output (gate #483)

**Severity Critical (dilution; latent — no production caller on `main`).**
Anyone who can settle a deposit-only v3 bundle can name any unused L1
outpoint id and mint up to `i64::MAX` of shielded value against it, because
the amount is spender-supplied and never checked against an actual L1
output. Every honest holder is diluted; the shortfall lands on the last
holders to exit.

**Affected code (current `main`).** `L1DepositId` is only `(txid, vout)`
(`shielded_v3.rs:286-289`); `public_deposit_amount` is bounded only above by
`MAX_SHIELDED_V3_AMOUNT` (`shielded_v3.rs:687-692`, cap at `:48`); a
deposit-only bundle (no inputs, no signature over the amount) is explicitly
settleable (`shielded_v3.rs:675-677`); conservation is checked against the
self-asserted amount (`shielded_v3.rs:856-895`); the registry enforces only
single-use of the id (`shielded_v3_settlement.rs:165-176`, insert at `:221`).
Gate: open issue #483. No test on `main` settles a deposit-only bundle with
an inflated amount against a dust/unowned id and expects refusal.

**Fix shape (smallest that closes it).** Settlement must verify the deposit
against L1 before recording it: `settle_bundle`/`record_bundle` take a
verified-deposit proof for any bundle with `public_deposit_amount > 0` —
`(txid, vout, asset_id, amount_atomic, confirmations)` read from an L1 view
the settler trusts (the same class of view `exit_l1.rs:1066` `RpcChainView`
already implements for exits) — and refuse unless the output exists, is
unspent at the required depth, pays `peg_address`, and its amount equals
`public_deposit_amount` exactly. The id single-use set stays. The verifier
interface is the design decision #483 already frames; do not wire any v3
settlement caller before it lands. No activation change.

**Canonical attack test.** Deposit-only bundle claiming `i64::MAX` against
an unused id, and against a real dust output owned by someone else: both
refused, registry unchanged. Positive control: a genuine deposit of amount
`A` at required confirmations settles for exactly `A`; replay of the same id
refused (second half exists today). **Size: L** (verifier interface + test
doubles for the L1 view; the registry change itself is small).

### 3.2 P33 — pooled peg-out is not wired in any shipped daemon

**Severity Critical (trapping; the incumbent live path).** A pooled holder
who transfers with a peg-out exit has the note burned in-pool and receives
no L1 payout, because no shipped daemon turns a verified exit into a queued
bridge peg-out and flush. The backing stays in the reserve; the holder's
claim is gone. #543 names this the most serious open harm, and #592 Row 2
carries it as such.

**Affected code (current `main`).** The pool verifies exits for conservation
(`shielded_m2.rs:690-696`) but `apply_transfer_m2_inner` then only appends
note outputs (`pool_server.rs:374-419`, append loop `:411-419`) and never
queues an exit; the wallet exposes only in-pool sends
(`wallet_daemon.rs:917-976`); the bridge `watch` loop only scans and mints
peg-ins (`bin/mastercoin-shielded-bridge.rs:286`); `queue_pegout`
(`l1_bridge.rs:910`) and `flush_pegouts_for_epoch` (`l1_bridge.rs:951`) have
no caller in any `src/bin` daemon (searched). Preconditions already scoped
elsewhere: C8/P34 fix (#626, §2.1) must land before this wiring or the flush
loses exits; P35 (§3.13) must land or queued exits can vanish on a save
error; C6 guards (#626) must land before the flush caller broadcasts.

**Fix shape.** Inside `apply_transfer_m2_inner`, after successful
`verify_transfer_m2` and WAL append, hand each verified `tx.exits` entry to
the bridge queue (`queue_pegout_at_epoch`, `l1_bridge.rs:925`) as part of the
same WAL-atomic step — pool and bridge state must agree before either
persists (reserve/record before broadcast, checklist item 9). The bridge
`watch` loop then calls `flush_pegouts_for_epoch` once per scan cycle/epoch
and logs `blocked` without dropping it (C8 semantics). The queue entry must
carry the pool-verified exit record (amount, exit address, asset), closing
census C7's bare-queue authority (§2.6). Wallet `send_private` gains a
peg-out variant that constructs the exit instead of an output.

**Canonical attack test.** M2 transfer with a peg-out exit, end to end on the
mock bridge: note nullifier spent, exactly one `PendingPegout` persisted,
flush pays the exit address the exact amount once, second flush pays
nothing; crash-restart between queue and flush still pays exactly once;
frozen address keeps the exit queued (§2.1 test) and pays after unfreeze.
**Size: L.**

### 3.3 G10 residue — the direct ledger import still accepts fabricated evidence

**Severity High (note burning; latent until exit import is wired).** The
scanned-exit path is fixed on `main` (§2.2), but the ledger's public import
entry point still trusts a caller-constructed evidence struct: anyone who
can call `import_confirmed_exit` with a *pair-correct* fabricated
`ConfirmedExitEvidence` (correct bound pair, correct pair-derived
nullifier — both computable from public data, as `tests/qa_round2_fix.rs:37-90`
itself demonstrates) burns the victim's note in pool accounting while the
vault UTXO is untouched. The existing fabricated-spend test covers unbound
vaults, wrong nullifiers, and tampered OP_RETURNs — not the pair-correct
no-L1-transaction shape, which passes every check in that function today.

**Affected code (current `main`).** `ConfirmedExitEvidence` has all-public
fields (`force_exit.rs:1466-1470`) and `from_confirmed_tx` trusts descriptor
fields (`force_exit.rs:1474-1480`); `ExitLedger::import_confirmed_exit`
(`force_exit.rs:1574-1602`) verifies bound pair + derived nullifier +
OP_RETURN shape, but not that any L1 transaction spent the vault. The
verified path is `import_scanned_exit` (`exit_l1.rs:954-1064`, #529).

**Fix shape (smallest sealing change).** Make the verified path the only
public path: seal the evidence type so external crates cannot construct it
(fields `pub(crate)`, construction only via `from_l1_observation` inside the
crate), and demote `import_confirmed_exit` to `pub(crate)` with
`import_scanned_exit` as the sole external entry. Internal callers (the
scanner, harness recording at `force_exit.rs:1604`) keep working unchanged.
External test callers of the direct import (e.g. `qa_round2_fix.rs`) migrate
to the scanned path or to an in-crate test. No behaviour change for the
scanned path.

**Canonical attack test.** Pair-correct fabricated evidence (bound pair,
derived nullifier, exact OP_RETURN, no L1 transaction) presented through
every public construction route: refused at construction/visibility, ledger
observably unchanged (`is_note_spent` false, sets empty — assertion shape
already in `qa_round2_fix.rs:77-79`). Positive control: genuine scanned exit
still imports exactly once via `import_scanned_exit`. Deleting the sealing
must make this test fail to compile or fail at runtime — say which in the
fix PR. **Size: S.**

### 3.4 G20 — no cooperative/rotation transaction builder (G5 residue)

**Severity High (trapping after transfer; latent — library only).** The
registry can re-bind a note to its rotated vault (§2.2), but no shipped code
can execute the L1 side of that rotation: supersession requires a
holder+2-of-3 cooperative spend of the old vault into the new vault, and
`exit_l1` serializes only the unilateral exit. Until the builder exists,
every rotation remains a registry promise with no movable backing, and the
previous holder remains the script holder of the old vault (G6 window never
closes).

**Affected code (current `main`).** `plan_rotation` returns only
`{old_outpoint, new_outpoint, new_vault}` (`force_exit.rs:796-812`);
`plan_note_rotation` (`force_exit.rs:860-898`) completes the registry half
and mints the new exit package but builds no transaction;
`verify_rotation_outputs` (`force_exit.rs:910-949`) already states the
conformance checks a builder must enforce; `exit_l1.rs:321`
`serialize_exit_tx` and `:411` `build_and_serialize_exit` handle only the
unilateral 1-in/3-out exit. No cooperative-spend builder exists in the crate
(searched).

**Fix shape.** Add a cooperative rotation serializer beside
`serialize_exit_tx`: inputs = old vault UTXO, signatures = holder + 2-of-3
operators (the vault script's cooperative branch), outputs = new vault
script (exactly `Rotation.new_vault`: same denomination/operators, CLTV one
`CLTV_DECREMENT_STEP` earlier, recipient and preimage hash as the sender
named), plus fee/change handling that cannot dip into the new vault's
denomination. The builder must call `verify_rotation_outputs` before
serializing and refuse any mismatch. A parser/validator mirroring
`validate_exit_tx` (`exit_l1.rs:263`) for rotation transactions, so a
scanned rotation can be recognized and `rotation_is_final`
(`force_exit.rs:783`) gating applied before `rotate` is called by wiring
code. Daemon wiring itself is the §3.2-class exit-wallet job, not this one.

**Canonical attack test.** Built rotation transaction spends the old vault
to the exact new-vault script (denomination, decremented CLTV, named
recipient); builder refuses wrong recipient, wrong denomination, and
operator-only signing; after the rotation transaction is scanned as
confirmed-final, the stale old-vault exit import is refused and the new
package exits (the registry half of this sequence already has tests in
`tests/rotation_binding.rs:152-220`). **Size: L.**

### 3.5 G14 — loss of the exit package / preimage makes the note unrecoverable

**Severity High (trapping; latent until wallet wiring).** The unilateral
exit needs the holder's 32-byte preimage and mirrored `ExitPackage`. If a
holder loses both the package and the seed material it was derived from,
and the operators are dead, no party can recompute the preimage and the
vault can never be spent unilaterally — the backing is locked forever even
though it still sits in the vault. Today no wallet code derives or stores
packages at all, so the loss mode is the default, not an edge case.

**Affected code (current `main`).** `ExitPackage` (`force_exit.rs:568-597`,
`new` at `:576`) is treated as a secret the holder mirrors at binding time;
preimage derivation exists only inside the planning helper
(`plan_direct_pegin`, `force_exit.rs:725`: seed-labelled hash per vault
index); no file under `src/bin/` and no wallet-daemon path references
`ExitPackage`, `accept_note`, or package storage (searched). There is
deliberately no recovery once *both* seed and package are lost — that half
is information-theoretic and is not claimed fixable.

**Fix shape (smallest that closes the single-loss case).** In the
exit-wallet wiring, derive packages deterministically from the holder seed
at accept time (same seed-labelled derivation the planner uses, per vault
index) and persist the mirrored package with the note record *before* the
note is credited; `accept_note` (`force_exit.rs:1410`) must not succeed
unless package derivation-and-storage succeeded. Add an explicit
export/backup of the package set alongside seed backup. Losing the stored
package alone then re-derives identically from the seed; losing the seed
alone recovers from the stored packages. G2 (verify before accept) and G8
(one registry view) are wiring requirements of the same job: the wallet
calls `wallet_verify_vault` (`force_exit.rs:478`) and syncs its
`ExitLedger` from the shared registry view before crediting, and this job
must not wire `accept_note` before the C30 fix (§2.1) lands.

**Canonical attack test.** Accept a note, delete the stored package, assert
the wallet re-derives a byte-identical package from the seed and the
unilateral exit builds (`build_unilateral_exit`, `force_exit.rs:619`);
wrong-seed derivation is refused (`BadPreimage`/`BindingMismatch`); accept
with storage forced to fail credits nothing. **Size: M** (wallet storage +
derivation plumbing; no force-exit library change expected).

### 3.6 G16 — the smallest denomination cannot exit at high fee rates

**Severity Medium (trapping under fee congestion; latent — library only).**
A 10,000-sat vault cannot cover fee + 1,000-sat CPFP anchor at fee rates
above roughly 50 sat/vB under the single-input builder, so the smallest-denomination holders simply cannot exit exactly when everyone else is
exiting. Funds stay vaulted until rates fall; there is no in-library way to
add fee inputs.

**Affected code (current `main`).** Minimum denomination 10,000 sats
(`force_exit.rs:132`); `CPFP_ANCHOR_SATS = 1_000` (`force_exit.rs:137`);
`build_unilateral_exit` (`force_exit.rs:619-663`) sizes the fee as an
assumed `180 × rate` (`:639`), subtracts fee and anchor from the single
vault amount (`:641-646`), and errors `Overflow`/`ZeroAmount` when it
cannot (`:647-649`); the serializer is strictly 1-in/3-out
(`exit_l1.rs:321-409`). Related partial G15 (fee sized on the assumed 180
vB, never reconciled to actual serialized vsize) is the same code region.

**Fix shape.** Let the unilateral builder accept optional additional fee
inputs (holder-controlled UTXOs) whose value covers `fee + anchor −
denomination` shortfall, and size the fee from the actual serialized vsize
instead of the 180-vB assumption. Payout, OP_RETURN marker, and anchor
outputs stay as they are; a zero or sub-dust payout is still refused
(G17 prevention holds). Without fee inputs, the smallest denomination keeps
today's clean error — the fix adds a path, it does not weaken the refusal.

**Canonical attack test.** 10,000-sat vault at 100 sat/vB: without fee
inputs the build errors and spends nothing; with one fee input the exit
builds, pays out a positive amount to the holder address, publishes the
pair-derived MCEX nullifier, and validates (`validate_exit_tx`,
`exit_l1.rs:263`). **Size: M.**

### 3.7 G19 — planned (synthetic) outpoints can be mistaken for funded vaults

**Severity Medium (false backing; latent — library only).** The peg-in
planner invents funding txids from seed material. They are planning
artifacts, not L1 transactions. Any future wallet that treats plan output
as funded will hand holders exit packages against nonexistent UTXOs —
notes that look backed and can never exit. Nothing on `main` turns a
`PeginPlan` into a funded vault, so the mistake is one wiring decision
away.

**Affected code (current `main`).** `PeginPlan` (`force_exit.rs:702-710`);
`plan_direct_pegin` (`force_exit.rs:714-757`) derives the funding tx hash
synthetically at `:734` (`h(seed || "fundingtx" || i)`) and builds real
`ExitPackage`s against those outpoints at `:740`;
`assert_pegin_mints_exit_alongside` (`force_exit.rs:759`) checks package
parity but not funding; `accept_note` (`force_exit.rs:1410-1437`) gates on
a caller-supplied `vault_unspent: bool` (`:1421`, checked `:1433`) with no
UTXO lookup inside the function. `uncovered_remainder_sats` (G18) is
disclosed in the plan at `:705` but no caller enforces surfacing it.

**Fix shape.** Type-separate planned from funded: wrap plan outpoints in a
`PlannedOutpoint` newtype (or a `funded: false` marker on plan vaults) so a
plan outpoint cannot be passed where a funded `Outpoint` is required
without an explicit conversion that carries funding evidence (the real
funding txid + confirmation, checked against an L1 view at the call site,
replacing the `vault_unspent: bool` at wiring time). Building the
direct-to-vault funding transaction from a plan is the larger half and can
land second; the labelling half is the smallest change that closes the
mistaken-identity mode. Refuse to credit any plan remainder silently:
wiring must surface `uncovered_remainder_sats` (G18) before crediting.

**Canonical attack test.** A `PeginPlan` outpoint presented to
`accept_note`/binding as if funded is refused (type-level where possible,
runtime refusal otherwise); after explicit funding evidence is supplied
(mock UTXO confirmed), the same vault accepts and the package exits.
Remainder case: a 9,999-sat plan credits nothing without an explicit
remainder acknowledgement. **Size: M** (S for labelling, remainder wiring
with §3.5; the funding builder proper is L and can be its own job).

### 3.8 C2 — force epoch flush advances epochs past swap claim windows

**Severity Medium (trapping of swap claimants; reachable today by the pool
admin).** The pool admin bearer can force-flush epochs repeatedly,
including empty ones, walking the epoch counter past a locked swap's
`refund_epoch`. Past that height the claim branch is refused and the
timeout refund branch opens to anyone — a claimant who did nothing wrong
loses the window the lock promised them, on the admin's say-so alone.

**Affected code (current `main`).** `process_epoch_flush`
(`pool_server.rs:1644-1680`) reads `force` at `:1654` and bypasses the
`min_batch_size` floor at `:1658`; `flush_epoch` (`pool_server.rs:433-495`)
increments the epoch and commits even when the staged batch is empty —
there is no non-empty guard. Swap claim refusal at
`self.epoch >= refund_epoch` is `pool_server.rs:615-618`; refund opens at
`:680-683`. The existing test blesses the behaviour:
`tests/tor_operators_and_epoch_policy_e2e.rs:228-235` asserts a forced flush
with 0 pending advances the epoch to 2.

**Fix shape (smallest).** Refuse an empty flush regardless of `force`:
`force` may bypass the `min_batch_size` floor (one pending transaction is a
legitimate forced flush) but an epoch with zero pending transfers must not
advance. Add the guard at the `process_epoch_flush` layer (409, mirroring
the existing min-batch refusal) and, defence in depth, in `flush_epoch`
itself so non-HTTP callers cannot bypass it.

**Canonical attack test.** Force-flush with 0 pending: refused, epoch and
`state_root` unchanged (update the `tor_operators_and_epoch_policy_e2e.rs`
assertion to expect refusal). Force-flush with 1 pending below
`min_batch_size`: still advances exactly once. A swap locked with
`refund_epoch = E+2` survives repeated forced empty flushes with its claim
branch intact. **Size: S.**

### 3.9 C3 + P40 — operators sign any root; epochs commit with no attestations

**Severity High (false-root anchoring; reachable by configuration).** Two
halves of one defect. (a) An operator signer signs whatever
`(pool_id, epoch, state_root)` it is presented: `sign_checkpoint`
(`operator.rs:121-130`) signs the context unconditionally after bearer
checks, and the coordinator holds every operator's bearer token
(`collect_checkpoint`, `operator.rs:387-435`), so a malicious or compromised
pool/coordinator can collect honest operators' signatures over a false root
that no operator ever verified against pool state. (b) A pool started
without `--operator` flags runs `coordinator = None`
(`bin/mastercoin-shielded-pool.rs:381-390`) and `flush_epoch` then commits
checkpoints with zero attestations (`pool_server.rs:476-483`, empty map at
`:479`) — consumers see a committed epoch root with nobody's signature on
it. `verify_quorum` (`operator.rs:59-85`) itself is sound real Schnorr
verification; the defect is that signing is unbound and the no-coordinator
path skips it entirely.

**Fix shape.** (b) first, smallest: `flush_epoch` refuses to commit when
`coordinator` is `None`, unless an explicit dev-only
`--allow-unattested-epochs` flag is set (default off; the pool binary
refuses to start with empty operators and no flag in non-dev mode).
(a) bind the signer: the operator daemon refuses to sign a root that does
not match the latest committed root for that `(pool_id, epoch)` in its own
view of pool state (read from the pool's checkpoint endpoint or its local
WAL), so signatures attest to a root the operator has actually seen
committed. `verify_quorum` before commit stays as is in
`collect_checkpoint` (`operator.rs:426-434` already errors below quorum).

**Canonical attack test.** Coordinator presents a root that differs from
the pool's committed root at that epoch: signer refuses, no attestation
recorded. Pool without coordinator (no dev flag): flush refused, epoch and
WAL unchanged. Positive control: genuine root at quorum still commits and
`verify_quorum` passes. **Size: M** (signer needs a pool-state read; the
refusal half is S).

### 3.10 C15 — managed-property grant/freeze powers reach shielded deposits only by asset selection

**Severity Medium (bounded dilution/freezing; contingent on asset choice).**
Omni managed properties carry issuer/delegate powers to grant arbitrary new
tokens and to freeze holder balances with no holder proof. That power is
real consensus code, but it is bounded where property 1 (OMNI) is
concerned: property 1 is not manageable (`manual = false`,
`dbspinfo.cpp:29`), so it cannot be granted or frozen. The holder-harm
exposure for the shielded layer is therefore narrow and specific: if a
pool/bridge deployment ever allowed a *managed* property as a peg-in asset,
its issuer/delegate could inflate or freeze the backing under shielded
notes. Today nothing in the bridge checks the `manual` flag of the property
it accepts.

**Affected code (current `main`).** Grant logic `logicMath_GrantTokens`
(`src/omnicore/tx.cpp:2789`), freeze logic at `tx.cpp:3168`, interpreters
at `tx.cpp:901`/`1132` (census C15 lines re-verified). Bridge acceptance is
by `allowed_assets` membership only (`l1_bridge.rs` scan checks
`tx.property_id` against `allowed_assets`, e.g. `:812-825` region) with no
managed-property screen.

**Fix shape (smallest; no consensus change).** Deployment invariant
enforced in code: the bridge refuses peg-ins for any property whose Omni
property info reports `manual = true`, and pool startup refuses an
`allowed_assets` list containing a managed property it can identify. The
consensus grant/freeze machinery itself is out of scope (changing it is a
consensus/activation decision, quarantined here). Record the invariant in
the bridge runbook next to the C6 custody residue from #653 §3.5.

**Canonical attack test.** Mock Omni property with `manual = true`:
peg-in scan refuses the deposit and does not advance credit; property 1
(`manual = false`) still mints. **Size: S** for the guard (the runbook half
rides with #653 §3.5's job).

### 3.11 V23 — a WOTS+ leaf signs two different bundles across a rollback (gate #482)

**Severity High (forgery after reorg; latent — no production caller on
`main`).** A one-time-signature leaf that signed a settled bundle signs
again, for a different bundle, after a rollback orphans the first: the
rollback rebuild forgets the leaf was used, the reuse check passes, and
observing two signatures under one WOTS+ leaf collapses its security —
further signatures under that leaf can be forged. The same rebuild also
resurrects used L1 deposit ids (V25), so this scope tombstones both sets.

**Affected code (current `main`).** Reuse check at
`shielded_v3_settlement.rs:181-186` (`used_leaves.contains`); recording at
`:193-222`; `rollback_to` (`:236-272`) clears `spent_nullifiers`,
`used_leaves`, and `used_l1_deposits` (`:245-247`) and rebuilds only from
the surviving journal — orphaned entries become usable again, including for
*different* bundles. The "identical bundle only" rule is documented at
`:41-43` but unenforced. Gate: open issue #482.

**Fix shape.** Tombstone across rollback: leaves (and L1 deposit ids)
consumed by orphaned bundles move to a persistent tombstone set that
`rollback_to` never clears and `check_bundle_against_registry` always
consults; a leaf may re-settle only the byte-identical bundle (same
sighash) it first signed. Tombstones must survive snapshot round-trips
(`from_bytes`, `:311`) or the fix is undone by a restart. Finality note
(V26): wiring code must additionally refuse `rollback_to` below the
deployment's finality depth; the registry cannot choose that depth.

**Canonical attack test.** Bundle B1 settles with leaf L0; rollback orphans
B1; bundle B1′ reusing L0 with a different sighash is refused and the
registry is unchanged; byte-identical B1 re-settles; snapshot round-trip
between rollback and reuse attempt does not resurrect L0. **Size: M.**

### 3.12 V29 — zero-amount v3 notes are mintable (minor)

**Severity Low (no dilution; leaf/bundle-slot waste).** `NoteOpeningV3`
validation bounds amount above but never refuses zero, so zero-value
outputs consume note-tree leaves and bundle capacity, bringing tree
exhaustion (V30) closer for no benefit. Conservation stays exact, so no
holder is diluted.

**Affected code (current `main`).** `NoteOpeningV3::new`
(`shielded_v3.rs:155-193`) refuses `amount > MAX_SHIELDED_V3_AMOUNT` at
`:166-172` with no zero check; the validate path repeats the upper bound
only (`shielded_v3.rs:210-213` region).

**Fix shape.** Refuse `amount == 0` in both `new` and the validate path,
with the same error shape as the existing bound refusals. One-line guard
in two places, plus test.

**Canonical attack test.** Opening with amount 0 refused at construction
and at validation; amount 1 accepted; a bundle whose outputs are all zero
cannot settle. **Size: S.**

### 3.13 P35 — queued peg-out persistence failures are swallowed

**Severity High (exit loss on crash; latent until P33 wiring, then live).**
`queue_pegout` appends the exit in memory, discards the `save_state` error,
and returns `Ok`. A crash (or a full/unwritable state path) then loses the
exit after the pool has already burned the note — the bridge restarts with
no record of a payout it owes, and nothing anywhere reports the loss.

**Affected code (current `main`).** `queue_pegout` (`l1_bridge.rs:910-922`,
`let _ = self.save_state();` at `:919`); `queue_pegout_at_epoch`
(`l1_bridge.rs:925-945`, same at `:943`). Contrast the mint path in the same
file, which propagates save errors (`save_state()?` after each mint,
`:893-895` region) — the correct pattern already exists twenty lines away.

**Fix shape.** Propagate the error and roll back the in-memory push on
failure (`pop` the just-queued entry, return `Err`): queue returns `Ok`
only once the exit is durable. Callers (the §3.2 wiring) must treat `Err`
as "note not yet burned / retry", never as queued.

**Canonical attack test.** State path forced to fail on save: `queue_pegout`
returns `Err` and `pending_pegouts` is unchanged (length and contents);
with a working path the same call succeeds and survives a reload
(`load_state_from_path`, `l1_bridge.rs:634-644`). Mutation check: restoring
`let _ =` must turn the first assertion red. **Size: S.**

### 3.14 P37 — a deposit from an unregistered sender is stranded silently

**Severity Medium (trapping of one depositor; reachable today).** An Omni
deposit to the peg address from a sender with no registered intent is
skipped during scan, and the scan cursor then advances past its height, so
it is never examined again. Registering the intent afterwards does not
recover it: the depositor's L1 funds sit in the peg address with no
shielded credit and no record anywhere that they were seen — the silent
failure mode is indistinguishable from "never deposited".

**Affected code (current `main`).** Unregistered-sender skip:
`let Some(dest) = self.pegin_intents.get(&tx.sending_address) else {
continue; }` (`l1_bridge.rs:827-829`); cursor advances per height at
`l1_bridge.rs:900` regardless. The BTC path has the same shape for payments
to unregistered deposit addresses (`l1_bridge.rs:863-866` region). Intent
registration itself is a bare map insert (`register_pegin_intent`,
`l1_bridge.rs:705-712` region; census C5).

**Fix shape (smallest that makes the deposit recoverable).** Persist an
`unmatched_deposits` record (txid, sender/deposit address, asset, amount,
height) in bridge state whenever a confirmed payment to `peg_address` (or a
registered BTC deposit address set) matches no intent, and log it loudly.
`register_pegin_intent`/`register_btc_deposit_address` then re-examine the
unmatched list and mint for any now-registered sender, exactly once
(dedup via the existing `minted_txids` discipline). The cursor may keep
advancing — recoverability comes from the persisted list, not from
rescanning. State-file growth is bounded by the existing state caps; say
the cap behaviour in the fix PR.

**Canonical attack test.** Deposit confirmed before intent registration:
no mint, one persisted unmatched record, cursor past the height. Register
the intent: the deposit mints exactly once to the registered destination;
re-registering/re-scanning does not double-mint. **Size: M.**

### 3.15 Fuzz campaign completion (Row 3 process item; PRs #467/#473)

**Severity Medium (unknown-unknowns in untrusted-input parsers).** The
harness exists as draft #467 (eight cargo-fuzz targets over the shielded
crate's untrusted-input surfaces) with one confirmed OOM in
`ProveV2Request::deserialize`; the allocation-cap fix is draft #473. The
campaign itself has not run, so the parsers that guard dilution-critical
verifiers are currently exercised only by unit tests. This is a process
scope, not a code-defect scope: no specific holder-harm line is cited
because none has been found beyond the one OOM.

**Fix shape.** Land #473's cap, then run the Colab campaign against the
harness as drafted; file each finding as its own fix job with a regression
seed in the corpus. Re-pin #467/#473 heads at filing time (both were OPEN
drafts at this pack's pins).

**Canonical attack test.** The campaign corpus: the original OOM input
must complete under the cap after #473 lands, and every new finding ships
with its crashing input as a regression test. **Size: S** to land #473;
the campaign itself is external compute, not an engineering size.

---

## 4. Security checklist — walked item by item for the scoped items

Verdicts judge **current `main`** (`084df34991`), before any fix in §3 lands.
Subjects: **A** = V24 (§3.1); **B** = pooled peg-out cluster P33/P35/P37
(§3.2, §3.13, §3.14); **C** = G10 residue (§3.3); **D** = force-exit cluster
G20/G14/G16/G19 (§3.4–§3.7); **E** = C2 (§3.8); **F** = C3/P40 (§3.9);
**G** = C15 (§3.10); **H** = V23/V29 (§3.11, §3.12). P = PASS, F = FAIL,
N = N/A, each with the reason in the numbered walk below. Where a fix
already exists on an unmerged branch (#626 stack), the verdict still judges
`main` and says so.

| # | Checklist item | A | B | C | D | E | F | G | H |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Balances belong to addresses, not coins; absolute CLTV, not CSV | N | P | P | P | N | N | P | N |
| 2 | Mainnet Omni ignores witness outputs; P2PKH/P2SH only; reject Exodus/lock/empty | F | F | N | N | N | N | N | N |
| 3 | Reorgs/rollbacks: every credit rolls back with the journal | F | F | P | F | N | F | N | F |
| 4 | Replay: deposits, bundles, leaves cannot be reused | F | F | P | P | F | P | N | F |
| 5 | Nullifiers/seeds bound to the note | P | F | P | P | N | N | N | F |
| 6 | Anchors checked against real roots | F | F | P | F | P | F | N | P |
| 7 | Network bound and compared | P | P | P | P | P | P | P | P |
| 8 | Untrusted counts capped before allocating | P | P | P | P | P | P | N | P |
| 9 | Crash consistency: reserve/record before broadcast, never release on error | F | F | P | P | P | P | N | F |
| 10 | Bounds at 0xffff / i64::MAX / zero | F | F | P | F | F | F | N | F |
| 11 | Exact script pushes (OP_FALSE empty), pinned preimage sizes | N | N | P | P | N | N | N | N |
| 12 | Mutation check: deleting a critical guard fails a test | F | F | P | P | F | F | F | F |

Reasons, by checklist item:

1. **Addresses/CLTV.** C/D pass narrow: force-exit timelock is absolute
   CLTV (`force_exit.rs:133`, locktime = `cltv_height` in
   `build_unilateral_exit`) and activation stays parked. B/G pass narrow:
   pooled peg-outs pay an exit address and Omni balances are address-keyed.
   A/E/F/H have no timelock surface.
2. **Omni destinations.** A fails: with no deposit verification at all,
   any outpoint id is accepted, witness-side or not. B fails on `main`:
   neither broadcast method validates the destination or refuses Exodus
   (the #626 C6 guards are unmerged; queue-time `validate_exit_address`
   covers only the queued path). C/D construct no Omni destination in the
   scoped paths; E/F/G/H likewise.
3. **Reorgs/rollbacks.** A/H fail: `rollback_to` erases used deposit ids
   and leaves (`shielded_v3_settlement.rs:245-247`). B fails: credits from
   reorged-out deposits are not purged (P38, annex) and queued exits are
   not durable (P35). C passes: `import_scanned_exit` refuses reorged-out
   blocks before any write (`exit_l1.rs:970-985` region). D fails narrow
   at wiring level: `rotation_is_final` (`force_exit.rs:783`) exists but
   no caller enforces it before `rotate`. F fails: an unbound signer can
   attest a root for state a reorg has since replaced. E/G: no L1-credit
   surface in scope.
4. **Replay.** A/H fail across rollback (§3.11). B fails narrow: the
   peg-in crash-window double-mint (P36) is only partially closed by the
   unmerged C1 fix, whose deposit-id set is memory-only (#653 §2.5). C
   passes: per-note and per-nullifier spent sets refuse any second import
   (`force_exit.rs:1540-1552` region, `mark_spent`). D passes narrow:
   `rotate` refuses spent notes under either key (`force_exit.rs:1175-1182`).
   E fails narrow: the flush request itself replays into repeated epoch
   advances (the §3.8 defect). F passes narrow: the signing context binds
   `(pool_id, epoch, root)` (`operator.rs:66`), so attestations do not
   replay across roots — forgery, not replay, is F's defect (item 6).
5. **Nullifier/seed binding.** A passes narrow: v3 nullifier derivation is
   seed-hash bound; the unbound quantity is the deposit amount (items
   3/4/10). C/D pass: pair-derived nullifier re-verified at
   `ExitPackage::new` (`force_exit.rs:586-594`) and at import. B fails
   narrow: no peg-out queue entry binds to a burned nullifier today
   because the wiring does not exist (census C7; §3.2 fix carries the
   pool-verified record). H fails narrow: rollback breaks the leaf/seed
   binding (V23) even though nullifier derivation itself is bound.
6. **Anchors vs real roots.** A fails: deposit-only bundles settle with no
   anchor check and no value check. B fails narrow for the same reason at
   the pool layer (exits verified for conservation, never anchored to a
   payout path). C passes: block hash, parent linkage, tx inclusion,
   vault input, and derived nullifier are all re-checked against the
   chain view (`exit_l1.rs:986-1064`). D fails on `main`:
   `wallet_verify_binding` still counts listed pubkeys (C30, §2.1 — fixed
   only on the unmerged #626 stack). E passes narrow: the epoch root is
   genuinely computed from staged state (`pool_server.rs:468` region).
   F fails: signatures can be collected over a root no signer verified
   against pool state. H passes narrow: input bundles' anchors are
   membership-checked (`shielded_v3_settlement.rs:168-170`).
7. **Network binding.** Pass throughout the scoped set, narrowly where
   noted: v3 registry refuses network mismatch
   (`shielded_v3_settlement.rs:166-168`); binding leaves carry
   `network_tag` (`force_exit.rs:953` region, used by `rotate` at `force_exit.rs:1162`); checkpoint
   signing context binds pool/epoch/root (`operator.rs:66`). B/G pass
   narrow via chain-specific peg addresses and property ids.
8. **Caps before allocation.** Pass narrow throughout the scoped set:
   pool HTTP body capped before dispatch, bridge state file capped at load
   (`l1_bridge.rs:634-638`), snapshot structural caps recorded in #543 §V27
   (`shielded_v3_settlement.rs:347-441` region), enumerated counts bounded
   by fixed denominations/endpoints in D/F. G reads property info from the
   trusted local node, so no untrusted count is in scope.
9. **Crash consistency.** A fails: credit is recorded with no reserve
   movement behind it (§3.1). B fails: swallowed `save_state` errors
   (§3.13) and dequeue-before-broadcast on `main` (C8, §2.1). C passes:
   every refusal in `import_scanned_exit` precedes any ledger write
   (documented and read at `exit_l1.rs:945-953`). D passes narrow:
   `rotate` performs all checks before mutating (`force_exit.rs:1240-1244`
   region). E/F pass narrow: `flush_epoch` stages fail-closed and appends
   the WAL epoch record before mutating live state
   (`pool_server.rs:430-432`, `:485-495` region). H fails narrow:
   tombstone state today does not survive rollback+restart (§3.11).
10. **Bounds.** A fails: `i64::MAX` self-asserted amounts accepted (§3.1).
    B fails on `main`: `omni_send` refuses neither zero nor property 0 and
    caps no amount (C6, unmerged fix). C passes: zero payout refused
    (`force_exit.rs:647-649`), dust refused in `validate_exit_tx`. D fails
    narrow: the zero-payout boundary is refused safely but traps the
    smallest denomination (§3.6). E fails narrow: epoch `checked_add`
    exists, but zero-pending flush has no bound at all (§3.8). F fails
    narrow: `verify_quorum` refuses quorum 0 (`operator.rs:61-63`), but
    the no-coordinator path bypasses quorum entirely (§3.9). H fails:
    zero-amount notes accepted (§3.12). G: consensus-side amount bounds
    are outside the scoped guard.
11. **Script pushes / preimage sizes.** C/D pass: evidence OP_RETURN must
    be exactly `EXIT_MARKER || nullifier` (`force_exit.rs:1489-1495`
    region), vault scripts are exact-byte canonical
    (`wallet_verify_vault`, `force_exit.rs:478`), preimage is a pinned
    32-byte array in `ExitPackage` (`force_exit.rs:574`). A/B/E/F/G/H
    construct no scripts or preimages in the scoped paths (B broadcasts
    via RPC; destination exactness is item 2, already failed there).
12. **Mutation check.** C passes narrow: `importer_refuses_forged_scanned_
    evidence` (`tests/exit_l1.rs:665`) fails if the re-verification checks
    are deleted. D passes narrow: `tests/rotation_binding.rs` covers the
    spent/authority refusals in `rotate`. Everything else fails on `main`:
    there is no attack test for inflated deposits (A), peg-out wiring (B),
    empty force-flush (E — the existing test asserts the vulnerable
    behaviour, `tor_operators_and_epoch_policy_e2e.rs:235`), mismatched-
    root signing or unattested commits (F), managed-property deposits
    (G), or rollback leaf reuse / zero notes (H). Each §3 scope names its
    canonical test precisely so the landed fix can be mutation-checked by
    deleting its guard once.

---

## 5. Recommended filing order

Preconditions already scoped elsewhere come first; they are steps, not new
scopes. File in this order:

0. **Land the #626 stack** (with build-fix `bf13823809`) and run its tests —
   C8 must land before any peg-out wiring (§3.2), C30 before any
   `accept_note` wiring (§3.5, §3.7), C6 guards before the flush caller
   broadcasts. In parallel, land the #653 pack's two residue jobs when ready
   (C1 WAL persistence, C6 custody contract) and merge or park the #484
   census draft so Row 1 stops saying "pending #484".
1. **§3.3 G10 seal (S)** — cheapest burn-vector closure; do it before any
   exit-import caller is wired.
2. **§3.13 P35 (S)** and **§3.8 C2 (S)** — one-guard fixes on the live bridge/
   pool paths; P35 is a hard precondition for step 6.
3. **§3.12 V29 (S)** — trivial guard, ride alone or with step 2.
4. **§3.9 C3/P40 (M)** — bind operator signing and refuse unattested epochs
   before any multi-operator deployment; the refusal half (S) can land
   ahead of the signer-binding half.
5. **§3.1 V24 (L, gate #483)** and **§3.11 V23 (M, gate #482)** — the v3
   settlement layer must not gain a production caller until both land;
   neither needs to wait for the pooled path.
6. **§3.14 P37 (M)** — make stranded deposits recoverable before peg-out
   wiring makes the bridge busier.
7. **§3.4 G20 (L)** — cooperative/rotation builder; unblocks rotation
   execution (G5 residue, G6 window) without touching pooled paths.
8. **§3.2 P33 (L)** — pooled peg-out wiring, the most serious open harm;
   depends on step 0 (C8/C6) and step 2 (P35).
9. **§3.5 G14 (M) + §3.7 G19 labelling half (S)** — wallet accept path:
   derive/store packages and type-separate planned outpoints before any
   wallet credits a vault note. Depends on step 0 (C30).
10. **§3.6 G16 (M)** — fee-input exits; can ride with the serializer work in
    step 7.
11. **§3.10 C15 guard (S)** — managed-property screen; ride with the #653
    §3.5 runbook job.
12. **§3.15 fuzz (S + campaign)** — land #473 when convenient; run the
    campaign in parallel with the above. Findings file as their own jobs.

**Explicitly not filed:** C16 activation changes (parked/quarantined, §2.4);
R1/R2/Scenario-A builds (covenant-prototype quarantine, §2.5); supply-check
activation (§2.5); the census annex surfaces in §2.6 (separate census pack
if the maintainer wants them).

If only one job is filed first: **step 0** — land the #626 stack with its
build-fix and post test counts. Every later step's preconditions assume it,
and #653 §7 already reached the same conclusion for its four items.

---

## 6. Non-claims and limits of this pack

- This pack declares **no QA verdict** and no audit or red-team result. It
  reports which checks and tests exist in code at the pinned refs, and that
  branch tests on #613/#626 have not been observed to run (per #653).
- Severity ratings judge holder impact *if the path is wired as-is*;
  latent items are marked latent. A latent rating is not a claim that the
  harm is reachable on current `main` — in most scoped items the absence of
  a production caller is exactly what bounds today's blast radius.
- Two #543 ratings are corrected here on evidence, not preference: G5's
  library half (merged #494) and G10's scanned half (merged #529), both
  merged between #543's base (`53b1130583`) and current `main`. All other
  ratings are carried as #543 states them.
- PR/issue states were re-checked at pin time for the refs in §2.5 and §1;
  draft heads for #466/#473/#439 are quoted as of that check and should be
  re-pinned by whoever files §3.15 or the §2.5 follow-ups.
- Neighbouring items in §2.6 (census C4/C9–C14, C17–C24, partial G/V/P
  residues) are mapped, not scoped. Closing the §3 items does not close
  them, and no statement here should be read as covering them.
- No code was changed by this job. Build status: NOT BUILT. Test status:
  NOT TESTED.

