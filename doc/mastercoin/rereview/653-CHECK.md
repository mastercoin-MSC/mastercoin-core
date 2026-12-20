# PR #653 — Second-lineage check of the holder-harm census scoping pack

**What this pack is.** A docs-only, second-lineage re-check of PR #653
(`306-CENSUS-OPEN-C1-C6-C8-C30.md`, the C1/C6/C8/C30 evidence and
fix-scoping pack). It re-pins the heads of PRs #653, #613 and #664 from
fresh `origin` refs, traces each census item
(census → #653 scope → #613 fix → #664 verification), flags any item
whose scope was narrowed, split, or dropped without a named residual,
cross-checks #653 against PR #543's holder-harm inventory (the current
merged inventory) and against #653's own source claims, and states the
residual open-item list as found. It changes no code, declares no QA
verdict (Muse owns verdicts), and makes no audit claim: it reports
which checks and tests exist and which were executed here.

**Headline result.** #653's scoping is substantially sound: all four
census claims re-verify on current `main`, its two named residues
(C1 WAL persistence, C6 custody) are real and correctly scoped, and it
drops no census item silently. Three defects are found, none of them a
silent drop: (1) #653 scopes C1/C6 against the #626 superset while
PR #613 — the branch a reader would land first — contains no C1/C6
code at all, so #653's "PARTIAL (do not re-scope the covered half)"
wording over-credits #613 unless the reader follows its filing order
to #626; (2) #653's security-checklist "on #626 stack" column
overstates two verdicts (checklist items 8 and 10) for code the fix
itself introduces or leaves unbounded; (3) neither #653 nor #664
executed the C30 tests, and execution here shows one migrated test
(`minor_m1_degenerate_operator_keys_refused`) already fails on the
#613 head — a break #664's code-read prediction ("C30 tests pass")
misses. Detail and evidence follow; the residual list is in §6.

**Build/test honesty.** Targeted tests were executed in this seat for
the #613 head (see §7 for exact commands and counts). The bridge e2e
could not bind a socket inside the sandbox, so Finding F-613-1 (§4.3)
remains code-read here, corroborated by the recorder source. This pack
was written on `main` at the pin in §1; no PR branch was modified.

---

## 1. Re-pin: actual heads from fresh refs

Refs were re-fetched in this seat (`git fetch origin`, `git ls-remote`,
and `gh pr view --json headRefOid`), so the pins below are confirmed
against live GitHub, unlike the earlier packs' local-ref pins.

| Ref | Commit | Confirmation |
|---|---|---|
| `origin/main` | `084df34991e1f84fb86fc325f4e3667ef629813e` | Merge of PR #543; also this job's branch base |
| PR #543 head (merged) | `0166e9db3ddf1f4b42d653059e150472cb128a6a` | `gh` + `ls-remote` agree; second parent of the `main` merge |
| PR #653 head | `97b5293b93953d68397d9a000d040b1abe8d6222` on `muse/2328-306-census-open-items` | `gh` + `ls-remote` agree; 1 commit, 1 file (+595) vs `main` |
| PR #613 head | `c09720581d9e42e6d17b20b35f7549e1000a3135` on `muse/20261219-2058-306-census-fixes` | `gh` + `ls-remote` agree; 2 commits (`e6a98186b1` C30, `c09720581d` C8), 6 files (+188/−30) |
| PR #626 head (superset, context) | `bdb974f5c5b8a140502c2444dff65143a518daab` on `muse/2156-306-census-fixes` | `gh` + `ls-remote` agree; 3 commits (C30, C8, C1/C6), 11 files (+350/−52) |
| PR #664 head | `150cd6627aed99f9ede4a65302e1c20cc9065c83` on `muse/20261220-0008-mcb-verify-613-holder-harm` | `gh` + `ls-remote` agree; 1 commit, 1 file (+455) |
| Census source | `bbb13a88bf488c84fa17cd9cbd3f92a692778a27` on `muse/20261218-1810-privilege-census` | `ls-remote` agrees with #653's pin; `PRIVILEGE-CENSUS.md` read at this commit |
| Build-fix branch (context) | `bf138238096031dcbc5d666edb1e76ed01e12163` on `muse/2255-306-626-build-fix` | `ls-remote` agrees with #653's pin |

Two consequences. First, #664's §1 residual risk ("this pin has not
been confirmed against live GitHub") is now resolved: `gh pr view 613`
returns exactly `c09720581d…`, so #664's per-item findings stand as
pointed. Second, #653's §1 statement that "there are no
`origin/pr/*` refs in this checkout" described its sandbox, not the
repository; it does not affect any pin, because #653 derived the same
commits from `origin/muse/*` refs, and every one of its §1 pins
re-verifies exactly above. No head has moved since either pack was
written.

## 2. Method

Every `file:line` citation in #653 §§2–5 was re-read on `origin/main`
(`084df34991`); the census text was re-read at `bbb13a88bf`; the #543
inventory was re-read as merged on `main`
(`doc/mastercoin/evidence/306-HOLDER-HARM-INVENTORY.md`); the #613 and
#626 diffs were re-derived with `git diff origin/main...<head>`; and
#664's claims were checked against the #613 head it names. Targeted
tests were executed on the #613 head (§7). Line numbers below are on
`origin/main` unless a head is named.

---

## 3. Cross-check: #653 against the census and the #543 inventory

### 3.1 Census claims — all four re-verify as quoted

| Item | Census (at `bbb13a88bf`) | #653 rendering | Re-check |
|---|---|---|---|
| C1 | `pool_server.rs:306,1423`; bearer + 33B + on-curve only, no L1/deposit/range/asset proof | §2, CONFIRMED | Agrees. `apply_pegin_inner` (`pool_server.rs:306-337`) accepts iff both points are on-curve (`:313-317`); `process_pegin` (`:1423-1461`) reads no deposit, amount, asset, or range field |
| C6 | `l1_bridge.rs:201,219,292`; "check only string safety/amount<=21M" | §3, CONFIRMED, one bound weaker than census states | Agrees, and #653's correction is right: `omni_send` (`l1_bridge.rs:201-216`) has **no** amount bound and no zero refusal; the ≤21M-style bound (`MAX_BTC_SATS`, `:58`) exists only on `send_to_address_btc` (`:219-231`) |
| C8 | `l1_bridge.rs:305,743` (census-era lines); frozen exits diverted to `blocked`, not re-queued, dequeued before broadcast | §4, CONFIRMED, lines moved | Agrees. On `main` the mechanism sits at `flush_pegouts_for_epoch` (`l1_bridge.rs:951-1015`): `mem::take` (`:955`), frozen exits to the local `blocked` vec only (`:962-963`), `save_state()?` before broadcast (`:978-979`) |
| C30 | `force_exit.rs:1046,1076,1149` (census-era lines); bare `signer_pubkeys` Vec, count ≥2 listed pubkeys, no signature verification | §5, CONFIRMED (modelled, unwired) | Agrees. On `main`: `QuorumCheckpoint { payload, signer_pubkeys }` (`force_exit.rs:1315-1318`); `wallet_verify_binding` (`:1337-1372`) counts distinct listed pubkeys (`:1354-1361`) and verifies no signature |

#653's §1 correction on C27/C28 also re-verifies: no commit on either
fix branch (`c09720581d`, `bdb974f5c5`) mentions C27 or C28, and the
census marks both PR416-only. A reader must not treat them as closed;
#653 says exactly that. This is a scoping *addition*, not a drop.

### 3.2 #543 inventory equivalences — three exact, one weak

| #653 mapping | #543 source | Verdict |
|---|---|---|
| C1 ≈ P39 (+ no-dedup half of P36) | P39 (`306-HOLDER-HARM-INVENTORY.md:403-409`); P36 (`:373-381`) | Exact. P39 is the same bearer-gated unbacked mint; P36's pool half is the same missing dedup #653 folds into C1 |
| C6 ≈ "pooled BTC sits in the bridge node's wallet" residue | Cross-cutting residues (`:439-443`) | **Weak — flagged.** #543 has no rated P-item for arbitrary reserve sends; the cited lines describe pooled BTC custody in prose, with no mitigation rating. #653 is transparent that this is a residue mapping, but a reader tracking rated harms will find no #543 row whose closure C6 tracks. C6 is effectively census-only in the current inventory |
| C8 ≈ P34 | P34 (`:359-366`) | Exact, including the mid-flush tail-loss half |
| C30 = G11 | G11 (`:147-156`) | Exact; #543 names G11 one of its three most serious open harms (`:30-32`) |

Neighbouring inventory items #653 touches but does not scope — P33
(peg-out unwired), P35 (queue-time `save_state` swallowed), the
bridge-side halves of P36/P38, and #482 — are all named as out of
scope in #653 §8. Naming them there is what keeps them from being
silent drops; §6 below carries them forward.

## 4. Item-by-item lineage: census → #653 scope → #613 fix → #664 verification

### 4.1 C1 — unbacked peg-in mint

- **#653 scope:** claim CONFIRMED on `main`; #626 draft
  (`bdb974f5c5`) rated PARTIAL; residues named (invented deposit ids
  pass; restart forgets the memory-only consumed set); ready-to-file
  job scoped for the WAL-persistence residue only, with pool-side L1
  verification explicitly out of scope pending a maintainer design
  decision (#653 §2.4–2.5).
- **#613 fix:** none. `git diff origin/main...c09720581d --
  pool_server.rs` is empty; `peg_in_bound` and `pegin_deposit_ids` do
  not exist on the #613 head. The vulnerable bodies are byte-identical
  to `main`.
- **#664 verification:** agrees — C1 NOT FIXED on #613, canonical
  attack not refused (#664 §3). Re-verified here.
- **Scoping flag (F-653-1, wording, not a drop):** #653's "PARTIAL
  (do not re-scope the covered half)" is true only of #626. Read
  against #613 — whose title claims C1 — the covered half does not
  exist. #653 does distinguish the subset from the superset (§1 table,
  §8 "should not be merged separately") and its filing order ("land
  the #626 stack first") closes the gap, so no item is dropped; but
  the §7 summary row ("Draft fix: Partial — `bdb974f5c5` on #626")
  is the line a landing reviewer will quote, and it does not say
  "#613 contains none of this". #664 supplies that sentence; this
  check confirms #664 is the pack that prevents a C1 mis-credit.
- **Residues #653 names that survive even #626 (re-verified):**
  (a) invented well-formed deposit ids still mint, because the pool
  never checks L1 (`pool_server.rs` on `bdb974f5c5`: `peg_in_bound`
  checks format, consumed-set, and duplicate commitment only);
  (b) `pegin_deposit_ids` (`pool_server.rs:228` on that head) is
  memory-only — the `WAL_REC_PEGIN` record carries no deposit id and
  WAL replay never restores the set. Both stand. One ordering detail
  #653 does not name: on #626 `peg_in_bound` inserts the id *after*
  `peg_in` succeeds, so the guard's durability depends entirely on
  the (absent) WAL carriage — the build-fix commit `bf13823809`
  names this; #653's restart residue covers the consequence.

### 4.2 C6 — arbitrary reserve sends

- **#653 scope:** claim CONFIRMED on `main`, with the bound correction
  in §3.1 above; #626 draft rated "PARTIAL by construction"; structural
  residue named (no in-layer guard binds a direct `omnicored` RPC
  holder; closure is a multisig-custody deployment decision); small
  `from_address` gap named; job scoped as pin/narrow-the-API plus a
  custody runbook, or record accepted-risk (#653 §3.4–3.5).
- **#613 fix:** none. The #613 diff to `l1_bridge.rs` touches only the
  C8 flush logic; `omni_send`/`send_to_address_btc` are byte-identical
  to `main`, and `reject_exodus_destination` does not exist on #613.
- **#664 verification:** agrees — C6 NOT FIXED on #613, including the
  in-layer guards (#664 §4). Re-verified here.
- **Scoping flag:** F-653-1 applies identically. In addition:
  (F-653-2) #653 §6 rates checklist item 10 "PASS on touched paths"
  for the #626 stack, but #626's `omni_send` still has **no upper
  amount bound** (zero and property-0 refusals and destination guards
  only, `l1_bridge.rs:201-232` on `bdb974f5c5`). The census's
  "amount<=21M" phrase never applied to `omni_send`, so no census
  requirement is dropped; the checklist wording nevertheless claims
  a bound the fix does not add. The correct stack verdict is
  "PASS for zero/property-0/destination; no upper cap, as on `main`".
- **Residue stance:** #653's statement that no change inside
  `l1_bridge.rs` can close C6 is correct and is the right reason the
  item must end as either a custody deployment or an explicit
  accepted-risk record — not as "fixed" on any bridge-only branch.

### 4.3 C8 — frozen / unbroadcast peg-outs dropped

- **#653 scope:** claim CONFIRMED on `main` (latent until peg-out
  wiring, P33); #626 draft rated COMPLETE for the stated claim; no new
  job spec; landing checklist = land the stack, run the e2e, then
  record closed (#653 §4.4). P35 explicitly recorded as *not* closed
  by C8 (§4.1, §7).
- **#613 fix:** present and code-correct. `flush_pegouts_for_epoch`
  on `c09720581d` (`l1_bridge.rs:951-1034`): frozen exits are cloned
  into the report-only `blocked` vec **and** pushed back into
  `pending_pegouts` before `save_state()?`, so neither a dropped
  `blocked` vec nor a restart destroys them; the broadcast loop
  re-queues the never-attempted tail (`pending_pegouts.extend(iter)`)
  and returns the error, with the attempted exit left dequeued as the
  no-double-pay choice. `force_exit.rs` aside, this half of #613 is
  identical in substance to #626's `4de9ab8462`.
- **#664 verification:** agrees (FIXED in code), plus Finding F-613-1:
  the regression test's final recorder assertion still expects 1
  `sendtoaddress` call where the fixed code makes 2
  (`native_btc_sbtc_bridge_e2e.rs:254-255` on #613; #626 corrects it
  to 2 with a `calls[1]` amount assertion). Re-verified here by
  reading the mock recorder (`:164-166` records every call) against
  the two successful flushes in the test (`:226-253`).
- **Scoping flags:** #653's COMPLETE rating is correct for the stated
  claim. Two narrower points it does not name, both found by #664 and
  confirmed here: (i) the mid-flush tail persist on #613/#626 is
  best-effort (`let _ = self.save_state()`), so a failed write leaves
  the tail memory-only — #653 §6 folds this into "P35 remains" without
  distinguishing the new best-effort site from the pre-existing
  queue-time one; (ii) no test on either head exercises the
  broadcast-error tail re-queue, so that half is code-read only.
  Neither re-opens the stated claim; both belong on the residual list.

### 4.4 C30 — forged binding checkpoints

- **#653 scope:** claim CONFIRMED on `main` (modelled, unwired;
  `FORCE_EXIT_ACTIVATION_BLOCK = i32::MAX`, `force_exit.rs:130`);
  #626 draft rated COMPLETE; no new job spec; landing checklist gates
  any exit-wallet wiring job on this merge, with the caller-supplied
  `vault_unspent: bool` named as a wiring-time replacement, not part
  of the library fix (#653 §5.4).
- **#613 fix:** present, and byte-identical to #626
  (`git diff c09720581d bdb974f5c5 -- force_exit.rs` is empty).
  `QuorumCheckpoint` now carries `CheckpointAttestation { pubkey,
  signature }` (`force_exit.rs:1310-1332` on #613);
  `wallet_verify_binding` (`:1366-1418`) counts only distinct expected
  operators whose 65-byte Schnorr proofs verify over
  `checkpoint_signing_context(pool_id, epoch, anchored_root)`; the
  Merkle proof is then checked against that anchored root.
- **#664 verification:** agrees (FIXED in code, attack tests present
  for each forgery variant). Re-verified here, with one executed
  correction in §7: the migrated suites are not all green.
- **Scoping flags:** #653's deferral of `vault_unspent` / funded-amount
  checking to wiring time is a *named* split, not a silent drop — the
  census itself bundles it into C30's reproduction ("caller
  vault_unspent bool (no funded-amount check)"), so the split must
  stay visible on the residual list until a wiring job replaces the
  bool with a real UTXO lookup. (F-653-3) #653 §6 rates checklist
  item 8 "PASS (coarse) … unchanged" for the stack, but the fix
  introduces a new untrusted count it never examines:
  `checkpoint.attestations` is a caller-supplied Vec iterated
  element-wise with one Schnorr verification per distinct expected
  pubkey and no explicit cap before the loop (`force_exit.rs:1389`
  on #613). #664's "WEAK PASS" is the better verdict; the exposure is
  bounded by checkpoint provenance, so this is defence-in-depth, not
  a blocker — but "unchanged" is not accurate for code the fix adds.

---

## 5. Was anything narrowed, split, or dropped without a named residual?

| Candidate | #653 treatment | This check |
|---|---|---|
| C1 value/amount binding (pool never verifies deposit exists or matches minted value) | Named residue; L1 verification explicitly out of scope pending maintainer design decision (§2.5) | **Not dropped.** Correctly split |
| C1 restart/replay (consumed set memory-only) | Named residue with ready-to-file WAL job (§2.5) | **Not dropped.** Job is correctly prerequisite-gated on the #626 stack landing |
| C1 legacy `peg_in` remains `pub` on #626 (in-process callers can bypass `peg_in_bound`; tests call it directly) | Not mentioned | **Minor unnamed surface.** The census item is the HTTP endpoint, which #626 does bind; direct `peg_in` callers are local-process trust (census C4 territory). Recorded here so a landing review demotes or documents it deliberately |
| C6 direct-RPC holder (no bridge code runs) | Named structural residue; custody runbook or accepted-risk (§3.5) | **Not dropped.** Correctly split |
| C6 `from_address` not pinned to `peg_address` | Named "one small gap"; pinned-or-demoted in the §3.5 job | **Not dropped** |
| C6 upper amount bound on `omni_send` | Checklist claims PASS on stack; fix adds no cap (F-653-2) | **Wording overstates; no census requirement dropped** (census bound never applied to `omni_send`) |
| C8 tail persist best-effort; tail re-queue untested | Folded into "P35 remains"; untested half not named | **Under-specified, not dropped.** Carried to §6 |
| C30 `vault_unspent: bool` / funded-amount check | Named wiring-time requirement (§5.4) | **Not dropped.** Correctly split; must stay open until wiring |
| C30 `attestations` count uncapped | Checklist says "unchanged" (F-653-3) | **Missed by #653;** #664 catches it as WEAK PASS. Defence-in-depth only |
| P33/P35/P36-bridge/P38/#482 neighbours | Named out of scope (§8) | **Not dropped** |
| C27/C28 | §1 correction: not fixed by 2058/2156, PR416-only | **Not dropped;** #653 adds the warning |

Net: no census item, and no half of an item, is silently dropped by
#653. The three findings (F-653-1 wording over-credit of #613,
F-653-2 item-10 overstatement, F-653-3 item-8 "unchanged") are
precision defects in how the scope is described, each corrected by
#664 or by this check, and each carried into §6 so it cannot be lost.

## 6. Residual open-item list, as found

On `main` (`084df34991`) all four items remain open. In landing order:

1. **Land the fix stack.** #626 (`bdb974f5c5`) does not compile
   (E0063: `flush_epoch`'s staged `Self { .. }` clone omits
   `pegin_deposit_ids`, `pool_server.rs:504` on that head); the
   one-field repair is `bf13823809`. #613 (`c09720581d`) compiles but
   carries only C8/C30. Until a compiling stack merges and its tests
   run, every fix below is code-read only.
2. **C1 (open on `main` and on #613; partial on #626):**
   (a) WAL-persist deposit ids (#653 §2.5 job);
   (b) pool-side L1 verification of deposit existence/amount —
   maintainer design decision, unfiled;
   (c) legacy `pub peg_in` bypass — demote or document at landing.
3. **C6 (open on `main` and on #613; in-layer partial on #626):**
   custody closure (multisig reserve + runbook) or an explicit
   accepted-risk record (#653 §3.5 job); `from_address` pin included.
4. **C8 (open on `main`; fixed in code on #613/#626):** repair
   F-613-1 (`calls.len()` 1 → 2) if landing #613 rather than #626;
   run the e2e; add a broadcast-error tail-requeue test; the
   best-effort tail persist and queue-time P35 remain open.
5. **C30 (open on `main`; fixed in code on #613/#626):** run the
   suites (one migrated test currently fails — §7); gate any
   exit-wallet wiring on this merge; at wiring, replace
   `vault_unspent: bool` with a real UTXO lookup and re-check the
   uncapped `attestations` iteration.
6. **Neighbours #653 names but does not scope (still open):** P33,
   P35, bridge-side P36/P38, #482, C27/C28. Closing C1/C6/C8/C30
   closes none of them.

## 7. Targeted tests — executed here

Commands run in this seat with `cargo 1.100.1` on a detached checkout
of the #613 head (`c09720581d`); `main` controls run on this job's
branch base. Only targeted tests were run; no full suite.

```text
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded --lib force_exit
  #613 head: 7 passed, 0 failed
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded --test qa_findings_fix
  #613 head: 7 passed, 1 FAILED — minor_m1_degenerate_operator_keys_refused
  main control (same test, --test qa_findings_fix minor_m1): 1 passed
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded \
  --test native_btc_sbtc_bridge_e2e qsb_sbtc_l1_pegin_private_mscs1_transfer_and_native_btc_pegout_e2e
  #613 head: FAILED to run — test binary panics on
  "bind 127.0.0.1:0: Operation not permitted (os error 1)"
  inside the sandbox; F-613-1 therefore stands on code-read (§4.3),
  not on an executed failure
```

The `minor_m1` failure is a #613 migration regression, not a C30
logic failure: #613 changed `ops()` in `qa_findings_fix.rs` from
hash-derived `synthetic_pubkey(b"op1")` values to real
`Scalar::from_u64(11/22/33)` keys, so the test's second assertion —
which relied on the holder key equalling `synthetic_pubkey(b"op1")`
— no longer presents a degenerate quorum and `VaultDescriptor::new`
returns `Ok` where `Err(DegenerateQuorum)` is asserted
(`qa_findings_fix.rs:196` on #613). Neither #653 (which executed
nothing, and says so) nor #664 (which predicted "C30 tests pass")
catches this. The repair belongs on the fix branch: restore the
holder/operator key collision the assertion intends, using the new
real keys. Mutation checks (checklist item 12) were desk-traced by
#664 §8 and are not re-claimed as executed here.

---

## 8. Security checklist (12 items), walked per PR

Verdicts judge each PR's own diff: #653 and #664 are docs-only, so
code items are N/A for them unless the pack's own claims misstate the
code; #613 is the only code change. Quarantine held throughout: no
activation parameter moved on any head
(`FORCE_EXIT_ACTIVATION_BLOCK = i32::MAX`, `force_exit.rs:130` on
`main`, `:133` on #613), and no EVM/Arbitrum, QSB-mainnet, #38, #294,
or #306-prototype surface is touched.

| # | Item | #653 | #613 | #664 |
|---|---|---|---|---|
| 1 | Balances belong to addresses, not coins; absolute CLTV, not CSV | PASS (in scope): peg-outs pay an exit address (`l1_bridge.rs:1002,1005` on `main`); force-exit timelock is absolute CLTV with activation parked (`force_exit.rs:130,133-135`). Docs-only, no semantics changed | PASS: no balance/timelock semantics changed; activation constant untouched | N/A: docs-only; its N/A agrees |
| 2 | Mainnet Omni ignores witness outputs; P2PKH/P2SH only; reject Exodus/lock/empty | FAIL on `main`, correctly stated: neither broadcast method validates destination or refuses Exodus (`l1_bridge.rs:208-209,220`); queue-time `validate_exit_address` (`:440`) is not on the broadcast path. "PASS (narrow)" for the stack is accurate for #626's guards | FAIL (unchanged from `main`): #613 adds no destination/Exodus guard; C6 unfixed | FAIL (unchanged), correctly stated (#664 §9) |
| 3 | Reorg/rollback of every credit | FAIL on `main`, correctly stated: peg-in credits are keyed to no L1 deposit; bridge `minted_txids` is not purged on rollback (P38). Stack residue FAIL is also correct (memory-only ids) | N/A (no new credit path); C1 untouched, so the `main` FAIL simply persists unaddressed | N/A, correctly stated |
| 4 | Replay of deposits/bundles/leaves | FAIL on `main`, correctly stated: verbatim peg-in replay mints twice (`pool_server.rs:306-337`). Stack "PASS in-process / FAIL after restart" is exact | FAIL for deposits (C1 unguarded); PASS for checkpoint signatures (bound to pool/epoch/root, `force_exit.rs:1387-1406` on #613) | Same split verdict, correctly stated |
| 5 | Nullifiers/seeds bound to the note | N/A, correctly stated: none of C1/C6/C8/C30 constructs a nullifier or seed | N/A: no nullifier construction changed | N/A, correctly stated |
| 6 | Anchors checked against real roots | FAIL on `main`, correctly stated: `wallet_verify_binding` checks the proof against whatever root the payload carries, authenticated by listing pubkeys (`force_exit.rs:1354-1368`). Stack PASS is correct (Schnorr over pool/epoch/root gates the root) | PASS (C30 scope): attestations verify over the anchored root and the Merkle proof verifies against it (`force_exit.rs:1387,1414-1416` on #613) | PASS (C30 scope), correctly stated |
| 7 | Network bound and compared | PASS (narrow), correctly stated: binding leaf carries `network_tag` and the checkpoint binds pool tag + epoch (`force_exit.rs:1344-1353,1362-1367`); peg-in has no network field, acceptable only because deposits are unverified there (items 3–4) | PASS (touched paths): C30 context binds pool + epoch + root; no new unbound surface | PASS (touched paths), correctly stated |
| 8 | Untrusted counts capped before allocating | PASS (coarse) on `main` is fair (2 MiB HTTP cap, `pool_server.rs:1028-1042`; bridge state cap, `l1_bridge.rs:511`), but "unchanged" for the stack is inaccurate — F-653-3 | WEAK PASS: no new length-driven allocation, but `attestations` iterates uncapped (`force_exit.rs:1389` on #613) | WEAK PASS, correctly stated; better than #653 here |
| 9 | Crash consistency — reserve before broadcast | FAIL on `main`, correctly stated (frozen exits released before broadcast, `:962-963,979`; mid-flush tail dropped, `:1002,1009`; queue-time errors swallowed, `:919,943`). Stack PASS covers C8's two loss paths; tail best-effort persist is folded into "P35 remains" (§4.3) | PASS (C8 scope): re-queue precedes `save_state()?`; tail re-queued before `Err`. Best-effort (`let _ =`) tail persist noted | PASS (C8 scope), correctly stated, with the best-effort note #653 omits |
| 10 | Bounds at 0xffff / i64::MAX / zero | FAIL on `main`, correctly stated (`omni_send` refuses neither zero nor property-0 and caps nothing, `l1_bridge.rs:201-214`). Stack "PASS on touched paths" overstates — F-653-2 (no upper cap added) | FAIL by omission for C6 (no new bound; zero/property-0 still broadcast); N/A for C8/C30 proper | "N/A → FAIL by omission for C6", correctly stated |
| 11 | Exact script push encodings; OP_FALSE empty push; pinned preimage sizes | N/A, correctly stated: none of the four items constructs a script or reveals a preimage | N/A: no script construction changed | N/A, correctly stated |
| 12 | Mutation check — deleting a critical increment fails a test | FAIL on `main`, correctly stated (no guard exists to delete; suites assert the vulnerable behaviour). Stack "not demonstrated" is honest: attack tests exist but had never executed | FAIL (not demonstrated at pack time): guards and tests identified and desk-traced by #664, none executed there. Execution here (§7) shows the C30 lib tests green but one migrated integration test already red for an unrelated assertion, so a mutation run must first repair `minor_m1` to be readable | FAIL (not demonstrated), correctly stated as desk-check only |

## 9. Non-claims and limits of this check

- This pack declares **no QA verdict** and no audit or red-team
  result. It reports which checks exist in code, which tests exist,
  and which targeted tests were executed in this seat (§7), nothing
  more. Muse owns verdicts.
- The bridge e2e (F-613-1) and all mutation checks remain unexecuted
  here: the sandbox refuses socket binds, and mutations were
  desk-traced by #664 rather than re-run. Both are stated as
  code-read, not as results.
- PR draft/open states and titles are quoted from `gh` at the pins in
  §1; if any head moves, §4's per-item verdicts must be re-pointed
  before use, exactly as #664 §1 warns for its own pin.
- No code was changed by this job. Files changed: this pack only.
