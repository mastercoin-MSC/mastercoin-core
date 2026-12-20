# PR #613 — Verify pack (holder-harm census C1/C6/C8/C30)

**Scope.** Independent, docs-only verification of PR #613's own diff
only. This pack changes no code, declares no QA verdict (Muse owns
verdicts), and makes no audit claim. It does not duplicate the
census evidence/scoping pack on `origin/muse/2328-306-census-open-items`
(`306-CENSUS-OPEN-C1-C6-C8-C30.md`, commit `97b5293b93`) or the
later superset fix verified in `626-VERIFY.md` (commit `eefe4b1dd9`);
where those packs are cited, the citation is named as their evidence,
not re-derived as this pack's.

**Headline result.** PR #613's title claims C1, C6, C8 and C30, but
its diff closes only **C8 and C30**. **C1 and C6 are untouched on
#613** — the vulnerable code is byte-identical to `main` and both
canonical attacks still succeed (§3, §4). The C1/C6 fixes exist only
on the later PR #626 branch. Separately, #613's own C8 regression
test carries a stale assertion that will fail when the suite first
runs (§5.3, Finding F-613-1). On those two grounds alone, #613
should not be described or merged as a four-item fix.

**Build/test honesty.** **NOT BUILT and NOT TESTED.** There is no
Rust toolchain in this sandbox (`cargo`/`rustc` are not on `PATH`
and no `~/.cargo/bin/cargo.exe` exists; WSL cannot be started), so
the targeted tests named in §7 could not execute. Every claim below
is a source read on the pinned refs in §1, plus `git diff`/`git grep`
evidence reproduced in §2. GitHub Actions on the draft PR remains
the tester of record. Nothing in this pack is a pass claim.

---

## 1. Re-pin: which head is PR #613?

There are no `origin/pr/*` refs in this checkout and `github.com`
is unreachable from the sandbox, so the head is re-pinned from
local `origin/muse/*` refs by elimination, and the reasoning is
recorded so a reader with GitHub access can falsify it in one step:

| Ref | Commit | What it is |
|---|---|---|
| `origin/main` (job branch base) | `084df34991e1f84fb86fc325f4e3667ef629813e` | `Merge pull request #543 …` — the merged holder-harm inventory |
| **PR #613 head (this pack)** | `c09720581d9e42e6d17b20b35f7549e1000a3135` on `origin/muse/20261219-2058-306-census-fixes` | Two commits: `e6a98186b1` (C30), `c09720581d` (C8). 6 files, +188/−30 vs `main` |
| PR #626 head (not this pack) | `bdb974f5c5b8a140502c2444dff65143a518daab` on `origin/muse/2156-306-census-fixes` | Three commits: `9d477bdf3d` (C30), `4de9ab8462` (C8), `bdb974f5c5` (C1/C6). 11 files, +350/−52 |
| Census source | `bbb13a88bf488c84fa17cd9cbd3f92a692778a27` on `origin/muse/20261218-1810-privilege-census` | `PRIVILEGE-CENSUS.md`, defines C1–C30. Not merged |
| Census scoping pack | `97b5293b93` on `origin/muse/2328-306-census-open-items` | Evidence/fix-scoping for the same four items; not duplicated here |

Why `c09720581d` is #613 and not #626: `626-VERIFY.md` at
`eefe4b1dd9` pins PR #626 by both `origin/muse/2156-306-census-fixes`
and `gh pr view 626` to `bdb974f5c5`. Exactly two `306-census-fixes`
branches exist locally; the other one (job 2058, earlier than job
2156, matching #613 < #626) is `c09720581d`. The job brief
independently names #613 as the earlier four-item-titled fix and
#626 as "a separate later fix for remaining census items," which
matches the commit order above: the "remaining" C1/C6 commit
(`bdb974f5c5`) exists only on the later branch. **Residual risk:**
this pin has not been confirmed against live GitHub from this
sandbox. If `gh pr view 613 --json headRefOid` disagrees with
`c09720581d…`, this pack's per-item findings apply to
`c09720581d` and must be re-pointed before use.

What the #613 diff touches (`git diff --stat origin/main...c09720581d`):

```text
 rust/crates/mastercoin-shielded/src/force_exit.rs  | 111 ++++++++++++++++++---
 rust/crates/mastercoin-shielded/src/l1_bridge.rs   |  31 ++++--
 .../tests/native_btc_sbtc_bridge_e2e.rs            |  11 ++
 .../mastercoin-shielded/tests/qa_findings_fix.rs   |  36 ++++++-
 .../mastercoin-shielded/tests/redteam_trio.rs      |  18 +++-
 .../mastercoin-shielded/tests/rotation_binding.rs  |  11 +-
 6 files changed, 188 insertions(+), 30 deletions(-)
```

Census numbering (from `bbb13a88bf`) vs the merged #543 inventory:
**C1 ≈ P39** (+ no-dedup half of P36), **C6 ≈ pooled-reserve RPC
residue**, **C8 ≈ P34**, **C30 = G11**.

| Item | In #613 title? | In #613 diff? | Discharges on #613? |
|---|---|---|---|
| C1 — unbacked peg-in mint | Yes | **No** (§3) | **No — attack still succeeds** |
| C6 — arbitrary reserve sends | Yes | **No** (§4) | **No — attack still succeeds** |
| C8 — frozen peg-out dequeued & lost | Yes | Yes (§5) | Yes for stated claim, code-read; test stale (§5.3) |
| C30 — pubkey-listed checkpoint forgery | Yes | Yes (§6) | Yes for stated claim, code-read |

---

## 2. Method (what was actually run)

All commands ran in this sandbox against local refs. A throwaway
detached worktree of the PR head was created inside the workspace
(`git worktree add .\wt613 origin/muse/20261219-2058-306-census-fixes
--detach`, HEAD confirmed `c09720581d…`) and removed after
inspection; no PR branch was modified. The targeted test command
was attempted once and failed before compilation:

```text
$ cargo test --release --manifest-path wt613/rust/Cargo.toml -p mastercoin-shielded --test native_btc_sbtc_bridge_e2e --test qa_findings_fix --test redteam_trio --test rotation_binding
cargo : The term 'cargo' is not recognized as the name of a cmdlet, function, script file, or operable program.
```

Decisive scope evidence (re-runnable by any reader):

```text
$ git diff origin/main...origin/muse/20261219-2058-306-census-fixes -- rust/crates/mastercoin-shielded/src/pool_server.rs
pool_server diff lines: 0
$ git grep -n 'peg_in_bound|reject_exodus|pegin_deposit' <613-head> -- rust/crates/mastercoin-shielded/src/
(no hits)
$ git grep -n 'signer_pubkeys' <613-head>
(no hits — the C30 field is fully replaced, no stale caller in tree)
```

All `file:line` citations below are on the #613 head
(`c09720581d`) unless marked "on main." Because `pool_server.rs`
and the `omni_send`/`send_to_address_btc` bodies are identical on
both refs, their line numbers coincide; that identity is itself
the C1/C6 evidence.

---

## 3. C1 — `POST /v2/pegin` mints unbacked notes — NOT FIXED on #613

**Census claim.** The pool admin Bearer holder submits
commitment + `note_pk` + envelope; the pool checks bearer + 33-byte
+ on-curve only, with no L1/deposit/range/asset proof, so an
unbacked note known to the attacker mints and later drains pooled
backing through genuine spend proofs.

**Evidence on #613 (identical to main).**

- `process_pegin` (`pool_server.rs:1423-1461`) checks the bearer
  token (`:1429`), requires the three JSON fields (`:1432-1438`),
  enforces 33-byte points (`:1444-1446`), then calls
  `st.peg_in(...)` at `:1450`. No deposit id, txid, amount, asset
  or range field is read.
- `apply_pegin_inner` (`pool_server.rs:306-337`) accepts iff both
  points are on-curve (`:313-317`), WAL-appends (`:318-328`) and
  pushes the note (`:329-336`). There is no duplicate-commitment
  check, so verbatim re-POST also double-mints.
- `git diff` for `pool_server.rs` between `main` and the #613 head
  is empty (§2). `peg_in_bound`, `pegin_deposit_ids` and
  `validate_pegin_deposit_id` do not exist on #613; they exist
  only on #626 (`bdb974f5c5`).

**Canonical attack on #613 — NOT REFUSED (code-read).** Obtain the
pool admin token (bridge-process compromise or token leak),
fabricate a note whose spending key and blinding the attacker
knows, `POST /v2/pegin` with its on-curve commitment/`note_pk`/
envelope. Every check on the path above passes, so the pool
returns `200 OK` with a spendable `note_index`. A later honest-
proof transfer or peg-out pays from other holders' backing. No
test on #613 submits an unbacked/replayed peg-in expecting
refusal; the attack test (`census_c1_pegin_deposit_binding_and_replay_refused`)
exists only on #626.

**Verdict for #613:** C1 remains fully open. Do not credit #613
with any part of C1, including replay refusal.

---

## 4. C6 — bridge RPC client broadcasts arbitrary reserve sends — NOT FIXED on #613

**Census claim.** Whoever holds the bridge's `omnicored` RPC
authority (or code execution in the bridge) can broadcast
arbitrary Omni/BTC sends from the peg reserve; the in-tree
client's only screens are string safety and (BTC path) an amount
ceiling.

**Evidence on #613 (identical to main).**

- `omni_send` (`l1_bridge.rs:201-216`) is `pub` with free
  `from_address`/`to_address`/`property_id`/`amount_atomic`. Its
  only checks are `validate_safe_rpc_str` on both addresses
  (`:208-209`; the 256-byte printable screen at `:234-244`). It has
  **no zero refusal, no amount bound, no `property_id == 0`
  refusal, no Exodus refusal, and no `validate_exit_address` call**
  — the amount is formatted straight into RPC params (`:210-214`).
- `send_to_address_btc` (`l1_bridge.rs:219-231`) bounds amount
  (`0` / `> MAX_BTC_SATS` refused at `:221-223`) but accepts any
  string-safe destination: no address-validity or Exodus check.
  `validate_exit_address` exists in the same file (`:440`) and is
  enforced at queue time, but neither broadcast method calls it.
- The #613 diff to `l1_bridge.rs` touches only the C8 flush logic
  (§5); `git diff` shows no change to either broadcast body.
  `reject_exodus_destination` and the pre-RPC guards exist only
  on #626 (`bdb974f5c5`), as does the attack test
  (`census_c6_reserve_send_guards_refuse_before_rpc`).

**Canonical attacks on #613 — NOT REFUSED (code-read).**

1. *Reserve drain:* `omni_send(peg_address, attacker, property,
   whole_reserve)` passes both string screens and broadcasts.
   (As the scoping pack notes, no `l1_bridge.rs` guard can bind a
   direct `omnicored` RPC holder; full C6 closure is a multisig
   custody decision. That residue does not change the #613
   finding: #613 adds not even the in-layer guards.)
2. *Confused-caller variants:* `omni_send(..., property_id = 0,
   ...)`, a zero amount, or an Exodus destination
   (`1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P`) are all broadcast
   without complaint. Exodus as a Class C reference silently
   misroutes per the repo's protocol notes (`AGENTS.md`).

**Verdict for #613:** C6 remains fully open, including in-layer.

---

## 5. C8 — frozen / unbroadcast peg-outs dropped — FIXED on #613 (with a stale test)

### 5.1 Fix evidence

`flush_pegouts_for_epoch` (`l1_bridge.rs:951-1034`):

- Frozen mature exits are no longer dequeued-and-dropped. At
  `:962-969` the exit is cloned into the report-only `blocked`
  vec **and pushed back** into `pending_pegouts`
  (`blocked.push(exit.clone()); self.pending_pegouts.push(exit);`),
  with a comment warning callers not to re-queue `blocked`
  entries. Because the push-back happens before
  `self.save_state()?` at `:985`, the persisted state also retains
  the frozen exit — a restart or a caller dropping `blocked` no
  longer destroys it.
- Mid-flush tail loss (P34 root) is also closed. The broadcast
  loop at `:1004-1032` matches on each RPC result instead of
  `?`; on `Err` it re-queues the never-attempted iterator tail
  (`self.pending_pegouts.extend(iter);` at `:1026`), best-effort
  persists (`let _ = self.save_state();` at `:1027`), and returns
  the error. The attempted exit itself stays dequeued — the
  conservative no-double-pay choice for an ambiguous broadcast,
  documented in code at `:1020-1025`.
- `force_exit` activation is untouched by this change; the flush
  path still has no shipped-daemon caller on either ref, so the
  fix lands ahead of wiring, as required.

### 5.2 Canonical attack on #613 — REFUSED by construction (code-read, NOT TESTED)

Insert the victim's `exit_address` into the `pub`
`frozen_exit_addresses` (`l1_bridge.rs:496`), queue a mature exit
to it, and flush. On `main` the exit survives only in the returned
`blocked` vec. On #613 the exit remains in `pending_pegouts`
(and in persisted state), so clearing the freeze and flushing
again pays it. The regression test on the head encodes exactly
this: `native_btc_sbtc_bridge_e2e.rs:226-253` freezes the
10 000-sat exit, flushes, asserts `pending_pegouts.len() == 1`
with the right address/amount (`:246-248`), unfreezes, flushes
again, and asserts `sent2.len() == 1` with an empty queue
(`:250-253`). An operator can still *delay* an exit indefinitely
by keeping it frozen — that is the freeze feature's intended
liveness power, not C8's destruction defect.

### 5.3 Finding F-613-1: the C8 test will fail as written on #613

The mock RPC server records **every** `sendtoaddress` request
(`native_btc_sbtc_bridge_e2e.rs:164-166`). After the fix, the test
performs two successful flushes (60 000 sats, then the unfrozen
10 000 sats), so the recorder holds **2** calls. But #613 leaves
main's pre-fix assertion untouched:

```text
native_btc_sbtc_bridge_e2e.rs:254-255 (on #613)
    let calls = sent_btc_calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
```

This predicts a test failure (`left: 2, right: 1`) the first time
the suite runs on #613 — the fix behaviour is right, the count
was not updated. Corroboration: the later #626 branch corrects
exactly this line to `assert_eq!(calls.len(), 2)` and adds a
`calls[1]` assertion for the `0.00010000` payment
(`native_btc_sbtc_bridge_e2e.rs:255-257` on `bdb974f5c5`). The
one-line repair on #613 is therefore known, but it is **not in
#613**. This pack is docs-only and makes no code change; the fix
belongs on the PR branch or by preferring the #626 superset.
Confidence: high by code-read (recorder + two flushes + stale
count), but the failure itself is **NOT TESTED** here (§2).

### 5.4 Residues (not blockers for the stated claim)

- On the broadcast-error path, tail persistence is best-effort
  (`let _ = self.save_state();`, `:1027`): if that write fails,
  the tail survives only in memory. Same family as the untouched
  queue-time `let _ = save_state()` (inventory P35), which #613
  does not claim.
- No test on #613 exercises the mid-flush broadcast-error tail
  re-queue (`git grep` for tail/broadcast-error tests under
  `tests/` returns nothing). That half of the fix is code-read
  only even once the suite runs.

**Verdict for #613:** C8's stated claim is discharged in code;
its regression test needs the one-line count fix before it can
pass; tail-requeue has no test.

---

## 6. C30 — binding checkpoints list pubkeys, verify nothing — FIXED on #613

### 6.1 Fix evidence

- `QuorumCheckpoint { payload, signer_pubkeys }` is replaced by
  `QuorumCheckpoint { payload, attestations }` where each
  `CheckpointAttestation { pubkey: [u8; 33], signature: Vec<u8> }`
  carries a serialized 65-byte Schnorr proof (`force_exit.rs:1310-1332`).
  `git grep signer_pubkeys` on the head is empty — no stale
  caller in the tree, including `contrib/mastercoin/poc-rs/`
  (which has no `force_exit.rs` mirror to keep in sync).
- `attest_binding_checkpoint` (`force_exit.rs:1348-1358`) signs
  `checkpoint_signing_context(pool_id, epoch, registry.root())`
  (`operator.rs:34`) with `prove_schnorr` (`shielded.rs:610`) —
  the same domain the pooled layer's `verify_quorum`
  (`operator.rs:59`) already checks.
- `wallet_verify_binding` (`force_exit.rs:1366-1418`) decodes the
  anchor and checks pool tag + epoch as before (`:1373-1382`),
  then at `:1387-1406` counts only **distinct expected operators**
  presenting a signature that deserializes and passes
  `verify_schnorr` (`shielded.rs:623`) over `(pool, epoch,
  anchored_root)`; fewer than 2 returns
  `CheckpointNotAuthenticated`. Off-curve pubkeys and
  non-deserializing signatures are skipped, not counted
  (`:1395-1400`). The Merkle binding proof is then verified
  against the anchored root (`:1408-1416`).
- `force_exit.rs` is byte-identical between #613 and #626
  (`git diff c09720581d bdb974f5c5 -- force_exit.rs` is empty).
- Quarantine intact: `FORCE_EXIT_ACTIVATION_BLOCK: i32 = i32::MAX`
  (`force_exit.rs:133`), with its pinning test at `:1847`. No
  activation parameter changes in the diff. No `src/bin` wiring
  added.

### 6.2 Canonical attacks on #613 — REFUSED in code + tests (NOT TESTED here)

| Attack | Refusal point | Test on head |
|---|---|---|
| Public operator pubkeys + garbage 65-byte sigs | Sigs fail `verify_schnorr`; count 0 < 2 (`:1401-1406`) | `force_exit.rs:1978-1985`; `qa_findings_fix.rs:112-115,121-125` |
| Genuine sigs over a different (attacker) root | Context binds `anchored_root` (`:1387`); sigs verify against wrong context → count 0 | `force_exit.rs:1989-1996` |
| One genuine attestation, duplicated | Distinct-set dedup (`:1390-1402`); count 1 < 2 | `force_exit.rs:1998-2005`; `qa_findings_fix.rs:108-111` |
| Genuine sigs from non-operator keys | `expected_operators` filter (`:1390`) | `qa_findings_fix.rs:116-119` |
| Empty / single attestation | Count < 2 (`:1405-1406`) | `qa_findings_fix.rs:106-107` |
| Stale epoch / wrong pool | Pre-existing checks (`:1376-1382`) | `qa_findings_fix.rs:133ff` (`finding_f6_stale_epoch_checkpoint_refused`) |

Positive path preserved: two real operator attestations verify
(`force_exit.rs:1963-1974`; `qa_findings_fix.rs:127`), and the
pre-existing suites were migrated to real keys
(`Scalar::from_u64(11/22/33)` → `mul_g_ct` pubkeys) in
`qa_findings_fix.rs`, `redteam_trio.rs` and
`rotation_binding.rs` — no test still passes bare pubkeys.

### 6.3 Residues

- Two *real* colluding operators can still attest a false root;
  C30 never claimed otherwise (quorum trust, unchanged).
- `checkpoint.attestations` length is caller-supplied and
  verified element-wise with an early skip for duplicates, but
  there is no explicit cap before the loop (`:1389`). Bounded in
  practice by checkpoint provenance; noted for checklist item 8.
- `accept_note`'s caller-supplied `vault_unspent: bool` and the
  absence of a funded-amount check are untouched by #613 and
  remain as scoped elsewhere; C30's claim was the missing
  signature verification only.

**Verdict for #613:** C30's stated claim is discharged in code,
with attack tests present for every forgery variant above.

---

## 7. Targeted tests — NOT RUN; exact rerun for the host/CI

No test executed in this sandbox (§2). Tests present on the head,
read but not run:

- C8: regression inside `qsb_sbtc_l1_pegin_private_mscs1_transfer_and_native_btc_pegout_e2e`
  (`native_btc_sbtc_bridge_e2e.rs:226-256`) — **predicted FAIL**
  on `calls.len()` per Finding F-613-1.
- C30: inline `force_exit.rs` module tests (`:1960-2005` forgery
  variants) plus `qa_findings_fix.rs` (`finding_f6_*`),
  `redteam_trio.rs`, `rotation_binding.rs` on real attestations.
- C1/C6: **no attack tests exist on #613** (they exist only on
  #626 as `census_c1_…` / `census_c6_…`).

Exact rerun on a host with cargo (from a clean checkout of
`c09720581d`):

```sh
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded \
  --test native_btc_sbtc_bridge_e2e --test qa_findings_fix \
  --test redteam_trio --test rotation_binding
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded \
  --lib force_exit
```

Expected by this pack's code-read: C30 tests pass; the bridge e2e
fails once at `calls.len()` until F-613-1 is repaired. That
expectation is a falsifiable prediction, not a result.

---

## 8. Mutation check — desk-checked, NOT RUN

One critical guard per fixed item (checklist item 12). Because
cargo is unavailable, each mutation below was traced by hand to
the test that must fail; none was executed. **Status: NOT RUN.**
The host/CI rerun should apply each one-line mutation on a
scratch checkout, confirm the named test fails, then revert.

| Item | Guard | Mutation | Test that must fail | Desk trace |
|---|---|---|---|---|
| C8 | `self.pending_pegouts.push(exit);` (`l1_bridge.rs:969`) | Delete the push-back (keep `blocked.push` clone) | `qsb_sbtc_…_e2e` at `native_btc_sbtc_bridge_e2e.rs:246` (`pending_pegouts.len() == 1` → 0) | Frozen exit returns to main's dequeue-and-drop; assertion and the second-flush payout (`:250-253`) both fail |
| C30 | `verify_schnorr(pk, &proof, &ctx)` gate (`force_exit.rs:1401`) | Replace condition with `true` (count any listed expected pubkey) | Garbage-sig forgery cases: `force_exit.rs:1983-1985` and `qa_findings_fix.rs:122-125` (expect `CheckpointNotAuthenticated`, get `Ok`) | Wrong-root cases also fail, since context binding is enforced only through this verification |
| C30 (alt) | `distinct_attesters.len() < 2` (`force_exit.rs:1405`) | Change `< 2` to `< 1` | Single/duplicated-attestation cases (`force_exit.rs:2003-2005`, `qa_findings_fix.rs:107-111`) | One operator (or one duplicated) would authenticate |
| C1/C6 | — | — | — | **No guard exists on #613 to mutate.** Mutation check is inapplicable until the #626 guards land; this is itself the finding (§3, §4) |

---

## 9. Security checklist (job §B, 12 items) — applied to #613's diff

| # | Item | Verdict on #613 | Reason |
|---|---|---|---|
| 1 | Balances belong to addresses; absolute CLTV, no per-coin CSV | N/A | No balance or timelock semantics changed; `FORCE_EXIT_ACTIVATION_BLOCK = i32::MAX` untouched (`force_exit.rs:133`) |
| 2 | Mainnet Omni ignores witness outputs; P2PKH/P2SH only; refuse Exodus/lock/empty | **FAIL (unchanged from main)** | #613 adds no Exodus/destination guard to `omni_send`/`send_to_address_btc` (`l1_bridge.rs:201-231`); that is C6, fixed only on #626. Queue-time `validate_exit_address` (`:440`) pre-exists and is not on the broadcast path |
| 3 | Reorgs/rollbacks: every credit rolls back with the journal | N/A (no new credit path) | C8 persistence ordering is crash-consistency (item 9); no journal/rollback code changed. C1's WAL replay surface is untouched because C1 is untouched |
| 4 | Replay: deposits, bundles, signature leaves cannot be reused | **FAIL for deposits; PASS for checkpoint sigs** | Deposit/commitment replay at the pool is unguarded on #613 (`pool_server.rs:306-337`, C1). C30 sigs are bound to `(pool, epoch, root)` so cross-root/epoch replay attests nothing (`force_exit.rs:1387-1406`) |
| 5 | Nullifiers bound to the note | N/A | No nullifier construction changed |
| 6 | Anchors checked against real roots | PASS (C30 scope) | Attestations verify over the anchored root and the Merkle proof verifies against it (`force_exit.rs:1387,1414-1416`) |
| 7 | Network bound and compared | PASS (touched paths) | C30 context binds `pool_id` + epoch + root; binding leaf carries `network_tag` (`force_exit.rs:1408-1413`, pre-existing). No new unbound surface |
| 8 | Untrusted counts capped before allocating | WEAK PASS | No new length-driven allocation. `checkpoint.attestations` is iterated without an explicit cap (`force_exit.rs:1389`); each element is cheap-skipped or one Schnorr verify. Acceptable for operator-supplied checkpoints; a cap would be defence-in-depth, not a C30 blocker |
| 9 | Crash consistency: reserve before broadcast | PASS (C8 scope) | Frozen exits are re-queued **before** `save_state()?` (`l1_bridge.rs:969,985`); mid-flush tail is re-queued and best-effort persisted before `Err` returns (`:1026-1028`). Best-effort (`let _ =`) tail persist noted in §5.4 |
| 10 | Bounds at 0, `i64::MAX`, `0xffff` | N/A → FAIL by omission for C6 | #613 introduces no new bound and needs none for C8/C30. The missing zero/property-0 bounds on `omni_send` are C6 (§4), unfixed here |
| 11 | Exact script push encodings | N/A | No script construction changed |
| 12 | Mutation: deleting a critical check fails a test | **FAIL (not demonstrated)** | Guards + tests identified and desk-traced (§8) but no mutation was executed; C1/C6 have no guard to mutate on #613 |

---

## 10. Non-duplication and what remains

- **vs the scoping pack (`97b5293b93`):** that pack verifies all
  four claims on `main` and scopes residual jobs. This pack
  verifies #613's diff against those claims. Its headline ("land
  the stacked #626 fix") is consistent with §3/§4 here: #613
  cannot substitute for #626 on C1/C6.
- **vs `626-VERIFY.md`:** that pack verifies the superset head
  `bdb974f5c5` and blocks it on a compile error (E0063) in the
  C1 commit — a defect #613 cannot have, since #613 has no C1
  commit and no `pool_server.rs` change. Conversely, Finding
  F-613-1 (§5.3) is specific to #613; #626 already carries its
  repair. `force_exit.rs` (C30) is identical on both heads, so
  C30 sections agree by construction; this pack re-derived its
  line evidence on `c09720581d` rather than copying.
- **Remaining before any merge decision on #613:** (a) retitle or
  split so C1/C6 are not credited to #613 — or close #613 in
  favour of the #626 chain once its build-fix lands; (b) repair
  F-613-1 (`calls.len()` 1 → 2, plus the `calls[1]` amount
  assertion); (c) run the §7 commands and the §8 mutations on a
  cargo host and post counts on the PR; (d) confirm the §1 pin
  against live GitHub. Until (c) runs, C8/C30 here are
  code-read-correct, not test-proven.

**Summary for the PR thread (evidence only, no verdict):** #613 =
`c09720581d` (local-ref pin, §1). C8 fixed in code with a stale
test count (F-613-1); C30 fixed in code with full forgery-variant
tests; C1 and C6 absent — canonical attacks not refused. NOT
BUILT / NOT TESTED in this sandbox; exact rerun in §7.
