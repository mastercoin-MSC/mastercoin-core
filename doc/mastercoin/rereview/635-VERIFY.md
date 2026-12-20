# PR #635 — Verify-the-verify pack (packs for #626 and #627)

- Pack under review: PR #635 `docs(rereview): verify packs for PR #626 and PR #627`, draft, base `main`.
- Pack head (re-pinned 19 Dec 2026 via `gh pr view 635`): `eefe4b1dd9f91d00cc40d6ddb64bbafc391082bd`. Pack base `origin/main` = `084df34991e1f84fb86fc325f4e3667ef629813e` (reproduced with `git rev-parse origin/main`). Pack diff: 2 docs only (`626-VERIFY.md` +60, `627-VERIFY.md` +57) — confirmed with `git diff --stat`.
- Underlying heads, also re-pinned via `gh pr view`: #626 `bdb974f5c5b8a140502c2444dff65143a518daab` (3 commits `9d477bdf3d`, `4de9ab8462`, `bdb974f5c5`; 11 files, +350/−52 — diff stat reproduced), #627 `eb0d1e1afbdd6a7a00db618008e3c1143540a7a9` (single commit, one file `doc/mastercoin/evidence/STAGE4-CLEAN-REBUILD.md` +252 — reproduced).
- This branch changes docs only; no code was modified. This pack reports reproduction evidence only and makes no audit claim. Muse owns the QA verdicts.

## 1. Headline reproduction — #626 does not compile (REPRODUCED)

In a clean worktree at the pinned #626 head (`/tmp/wt626`), foreground, `cargo 1.100.1` at `~/.cargo/bin`:

```text
$ cd rust && cargo test -p mastercoin-shielded --test native_btc_sbtc_bridge_e2e census_
error[E0063]: missing field `pegin_deposit_ids` in initializer of `ShieldedPoolState`
   --> crates/mastercoin-shielded/src/pool_server.rs:504:26
    |
504 |         let mut staged = Self {
    |                          ^^^^ missing `pegin_deposit_ids`
error: could not compile `mastercoin-shielded` (lib) due to 1 previous error
```

This matches the #635 pack §1 verbatim, including file and column (`pool_server.rs:504:26`). The staged literal at lines 504–517 lists `pool_id … swaps` with no `pegin_deposit_ids`; the field itself is at `pool_server.rs:228` and is initialised in the constructor at `:247/:260`. Consequence as the pack states: **NOT TESTED** — no targeted test on this head can run until the one-field fix lands. The pack's `DO NOT MERGE as-is` summary is supported by this reproduction. (Fix jobs running in parallel elsewhere were not inspected; this pack judges only the pinned head.)

## 2. #626 citation spot-checks (code read on `bdb974f5c5`)

| Pack citation | Finding here |
|---|---|
| `pegin_deposit_ids` at `pool_server.rs:225` | **Line drift −3:** field is at `:228` (`pub struct ShieldedPoolState` at `:210`). Substance correct; number stale by 3 lines. |
| Census refs `pool_server.rs:306,1423`, `l1_bridge.rs:201,219`, `l1_bridge.rs:305,743` | These are census-era lines from `PRIVILEGE-CENSUS.md` at commit `bbb13a88bf` (verified: that commit adds the file; its table cites `pool_server.rs:1423`/`306`, `l1_bridge.rs:201`/`:219`, `:305`/`:743` against the audited `main`). On the #626 head the corresponding code sits at `process_pegin` `:1476` (route `:1219`), `omni_send` `:201` (exact), `send_to_address_btc` `:234`, `frozen_exit_addresses` `:526`, `flush_pegouts_for_epoch` `:984`. The pack labels them as census claims, so the era difference is disclosed in structure, but a reader must not expect those numbers on the head. |
| C1 fix | Reproduced: `peg_in_bound` (`:338`) calls `validate_pegin_deposit_id` (`:54`, 64-hex txid, optional `:vout` ≤10 decimal digits), refuses consumed ids (`:346`) and duplicate commitments (`:352`), inserts at `:355`; `process_pegin` (`:1504`) passes the request `deposit_id`. In-memory-only residue reproduced: `pegin_deposit_ids` appears nowhere in `wal.rs`, so a restart forgets consumed ids. |
| C6 fix | Reproduced: both send paths refuse before any RPC — zero amount and property-0 in `omni_send` (`:201`), `validate_exit_address` + `reject_exodus_destination` at `:223–224` and `:237–238`, zero/oversize BTC at `send_to_address_btc`. |
| C8 fix | Reproduced: frozen exits are cloned into the `blocked` report and pushed back onto `pending_pegouts` (`:995–1001`); dequeued state is saved before broadcast; on broadcast error the un-attempted tail is re-queued and saved while the attempted exit stays dequeued. |
| C30 fix | Reproduced: `CheckpointAttestation { pubkey, signature }` (`force_exit.rs:1315`), `checkpoint_signing_context(pool_id, epoch, root)`, `attest_binding_checkpoint` (`:1348`), `CheckpointNotAuthenticated` refusals (`:1406`), `FORCE_EXIT_ACTIVATION_BLOCK: i32 = i32::MAX` (`:133`) unchanged. |
| Tests named in pack §3 | Present as cited: `census_c1_pegin_deposit_binding_and_replay_refused` (`native_btc_sbtc_bridge_e2e.rs:267`), `census_c6_reserve_send_guards_refuse_before_rpc` (`:295`). None could execute (§1), so the pack correctly claims no pass/fail for them. |

No #626 pack claim failed to reproduce. The only corrections are the two line-number drifts above; neither changes the pack's conclusions.

## 3. #627 honesty audit — spot-checks (Mac, foreground)

The #627 pack claims guest work NOT RUN and local statics RUN. The guest half (SSH `Permission denied`, `TcpTestSucceeded: False`, `netstat` listener) originates from a Lenovo sandbox; this Mac seat has no such guest, so those probes are **not reproducible here** — the #635 pack already says exactly this, and nothing in #627 depends on the guest being up. What reproduces:

```text
$ git rev-parse origin/port/core-v32.1
f160441ede13da4829ba1e32953bdd7f50f83e65            # matches pack freeze head
$ git ls-tree -r --name-only <ref> -- src/omnicore/ | wc -l   # main 206, port 167
$ git ls-tree -r --name-only <ref> -- test/functional/ | grep -c omni_  # main 32, port 15
$ git log --oneline f0de87f040..origin/port/core-v32.1   # 4 commits (a4118d65..f160441e)
$ git diff --stat f0de87f040..origin/port/core-v32.1 | tail -1  # 186 files changed, 55178 insertions(+)
$ git diff --shortstat origin/main..origin/port/core-v32.1 -- src/omnicore/
144 files changed, 2710 insertions(+), 23727 deletions(-)
# CMainConsensusParams, both refs: MSC_SEND_BLOCK=249498, MSC_DEX_BLOCK=290630,
# MSC_SP_BLOCK=297110, MSC_METADEX_BLOCK=400000 (testnet/regtest 0 on both)
# NEVER_ACTIVATED_BLOCK: present in main rules.h:15, absent in port rules.h — as packed
# test/functional/omni_reorg.py present at the port head — as packed
```

Freeze recomputation (not re-run by #635; run here): parsing `FREEZE-MANIFEST.md` at `a7652ff0f0` yields 172 hash rows covering 167 unique `src/omnicore/` files (the 5 parser/`rules.cpp` files are listed twice, in §1a and §1b); SHA-256 over each committed blob at `f160441e` gives `checked=167 (unique) mismatches=0`, `set_equal=True`. The pack's `checked=167 mismatches=0` therefore reproduces in substance; its "manifest entries parsed: 167" counts unique files, not raw rows. One command-text imprecision in both #627 and #635: the omni-test count is written as `git ls-tree --name-only <ref> test/functional/` — the 32/15 numbers reproduce only with `-r` (full-path listing), as run above. Numbers correct; command as printed under-specifies the flag. Commit `eb0d1e1a` is dated 19 Dec 2026 22:01 −0500, consistent with the packed 21:58–22:00 probe window. Guest build status remains **NOT BUILT** and guest dynamics **NOT TESTED**, exactly as both packs state.

## 4. Security checklist — walked per underlying PR

Verdicts below are this job's assessment of the pinned heads; "agrees" means the #635 pack's corresponding verdict was checked and holds.

### PR #626 (shielded census fixes)

| # | Item | Verdict | Reason |
|---|---|---|---|
| 1 | Balances to addresses not coins; absolute CLTV not CSV | N/A — agrees | No balance/timelock code in the diff; `FORCE_EXIT_ACTIVATION_BLOCK` verified untouched at `i32::MAX`. |
| 2 | Mainnet Omni ignores witness outputs; P2PKH/P2SH only, reject Exodus/lock/empty | PASS (narrow) — agrees | C6 rejects Exodus destinations pre-RPC (`reject_exodus_destination`, mainnet + testnet forms read in code); no output-type parsing changed, so the broader rule is out of this PR's scope. |
| 3 | Reorg/rollback of every credit | FAIL (residue) — agrees | Consumed-deposit set is in-memory only (no `wal.rs` record); restart re-opens deposit replay. Named in the PR's own comments and in the pack. |
| 4 | Replay of deposits/bundles/leaves | PASS in-process / FAIL after restart — agrees | Deposit-id + commitment replay refused in-process (C1); restart replay open per #3. No bundle/leaf path changed. |
| 5 | Nullifiers/seeds bound to the note | N/A — agrees | No nullifier/seed construction in the diff. |
| 6 | Anchors checked against real roots | PASS — agrees | C30 verifies Schnorr attestations over `(pool_id, epoch, root)` plus the binding Merkle proof against the anchored root; forged/wrong-root/duplicate cases refused in code. Tests exist but did not run (§1). |
| 7 | Network bound and compared | PASS — agrees | Attestation context binds pool/epoch/root; deposit ids carry no network field, acceptable only with the named pool-side L1-verification residue. |
| 8 | Untrusted counts capped before allocating | N/A — agrees | No untrusted-length allocation added; attestation vectors are verified element-wise. The WAL epoch encoder caps batch/attestation counts (`u32`/`u16` conversions), pre-existing. |
| 9 | Crash consistency — reserve before broadcast | PASS — agrees | C8 persists dequeued state before broadcast, never dequeues frozen exits, and re-queues + persists the un-attempted tail on error. |
| 10 | Bounds at 0xffff / i64::MAX / zero | PASS (touched paths) — agrees | Zero amounts refused (C6); vout suffix capped at 10 digits; no new overflow-prone arithmetic read. |
| 11 | Exact script push encodings, OP_FALSE empty push, pinned preimages | N/A — agrees | No script construction in the diff. |
| 12 | Mutation check — deleting a critical increment fails a test | FAIL (not demonstrated) — agrees | Attack-style tests exist per item but none executed; the head does not compile, so no mutation run is possible. Re-check after the compile fix. |

### PR #627 (docs/evidence only)

All twelve items **N/A — agrees with the pack**: the PR adds one markdown evidence file and touches no `src/`, Rust, consensus, or test code. Items 3 and 8 constrain the follow-up guest run design (reorg soak; fresh testnet parse), not this report. The only PASS in play anywhere is the mechanical freeze hash check (§3 here), which is a file-integrity result, not a security verdict.

## 5. Bottom line for QA

- #626 headline (`E0063`, NOT TESTED): **reproduced exactly**. The #635 pack is accurate; its DO-NOT-MERGE-as-is summary stands on the pinned head. Minor line drifts (§2) do not affect it.
- #627 honesty claims: every locally checkable number **reproduced**; guest claims are unverifiable from this seat by construction and are correctly labelled NOT RUN / NOT BUILT / NOT TESTED in both packs.
- Build status: #626 head **FAIL (E0063)**; #627 guest **NOT BUILT**. Test status: #626 **NOT TESTED** (blocked); #627 guest **NOT TESTED**, local statics reproduced. No audit claim is made here; verdicts belong to Muse QA.
