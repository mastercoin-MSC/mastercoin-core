# Verify pack — PR #643 RotationConfirmed production caller (#306, PR #621 follow-on)

- **Scope of this pack:** independent verification evidence for PR #643 only.
  It records what was checked, what passed, what was refused, and what could
  not be tested. It does not declare a QA verdict; Muse owns QA verdicts.
  No audit or red-team claim is made anywhere in this file.
- **Reviewer:** Muse Code lane (`muse-wonder-full-1.0`), job
  `20261219-2358-mcb-verify-643-rotation-caller`. This lane did not author
  PR #643 or any file it changes. Nothing was posted on PR #643.
- **Branch/workspace:** branch `muse/20261219-2358-mcb-verify-643-rotation-caller`
  created from `origin/main`. This file is the only change. Docs only —
  PR #643 and its branch were not modified, rebased, or pushed to.
- **Headline result:** on the pinned head below, the production caller
  advances a transfer to `ROTATION-CONFIRMED` only through the fail-closed
  depth gate, and every pre-confirmation surface stays `PROVISIONAL`.
  The three canonical attacks are refused within the caller's trust
  boundary; the boundary itself (a trusted, admin-authenticated L1 watcher
  whose evidence is not re-verified in this crate) is documented as a
  residual in §5, not hidden.

---

## 1. Pinned head and diff (re-pinned from a fresh origin ref)

Re-pinned on 2026-12-19 from a fresh `git fetch origin --prune` plus
`git fetch origin pull/643/head` and cross-checked with `gh pr view 643`.

| Item | Value |
|---|---|
| PR | #643 `feat(shielded): #306 wire RotationConfirmed production caller (PR #621 follow-on)` |
| State | `OPEN`, draft (`isDraft: true`), `mergeable: MERGEABLE` |
| Head branch | `muse/2257-306-621-rotation-confirmed-wiring` |
| Pinned head (exact) | `6fd792b17530ddf19dc93aa8db384f75e8fe638a` — identical via `origin/muse/2257-306-621-rotation-confirmed-wiring`, `refs/pull/643/head`, and `gh` `headRefOid` |
| Base | `main` at `084df34991e1f84fb86fc325f4e3667ef629813e` (merge of PR #543) |
| Commits | 2: `d373631610` DB-1 provisional surfacing (the stacked PR #621 commit) + `6fd792b175` production caller wiring |
| Diff (base → head) | 4 files, +694 / −3 (see below) |

```
doc/mastercoin/design/FORCE-EXIT.md                                |  21 ++++
rust/crates/mastercoin-shielded/src/force_exit.rs                  | 190 ++++++
rust/crates/mastercoin-shielded/src/pool_server.rs                 | 286 +++++-
rust/crates/mastercoin-shielded/tests/rotation_confirmed_wiring.rs | 200 ++++++
```

Note on scope: because the head stacks the PR #621 commit, the diff against
`main` contains both halves — the `TransferState` surfacing type (#621) and
the production caller (#643 proper, second commit: `pool_server.rs` +272,
new integration test, doc update). This pack verifies the combined head,
with the caller as the focus.

Quarantine check: the diff touches no EVM/Arbitrum code, no QSB activation,
no #38/#294 surface, and no #306 covenant prototype. The only new constant
is the WAL tag `WAL_REC_ROTATION_OBSERVED = 0x07`; `ROTATION_CONFIRMATIONS
= 6` pre-exists unchanged on `origin/main`
(`force_exit.rs:139` on main). Every activation parameter is unchanged;
activation stays parked.

---

## 2. Caller trace — `RotationConfirmed` fires only on a confirmed L1 rotation

DB-1 (Antony, 19 Dec 2026, Option 2): a transfer IS a rotation. A transfer
is `PROVISIONAL` until the L1 rotation confirms into a fresh vault naming
the recipient; only then may it surface as confirmed, showing its rotation
tx and block. All line numbers below are on the pinned head
`6fd792b175`.

### 2.1 The gate (single construction site)

- `rust/crates/mastercoin-shielded/src/force_exit.rs:148` —
  `pub const ROTATION_CONFIRMATIONS: u32 = 6;`
- `force_exit.rs:792-794` — `rotation_is_final(c)` is `c >= 6`.
- `force_exit.rs:837-854` — `TransferState::from_rotation` returns
  `RotationConfirmed` only when **both** `rotation_tx` and
  `rotation_block` are `Some(..)` **and** `rotation_is_final(confirmations)`;
  every other input falls through to `Provisional` (`force_exit.rs:852`).
- A repo-wide search confirms `force_exit.rs:846` is the **only**
  construction of `RotationConfirmed` in `src/`; all other mentions are
  matches, labels, or formatting of an existing value. There is no second
  path that mints the confirmed variant in production code.
- `force_exit.rs:858-860` — `accepted_unconfirmed()` is
  `Provisional { confirmations: 0 }` by definition.
- Presentation can never over-claim from a provisional value:
  `status_label` (`force_exit.rs:872-877`), `is_final`
  (`force_exit.rs:864-866`), `exposure` (`force_exit.rs:881-886`),
  `json_fields` (`force_exit.rs:892-909`, provisional emits
  `"final":false` and no `rotation_tx` field), and `Display`
  (`force_exit.rs:912-934`) all branch on the variant, so a provisional
  transfer cannot be rendered as final by any of these surfaces.

### 2.2 Acceptance always starts provisional (never pre-confirmation final)

- `pool_server.rs:390-394` — `record_transfer_accepted` inserts
  `accepted_unconfirmed()` via `entry(..).or_insert_with(..)`, so first
  acceptance is provisional and re-application never resets an advanced
  state.
- Immediate path: `apply_transfer_m2_inner` records acceptance after the
  notes/nullifiers commit (`pool_server.rs:533`), reached from
  `submit_transfer_m2` (`pool_server.rs:353-355`).
- Epoch-queue path: `queue_transfer_m2` records acceptance when queued
  (`pool_server.rs:383`), before any flush.
- Inline HTTP paths mirror this: `process_transfer` records acceptance and
  returns `accepted_unconfirmed().json_fields()`
  (`pool_server.rs:1817-1823`); `process_epoch_submit` does the same for
  queued transfers (`pool_server.rs:1898-1903`). Pool acceptance therefore
  never reads as L1 confirmation on any response.

### 2.3 The production caller (only advancing path)

- `pool_server.rs:417-425` — `ShieldedPoolState::confirm_rotation` is the
  public production caller; it delegates to
  `apply_rotation_observed_inner` (`pool_server.rs:427-461`).
- Unknown transfers are refused first: `pool_server.rs:435-437` returns
  `Err("unknown tx_digest")` if the digest was never accepted, so
  confirmation cannot be attached to a forged digest.
- Depth is **derived, never caller-asserted**:
  `pool_server.rs:438-442` computes `tip - block + 1` (saturating), or `0`
  when `tip < block`. The caller supplies `(rotation_tx, rotation_block,
  chain_tip)`; there is no confirmations parameter to inflate.
- The derived depth is recomputed through the fail-closed gate:
  `pool_server.rs:443-447` calls `TransferState::from_rotation(..)`, so a
  shallow observation stores `Provisional`, not an error and not a
  confirmation.
- Durability before visibility: the WAL record is appended
  (`pool_server.rs:448-457`, tag `0x07` at `pool_server.rs:53`) **before**
  the in-memory store (`pool_server.rs:459`); a WAL failure propagates
  with `?` and the state does not advance.
- HTTP entry: `POST /v2/transfer/confirm-rotation` is routed at
  `pool_server.rs:1388-1398` to `process_confirm_rotation`
  (`pool_server.rs:1628-1679`), which requires the admin bearer token
  (`pool_server.rs:1634-1636`, `401` otherwise), validates all four fields
  and both 32-byte lengths (`pool_server.rs:1637-1657`), maps unknown
  digests to `404` (`pool_server.rs:1670-1673`), and only then calls
  `confirm_rotation` (`pool_server.rs:1661`).
- Read surface: `transfer_state` (`pool_server.rs:398-400`) and
  `GET /v2/transfer/<digest>` (`pool_server.rs:1400-1406` →
  `process_transfer_get`, `pool_server.rs:1599-1620`) return the stored
  state; a confirmed value always carries `rotation_tx`/`rotation_block`
  via `json_fields` (`force_exit.rs:898-907`), satisfying the DB-1 rule
  that a confirmed transfer shows its rotation tx/block. Unknown digests
  return `404` (`pool_server.rs:1611-1613`), never a defaulted state.
- Surfacing only: `transfers` (`pool_server.rs:217`) is presentation
  state. It is excluded from `state_root` (`pool_server.rs:256-…` hashes
  pool id, note-tree root, nullifiers, and swaps only), so confirmation
  moves no funds, mints no notes, and changes no validation. The
  `force_exit.rs:804-808` doc states the same contract.
- Epoch flush preserves advancement: `flush_epoch` clones `transfers`
  into the staged state (`pool_server.rs:578`), re-applies queued
  transfers through the idempotent `or_insert_with` (`pool_server.rs:581`,
  `390-394`), and adopts the staged map only on success
  (`pool_server.rs:607`). A transfer confirmed while queued is not reset
  to provisional by the flush.
- WAL replay recomputes through the same gate: record `0x07` is
  length-checked (`pool_server.rs:925-928`) and applied via
  `apply_rotation_observed_inner(.., write_wal=false)`
  (`pool_server.rs:933-940`). Observations that precede their digest
  (rotation seen while the transfer was still in the volatile queue) are
  buffered and drained in WAL order once the digest lands
  (`pool_server.rs:466-485`, drained at `pool_server.rs:871-872` and
  `922-923`); leftovers for never-flushed transfers are dropped together
  with the queue, so replay cannot resurrect a confirmation without its
  transfer.
- Design doc matches code: `doc/mastercoin/design/FORCE-EXIT.md:612-632`
  names `confirm_rotation`, the admin endpoint, derived depth, WAL
  persistence, and reorg downgrading. No doc/code mismatch was found on
  these points.

**Conclusion of trace:** within production code, `ROTATION-CONFIRMED` is
reachable only as `confirm_rotation → apply_rotation_observed_inner →
from_rotation` with derived depth ≥ 6 and both evidence fields present.
No provisional, pre-confirmation, acceptance, queue, flush, or replay path
constructs it.

---

## 3. Targeted tests on the PR head (throwaway worktree)

Tests ran in a throwaway worktree at `pr643-head`
(`6fd792b175`), Rust `cargo 1.100.1` / `rustc 1.100.1`, macOS arm64.
Only targeted tests were run; no full suite was run. The PR commit message
states its tests were not run locally by its author lane; the runs below
are this pack's own executions.

| Command (in `rust/`) | Result |
|---|---|
| `cargo test -p mastercoin-shielded --test rotation_confirmed_wiring` | **1 passed** (`provisional_transfer_confirms_through_production_path`, 11.78s) |
| `cargo test -p mastercoin-shielded --lib force_exit` | **8 passed**, incl. new `unconfirmed_transfer_never_reports_final` |
| `cargo test -p mastercoin-shielded --test rotation_binding` | **6 passed** (neighbouring rotation suite, regression check) |
| `cargo test -p mastercoin-shielded --test wal_epoch_atomicity` | 1 passed, **1 failed — environmental** (below) |
| Throwaway probe `--test verify643_probe` (§4) | **3 passed** |

Environmental failures (not PR regressions): this sandbox refuses socket
binds (`bind 127.0.0.1:0: Operation not permitted`). The failing
`wal_persists_epoch_checkpoints_and_quorum_failure_is_atomic` test and the
two `wallet_daemon` HTTP lib tests fail with the identical bind error on
untouched `origin/main` (`084df34991`), verified by re-running them in a
separate main worktree. PR #643 does not touch `wallet_daemon.rs`. The
HTTP socket layer of the new endpoints is therefore **untestable in this
sandbox** and was verified by code inspection (§2.3) plus direct-API tests
instead; it is not claimed as exercised end-to-end over HTTP here.

What the PR's own tests cover (assertions read in full):

- `tests/rotation_confirmed_wiring.rs:89-200` drives two real M2 transfers
  (immediate + queued) from provisional to confirmed through
  `confirm_rotation`, including forged-digest refusal (:122-133), shallow
  depth (:135-144), tx/block on the read surface (:146-167),
  confirm-while-queued surviving `flush_epoch` (:169-178), reorg rollback
  (:180-186), and WAL-replay restore (:188-199).
- `force_exit.rs` unit test `unconfirmed_transfer_never_reports_final`
  sweeps depths `0..6` and every partial-evidence combination
  (depth-only, tx-only, block-only, shallow tx+block), asserting
  `PROVISIONAL` / `final:false` / no `rotation_tx` throughout.

---

## 4. Canonical attacks

Each attack was tried against the real PR-head code through the public
API (`submit_transfer_m2` → `confirm_rotation` → `transfer_state` /
`replay_from_wal`) in a throwaway probe test kept outside this branch.
Verdicts use refused / not refused / untestable per attack.

### 4.1 Caller fired on an unconfirmed rotation — REFUSED (within trust boundary)

- Depths 1–5 (`tip = block + depth − 1`) all stayed `PROVISIONAL`;
  `tip < block` (0 confirmations) stayed `PROVISIONAL`; depth 6 confirmed.
  The boundary is exactly `ROTATION_CONFIRMATIONS`, with no off-by-one:
  `tip = block + 5` gives 6 confirmations and confirms, `tip = block + 4`
  gives 5 and does not.
- Partial evidence (missing tx, missing block) is refused by
  `from_rotation` (`force_exit.rs:842-853`) and covered by the PR unit
  test; the production caller always passes both fields, so this arm is
  defence-in-depth for other `from_rotation` callers.
- **Not refused — trusted evidence (see §5.1):** the caller checks depth
  arithmetic only. An admin caller supplying a fabricated
  `(rotation_tx, rotation_block=1, chain_tip=u32::MAX)` confirms a
  transfer with no L1 proof; the probe demonstrates this succeeds. The
  gate refuses *shallow or partial* claims, not *false* claims from the
  bearer-token holder. No code in this crate checks that `rotation_tx`
  exists in `rotation_block`, that the block is in the best chain, or that
  the rotation names the recipient in a fresh vault.

### 4.2 Double-fire on reorg / replay — REFUSED as double-effect; downgrade needs re-observation

- Double-fire: calling `confirm_rotation` twice with identical evidence
  returned the identical `TransferState`, left `state_root()` and
  `notes.len()` unchanged, and appended a second identical WAL record
  that replays to the same value. There is no counter, credit, or event
  to double-spend; the operation is an idempotent overwrite
  (`pool_server.rs:459`).
- Reorg: re-observing with `tip = block − 1` downgraded a confirmed
  transfer to `PROVISIONAL`, and WAL replay after the downgrade restored
  the downgraded (provisional) state — the last observation wins, in both
  directions (probe-verified, plus PR test :180-186).
- Replay: confirm → replay restored `ROTATION-CONFIRMED` with tx/block;
  downgrade → replay stayed `PROVISIONAL`. Replay re-derives through
  `from_rotation` (`pool_server.rs:934-940`), so a hand-edited WAL record
  with shallow depth cannot replay as confirmed either.
- **Residual (push model):** downgrading happens only when the watcher
  re-reports with a lower tip. If a reorg orphans the rotation and the
  watcher never re-observes, the stored `ROTATION-CONFIRMED` (with its
  now-stale tip) persists across restarts. This is inherent to the
  report-driven design and is stated here so the merge decision prices
  it; it affects display only, never balances.

### 4.3 Confirmed exit silently dropped — REFUSED

Read as: a legitimately confirmed transfer quietly loses its confirmed
surfacing (the surfacing-layer analogue of a dropped exit; this PR moves
no exit funds).

- Unknown-digest confirmation is an explicit `Err` / HTTP `404`, creates
  no entry, and confirms nothing (`pool_server.rs:435-437`, `:1670-1673`;
  probe-verified).
- WAL-before-memory (`pool_server.rs:448-459`): a failed WAL append
  aborts before the store, so memory never shows a confirmation that
  restart would lose.
- Confirmed state survives `flush_epoch` (PR test :174-178) and WAL
  replay (PR test :191-199; probe re-verified), including the
  confirm-while-queued ordering via deferred replay
  (`pool_server.rs:466-485`).
- The one deliberate drop is consistent, not silent loss: an observation
  for a queued transfer that never flushed is dropped on replay together
  with the volatile queue itself — the transfer is gone too, so no
  confirmed-without-transfer or transfer-without-record split arises.
- Untestable here: crash-mid-append torn-tail behaviour of the new record
  relies on the existing WAL torn-tail machinery (untouched by this PR);
  the record is fixed-length (73 bytes) and length-checked on replay
  (`pool_server.rs:926-928`), but a torn-write fault-injection run was
  not performed in this pack.

### 4.4 Mutation check on the confirmation gate — both mutations killed

Performed in the throwaway worktree, then restored byte-for-byte
(`git status` clean afterwards; wiring test re-run green after restore):

- **M1 — delete the store** (`self.transfers.insert(..)` in
  `apply_rotation_observed_inner` removed): `rotation_confirmed_wiring`
  **FAILED** at `tests/rotation_confirmed_wiring.rs:158`
  (`assertion failed: read.is_final()`), exactly as the test header
  (`:9-12`) predicts. The read surface stays provisional forever without
  the store, and the test catches it.
- **M2 — weaken the gate** (`rotation_is_final` changed to `>= 1`):
  `unconfirmed_transfer_never_reports_final` **FAILED**
  (`left: "ROTATION-CONFIRMED", right: "PROVISIONAL"`) and the wiring
  test's shallow-depth assertion **FAILED** as well. A one-confirmation
  rotation can no longer pass unnoticed.

---

## 5. Residuals and trust boundary (read before merging)

1. **Trusted watcher (main residual).** There is no in-repo L1 watcher:
   the only production entry is the admin endpoint, and
   `confirm_rotation` trusts its `(rotation_tx, rotation_block,
   chain_tip)` inputs apart from depth arithmetic and digest existence.
   DB-1's "confirmed L1 rotation into a fresh vault naming the recipient"
   is therefore enforced by the operator's watcher, not by this code.
   This matches the PR's stated design (surfacing layer; callers keep
   owning rotation construction) and the bearer-token gate mirrors
   peg-in/epoch-flush, but a compromised or buggy watcher can surface a
   false `ROTATION-CONFIRMED`. Impact is display-only (no funds move),
   yet display is precisely what DB-1 exists to make trustworthy.
2. **Stale confirmation after unreported reorg** — see §4.2. Mitigation
   is operational (watcher must re-observe on tip changes); nothing in
   the pool expires a confirmation on its own.
3. **Type-level bypass for embedders (by design, note only).**
   `TransferState` is a `pub` enum with `pub` fields and
   `ShieldedPoolState::transfers` is a `pub` map, so in-crate/embedding
   code can construct or insert `RotationConfirmed` without
   `from_rotation` (probe-verified). No production code does so today
   (§2.1), but the gate is a convention for embedders, not a type-level
   proof. External (HTTP) callers cannot reach either bypass.
4. **Unauthenticated read surface.** `GET /v2/transfer/<digest>` needs
   no token (mirrors `GET /v2/swap/<id>`): anyone who learns a
   `tx_digest` can read its state and, once confirmed, its rotation
   tx/block. The digest is a 32-byte value returned to the submitter;
   treat it as a bearer capability for read purposes.
5. **Unbounded `transfers` growth.** One entry per accepted transfer is
   kept for the life of the pool and across WAL replay; there is no
   eviction. Long-lived pools grow this map (and WAL replay work)
   monotonically. Operational note, not a correctness defect.
6. **Ad-hoc JSON number parsing.** New `extract_json_u32`
   (`pool_server.rs:1962-1973`) takes the first `"key"` match, accepts
   only ASCII digits, caps at 10 digits, and rejects overflow via
   `parse::<u32>()` — fail-closed to `400` on the admin path. Duplicate
   keys resolve to the first occurrence; admin-only input makes this a
   robustness note, not an attack surface for non-admins.

None of these residuals contradicts the PR's own claims; items 1–2 are
the design's stated trust boundary made explicit. They are recorded so
the merge decision is taken with them in view, not as blockers asserted
by this pack.

---

## 6. Security checklist (item by item)

| # | Item | Verdict | Reason (head `6fd792b175`) |
|---|---|---|---|
| 1 | Balances belong to addresses not coins — absolute CLTV not CSV | N/A | Surfacing-only diff; no balance, vault, CLTV/CSV, or exit-script code touched. Pre-existing constants (e.g. `CLTV_*`, `force_exit.rs:142-144`) unchanged. |
| 2 | Mainnet Omni ignores witness outputs — P2PKH/P2SH only, reject Exodus/lock/empty | N/A | No Omni parsing, output classification, or C++ code in diff (Rust shielded pool + doc only). |
| 3 | Reorg/rollback of every credit | PASS (surfacing scope) | No credit is created by this PR. The surfacing value itself rolls back: lower-tip re-observation downgrades to `PROVISIONAL` (`pool_server.rs:438-447`), verified live and across WAL replay (§4.2). Residual: rollback requires watcher re-observation (§5.2). Pool credits (notes/nullifiers) untouched. |
| 4 | Replay of deposits/bundles/leaves | PASS | Confirmation is idempotent (double-fire = same state, `state_root` unchanged, §4.2); acceptance is idempotent (`or_insert_with`, `pool_server.rs:390-394`); WAL replay re-derives via the same gate and cannot upgrade shallow records. Underlying transfer replay protection (nullifiers) untouched. |
| 5 | Nullifiers/seeds bound to the note | N/A | No nullifier, seed, note, or proof code changed; `apply_transfer_m2_inner` verification path untouched apart from the post-commit bookkeeping line (`pool_server.rs:533`). |
| 6 | Anchors checked against real roots | N/A with note | No Merkle/anchor logic changed. Note: the analogous "evidence vs reality" check for rotations (tx in block in best chain) is **not** performed in-crate — it is the trusted-watcher residual (§5.1), recorded there rather than marked PASS here. |
| 7 | Network bound and compared | N/A | No network/chain parameter introduced or compared; block heights are bare `u32`s from the admin watcher. No cross-network surface added. |
| 8 | Untrusted counts capped before allocating | PASS | New inputs are fixed-size: two 32-byte hex values length-checked before conversion (`pool_server.rs:1652-1657`), `u32` fields digit-capped (`pool_server.rs:1969`), WAL record fixed 73 bytes with exact length check (`pool_server.rs:926`). No count-driven allocation added. (Unbounded map growth over time is §5.5, not a single-input allocation.) |
| 9 | Crash consistency — reserve before broadcast | PASS | WAL append precedes in-memory effect (`pool_server.rs:448-459`); failure aborts with `?`. Replay restores confirmed and downgraded states (§4.2–4.3). Nothing is broadcast by this PR. Torn-tail fault injection not run (§4.3). |
| 10 | Bounds at 0xffff / i64::MAX / zero | PASS | Depth uses `saturating_add` with `tip < block → 0` (`pool_server.rs:438-442`); probe exercised `block=1, tip=u32::MAX` and `tip=block−1` with no panic/overflow. Zero-evidence and zero-depth degrade to `PROVISIONAL`. No `0xffff`/`i64` quantity introduced. |
| 11 | Exact script push encodings, OP_FALSE empty push, pinned preimage sizes | N/A | No script, template, or preimage code in diff. |
| 12 | Mutation check — deleting a critical increment fails a test | PASS | Both mutations killed by existing tests: store deletion (M1) and gate weakening (M2), §4.4, with exact failure lines recorded. |

No FAIL is recorded above. Items marked N/A introduce no new surface for
that check; the one place an N/A could hide a real gap (item 6's rotation
analogue) is called out explicitly and carried as residual §5.1.

---

## 7. Reproduction summary

All steps on macOS arm64, fresh clone of `mastercoin-MSC/mastercoin-core`:

1. `git fetch origin --prune`; `git fetch origin pull/643/head:pr643-head`
   → head `6fd792b17530ddf19dc93aa8db384f75e8fe638a`, agreeing with
   `origin/muse/2257-306-621-rotation-confirmed-wiring` and
   `gh pr view 643` (`OPEN`, draft, mergeable).
2. Throwaway worktrees at `pr643-head` and at `origin/main`
   (`084df34991…`) for test/baseline comparison; verify branch cut from
   `origin/main`.
3. Targeted cargo runs (§3), attack probe (§4.1–4.3), mutations M1/M2
   with restore-and-retest (§4.4). Socket-bind failures reproduced
   identically on base and excluded as environmental.

NOT BUILT / NOT TESTED, stated plainly: the C++ node was not built (diff
contains no C++); no full test suite was run; the new HTTP endpoints were
not exercised over a live socket in this sandbox (binds refused) and rest
on code inspection plus direct-API tests; no L1/regtest rotation was
broadcast, because the PR itself contains no watcher or broadcast path to
exercise.

— End of verify pack for PR #643. QA verdict remains Muse's to give.
