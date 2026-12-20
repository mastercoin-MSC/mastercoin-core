# Verify pack — PR #667: persist the PR #639 peg-in deposit-id replay guard across WAL replay (#306)

Independent verification notes for PR #667 (`fix(shielded): persist pegin
deposit-id replay guard across WAL replay`). Docs only; no code was changed
by this pack. This is not a QA verdict and makes no audit claim — Muse owns
QA verdicts; GitHub Actions / the host build is the tester of record.

**Build/test status: NOT BUILT / NOT TESTED in this sandbox.** There's no
`cargo`/`rustc` on PATH or under the user profile here (evidence in §4), so
the canonical attack and the mutation check were **not executed**. §4–§5 give
the exact worktree, the executed-statically attack trace, the applied-and-
restored mutation diff, and the commands the host must run. The static
evidence in §3 stands on its own; the execution claims do not.

## 1. Re-pinned heads (fresh local `origin/*` refs, 20 Dec 2026)

The sandbox can't reach github.com (`git ls-remote` fails with
`SEC_E_NO_CREDENTIALS`), so both heads were re-pinned from the host-fetched
local remote refs:

| PR | Branch | Head |
|---|---|---|
| #667 | `origin/muse/20261220-0026-fix-639-deposit-replay-persist` | `27dec6ebc2b0dc971fd455eb24e63e088dc7dcf5` |
| #639 | `origin/muse/2255-306-626-build-fix` | `bf138238096031dcbc5d666edb1e76ed01e12163` |
| #626 (stacked base) | `origin/muse/2156-306-census-fixes` | `bdb974f5c5b8a140502c2444dff65143a518daab` |
| `main` (this pack's base) | `origin/main` | `084df34991…` |

`git rev-parse` output for the three PR refs matched the commit-table hashes
below, and `bf13823809` is a direct ancestor of `27dec6ebc2`
(`git merge-base --is-ancestor` exit 0). The #639 head matches the pin
recorded independently by the PR #660-era pack `639-640-VERIFY.md`
("PR #639 (bf13823809, PR #626 E0063 pegin_deposit_ids)").

## 2. Scope attribution: the persistence fix vs the inherited stacked base

`git log origin/main..27dec6ebc2` — five commits, linear parent chain
(`084df34991` → `9d477bdf3d` → `4de9ab8462` → `bdb974f5c5` → `bf13823809` →
`27dec6ebc2`):

| Commit | Belongs to | Subject |
|---|---|---|
| `27dec6ebc2` | **PR #667 (the persistence fix)** | persist pegin deposit-id replay guard across WAL replay |
| `bf13823809` | PR #639 | supply `pegin_deposit_ids` in `flush_epoch` staged clone (PR #626 E0063 build-fix) |
| `bdb974f5c5` | PR #626 | census C1/C6: bind network peg-ins to L1 deposits, guard reserve sends |
| `4de9ab8462` | PR #626 | census C8: never drop frozen or unbroadcast peg-outs |
| `9d477bdf3d` | PR #626 | census C30: verify real Schnorr attestations on binding checkpoints |

Fix-only scope (`git diff bf13823809..27dec6ebc2`): exactly two files,
`rust/crates/mastercoin-shielded/src/pool_server.rs` (+145/−10 net in the
file pair: 259 insertions, 10 deletions total) and
`rust/crates/mastercoin-shielded/tests/native_btc_sbtc_bridge_e2e.rs`. No
`Cargo.toml`/`Cargo.lock` change, no new dependency, no activation parameter
touched (`FORCE_EXIT_ACTIVATION_BLOCK: i32 = i32::MAX` at
`force_exit.rs:133` on the #667 head, unchanged). Everything outside those
two files in `origin/main..27dec6ebc2` (11 files) is inherited #626/#639
base and is **not** re-verified here; #639's own pack is `639-640-VERIFY.md`.

The residue #667 closes, at the #639 head `bf13823809` (line numbers on that
head): `peg_in_bound` inserted into the in-memory set at
`pool_server.rs:355` after `peg_in`; the only WAL peg-in record was
`WAL_REC_PEGIN` `0x01` (`pool_server.rs:43`, written at `:374`) carrying
commitment/note_pk/envelope only; the `replay_from_wal` `WAL_REC_PEGIN` arm
(`:795`) restored the note via `apply_pegin_inner` and never touched
`pegin_deposit_ids` (`:228`). So a crash/restart emptied the guard and a
pre-crash deposit id could mint again with a fresh commitment — only the
commitment-duplicate check survived. #639's own commit message already
named this residue as out of scope ("Fixing that needs a WAL format change").

## 3. Static verification: consumed deposit ids are persisted and restored before any new peg-in

All line numbers below are on the PR #667 head `27dec6ebc2`,
`rust/crates/mastercoin-shielded/src/pool_server.rs` unless named otherwise.

### 3.1 Write path — reserve-before-mint, note and deposit id in one frame

1. New record tag `WAL_REC_PEGIN_BOUND: u8 = 0x07` at `:54` (legacy
   `WAL_REC_PEGIN: u8 = 0x01` kept at `:43` for unbound local `peg_in`).
2. `peg_in_bound` (`:348`) validates the id (`validate_pegin_deposit_id`,
   `:60` — 64-hex txid plus optional `:<≤10-digit vout>`), refuses a
   consumed id (`:356`) and a duplicate commitment (`:361`-area), then calls
   `apply_pegin_inner_with_deposit(…, Some(deposit_id), write_wal=true)`.
3. `apply_pegin_inner_with_deposit` (`:413`) builds the `0x07` record at
   `:439`: legacy `0x01` layout (tag ‖ 33B commitment ‖ 33B note_pk ‖
   u32-BE envelope len ‖ envelope) plus trailing u16-BE deposit-id length
   and bytes (`u16::try_from` guarded, so an over-long id errors instead of
   truncating). It then calls `append_wal_record(path, &rec)?` at `:458`
   **before** pushing the note (`:460`+) and before inserting the id into
   `pegin_deposit_ids` (`:469`). The `?` means a WAL failure consumes
   neither the note nor the deposit id.
4. `append_wal_record` (`wal.rs:100`) writes one frame
   (magic ‖ u32 len ‖ payload ‖ sha256(payload)), caps payloads at
   `MAX_WAL_RECORD_LEN` 16 MiB (`wal.rs:77`), and `sync_all`s (`wal.rs:122`,
   plus a parent-dir fsync on first creation). Because the deposit id rides
   inside the same checksummed frame as the note, a torn crash tail drops
   both or neither: replay verifies each frame's sha256
   (`wal.rs`, `replay_wal_handle`: computed-vs-stored compare before
   `records.push`) and `recover_wal_truncate` (`wal.rs:238`) truncates only
   an incomplete trailing frame while rejecting mid-file length corruption
   that precedes a valid frame.

### 3.2 Replay path — guard rebuilt before the state is handed out

5. `replay_from_wal` (`:859`) recovers records, constructs a fresh state,
   and applies every record in order before returning `Ok((state,
   torn_bytes))` at `:986`. Nothing outside the function can observe the
   state mid-replay.
6. The `WAL_REC_PEGIN_BOUND` arm (`:889`) parses with checked arithmetic:
   minimum length gate (`1+33+33+4+2`), `checked_add` on the envelope and
   deposit offsets, `dep_len == 0 || dep_len > 80` refused **before**
   copying (80 ≥ the 75-byte maximum `validate_pegin_deposit_id` accepts:
   64 + 1 + 10), exact `rec.len() == expected_len`, and UTF-8 validation.
   Only then does it call `apply_pegin_bound_inner(…, write_wal=false)`.
7. `apply_pegin_bound_inner` (`:377`) re-runs the full live guard —
   `validate_pegin_deposit_id` (`:385`), consumed-id refusal (`:386`),
   commitment-duplicate refusal — and inserts the id via the shared
   `apply_pegin_inner_with_deposit` tail (`:469`). Two consequences: the
   set is restored exactly as each bound record replays, and a forged WAL
   that repeats a deposit id (or a commitment) makes replay return `Err`,
   i.e. recovery fails closed instead of restoring a double mint.
8. Legacy `0x01` records replay unchanged through `apply_pegin_inner`
   (`WAL_REC_PEGIN` arm), so pre-fix WALs still recover their notes. See
   the migration residue in §6 — those notes carry no deposit id to restore.
9. `state_root` (`:277`) does not read `pegin_deposit_ids`, and the fix
   doesn't change it, so checkpoint roots are identical across a restart
   (the new attack test asserts root equality across replay; §4).
10. The `flush_epoch` staged clone from #639 still carries the real set
    (`pegin_deposit_ids: self.pegin_deposit_ids.clone()`, `:606`), so the
    staged path can't observe an emptied guard either.

### 3.3 Ordering — no peg-in can be accepted before the restore

11. The only peg-in entry points on the head (`git grep` over the crate
    `src/`): the HTTP handler calls `st.peg_in_bound(…)` under the state
    lock (`:1637`), and the pool binary obtains its state either from
    `replay_from_wal` or `new`. In
    `src/bin/mastercoin-shielded-pool.rs`, `replay_from_wal` runs at `:457`
    when the WAL file exists (an `Err` prints `error replaying WAL` and
    returns `ExitCode::FAILURE` — no degraded serve), and
    `ShieldedPoolServer::start_with_policies` only runs at `:499`, after
    the recovered state exists. So after a restart, the first accept
    decision any network peg-in faces is the `:356` membership check
    against the fully restored set.

## 4. Canonical attack — NOT EXECUTED here (no toolchain); trace and host commands

The PR head carries the attack as a committed test:
`census_c1_pegin_deposit_guard_survives_wal_replay`
(`native_btc_sbtc_bridge_e2e.rs:324` on `27dec6ebc2`), plus
`census_c1_wal_replay_legacy_unbound_pegin_still_restores_notes` (`:405`).
This pack checked its logic line-by-line against §3 but did **not** run it:

```
cargo : The term 'cargo' is not recognized as the name of a cmdlet, function,
script file, or operable program. … CommandNotFoundException
```

(`Get-Command cargo`, `$env:USERPROFILE\.cargo\bin\cargo.exe`, and
`$env:USERPROFILE\.rustup` all absent in this sandbox.) A throwaway worktree
was created inside the workspace (`git worktree add --detach .wt667
27dec6ebc2`, after `$env:TEMP` refused writes under the sandbox), the head
line evidence above was confirmed in it, and the worktree was removed
(`git worktree list` shows only the job checkout again).

Attack trace (test `:324`, mapped to the task's three legs):

1. **Consume, then double-consume without restart.** Two bound peg-ins
   mint: plain txid-style id `"a"×64` and vout-suffixed `"b"×64 + ":3"`.
   Between them, a second `peg_in_bound` with the first id and a **fresh
   commitment** is refused and `notes.len()` stays 1 — so the refusal is
   the deposit guard, not the commitment check.
2. **Crash + replay, then replay the same ids.** The state is dropped
   (only the WAL file survives), `replay_from_wal` recovers it
   (`torn == 0`, note count and `state_root` equal to pre-crash), and the
   test asserts both ids are back in `pegin_deposit_ids`. Replaying each
   pre-crash id with a fresh commitment is refused; note count unchanged.
3. **Fresh id after replay accepted — and itself persisted.** The same
   fresh commitment that the refused attempts didn't consume mints under
   `"e"×64`; after a **second** drop + replay, that id is refused too
   while `"f"×64` mints. The legacy test (`:405`) separately proves a
   `0x01`-only WAL still restores its note and accepts a bound peg-in
   afterwards.

Host must run (from a throwaway worktree at `27dec6ebc2`):

```sh
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded \
  --test native_btc_sbtc_bridge_e2e census_c1_pegin_deposit_guard_survives_wal_replay -- --exact
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded \
  --test native_btc_sbtc_bridge_e2e census_
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded \
  --test wal_epoch_atomicity --test pool_and_wallet_e2e
```

## 5. Mutation check — diff applied and restored; execution NOT run here

The required mutation is dropping the persisted restore in the
`WAL_REC_PEGIN_BOUND` replay arm. In the throwaway worktree this exact diff
was applied (1 insertion, 7 deletions), confirmed with `git diff`, and then
restored with `git checkout --` (worktree removed afterwards; no file in this
pack's branch was touched):

```diff
@@ -921,13 +921,7 @@
                     // Restore the consumed-deposit set as each bound
                     // record replays, so the guard is fully rebuilt
                     // before `replay_from_wal` returns the state.
-                    state.apply_pegin_bound_inner(
-                        commitment,
-                        note_pk,
-                        rec[71..dep_len_off].to_vec(),
-                        deposit_id,
-                        false,
-                    )?;
+                    state.apply_pegin_inner(commitment, note_pk, rec[71..dep_len_off].to_vec(), false)?;
```

Why this must fail the test (static argument, to be confirmed by the host
run): under the mutation, replay restores the notes but leaves
`pegin_deposit_ids` empty, so the post-replay `contains(&dep)` assertion
fails immediately — and even without it, the attack's fresh-commitment
replay would mint, failing the `is_err()` and note-count assertions. The
fresh commitments are what give the test its sensitivity; a verbatim
re-submit would be refused by the commitment check and prove nothing.
**The mutated run itself was NOT executed** (same missing toolchain), so
mutation sensitivity is argued, not observed. Host: apply the diff above in
the throwaway worktree, run the `--exact` command from §4, expect FAIL,
restore, re-run, expect PASS.

## 6. Residue and scope limits (not blockers for the stated fix; recorded for QA)

1. **Legacy-WAL migration gap.** Deposits consumed before this fix were
   written as `0x01` records with no deposit id, so after upgrading, a
   replay restores those notes with an empty set for them (the legacy test
   asserts `pegin_deposit_ids.is_empty()`). A pre-fix deposit id presented
   again post-upgrade — with a fresh commitment — would mint once before
   becoming persisted. Closing this needs an operator-supplied consumed-id
   backfill at upgrade; the PR doesn't claim to close it, but the upgrade
   path should be named wherever this ships.
2. **No-WAL mode persists nothing.** With `wal_path = None`
   (binary run without `--wal`), `apply_pegin_inner_with_deposit` skips
   the append and the guard is process-lifetime only — same as every other
   pool record in that mode. Operators who need the guard across restarts
   must run with a WAL.
3. **L1 reorg doesn't roll the set back.** The set only grows; if an L1
   deposit is reorged out after minting, its id stays consumed. That's the
   conservative direction (no double mint; worst case a legitimate
   re-deposit under the same txid is refused), and the mint itself isn't
   rolled back by this layer either.
4. **Fail-closed startup on a hostile WAL.** A duplicated deposit id or
   commitment inside the WAL makes `replay_from_wal` return `Err` and the
   binary exits without serving. Correct for funds safety; it's a local
   file an attacker must already control, so this is an availability note,
   not a network surface.
5. **Pre-existing, untouched:** the envelope length is still cast
   `envelope_bytes.len() as u32` on both record paths (bounded in practice
   by the 16 MiB WAL cap refusing the append, which errors before any
   state changes).

## 7. Twelve-item security checklist (Antony, 16 Dec 2026) — walked for this fix

| # | Item | Finding |
|---|---|---|
| A | Adversarial attack tests | Present in the PR: `census_c1_pegin_deposit_guard_survives_wal_replay` (all three legs, fresh commitments) + legacy-WAL test. **Not executed in this sandbox** (§4). |
| B1 | Omni balances / absolute CLTV | N/A — no script or timelock change; fix is pool-local WAL state. |
| B2 | Witness outputs ignored; P2PKH/P2SH destinations | N/A — no L1 output construction touched. |
| B3 | Reorgs/rollbacks roll back with the journal | The deposit set is journal-derived: it exists exactly for records that survived checksum + torn-tail truncation (§3.1–3.2), so a truncated mint un-consumes its id together with its note. L1-reorg non-rollback recorded in §6.3. |
| B4 | Replay: deposits can't be reused | The point of the fix: refused live (`:356`), persisted (`:439`/`:458`), restored (`:889`→`:377`), re-guarded during replay itself (`:386`). Legacy migration gap in §6.1. |
| B5 | Nullifiers bound to the note | Untouched by this diff. |
| B6 | Anchors checked against real roots | Untouched; `state_root` derivation unchanged, epoch replay still root-checks (`:967`-area). |
| B7 | Network bound and compared | Untouched; deposit ids are format-checked (`:60`), not network-resolved (pre-existing C1 residue owned by #626, not widened here). |
| B8 | Untrusted counts capped before allocating | `dep_len` capped at 80 before UTF-8/copy; envelope offset via `checked_add`; frame cap 16 MiB in `wal.rs`. No allocation sized by an unchecked length on the new path. |
| B9 | Crash consistency: reserve before broadcast | WAL append + `sync_all` precedes in-memory note/set mutation (`:458` before `:460`/`:469`); torn tail drops note and id atomically (one checksummed frame). |
| B10 | Bounds at 0, i64::MAX, 0xffff | `dep_len == 0` refused; u16 length written via `try_from` (errors, never wraps at 0xffff); exact-length equality on the whole record; no i64 arithmetic on the new path. |
| B11 | Exact script push encodings | N/A — no script bytes constructed. Record layout is byte-exact legacy-prefix + `u16-BE len ‖ bytes`, round-tripped by the parse arm. |
| B12 | Mutation check | Mutation diff prepared, applied, and restored (§5); sensitivity argued from the fresh-commitment design. **Mutated run NOT executed** — host must observe the failure. |

Also confirmed: `FORCE_EXIT_ACTIVATION_BLOCK` stays `i32::MAX`
(`force_exit.rs:133` on the head) and no activation parameter appears in the
fix-only diff; no new crate or dependency; `main` consensus code untouched
(the whole stack is `rust/crates/mastercoin-shielded`).

## 8. Summary for QA

Statically, PR #667 does what its title says: the consumed-deposit set that
PR #639 left in memory now rides inside the peg-in WAL frame and is rebuilt
— under the same replay guards — before `replay_from_wal` returns, and the
pool binary can't serve a peg-in before that restore (§3.3). Scope is
exactly one commit (`27dec6ebc2`) on top of the #639/#626 stack (§2). What
this pack could **not** do is run anything: the attack legs (§4) and the
mutation failure (§5) are traced and staged for the host, not observed, and
should be treated as unproven until the §4 commands and the §5 mutation run
pass/fail as predicted. The one substantive residue is the legacy-WAL
migration gap (§6.1). No QA verdict is given here.
