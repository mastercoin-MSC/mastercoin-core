# QA evidence pack — PR #544 (signet swap Monero-leg refund path)

- **Verdict:** **NEEDS-WORK** — the leg-level construction in the pinned head is
  cryptographically sound and honestly test-scoped, but the PR does **not** close
  audit #481 F1 end-to-end, two of its headline claims overstate what the leg code
  guarantees, and several SECURITY-CHECKLIST items FAIL at the change-set level.
  **The signet run remains NO-GO** until the follow-up jobs in §6 land and are
  re-verified. Nothing here blocks the three `src/` files from merging later as
  building blocks once CI is green on the pinned head and the PR text is corrected
  (FU-1); it blocks presenting this PR as the F1 fix or clearing live funds on it.
- **Most important finding:** the claimed *"sweeps … without maker cooperation"*
  refund cannot be executed by a taker on abort as wired, because the refund wallet
  needs the lock **view secret** (`monero_leg.rs:776-780` rejects any other view
  key) and the daemon only ever sends the view **public** key (`daemon.rs:928`,
  `daemon.rs:1063-1067`) — the maker would have to reveal its view secret after
  aborting, which is precisely the cooperation the abort scenario denies. The PR's
  "not yet wired" list (§2, C11) omits view-key conveyance entirely. Even with that
  wired, recovery additionally requires the maker to actually broadcast its Bitcoin
  refund; a silent maker leaves the taker only the key-path claim (forced
  settlement, not an abort refund).
- **Reviewer:** Muse lane (`muse-ember-1.1`), independent QA; did not author
  PR #544, its branch, or any file it changes. Nothing was posted on PR #544;
  this file is the verdict of record for this job. Docs only — PR #544 and its
  branch were not modified.
- **Job:** `20261219-1607-muse-mastercoin-544-qa-pack`.

---

## 0. Scope, sources, and limits (read first)

- **Pinned head audited:** `b413b0729511d30c139232fe448487caa44150dd` on
  `origin/muse/20261219-1533-swap-monero-refund` (seat job `20261219-1533`),
  read via a detached worktree at that SHA so every `file:line` below is the
  PR head's, not `main`'s. Pre-state (`main`) lines are cited as `main …`.
- **PR-body source limitation:** the GitHub PR body for #544 is not readable
  from this sandbox (no network, no `gh`; `git ls-remote` fails with a
  credential error and there are no `refs/pull/544` refs locally). Claims in
  §2 are therefore audited from the sole commit's full message at the pinned
  head, which is the text the host seeds the PR with. If the live GitHub body
  differs from that message, §2 must be re-checked against it before merge.
- **No tests were run here.** `cargo`/`rustc` are absent in this sandbox
  (verified: `Get-Command cargo` → not found), matching the PR's own
  disclosure. Every "test passes" statement below means "the test as written
  exercises X against its mock," not "the test was observed green." CI state
  is treated separately in §5.
- **Audit context read in full:** PR #481
  (`origin/deepseek/swap-audit-20261219`, `ac7af2065d`,
  `doc/mastercoin/rereview/SWAP-CRATE-AUDIT.md`) findings F1–F3, and the
  PR #506 re-check (`origin/deepseek/swap-refund-recheck-20261219`,
  `2bcc178233`) whose environment block (F1/F2/F3 "NOT VERIFIED" for #506)
  this pack supersedes for the re-scoped #544 head by direct code reading.
- **Checklist:** `SECURITY-CHECKLIST.md` (Antony, 16 Dec 2026) §§A–C applied
  in §4. Items are judged against this change set (leg construction only;
  daemon untouched), with wiring-deferred failures still reported as FAIL
  where the change set's API or tests create the footgun.

### Mechanism in one paragraph (what the code actually builds)

The Bitcoin lock gains an alternative dual-key Tapscript refund leaf,
`<refund_blocks> OP_CHECKSEQUENCEVERIFY OP_DROP <maker> OP_CHECKSIGVERIFY
<taker> OP_CHECKSIG` (`taproot_leg.rs:92-107`). The taker pre-signs its half as
a BIP-340 adaptor pre-signature encrypted to the maker's spend-share point
(`taproot_leg.rs:426-434` → `secp340.rs:840-880`). After the CSV deadline the
maker can reclaim BTC only by completing that signature with its Monero share
scalar `s_maker` (`taproot_leg.rs:450-456`, point-checked at
`secp340.rs:936-938`) and presenting both signatures
(`taproot_leg.rs:369-410`). The completed taker signature on-chain reveals
`s_maker` (`taproot_leg.rs:462-474`); the taker adds its own secret `t` to
reconstruct the 2-of-2 XMR spend key (`monero_leg.rs:616-639`, verified
against `lock_spend_pk` at `monero_leg.rs:752-767`) and sweeps to its refund
address (`monero_leg.rs:897-915`) through the new session gate
(`swap_leg.rs:227-237`, `BothLocked` only). Claim (key-path) and refund
(script-path) spend the same UTXO, so at most one of {t reveal, s_maker
reveal} confirms — the mutual-exclusion core of the design is sound.

## 1. Pinned head and full change set

| Item | Value |
|---|---|
| PR | #544, `muse/20261219-1533-swap-monero-refund` → `main`, opened by seat job `20261219-1533` |
| Pinned head (exact) | `b413b0729511d30c139232fe448487caa44150dd` (`origin/muse/20261219-1533-swap-monero-refund`) |
| Head subject / time | `swap: Monero-leg refund via dual-key Bitcoin refund reveal (audit #481 F1)`, 2026-12-19 15:44:11 -0500, Antony Vo, DCO `Signed-off-by` present |
| Parent (= PR base) | `53b113058359c8475429d6c1fd13649643166210` (merge of PR #460) — single-commit PR |
| Diff (`base...head`) | **7 files, +977 / −38** (stat verified) |
| Position vs fetched `main` | 1 ahead / 2 behind. The 2 intervening commits touch only `doc/mastercoin/rereview/516-QA-PACK.md` — no file overlap, no rebase conflict expected |

Change set by area:

| Area | File | Change |
|---|---|---|
| Monero leg (refund core) | `rust/crates/mastercoin-swap/src/monero_leg.rs` | `combine_monero_spend_keys_from_shares_be` (`:616-639`); `MoneroRefundProvision` (`:677-697`); `refund_provision` field (`:717-719`); `derive_refund_spend_key` (`:752-767`); shared `provision_lock_wallet` (`:771-809`, claim refactor); fail-closed `build_refund` (`:897-915`, replaces unconditional sweep at `main monero_leg.rs:787-788`) |
| Bitcoin Taproot leg | `rust/crates/mastercoin-swap/src/taproot_leg.rs` | Dual leaf builder (`:92-107`); `derive_dual_refund` (`:141-155`) over shared `derive_with_script` (`:157-206`, bounds `:164-168`); `build_refund_dual` (`:369-410`); adaptor wrappers presign/verify/complete/extract (`:426-474`); single-key guard in `build_refund` (`:571-584`) |
| Session coordinator | `rust/crates/mastercoin-swap/src/swap_leg.rs` | `refund_leg_b` (`:227-237`, `BothLocked` only) + 2 unit tests (`:424`, `:436`) |
| New tests | `rust/crates/mastercoin-swap/tests/monero_refund_recovery.rs` (**new**, 536 lines) | Mock `monero-wallet-rpc` + 5 tests (§3) |
| Existing tests (field plumbing only) | `tests/all_swap_use_cases_e2e.rs` (+1), `tests/stage_c_integration.rs` (+4), `tests/stage_c2_integration.rs` (+1) | `refund_provision: None` at each `MoneroAdapterLeg` construction; no assertion changes |

Explicitly **not** touched: `daemon.rs`, `live.rs`, `journal.rs`, `omni_leg.rs`,
`shielded_leg.rs`, `bin/mastercoin-swap.rs`, any `src/` (C++) tree, any CI
config. The dual-refund APIs have **zero production callers** at the pinned
head (search: `derive_dual_refund|build_refund_dual|presign_refund_adaptor|
MoneroRefundProvision` occur only in `taproot_leg.rs`/`monero_leg.rs`
definitions and in tests) — confirming the PR's "not yet wired" disclosure.

## 2. Claim-by-claim audit (PR/commit-message claims vs code)

Verdicts: **TRUE** (code supports as stated), **PARTIAL** (core true, material
qualification/false sub-claim), **FALSE** (code contradicts).

**C1 — “The Monero leg had no refund path … (s_maker + t) mod L …
build_refund swept whatever wallet was open … stranded forever (audit #481
F1)” — TRUE.** Lock key `S_lock = S_maker + T_ed` at `daemon.rs:88-110`;
claim derivation requires the share sum and rejects taker-only keys
(`main monero_leg.rs:665-679` per audit; retained at head
`monero_leg.rs:732-746`); pre-state `build_refund` is a bare
`sweep_all(&self.refund_dest_address)` (`main monero_leg.rs:787-788`) needing
a wallet already holding the full key; `main swap_leg.rs:206-216` exposes
`refund_leg_a` only. Matches audit F1's traced path exactly.

**C2 — “The Bitcoin leg already has a BIP-68 CSV Tapscript refund
(build_csv_refund_tapscript, refund_tx_template, build_refund)” — TRUE.**
Single-key leaf `taproot_leg.rs:69-77`; template sets
`sequence = refund_blocks`, `lock_time = 0` (`:329-350`, sequence `:341`);
`build_refund` signs it (`:571-606`). Unchanged by this PR except the guard
(C8).

**C3 — “Dual-key CSV leaf … taker signature only exists as an adaptor
pre-signature encrypted under the maker's per-swap, DLEQ-bound spend-share
point” — PARTIAL.** Leaf and adaptor encryption are real
(`taproot_leg.rs:92-107`, `:426-434`; nonce/challenge bind message + adaptor
point at `secp340.rs:853-857`, `:870-874`). But **nothing in the leg code
binds the point to the Ed25519 share inside the lock key**: `presign_refund_adaptor`
accepts any `AffinePoint` (`taproot_leg.rs:426-434`), and DLEQ verification is
left to the caller by doc comment (`taproot_leg.rs:417-420`). Only the test
fixture performs a DLEQ prove/verify (`tests/monero_refund_recovery.rs`
fixture). A wiring bug that skips DLEQ lets a maker refund with a scalar
useless for the XMR lock — taker still stranded. "DLEQ-bound" describes the
intended protocol, not a leg-enforced property (→ FU-1 text, FU-2 wiring).

**C4 — “Maker can reclaim BTC after the deadline only by completing that
signature, revealing s_maker; taker then reconstructs (t + s_maker) and
sweeps … without maker cooperation and with no new trusted party” —
PARTIAL, with a false sub-claim.** True parts: the leaf needs both
signatures (`taproot_leg.rs:374-406` verifies taker sig `:388-392` and maker
sig `:395-399` against the leaf sighash); completion is point-checked
(`secp340.rs:936-938`); extraction is point-checked
(`taproot_leg.rs:468-472`); reconstruction + `lock_spend_pk` verification
before any RPC (`monero_leg.rs:616-639`, `:752-767`). False/overstated parts:
(a) *without maker cooperation* fails end-to-end — refund provisioning
requires `view_sk_le` matching `lock_view_pk` (`monero_leg.rs:776-780`,
`:783-791` sends it to `generate_from_keys`), yet the daemon sends takers
only `maker_xmr_view_pk` (`daemon.rs:924-928`) and locks to its own long-lived
view key (`daemon.rs:1063-1067`); no code path conveys the view secret to the
taker before or after abort. (b) *only by completing* is true of the refund
spend, but the maker may simply never refund — then nothing is revealed and
the taker's only exit is the key-path claim (C5). (c) "No new trusted party"
holds cryptographically for the share reveal, not for the wallet-RPC/view-key
provisioning above. This is the pack's most important finding (→ FU-1, FU-2).

**C5 — “If the maker never reclaims the BTC, the taker's remedy is the
key-path claim instead” — TRUE as stated, narrower than it sounds.** The
Monero doc says the same (`monero_leg.rs:888-890`). The taker knows `t` and
can complete the key-path claim at any time (`taproot_leg.rs:519-542`),
forcing settlement (maker then extracts `t` and sweeps XMR). That is a
forced trade at the agreed rate, **not** an abort refund, and it does not
exist before the BTC lock is funded — the audit's core sub-case (maker never
funds BTC after taker funded XMR) remains uncovered without funding-order
enforcement (FU-3). The PR states the limitation honestly; §3 shows its test
(a) covers only the `BothLocked` abort.

**C6 — “MoneroAdapterLeg::build_refund now fails closed until that share is
extracted and verified against lock_spend_pk” — TRUE.**
`refund_provision: None` → `InvalidState` before any RPC
(`monero_leg.rs:898-902`); present-but-wrong share → `derive_refund_spend_key`
`InvalidProof` on `lock_spend_pk` mismatch, zeroizing the candidate
(`monero_leg.rs:760-765`), also before RPC. Exercised at
`tests/monero_refund_recovery.rs:396-419` with mock request-log assertions.

**C7 — “SwapSession gains refund_leg_b (BothLocked only)” — TRUE.**
`swap_leg.rs:227-237` rejects every other state (`:228-233`) and advances to
`Refunded` only after the leg succeeds (`:234-236`). Note the session cannot
even represent "XMR funded, BTC not yet locked": `confirm_leg_b_lock`
requires `LegALocked` (`swap_leg.rs:162-168`), so out-of-order XMR funding is
outside the session model, not merely gated by `refund_leg_b`.

**C8 — “Single-key BTC refund builder fails closed on dual-key descriptors
instead of emitting an unbroadcastable witness” — TRUE.**
`taproot_leg.rs:575-584` recomputes the expected single-key leaf and refuses
mismatch; the converse guard also exists (`build_refund_dual` recomputes the
dual leaf, `:374-383`). Exercised at
`tests/monero_refund_recovery.rs:442-445`. Caveat: the identical confusion
remains open in `omni_leg.rs:276-297`, whose `build_refund` has no dual guard
— safe today only because nothing dual-derives an Omni descriptor (FU-2 must
keep it that way or extend the guard).

**C9 — “Claim path unchanged (same combined key)” — TRUE for generated
shares.** `derive_claim_spend_key` is untouched (`monero_leg.rs:732-746`);
claim provisioning is a behaviour-preserving extraction into
`provision_lock_wallet` (`:771-809`, called `:863-869`). Refund/claim key
equality `(t + s) mod L` holds because both combines map each 192-bit share
identically (`monero_leg.rs:579-603` vs `:616-639` via
`dleq.rs:821-854`; `generate_adaptor_secret` is 192-bit at
`dleq.rs:866-881`) and the fixture asserts the equality directly. No test at
the head covers a full-width (non-192-bit) maker share through both paths.

**C10 — “Maker share must be fresh per swap; reusing one is documented as
unsafe at the pre-sign entry point” — TRUE as documentation, unenforced.**
Warning at `taproot_leg.rs:422-425` correctly describes the theft: one reveal
publishes `s_maker`, whose holder recomputes any later lock
`(s_maker + t_future)` and sweeps before BTC settlement. No code checks
freshness, and the daemon's current share is deterministic and long-lived
(`daemon.rs:286-301`, derived from `internal_sk`) — wiring that reuses it
would be catastrophically wrong (→ B4, FU-2).

**C11 — “Not yet wired: daemon/CLI still derives the single-key descriptor
and the maker's long-lived share, does not exchange taker refund key,
pre-signature, or per-swap share with DLEQ; signet run stays held” — TRUE
and understated.** Verified: propose derives single-key
(`daemon.rs:1024-1029`), pre-signs only the claim adaptor (`:1052`), locks to
the config view key (`:1063-1067`), and replies with no refund material
(`:1069-1078`); settle sweeps with the long-lived share (`daemon.rs:1324`).
Omitted from the unwired list: (i) per-swap **view-key** generation +
secret conveyance to the taker (C4); (ii) journal `XmrRefunded` phase and
refund resume (`journal.rs:65-73` has `BtcRefunded` only); (iii)
confirmation-depth discipline before extraction/sweep (B3); (iv) mode limits
— the mechanism covers the L1-BTC Taproot leg only; Omni (`omni_leg.rs:276`)
and shielded (`shielded_leg.rs:403-415`) legs reveal no `s_maker` on refund,
so those swap modes still strand XMR on abort.

**C12 — Test claim (a): abort recovery / pre-funding no-op / wrong-share
pre-RPC failure — PARTIAL.** Recovery after **both legs funded** is genuinely
exercised end-to-end against the mock (`tests:295-368`): presign+verify
(`:309-322`), dual refund build with sequence/witness assertions
(`:339-350`), extraction (`:352-357`), session sweep (`:359-367`). But:
"abort after XMR funding" in the test means after BTC+XMR funding (C7);
"recovers the full amount" is unverified — the mock `sweep_all` returns a
fixed hash for any request and the leg's refund destination in the fixture
*is the lock address itself* (`tests:262-263`), so amount, key acceptance by
a real wallet, and destination correctness are all unproven; extraction is
from a locally built tx, not a confirmed chain tx (`tests:339-356`, contra
the "confirmed witness" docs at `monero_leg.rs:684-686`). Pre-funding no-op
(`tests:370-394`) and wrong/no-share pre-RPC refusal (`tests:396-419`) are
accurately claimed.

**C13 — Test claim (b): pre-timeout refusal via nSequence, uncompletable/
unforgeable presig, Monero fail-closed — PARTIAL.** Sequence literal `144`
asserted (`tests:439-441`; template `taproot_leg.rs:341`, `lock_time 0`
`:348`); single-key confusion refused (`tests:442-445`); wrong-scalar
completion refused (`tests:451-455`, cf. `secp340.rs:936-938`); session +
leg refuse pre-reveal with no RPC (`tests:469-480`). Limits: no Bitcoin node
ever sees an early spend, so "consensus rejects it" is proven only by the
sequence value (the correct leg-level proxy, but a proxy); the forged
`[7u8; 64]` signature cases (`tests:456-465`) feed invalid inputs and, per
checklist discipline, **do not count as attack tests** (§3).

**C14 — Test claim (c): post-settlement refund dead on both legs, no extra
sweep — TRUE with a leg-vs-session caveat.** After `settle_atomic`
(`tests:505-514` asserts exactly one claim sweep), `refund_leg_b`,
`refund_leg_a`, and direct `leg_b.build_refund()` all refuse and the sweep
count is unchanged (`tests:522-535`). Caveat: the direct-leg refusal holds
because the fixture's provision is `None`; the leg itself has no settled-state
knowledge, so a direct call *with* a provision would sweep. The test comment
(`tests:517-521`) correctly notes the cryptographic backstop — settlement
reveals `t`, never `s_maker`, and claim/refund are mutually exclusive spends
of the one UTXO — but the session gate, not the leg, is the enforcement.

**C15 — Test claim (d): “Bitcoin-leg behavior otherwise untouched
(single-key refund and claim paths unchanged apart from the dual-descriptor
guard)” — TRUE for `taproot_leg.rs`.** Diff-confirmed: single-key refund body
below the guard is byte-identical (`taproot_leg.rs:585-606`); claim/extract
(`:519-569`) untouched; descriptor derivation preserves script/tweak/control
bytes for the single-key case (`:169-191`). Pre-existing single-key refund
coverage (`stage_c_integration.rs` CSV test) is retained with only the new
field added. Scope caveat as in C8 (Omni leg not guarded/extended).

**C16 — “Not run in this sandbox … host build to run: cargo test … -p
mastercoin-swap” — TRUE.** Independently confirmed: no `cargo`/`rustc` in
this sandbox either. Host result unknown locally (§5).

**C17 — “Based on unmerged PR #506 commit 19163fa3, re-scoped to F1 only
(F2/F3 not included), with pre-timeout, post-settlement, dual-descriptor
guard cases added” — TRUE.** `19163fa331…` (parent `e2d2bf6f91`, PR #503
merge) is **not** an ancestor of the head (base `53b11305`, PR #460 merge) —
a re-scoped cherry-pick, accurately described as "based on." Swap-only diff
`19163fa3 → b413b07295` confirms F2 (`live.rs` `VerifiedBtcLock` /
`fund_monero_lock_after_btc_lock`) and F3 (`live.rs`
`DEFAULT_BTC_SWEEP_MIN_CONFS` / `effective_btc_sweep_min_confs`, daemon/bin
call sites) dropped, dual-descriptor guard and the §3 extra cases added.
Consequence the PR does not spell out: **F1's pre-BTC-lock sub-case stays
open without F2** — see C5/FU-3.

## 3. Test-by-test: canonical attack/failure actually exercised

Discipline applied: a test that only feeds invalid inputs (garbage signature,
wrong scalar to a point-checked function) is recorded as *input validation*,
**not** an attack test. An attack test must attempt the canonical theft/
bypass/clawback and show refusal.

| Test (head lines) | Canonical failure/attack exercised | Counts as attack test? |
|---|---|---|
| `abort_after_xmr_funding_recovers_taker_funds_via_btc_refund_reveal` (`monero_refund_recovery.rs:295-368`) | Maker abort after **both** legs funded; BTC dual-refund reveal → share extraction → XMR sweep via session. The recovery proof itself. | No — happy-path recovery (necessary, not adversarial). Weakened by: local-tx extraction (`:339-356`), mock sweep ignoring destination/keys/amount, fixture dest = lock address (`:262-263`) |
| `abort_before_xmr_funding_moves_nothing` (`:370-394`) + `test_refund_leg_b_before_leg_b_funded_moves_nothing` (`swap_leg.rs:436`) | Early-refund misuse refused at `Negotiating`/`LegALocked`; mock log proves no RPC. Honest-caller error, not an attack. | No — failure-case/state-gate test (good gate coverage, mutation-sensitive) |
| `monero_refund_without_revealed_share_fails_closed_before_rpc` (`:396-419`) | Sweep attempt with **no** share and with a **bit-flipped** share refused before RPC. No theft is possible with a wrong key anyway (real wallet rejects); value is fail-closed hygiene + regression lock on the deleted unconditional sweep. | No — invalid/corrupt-input handling. Genuine regression test for the pre-audit dead path |
| `refund_before_timeout_is_refused_and_presig_alone_reveals_nothing` (`:421-481`) | Mixed: (i) maker tries single-key refund on dual descriptor — **unilateral BTC-reclaim bypass refused** (`:442-445`); (ii) wrong-scalar completion refused (`:451-455`); (iii) `[7u8;64]` forged sig → extraction/dual-builder refusal (`:456-465`); (iv) sequence `144` (`:439-441`); (v) session/leg pre-reveal refusal (`:469-480`) | **(i) YES** — canonical bypass attempted and refused. (ii)(iii) No — point-check input validation. (iv)(v) No — deadline proxy + gate |
| `refund_path_is_dead_after_completed_swap` (`:483-536`) | Post-settlement clawback: counterparty attempts both leg refunds + direct leg refund after `settle_atomic`; sweep count frozen at 1. | **YES** — canonical double-spend/clawback attempt refused (session-enforced; see C14 caveat) |
| `test_refund_leg_b_recovers_after_both_locked` (`swap_leg.rs:424`) | Session gate happy path with recording legs. | No — unit gate proof |
| Fixture assertions (`:148-253` incl. DLEQ prove/verify + wrong-context refusal `:157-172`, claim/refund key equality `:176-182`, tweak check `:211-213`) | Cross-curve binding + key-equality proofs. The wrong-context DLEQ refusal is input validation. | No — setup proofs (valuable; they bound what C3/C9 may claim) |

**Canonical attacks/failures with no test at the head** (each becomes a
pre-signet follow-up in §6):

1. **Maker never funds BTC / goes silent after XMR funding** (audit F1 core
   sub-case 1). Unrepresentable in the session (C7) and unfixable by this
   mechanism without F2 ordering. No test attempts XMR-first funding.
2. **Maker never broadcasts the BTC refund** (offline/silent maker after
   `BothLocked`). Taker's only exit is forced key-path settlement (C5). No
   test exercises claim-after-deadline as the exit.
3. **Unconfirmed-refund double-claim race:** taker extracts `s_maker` from a
   mempool/local refund witness, sweeps XMR, then races its key-path BTC
   claim to confirm first — taker ends with both assets if the claim wins a
   reorg/race. The recovery test models exactly this unsafe extraction
   pattern (`:339-357`) with no confirmation-depth gate anywhere (B3/FU-4).
4. **Bad-point / DLEQ-less maker share:** maker supplies a secp point whose
   log differs from the Ed share in the lock; taker pre-signs without DLEQ
   verification; maker refund reveals a useless scalar; XMR stranded.
   `presign_refund_adaptor` accepts the point silently (C3/FU-2).
5. **Maker-share reuse across swaps:** reveal in swap 1 → recompute swap 2
   lock → sweep XMR + claim BTC (double-claim). Doc-warned only (C10/FU-2).
6. **Wrong-taker-key dual build** (`taproot_leg.rs:379-383` script-mismatch
   branch) and **dual-derive bounds** (`0`, `65536`) — branches exist,
   untested (FU-5).
7. **Stale-wallet fallback:** `generate_from_keys` failure → `open_wallet`
   (`monero_leg.rs:797-807`) opens whatever file the name denotes; mock
   never fails generation, so filename-collision behaviour is untested
   (FU-5).

Mutation note (B12 detail in §4): deleting the `lock_spend_pk` check, the
`BothLocked` gate, the `None`-provision refusal, or swapping the dual witness
order each flips at least one test above (wrong-share → mock sweep succeeds;
early refund → log non-empty; witness swap → extraction point-check fails).
Script-opcode correctness is the exception: no test executes Tapscript, and
the fixture compares builder output to builder output (`:203-210`), so a
swapped `CHECKSIGVERIFY`/`CHECKSIG` would survive the suite.

## 4. SECURITY-CHECKLIST (§§A–C) — PASS / FAIL / N/A per item

| Item | Verdict | Reason (head evidence) |
|---|---|---|
| **A. Attack tests** | **FAIL** | Two genuine attack tests exist (unilateral-refund bypass `tests:442-445`; post-settlement clawback `tests:483-536`) but the canonical attacks in §3 items 1–5 are unexercised, and the forged-signature/wrong-scalar portions are invalid-input tests that do not count. Closes only via FU-2/FU-4/FU-6 pre-signet tests |
| **B1. Address balances, not coins (CSV vs CLTV)** | **PASS** | No Omni address-balance credit is protected here. The CSV delay applies to the single locked Taproot UTXO itself (`taproot_leg.rs:341` sequence, `:348` lock_time 0), where BIP-68 relative-to-UTXO is the correct primitive. Omni leg untouched (`omni_leg.rs:276`); re-evaluate if FU-2 extends dual leaves to Omni mode |
| **B2. Destination address types** | **FAIL** (narrow) | Refund sweeps to an unvalidated string (`monero_leg.rs:911`); no decode/network check and no rejection of the lock address itself, and the new tests set dest = lock address (`tests:262-263`) while the mock ignores destinations. Literal Exodus/mainnet-witness clause is out of scope (Monero leg), but the lock-address/wrong-network footgun is in-scope and unguarded → FU-5 |
| **B3. Reorgs and rollbacks** | **FAIL** | No confirmation-depth requirement binds extraction/sweep: provision carries no BTC evidence (`monero_leg.rs:678-687`), `build_refund` sweeps immediately (`:897-915`), docs say "confirmed" (`:684-686`, `:900`) unenforced, test extracts from an unconfirmed local tx (`tests:354`). Claim-side 1-conf exposure (audit F3) explicitly deferred. Enables the §3.3 double-claim race → FU-4 |
| **B4. Replay and single use** | **FAIL** (narrow) | Presig replay across swaps is cryptographically closed: sighash binds outpoint/amount/dests/leaf (`taproot_leg.rs:246-264`, `:352-360`) and completion is verified against the current sighash (`:388-392`). Maker-share single-use, however, is doc-only (`taproot_leg.rs:422-425`) with a deterministic long-lived daemon share (`daemon.rs:286-301`) ready to violate it → FU-2 |
| **B5. Nullifiers and seeds** | **N/A** | No shielded notes, nullifiers, or PRF seeds touched; swap-crate Taproot/Monero keys only |
| **B6. Anchors** | **N/A** | No note tree or anchor registry touched |
| **B7. Network binding** | **PASS** | Lock side binds network: descriptor HRP from `TaprootNetwork` (`taproot_leg.rs:113`, `:186`), Monero lock address prefix from `MoneroNetwork` (`monero_leg.rs:166`, `:725-727`). Refund-destination network checking is counted under B2, not double-counted here |
| **B8. Untrusted counts capped** | **PASS** | New code allocates from no untrusted counts: fixed pushes (`taproot_leg.rs:92-107`), fixed `[u8;64]` signature types (`:369-373`, `:462-466`), length-checked claim extraction retained (`:554-559`). Mock RPC parsing is test-only |
| **B9. Crash consistency** | **FAIL** (end-to-end) | In-memory ordering is correct (state advances only on leg success, `swap_leg.rs:234-236`), but there is no journal `XmrRefunded` phase (`journal.rs:65-73`), no journaled refund presig/share resume, and no daemon resume path for an interrupted XMR refund — crash between BTC-refund confirmation and XMR sweep is unrecoverable as wired → FU-2 |
| **B10. Bounds (no overflow/wrap; literal boundary tests)** | **FAIL** (narrow) | Bounds code is correct and shared (`taproot_leg.rs:164-168` 1..=65535; zero-sum refusal `monero_leg.rs:633-637`), but new tests use only `144` — no literal `0`/`65536` dual-derive or zero-share boundary case at the head → FU-5 |
| **B11. Exact script encodings** | **PASS** (construction) | `push_script_num` minimal encoding shared with the production single-key leaf (`taproot_leg.rs:44-65`, `:97-106`); 64-byte sigs carry no sighash-type byte, matching `SIGHASH_DEFAULT` (`:257`). Residual risk is test execution, counted under B12 |
| **B12. Mutation check** | **FAIL** (narrow) | Critical-check deletions are caught (§3 mutation note), but a Tapscript opcode/wiring mutation (e.g. swapped CHECKSIGVERIFY/CHECKSIG, wrong control block) survives: no script execution and builder-vs-builder comparison only (`tests:203-210`) → FU-5 literal-byte golden vectors |
| **C. No audit claims** | **PASS** | The message references audit #481 F1 as the defect being fixed and enumerates tests/checks; it claims no audit/red-team pass or severity tally. C3/C4 overstatements are scope-accuracy defects handled by FU-1, not §C violations |

## 5. CI state for the pinned head

**Could not be verified locally — say so plainly.** This sandbox cannot reach
GitHub (credential failure on `git ls-remote`), holds no `refs/pull/544`
refs, git notes, or check-run data for `b413b07295`, and has no Rust
toolchain to reproduce the run. No green/red claim for the pinned head is
made anywhere in this pack.

What local refs do establish:

- **Expected checks (from workflow config at the head):** the diff touches
  `rust/**`, so `Rust Crates CI` (`.github/workflows/rust-crates.yml:10-14`)
  is the governing workflow: `Workspace (ubuntu/windows/macos)` running
  `cargo test --manifest-path rust/Cargo.toml` (`:37`) plus
  `cargo build --release` (`:39`), and `Shielded Layer poc-rs`
  (`cargo test --release` on `contrib/mastercoin/poc-rs`, `:52-53`).
  Whether those checks are **present, pending, green, or red** on
  `b413b07295` is **unverified here**.
- **Staleness:** head is 1 commit ahead / 2 behind fetched `origin/main`;
  intervening commits are doc-only (`516-QA-PACK.md`) with zero overlap, so
  the pinned-head CI result (once confirmed) transfers to a trivial rebase.
- **Required before merge (FU-1):** maintainer/host confirms green
  `Rust Crates CI` on `b413b07295` (or its rebased equivalent — pin the new
  SHA and re-run this pack's spot checks if it moves), including at minimum
  `cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-swap`
  as the PR itself specifies (C16). The workflow's debug-profile
  `cargo test` (`:37`) is not a substitute to cite without noting the
  profile difference for this pure-Rust crypto code.

## 6. Verdict and required follow-ups

**Recommended verdict: NEEDS-WORK.** Split explicitly so nobody merges the
wrong thing on a headline:

- **Leg construction (3 src files + tests): sound.** No cryptographic or
  fail-closed defect was found in the dual-leaf/adaptor/reconstruction chain;
  C1, C2, C5–C10, C15–C17 hold as scoped (C3/C4 qualifications below).
- **PR as presented: not yet mergeable on this pack** — CI unverified (§5)
  and headline claims C3/C4 + the C11 unwired list must be corrected so the
  merge record cannot be read as "F1 fixed, signet cleared" (FU-1).
- **Signet live run: NO-GO** until FU-2…FU-6 land, pass their acceptance
  tests, and receive a fresh QA verdict (plus the second independent
  lineage verdict `AGENTS.md` requires for cryptographic changes before
  live funds move).

### FU-1 — Pre-merge: CI evidence + PR-text correction (author/maintainer job)

Amend the GitHub PR body (and rebase if the maintainer requires it): (a)
replace "without maker cooperation" with the view-key qualification or
state that taker view-secret conveyance is part of the unwired negotiation
(C4); (b) qualify "DLEQ-bound" as caller-verified, not leg-enforced (C3);
(c) extend the "not yet wired" list with journal `XmrRefunded`/resume,
confirmation-depth discipline, and L1-BTC-only mode coverage (C11);
(d) state that F1's never-funds-BTC sub-case needs FU-3 (C5/C17). Attach or
link green `Rust Crates CI` on the final head SHA. *Acceptance:* corrected
body + green checks on the pinned (or rebased-and-repinned) SHA; no code
change required in the 3 src files for this item.

### FU-2 — Negotiation wiring: per-swap share, DLEQ, view key, dual refund, journal (daemon job)

Wire the leg APIs into maker/taker negotiation for `L1Btc` mode (extend to
Omni only with the `omni_leg.rs:276` dual guard/builder added; shielded
mode stays explicitly uncovered): maker generates a **fresh per-swap**
192-bit share via `generate_adaptor_secret` (never the deterministic
`daemon.rs:286-301` share for dual swaps), publishes secp+Ed points with a
swap-bound cross-curve DLEQ, generates a **fresh per-swap view keypair** and
conveys the view secret to the taker before any XMR funding (maker retains
its copy for claim sweeping); taker exchanges its refund xonly, agrees the
dual descriptor (`derive_dual_refund`), and — only after the BTC funding
outpoint is known — computes the refund sighash, pre-signs
(`presign_refund_adaptor`, fresh random nonce seed), verifies presig **and**
DLEQ, and only then funds XMR. Journal the presig, share points, view
secret, and extracted share; add `SwapPhase::XmrRefunded` + resume
(extraction from confirmed refund tx → `refund_leg_b`). Maker settle must
sweep with the per-swap share from the journal record. *Acceptance:*
daemon-level tests incl. **bad-point attack refused before XMR funding**
(§3 item 4), two swaps have distinct maker points and swap-1 reveal cannot
reconstruct swap-2 lock (§3 item 5), crash-after-refund-confirmation resume
completes the sweep (B9).

### FU-3 — Funding-order enforcement, audit F2 (daemon/session job)

Enforce in code: XMR funding is accepted/executed only after the BTC lock
is verified confirmed **and** (post-FU-2) refund presig + DLEQ verified.
Reject or hold out-of-order `xmr_lock_txid`-first `/swap/fund` records
instead of advancing on either field alone; taker client must not call
`fund_monero_lock` before those checks. *Acceptance:* XMR-first funding
attempt test moves nothing and is refused (§3 item 1); BothLocked abort
recovery from the leg tests still passes through the daemon path.

### FU-4 — Confirmation discipline both directions, audit F3 + refund race (orchestration job)

Maker sweeps XMR only after ≥6 BTC confirmations on the claim (restore the
PR #506 F3 floor or stronger, wired at the sweep site and resume path, not
an operator default of 1); taker extracts `s_maker` and sweeps XMR only
after ≥6 BTC confirmations on the dual refund tx — never from mempool or a
locally built artifact (fix the §3 recovery-test pattern to model
confirmed-only extraction at the orchestrator layer). Include a fee-bump/
rebroadcast path for stuck claim/refund txs (audit F5) or explicitly accept
the liveness risk in the runbook. *Acceptance:* 5-conf refusal / 6-conf
proceed tests on both sweeps; §3 item 3 race test refuses early sweep.

### FU-5 — Leg hardening + literal-vector tests (small rust job; may ride FU-2)

Validate `refund_dest_address` before RPC (decodes on the leg's
`MoneroNetwork`, ≠ `lock_standard_address()`); derive wallet filenames
per-swap (e.g. from `swap_id`) so the `open_wallet` fallback
(`monero_leg.rs:797-807`) cannot open a stale wallet; fix new-test fixtures
to use a distinct refund destination and assert the `sweep_all` request
carries it. Add literal tests: dual script golden bytes for a fixed
`(144, maker, taker)` triple (B12), wrong-taker-xonly refusal
(`taproot_leg.rs:379-383`), dual-derive `0`/`65536` refusals and zero-share
refusal with literal values (B10, §3 item 6). *Acceptance:* each new test
fails under its named mutation (dest check removed, filename made constant,
opcode swapped).

### FU-6 — Pre-signet attack-test completion + second verdict (QA job)

Close §3 items 1–3 as executed tests in the FU-2/FU-4 harness (silent-maker
forced-claim exit exercised; XMR-first refusal; unconfirmed-extraction
refusal), re-run the full `mastercoin-swap` suite on the wiring head, and
obtain a second independent-lineage QA verdict on the construction +
wiring before any signet funds move. *Acceptance:* updated QA pack(s) with
green suite counts on the exact signet head; checklist §4 items re-scored
with no FAIL remaining for A/B2/B3/B4/B9/B10/B12.

---

*Evidence method:* full read of the pinned-head diff (7 files), `secp340`
adaptor primitives, `dleq` cross-curve mapping, daemon propose/settle paths,
journal phases, and Omni/shielded refund legs; audit #481 and PR #506
re-check read in full. No code was executed (no toolchain); no PR, branch,
or remote state was modified. Retain this pack with the PR record; FU items
above are written to be lifted verbatim into separate seat jobs.
