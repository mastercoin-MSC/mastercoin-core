# Head-to-head gameability audit — Monero-leg refund: PR #506 vs PR #544

- **Job:** `20261220-0249-deepseek-swap-refund-gameability`
- **Branch:** `deepseek/swap-refund-gameability` (base `main`, `084df34991e1f84fb86fc325f4e3667ef629813e`)
- **Repo:** `mastercoin-MSC/mastercoin-core`
- **Work class:** analysis only — no code changes.
- **Date:** 20 Dec 2026
- **Question:** which Monero-leg refund construction is safe from gameability, PR #506 or PR #544?
- **Related context:** audit PR #481 (`ac7af2065df2c8b9d7d1fec761d166de309a2ea4`) found the Monero leg had no refund path (F1), no enforced funding order (F2), and Maker swept XMR on a 1-confirmation BTC claim (F3).

## Heads audited

| Construction | Head audited | State on `main` | Scope of diff |
| --- | --- | --- | --- |
| **PR #506** (`feat(swap): Monero-leg refund path + funding order + sweep margin`) | `5b0401adfe746f6e30dfbc1f33bdbcd0d0987911` (PR API head; PR body names `19163fa33145cc4fa6f7f40d0954f89ad2b11c06`, and the head also merges test-only #531 `8dda4f8762`) | Closed, **unmerged** (not an ancestor of `main`) | F1 dual-key BTC refund reveal + F2 funding-order token + F3 6-conf sweep floor; touches `bin/`, `daemon.rs`, `live.rs`, `monero_leg.rs`, `swap_leg.rs`, `taproot_leg.rs`, tests |
| **PR #544** (`fix(swap): add the missing Monero-leg refund path found by the PR #481 audit`) | `b413b0729511d30c139232fe448487caa44150dd` (merged at `aa5657899d52664740fe0b7db3d34186ace1c3ab`; current `main` has this version) | **Merged** | F1 dual-key BTC refund reveal only, plus a dual-leaf fail-closed guard and fresh-share documentation; no `bin/`, `daemon.rs`, or `live.rs` change |
| **PR #593** (context only; unmerged) | `55b4fbe166982296e029c4dcc31481aa1eef376d` | **Not merged** | Conveys the Monero lock view secret to the taker so the refund wallet can be imported; also restores the #506 F2/F3 remainder |

**Blob identity check (commands run):**

```
git rev-parse <rev>:rust/crates/mastercoin-swap/src/<file>
```

- `monero_leg.rs` is byte-identical in `main`, PR #544, and PR #506: blob `8616f3921b58…`.
- `journal.rs` is byte-identical in all three: blob `7055d2e9fc33…`.
- `swap_leg.rs`, `taproot_leg.rs`, `live.rs`, `daemon.rs`, `bin/mastercoin-swap.rs` differ between #544 and #506 only as listed below.
- `git diff --numstat b413b07295 5b0401adfe -- rust/crates/mastercoin-swap/src`:
  `bin 4/4`, `daemon.rs 5/3`, `live.rs 79/1`, `swap_leg.rs 1/1`, `taproot_leg.rs 3/22`.

## 0. Verification limits and commands run

- **No Rust toolchain in this environment.** `cargo --version` and `rustc --version` both fail with
  “not recognized as the name of a cmdlet”. Therefore no `cargo test` was run and no test results are
  claimed below; everything is source/trace analysis against the git objects above.
- `git grep -n -E 'build_refund_dual|derive_dual_refund|presign_refund_adaptor|verify_refund_adaptor_presig|complete_refund_adaptor|extract_maker_share_from_refund_sig|MoneroRefundProvision|refund_leg_b|fund_monero_lock_after_btc_lock|verify_btc_lock_confirmed|effective_btc_sweep_min_confs' <rev> -- rust/crates/mastercoin-swap/src`:
  - In both PR heads, the **only** matches for the dual-key refund functions are their definitions in
    `taproot_leg.rs` (plus comments) and trait impl definitions; there are **no daemon/live/bin call
    sites** that construct or complete the dual-key refund.
  - `refund_leg_b` appears only in its definition and unit tests; it is not invoked by the daemon,
    live engine, or CLI.
  - In PR #506, `fund_monero_lock_after_btc_lock`/`verify_btc_lock_confirmed` appear only in their
    `live.rs` definitions and tests; the daemon still calls the old `fund_monero_lock`.
- `git grep -n 'xmr_lock_view_sk_le' <rev> -- rust/crates/mastercoin-swap/src`:
  **0 matches** in PR #506 head and in `main` (PR #544); **20 matches** in PR #593 head
  `55b4fbe166`. Neither PR under audit contains the view-secret conveyance fix.

## 1. What each PR actually changes

### Shared F1 construction (both PRs)

Both PRs implement the same primitive: the 2-of-2 Monero lock spend key is `s_maker + t`
(`daemon.rs:88-110`), and a dual-key Bitcoin CSV refund leaf is added:

```
<refund_blocks> OP_CHECKSEQUENCEVERIFY OP_DROP <maker_xonly> OP_CHECKSIGVERIFY <taker_xonly> OP_CHECKSIG
```

(`taproot_leg.rs:79-107`, `build_csv_refund_tapscript_dual` at `taproot_leg.rs:92` in both).
The taker pre-signs that refund as a BIP-340 adaptor signature encrypted under the maker's share
point `S_maker_secp` (`taproot_leg.rs:426-434` in PR #544; `taproot_leg.rs:420-428` in PR #506).
When the maker reclaims BTC through that leaf after CSV, completing the taker's signature with
`s_maker` reveals `s_maker` on-chain; the taker extracts it
(`taproot_leg.rs:462-474` in PR #544; `:456-468` in PR #506) and reconstructs the Monero spend key
`(t + s_maker) mod L` (`monero_leg.rs:616-639`, `:752-767`) to sweep XMR
(`monero_leg.rs:897-915`). `SwapSession::refund_leg_b` is added (`swap_leg.rs:227-237`).

### Difference table

| Capability | PR #506 | PR #544 |
| --- | --- | --- |
| F1 dual-key BTC refund + Monero sweep primitive | Yes | Yes |
| F2 `VerifiedBtcLock` / `fund_monero_lock_after_btc_lock` helper | Yes, `live.rs:153-216` (but not wired to daemon, see §2.1) | No (`fund_monero_lock` remains unguarded, `live.rs:141-159`) |
| F3 6-confirm sweep floor + CLI default 6 | Yes: `live.rs:57-62`, `:789`, `daemon.rs:1415`, `bin/mastercoin-swap.rs:48,311,392` | No: defaults remain 1 (`bin/mastercoin-swap.rs:48,311,392`, `journal.rs:468`, `daemon.rs:1413`) |
| Dual-leaf fail-closed guard in `BitcoinTaprootLeg::build_refund` | **Missing** (`taproot_leg.rs:565-587` signs a single-sig witness for a dual leaf) | **Present** (`taproot_leg.rs:571-584` rejects non-single-key leaves) |
| “Maker share MUST be fresh per swap” warning | **Missing** (`taproot_leg.rs:413-419`) | **Present** (`taproot_leg.rs:422-425`) |
| Pre-timeout / post-settlement tests | Removed/replaced by F2/F3 tests (`tests/monero_refund_recovery.rs` diff) | Present (`tests/monero_refund_recovery.rs:422-481`, `:484-536`) |
| Daemon/protocol negotiation of dual-key refund fields | No | No |
| Live/CLI execution of dual-key refund | No | No |
| View-secret conveyance to taker | No in PR #506; supplied by follow-up PR #593 `55b4fbe166` | No, and no merged equivalent |

## 2. The construction-level defect shared by both PRs: Maker key-path bypass

Before the five criteria, one fact applies identically to both PRs and dominates the verdicts.

The Taproot output commit is `TaprootLockDescriptor::derive(network, internal_xonly, maker_refund_xonly, refund_blocks)`
(`taproot_leg.rs:128-135`); `derive_dual_refund` only changes the Tapscript leaf
(`taproot_leg.rs:137-175`), not the internal key. In the daemon the internal key is wholly the
maker's: `MakerConfig.internal_sk` → `internal_xonly()` (`daemon.rs:278-281`), and the maker computes
the tweaked key-path signing key and uses it to presign the claim:

- `daemon.rs:1023-1048`: `TaprootLockDescriptor::derive(...)`;
- `daemon.rs:1036-1042`: `taproot_tweak_seckey(st.config.internal_sk, Some(&desc.merkle_root))`;
- `daemon.rs:1050-1052`: `bip340_adaptor_presign(tweaked_sk, ...)`.

The taker verifies only that the descriptor matches the quote's `maker_internal_xonly`
(`daemon.rs:2759-2771`). Nothing in either PR changes this to a 2-of-2 / MuSig aggregate key or
script-only output. Therefore the maker knows the BIP-341 key-path private key for the BTC lock and
can spend it **immediately, with no CSV wait, and without completing the adaptor signature or
revealing `s_maker`**. That invalidates the comment in `monero_leg.rs:886-890` that “the maker
cannot reclaim its BTC without that reveal, and forfeits the BTC if it never refunds — the key path
remains spendable only via the taker's claim.”

Consequence for both constructions: the dual-key CSV refund is optional for the maker. The maker can
reclaim its BTC unilaterally via the untimed key path and leave the taker's XMR at
`S_lock = S_maker + T_ed` with no `s_maker` reveal and no Monero-side timelock. The taker cannot
reconstruct the XMR spend key and has no unilateral XMR refund. This is the primary GAMEABLE finding
for both PRs.

## 3. Criterion 1 — Refund completeness

### Protocol steps and recovery

The intended flow on the L1 BTC ↔ XMR path (`daemon.rs:894-1568`, `live.rs`, `bin/mastercoin-swap.rs:637-686`)
is: quote → propose/pre-signature → Maker funds BTC Taproot lock → Taker funds XMR 2-of-2 lock →
Taker claims BTC key path (reveals `t`) → Maker extracts `t` and sweeps XMR; if aborted after both
locks, Maker refunds BTC through the dual-key CSV leaf after `refund_blocks` (revealing `s_maker`)
and Taker sweeps XMR.

| Step | Honest Maker recovery | Honest Taker recovery | Depends on counterparty? |
| --- | --- | --- | --- |
| S0 Quote / propose / DLEQ | Nothing locked; no recovery needed. | Nothing locked. | No on-chain exposure. |
| S1 Maker funds BTC lock only | Key path is spendable immediately by Maker; intended dual-key CSV refund after `refund_blocks` needs the taker's pre-signed refund half (`taproot_leg.rs:369-410`). | Nothing funded yet (unless Taker funded XMR first — see PR #544 below). | Maker’s script refund needs taker’s refund pre-signature (not exchanged in either PR); key path is the only in-code escape. |
| S2 Taker funds XMR lock (both locked) | Maker can key-path reclaim immediately (no `s_maker` reveal), or dual-key CSV refund after `refund_blocks` (reveals `s_maker`). | **No unilateral XMR recovery.** Taker can claim BTC key path with `t` (`taproot_leg.rs:519-542` in #544 / `:513-536` in #506) and thereby settle for BTC, but cannot sweep XMR until it learns `s_maker`. Taker learns `s_maker` only if Maker chooses the dual-key refund. | **Yes.** Taker’s XMR refund depends on Maker both funding BTC and choosing the cooperative dual-key script path (after CSV as written); the key-path bypass lets Maker avoid the reveal entirely. |
| S3 Taker claims BTC key path, revealing `t` | Maker extracts `t` from the confirmed claim witness (`live.rs:218-289`, daemon `:1333-1356`, `:1404-1422`), reconstructs `(s_maker + t)`, sweeps XMR. | Taker received BTC; its leg is settled. | Taker’s outcome depends on Maker sweeping; Maker persists `t` for resume (`daemon.rs:1425-1459`, `live.rs:649-662`). |
| S4 Taker aborts after funding XMR (never claims) | Maker can reclaim BTC by key path immediately; or dual-key CSV refund after `refund_blocks` if it holds taker’s refund pre-signature. Maker cannot sweep XMR without `t`. | Taker cannot sweep XMR without `s_maker`; Maker has no incentive to reveal `s_maker` via dual-key refund unless it also wants BTC back. | Yes for XMR. |
| S5 Crash / restart during refund | No persistent XMR-refund phase or dual-key fields (see below). | No `XmrRefunded` phase (`journal.rs:65-73`); `SwapPhase::BtcRefunded` is terminal (`journal.rs:101-103`), and `resume_swap_from_journal` returns early on terminal phases (`live.rs:560-562` in #544; `:636` in #506). | Yes: no resume path for a completed/interrupted dual-key refund or XMR refund sweep. |

### Missing wiring in both PRs (exact, not guessed)

1. **No dual-key negotiation.** The daemon still derives the single-key descriptor
   `TaprootLockDescriptor::derive(...)` (`daemon.rs:1024` in PR #506; `:1024` in #544) and the quote
   exposes only single-key fields plus the static Monero keys (`daemon.rs:924`). The propose response
   does not carry a taker refund key, taker refund pre-signature, maker share secp point/DLEQ proof,
   or per-swap share (`daemon.rs:1069-1078`). `execute_full_negotiation` re-derives only the single-key
   descriptor (`daemon.rs:2759-2771`) and never funds on-chain (`:2739-2805`).
2. **No live/CLI dual-key refund execution.** `execute_csv_refund` calls `leg.build_refund()`
   (PR #544 `live.rs:442`; PR #506 `live.rs:518`), not `build_refund_dual`.
   `rebuild_taproot_leg_from_journal` derives the single-key descriptor
   (PR #544 `live.rs:455-460`; PR #506 `live.rs:531`), and `resume_swap_from_journal`’s
   `force_refund` branch calls the same single-key path (PR #544 `live.rs:624-647`; PR #506
   `live.rs:700-723`). `git grep` confirms `build_refund_dual`, `derive_dual_refund`,
   `presign_refund_adaptor`, `verify_refund_adaptor_presig`, `complete_refund_adaptor`, and
   `extract_maker_share_from_refund_sig` have no non-test callers.
3. **`SwapSession` cannot execute the dual-key flow.** `refund_leg_a` still calls
   `self.leg_a.build_refund()` (`swap_leg.rs:206-216`); there is no `build_refund_dual` path in the
   session. Under PR #544 a dual-key descriptor makes `refund_leg_a` fail closed
   (`taproot_leg.rs:571-584`); under PR #506 it returns a single-signature witness that cannot satisfy
   the dual leaf and marks state `Refunded` (`swap_leg.rs:213-215`, `taproot_leg.rs:565-587`).
4. **No journal support.** `SwapJournalRecord` has no taker refund xonly, refund pre-signature,
   maker share DLEQ, or per-swap maker share fields (`journal.rs:179-218`); `SwapPhase` has only
   `Proposed/BtcFunded/XmrFunded/BtcClaimed/XmrSwept/BtcRefunded/Aborted` (`journal.rs:65-73`).
   A taker’s `MoneroRefundProvision` (`monero_leg.rs:678-687`) is not persisted or resumed anywhere.
5. **No view-secret conveyance in either PR.** The taker needs the Monero lock view secret for
   `generate_from_keys` (`monero_leg.rs:649-658`, `:771-809`, `:897-915`); both PRs only convey the
   maker’s public view key via the quote (`daemon.rs:924`), and the propose response omits the
   secret (`daemon.rs:1069-1078`). PR #593 `55b4fbe166` adds `xmr_lock_view_sk_le` to
   `propose`/`propose_shielded` and verifies it against the quoted view key; it is **not** in PR #506
   or PR #544 as written.
6. **No maker-share DLEQ check in the leg API or protocol.** `presign_refund_adaptor` and
   `verify_refund_adaptor_presig` take a raw `AffinePoint` (`taproot_leg.rs:426-445` in #544 /
   `:420-439` in #506); only the test fixture separately proves/verifies the cross-curve DLEQ
   (`tests/monero_refund_recovery.rs:155-172` in #544; same fixture in #506). If the Maker supplies a
   `S_maker_secp` unrelated to the Ed25519 share used in `S_lock`, a completed refund yields an
   unusable scalar and the taker’s XMR recovery fails. A maker DLEQ must be verified before XMR
   funding; neither PR wires it.
7. **No per-swap maker share.** Both daemon builds derive one static share from `internal_sk`
   (`Mastercoin:MakerXmrSpendShare:v1`, `daemon.rs:286-301`) and quote its static public key
   (`daemon.rs:924`). PR #593 head still uses this static `v1` share (grep shows the `v1` tag at
   `daemon.rs:300`). See Criterion 5 for the reuse attack.

### PR #544-specific completeness gaps

- No F2 funding-order gate: the daemon’s shielded flow funds Taker XMR **before** the Maker locks its
  leg (`daemon.rs:2684-2697`), and `/swap/fund` accepts `btc_funding_txid` and `xmr_lock_txid`
  independently (`daemon.rs:1121-1272`, phase chosen at `:1248-1252`). If the Maker never locks BTC
  after the Taker funds XMR, there is no BTC refund event to reveal `s_maker`, so the Taker XMR is
  permanently stuck.
- No view-secret conveyance and no F3 floor (defaults at `bin/mastercoin-swap.rs:48,311,392` and
  `journal.rs:468` remain 1 confirmation).

### PR #506-specific completeness gaps

- F2 is an API helper only: `fund_monero_lock_after_btc_lock` requires `&VerifiedBtcLock`
  (`live.rs:203-209`), but `VerifiedBtcLock` is a public struct in the same crate
  (`live.rs:163-164`), `fund_monero_lock` remains public (`live.rs:217`), and the daemon still calls
  `crate::live::fund_monero_lock` directly (`daemon.rs:2689`). The min-confirmation count passed to
  `verify_btc_lock_confirmed` is caller-chosen (`live.rs:173-201`); the test uses the 6-conf
  constant (`tests/monero_refund_recovery.rs:414-437`), but the helper itself does not enforce a
  floor.
- F3 is applied to the L1 `/swap/settle` extraction (`daemon.rs:1415`) and journal resume
  (`live.rs:789`), but the shielded settle path still calls `sweep_monero_lock_with_secret` without
  the effective floor (`daemon.rs:2210-2227` in PR #506; `:2208-2225` in PR #544).
- Missing PR #544’s dual-leaf guard and its pre-timeout/post-settlement tests (`taproot_leg.rs:571-584`
  and `tests/monero_refund_recovery.rs:422-536` in #544 are absent/replaced in #506).

**Criterion 1 verdict:** Both constructions are incomplete at the protocol level as written; neither
PR can execute a live dual-key refund or a taker XMR refund through the shipped daemon/CLI/journal.
PR #506 is marginally better on pre-funding exposure only if a caller adopts its ungated F2 helper,
but it is not enforced in the daemon. The F1 primitive itself still leaves XMR recovery conditional
on the Maker choosing the dual-key path, and the Maker’s untimed key-path spend defeats that
condition.

## 4. Criterion 2 — Free-option window

| Option window | PR #506 | PR #544 |
| --- | --- | --- |
| Maker aborts before locking BTC after Taker funds XMR | F2 helper aims to make Taker wait for a verified-confirmed BTC lock (`live.rs:153-209`), but is not wired into the daemon/shielded flow; as written the daemon can still take the old `fund_monero_lock` path (`daemon.rs:2686-2697` in PR #506). | **Unbounded, zero cost.** Taker can fund XMR on quote/proposal alone (shielded flow explicitly funds XMR first, `daemon.rs:2684-2697`); Maker has committed no BTC and can disappear. |
| Maker key-path reclaim after Taker funds XMR | **Available immediately, no CSV wait.** `daemon.rs:1036-1052` gives Maker the key-path signing key; it can reclaim BTC as soon as it sees the Taker’s XMR transfer (including Monero mempool), before the Taker’s BTC claim confirms. No `s_maker` is revealed. | **Same.** |
| Maker’s dual-key CSV refund | Opens at BTC funding height + `refund_blocks` (default 144 blocks, `bin/mastercoin-swap.rs:281`, ≈24 h at 10 min/block); requires Taker’s pre-signed refund half; not wired in live/CLI. | Same, but `build_refund` guard would fail closed on a dual leaf before the missing wiring is added. |
| Taker abort / walk-away | Taker can decline to claim BTC, but its XMR stays locked until Maker refunds; there is no unilateral Taker XMR refund and no Monero timelock (`monero_leg.rs:320-329`). This is not a free abort for the Taker: its capital is the locked one. | Same. |
| Reorg double-claim after Taker BTC claim | Maker sweeps XMR only after `effective_btc_sweep_min_confs` = max(config, 6) (`live.rs:57-62`, `:789`, `daemon.rs:1415`; CLI default 6 at `bin/mastercoin-swap.rs:48,311,392`). Requires a reorg deeper than 6 blocks for the claim to disappear after Maker has swept; shielded settle path still lacks the floor (`daemon.rs:2208-2225`). | Maker defaults to 1 confirmation (`bin/mastercoin-swap.rs:48,311,392`, `journal.rs:468`, `daemon.rs:1413`) and sweeps XMR immediately (`daemon.rs:1511-1526` with `wait_for_unlock = false`). A 1-block reorg after the claim reveals `t` lets Maker keep the swept XMR and reclaim BTC via key path (both legs). |
| Static maker-share reuse | No per-swap share; one dual-key refund reveal exposes the static share for all future swaps (`daemon.rs:286-301`, `:924`). | Same static share; documented as forbidden (`taproot_leg.rs:422-425`) but not enforced. |

**Measured windows:** The key-path abort window is **0 CSV blocks**; it opens when the Taker’s XMR
transfer becomes visible (Monero mempool) and closes only when a Taker BTC claim confirms. With the
default Monero lock confirmation floor of 10 blocks (`--xmr-min-confs 10`, `bin/mastercoin-swap.rs:48`
/ `:313-314`, ≈20 min at 2 min/block) plus BTC claim inclusion (≈1 block / 10 min; 6 blocks / ≈60 min
for the #506 Maker sweep floor), an honest Taker that waits for XMR confirmations gives the Maker a
multi-minute-to-~30-minute free abort window; a Taker that waits longer or is offline extends it
without bound. The intended dual-key CSV refund window is gated at 144 blocks (~24 h); the Maker’s
key-path spend bypasses that gate entirely.

**Criterion 2 verdict:** Both are GAMEABLE. Maker has a zero-block-cost abort option while the
Taker’s XMR remains locked; PR #544 additionally exposes a free pre-BTC-lock window and a 1-conf
reorg window. PR #506 narrows the pre-lock and reorg windows only to the extent its unwired helper
and daemon default are actually used.

## 5. Criterion 3 — Timeout symmetry

| Spend path | Timelock | Where |
| --- | --- | --- |
| Taker BTC key-path claim | None (`DEFAULT_SEQUENCE = 0xffff_fffe`, no relative lock; `taproot_leg.rs:296-316`, `mastercoin-wire/src/tx.rs:8`) | Taker may claim any time until the UTXO is spent. |
| Maker BTC key-path direct spend | None (same key; `daemon.rs:1036-1052`) | Maker may reclaim any time; this is the bypass. |
| Maker dual-key BTC script refund | CSV = `refund_blocks` relative blocks after BTC funding (`taproot_leg.rs:328-350`, sequence at `:341`; validated 1..=65535 at `:164-167`); default 144 (`bin/mastercoin-swap.rs:281`) | Consensus rejects before maturity; both PRs encode the same sequence. |
| Taker XMR refund | **No Monero timelock.** `transfer` sends with only destinations/priority/get_tx_key and no `unlock_time` (`monero_leg.rs:320-329`). The refund is event-gated on Maker’s dual-key BTC refund reveal, not time-gated. | Taker can sweep whenever it obtains `s_maker`, with no deadline. |
| Maker XMR sweep after Taker claim | No timelock; gated on `t` reveal and confirmation floor (6 in #506, 1 in #544) | Maker may sweep whenever `t` is revealed. |

**Ordering analysis:**

- There is no symmetric pair of deadlines: the only time gate is on the Maker’s optional script
  refund; the Taker’s claim and the Maker’s key path are both untimed, and Monero has no deadline at
  all. “Whose timelock expires first” therefore has no protective meaning: the Maker’s effective
  refund path via key path is available at height 0, long before the 144-block CSV leaf.
- **Stranding / double-claim ordering exploit:** Maker can wait for the Taker’s XMR funding, then
  spend the BTC UTXO by key path before the Taker’s claim confirms. The Taker loses its XMR (and
  cannot recover it without `s_maker`), and the Maker recovers its BTC without the reveal. If the
  Taker had broadcast a completed claim and the Maker observed its signature, the Maker also learns
  `t`; any race/reorg that displaces the Taker’s claim lets the Maker hold both BTC (via key path)
  and the Taker’s XMR (via `s_maker + t`). PR #544’s 1-conf Maker sweep makes this a one-block reorg
  attack; PR #506’s 6-conf floor raises the reorg cost to >6 blocks but does not close the key-path
  path.
- **Past the refund window:** If the Taker misses claiming within the Maker’s 144-block CSV refund,
  the Maker’s dual-key refund reveals `s_maker`, and the Taker can still sweep XMR later because
  Monero has no deadline (assuming a fresh maker share). However, if the Maker uses key path instead,
  the Taker never gets the reveal and is stranded regardless of any window. If the Maker disappears
  after locking BTC, the Taker can still claim BTC key path (settling for BTC), but cannot recover
  its XMR; if the Maker disappears before locking BTC (PR #544 allows this funding order), there is
  no claim and no refund at all.
- **Crash recovery ordering:** `SwapPhase::BtcRefunded` is terminal (`journal.rs:101-103`) and
  `resume_swap_from_journal` returns immediately (`live.rs:560-562` in #544 / `:636` in #506); there
  is no `XmrRefunded` phase and no persisted `MoneroRefundProvision`, so a crash around the
  refund-reveal/sweep boundary has no resumed path.

**Criterion 3 verdict:** Both are GAMEABLE. Timelock ordering is asymmetric and exploitable: the
Maker’s untimed key-path exit precedes the CSV leaf, and Monero has no refund deadline; PR #544 adds
the 1-conf reorg double-claim, PR #506 mitigates it only to >6 deep reorgs.

## 6. Criterion 4 — Griefing economics

| Attack | Attacker | Cost to attacker | Victim loss | PR #506 | PR #544 |
| --- | --- | --- | --- | --- | --- |
| Quote-only grief: induce Taker to fund XMR, never lock BTC | Maker | ≈ 0 (off-chain proposal; existing daemon `propose` issues free pre-sigs, `daemon.rs:940-1119`) | Full Taker XMR locked forever (no `s_maker` reveal possible) | F2 helper intended to prevent, but daemon still uses `fund_monero_lock` (`daemon.rs:2686-2697` in #506); shielded path funds XMR first (no change from #544). As written, still exploitable through existing paths. | Fully exploitable; no F2 at all. |
| Lock BTC, wait for Taker XMR, reclaim BTC via key path | Maker | 1 BTC tx fee + temporary BTC lockup; keeps its own BTC; **no `s_maker` reveal** | Full Taker XMR permanently stranded; Taker has no BTC claim because UTXO spent | Exploitable. F2 makes Maker lock BTC first if adopted, so cost is fee + lockup rather than zero, but still small relative to victim loss. | Exploitable, plus zero-cost variant above. |
| Reorg double-claim after Taker claim | Maker / colluding miner | 1-block reorg in #544 (low on signet); >6-block reorg in #506 | Taker loses BTC claim (reorged) and Maker keeps swept XMR; Maker then reclaims BTC via key path | Requires >6-conf reorg in L1 settle; shielded settle still unfloored | **1-conf window**; cheap on signet |
| Taker abandons after Maker locks BTC (Maker grief) | Taker | ≈ 0 if Taker never funds XMR; if Taker funds XMR and abandons, Taker self-punishes (XMR stuck) | Maker’s BTC locked until key-path reclaim (fee) or 144-block CSV if key path removed; potential opportunity loss | Maker can reclaim via key path at fee; if key path removed, exposure lasts until reclaim/timeout | Same; no F2 means Taker cannot even force Maker to lock first? Maker funds first by operator flow; same exposure if it does. |
| Free pre-signature / proposal spam | Taker | Compute only; bounded state via `MAX_ACTIVE_SWAPS = 256` and 2-hour `PROPOSAL_UNFUNDED_TTL` (`daemon.rs:428`, `:543-575`) | Maker compute/record capacity; no funds move | Same | Same |
| Static-share reuse theft | Any prior/future taker after one dual-key refund reveal | One prior refund (or collusion) exposes `s_maker`; future taker uses own `t` + public `s_maker` to sweep XMR and claim BTC | Maker loses the BTC leg (Taker keeps XMR and takes BTC) | No per-swap share (`daemon.rs:286-301`), no warning; exploitable if dual-key is ever wired with static share | No per-swap share either; only documented warning (`taproot_leg.rs:422-425`), not enforced |

**Assessment:** None of the attacks are self-punishing for a malicious Maker. The key-path grief costs
roughly one BTC fee (plus brief lockup) and imposes total XMR loss on the Taker, so griefing is
**cheap and asymmetric**, not self-punishing. PR #544 makes the quote-only variant **free** for the
Maker. PR #506’s F2/F3 would shift the Maker’s cost from free to a BTC fee + lockup and raise the
reorg cost, but F2 is not wired into the daemon and the key-path bypass remains. Taker-side griefing
(abandoning after Maker locks BTC) costs the Taker its own locked XMR if it has already funded, or
costs the Maker temporary lockup + fee if it has not; with the key path present, Maker can exit
cheaply; if the key path is removed, Maker would need an explicit pre-funding refund/expiry to avoid
cheap Taker lockup grief.

**Criterion 4 verdict:** Both are GAMEABLE; PR #544 is strictly cheaper to grief (free quote-only
path), #506 is cheap rather than free only if F2 is adopted, and both remain asymmetric against the
Taker.

## 7. Criterion 5 — Adaptor-secret safety

### Intended reveals are sound at the primitive level

- **Taker claim reveals only `t`.** `BitcoinTaprootLeg::claim_with_secret` completes the maker’s
  presignature with `t` and verifies `mul_g_ct(t) == adaptor_point`
  (`taproot_leg.rs:519-542` in #544 / `:513-536` in #506); extraction from the confirmed witness
  verifies the scalar against the presig and adaptor point (`taproot_leg.rs:544-568` in #544 /
  `:538-562` in #506; `live.rs:218-289`). Only the Maker also holds `s_maker`, so only the Maker can
  use `t` to sweep the XMR lock; the Taker does not learn `s_maker`.
- **Maker dual-key refund reveals only `s_maker` to the presig holder.** `complete_refund_adaptor`
  completes the taker presig with the maker share (`taproot_leg.rs:450-456` in #544 / `:444-450` in
  #506); `extract_maker_share_from_refund_sig` verifies `share * G == expected_maker_share_point`
  (`:462-474` / `:456-468`). The extracted share is combined with the taker’s `t` and checked against
  `lock_spend_pk` before any wallet RPC (`monero_leg.rs:616-639`, `:752-767`, `:897-915`). A wrong
  share fails with `InvalidProof` before `generate_from_keys`/`sweep_all`
  (`tests/monero_refund_recovery.rs:397-419` in #544; same test in #506 `:389-411`). The presig alone
  reveals nothing, wrong completion is rejected, and forged signatures cannot extract the share
  (PR #544 test `:422-481`; #506 removed this test but the same primitive code is present).
- **Pre-timeout enforcement is via Bitcoin consensus, not Monero.** The refund transaction carries
  `nSequence = refund_blocks` (`taproot_leg.rs:328-350`; PR #544 test `:439-445`), and Monero
  `build_refund` fails closed until a verified share is supplied (`monero_leg.rs:897-915`), so no
  early Monero sweep is possible from the refund provision.
- **Monero claims do not leak secrets.** `extract_secret_from_claim` rejects XMR artifacts
  (`monero_leg.rs:878-882`).

### Paths that violate the safety property

1. **Static maker-share reuse (both PRs; PR #544 documents it, neither enforces it).**
   `MakerConfig.xmr_spend_share_le` is deterministic from `internal_sk` under a fixed domain tag and
   never rotated per swap (`daemon.rs:286-301`), and the quote publishes that static
   `maker_xmr_spend_pk` (`daemon.rs:924`). All of PR #506, PR #544, and PR #593 head use this `v1`
   static share (PR #593 grep shows `Mastercoin:MakerXmrSpendShare:v1` at `daemon.rs:300`). If a
   dual-key refund ever completes with this share, `s_maker` becomes public to the taker (and anyone
   who obtains the taker’s presig). A later taker of any swap reusing the same static share knows its
   own fresh `t`; combining with the now-public `s_maker` reconstructs that swap’s full Monero spend
   key and lets it sweep the XMR before the Maker does, while it can also claim the BTC via its
   adaptor signature. That is a double-claim of both legs. **PR #544 correctly warns
   (`taproot_leg.rs:422-425`); PR #506 omits the warning and relies on callers guessing.** Neither
   enforces per-swap generation in code.
2. **No DLEQ enforcement on the maker share in the construction API/protocol.** Both PRs say
   `S_maker_secp` is DLEQ-bound to the Ed25519 share inside `S_lock`, but
   `presign_refund_adaptor`/`verify_refund_adaptor_presig` accept a raw point
   (`taproot_leg.rs:426-445` in #544 / `:420-439` in #506), and no daemon field carries the maker-share
   DLEQ. Only the test fixture demonstrates the check (PR #544 `tests/monero_refund_recovery.rs:155-172`).
   A malicious Maker can use a `S_maker_secp` unrelated to the Ed25519 share, complete the refund
   with the unrelated scalar, and leave the Taker unable to reconstruct `S_lock`; the Taker XMR is
   stranded (denial, not a third-party theft). This must be verified before XMR funding; neither PR
   wires it.
3. **Missing view secret blocks the refund sweep even after correct extraction.** Reconstruction
   needs the view secret for `generate_from_keys` (`monero_leg.rs:649-658`, `:771-809`, `:897-915`).
   Both PRs leave the Taker with only the public view key from the quote
   (`daemon.rs:924`); PR #593 fixes this for the #506 line only, and PR #544 has no equivalent.
4. **PR #506 dual-leaf guard absence (operational safety, not secret leak).**
   `BitcoinTaprootLeg::build_refund` in PR #506 (`taproot_leg.rs:565-587`) signs and returns a
   witness with one signature for a descriptor whose refund script requires two signatures; it returns
   `Ok(RefundArtifact)` and `SwapSession::refund_leg_a` moves the session to `Refunded`
   (`swap_leg.rs:213-215`). The transaction is unbroadcastable and reveals nothing, but callers can be
   misled into treating a failed refund as complete. PR #544 rejects this at `taproot_leg.rs:571-584`
   and tests it (`tests/monero_refund_recovery.rs:422-445`).
5. **Revealed `t` plus race/reorg.** In both PRs, a Taker’s BTC claim reveals `t` in the witness;
   the Maker can extract it (`daemon.rs:1333-1356`, `live.rs:275-288`). If that claim is reverted or
   displaced (PR #544: 1 conf; PR #506: >6 conf), the Maker still knows `t`, can sweep the Taker’s
   XMR, and can reclaim the BTC via key path — claiming both legs. This is not an adaptor primitive
   flaw in isolation, but it is the failure mode the F3 floor addresses, and PR #506’s floor only
   applies to L1 settle/resume, not the shielded settle sweep.

**Criterion 5 verdict:** The intended adaptor reveal/extract paths are correctly constructed at the
crypto level, but the construction as a whole is still unsafe: static share reuse is a direct
double-claim path, the maker-share DLEQ is not enforced in code/protocol, and the view secret is
missing from both PRs as written. PR #544 is better than #506 on this criterion because of the
fresh-share warning, the fail-closed dual-leaf guard, and the retained negative tests; #506 has
neither, though #506 has the F3 reorg mitigation that #544 lacks.

## 8. Ranked recommendation

| Criterion | Better construction | Reason |
| --- | --- | --- |
| 1. Refund completeness | Tie — both incomplete; **#506 marginally ahead only if F2 is wired** | Same F1 primitive and same missing dual-key/protocol/journal/live wiring; #506 adds an API-level funding-order guard and 6-conf resume floor; F2 is not enforced in the daemon, and #593’s view-secret fix rides on the #506 line. |
| 2. Free-option window | **#506** | #544 has the unbounded quote-only free abort (XMR funded before Maker BTC lock) and a 1-conf reorg window; #506 aims to gate XMR on a verified-confirmed BTC lock (F2) and imposes a 6-conf floor (F3), though both are incomplete/unwired and the key-path window remains. |
| 3. Timeout symmetry | **#506** | #506 raises the reorg depth required to double-claim from 1 to >6 confs on the L1 path; the fundamental asymmetry (untimed Maker key path vs. no Monero timelock) is unchanged in both. |
| 4. Griefing economics | **#506** | #544 makes Maker griefing free and unbounded before BTC lock; #506’s F2 would force Maker BTC commitment/lockup and F3 raises reorg cost, though key-path grief remains cheap (fee + lockup) and static share reuse remains. |
| 5. Adaptor-secret safety | **#544** | #544 adds the explicit fresh-share requirement (`taproot_leg.rs:422-425`), the fail-closed dual-leaf guard (`:571-584`), and pre-timeout/post-settlement tests; #506 omits the warning and guard and drops those tests. |

**Ranked pick if forced between the two:**

1. **PR #506** — preferred base lineage because it carries F2/F3 (addresses criteria 2–4) and has the
   `#593` view-secret follow-up built on its head. **Do not merge as-is**: port PR #544’s dual-leaf
   guard, fresh-share requirement and tests; wire dual-key negotiation/refund execution/journal
   fields; enforce per-swap maker share + DLEQ; convey the view secret; and remove or aggregate the
   Maker-only key path (e.g. MuSig/2-of-2 internal key or script-only output) so the CSV refund
   reveal is the Maker’s only exit.
2. **PR #544** — has the better fail-closed hygiene and documentation on criterion 5, but is worse
   on criteria 2–4 (no F2, 1-conf F3 default) and has no view-secret fix on its line.

**One-line verdicts:**

- **PR #506 — GAMEABLE** — attack: **Maker key-path instant reclaim / no-reveal abort** (untimed
  Maker key path reclaims BTC after Taker funds XMR and strands Taker XMR; compounded by unwired
  dual-key refund, static maker-share reuse, and missing DLEQ/view-secret enforcement; F2/F3 narrow
  but do not close).
- **PR #544 — GAMEABLE** — attacks: **Maker key-path no-reveal abort** plus **quote-only free
  griefing (no F2)** and **1-conf reorg double-claim (no F3)**, with the same unwired dual-key
  refund, static-share reuse, and missing view secret; the dual-leaf guard and fresh-share warning do
  not close these paths.

**Residual assumptions that would be required for a NO KNOWN GAME verdict (not met by either PR as
written):**

1. The BTC lock’s key path must be a real 2-of-2 (or otherwise unavailable to the Maker alone), so
   the Maker’s only timeout refund is the dual-key CSV leaf and completing it necessarily reveals
   `s_maker`.
2. The daemon/live/CLI/journal must actually construct, negotiate, exchange, persist, and execute the
   dual-key refund (taker refund key, taker refund pre-signature, maker-share DLEQ, maker share
   point, per-swap share), with a resumable `XmrRefunded` phase; the taker must receive the lock view
   secret (#593) before funding XMR.
3. The Maker share must be fresh per swap with enforced reuse rejection and a verified
   `secp256k1 <-> Ed25519` DLEQ binding to `S_lock`.
4. Maker XMR funding order must be enforced in code on all paths (including shielded), and the
   Maker sweep must require a reorg-safe confirmation floor on every sweep path.
