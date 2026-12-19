# Swap Crate Adversarial Audit — `rust/crates/mastercoin-swap`

- **Audited head:** `13d616f0eb143f19b0193990967012102193718d` (`deepseek/swap-audit-20261219`, built on `main` merge of PR #474, commit time 2026-12-19 02:50:44 -0500).
- **Scope:** `rust/crates/mastercoin-swap` (all of `src/` + `tests/` + `bin/`), weighted toward the live on-chain path (`live.rs`, `daemon.rs`, `taproot_leg.rs`, `monero_leg.rs`, `secp340.rs`, `dleq.rs`, `journal.rs`, `btc_rpc.rs`) rather than the mock-based default suite. The Rust toolchain is **not installed in this environment** (`cargo`/`rustc` not on PATH), so I could not re-run the crate's own tests; findings below are from source-level tracing. The crate ships an extensive adversarial test suite (`tests/`), including a `#[ignore]`-gated live regtest↔stagenet E2E, which is consistent with the analysis here.
- **Method:** read every source file in the crate end-to-end; traced failure paths step-by-step for fund safety, the two lock forms, secret-extraction correctness, timelock ordering, and cross-chain denominations. Findings are each marked **CONFIRMED** (a full step-by-step failure path traced to specific code) or **LEAD** (a plausible path requiring further verification).

---

## Bottom line

**The live signet ↔ stagenet run is NOT safe to proceed on this code as-is.** One structural defect blocks it: **the Monero leg has no timelock refund — a Taker who funds XMR can have it stranded forever if the Maker aborts**, and there is no code path that recovers it (Finding F1). Every other finding is secondary to this one. A second, independent gap (F3) — Maker sweeps XMR on a 1-confirmation Bitcoin claim with no reorg margin — is a real but smaller double-claim window that should also be closed before live funds move.

---

## Findings (severity-ranked)

### F1 — CRITICAL — CONFIRMED — Monero leg has no refund/timelock; Taker's XMR is permanently strandable

The BTC leg is a Taproot adaptor lock with a unilateral maker refund (`build_csv_refund_tapscript`, `taproot_leg.rs:69-77`, CSV refund executed in `live.rs:412-448`). The Monero leg has **no equivalent**. The XMR lock is a 2-of-2 `S_lock = S_maker + T_ed` whose private key is `(s_maker + t) mod L`:

- `daemon.rs:88-110` `derive_2of2_monero_lock_spend_pk` — lock spend key is `S_maker + T_ed`.
- `monero_leg.rs:665-679` `derive_claim_spend_key` — sweep derives `(x_a + t) mod L` and requires `monero_public_from_secret_le(...) == lock_spend_pk`. The **Taker holds only `t`**, never `s_maker`, so `local_spend_share = None` yields `t` whose public key is `T_ed ≠ S_maker + T_ed`; the check fails and the Taker can never sign a Monero spend of its own lock.
- `monero_leg.rs:320-329` `transfer` funds the lock with no `unlock_time`; there is no timelock, no pre-signed Monero refund, and no key-combination path back to the Taker anywhere in the crate.
- `monero_leg.rs:787-792` `MoneroAdapterLeg::build_refund` is a bare `sweep_all` of whatever wallet is already open — it does not import or derive any spend key, so it cannot recover the Taker's lock either.
- `swap_leg.rs:206-216` `SwapSession` exposes `refund_leg_a` (BTC) but there is no `refund_leg_b` (XMR) at all.

**Traced failure path (counterparty abort):**
1. Maker advertises a quote (`GET /swap/quote`).
2. Taker generates `t`, submits DLEQ proof, receives the 2-of-2 XMR lock address and the adaptor pre-signature (`POST /swap/propose`).
3. Taker funds XMR to `S_lock` (`fund_monero_lock`, `live.rs:141-159`).
4. Maker aborts — either never funds BTC, or funds BTC and later executes the CSV refund after `csv_refund_blocks` (144). Neither action reveals `s_maker`.
5. Taker's XMR now sits at `S_lock`. It can only be spent by `s_maker + t`; the Maker alone knows `s_maker` and has no incentive or in-crate mechanism to reveal it. The Taker has **no refund point and no recovery path** — the XMR is stranded forever.

The Maker, by contrast, is never exposed this way: its BTC is always recoverable via the CSV refund, and after `t` is revealed it can sweep XMR at leisure (no Monero deadline). The asymmetry is total: Maker can always walk away; Taker cannot.

**Why this matters for the live run:** the acceptance gate (issue #30) includes "a verified abort/timeout refund test". A live signet run where either side aborts after XMR funding would demonstrate exactly this permanent lock-up of the Taker's stagenet funds. This finding blocks the run until either (a) a Monero-side timelock refund (e.g. Farcaster/COMIT-style pre-signed `unlock_time` cancel path, or a 2-of-2 with the Taker's refund key) is added, or (b) the run is explicitly re-scoped as a trusted-party demo with a documented "Taker must fund XMR only after Maker's BTC is confirmed, and must claim within N blocks" invariant that is **enforced by orchestration**, not by this crate.

### F2 — HIGH — LEAD — No code-enforced safe funding order; Taker can fund XMR against zero BTC lock

The crate supplies primitives (`fund_taproot_lock`, `fund_monero_lock`, `broadcast_taproot_claim`, `sweep_monero_lock_with_secret`) but no state machine that sequences them safely across two parties. `TakerSwapClient::execute_full_negotiation` (`daemon.rs:2739-2805`) performs only the cryptographic negotiation (DLEQ prove → propose → pre-signature verify → complete → settle) and never touches either chain, so the actual funding order is the caller's responsibility.

The one invariant that makes F1 survivable — *"Taker never funds XMR before the Maker's BTC lock is confirmed on-chain"* — is enforced nowhere. A Taker that funds XMR on the strength of a quote + pre-signature alone (which any Maker can produce for free, see F6) walks straight into F1.

**Verdict:** the live run's safety depends entirely on external orchestration that does not exist in this crate. Treat F2 as the "how F1 gets triggered in practice" note; the fix is an enforced two-phase lock sequence with the BTC lock verified-confirmed before any XMR is sent.

### F3 — HIGH — LEAD — `btc_min_confs = 1` + immediate Monero sweep leaves no reorg margin (double-claim window)

- `bin/mastercoin-swap.rs:309-316` — defaults `--btc-min-confs 1`, `--xmr-min-confs 10`.
- `daemon.rs:1384-1422` + `live.rs:218-289` — the Maker extracts `t` from the confirmed Taproot witness at `live.btc_min_confs` confirmations, then immediately sweeps XMR (`daemon.rs:1511-1526`, with `wait_for_unlock = false`).

**Traced path:** Taker claims BTC at height H (1 conf) → Maker extracts `t` and sweeps XMR on Monero (independent chain, unaffected by a Bitcoin reorg) → Bitcoin reorgs the claim block → the funding UTXO is unspent again → Maker (or Taker, whoever moves first) spends it. If the Taker is offline or slow, the Maker refunds the BTC via CSV after maturity and has now received **both** the XMR and the BTC. A 1-confirmation reorg is routine on signet. With `btc_min_confs = 6` this window shrinks from "routine" to "deep reorg", but the deeper fix is to make the Monero sweep wait for a confirmations margin ≥ the CSV maturity gap (which the current design does not express, since the XMR leg has no deadline at all — see F1).

### F4 — MEDIUM — LEAD — `POST /swap/propose` signs an arbitrary `claim_sighash` with no binding to the funding outpoint

- `daemon.rs:940-1079` — the Taker supplies `claim_sighash` (32 arbitrary bytes); the Maker binds `swap_id = SHA256(T_secp || T_ed || claim_sighash)` and adaptor-pre-signs that message with the tweaked key. The funding outpoint (`txid:vout`) is not known until a later `POST /swap/fund` (`daemon.rs:1121-1272`).
- `bin/mastercoin-swap.rs:541-543` — the CLI Taker computes `sighash = sha256(seed)`, i.e. a random message, not the sighash of a real claim transaction.

The crypto is self-consistent (the completed signature is only valid for exactly the message the Maker signed, and the Maker re-verifies against the stored `claim_sighash` at settle). But nothing in the crate proves that `claim_sighash` is the BIP-341 sighash of a transaction that actually spends the funded outpoint to the Taker. That binding is currently a property of the (external) live orchestration, not of the code. A defect in orchestration that pairs a pre-signature with the wrong outpoint/amount would produce a claim the Taker cannot broadcast and a XMR lock it cannot refund (F1). **Verdict:** the on-chain↔negotiation binding should be moved into the crate (the pre-signature should be over a sighash the Maker can itself reconstruct from a Taker-supplied claim template + the actual funding outpoint).

### F5 — MEDIUM — LEAD — Fixed `btc_fee_sats = 500`, no RBF/CPFP/fee estimation (liveness under fee spikes)

- `bin/mastercoin-swap.rs:447` — hard-coded `btc_fee_sats: 500`; `taproot_leg.rs:264-285` and `omni_leg.rs:138-169` build claim/refund transactions with a single fixed fee and `sequence`/`lock_time` that preclude replacement (`DEFAULT_SEQUENCE` claim, fixed-sequence refund).

A fixed 500-sat fee (~3–4 sat/vB for a ~110–150 vB Taproot spend) can be below relay/confirmation threshold during a fee spike. This is primarily a liveness concern, not a direct fund loss: the Taker's claim has no timelock (only the Maker's 144-block CSV refund acts as a soft deadline), and the Maker can always re-build and re-broadcast the refund. But combined with F1, a fee spike that delays the Taker's claim past the 144-block refund point strands the Taker's XMR. Recommend fee estimation + a bumpable/re-broadcastable path (or a larger safety margin on `csv_refund_blocks`).

### F6 — MEDIUM — LEAD — L1Btc Maker issues the adaptor pre-signature with no XMR-funding gate (free-presig DoS / griefing surface)

In `ShieldedPool` mode the Maker verifies confirmed XMR funding *before* locking/presigning (`daemon.rs:1881-1952`). In `L1Btc` mode it does not: `POST /swap/propose` (`daemon.rs:1050-1062`) produces a BIP-340 adaptor pre-signature for any caller that passes a 128-round DLEQ, with no check that any XMR (or BTC) has been locked.

This does not by itself move funds (a pre-signature commits no coins), but it lets a Taker obtain a fresh pre-signature for free and hold a Maker record (bounded by `MAX_ACTIVE_SWAPS = 256` and the 2-hour `PROPOSAL_UNFUNDED_TTL`, `daemon.rs:428,543-575`). It also means the Taker's only real commitment in the happy path is its XMR, while the Maker's only real commitment is its BTC — with the Maker able to retract the latter (F1). Verdict: parity with the ShieldedPool mode (gate presign issuance on confirmed XMR funding) would both close the DoS vector and restore the Maker's pre-signature as a genuine commitment.

### F7 — LOW — CONFIRMED — Monero `verify_lock` matches any sufficiently-large incoming transfer

- `monero_leg.rs:703-727` `verify_lock` filters incoming transfers by `amount_piconero >= expected_amount && (address.is_empty() || address == lock_addr)` and takes `max_by_key(confirmations)`. If the backing wallet is not dedicated to this single swap, an unrelated earlier deposit of sufficient size (or one whose `address` field is empty, as Monero reports for non-subaddress destinations) can be mistaken for the swap lock, letting the Maker proceed past `confirm_leg_b_lock` against a lock that was never funded. The live harness mitigates this by using a dedicated swap wallet, but the invariant is implicit. Recommend matching on the transfer `txid` recorded at funding time rather than amount-and-address heuristics.

### F8 — LOW — LEAD — Cross-chain denomination handling is internally consistent but untyped (silent-loss footgun)

- BTC is handled in satoshis and XMR in piconero as raw `u64`s throughout (`swap_leg.rs:54-61`, `btc_rpc.rs:533-537`, `monero_leg.rs:320-329`). `format_sats_as_btc` and `extract_btc_as_sats` are exact (string-based, no float rounding), and `parse_omni_balance_atomic` (`btc_rpc.rs:485-513`) treats a decimal string as 8-decimal willets. I found **no** 1e8/1e12 mis-scaling bug in the code itself.

The residual risk is type-level: `btc_amount_sats`, `xmr_amount_piconero`, and Omni `property_amount` are all bare `u64` with no unit type. For Omni (`omni_leg.rs:64-71` passes `property_amount` straight into `OmniPayload::SimpleSend`), a caller that supplies a divisible property amount in whole units (e.g. `5` meaning 5 MSC) instead of atomic willets (`5 * 1e8`) silently under-funds by 1e8 — the classic silent-loss bug this audit was asked to look for. It is a caller-error footgun rather than a defect, but the crate's public API should carry typed atomic-unit wrappers to make it impossible.

### F9 — LOW — LEAD — Live path trusts a single RPC source with no cross-validation

The live path reads all Bitcoin state from one `BitcoinRpcClient` (`gettxout`, `getrawtransaction`, `getblockcount`) and all Monero state from one `MoneroWalletRpcClient` (`get_transfers`, `get_balance`). There is no second source, no SPV check, and no cross-check of, e.g., the funding UTXO's `scriptPubKey` against the descriptor beyond the single-node answer (`poll_btc_lock_confirmations`, `live.rs:100-138`). A compromised/misconfigured node would be trusted outright. The Taker side does correctly re-derive the P2TR and 2-of-2 Monero descriptors and re-verify the pre-signature and DLEQ against the Maker's HTTP responses (`daemon.rs:2759-2798`), which is the right pattern; the same paranoia is not applied to the chain RPC answers. For a signet/stagenet pilot this is an acceptable risk to state, not a blocker.

### Item-2 / item-3 / item-5 notes (no finding, or folded above)

- **Secret extraction correctness (item 2):** verified sound. `bip340_adaptor_extract` (`secp340.rs:963-975`) returns `s − ŝ` / `ŝ − s` per `negated_t`; the completion in `bip340_adaptor_complete` (`secp340.rs:928-960`) is its exact inverse, and both `taproot_leg.rs:366-391` and `omni_leg.rs:249-274` re-derive `mul_g_ct(t) == adaptor_point` after extraction, so a claim reveals exactly `t` and nothing more. Adaptor-signature malleability is closed: the only way to produce a valid BIP-340 signature under the tweaked output key is `s = ŝ ± t`, and the Taker cannot substitute a different pre-signature without the Maker's cross-curve check failing (`extract_cross_curve_scalar`, `dleq.rs:779-815`). The negative-`t` cross-curve mapping (`dleq.rs:821-854`) is defensive dead code for the current 192-bit secret but correct.
- **Hashlock form (item 2):** the PR #32 P2WSH hashlock (`OP_IF sha256 … OP_ELSE CSV`) lives in `contrib/mastercoin/poc-rs/src/btc_lock.rs`, **not** in `mastercoin-swap`. The swap crate's only reachable lock is the Taproot adaptor form (`taproot_leg.rs`, `utxo_leg.rs`, `omni_leg.rs`); there is no path in the crate where a counterparty can substitute the hashlock form for the adaptor form. The two forms are distinct codebases with no shared live entry point.
- **Timelock ordering (item 3):** computed from constants, not comments: BTC CSV refund = `csv_refund_blocks` (default **144**, `bin/mastercoin-swap.rs:279-282`) ≈ 24 h at 10 min/block; XMR funding confirmation = `xmr_min_confs` (default **10**, ≈ 20 min at 2 min/block). There is **no XMR refund deadline**, so there is no ordered pair of refund deadlines to compare — the honest-Maker margin is unbounded (it can refund BTC or sweep XMR at leisure), while the honest-Taker margin is a single 144-block hard deadline with no recovery after it (F1).
- **Counterparty-node / unchecked external data (item 5):** see F9.

---

## What Muse should verify before any fix job is filed

1. **F1 (blocks):** confirm by inspection that no Monero `unlock_time`/cancel path exists (grep for `unlock_time` — only the mock response in `monero_leg.rs:897`), and that `derive_claim_spend_key` rejects a Taker-only sweep. This is the gate for the live run.
2. **F3 (blocks, second):** confirm the `--btc-min-confs 1` default and the immediate (`wait_for_unlock=false`) Monero sweep in `daemon.rs:1511-1526`.
3. **F4/F6:** confirm `POST /swap/propose` pre-signs before any funding knowledge and with no XMR-funding gate.
4. Everything else is a lead/low and non-blocking for a pilot, but F4/F5/F8 should be scheduled for the build.
