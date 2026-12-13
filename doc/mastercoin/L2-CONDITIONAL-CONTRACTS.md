# L2 Non-Custodial Conditional Contracts (DLCs & Shielded Oracle Settlement)

**Status:** Design specification — zero L1 consensus changes (`FEATURE_BETTING` / Type 40 remains permanently retired on L1). Decisions marked **OPEN** require maintainer sign-off before implementation.  
**Tracking issue:** #215  
**Companion:** [WHITEPAPER-AUDIT.md](WHITEPAPER-AUDIT.md) (§7, Bets / CFDs), [COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md), [M8-SECURITY-AUDIT.md](M8-SECURITY-AUDIT.md), [PRIVACY-FOUNDATION.md](PRIVACY-FOUNDATION.md).

---

## 1. Why L2 Supersedes L1 Type 40 (`FEATURE_BETTING`)

J.R. Willett's 2012/2013 whitepaper included on-chain bets / Contracts for Difference (CFDs) via `MSC_TYPE_OFFER_ACCEPT_A_BET = 40`. In Phase 1 (PR #125), `FEATURE_BETTING` was **deliberately retired on L1** because embedding a global oracle feed, margin engine, and liquidation state machine into Bitcoin L1 consensus creates severe consensus attack surface, state bloat, and zero privacy.

Moving conditional contracts to **L2 (client-side Discreet Log Contracts + Shielded Pool settlement)** strictly dominates L1 Type 40 on every axis:

| Dimension | Legacy L1 Type 40 (Retired) | L2 Adaptor-Signature DLCs / Shielded (This Spec) |
|---|---|---|
| **L1 consensus changes** | New consensus type, global oracle, liquidation engine | **Zero** — uses standard 2-of-2 / 2-of-3 spends or `mastercoin-shielded` |
| **Oracle privacy** | Oracle sees every contract and participant on-chain | **Oracle-blind:** Oracle publishes a generic signed outcome; never knows who contracted or for how much |
| **Chain privacy** | Every bet, counterparty, and payout exposed publicly | **Looks like an ordinary spend** on L1 (or **0 vB / hidden amounts** in `mastercoin-shielded`) |
| **Oracle choice** | Hardcoded / consensus-level oracle | **Counterparty-chosen `t`-of-`n` Schnorr oracle quorum** |
| **Equivocation defense** | Manual social dispute | **Cryptographic:** Signing two conflicting outcomes for the same nonce leaks `sk_oracle` immediately |
| **Protocol operator / custody** | Global L1 betting registry | **None** — pure peer-to-peer cryptography between consenting counterparties |

### Primary Commerce Use Cases

1. **Merchant & Treasury Hedging:** A merchant receiving volatile assets (BTC or MSC) locks a short-term non-custodial USD/EUR price-band hedge with a liquidity provider without trusting a centralized exchange.
2. **Parametric Insurance:** Automated weather, flight-delay, uptime, or hashrate-drop payouts settled directly from a `t`-of-`n` oracle quorum with zero insurer custody.
3. **Peer-to-Peer Event & Prediction Contracts:** Bilateral conditional payouts with zero platform custody, zero trade tax, and zero L1 consensus bloat.

---

## 2. Reusing Existing Audited Primitives

Every cryptographic building block already exists in this repository (`std`-only Rust, zero external `crates.io` dependencies):

1. **secp256k1 Adaptor Signatures (`mastercoin-swap`):** Audited in `doc/mastercoin/M8-SECURITY-AUDIT.md` — supports adaptor encryption, verification, decryption, and secret extraction on secp256k1.
2. **Non-Custodial Multisig & `nLockTime` Refunds (`mastercoin-escrow`):** Canonical BIP-67 2-of-2 / 2-of-3 P2SH multisig, ephemeral per-contract keys (`PrivateEscrowSession`), and pre-signed `nLockTime` timeout refunds (`COMMERCE-PRIMITIVES.md` §1.6.1).
3. **Opt-In Oracle Reputation & MSC (`#1`) Bonds (`mastercoin-escrow` + `mastercoin-sponsor`):** Independent oracles can publish signed `IdentityCard`s in the Private Web of Trust (`wot.rs`) and optionally advertise a live verifiable MSC (`#1`) operator bond (`/api/v1/operator/bond`) — zero friction for unbonded oracles, transparent skin-in-the-game signal for bonded ones.
4. **Private L2 Circulation (`mastercoin-shielded`):** 0 vB off-chain settlement with hidden sender, receiver, amount, and asset ID.

---

## 3. Mechanism A — Mastercoin Adaptor-Signature DLCs (L1-Anchored, Oracle-Blind)

Works on **Bitcoin mainnet today** with **zero L1 consensus changes** (supports any Mastercoin property `#N` including MSC `#1`, USDT `#31`, or community stablecoins).

### 3.1 Oracle Announcement (Off-Chain, Reusable Across Infinite Contracts)

An independent oracle with public key `P_O = sk_O * G` announces an upcoming event `event_id` (e.g., `"BTCUSD-2026-12-31T00:00Z"`) by publishing:
- Unique one-time Schnorr nonce commitment `R_O = r_O * G` (fresh CSPRNG `r_O` per event — **never reused**).
- Set of mutually exclusive outcome labels `O = {o_1, o_2, ..., o_k}` (or numeric digit decomposition for continuous price ranges).
- Maturity timestamp / Bitcoin block height `H_mature`.

For any outcome `o_i`, anyone can deterministically compute the **Anticipated Outcome Point** (without contacting the oracle!):

```text
e_i = H_tag("Mastercoin:DLC:Outcome:v1", R_O || P_O || event_id || o_i)
S_i = R_O + e_i * P_O
```

### 3.2 Contract Setup (Before Any Funds Move)

1. **Ephemeral 2-of-2 Funding Address:** Alice and Bob derive a fresh unlinkable 2-of-2 BIP-67 P2SH (or Taproot MuSig2) funding address `F` holding `collateral_A + collateral_B` of property `P`.
2. **Pre-Signed Timeout Refund (Oracle-Disappearance Escape Hatch):** Before funding `F`, Alice and Bob co-sign a standard Class C `nLockTime` refund transaction locked to `H_refund = H_mature + REFUND_GRACE` (e.g., `+144` blocks / ~1 day) returning `collateral_A` to Alice and `collateral_B` to Bob.
3. **Adaptor-Encrypted Contract Execution Transactions (CETs):**
   - For each outcome `o_i` (or payout bucket `b_j`), Alice and Bob construct the Mastercoin Class C payout transaction `CET_i` distributing `payout_A(i)` to Alice and `payout_B(i)` to Bob (using chained Type 0 `SimpleSend` legs on mainnet v0.12.0.1 today, or single-tx Type 7 `SendToMany` once activated).
   - Alice sends Bob an **adaptor signature** `sig_A_hat(i)` on `CET_i` encrypted under `S_i` (or `t`-of-`n` sum `S_quorum = sum(S_{m,i})` across a threshold oracle quorum).
   - Bob sends Alice `sig_B_hat(i)` encrypted under `S_i`.
   - Both verify every adaptor signature **before** broadcasting the funding transaction to `F`.
4. **Funding:** Alice and Bob fund `F` (ordinary Mastercoin send; can be sponsored gaslessly via `mastercoin-sponsor`).

### 3.3 Settlement (Cooperative or Unilateral)

- **Best Case (Cooperative Close — Optimal Privacy & Minimal Fees):** Once the oracle attests `s_i = r_O + e_i * sk_O` (verifiable via `s_i * G == S_i`), Alice and Bob simply co-sign a plain mutual close transaction paying the winning split. Neither CET nor oracle involvement ever appears on-chain.
- **Unilateral Settlement (Zero Counterparty Cooperation Needed):** If the loser goes offline, the winner decrypts the counterparty's adaptor signature using `s_i`:
  ```text
  sig_counterparty = adapt_decrypt(sig_hat(i), s_i)
  ```
  combines it with their own signature, and broadcasts `CET_i` directly to Bitcoin L1.
- **Oracle Disappearance:** If the oracle(s) fail to attest by `H_refund`, either party broadcasts the pre-signed `nLockTime` refund transaction and recovers 100% of their original collateral.

### 3.4 Numeric Price Ranges (Compact Digit Decomposition)

For continuous price feeds (e.g., BTC/USD hedging or CFDs), the oracle commits to `d` base-2 (or base-16) digit nonces `R_0, ..., R_{d-1}` so `2^d` price points require only `O(d)` oracle signatures and a compact set of payout-interval CETs (linear/piecewise payout curves bounded strictly by `[0, collateral_A + collateral_B]` — **zero negative-balance liquidation risk**, fully collateralized by construction!).

---

## 4. Mechanism B — Shielded Pool Conditional Settlement (`mastercoin-shielded`)

For fast, high-frequency, or fully private conditional contracts (0 vB on Bitcoin L1):

1. Alice and Bob each hold shielded notes of property `P` inside `mastercoin-shielded`.
2. They lock their collateral notes into a **2-of-2 conditional shielded note** (or 2-of-3 oracle-assisted shielded escrow) committed inside the pool's shuffled epoch batch.
3. Payout CETs are shielded transfers encrypted under the same Schnorr outcome point `S_i` (or `t`-of-`n` oracle quorum).
4. Settlement executes inside the pool in `<1s` with **hidden amounts, hidden asset ID, and hidden counterparties**, inheriting the pool's force-exit / `nLockTime` refund guarantees (`PRIVACY-FOUNDATION.md` §2.4).

---

## 5. Oracle Security, Quorum & Equivocation Slash

1. **`t`-of-`n` Threshold Oracle Quorums:** Counterparties can combine any `t`-of-`n` independent oracles (e.g., 2-of-3 or 3-of-5) by summing anticipated outcome points `S_subset = sum_{j in subset} S_{j,i}` for each `t`-subset, eliminating single-oracle liveness or collusion risk.
2. **Automatic Equivocation Key Extraction (Cryptographic Deterrent):**
   - If a dishonest oracle signs **two different outcomes** `o_1 != o_2` for the same event nonce `R_O`:
     ```text
     s_1 = r_O + e_1 * sk_O
     s_2 = r_O + e_2 * sk_O
     sk_O = (s_1 - s_2) * (e_1 - e_2)^(-1) mod n
     ```
   - Anyone observing both attestations instantly recovers `sk_O`, proving fraud cryptographically and permanently burning the oracle's Private Web-of-Trust reputation (`WotRole::Arbiter` / oracle revocation) and any linked reputation/bond standing.
3. **Opt-In MSC (`#1`) Oracle Bond:** Oracles may optionally link a verifiable L1 MSC (`#1`) address on their `IdentityCard` so counterparties can check their live bond via `/api/v1/operator/bond` (zero friction for unbonded oracles; non-slashing disclosure preserved).

---

## 6. Open Design Decisions for Maintainer Sign-Off

| ID | Question | Options | Recommended Default |
|---|---|---|---|
| **OPEN-1** | Crate placement for L2 DLC implementation (`std`-only Rust)? | **(A)** New module `dlc` inside `mastercoin-escrow` (reusing BIP-67 multisig, `nLockTime` refunds, and `IdentityCard`/WOT) importing adaptor primitives from `mastercoin-swap` (or shared in `mastercoin-tx`). **(B)** Standalone `mastercoin-dlc` crate. | **(A)** Shared adaptor helper + `mastercoin-escrow::dlc` module — minimizes workspace sprawl and shares escrow/WOT/bond infrastructure directly. |
| **OPEN-2** | Start with binary/enumerated outcomes (`o_1..o_k`, e.g. parametric insurance & event contracts) before adding numeric digit-decomposition price curves? | **(A)** Binary/enumerated outcomes first (simple, tiny CET count, fast to audit), then base-2/base-16 numeric range CETs in v2. **(B)** Full numeric range curves in v1. | **(A)** Binary/enumerated first — cleanest audit boundary and proves end-to-end adaptor settlement on regtest immediately. |
| **OPEN-3** | Default `t`-of-`n` oracle quorum recommendation in wallet UX? | **(A)** Recommend `2-of-3` independent oracles by default (allow `1-of-1` with explicit single-oracle warning). **(B)** Allow `1-of-1` silently. | **(A)** Recommend `2-of-3` with clear warning on `1-of-1` — prevents single-oracle disappearance or collusion. |
