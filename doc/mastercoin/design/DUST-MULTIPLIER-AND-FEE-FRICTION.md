# L1 Dust Multiplier & Fee Friction Specification (Phase 3 Item 10)

> **TL;DR**
> - **Status:** Design specification (docs only; zero `src/` edits)
> - **Phase / Gate:** [REVIVAL-ROADMAP.md](../REVIVAL-ROADMAP.md) Phase 3 Item 10 (`WITNESS_V0_BLOCK`, `WITNESS_V1_BLOCK`, `MSC_SEND_TO_MANY_BLOCK`, dust policy cleanup)
> - **Consensus Impact:** **None** for dust-multiplier cleanup (wallet/tx-builder policy only). Native SegWit, Taproot, and Send-to-Many consensus rules remain parked at `NEVER_ACTIVATED_BLOCK` (`INT_MAX`) until explicit maintainer activation.
> - **Code Entrypoints:** `src/policy/policy.cpp:27-69` (`GetDustThreshold`), `src/omnicore/script.cpp:33-38` (`OmniGetDustThreshold`), `src/omnicore/omnicore.cpp:95-98` (`minRelayTxFee`), `src/omnicore/createtx.cpp:92,150`, `src/omnicore/wallettxbuilder.cpp:131-132,326,540`, `src/omnicore/encoding.cpp:69-77`, `rust/crates/mastercoin-wire/src/dust.rs:7-45`, `rust/crates/mastercoin-tx/src/builder.rs:228-250`
> - **Related Specs:** [FEES.md](../FEES.md), [COST-MODEL.md](../COST-MODEL.md), [FEATURE-GATES.md](../FEATURE-GATES.md), [REVIVAL-ROADMAP.md](../REVIVAL-ROADMAP.md)

---

## 1. Problem Statement & Root Cause

Every Class C Mastercoin send carries two distinct BTC costs: the **Bitcoin miner fee** (`vsize × feerate`) and the **BTC dust lockup** placed in each spendable reference output. At low fee rates (`1 sat/vB`), excess dust lockup dominates the sender's out-of-pocket BTC requirement by **6× to 8×**.

Direct code audit reveals **two separate layers of friction**:

1. **Stacked `3×` Dust Multiplier (Policy — Zero Consensus Impact):**
   - Bitcoin Core defines standard relay dust in `src/policy/policy.cpp:27-69` as `GetDustThreshold(txout, CFeeRate(DUST_RELAY_TX_FEE))`, where `DUST_RELAY_TX_FEE = 3,000 sat/kvB` is already **`3×`** `DEFAULT_MIN_RELAY_TX_FEE = 1,000 sat/kvB`.
   - Omni Core C++ (`src/omnicore/script.cpp:33-38`) defines `OmniGetDustThreshold(spk)` as `GetDustThreshold(txOut, minRelayTxFee) * 3`, using the global `minRelayTxFee` (`src/omnicore/omnicore.cpp:95-98`, default `1,000 sat/kvB`). That 2014 `* 3` factor predates Bitcoin Core's split between `minRelayTxFee` and `DUST_RELAY_TX_FEE`:
     - At default `-minrelaytxfee=0.00001` (`1,000 sat/kvB`), C++ outputs happen to match Bitcoin Core's `1×` `DUST_RELAY_TX_FEE` floor (`546 sat` P2PKH, `540 sat` P2SH).
     - When `-minrelaytxfee` is raised to `3,000 sat/kvB` — or in **Rust builders** (`mastercoin-tx`, `mastercoin-escrow`, `mastercoin-sponsor`, `mastercoin-desktop`), which pass `DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB = 3_000` into `omni_dust_threshold()` (`rust/crates/mastercoin-wire/src/dust.rs:8,43-45`) — the `* 3` **stacks on top of `3,000 sat/kvB`**, producing `9× minRelayTxFee` (`1,638 sat` P2PKH, `1,620 sat` P2SH).
   - **Critical invariant:** `OmniGetDustThreshold()` is **never** called in `ParseTransaction()` (`src/omnicore/omnicore.cpp`). L1 consensus accepts any confirmed reference output regardless of satoshi value; only Bitcoin mempool relay (`IsDust(txout, DUST_RELAY_TX_FEE)`) enforces a floor.
2. **Legacy Script & Single-Recipient Constraints (Consensus — Gated at `NEVER_ACTIVATED_BLOCK`):**
   - `WITNESS_V0_BLOCK` and `WITNESS_V1_BLOCK` (`src/omnicore/rules.cpp:250-251`) remain `NEVER_ACTIVATED_BLOCK` on mainnet, blocking Native SegWit (`bc1q...`) and Taproot (`bc1p...`) senders/recipients that shrink both input weight and dust size (`98–110 B` vs `180–182 B`).
   - `MSC_SEND_TO_MANY_BLOCK` (`FEATURE_SEND_TO_MANY = 19`, `src/omnicore/rules.cpp:85`) remains `NEVER_ACTIVATED_BLOCK`, preventing up to `N = 7` recipients from sharing one Class C transaction.

---

## 2. Exact Vsize & Satoshi Lockup Comparison (`3×` vs. `1×`)

Formulas verified against `src/policy/policy.cpp:46-63`, `rust/crates/mastercoin-wire/src/dust.rs:25-45`, and `rust/crates/mastercoin-wire/src/vsize.rs:22-104` (1 input + `OP_RETURN` + reference output(s) + 1 change output; 72-byte DER signature / 64-byte Schnorr signature; `DUST_RELAY_TX_FEE = 3,000 sat/kvB`).

- **`3×` Lockup:** `omni_dust_threshold(spk, 3_000)` (`3 × GetDustThreshold(spk, 3_000)` — current Rust builder default / C++ at `-minrelaytxfee=3000`).
- **`1×` Lockup:** `get_dust_threshold(spk, 3_000)` (Bitcoin Core standard relay floor — minimum non-dust output accepted by default mainnet mempools).

| Transaction Profile | Mainnet Consensus Status | Dust Size (out + spend in) | `3×` Ref Lockup (sat) | `1×` Ref Lockup (sat) | Lockup Saved (sat / %) | Tx vSize (vB) | Miner Fee @ `1 / 10 / 50` sat/vB (sat) | Total BTC Outlay @ `1 sat/vB` (`3×` → `1×`) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| **Simple Send — P2PKH (`1...`)** | Active | `34 + 148 = 182 B` | `1,638` | `546` | `1,092` (`-66.7%`) | `257` | `257 / 2,570 / 12,850` | `1,895 → 803` (`-57.6%`) |
| **Simple Send — P2SH-P2WPKH (`3...`)** | Active | `32 + 148 = 180 B` | `1,620` | `540` | `1,080` (`-66.7%`) | `197` | `197 / 1,970 / 9,850` | `1,817 → 737` (`-59.4%`) |
| **Simple Send — P2WPKH (`bc1q...`)** | Gated (`WITNESS_V0_BLOCK`) | `31 + 67 = 98 B` | `882` | `294` | `588` (`-66.7%`) | `172` | `172 / 1,720 / 8,600` | `1,054 → 466` (`-55.8%`) |
| **Simple Send — P2TR (`bc1p...`)** | Gated (`WITNESS_V1_BLOCK`) | `43 + 67 = 110 B` | `990` | `330` | `660` (`-66.7%`) | `185` | `185 / 1,850 / 9,250` | `1,175 → 515` (`-56.2%`) |
| **Type 7 SendToMany (`N=7`) — P2PKH** | Gated (`FEATURE_SEND_TO_MANY`) | `7 × 182 B` | `11,466` | `3,822` | `7,644` (`-66.7%`) | `518` (`74.0/rcp`) | `518 / 5,180 / 25,900` | `11,984 → 4,340` (`-63.8%`) |
| **Type 7 SendToMany (`N=7`) — P2SH-P2WPKH** | Gated (`FEATURE_SEND_TO_MANY`) | `7 × 180 B` | `11,340` | `3,780` | `7,560` (`-66.7%`) | `446` (`63.7/rcp`) | `446 / 4,460 / 22,300` | `11,786 → 4,226` (`-64.1%`) |
| **Type 7 SendToMany (`N=7`) — P2WPKH** | Gated (`WITNESS_V0` + `STM`) | `7 × 98 B` | `6,174` | `2,058` | `4,116` (`-66.7%`) | `415` (`59.3/rcp`) | `415 / 4,150 / 20,750` | `6,589 → 2,473` (`-62.5%`) |
| **Type 7 SendToMany (`N=7`) — P2TR** | Gated (`WITNESS_V1` + `STM`) | `7 × 110 B` | `6,930` | `2,310` | `4,620` (`-66.7%`) | `500` (`71.4/rcp`) | `500 / 5,000 / 25,000` | `7,430 → 2,810` (`-62.2%`) |

*Notes:*
1. Type 7 `N = 7` is the exact maximum inside Bitcoin Core 24.1's `83`-byte `MAX_OP_RETURN_RELAY` (`src/omnicore/tx.cpp:388-438`): `4` bytes `"omni"` + `9`-byte header + `7 × 9` bytes (`1`-byte `outputN` + `8`-byte `valueN`) = `76`-byte push (`OP_RETURN OP_PUSHDATA1 0x4c ...` = `79`-byte scriptPubKey, `88`-byte serialized `CTxOut`).
2. Moving from today's Rust P2SH-P2WPKH `3×` Simple Send (`1,817 sat` @ `1 sat/vB`) to a P2WPKH `1×` Simple Send (`466 sat`) cuts total sender BTC outlay by **74.4%**; batching `7` payouts via P2WPKH Type 7 drops per-recipient outlay to **`353 sat`** (`2,473 / 7`).

---

## 3. Spam-Resistance & UTXO-Set Trade-Offs

| Dimension | Risk of Lowering `3×` → `1×` | Assessment & Mitigation |
|---|---|---|
| **Bitcoin Relay Rejection** | An output `< GetDustThreshold(txout, DUST_RELAY_TX_FEE)` is rejected by default Bitcoin Core mempools (`IsDust`, `src/policy/policy.cpp:66-69`). | **Never go below `1×` `DUST_RELAY_TX_FEE` (`3,000 sat/kvB`)** (`546 / 540 / 294 / 330 sat`). That exact floor is already Bitcoin Core's own `3× minRelayTxFee` relay margin. |
| **UTXO-Set Bloat / Dust Spam** | Lowering reference outputs makes creating spendable recipient UTXOs slightly cheaper for an attacker. | **Negligible marginal risk.** Bitcoin Core's `DUST_RELAY_TX_FEE` (`3,000 sat/kvB`) is the network-wide anti-UTXO-bloat boundary enforced by every Bitcoin node. An attacker wishing to bloat Bitcoin's UTXO set already uses `1×` standard outputs without Omni headers; forcing honest Mastercoin users to pay `3×` on top of `DUST_RELAY_TX_FEE` taxes only compliant wallets. |
| **Recipient Spendability Under Fee Spikes** | At `10–50 sat/vB`, a `294–546 sat` UTXO is temporarily uneconomic to spend alone (spending a P2PKH input at `10 sat/vB` costs `1,480 sat`). | Reference outputs are **address-routing markers**, not BTC payment payloads; recipients sweep them opportunistically during low-fee consolidation (`1–3 sat/vB`, where `546 sat` P2PKH and `294 sat` P2WPKH remain net-positive to spend). Wallets retain an explicit `reference_amount_sats` override for users who want higher BTC funding. |
| **Legacy Class B Bare-Multisig (`encoding.cpp:69-77`)** | Bare 1-of-2 / 1-of-3 multisig data packets carry larger scriptPubKeys (`71–137 B`, `228–294 B` dust size) and are non-standard on modern Bitcoin relay nodes anyway. | Keep Class B encoding strictly deprecated/legacy; do **not** lower Class B thresholds. All modern tooling uses Class C (`OP_RETURN`). |
| **Change Output Absorption (`createtx.cpp:92-96`)** | Lowering `minValue` for change outputs creates smaller change UTXOs that may cost more to spend later. | Keep change-output dust checks at `max(GetDustThreshold(change, DUST_RELAY_TX_FEE), GetEconomicThreshold(...))` (`src/omnicore/walletutils.cpp:204-216`) so wallets still fold uneconomic change into miner fees rather than emitting tiny change UTXOs. |

---

## 4. Phased Migration Path

### Stage A — Policy Alignment (Zero Consensus Change, Compatible with `v0.12.0.1`)
1. **Rust workspace (`mastercoin-wire`, `mastercoin-tx`, `mastercoin-escrow`, `mastercoin-sponsor`, `mastercoin-desktop`):**
   - Add an explicit `standard_dust_threshold(spk)` (`get_dust_threshold(spk, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB)`) and switch default reference output sizing from `omni_dust_threshold(spk, 3_000)` (`1,620–1,638 sat`) to `1×` Bitcoin Core relay dust (`540–546 sat` for active P2SH/P2PKH; `294–330 sat` once witness outputs activate).
   - Keep `omni_dust_threshold()` exported for backwards-compatible vector tests (`script_dust_tests.cpp` parity) and preserve `reference_amount_sats: Option<u64>` for caller overrides.
2. **C++ wallet/tx builder (`src/omnicore/script.cpp`, `createtx.cpp`, `wallettxbuilder.cpp`):**
   - Replace `GetDustThreshold(txOut, minRelayTxFee) * 3` with `GetDustThreshold(txOut, std::max(minRelayTxFee, CFeeRate(DUST_RELAY_TX_FEE)))` so default `-minrelaytxfee` produces exact Bitcoin Core relay dust (`546 / 540 / 294 / 330 sat`) and raising `-minrelaytxfee` never silently triples it into `9×`.
   - Zero changes to `ParseTransaction()` or any consensus rule; mainnet replay hashes remain byte-for-byte identical.

### Stage B — Consensus Activation (Parked at `NEVER_ACTIVATED_BLOCK`)
All three L1 consensus gates stay at `NEVER_ACTIVATED_BLOCK` (`INT_MAX`) on mainnet until the prerequisite sequence completes:
1. **Prerequisites:** Stage 0 mainnet replay oracle published (`#425` / `#448`) → `AUTHORITY_ROTATION_BLOCK` executed (`authority-rotation.md`) → `FEATURE_AMOUNTBOUNDS` (`21`) activated.
2. **Witness Activation:** Schedule `WITNESS_V0_BLOCK` (Native SegWit `bc1q...`) and `WITNESS_V1_BLOCK` (Taproot `bc1p...`) in a separate, explicit maintainer-approved activation PR, backed by full mainnet replay + regtest/signet cross-verification between `omnicored` and `mastercoin-indexer`.
3. **Batch Payouts:** Schedule `MSC_SEND_TO_MANY_BLOCK` (`FEATURE_SEND_TO_MANY = 19`) after `FEATURE_AMOUNTBOUNDS` is active, unlocking `N ≤ 7` recipients per Class C transaction on `24.1` relay defaults.

### Stage C — High-Volume Amortization (L2 / Batcher)
For recurring or high-fanout transfers (`N > 7`), L1 dust lockup cannot drop below `1×` per unique recipient UTXO. Everyday retail circulation belongs on the Plonky3 consensus-pool / `mastercoin-batcher` path (`FEATURE_PRIVATE_TRANSFER = 26`, [STARK-BATCHING-DESIGN.md](../STARK-BATCHING-DESIGN.md)), where one `154 vB` Taproot anchor amortizes across entire batches with zero per-transfer dust outputs.

---

## 5. Verification Checklist (for Stage A / Stage B Implementation PRs)

- [ ] `rust/crates/mastercoin-wire/src/dust.rs`: retain `1,000 sat/kvB` `script_dust_tests.cpp` parity tests and add explicit `1×` (`546 / 540 / 294 / 330 sat`) + `3×` comparison vectors across P2PKH, P2SH, P2WPKH, P2TR, and `OP_RETURN` (`0 sat`).
- [ ] `src/omnicore/test/script_dust_tests.cpp`: verify `IsDust(CTxOut(threshold, spk), CFeeRate(DUST_RELAY_TX_FEE)) == false` and `IsDust(CTxOut(threshold - 1, spk), CFeeRate(DUST_RELAY_TX_FEE)) == true`.
- [ ] `contrib/mastercoin/tools/regtest_rust_e2e.py`: confirm `1×` reference outputs relay and confirm cleanly on live `omnicored -regtest` with default `-minrelaytxfee` and `-dustrelayfee`.
- [ ] Stage B only: verify `WITNESS_V0_BLOCK`, `WITNESS_V1_BLOCK`, and `MSC_SEND_TO_MANY_BLOCK` remain `NEVER_ACTIVATED_BLOCK` on mainnet until an explicit maintainer activation height PR.
