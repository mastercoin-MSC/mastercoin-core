<!--
DRAFT PUBLIC ENGINEERING POST (Delving Bitcoin / GitHub Discussions / Blog).
Do NOT publish externally until Antony reviews and approves.
Prepared 2026-12-28 with reproducible byte-level benchmarks:
  python3 contrib/mastercoin/tools/pq_covenant_bench.py
-->

# Completing Waystone (`P2MR`): Why Post-Quantum Signatures Without Covenants Break Multi-Party Vaults, Bridges, and TRUC Fee-Bumping

**TL;DR:** December 2026's post-quantum push on Bitcoin (`sipa` et al.'s Dec 3 prioritization statement, `Waystone` / `P2MR` + `SHRINCS` on Dec 17, and Delving threads `t/3489` & `t/4041`) solves **single-owner key authorization**, but hits two hard engineering cliffs for **institutional cold vaults, trust-minimized bridges, and emergency fee-bumping**—plus a hidden quantum vulnerability in `BIP-443` (`OP_CCV`):

1. **The `MuSig2` Non-Aggregation & `TRUC_MAX_WEIGHT` (`40,000 WU`) Parent Cliff:** Every trust-minimized Bitcoin bridge/vault today (BitVM2, BitVM3, Glock, BABE) emulates covenants with an $N$-of-$N$ `secp256k1` setup committee ($N = 10$ in mainnet Clementine), relying on `MuSig2` for a **64 B** signature (`496 WU` / `124 vB` hop). Because hash-based PQ signatures (`SHRINCS`, `SLH-DSA`, `WOTS+`) do not linearly aggregate, a `10-of-10` pre-signed `P2MR` hop balloons to **`42,840 WU` (`10,710 vB`)** under compact `SHRINCS` (`4,200 B`) and **`79,400 WU` (`19,850 vB`)** under `SLH-DSA-SHA2-128s` (`7,856 B`)—**exceeding BIP-431 TRUC v3's `40,000 WU` parent cap** and losing anti-pinning package relay. Porting **`OP_TEMPLATEHASH` (BIP-446)** into keyless **`P2MR` (`bc1z`)** drops that hop to **`501 WU` (`126 vB`)** with **$N = 0$ setup signers**.
2. **The `TRUC_CHILD_MAX_WEIGHT` (`4,000 WU`) CPFP Fee-War Cliff:** A 1-input CPFP child spending a `BIP-433` `P2A` ephemeral anchor plus one PQ fee-wallet input weighs **`4,784 WU`** (`SHRINCS` `4,200 B`) or **`8,440 WU`** (`SLH-DSA-128s` `7,856 B`)—**rejected by today's `4,000 WU` (`1,000 vB`) TRUC child policy cap** precisely during a 500 sat/vB quantum-panic fee war! (`WOTS+-Merkle` at `2,373 B` fits at `2,957 WU`; Waystone should bump `TRUC_CHILD_MAX_WEIGHT` to `12,000 WU`.)
3. **Hidden Post-Quantum Flaws in `BIP-443` (`OP_CCV`) and `BIP-347` (`OP_CAT`-only covenants):**
   - `BIP-443` (`OP_CCV`) as drafted hardcodes `P2TR` (`bc1p`) and tweaks a `secp256k1` internal key ($Q = P + H(\text{data})\cdot G + H(\text{taptree})\cdot G$). Even with `BIP341_NUMS_KEY`, a Shor solver computes $\log_G(Q)$ from the `scriptPubKey` and sweeps the contract via key-path spend, bypassing every script leaf.
   - `BIP-347` (`OP_CAT`) *alone* relies on Poelstra's `secp256k1` Schnorr generator-point trick inside `OP_CHECKSIG` for transaction introspection, which vanishes when `secp256k1` is disabled in `P2MR`.
4. **Concrete Two-Step Proposal:**
   - **Step 1 (Mandatory in Waystone):** Port **`OP_TEMPLATEHASH` (BIP-446)** natively into keyless **`P2MR`** alongside `SHRINCS` (~30 lines of C++, strictly non-recursive, zero taint/MEV risk) and raise `TRUC_CHILD_MAX_WEIGHT` from `4,000 WU` to `12,000 WU`.
   - **Step 2 (Opt-In Stateful Vaults — `P2MR-CCV` / "Hash-CCV"):** Replace `BIP-443`'s `P2TR` elliptic-curve tweak with a pure-`SHA-256` `P2MR` root commitment `TaggedHash("P2MRContractData", script_merkle_root || SHA256(data))`, unlocking **1-tx `797 vB` (`3,188 WU`) omnibus shared-pool partial withdrawals** for holders who voluntarily opt in to assume contract risk on their own UTXOs.

All numbers below are reproducible from a standalone, zero-dependency Python 3 script (`contrib/mastercoin/tools/pq_covenant_bench.py`).

---

## 1. Reproducible Byte & Weight Measurements Across Four Workloads

### Workload 1 — Institutional `3-of-5` Cold Vault Reactive PQ Clawback Sweep
*Scenario:* An institutional custodian or hardware-wallet treasury detects an unauthorized unvault attempt or early quantum break and sweeps staged funds to cold `P2MR` recovery (`v3` transaction + `BIP-433` 0-sat `P2A` anchor).

| Construction | Weight (WU) | vBytes | Reduction | Max Sweeps / Block | PQ Survival |
| --- | ---: | ---: | ---: | ---: | --- |
| `P2MR` `3-of-5` PQ Multisig Clawback (`shrincs_compact`, 4,200 B) | 13,249 | 3,313 | 1.00× | 301 | Tier 3 (`SHA-256`) |
| `P2MR` `3-of-5` PQ Multisig Clawback (`slh_dsa_128s`, 7,856 B) | 24,217 | 6,055 | 1.00× | 165 | Tier 3 (`SHA-256`) |
| **`P2MR + OP_TEMPLATEHASH` Keyless Clawback + `P2A` Anchor** | **501** | **126** | **26.3× – 48.1×** | **7,984** | **Tier 3 (`SHA-256`)** |

During a network-wide quantum migration panic, `OP_TEMPLATEHASH` increases per-block institutional/vault rescue throughput by **26× to 48×** while eliminating interactive pre-signing and pre-signed signature storage.

---

### Workload 2 — `N-of-N` Hybrid STARK / BABE Vault Covenant-Emulation Cliff
*Scenario:* One covenant-emulated graph transition (`Deposit → Assert`) in an optimistic `1-of-N` BTC vault/bridge.

We already built a 24-test `P2WSH`/`P2TR` BTC bond vault prototype (327 B `P2WSH` `witnessScript`, zero exposed key at rest) and designed a dual-lane optimistic verifier (`BABE` ~22 MiB fast lane + hash-only Garbled `Plonky3` STARK backstop, ~200 vB `OP_SHA256` fraud disproofs). Even when the proof system is **100% hash-only post-quantum**, look at what happens to the covenant-emulation hop:

| Construction | Weight (WU) | vBytes | Fits TRUC v3 (`≤40k WU`)? | Max / Block | PQ Survival |
| --- | ---: | ---: | :---: | ---: | --- |
| Classical `P2TR` `10-of-10` `MuSig2` Hop | 496 | 124 | YES | 8,064 | **BROKEN** (at rest & mempool) |
| `P2MR` `10-of-10` PQ Committee (`shrincs_compact`, no covenant) | 42,840 | 10,710 | **NO (>40k WU!)** | 93 | Tier 3 (`SHA-256`) |
| `P2MR` `10-of-10` PQ Committee (`slh_dsa_128s`, no covenant) | 79,400 | 19,850 | **NO (>40k WU!)** | 50 | Tier 3 (`SHA-256`) |
| `P2MR` `20-of-20` PQ Committee (`slh_dsa_128s`, no covenant) | 158,331 | 39,583 | **NO (>40k WU!)** | 25 | Tier 3 (`SHA-256`) |
| **`P2MR + OP_TEMPLATEHASH` Keyless Covenant Hop (`N=0`)** | **501** | **126** | **YES** | **7,984** | **Tier 3 (`SHA-256`)** |

Without `OP_TEMPLATEHASH`, even a modest `10-of-10` PQ bridge committee breaks BIP-431's `40,000 WU` TRUC parent limit—meaning pre-signed bridge assertions **cannot use TRUC v3 + `P2A` package relay for anti-pinning fee-bumping**. With `OP_TEMPLATEHASH`, the entire setup committee disappears ($N = 0$) and the transaction weighs **126 vB** (within 2 vB of classical `MuSig2`).

---

### Workload 3 — Fixing `BIP-443` (`OP_CCV`) for Post-Quantum Omnibus Shared Pools (`P2MR-CCV`)
*Scenario:* Alice withdraws `0.37 BTC` directly to a brand-new `bc1z` address from a `1,000-BTC` shared vault, returning `999.63 BTC` to the updated contract state with zero operator fronting.

`OP_TEMPLATEHASH` alone is non-recursive and fixes output destinations when the tree is created—ideal as a zero-controversy Waystone baseline, at the cost of requiring fixed-denomination tranches or operator-fronted withdrawals. `BIP-443` (`OP_CCV`) solves dynamic omnibus partial withdrawals, **but its current `P2TR` EC-tweak construction breaks under Shor's algorithm**.

Replacing `BIP-443`'s elliptic-curve tweak with a pure-`SHA-256` `P2MR` contract root (`TaggedHash("P2MRContractData", script_merkle_root || SHA256(state_data))`) makes stateful omnibus pools 100% hash-only post-quantum:

| Construction | Weight (WU) | vBytes | Fits TRUC v3? | PQ Survival |
| --- | ---: | ---: | :---: | --- |
| Current `BIP-443` `OP_CCV` on `P2TR` (EC key-tweak state) | 909 | 228 | YES | **BROKEN at Tier 1** (Shor solves tweaked `P2TR` key & bypasses taptree) |
| **Proposed `P2MR-CCV` ("Hash-CCV") + `WOTS+-Merkle` PQ Auth** | **3,188** | **797** | **YES** | **Tier 3 (100% `SHA-256`)** |

**On the opt-in risk & fungibility objection:** An opt-in stateful covenant (`P2MR-CCV`) encumbers *only* the UTXO whose owner voluntarily locked it to obtain shared-pool / reactive-custody guarantees—no different in consent model from locking one's own coins with `OP_CLTV`. The moment Alice withdraws her `0.37 BTC` to an ordinary `bc1z` output, her coin is completely unencumbered and fungible with every other UTXO on Bitcoin.

---

### Workload 4 — The `500 sat/vB` Quantum-Panic Fee-War Policy Cliff (`TRUC_CHILD_MAX_WEIGHT`)
*Scenario:* Fee-bumping the `501 WU` (`126 vB`) `P2MR + OP_TEMPLATEHASH + P2A` rescue parent during a 500 sat/vB congestion spike using a 1-input PQ CPFP child.

| CPFP Fee-Wallet PQ Signature | Child WU | Child vB | Fits Today's TRUC (`≤4,000 WU`)? | Fits PQ-TRUC (`≤12,000 WU`)? | 1P1C Package Fee @ 500 sat/vB |
| --- | ---: | ---: | :---: | :---: | ---: |
| `WOTS+-Merkle` (`h=6`, 2,373 B) | 2,957 | 740 | **YES** | YES | 432,500 sats |
| `SHRINCS-compact` (4,200 B) | 4,784 | 1,196 | **NO (Policy Cliff!)** | YES | 661,000 sats |
| `SLH-DSA-SHA2-128s` (7,856 B) | 8,440 | 2,110 | **NO (Policy Cliff!)** | YES | 1,118,000 sats |

Because BIP-431 currently caps TRUC v3 children at `1,000 vB` (`4,000 WU`), **a single stateless hash-based PQ signature (`SHRINCS` or `SLH-DSA-128s`) cannot fee-bump a TRUC `P2A` anchor today**. Raising `TRUC_CHILD_MAX_WEIGHT` to `12,000 WU` (`3,000 vB`) in Bitcoin Core policy alongside `Waystone` closes this cliff completely.

---

## 2. Summary Recommendations for the Jan 2027 Waystone (`P2MR`) Spec Track

1. **Include `OP_TEMPLATEHASH` (BIP-446) natively in `P2MR` (`bc1z`) script execution** as part of the baseline PQ output specification—preventing a 26×–314× multi-party witness explosion and defusing the `BIP-361` coin-freeze conflict via reactive PQ vaults.
2. **Raise BIP-431 `TRUC_CHILD_MAX_WEIGHT` from `4,000 WU` to `12,000 WU`** so stateless `SHRINCS` / `SLH-DSA` fee wallets can CPFP-bump `P2A` ephemeral anchors during congestion.
3. **Migrate `BIP-443` (`OP_CCV`) from `P2TR` EC-tweaks to pure-`SHA-256` `P2MR` roots (`P2MR-CCV`)** as the opt-in stateful extension for omnibus vaults and shared-UTXO L2s.

### Reproduce All Numbers Locally
```sh
python3 contrib/mastercoin/tools/pq_covenant_bench.py
python3 -m unittest -v contrib/mastercoin/tools/test_pq_covenant_bench.py
```
