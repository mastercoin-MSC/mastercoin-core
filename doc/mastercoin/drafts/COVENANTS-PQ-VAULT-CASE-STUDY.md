<!--
DRAFT PUBLIC ENGINEERING POST (Delving Bitcoin / GitHub Discussions / Blog).
Do NOT publish externally until Antony reviews and approves.
Prepared 2026-12-28 with reproducible byte-level benchmarks:
  python3 contrib/mastercoin/tools/pq_covenant_bench.py
-->

# Completing Waystone (`P2MR`): Post-Quantum Non-Aggregation, Two TRUC Policy Cliffs, and a Pure-Hash Fix for `OP_CCV`

## Abstract

**Thesis:** Replacing `secp256k1` with hash-based post-quantum signatures (`Waystone` / `P2MR` + `SHRINCS`) solves single-key authorization, **but breaks pre-signed multi-party vaults, optimistic `1-of-N` bridges, and `BIP-431` TRUC emergency fee-bumping unless paired with a keyless covenant primitive (`OP_TEMPLATEHASH`, BIP-446).**

Classical covenant emulation relies on `MuSig2` to collapse an `N`-of-`N` setup committee into **64 bytes** (`496 WU` / `124 vB`); because hash-based signatures cannot linearly aggregate, a `10-of-10` `P2MR` pre-signed hop balloons to **`42,840–79,400 WU`** (breaking `BIP-431`'s `40,000 WU` TRUC parent limit), while a single stateless `SHRINCS` / `SLH-DSA-128s` CPFP fee input (`4,784–8,440 WU`) breaks `BIP-431`'s `4,000 WU` TRUC child limit. Meanwhile, `BIP-443` (`OP_CCV`) as drafted embeds state in a `P2TR` `secp256k1` elliptic-curve tweak (key-path spendable under Shor even with `BIP341_NUMS_KEY`), and `BIP-347` (`OP_CAT`) loses its Schnorr generator-point introspection once `secp256k1` is omitted from `P2MR`. Based on reproducible byte/weight benchmarks across four workloads, we argue for three concrete actions: **(1)** include non-recursive **`OP_TEMPLATEHASH` (BIP-446)** natively in `P2MR` from day one (`501 WU` / `126 vB` transitions, `N = 0` setup signers, `26×–48×` higher block rescue capacity); **(2)** raise `BIP-431` `TRUC_CHILD_MAX_WEIGHT` in node policy from `4,000 WU` to **`12,000 WU`**; and **(3)** re-anchor opt-in stateful contracts (`OP_CCV`) from `P2TR` key tweaks onto pure-`SHA-256` `P2MR` roots (**`P2MR-CCV`**, `3,188 WU` / `797 vB`).

---

## 1. Context & Scope

December 2026's post-quantum work on Bitcoin—the Dec 3 prioritization statement, `Waystone` (`P2MR` / `bc1z` + `SHRINCS`), Delving thread `t/3489` (*Covenants can smooth a PQ migration, but cannot make it cheap*), and Delving thread `t/4041` (*Case for VAULT in the Post-Quantum migration era*)—evaluates single-owner key spends and one-time emergency fanout trees.

While prototyping post-quantum BTC bond vaults (#38) and optimistic `1-of-N` dispute locks on stock Script, we built a zero-dependency Python 3 transaction serializer (`contrib/mastercoin/tools/pq_covenant_bench.py`) to measure exact SegWit weights (`WU`) under `P2MR` across three hash-based signature profiles:
- `WOTS+-Merkle` (`h = 6`, few-time stateful `SHA-256` Merkle tree, shipped in `mastercoin-wire::pq_hash`): **2,373 B**
- `SHRINCS-compact` (stateless `SHA-256` target profile): **4,200 B**
- `SLH-DSA-SHA2-128s` (NIST FIPS 205 stateless `SHA-256` baseline): **7,856 B**

---

## 2. Measured Weights Across Four Workloads

### Workload 1 — Institutional `3-of-5` Cold Vault Reactive PQ Clawback Sweep
*1-input `v3` emergency sweep from an unvault staging output to cold `P2MR` recovery + 0-sat `BIP-433` `P2A` anchor:*

| Construction | Weight (WU) | vBytes | Reduction | Max Sweeps / Block |
| --- | ---: | ---: | ---: | ---: |
| `P2MR` `3-of-5` PQ Multisig Clawback (`SHRINCS` 4,200 B, no covenant) | 13,249 | 3,313 | 1.00× | 301 |
| `P2MR` `3-of-5` PQ Multisig Clawback (`SLH-DSA-128s` 7,856 B, no covenant) | 24,217 | 6,055 | 1.00× | 165 |
| **`P2MR + OP_TEMPLATEHASH` Keyless Clawback + `P2A` Anchor** | **501** | **126** | **26.3× – 48.1×** | **7,984** |

### Workload 2 — `N-of-N` Optimistic Bridge / Vault Covenant-Emulation Hop (`Deposit -> Assert`)
*Even when an optimistic bridge replaces `BN254` pairings (`Groth16` / `BABE`) with a 100% hash-only garbled STARK (where on-chain `Disprove` is a ~200 vB `OP_SHA256` preimage check), its graph transitions still require covenant binding (`N = 10` in production Clementine):*

| Construction | Weight (WU) | vBytes | Fits TRUC v3 (`<= 40,000 WU`)? | Max / Block | PQ Survival |
| --- | ---: | ---: | :---: | ---: | --- |
| Classical `P2TR` `10-of-10` `MuSig2` Hop | 496 | 124 | YES | 8,064 | Broken (at rest & mempool) |
| `P2MR` `10-of-10` PQ Committee (`SHRINCS` 4,200 B) | 42,840 | 10,710 | **NO (>40k WU)** | 93 | `SHA-256` |
| `P2MR` `10-of-10` PQ Committee (`SLH-DSA-128s` 7,856 B) | 79,400 | 19,850 | **NO (>40k WU)** | 50 | `SHA-256` |
| `P2MR` `20-of-20` PQ Committee (`SLH-DSA-128s` 7,856 B) | 158,331 | 39,583 | **NO (>40k WU)** | 25 | `SHA-256` |
| **`P2MR + OP_TEMPLATEHASH` Keyless Hop (`N = 0`)** | **501** | **126** | **YES** | **7,984** | **`SHA-256`** |

### Workload 3 — Porting `BIP-443` (`OP_CCV`) off `P2TR` EC Tweaks (`P2MR-CCV`)
*Direct `0.37 BTC` partial withdrawal to a fresh `bc1z` recipient from a `1,000-BTC` shared vault, preserving `999.63 BTC` in the updated contract root with zero operator fronting:*

| Construction | Weight (WU) | vBytes | Fits TRUC v3? | Cryptographic Assumption |
| --- | ---: | ---: | :---: | --- |
| Current `BIP-443` `OP_CCV` on `P2TR` (EC key tweak) | 909 | 228 | YES | **Broken under Shor** (`P2TR` output key `Q` is key-path spendable) |
| **Proposed `P2MR-CCV` + `WOTS+-Merkle` (`h=6`, 2,373 B) Auth** | **3,188** | **797** | **YES** | **100% `SHA-256`** |

### Workload 4 — `500 sat/vB` Fee-War CPFP Package (`TRUC_CHILD_MAX_WEIGHT`)
*1P1C package: `501 WU` (`126 vB`) `P2MR + OP_TEMPLATEHASH + P2A` parent + 1-input PQ CPFP child:*

| CPFP Fee-Wallet PQ Signature | Child WU | Child vB | Fits Today's TRUC (`<= 4,000 WU`)? | Fits `12,000 WU` Cap? | 1P1C Fee @ 500 sat/vB |
| --- | ---: | ---: | :---: | :---: | ---: |
| `WOTS+-Merkle` (`h=6`, 2,373 B) | 2,957 | 740 | **YES** | YES | 432,500 sats |
| `SHRINCS-compact` (4,200 B) | 4,784 | 1,196 | **NO (Policy Cliff)** | YES | 661,000 sats |
| `SLH-DSA-SHA2-128s` (7,856 B) | 8,440 | 2,110 | **NO (Policy Cliff)** | YES | 1,118,000 sats |

---

## 3. Argument: What Bitcoin Should Do as a Result of This Data

Shipping `P2MR + SHRINCS` alone without a covenant primitive does not merely leave multi-party protocols unoptimized—it breaks their fee-bumping model and creates intense economic pressure toward custodial centralization. Three concrete steps follow directly from the measurements:

### 1. Bundle `OP_TEMPLATEHASH` (BIP-446) into `P2MR` (`bc1z`) on Day One—Do Not Defer It
The standard objection to bundling covenants with post-quantum signatures is scope discipline (*"ship PQ signatures first, debate covenants later"*). The weight numbers show why splitting them backfires:
- **Paying the PQ migration tax twice:** Once treasuries, ETF custodians, and L2s migrate millions of BTC into `P2MR`, forcing a *second* on-chain migration years later to adopt covenant vaults requires paying multi-kilobyte `SHRINCS` input witnesses all over again across already-scarce blockspace.
- **Preventing custodial regression:** If `10-of-10` trust-minimized bridge hops cost `42.8k–79.4k WU` and lose `BIP-431` TRUC anti-pinning, while single-key custodian hot wallets cost `~4.5k WU`, protocol economics punish distributed custody and push BTC collateral back into centralized single-custodian wrappers (`cbBTC`/`WBTC`).
- **Minimal, non-recursive consensus surface:** `OP_TEMPLATEHASH` is ~30 lines of C++ reusing `BIP-341`'s precomputed `sha_sequences`, `sha_outputs`, and `sha_annex` (`O(1)` hashing). Because it is **strictly non-recursive**, every template tree terminates in finite depth—making perpetual coin taint or L1 MEV loops impossible—while cutting emergency cold-vault clawbacks from `3,313–6,055 vB` to **`126 vB`** (`26×–48×` more rescues per block) and reducing political pressure for contentious `BIP-361` coin-freezing deadlines.

### 2. Raise `BIP-431` `TRUC_CHILD_MAX_WEIGHT` from `4,000 WU` to `12,000 WU` in Node Policy
`BIP-431`'s `4,000 WU` (`1,000 vB`) child limit was calibrated for 64-byte Schnorr witnesses. As Workload 4 demonstrates, **any** stateless hash-based signature larger than `~3,450 B` (`SHRINCS` at `4,784 WU`, `SLH-DSA-128s` at `8,440 WU`) is locked out of CPFP fee-bumping a `BIP-433` `P2A` ephemeral anchor. Raising `TRUC_CHILD_MAX_WEIGHT` to **`12,000 WU` (`3,000 vB`)** is a **mempool policy change—zero consensus risk**—that preserves TRUC's tight bounded-replacement pinning defense while keeping 1P1C package relay functional for stateless PQ wallets during a fee spike.

### 3. Re-Anchor Stateful Contracts (`BIP-443` `OP_CCV`) onto Pure-`SHA-256` `P2MR` Roots (`P2MR-CCV`)
`OP_TEMPLATEHASH` intentionally fixes output templates at deposit time; protocols needing dynamic partial withdrawals from a shared omnibus UTXO look to `BIP-443` (`OP_CCV`). However, `BIP-443` as currently drafted cannot survive Shor's algorithm because its `P2TR` key tweak (`Q = pk + H(data)*G + H(taptree)*G`) always exposes a valid elliptic-curve key-path spend on-chain (and `OP_CAT` alone cannot replace it once `secp256k1` `OP_CHECKSIG` Schnorr tricks are gone).

Replacing `BIP-443`'s elliptic-curve tweak with a pure-`SHA-256` `P2MR` state root (`TaggedHash("P2MRContractData", script_merkle_root || SHA256(data))`) preserves `BIP-443`'s residual-amount deduction semantics in **`797 vB` (`3,188 WU`)** with zero elliptic-curve assumptions. Keeping `OP_TEMPLATEHASH` as the mandatory non-recursive baseline in `P2MR` and specifying `P2MR-CCV` as an **opt-in stateful extension** respects both camps: conservative single-key and cold-vault users rely solely on non-recursive `SHA-256` templates, while users who voluntarily opt into shared omnibus pools assume contract risk only on their own vaulted UTXOs—leaving every withdrawn `bc1z` recipient coin 100% unencumbered and fungible.

---

## 4. Reproducing the Numbers

```sh
python3 contrib/mastercoin/tools/pq_covenant_bench.py
python3 -m unittest -v contrib/mastercoin/tools/test_pq_covenant_bench.py
```
