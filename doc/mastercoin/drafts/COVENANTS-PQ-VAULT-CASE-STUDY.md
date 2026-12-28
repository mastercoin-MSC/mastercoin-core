<!--
DRAFT PUBLIC ENGINEERING POST (Delving Bitcoin / GitHub Discussions / Blog).
Do NOT publish externally until Antony reviews and approves.
Prepared 2026-12-28 (Red/Blue-Team hardened against exact Waystone t/3789 & BIP-363 SHRINCS specs):
  python3 contrib/mastercoin/tools/pq_covenant_bench.py
-->

# Completing Waystone (`P2MR`): Post-Quantum Non-Aggregation, Two TRUC Policy Cliffs, and a Pure-Hash Fix for `OP_CCV`

## Abstract

**Prevailing consensus vs. our thesis:** The prevailing view around `Waystone` (`P2MR` / `BIP-360` + `BIP-363` `SHRINCS`) is *"signatures first, covenants later"*—treating signatures as a modular swap while deferring covenants (`BIP-446` `OP_TEMPLATEHASH`, `BIP-443` `OP_CCV`) to a future soft fork. **That consensus rests on a hidden architectural flaw: for the last decade, Bitcoin protocols have quietly relied on `secp256k1`'s elliptic-curve algebra (`MuSig2` linear aggregation, `P2TR` key tweaks, and 64-byte Schnorr witnesses) as a crutch to compensate for not having covenants.** Once `secp256k1` is replaced by pure-hash `SHRINCS` (which has no group algebra and cannot aggregate), that crutch snaps—breaking multi-party custody, bricking `0-fee` `P2A` emergency rescues from static seed backups, and forcing migrated coins to pay multi-kilobyte PQ input witnesses twice.

Specifically, using exact `Waystone` / `BIP-363` parameters (`49 B` `CHECKSIGMUX`-prefixed keys, `548 B` `q = 1` stateful, **`5,777 B` stateless**): **(1)** hash-based signatures cannot `MuSig2`-aggregate (and `P-521` still falls to Shor), pushing a `10-of-10` stateless `SHRINCS` pre-signed bridge hop to **`58,780 WU` (`14,695 vB`)**—exceeding `BIP-431`'s `40,000 WU` TRUC parent limit (`13×–117×` heavier than **`OP_TEMPLATEHASH`'s `501 WU` / `126 vB`**); **(2)** under Ephemeral Dust (`0-fee` parent + `0-sat` `BIP-433` `P2A` anchor), any holder restoring from a **static seed backup** must use `5,777 B` stateless `SHRINCS`, making their 1-input CPFP child **`6,378 WU` (`1,595 vB`)**—hard-rejected by `BIP-431`'s `4,000 WU` TRUC child limit and bricking the rescue package completely; and **(3)** `BIP-443` (`OP_CCV`) as drafted embeds state in a `P2TR` `secp256k1` key tweak (`Q = pk + H(data)*G + H(taptree)*G`), leaving a key-path spend open to Shor even with `BIP341_NUMS_KEY`. We argue for three concrete actions: bundle non-recursive **`OP_TEMPLATEHASH` (BIP-446)** natively into `P2MR` on day one, raise `TRUC_CHILD_MAX_WEIGHT` in node policy from `4,000 WU` to **`12,000 WU`**, and re-anchor opt-in stateful contracts onto pure-`SHA-256` `P2MR` roots (**`P2MR-CCV`**, `3,188 WU` / `797 vB`).

---

## 1. Context, Profiles & the Stateful-vs-Stateless Catch

December 2026's post-quantum work on Bitcoin—the Dec 3 prioritization statement, `Waystone` (`t/3789`, `P2MR` + `BIP-363` `SHRINCS`), `t/3489` (*Covenants can smooth a PQ migration, but cannot make it cheap*), and `t/4041` (*Case for VAULT in the Post-Quantum migration era*)—focuses primarily on single-owner key spends and one-time emergency fanout trees. (While `Waystone` also offers `secp521r1` for near-term classical ECC margin, `P-521` falls to Shor's algorithm in polynomial time alongside `secp256k1`; long-horizon vaults and bridges must survive on the `SHRINCS` / `SHA-256` branch.)

We built a zero-dependency Python 3 transaction serializer (`contrib/mastercoin/tools/pq_covenant_bench.py`) evaluating exact `P2MR` SegWit weights across four `SHA-256` signature profiles:
- **`BIP-363` `SHRINCS` stateful (`q = 1`, intact local state):** `548 B` sig, `49 B` `CHECKSIGMUX` key (`548..4,615 B` as leaf counter `q` advances)
- **`WOTS+-Merkle` (`h = 6` XMSS-style few-time tree, shipped in `mastercoin-wire::pq_hash`):** `2,373 B` sig, `32 B` root
- **`BIP-363` `SHRINCS` stateless (mandatory on static-seed restore or multi-device signing):** `5,777 B` sig, `49 B` `CHECKSIGMUX` key
- **NIST FIPS 205 `SLH-DSA-SHA2-128s` (stateless reference baseline):** `7,856 B` sig, `32 B` root

**Why stateful `548 B` `SHRINCS` cannot rescue emergency backups or multi-branch pre-signed graphs:**
`BIP-363` allows `548 B` signatures *only* when the signing device holds intact, unshared mutable state at `q = 1`. The moment a holder restores a cold wallet from a **static seed backup** during an emergency—or signs across independent watchtower/custodian hardware without synchronized state—`BIP-363` mandates the **`5,777 B` stateless path** to prevent catastrophic one-time key reuse. Likewise, in a pre-signed multi-branch bridge graph (`M` branching edges across `Assert`, `Disprove`, `Timeout`, and operator variants), maintaining `q = 1` across `N` independent setup signers requires either generating and embedding `N × M` distinct 49-byte public keys + interactive key-deletion trust (`6,490 WU` per hop, still `13×` heavier than `OP_TEMPLATEHASH`) or falling back to `5,777 B` stateless signatures (`58,780 WU`).

---

## 2. Measured Weights Across Four Workloads

### Workload 1 — Institutional `3-of-5` Cold Vault Reactive PQ Clawback Sweep
*1-input `v3` emergency sweep from an unvault staging output to cold `P2MR` recovery + `0-sat` `BIP-433` `P2A` anchor:*

| Construction | Weight (WU) | vBytes | Reduction | Max Sweeps / Block |
| --- | ---: | ---: | ---: | ---: |
| `P2MR` `3-of-5` PQ Multisig Clawback (`SHRINCS` stateful `q=1`, 548 B) | 2,380 | 595 | 1.00× (baseline `q=1`) | 1,680 |
| `P2MR` `3-of-5` PQ Multisig Clawback (`SHRINCS` stateless, 5,777 B) | 18,067 | 4,517 | 1.00× (seed-restore) | 221 |
| `P2MR` `3-of-5` PQ Multisig Clawback (`SLH-DSA-128s`, 7,856 B) | 24,217 | 6,055 | 1.00× (FIPS 205) | 165 |
| **`P2MR + OP_TEMPLATEHASH` Keyless Clawback + `P2A` Anchor** | **501** | **126** | **4.7× (stateful) / 35.9× (stateless)** | **7,984** |

Unlike a pre-signed `3-of-5` clawback—which commits to a specific `prevout` and must be interactively re-signed by 3-of-5 custodians for *every* new deposit UTXO (and stored off-chain alongside static seeds)—`OP_TEMPLATEHASH` omits `prevouts`, making the `126 vB` cold-PQ clawback **non-interactive, static-descriptor-only, and `35.9×` smaller** during a seed-restore panic.

### Workload 2 — `N-of-N` Optimistic Bridge / Vault Covenant-Emulation Hop (`Deposit -> Assert`)
*Even if an optimistic bridge upgrades its proof system from `BN254` pairings (`Groth16` / `BABE`) to a 100% hash-only garbled STARK (where on-chain `Disprove` is a ~200 vB `OP_SHA256` preimage check), its graph transitions still require covenant binding (`N = 10` in production Clementine):*

| Construction | Weight (WU) | vBytes | Fits TRUC v3 (`<= 40,000 WU`)? | Max / Block | PQ Survival |
| --- | ---: | ---: | :---: | ---: | --- |
| Classical `P2TR` `10-of-10` `MuSig2` Hop | 496 | 124 | YES | 8,064 | Broken (Shor) |
| `P2MR` `10-of-10` PQ Committee (`SHRINCS` stateful `q=1`, 548 B) | 6,490 | 1,623 | YES (needs `10×M` ephemeral keys) | 616 | `SHA-256` |
| `P2MR` `10-of-10` PQ Committee (`SHRINCS` stateless, 5,777 B) | 58,780 | 14,695 | **NO (>40k WU)** | 68 | `SHA-256` |
| `P2MR` `10-of-10` PQ Committee (`SLH-DSA-128s`, 7,856 B) | 79,400 | 19,850 | **NO (>40k WU)** | 50 | `SHA-256` |
| `P2MR` `20-of-20` PQ Committee (`SHRINCS` stateless, 5,777 B) | 117,091 | 29,273 | **NO (>40k WU)** | 34 | `SHA-256` |
| **`P2MR + OP_TEMPLATEHASH` Keyless Hop (`N = 0`)** | **501** | **126** | **YES** | **7,984** | **`SHA-256`** |

### Workload 3 — Porting `BIP-443` (`OP_CCV`) off `P2TR` EC Tweaks (`P2MR-CCV`)
*Direct `0.37 BTC` partial withdrawal to a fresh `bc1z` recipient from a `1,000-BTC` shared vault, preserving `999.63 BTC` in the updated contract root with zero operator fronting:*

| Construction | Weight (WU) | vBytes | Fits TRUC v3? | Cryptographic Assumption |
| --- | ---: | ---: | :---: | --- |
| Current `BIP-443` `OP_CCV` on `P2TR` (EC key tweak) | 909 | 228 | YES | **Broken under Shor** (`P2TR` output key `Q` is key-path spendable) |
| **Proposed `P2MR-CCV` + `WOTS+-Merkle` (`h=6`, 2,373 B) Auth** | **3,188** | **797** | **YES** | **100% `SHA-256`** |

*(Note on `OP_CAT` `BIP-347`: `OP_CAT` alone achieves transaction introspection on `P2TR` only via Poelstra's `secp256k1` Schnorr generator-point linearity `s = 1 + e mod n`. Because `SHRINCS` has no algebraic sighash bijection—and emulating hash-signature verification over a known key in Script costs thousands of opcodes and kilobytes—`OP_CAT` cannot substitute for `O(1)` `OP_TEMPLATEHASH` introspection in pure-hash `P2MR`.)*

### Workload 4 — The Ephemeral-Dust + `TRUC_CHILD_MAX_WEIGHT` (`4,000 WU`) Bricking Bug
*1P1C package: `0-fee`, `501 WU` (`126 vB`) `P2MR + OP_TEMPLATEHASH` parent carrying a `0-sat` `BIP-433` `P2A` ephemeral-dust anchor + 1-input PQ CPFP child:*

| CPFP Fee-Wallet PQ Signature | Child WU | Child vB | Fits Today's TRUC (`<= 4,000 WU`)? | Fits `12,000 WU` Cap? | 1P1C Fee @ 500 sat/vB |
| --- | ---: | ---: | :---: | :---: | ---: |
| `SHRINCS` stateful `q=1` (548 B, intact device) | 1,149 | 288 | YES | YES | 206,500 sats |
| `WOTS+-Merkle` (`h=6`, 2,373 B, intact tree) | 2,957 | 740 | YES | YES | 432,500 sats |
| **`SHRINCS` stateless (5,777 B, static-seed restore)** | **6,378** | **1,595** | **NO — Package Rejected!** | **YES** | 860,000 sats |
| `SLH-DSA-SHA2-128s` (7,856 B, stateless) | 8,440 | 2,110 | **NO — Package Rejected!** | **YES** | 1,118,000 sats |

Under Bitcoin Core's Ephemeral Dust policy, a parent with a `0-sat` `P2A` output **must pay `0` endogenous fee** and *cannot* enter the mempool without its fee-paying TRUC child. Consequently, a holder recovering from a static seed backup (`5,777 B` stateless `SHRINCS` → **`6,378 WU` > `4,000 WU`**) is **completely locked out of broadcasting their rescue package**.

---

## 3. Argument: What Bitcoin Should Do as a Result of This Data

Shipping `P2MR + SHRINCS` without addressing these three gaps breaks emergency seed-restore fee-bumping and punishes distributed custody relative to single-key custodians. Three concrete steps follow directly from the data:

### 1. Bundle `OP_TEMPLATEHASH` (BIP-446) into `P2MR` (`bc1z`) on Day One—Do Not Defer It
- **Avoid paying the PQ migration tax twice:** Once treasuries, ETF custodians, and L2s migrate millions of BTC into `P2MR`, deferring covenants to a later soft fork forces a *second* on-chain sweep paying multi-kilobyte `SHRINCS` witnesses all over again.
- **Prevent custodial regression:** When a `10-of-10` stateless `SHRINCS` bridge hop weighs `58,780 WU` and loses TRUC package relay while a centralized custodian's single signature weighs `548–5,777 WU`, protocol economics push BTC back into single-custodian wrappers (`cbBTC`/`WBTC`). `OP_TEMPLATEHASH` eliminates the setup committee entirely (`501 WU` / `126 vB`, `N = 0`).
- **Zero recursion, zero perpetual taint:** `OP_TEMPLATEHASH` is ~30 lines of C++ reusing `BIP-341`'s precomputed `sha_sequences`, `sha_outputs`, and `sha_annex` (`O(1)` hashing). Every template tree has finite depth—making perpetual encumbrances or L1 MEV state loops impossible—while giving cold wallets non-interactive `126 vB` reactive PQ clawbacks (`35.9×` more rescues per block on seed restore) that defuse pressure for contentious `BIP-361` coin-freezing deadlines.

### 2. Raise `BIP-431` `TRUC_CHILD_MAX_WEIGHT` from `4,000 WU` to `12,000 WU` in Node Policy
`BIP-431`'s `4,000 WU` (`1,000 vB`) child limit was sized for 64-byte Schnorr witnesses. Raising `TRUC_CHILD_MAX_WEIGHT` to **`12,000 WU` (`3,000 vB`)** is a **pure mempool policy update (zero consensus risk)** that unblocks static-seed-restored `5,777 B` stateless `SHRINCS` wallets (`6,378 WU`) from sweeping `0-fee` `P2A` ephemeral anchors while preserving TRUC's strict 1P1C anti-pinning bound.

### 3. Re-Anchor Stateful Contracts (`BIP-443` `OP_CCV`) onto Pure-`SHA-256` `P2MR` Roots (`P2MR-CCV`)
For protocols requiring dynamic partial withdrawals from a shared omnibus UTXO without operator fronting, `BIP-443` (`OP_CCV`) must drop its Shor-vulnerable `P2TR` key tweak (`Q = pk + H(data)*G + H(taptree)*G`) in favor of a pure-`SHA-256` `P2MR` contract root (`TaggedHash("P2MRContractData", script_merkle_root || SHA256(data))`, `3,188 WU` / `797 vB`). Making `OP_TEMPLATEHASH` the mandatory non-recursive baseline in `P2MR` and specifying `P2MR-CCV` as an **opt-in stateful extension** gives conservative holders pure non-recursive templates while letting shared-pool participants voluntarily assume contract risk solely on their own vaulted UTXOs—leaving every withdrawn `bc1z` recipient coin 100% unencumbered and fungible.

---

## 4. Reproducing the Numbers

```sh
python3 contrib/mastercoin/tools/pq_covenant_bench.py
python3 -m unittest -v contrib/mastercoin/tools/test_pq_covenant_bench.py
```
