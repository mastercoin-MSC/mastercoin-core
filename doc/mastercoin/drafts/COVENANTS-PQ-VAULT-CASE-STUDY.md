<!--
DRAFT PUBLIC ENGINEERING POST (Delving Bitcoin / GitHub Discussions / Blog).
Do NOT publish externally until Antony reviews and approves.
Prepared 2026-12-28 (Red/Blue-Team hardened against Waystone t/3789, Hashstone t/3835,
CRABS t/3754, Waycover t/3967, VAULT-PQ t/4041, & BIP-363 SHRINCS specs):
  python3 contrib/mastercoin/tools/pq_covenant_bench.py
-->

# Completing `Waystone` / `Hashstone` (`P2MR`): Post-Quantum Non-Aggregation, Two TRUC Policy Cliffs, and a Pure-Hash Fix for `OP_CCV`

## Abstract

**Prevailing consensus vs. our thesis:** The prevailing view around `Waystone` (`t/3789`) and `Hashstone` (`t/3835`) (`P2MR` / `BIP-360` + `BIP-363` `SHRINCS`) is *"signatures first, covenants later"*—treating signatures as a modular swap while deferring covenants (`BIP-446` `OP_TEMPLATEHASH`, `BIP-443` `OP_CCV`) to a future soft fork. **That consensus rests on a hidden architectural flaw: for the last decade, Bitcoin protocols have quietly relied on `secp256k1`'s elliptic-curve algebra (`MuSig2` linear aggregation, `P2TR` key tweaks, and 64-byte Schnorr witnesses) as a crutch to compensate for not having covenants.** Once `secp256k1` is replaced by pure-hash `SHRINCS`, that crutch snaps—breaking multi-party custody, bricking `0-fee` `P2A` emergency rescues from static seed backups (and heavily reused unbalanced stateful keys), and forcing migrated coins to pay multi-kilobyte PQ input witnesses twice.

Specifically, using exact `Waystone` / `Hashstone` / `BIP-363` parameters (`49 B` `CHECKSIGMUX`-prefixed keys, `548..4,615 B` unbalanced `UXMSS` stateful, **`5,777 B` stateless**): **(1)** hash-based signatures have no algebraic `MuSig2` aggregation (and `P-521` still falls to Shor), pushing a `10-of-10` stateless `SHRINCS` pre-signed bridge hop to **`58,780 WU` (`14,695 vB`)**—exceeding `BIP-431`'s `40,000 WU` TRUC parent limit (`13×–117×` heavier than **`OP_TEMPLATEHASH`'s `501 WU` / `126 vB`**); **(2)** under Ephemeral Dust (`0-fee` parent + `0-sat` `BIP-433` `P2A` anchor), `BIP-431`'s `4,000 WU` TRUC child limit rejects every `5,777 B` static-seed-restore stateless `SHRINCS` CPFP child (**`6,378 WU`**, or **`6,576 WU`** with `P-521` hybrid)—as well as heavily reused unbalanced (`UXMSS`) stateful keys once signature size passes `3,399 B` (`~180+` signatures on the same key, `4,001..5,216 WU`)—and a **2-fee-input** stateless `SHRINCS` CPFP child during a 500 sat/vB fee war reaches **`12,377 WU`** (`12,773 WU` hybrid); and **(3)** `BIP-443` (`OP_CCV`) as drafted embeds state in a `P2TR` `secp256k1` key tweak (`P_data = pk + sha256(pk || data)*G`, then BIP-341 `TapTweak` with `taptree`), leaving a key-path spend open to Shor even with `BIP341_NUMS_KEY`. We argue for three concrete actions—orthogonal to the `Waystone`-vs-`Hashstone` standalone-`secp256k1` debate: bundle non-recursive **`OP_TEMPLATEHASH` (BIP-446)** natively into `P2MR` on day one, raise `TRUC_CHILD_MAX_WEIGHT` in node policy from `4,000 WU` to **`12,000 WU`** (1-fee-input ceiling) or **`16,000 WU`** (2-fee-input stateless `SHRINCS` consolidation), and re-anchor opt-in stateful contracts onto pure-`SHA-256` `P2MR` roots (**`P2MR-CCV`**, `3,188 WU` / `797 vB`).

---

## 1. Context, Profiles & Why `CRABS` / Stateful `SHRINCS` Don't Eliminate the Cliff

December 2026's post-quantum work on Bitcoin—the Dec 3 prioritization statement, `Waystone` (`t/3789`), `Hashstone` (`t/3835`), `Waycover` (`t/3967`), `t/3489` (*Covenants can smooth a PQ migration, but cannot make it cheap*), and `t/4041` (*Case for VAULT in the Post-Quantum migration era*)—has surfaced two critical questions directly addressed here:
1. **`Waystone` vs. `Hashstone` orthogonality:** Every weight and policy cliff below holds identically under both `Waystone` (`49 B` `CHECKSIGMUX` key: `1 B` type prefix + `48 B` `SHRINCS` key) and `Hashstone` (dedicated `SHRINCS` opcode with bare `48 B` key, `~1 B` / `1 WU` lighter per pubkey). (While both also include `secp521r1` for near-term classical ECC margin, `P-521` falls to Shor's algorithm in polynomial time alongside `secp256k1`; long-horizon vaults and bridges must survive on the `SHRINCS` / `SHA-256` branch.)
2. **Connecting to `t/4041` (Dec 26–27):** In `t/4041`, `reardencode` proposed `BIP-448 + BIP-443` for reactive PQ vaults, `josh` warned that an ECC-break fee war could make reactive sweeps ruinous, and `moonsettler` noted in an edit that hash-locked/keyless sweeps risk mempool pinning. Our Workload 1 (`126 vB` keyless sweep), Workload 3 (why `BIP-443` must be ported off `P2TR` tweaks onto `P2MR-CCV` first), and Workload 4 (why TRUC v3 + `0-sat` `P2A` fixes pinning *only* if `TRUC_CHILD_MAX_WEIGHT` is raised for PQ fee wallets) provide exact serialized numbers for all three points.

We built a zero-dependency Python 3 transaction serializer (`contrib/mastercoin/tools/pq_covenant_bench.py`)—grounded in bottlenecks hit while implementing pre-signed `P2WSH`/`P2TR` vaults, `WOTS+-SHA256` `HashMerkle` verification (`mastercoin-wire::pq_hash`), and TRUC/`P2A` fee-bumping—evaluating exact `P2MR` SegWit weights across:
- **`BIP-363` `SHRINCS` stateful (intact local state):** `548 B` minimum stateful signature (`q = 1` / single-use keys); balanced (`BXMSS`) trees have constant-size signatures staying well below `3,399 B` even through depth 32, whereas unbalanced (`UXMSS`) trees start at `548 B` and grow ~`16–17 B` per signature on the same key (`548..4,615 B`), `49 B` `CHECKSIGMUX` key
- **`WOTS+-Merkle` (`h = 6` XMSS-style few-time tree):** `2,373 B` sig, `32 B` root
- **`BIP-363` `SHRINCS` stateless (mandatory on static-seed restore or multi-device signing):** `5,777 B` sig, `49 B` `CHECKSIGMUX` key (`5,908 B` sig / `115 B` mux key when hybridized with `P-521` per `Waystone` / `Waycover` `t/3967`)
- **NIST FIPS 205 `SLH-DSA-SHA2-128s` (stateless reference baseline):** `7,856 B` sig, `32 B` root

**Why stateful `548 B` `SHRINCS`—and KLL / `CRABS` (`t/3754`)—cannot replace keyless covenants:**
- *Stateful `SHRINCS` breaks on recovery & branching:* `BIP-363` allows compact stateful signatures (`548 B` minimum on single-use / first `UXMSS` leaf, or constant-size `BXMSS`) *only* when the signing device holds intact, unshared mutable state. The moment a holder restores a cold wallet from a **static seed backup** during an emergency—or signs across independent watchtower/custodian hardware without synchronized state—`BIP-363` mandates the **`5,777 B` stateless path** to prevent catastrophic one-time key reuse. Likewise, in a pre-signed multi-branch bridge graph (`M` branching edges across `Assert`, `Disprove`, `Timeout`, and operator variants), maintaining `q = 1` across `N` independent setup signers requires either generating and embedding `N × M` distinct 49-byte public keys + interactive key-deletion trust (`6,490 WU` per hop, still `13×` heavier than `OP_TEMPLATEHASH`) or falling back to `5,777 B` stateless signatures (`58,780 WU`).
- *What about KLL / `CRABS` (`t/3754`) coalition `SHRINCS` signatures?* `CRABS` (dealerless MPC provisioning for Kelsey–Lang–Lucks single-signature `SHRINCS` coalitions) is promising for routine custodian multisig, and yields a single `SHRINCS` witness on-chain. However, as `t/3754` explicitly notes: **(a)** KLL only covers the **stateful path**—stateless and unprepared seed-recovery remain unsolved; **(b)** replacing the trusted dealer requires an upfront **honest-majority MPC provisioning ceremony (`>= 3` parties)** whose cost scales with the fixed one-time signing budget; and **(c)** for covenant emulation, `CRABS` still preserves interactive per-UTXO pre-signing and committee setup/deletion trust. Keyless `OP_TEMPLATEHASH` eliminates the committee (`N = 0`, `501 WU`), requires zero MPC ceremony, and is **prevout-rebindable across equal-value deposits** without per-UTXO pre-signing (since `OP_TEMPLATEHASH` commits to output amounts, fixed-denomination deposits reuse the exact same script, while smaller deposits cannot satisfy fixed outputs and excess input value becomes fee).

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

Unlike a pre-signed `3-of-5` clawback—which commits to a specific `prevout` and must be interactively re-signed by 3-of-5 custodians for *every* new deposit UTXO (and stored off-chain alongside static seeds)—`OP_TEMPLATEHASH` omits `prevouts`, making the `126 vB` cold-PQ clawback **non-interactive, static-descriptor-only, and `35.9×` smaller** during a seed-restore fee war (`7,984` sweeps/block, directly answering `josh`'s congestion concern in `t/4041`).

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
*1P1C package: `0-fee`, `501 WU` (`126 vB`) `P2MR + OP_TEMPLATEHASH` parent carrying a `0-sat` `BIP-433` `P2A` ephemeral-dust anchor + PQ CPFP child (1 or 2 PQ fee-wallet inputs + 1 `P2MR` change output):*

| CPFP Fee-Wallet PQ Signature | Fee Ins | Child WU | Child vB | Fits `4k WU`? | Fits `12k WU`? | Fits `16k WU`? | 1P1C Fee @ 500 sat/vB |
| --- | ---: | ---: | ---: | :---: | :---: | :---: | ---: |
| `SHRINCS` stateful `q=1` (548 B, intact single-use/`UXMSS`) | 1 | 1,149 | 288 | YES | YES | YES | 206,500 sats |
| `WOTS+-Merkle` (`h=6`, 2,373 B, intact tree) | 1 | 2,957 | 740 | YES | YES | YES | 432,500 sats |
| `SHRINCS` `UXMSS` **break-even** (`3,399 B` sig) | 1 | **4,000** | 1,000 | YES (ceiling) | YES | YES | 563,000 sats |
| **`SHRINCS` `UXMSS` reuse cliff (`3,400 B` sig, ~180+ uses)** | 1 | **4,001** | 1,001 | **NO** | YES | YES | 563,000 sats |
| **`SHRINCS` `UXMSS` upper bound (`4,615 B` sig)** | 1 | **5,216** | 1,304 | **NO** | YES | YES | 715,000 sats |
| **`SHRINCS` stateless (`5,777 B`, seed restore)** | 1 | **6,378** | 1,595 | **NO** | YES | YES | 860,000 sats |
| **`Waystone` hybrid `P-521+SHRINCS` (`5,908 B`)** | 1 | **6,576** | 1,644 | **NO** | YES | YES | 885,000 sats |
| `SLH-DSA-SHA2-128s` (`7,856 B`, stateless) | 1 | 8,440 | 2,110 | **NO** | YES | YES | 1,118,000 sats |
| `SHRINCS` `UXMSS` upper bound (`2 × 4,615 B`) | 2 | 10,053 | 2,514 | **NO** | YES | YES | 1,319,500 sats |
| **`SHRINCS` stateless 2-input (`2 × 5,777 B`)** | 2 | **12,377** | 3,095 | **NO** | **NO** | **YES** | 1,610,000 sats |
| **`Waystone` hybrid 2-input (`2 × 5,908 B`)** | 2 | **12,773** | 3,194 | **NO** | **NO** | **YES** | 1,659,500 sats |
| `SLH-DSA-SHA2-128s` 2-input (`2 × 7,856 B`) | 2 | 16,501 | 4,126 | **NO** | **NO** | **NO** | 2,125,500 sats |

Under Bitcoin Core's Ephemeral Dust policy, a parent with a `0-sat` `P2A` output **must pay `0` endogenous fee** and *cannot* enter the mempool without its fee-paying TRUC child. Two consequences jump straight out of the serialized weights:
1. **Static-seed restore is completely bricked—and reused `UXMSS` keys hit the same wall:** Single-use `SHRINCS` keys (`548 B` → `1,149 WU`) and constant-size `BXMSS` trees stay well below `4,000 WU`. However, **every** static-seed-restore stateless `SHRINCS` rescue (`5,777 B` → **`6,378 WU`**; **`6,576 WU`** with `P-521` hybrid) is hard-rejected—and even an intact stateful unbalanced (`UXMSS`) key crosses `4,000 WU` once reused ~180+ times past **`3,399 B`** (`4,001..5,216 WU`; **`3,201 B` `SHRINCS` component / `3,332 B` total hybrid sig** for `P-521 + SHRINCS`).
2. **Fee fragmentation breaks `12,000 WU` too:** At 500 sat/vB, funding an `860,000+ sat` rescue fee may require consolidating **2 PQ fee UTXOs** (+ the `P2A` input). A 2-fee-input stateless `SHRINCS` child weighs **`12,377 WU`** (`12,773 WU` hybrid)—meaning `12,000 WU` only guarantees **1-fee-input** rescue, whereas **`16,000 WU` (`4,000 vB`)** covers 2-fee-input stateless `SHRINCS` & `Waystone` hybrids.

---

## 3. Argument: What Bitcoin Should Do as a Result of This Data

Shipping `P2MR + SHRINCS` (under either `Waystone` or `Hashstone`) without addressing these three gaps breaks emergency fee-bumping and punishes distributed custody relative to single-key custodians. Three concrete steps follow directly from the data:

### 1. Bundle `OP_TEMPLATEHASH` (BIP-446) into `P2MR` (`bc1z`) on Day One—Do Not Defer It
- **Avoid paying the PQ migration tax twice:** Once treasuries, ETF custodians, and L2s migrate millions of BTC into `P2MR`, deferring covenants to a later soft fork forces a *second* on-chain sweep paying multi-kilobyte `SHRINCS` witnesses all over again.
- **Prevent custodial regression:** When a `10-of-10` stateless `SHRINCS` bridge hop weighs `58,780 WU` and loses TRUC package relay while a centralized custodian's single signature weighs `548–5,777 WU`, protocol economics push BTC back into single-custodian wrappers (`cbBTC`/`WBTC`). `OP_TEMPLATEHASH` eliminates the setup committee entirely (`501 WU` / `126 vB`, `N = 0`).
- **Zero recursion, zero `MAX_SCRIPT_ELEMENT_SIZE` expansion, zero `OP_CHECKSIG`:** `OP_TEMPLATEHASH` is ~30 lines of C++ reusing `BIP-341`'s precomputed `sha_sequences`, `sha_outputs`, and `sha_annex` (`O(1)` hashing), pushes only a 32-byte hash (strictly inside Tapscript's `520 B` stack-element limit), and needs **zero `OP_CHECKSIG`**—so keyless template paths remain immune to any future `BIP-361` ECC sunset or `Waystone` standalone-`secp256k1` restriction. Every template tree has finite depth, making perpetual encumbrances or L1 MEV state loops impossible while giving cold wallets non-interactive `126 vB` reactive PQ clawbacks (`35.9×` more rescues per block on seed restore) that defuse pressure for contentious coin-freezing deadlines.

### 2. Raise `BIP-431` `TRUC_CHILD_MAX_WEIGHT` from `4,000 WU` to `12,000–16,000 WU` in Node Policy
`BIP-431`'s `4,000 WU` (`1,000 vB`) child limit was sized for 64-byte Schnorr witnesses specifically to bound RBF replacement cost (and `BIP-433` relies on it to cap low-feerate `P2A` child pinning). Raising `TRUC_CHILD_MAX_WEIGHT` is a **pure mempool policy update (zero consensus risk)** that trades a modest `3×–4×` increase in worst-case child replacement cost (still `< 4%` of the `400,000 WU` standardness ceiling) in order to keep 1P1C `P2A` fee-bumping functional for `P2MR` vaults (resolving `moonsettler`'s pinning concern in `t/4041`):
- **`12,000 WU` (`3,000 vB`):** minimum floor for **1-fee-input** stateless `SHRINCS` (`6,378 WU`), `Waystone` `P-521+SHRINCS` (`6,576 WU`), `SLH-DSA-128s` (`8,440 WU`), and 2-input upper-bound `UXMSS` `SHRINCS` (`10,053 WU`).
- **`16,000 WU` (`4,000 vB`, recommended):** additionally allows **2-fee-input** stateless `SHRINCS` (`12,377 WU`) and `Waystone` hybrid (`12,773 WU`) consolidation when a single fee UTXO cannot cover a `500 sat/vB` panic fee, while staying well below TRUC's `40,000 WU` parent bound and `MAX_PACKAGE_WEIGHT` (`404,000 WU`).

### 3. Re-Anchor Stateful Contracts (`BIP-443` `OP_CCV`) onto Pure-`SHA-256` `P2MR` Roots (`P2MR-CCV`)
For reactive vaults (`t/4041`) and omnibus shared-UTXO pools requiring dynamic partial withdrawals without operator fronting, `BIP-443` (`OP_CCV`) must drop its Shor-vulnerable `P2TR` key tweak (`P_data = pk + sha256(pk || data)*G`, then BIP-341 `TapTweak` with `taptree`) in favor of a pure-`SHA-256` `P2MR` contract root (`TaggedHash("P2MRContractData", script_merkle_root || SHA256(data))`, `3,188 WU` / `797 vB`, operating solely on 32-byte stack elements). Making `OP_TEMPLATEHASH` the mandatory non-recursive baseline in `P2MR` and specifying `P2MR-CCV` as an **opt-in stateful extension** gives conservative holders pure non-recursive templates while letting vault and shared-pool participants voluntarily assume contract risk solely on their own vaulted UTXOs—leaving every withdrawn `bc1z` recipient coin 100% unencumbered and fungible.

---

## 4. Reproducing the Numbers

Standalone stdlib-only verifier (zero external dependencies, runs offline):

```sh
python3 contrib/mastercoin/tools/pq_covenant_bench.py
python3 -m unittest -v contrib/mastercoin/tools/test_pq_covenant_bench.py
```
