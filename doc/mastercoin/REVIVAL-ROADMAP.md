# Mastercoin Revival Roadmap

> **Shielded pool status:** The 2-of-3 federation shielded pool (`mastercoin-shielded`) is **Signet/prototype-only** and is not a mainnet path. For Mastercoin-native assets, the approved mainnet direction is a consensus-enforced pool verified by every node and held by protocol rules rather than keys (built on Signet/Regtest, double-gated OFF at `NEVER_ACTIVATED_BLOCK` on mainnet): [design/SHIELDED-CONSENSUS-POOL.md](design/SHIELDED-CONSENSUS-POOL.md).

**Canonical spec:** [MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md) · **Doc map:** [README.md](README.md) · **Base line:** `main` (Bitcoin Core 24.1, Omni `v0.12.0.1` consensus rules; binaries aliased as `mastercoind`, `mastercoin-cli`, `mastercoin-qt`; stable reference `4c2d24bb`). Synced **30 Dec 2026** against live `main`.

## Executive Status Matrix

| Phase | Scope | Status | Key Artifacts on `main` | Next Gate |
|---|---|---|---|---|
| **Phase 0** | Credible 24.1 base & Stage 0 consensus oracle | **In Progress** | Guix 13/13 SHA256SUMS (`#62`), release bundles (`#119`), Stage 0 replay 0 mismatches, `#449` diff harness; `#1061` & `#1062` green CI + 2-of-2 QA | Full mainnet replay + `@voantony` approval (`#1070`) for `#1061`/`#1062` → publish `#425` oracle & GPG-signed `v24.1.0` (`#448`) |
| **Phase 1** | Retire dead-feature overhang | **Complete** | `NEVER_ACTIVATED_BLOCK` cleanup (`#13`), 35-gate CI registry (`FEATURE-GATES.md`, `#124`), `FEATURE_FEES`/`FEATURE_BETTING` refusal (`#125`) | — (enforced by CI) |
| **Phase 2** | Non-custodial Rust & commerce rails | **Complete** | **27 workspace crates** (`20` core pure-`std` + `7` Plonky3-boundary), unified `msc1...` (`#943`–`#1038`), `mastercoin-batcher` (`#1018`), `MCPR1` PoR (`#1016`), Hinoki/Bonsai ADR (`#1056`) | — (live regtest E2E 9/9 + Bonsai `#1059` in review) |
| **Phase 3** | L1 upgrades & whitepaper completion | **In Progress** | `#65` QSB mainnet spend **CLOSED** (block `981,797`), `FEATURE_PEGGED` (`#79`), A12-decided Savings & Rate-Limit specs (`#95`), Dust spec (`design/DUST-MULTIPLIER-AND-FEE-FRICTION.md`) | `AUTHORITY_ROTATION_BLOCK` + `FEATURE_AMOUNTBOUNDS` → gated activations (`WITNESS_V0`/`V1`, `STM`, `PEGGED`, NFTs) |
| **Phase 4** | Shielded privacy & consensus STARK pool | **Core Built** | `mastercoin-shielded`, Plonky3 STARK pool (`FEATURE_PRIVATE_TRANSFER = 26`, Signet active / Mainnet parked), `mastercoin-batcher` (`#1018`), `#299` review packet | External `#299` cryptography audit + `#306` unilateral exit bar before any real-funds / mainnet activation |
| **Phase 5** | Real economy & L1 independence | **In Progress** | `mastercoin-issuer`, `mastercoin-swap` (`#30` closed), `mastercoin-perps`, unified Web/Ext/Mobile/Desktop/MCP wallets, `mastercoin-indexer` + Ductor `DCAN` | First live stablecoin issuer pilot; block-for-block Rust indexer verification vs. Stage 0 oracle |

---

## Why: Thesis & Monetary Principles

What stalled the first Mastercoin era was friction: every retail action paid an individual L1 Bitcoin fee, every reference output locked excess dust (`~1,620–1,638 sat` under stacked `3×` dust defaults), and legacy scripts kept spends heavy (`197–257 vB`). Mastercoin v2 separates layers cleanly:

- **L1 is the sovereign reserve ledger and settlement court** (issuance, MetaDEx settlement, infrequent batch anchors, consensus pegs).
- **L2 handles everyday private circulation** (amortizing one Bitcoin anchor across many transfers, hidden amounts/graph, hybrid post-quantum `ML-KEM-768 + X25519` envelopes, and programmable time-boxed disclosure rules superseding static view keys — [PRIVACY-FOUNDATION.md](PRIVACY-FOUNDATION.md) §2.4, `#307`).
- **Zero artificial friction, zero trade tax, zero MSC toll:** `FEATURE_FEES` (`9`) is permanently retired on mainnet by maintainer principle. Nobody needs `MSC` (`#1`) to send, issue, trade, shield, or swap; every transaction pays ordinary Bitcoin miner fees.
- **Undilutable `MSC` (`#1`) policy:** Fixed 2013 Exodus supply (~619k units) — never inflated, never burned (divisibility handles smaller units). Under Discussion `#315` (maintainer ruling, 18 Dec 2026), Send-To-Owners anti-spam moves to a **Bitcoin miner-fee floor** shipping with `STOV1` activation, retiring the legacy `v0` `0.00000001 MSC` per-recipient burn (active since block `342,650` solely for `v0.12.0.1` compatibility until `STOV1` activates).
- **Opt-in `MSC` roles (never a gate):**
  1. **Undilutable peg-bond option (`FEATURE_PEGGED = 22`):** Issuers of pegged assets may bond any eligible property ([PEG-DESIGN.md](PEG-DESIGN.md) §4.2: "no bond asset is blessed"); `MSC` is a natural fixed-supply choice, merged in `#79` and parked at `NEVER_ACTIVATED_BLOCK`.
  2. **Opt-in operator / escrow / sponsor / oracle bonds:** Verifiable on-chain bonds in `mastercoin-escrow` and `mastercoin-sponsor` provide an anti-Sybil reputational signal (with OG co-bonding/underwriting requiring explicit bond-key delegation signatures + signed `WotAttestation` vouches, conservative exposure caps, and no on-chain slashing yet — [MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md) §2, [COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md) §1.5).
  *(Note: Legacy DEx Type 20 is **not** an MSC-only use — `FEATURE_FREEDEX` [15] has been active on mainnet since block `627,250`, and MetaDEx trades any pair since block `438,500`.)*
- **No price talk, no promises:** The protocol takes no position on `MSC`'s price. The full economic thesis lives in issue `#70`.

---

## Phase 0 — Credible 24.1 Base & Consensus Oracle (In Progress)

1. **Ship `v24.1.0` properly (`#448`).** Guix deterministic builds (`#62`, 13/13 multi-target SHA-256 match at `8daa6a7c695d`) and cross-platform release bundles (`#119`) are landed on `main`.
2. **Stage 0 mainnet replay proof & consensus oracle (`#425`).** Full mainnet replay to tip completed with `0` mismatches against embedded checkpoints ([design/FAST-SYNC-STATE-SNAPSHOT.md](design/FAST-SYNC-STATE-SNAPSHOT.md) §2), and the Rust differential harness (`#449`) is closed.
   - **Active blocker (30 Dec 2026):** Two consensus bug-fix PRs — **`#1061`** (Class B Freeze/Unfreeze payload address decoding) and **`#1062`** (resolving confirmed inputs from block undo data) — have **green CI + 2-of-2 independent QA PASS** and await a full mainnet replay + explicit `@voantony` approval under the consensus bug-fix rule (`#1070`). Landing `#1061` and `#1062` unblocks Stage 0 oracle publication (`#425`) and the first GPG-signed `v24.1.0` release (`#448`).

*(Note: `port/core-v32.1` [CMake baseline `de927bbe`] is a secondary C++ maintenance track, not a Phase 0 gate. The standalone Rust L1 indexer in Phase 5 is the long-term exit from the Bitcoin Core fork tax.)*

---

## Phase 1 — Retire the Dead-Feature Overhang (Complete)

3. **Sentinel cleanup & CI-enforced disposition registry — DONE.**
   - Replaced legacy `999999` placeholders with `NEVER_ACTIVATED_BLOCK` (`INT_MAX`) (`#13`) and enforced mainnet refusal of retired features (`FEATURE_BETTING` [3], `FEATURE_FEES` [9]) in `ActivateFeature()` (`#125`).
   - CI enforces `contrib/mastercoin/tools/feature_gate_inventory.py --check doc/mastercoin/FEATURE-GATES.md` across all **35** gates in `src/omnicore/rules.{h,cpp}` (**20 active** including on-chain activations `FEATURE_FREEDEX` @ `627,250`, `FEATURE_DELEGATEDISSUANCE` @ `702,250`, `FEATURE_NONFUNGIBLE` @ `711,500`; **13 planned** including brace-initialized `PEGGED_FEATURE_BLOCK` and `PRIVATE_TRANSFER_FEATURE_BLOCK`; **2 retired**; `0` unparsed). `FEATURE_SAVINGS`, `FEATURE_RATELIMIT`, and `FEATURE_VOTING` are spec-only with no C++ gate constant yet.

---

## Phase 2 — Non-Custodial Rust & Commerce Rails (Complete)

Zero L1 consensus changes. Verified end-to-end against live `omnicored -regtest` via `contrib/mastercoin/tools/regtest_rust_e2e.py` (9/9 stages) and audited by `contrib/mastercoin/tools/audit_codebase_cohesion.py` (7/7 checks):

4. **Hardened RPC/ZMQ proxy (`mastercoin-proxy`) — DONE.** Implements [OMNILAB-EVAL.md](OMNILAB-EVAL.md) §2(a): constant-time auth, strict JSON-RPC allowlist, canonical re-encoding, rate limits, and zero-retry broadcast validation.
5. **Offline Class C tx builder & wire codec (`mastercoin-wire`, `mastercoin-tx`) — DONE.** Golden-vector parity with `create_payload_tests.cpp` and `script_dust_tests.cpp`, offline P2PKH/P2SH-SegWit signing, BIP-141 vsize modeling, and `--fee-utxo` sponsored sends.
6. **Commerce, issuer, unified `msc1...` & batcher stack — DONE:**
   - Commerce & UX: `mastercoin-escrow`, `mastercoin-channel-escrow`, `mastercoin-sponsor`, `mastercoin-issuer`, `mastercoin-desktop`, `Mastercoin-Qt` Shielded/Commerce tabs, `mastercoin-rail-router`, `mastercoin-badge`.
   - Unified `msc1...` / `smsc1...` addresses (`#943`, `#979`, `#984`, `#1006`, `#1038`) landed across wire, WASM, private-view, and wallets ([UNIFIED-MSC1-ADDRESS-SPEC.md](UNIFIED-MSC1-ADDRESS-SPEC.md)).
   - Permissionless recursive STARK relay `mastercoin-batcher` (`#1018`) and `MCPR1` Proof-of-Reserves L1 anchoring (`#1016`, [L1-ANCHOR-SPEC.md](L1-ANCHOR-SPEC.md)) landed on `main`.
   - 2026 Frontier ADR including Pillar 4 Zcash Hinoki / `ZIP 274` Bonsai (`#1056`, [design/FRONTIER-2026-PLONKY3-RECURSION-AND-BITVM3.md](design/FRONTIER-2026-PLONKY3-RECURSION-AND-BITVM3.md)) landed; pure-`std` SHA-256 Bonsai stateless signer (`#1055` / `#1059`) in review.
7. **Fuzzing & continuous adversarial QA — DONE (ongoing).** Omni libFuzzer targets (`src/test/fuzz/omni_{payload,script,parse_tx}.cpp`), seed corpus generator, and C++ parser hardening (`#117`).

---

## Phase 3 — L1 Protocol Upgrades & Whitepaper Completion (In Progress)

Every mainnet L1 consensus change ships parked at `NEVER_ACTIVATED_BLOCK` on its own feature branch, verified against the Stage 0 consensus oracle, and activates on mainnet only via an explicit `@voantony` height decision:

8. **Steward authority rotation & `FEATURE_AMOUNTBOUNDS` (prerequisite — open).** Replace placeholder steward multisigs via `AUTHORITY_ROTATION_BLOCK` ([authority-rotation.md](authority-rotation.md)), then activate `FEATURE_AMOUNTBOUNDS` (`21`) to close 64-bit range hazards before enabling Send-to-Many or new L1 features.
9. **Quantum-Safe Bitcoin (QSB) spend authorization (`#41`, `#65` — milestone CLOSED).**
   - Core QSB recognition, `qs1...` addressing (`#108`, `#110`), full-script `QSBHash` hardening (`#97`), Qt QSB extensions (`#143`), encrypted `wallet.dat` persistence (`#150`), `mastercoin-pqsb`, and pre-mainnet audit remediation (`#118`) are landed on `main`.
   - **`#65` is CLOSED:** Bitcoin mainnet PQSB-SegWit (`bits80`) spend confirmed in **mainnet block `981,797`** (`4164f23ff8221365...`), following public Signet QSB confirmation in block `336,575` (`3fa3551944847a8d...`). `QSB_BLOCK` and `QSB_ID_V2_BLOCK` remain `NEVER_ACTIVATED_BLOCK` on mainnet; Config A mainnet treasury ceremony and gated Class C sender rule (`#162`) are separate follow-on tracks.
10. **L1 fee friction & approved feature activations — SPECIFIED.**
    - Dust multiplier (`3×` → `1×` policy cleanup) and Native SegWit (`WITNESS_V0_BLOCK`), Taproot (`WITNESS_V1_BLOCK`), and Type 7 Send-to-Many (`FEATURE_SEND_TO_MANY = 19`, gated behind `FEATURE_AMOUNTBOUNDS`) specified in **[design/DUST-MULTIPLIER-AND-FEE-FRICTION.md](design/DUST-MULTIPLIER-AND-FEE-FRICTION.md)**.
    - Approved NFT activations (`FEATURE_NONFUNGIBLE_ISSUER` [18], `FEATURE_NFTS` [20]) remain parked behind dated activation heights (`FEATURE_NONFUNGIBLE` [16] is already active since block `711,500`).
11. **Whitepaper completions ([WHITEPAPER-AUDIT.md](WHITEPAPER-AUDIT.md)):**
    - **Protocol-level pegged currencies (`#38`, `FEATURE_PEGGED = 22`):** C++ Types `57–62`, reserve accounting, 128-bit math, and epoch settlement merged in `#79` (parked at `NEVER_ACTIVATED_BLOCK`); companion pure-`std` `mastercoin-peg-oracle` + mBTC/mUSD regtest E2E in PR `#1058`.
    - **Savings & Rate-Limited Addresses (`#95`, A12-decided specs merged; C++ implementation parked):** [design/REVERSIBLE-SENDS.md](design/REVERSIBLE-SENDS.md) (`FEATURE_SAVINGS = 23`, Types `10`/`11`/`0 v1`) and [design/RATE-LIMITED-ADDRESSES.md](design/RATE-LIMITED-ADDRESSES.md) (`FEATURE_RATELIMIT = 24`, Types `12`/`14`).
    - **Cross-property STO v1 (`FEATURE_STOV1` [10], carrying Discussion `#315` miner-fee floor) & Freeze Notice (`FEATURE_FREEZENOTICE` [14]).**

---

## Phase 4 — Shielded Privacy & Consensus STARK Pool (Core Built — Audit & Pilot Remaining)

12. **Private, low-fee L2 circulation & consensus-enforced STARK pool:**
    - **Signet/prototype federation (`mastercoin-shielded`):** 2-of-3 operator quorum, Triptych + 64-bit Bulletproofs + `ML-KEM-768/X25519`, Tor transport, reorg reserve rollback (`#795`), and audit hardening waves (`#815`, `#855`, `#860`, `#875`) are on `main`. Force-exit limits are explicit: pre-signed `nLockTime` exits protect un-admitted peg-ins only; unilateral BTC exit remains an open gate (`#306`, [design/FORCE-EXIT.md](design/FORCE-EXIT.md)).
    - **Approved mainnet direction — consensus-enforced Plonky3 STARK pool (`#751`):** `mastercoin-stark`, `mastercoin-ledger-core`, `mastercoin-consensus-ffi`, `mastercoin-private-sender`, `mastercoin-private-view`, `mastercoin-wasm`, and `mastercoin-batcher` (`#1018`) are landed on `main`, live on Signet (`signet.mastercoin.org`), and **double-gated OFF on mainnet** (`PRIVATE_TRANSFER_FEATURE_BLOCK = NEVER_ACTIVATED_BLOCK`).
    - **Remaining gates:** External cryptographer audit ([CRYPTOGRAPHER-REVIEW-PACKET-299.md](CRYPTOGRAPHER-REVIEW-PACKET-299.md), `#299`), `#306` unilateral exit bar, and sustained Signet pilot (`#307`, `#751`) before any mainnet activation.

---

## Phase 5 — Real Economy & L1 Independence (In Progress)

13. **First private stablecoin issuer pilot:** `mastercoin-issuer` (`#856`, `#858`) + `mastercoin-proxy` are regtest-verified; pairs managed L1 issuance with shielded retail privacy and time-boxed compliance disclosure (`#307`). Gate: first live issuer pilot.
14. **DEX, trustless multi-chain atomic swaps, unified wallets & zero-tollman perps (`#30`, `#779`, `#806`, `#816`):**
    - **MetaDEx, Easy Exchange & opt-in badges:** 128-bit quote simulator, gasless Type 25 swaps, universal payment URIs (`#787`, `#794`), Easy Exchange (`#797`), and `mastercoin-badge` (`#845`, `#882`) shipped on `main`.
    - **Trustless atomic swaps (`mastercoin-swap`):** Live BTC Signet ↔ Monero Stagenet swap **CLOSED (`#30`)** (audit: [M8-SECURITY-AUDIT.md](M8-SECURITY-AUDIT.md)); multi-chain `EvmAdapter`, `SolanaAdapter`, `Clearinghouse` RFQ, Lightning BOLT-11 submarine swaps, and Tor E2EE `PrivateLink` shipped on `main`; new mainnet swaps gated off pending external audit (`#1069`).
    - **Unified wallet suite (`#806`):** `mastercoin-wire::wallet_import`, `mastercoin-wasm` + Offline Web PWA, MV3 Browser Extension, `mastercoin-mobile-ffi` (iOS/Android), `mastercoin-desktop`, `mastercoin-rail-router`, and `mastercoin-mcp` shipped and hardened on `main`.
    - **Zero-tollman perps (`#816`):** `mastercoin-hyperliquid` (`0` builder fee, dry-run/testnet default) and `mastercoin-perps` (`protocol_fee_bps == 0`, BIP-340 oracle quorum, `MCPP1` solvency anchor) shipped on `main`.
15. **Standalone Rust L1 indexer & Ductor L1 anchoring (`mastercoin-indexer`):** Differential harness (`#449`) closed; Ductor RFC 9162 inclusion verifier, `DCAN` anchor CLI, and `ductor_witness` indexer shipped (`#836`, `#840`, `#842`). Once the Stage 0 consensus oracle lands (`#425`), verify block-for-block parity against unmodified upstream `bitcoind`.

---

## Rust-First Architecture & Standing Gates

- **L1 C++ anchor + 27-crate Rust workspace:** `src/omnicore/` remains the L1 consensus reference through Stage 0 & Phase 3. Under `rust/crates/`, **27 workspace crates** split cleanly into **20 core pure-`std` crates** (zero external `crates.io` deps, with only `mastercoin-shielded` permitted audited RustCrypto `chacha20poly1305` and `argon2` for wallet custody per `#1026`) plus **7 isolated Plonky3-boundary crates** (`mastercoin-stark`, `mastercoin-ledger-core`, `mastercoin-consensus-ffi`, `mastercoin-private-sender`, `mastercoin-private-view`, `mastercoin-batcher`, `mastercoin-wasm`), enforced in CI by `audit_codebase_cohesion.py` and `skeptic_verify.py`.
- **Standing merge & activation gates (`AGENTS.md` / `CONTRIBUTING.md`):**
  - Docs, `contrib/`, `web/`, `mobile/`, `sdk/`, tests, and non-crypto `rust/`: green CI + 1 independent non-author QA PASS.
  - Crypto/fund-safety `rust/`, non-consensus `src/`, `depends/`, and `.github/` CI: green CI + 2-of-2 distinct-lineage QA PASS.
  - L1 consensus rules/fixes (`#1070`), activation height changes (`NEVER_ACTIVATED_BLOCK` → live height), GPG-signed tags/releases, and mainnet funds: **explicit `@voantony` approval only**.
