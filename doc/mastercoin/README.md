# Mastercoin Protocol & Architecture Documentation

> **60-Second Front Door:** Start with **[MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md)** (canonical v2 architecture) and **[REVIVAL-ROADMAP.md](REVIVAL-ROADMAP.md)** (Phase 0–5 live status & gates). All L1 consensus extensions stay parked at `NEVER_ACTIVATED_BLOCK` on mainnet until verified against the Stage 0 replay oracle and explicitly activated.

---

## 1. Start Here (Users & New Contributors)

| Doc | Purpose | Status |
|---|---|---|
| [MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md) | Canonical v2 protocol spec: L1/L2/Dual placement, `MSC` `#1` economics, feature-gate & tx-type registries. | Canonical |
| [REVIVAL-ROADMAP.md](REVIVAL-ROADMAP.md) | Phase 0–5 execution roadmap, Executive Status Matrix, and standing merge/activation gates. | Live |
| [ADDRESS-FORMATS.md](ADDRESS-FORMATS.md) | Quick reference for every prefix (`1...`/`3...`, `qs1...`, `msc1...`/`smsc1...`, `mscp1...`). | Canonical |
| [DESKTOP-AND-QUANTUM-GUIDE.md](DESKTOP-AND-QUANTUM-GUIDE.md) | User guide for `Mastercoin-Qt` (Quantum, Shielded, Commerce, 0-download Light Mode) & `mastercoin-desktop`. | Active |
| [ISSUER-QUICKSTART.md](ISSUER-QUICKSTART.md) | Issue a token, send it, and verify balances on Signet or Regtest. | Active |
| [SIGNET-PQ-TRY-IT.md](SIGNET-PQ-TRY-IT.md) | 2-minute Signet try-it (`signet_pq_try_it.py`) for PQ shielded transfers (`smsc1...` / `smscp1...`, #751). | Active |
| [COST-MODEL.md](COST-MODEL.md) | Transfer cost model vs. Ethereum L1 gas, anchored to Bitcoin as settlement clock (sizes in [FEES.md](FEES.md)). | Active |
| [MOBILE-WALLET-DESIGN.md](MOBILE-WALLET-DESIGN.md) | iOS/Android wallet architecture (Flutter + `mastercoin-mobile-ffi`, hybrid-PQ shielded & QSB). | Active |
| [WALLET-KEY-ROLLOVER-SPEC.md](WALLET-KEY-ROLLOVER-SPEC.md) | Key rollover / wallet migration spec: exposure inspect, Send All + BTC sweep, unsigned PSBT, wipe. | Active |
| [FIRST-PR.md](FIRST-PR.md) | Contributor quickstart: ship a first PR in 30 minutes in the `std`-only Rust workspace. | Active |
| [DISCUSSIONS-RFC-V2-SPEC.md](DISCUSSIONS-RFC-V2-SPEC.md) | Pinned GitHub Discussions "Start Here / RFC on the v2 Spec" prompt pack. | Reference |
| [assets/README.md](assets/README.md) | Official Mastercoin brand and SVG/PNG logo assets. | Active |

---

## 2. Node Operators & Fast Sync

| Doc | Purpose | Status |
|---|---|---|
| [OPERATOR-CONFIG.md](OPERATOR-CONFIG.md) | Machine-verified inventory of all 17 C++ `-omni*` flags & 76 Rust config fields with MCP redaction parity. | CI-checked |
| [FEATURE-GATES.md](FEATURE-GATES.md) | Machine-verified inventory of all 35 `src/omnicore/rules.{h,cpp}` gates (20 active, 13 planned, 2 retired). | CI-checked |
| [INDEXER-WITH-ELECTRS.md](INDEXER-WITH-ELECTRS.md) | Run `mastercoin-indexer` alongside `electrs` off one Bitcoin node for wallet queries & reorg safety. | Active |
| [design/FAST-SYNC-STATE-SNAPSHOT.md](design/FAST-SYNC-STATE-SNAPSHOT.md) | Verified state snapshot & fast fresh sync design (#425); Phase 2 notes in [design/FAST-SYNC-PHASE2-NOTES.md](design/FAST-SYNC-PHASE2-NOTES.md). | Design |
| [state-backup.md](state-backup.md) | Backing up and restoring the Omni LevelDB state database safely. | Active |
| [reproducible-build.md](reproducible-build.md) | Guix deterministic multi-target build guide (`guix-8daa6a7c695d-SHA256SUMS` 13/13 verified). | Active |
| [RELEASE-READINESS.md](RELEASE-READINESS.md) | First 24.1 release readiness checklist; see also [release/24.1-RELEASE-CHECKLIST.md](release/24.1-RELEASE-CHECKLIST.md), [release/24.1-ORACLE-VERIFICATION.md](release/24.1-ORACLE-VERIFICATION.md), [release/24.1-CHANGELOG-DRAFT.md](release/24.1-CHANGELOG-DRAFT.md). | Prep |
| [QT5-HOMEBREW-PLAN.md](QT5-HOMEBREW-PLAN.md) | Plan to clear the 19 May 2027 Homebrew `qt@5` removal deadline via `depends/` Qt 5.15.5. | Planned |
| [BDK-INTEGRATION.md](BDK-INTEGRATION.md) | Building Class C Mastercoin transactions with `bdk_wallet` (`TxOrdering::Custom`) & sender/STM caveats. | Active |
| [DUCTOR-ADOPTION.md](DUCTOR-ADOPTION.md) | Adopted Ductor RFC 9162 log proofs, `DCAN` L1 anchors, and config/gate inventory parity tooling. | Active |
| [L1-ANCHOR-SPEC.md](L1-ANCHOR-SPEC.md) | Bitcoin L1 `OP_RETURN` anchor formats (`MCPP1` perps solvency, `MCPR1` PoR, `DCAN` witness batches). | Active |
| [fuzzing-omni.md](fuzzing-omni.md) | C++ libFuzzer (`omni_{payload,script,parse_tx}`) and differential fuzzing guide. | Active |

---

## 3. L1 Protocol Specs & Whitepaper Completions (Phase 3)

| Doc | Purpose | Status |
|---|---|---|
| [WHITEPAPER-AUDIT.md](WHITEPAPER-AUDIT.md) | Source-level audit of all 10 capabilities in *The Second Bitcoin Whitepaper* against `src/omnicore/`. | Canonical |
| [authority-rotation.md](authority-rotation.md) | Height-gated steward key rotation (`AUTHORITY_ROTATION_BLOCK`) for activations, deactivations, and alerts. | Planned (Gated) |
| [design/DUST-MULTIPLIER-AND-FEE-FRICTION.md](design/DUST-MULTIPLIER-AND-FEE-FRICTION.md) | Phase 3 Item 10 spec: `3×` vs. `1×` dust lockup, `WITNESS_V0`/`V1` & Type 7 SendToMany fee friction, migration path. | Spec |
| [PEG-DESIGN.md](PEG-DESIGN.md) | Protocol pegged currencies (`FEATURE_PEGGED = 22`, Types `57–62`, bonded redemption); see [PEG-REDTEAM.md](PEG-REDTEAM.md), [PEG-PRIOR-ART.md](PEG-PRIOR-ART.md). | Built (Gated) |
| [design/REVERSIBLE-SENDS.md](design/REVERSIBLE-SENDS.md) | A12-decided Savings Addresses & Guardian-Reversible Sends (`FEATURE_SAVINGS = 23`, Types `10`, `11`, `0 v1`). | Spec (Decided) |
| [design/RATE-LIMITED-ADDRESSES.md](design/RATE-LIMITED-ADDRESSES.md) | A12-decided Rolling-Window Rate-Limited Addresses (`FEATURE_RATELIMIT = 24`, Types `12`, `14`; redirect stub at [RATE-LIMITED-ADDRESSES.md](RATE-LIMITED-ADDRESSES.md)). | Spec (Decided) |
| [DAC-VOTING-DESIGN.md](DAC-VOTING-DESIGN.md) | Token-holder voting: Tier 1 `AnyData` (`MCVT` v1) + gasless/ZK ballots, optional Tier 2 (`FEATURE_VOTING = 25`, Types `80–82`). | Spec |
| [FEES.md](FEES.md) | Modeled BIP-141 vsize & miner-fee tables generated by `contrib/mastercoin/size.py`. | Reference |
| [FEATURE-GATE-PARSER-FIX-SPEC.md](FEATURE-GATE-PARSER-FIX-SPEC.md) | F-1 fix spec for brace-initialized gate parsing in `feature_gate_inventory.py`. | Implemented |

---

## 4. Privacy, Shielded Pool & Post-Quantum (`msc1...`, Plonky3, QSB, Bonsai)

| Doc | Purpose | Status |
|---|---|---|
| [UNIFIED-MSC1-ADDRESS-SPEC.md](UNIFIED-MSC1-ADDRESS-SPEC.md) | Canonical unified `msc1...` / `smsc1...` Bech32m address format across shielded and private-transfer rails. | Shipped |
| [CROSS-RAIL-MSC1-ROUTING-SPEC.md](CROSS-RAIL-MSC1-ROUTING-SPEC.md) | Auto-shield routing into unified `msc1...` destinations across wallet/swap rails. | Spec |
| [STARK-PRIVATE-TRANSFER-SPEC.md](STARK-PRIVATE-TRANSFER-SPEC.md) | Frozen Slice A Plonky3 STARK private transfer spec (`FEATURE_PRIVATE_TRANSFER = 26`, Signet active / Mainnet parked). | Built (Signet) |
| [STARK-BATCHING-DESIGN.md](STARK-BATCHING-DESIGN.md) | Recursive Plonky3 STARK proof batching & `mastercoin-batcher` permissionless relay design. | Built (Signet) |
| [design/LEDGER-CORE-SPEC.md](design/LEDGER-CORE-SPEC.md) | Frozen Slice A v2 frictionless transfer ledger spec ([design/LEDGER-SLICE-B-NOTES.md](design/LEDGER-SLICE-B-NOTES.md)). | Built (Signet) |
| [design/SHIELDED-CONSENSUS-POOL.md](design/SHIELDED-CONSENSUS-POOL.md) | Consensus-enforced shielded pool for Mastercoin-native assets (replaces federation for mainnet path). | Design |
| [design/FRONTIER-2026-PLONKY3-RECURSION-AND-BITVM3.md](design/FRONTIER-2026-PLONKY3-RECURSION-AND-BITVM3.md) | ADR evaluating Plonky3 recursion, BitVM3/PQ-hybrid vaults, BIP-360/361, and Zcash Hinoki / `ZIP 274` Bonsai (#1055/#1056). | Active ADR |
| [PRIVACY-FOUNDATION.md](PRIVACY-FOUNDATION.md) | Hybrid-PQ shielded architecture (`ML-KEM-768 + X25519`, Bulletproofs, Triptych, programmable disclosure; federation is Signet/prototype-only). | Built (Signet) |
| [PRIVACY-OPERATOR-VISIBILITY.md](PRIVACY-OPERATOR-VISIBILITY.md) | Audit of shielded-pool, checkpoint-signer, and bridge-operator visibility with minimisation design. | Active |
| [PRIVACY-EDGE-CORRELATION.md](PRIVACY-EDGE-CORRELATION.md) | Peg-in / peg-out amount and timing edge-correlation mitigations (buckets, queues, decoys). | Draft |
| [MEMBERSHIP-PROOF-UPGRADE-SPEC.md](MEMBERSHIP-PROOF-UPGRADE-SPEC.md) | Upgrade path from sampled Triptych rings to full-set membership proofs. | Draft |
| [design/FORCE-EXIT.md](design/FORCE-EXIT.md) | Unilateral force-exit design for shielded BTC / federation pool (#306); evidence in [evidence/306-HOLDER-HARM-INVENTORY.md](evidence/306-HOLDER-HARM-INVENTORY.md), [evidence/306-SUPERSESSION-DRILL.md](evidence/306-SUPERSESSION-DRILL.md). | Open Gate |
| [QSB-ADOPTION.md](QSB-ADOPTION.md) | Quantum-Safe Bitcoin (`QSB_BLOCK`, `QSB_ID_V2_BLOCK`) bare-script spend authorization & `qs1...` addressing. | Built (Gated) |
| [PQSB-SEGWIT-DESIGN.md](PQSB-SEGWIT-DESIGN.md) | PQSB-SegWit (`mastercoin-pqsb`) clean-room design & Gate 2 profile; see [PQSB-PROTOTYPE-MILESTONE.md](PQSB-PROTOTYPE-MILESTONE.md), [PQSB-SIGNET-REHEARSAL-65.md](PQSB-SIGNET-REHEARSAL-65.md). | Shipped (#65) |
| [QSB-SIGNET-MILESTONE-65.md](QSB-SIGNET-MILESTONE-65.md) | #65 QSB Signet execution & verification runbook; companion guides [QSB-MAINNET-RUN.md](QSB-MAINNET-RUN.md), [SIGNET-QSB-PRIVACY-PLAYBOOK.md](SIGNET-QSB-PRIVACY-PLAYBOOK.md). | Verified (#65) |
| [QSB-V2-GRIND-REDUCTION.md](QSB-V2-GRIND-REDUCTION.md) | QSB grind-cost reduction & v2 profile analysis (PQB & PQSB). | Analysis |
| [PQB-USE-CASE.md](PQB-USE-CASE.md) | Outsourced GPU grinding paid in Grind Credits; operator guides [PQB-PROVIDER-GUIDE.md](PQB-PROVIDER-GUIDE.md), [PQB-VAULT-OWNER-GUIDE.md](PQB-VAULT-OWNER-GUIDE.md). | Active |
| [REMOTE-PROVING-AND-GRINDING.md](REMOTE-PROVING-AND-GRINDING.md) | Light-client remote proving & shield-then-grind design notes with safety guardrails (#287). | Design |
| [HASH-ONLY-CRYPTO-RESILIENCE.md](HASH-ONLY-CRYPTO-RESILIENCE.md) | Post-algebraic hash-only survival architecture (`WOTS+-SHA256`, `HashMerkle`, `MCQR` recovery, quantum hygiene). | Active |
| [DESIGN.md](DESIGN.md) | Early L2 shielded design notes; companions [LAYER-NOTE.md](LAYER-NOTE.md), [POC-MEASUREMENTS.md](POC-MEASUREMENTS.md). | Background |

---

## 5. Commerce, Atomic Swaps & Bridges

| Doc | Purpose | Status |
|---|---|---|
| [COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md) | Non-custodial 2-of-3/3-of-5 BIP-67 escrow (`mastercoin-escrow`), WoT, gasless sponsor, opt-in `MSC` bonds. | Shipped |
| [ARBITER-SURETY-CHANNEL-ESCROW-SPEC.md](ARBITER-SURETY-CHANNEL-ESCROW-SPEC.md) | Certified/insured arbiter surety checks & Taproot/PSBT milestone channel escrow (`mastercoin-channel-escrow`). | Shipped |
| [FREEBAY-MARKETPLACE-SPEC.md](FREEBAY-MARKETPLACE-SPEC.md) | Decentralized P2P marketplace protocol specification built on escrow & WoT primitives. | Spec |
| [MSC-BADGES-AND-FORUMS.md](MSC-BADGES-AND-FORUMS.md) | Opt-in tiered `MSC` ownership badges & blind E2EE L2 discussion forums (`mastercoin-badge`). | Shipped |
| [CLEARINGHOUSE-AND-PRIVATE-LINK.md](CLEARINGHOUSE-AND-PRIVATE-LINK.md) | Zero-custodian multi-rail swap clearinghouse & Tor `mastercoin://link` E2EE private linking (`mastercoin-swap`). | Shipped |
| [MULTICHAIN-XMR-SWAP-SPEC.md](MULTICHAIN-XMR-SWAP-SPEC.md) | Universal 3-adapter (`Bitcoin`, `EVM`, `Solana`) trustless Monero atomic swap spec. | Shipped |
| [MULTI-RAIL-INTENT-ROUTER-SPEC.md](MULTI-RAIL-INTENT-ROUTER-SPEC.md) | Trustless multi-rail wallet & any-to-any intent router (`mastercoin-rail-router`). | Shipped |
| [SWAP-PREFLIGHT-SPEC.md](SWAP-PREFLIGHT-SPEC.md) | Cross-chain atomic swap pre-flight safety checks and invariant matrix. | Active |
| [PRIVATE-PERPS-DESIGN.md](PRIVATE-PERPS-DESIGN.md) | Zero-tollman perpetuals (`mastercoin-perps` & `mastercoin-hyperliquid`, `protocol_fee_bps == 0`, `MCPP1` solvency). | Built |
| [L2-CONDITIONAL-CONTRACTS.md](L2-CONDITIONAL-CONTRACTS.md) | Oracle-blind L2 Adaptor-Signature DLCs superseding retired L1 Type 40 (historical sketch: [BETS-CFDS.md](BETS-CFDS.md)). | Spec |
| [BITVM-BRIDGE.md](BITVM-BRIDGE.md) | `1-of-N` trust-minimized BitVM bridge design; companions [BITVM-WATCHER-DESIGN.md](BITVM-WATCHER-DESIGN.md), [BITVM-IMPLEMENTATION-STATUS.md](BITVM-IMPLEMENTATION-STATUS.md), [design/PQ-HYBRID-BITVM-VAULT.md](design/PQ-HYBRID-BITVM-VAULT.md). | Prototype |
| [design/BATCHED-SETTLEMENT.md](design/BATCHED-SETTLEMENT.md) | Batched Bitcoin L1 settlement architecture & composition with shielded pool, sponsors, and BitVM (#381). | Design |

---

## 6. Security Audits, Verifications & Archive

| Doc | Purpose | Status |
|---|---|---|
| [VERIFY-MILESTONES.md](VERIFY-MILESTONES.md) | 2-minute zero-dep verification pack (`verify_milestones.py`) for #30 (swap), #65 (QSB), and #751 (Signet STARK). | Active |
| [COHESION-AUDIT.md](COHESION-AUDIT.md) | Seven-dimension codebase consistency & zero-dep boundary audit (#384, enforced by `audit_codebase_cohesion.py`). | CI-checked |
| [SECURITY-REVIEW-CHECKLIST.md](SECURITY-REVIEW-CHECKLIST.md) | Contributor adversarial QA checklist, 12 Omni pitfalls, and negative-test rules. | Active |
| [CRYPTOGRAPHER-REVIEW-PACKET-299.md](CRYPTOGRAPHER-REVIEW-PACKET-299.md) | Independent external cryptographer review packet for Plonky3 STARK / shielded pool (#299). | In Review |
| [PRIVACY-HARDENING-AUDIT.md](PRIVACY-HARDENING-AUDIT.md) | Adversarial cryptography and operator-quorum audit checklist for `mastercoin-shielded`. | Active |
| [M8-SECURITY-AUDIT.md](M8-SECURITY-AUDIT.md) | Cryptographic audit of `mastercoin-swap` Schnorr adaptors and 128-round cross-curve DLEQ proofs. | Completed |
| [OMNILAB-EVAL.md](OMNILAB-EVAL.md) | OmniLab / OmniBOLT evaluation & proxy/tx-builder requirements (retained at canonical path for code/config refs). | Reference |
| [archive/README.md](archive/README.md) | Archived point-in-time external evaluations (including [archive/TRADELAYER-EVAL.md](archive/TRADELAYER-EVAL.md)). | Archive |

**Independent QA & Retrospective Records (`rereview/` & `reports/`):**
- Wave audits: [CODE-WAVE-20261214.md](rereview/CODE-WAVE-20261214.md), [DOCS-WAVE-20261214.md](rereview/DOCS-WAVE-20261214.md), [RETRO-AUDIT-20261218-MERGES.md](rereview/RETRO-AUDIT-20261218-MERGES.md), [RETRO-AUDIT-20261219-MERGES.md](rereview/RETRO-AUDIT-20261219-MERGES.md)
- PR verdicts & packs: [516-QA-PACK.md](rereview/516-QA-PACK.md), [SETTLEMENT-340-FIX-AUDIT.md](rereview/SETTLEMENT-340-FIX-AUDIT.md), [VERDICT-446.md](rereview/VERDICT-446.md), [VERDICT-447.md](rereview/VERDICT-447.md), [VERDICT-459.md](rereview/VERDICT-459.md), [REVERDICT-446-447.md](rereview/REVERDICT-446-447.md), [REVERDICT2-446-447.md](rereview/REVERDICT2-446-447.md), [REVERDICT-459.md](rereview/REVERDICT-459.md), [shielded-tests-rootcause-345-391-413.md](rereview/shielded-tests-rootcause-345-391-413.md)
- Triage & drafts: [reports/PR-TRIAGE-2026-12-26.md](reports/PR-TRIAGE-2026-12-26.md), [drafts/COVENANTS-PQ-VAULT-CASE-STUDY.md](drafts/COVENANTS-PQ-VAULT-CASE-STUDY.md), [drafts/issue-299-refresh.md](drafts/issue-299-refresh.md), [drafts/issue-38-bvbfan-reply.md](drafts/issue-38-bvbfan-reply.md)
