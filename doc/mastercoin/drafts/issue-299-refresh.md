<!--
DRAFT REPLACEMENT BODY FOR GITHUB ISSUE #299 (mastercoin-MSC/mastercoin-core#299).
Do NOT apply to GitHub issue #299 until Antony reviews and approves.
Prepared against origin/main commit fdfd082 (2026-12-29).
-->

Mastercoin Core is a revival of the 2013 Bitcoin token layer with post-quantum signatures, Plonky3 STARK shielded transfers, trustless cross-chain atomic swaps, and L1 quantum-safe vaults.

We are asking independent cryptographers and security researchers for **hostile, code-first review** — not a polite read-through, but concrete attempts to break the cryptography, state machines, and protocol assumptions.

### Start Here: Pinned Cryptographer Review Packet

**[doc/mastercoin/CRYPTOGRAPHER-REVIEW-PACKET-299.md](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/CRYPTOGRAPHER-REVIEW-PACKET-299.md)** (pinned to `origin/main` commit `fdfd082`, with exact `p3-security-0.8.0` mathematical security bounds and our hardening ledger) gives exact file paths, honest caveats (including 96-bit Pollard Kangaroo DLP margin on 192-bit cross-curve DLEQ scalars, exact Plonky3 FRI classical/Johnson/Grover bounds, and live `BTC ↔ XMR` `agg_internal_xonly` 0-conf RBF disclosure), concrete "try to break this" questions, and 2-minute local repro commands.

### Shipped Live Milestones & Architecture Boundary

- **#30 (`CLOSED`) — BTC ↔ XMR Atomic Swap:** Confirmed on public Bitcoin Signet ↔ Monero Stagenet (Taproot BIP-340 Schnorr adaptor key-path claim + 128-round `secp256k1 ↔ Ed25519` DLEQ + BIP-68 CSV refund).
- **#65 (`CLOSED`) — Mainnet BTC-Only QSB Spend:** Confirmed in Bitcoin mainnet block `981,797` (`4164f23ff822136509cba0c4b0dd5d541c2c3d2040d6a549eb1d19ccff3db27a`, `PQSB-SegWit` `bits80`, `0` `OP_RETURN`, plus public Signet `rehearsal56` in block `336,864`). *Caveat:* `bits80` provides ~80-bit classical in-flight mempool resistance (~39.7-bit Grover query bound) and `153.29` bits at rest; Config A QSB remains the higher-assurance treasury line.
- **Everyday workhorse vs. L1 vault:** Native Mastercoin layer-level PQ (`MCQR` / `WOTS+-SHA256` hash-based signatures + Plonky3 STARK shielded transfers) is the fast, zero-grinding everyday asset workhorse; QSB / PQSB-SegWit / PQB (#65) is the narrower Bitcoin L1 UTXO vault complement where hash-grinding applies only at the L1 vault boundary.
- **Reproduce all live milestones in one read-only command:**
  ```sh
  python3 contrib/mastercoin/tools/verify_milestones.py --live --json
  ```

### Five Bounded Attack Targets (Ordered by Maintainer Risk Priority)

1. **Priority 1 — Breakage During Cross-Chain Swaps** (`rust/crates/mastercoin-swap/`): BIP-327 MuSig2 Taproot adaptors (`BTC ↔ Arbitrum USDT/USDC`), 128-round `secp256k1 ↔ Ed25519` DLEQ (`BTC ↔ XMR`), Omni Class C / P2SH CLTV legs, `mastercoin-preflight` false-green bypasses, ERC-20/Arbitrum delayed-inbox races, and crash-recovery journal stranding.
2. **Priority 2 — Breakage When Redeeming L2 Tokens / Exiting Shielding** (`rust/crates/mastercoin-ledger-core/`, `mastercoin-consensus-ffi/`, `mastercoin-private-sender/`, `mastercoin-shielded/`, `src/omnicore/privatetransfer.cpp`): L1 Plonky3 `Unshield` 2/3 exit reserve & terminal full-tree drain, `MCSR1` seed-only recovery, C++↔Rust `mcpt_rollback` / `isAddressFrozen` edges, `#306` segregated vault rotation/CPFP exit at high fees, L1-exit vs in-pool swap double-spend races, and BIP-67 `m-of-n` peg-out flushing.
3. **Priority 3 — Privacy Breakages (Protocol, Network & Side-Channel)** (`rust/crates/mastercoin-shielded/`, `mastercoin-batcher/`, `mastercoin-badge/`, `contrib/mastercoin/tools/check_ct_disasm.py`): Triptych/surjection ring anonymity, `subaddress.rs` (`ML-KEM-768 + X25519` + classical `C_i` scan tag), `MCPM2`/`MCSR1`/witness-size/batcher metadata correlation, `denom.rs` + `ResponsePacer` timing, Tor/SOCKS5 isolation, `mastercoin-badge` ZK scope unlinkability, and constant-time `objdump` disassembly checks.
4. **Plonky3 STARK Soundness & Recursive Batching** (`rust/crates/mastercoin-stark/`): `TransferAir` / `BatchTransferAir` constraints, SAFE Poseidon2 & Fiat-Shamir domain separation, `HidingFriPcs` / `P3A3` recursive verifier cross-binding, and `< p` canonical encoding.
5. **MCQR / WOTS+ Hash-Based PQ Signatures & `SingleUseStore`** (`rust/crates/mastercoin-wire/`): non-normalizing canonical replay keys, WOTS+ / `HashMerkle` leaf-reuse guards, OS-locked WAL integrity, and network/key-rotation domain separation.

### Known Parked / In-Flight Items (Already Tracked — Critiques of Existing Code/Specs Still Welcome)

All new mainnet consensus features remain parked at `NEVER_ACTIVATED_BLOCK`. The following are already tracked as open gates (note `#483` and `#878` are closed; remaining open hardening PRs are `#947`, `#969`, and `#977`):

- **#751** — Live Signet shielded tx execution & milestone closure (Signet rehearsal is live on `signet.mastercoin.org` for testing; mainnet shielded activation remains OFF).
- **#482** — Remaining cross-bundle WOTS+ post-rollback leaf-pin enforcement gate (`#932`; signer-side leaf pinning landed in `#1033`).
- **#306** — Quorum-death exit production code beyond the design spec and prototype/test primitives (gate spec in open PR `#913`; sync RPCs in `#880`).

### Responsible Disclosure & Rules of Engagement

- **Exploitable findings:** Report privately via **GitHub Private Vulnerability Reporting** on this repo or email **`antonyvo@mastercoin.org`** and give us a window to fix before disclosure.
- **Design critiques & non-exploitable findings:** Open a public issue referencing `#299` and the commit SHA tested.
- **Rules of engagement:** Regtest, testnet, and Signet are yours to break. Do not probe Bitcoin mainnet with anyone's assets except your own. Verified findings are credited by name in the repository.
