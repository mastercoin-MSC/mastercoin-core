<!--
DRAFT REPLACEMENT BODY FOR GITHUB ISSUE #299 (mastercoin-MSC/mastercoin-core#299).
Do NOT apply to GitHub issue #299 until Antony reviews and approves.
Prepared against origin/main commit 7bc93bb2da8410dceded7f0387e8fc46119e0678 (2026-12-27).
-->

Mastercoin Core is a revival of the 2013 Bitcoin token layer with post-quantum signatures, Plonky3 STARK shielded transfers, trustless cross-chain atomic swaps, and L1 quantum-safe vaults.

We are asking independent cryptographers and security researchers for **hostile, code-first review** — not a polite read-through, but concrete attempts to break the cryptography, state machines, and protocol assumptions.

### Start Here: Pinned Cryptographer Review Packet

**[doc/mastercoin/CRYPTOGRAPHER-REVIEW-PACKET-299.md](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/CRYPTOGRAPHER-REVIEW-PACKET-299.md)** (pinned to `origin/main` commit `7bc93bb2da8410dceded7f0387e8fc46119e0678`) gives exact file paths, line ranges, security assumptions, concrete "try to break this" questions, and 2-minute local repro commands.

### Shipped Live Milestones & Architecture Boundary

- **#30 (`CLOSED`) — BTC ↔ XMR Atomic Swap:** Confirmed on public Bitcoin Signet ↔ Monero Stagenet (Taproot BIP-340 Schnorr adaptor key-path claim + 128-round `secp256k1 ↔ Ed25519` DLEQ + BIP-68 CSV refund).
- **#65 (`CLOSED`) — Mainnet BTC-Only QSB Spend:** Confirmed in Bitcoin mainnet block `981,797` (`4164f23ff822136509cba0c4b0dd5d541c2c3d2040d6a549eb1d19ccff3db27a`, `PQSB-SegWit` `bits80`, `0` `OP_RETURN`, plus public Signet `rehearsal56` in block `336,864`). *Caveat:* `bits80` provides ~80-bit classical in-flight mempool resistance (~40-bit Grover query bound) and `153.29` bits at rest; Config A QSB remains the higher-assurance treasury line.
- **Everyday workhorse vs. L1 vault:** Native Mastercoin layer-level PQ (`MCQR` / `WOTS+-SHA256` hash-based signatures + Plonky3 STARK shielded transfers) is the fast, zero-grinding everyday asset workhorse; QSB / PQSB-SegWit / PQB (#65) is the narrower Bitcoin L1 UTXO vault complement where hash-grinding applies only at the L1 vault boundary.
- **Reproduce all live milestones in one read-only command:**
  ```sh
  python3 contrib/mastercoin/tools/verify_milestones.py --live --json
  ```

### Four Bounded Attack Targets

1. **Plonky3 STARK Shielded Transfer Soundness** (`rust/crates/mastercoin-stark/`, `rust/crates/mastercoin-ledger-core/`, `rust/crates/mastercoin-shielded/`): AIR constraints, SAFE Poseidon2 & Fiat-Shamir domain separation, `HidingFriPcs` / `P3A3` recursive verifier parameters, `< p` canonical encoding, nullifier & commitment conservation.
2. **MCQR / WOTS+ Hash-Based PQ Signatures & `SingleUseStore`** (`rust/crates/mastercoin-wire/`): non-normalizing canonical replay keys, WOTS+ / `HashMerkle` leaf-reuse guards, OS-locked WAL integrity, and network/key-rotation domain separation.
3. **Constant-Time & Side-Channel Surface** (`rust/crates/mastercoin-shielded/`, `contrib/mastercoin/tools/check_ct_disasm.py`): `secp256k1` / `X25519` / `ML-KEM-768` secret-bearing paths, `ResponsePacer` slot equalization, and automated ELF `objdump` disassembly checks.
4. **Trustless Atomic Swaps & Quorum-Death Exit (`#306` / `#913` / `#919`)** (`rust/crates/mastercoin-swap/`, `rust/crates/mastercoin-shielded/`, `doc/mastercoin/design/FORCE-EXIT.md`): BIP-340 adaptor / BIP-327 MuSig2 / HTLC timelock ordering and race conditions, plus `#306` unilateral exit assumptions.

### Known Open Gates (Out-of-Scope to Re-Report)

All new mainnet consensus features remain parked at `NEVER_ACTIVATED_BLOCK`. The following are already tracked as open gates:

- **#751** — Live Signet shielded tx execution & milestone closure (Signet rehearsal is live on `signet.mastercoin.org` for testing; mainnet shielded activation remains OFF).
- **#482** — Settlement R1 / SR-2 post-rollback WOTS+ leaf-pin enforcement across bundles.
- **#483** — Settlement R2 L1 deposit value binding to the L1 output.
- **#306** — Quorum-death exit production code beyond the design spec and prototype/test primitives (gate spec in open PR #913).

### Responsible Disclosure & Rules of Engagement

- **Exploitable findings:** Report privately via **GitHub Private Vulnerability Reporting** on this repo or email **`antonyvo@mastercoin.org`** and give us a window to fix before disclosure.
- **Design critiques & non-exploitable findings:** Open a public issue referencing `#299` and the commit SHA tested.
- **Rules of engagement:** Regtest, testnet, and Signet are yours to break. Do not probe Bitcoin mainnet with anyone's assets except your own. Verified findings are credited by name in the repository.
