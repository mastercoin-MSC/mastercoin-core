# Mastercoin Atomic Swap External Audit Brief

This document is the concise, adversarial entry point for independent human
cryptographers, Solidity reviewers, and systems security auditors inspecting
Mastercoin's non-custodial atomic swap stack. It makes no claim that the code
is audited or bug-free.

**Coordinating issue:** [Issue #299 — Call for adversarial review — audit it, break it](https://github.com/mastercoin-MSC/mastercoin-core/issues/299).

---

## 1. Mainnet Status (Read This First)

- **Not cleared for mainnet use.** Mainnet atomic swaps must not be used with
  real funds pending **both**:
  1. an independent external human security audit of the cryptographic,
     escrow, and daemon targets listed in §3, and
  2. a live multi-day testnet/signet/stagenet crash-recovery soak sign-off.
  On `main` today (`7982d59`), the hard code-level mainnet refusal gate is
  **not yet merged** (it is pending open PR `#1069`; see below).
- **What is on `main` today (`7982d59`) vs. open PRs:**
  - Merged on `main`: `rust/crates/mastercoin-desktop/src/swap_bridge.rs`
    hardening against DNS leaks, SSRF, and unsafe quotes (PR #1243), plus the
    core `mastercoin-swap` crate and `MastercoinXmrEvmSwap.sol` escrow.
  - Still **open PRs** (not yet merged on `main`, review their branches
    separately):
    - **PR #1069** — hard mainnet refusal gate until external audit completes.
    - **PR #1244** — `nonReentrant` guard, `MAX_LOCK_DURATION`, and ERC-777 hook
      tests for `MastercoinXmrEvmSwap.sol` (RT-M1).
    - **PR #1258** — desktop `swap_studio.rs` (Cross-Chain Swap Studio,
      preflight safety receipts, recovery health).
    - **PR #1265** — branchless CT hardening in `secp340.rs` / `dleq.rs` plus
      `check_swap_ct_disasm.py` machine-code gate.
    - **PR #1228** — `PrivateLink` authenticated timestamp window and
      fail-closed replay cache (RT-M2).
    - **PR #1240**, **PR #1241**, **PR #1245**, **PR #1266** — durable EVM
      journal/watchtower, soak drill runners, RBF/EIP-1559 fee escalation, and
      RPC quorum guard.
    - **PR #947**, **PR #977**, **PR #1050**, **PR #1051**, **PR #1109**,
      **PR #1202**, **PR #1225** — open red-team hardening PRs against `#299`,
      `#779`, and `#1170`.

Use `python3 contrib/mastercoin/tools/swap_garden_status.py --live-prs` to pull
current GitHub state, head SHAs, CI rollups, and QA verdicts for the full
tracked stack.

---

## 2. Threat Model

Assumptions and adversary capabilities reviewers should attack:

1. **Malicious counterparty (Maker or Taker):** tries to steal funds via
   adaptor-signature extraction + mempool RBF replacement, rogue-key
   cancellation (`P_maker == T`), malformed DLEQ proofs, small-order Ed25519
   points, duplicate/self-swap commitments, or timelock-inversion races across
   Bitcoin, Monero, and EVM chains.
2. **Hostile network / RPC operator:** attempts clearnet IP/DNS leakage
   around Tor v3 `.onion` routing, DNS rebinding / LAN SSRF through the desktop
   bridge, eclipse or stale-timestamp spoofing, fee-on-transfer or
   non-standard ERC-20 return values, codeless escrow addresses, or replayed
   `PrivateLink` envelopes.
3. **Crash / restart & chain reorg:** process dies between locking funds,
   receiving a counterparty signature, revealing a secret, or broadcasting a
   claim/refund; or a 1–5 block Bitcoin reorg / delayed L2 force-inclusion
   window occurs near timelock expiry.
4. **Local key/secret exposure:** timing or branch side channels in scalar
   multiplication, un-scrubbed secrets left in heap strings or journal files,
   permissive file modes on Unix, or XSS sinks in the desktop WebView UI.

Out of scope for this stack: Bitcoin L1 consensus changes (`src/omnicore/` is
untouched) and custodial relayers (protocol fee is strictly `0 bps`).

---

## 3. Primary Audit Targets (On `main`)

| Target | Path | Focus Areas |
| --- | --- | --- |
| BIP-340 / Taproot / Adaptor Crypto | [`secp340.rs`](../../rust/crates/mastercoin-swap/src/secp340.rs) | Pure-Rust `secp256k1` field/scalar math, `mul_g_ct` constant-time behavior, BIP-340 Schnorr & adaptor pre-sign/complete/extract, BIP-341 tweaking, BIP-350 Bech32m encoding, zeroization |
| Cross-Curve DLEQ (`secp256k1 <-> Ed25519`) | [`dleq.rs`](../../rust/crates/mastercoin-swap/src/dleq.rs) | `Mastercoin:CrossCurveDLEQ:v2` transcript domain separation, mandatory context binding, 192-bit adaptor scalar bounds, Ed25519 small-order rejection, CT scalar mult, Windows `BCryptGenRandom` FFI |
| EVM Atomic-Swap Escrow | [`MastercoinXmrEvmSwap.sol`](../../contracts/evm/MastercoinXmrEvmSwap.sol) | `ecrecover` fixed-nonce (`R = G`) secret reveal, `computeSwapId` chain/contract domain binding, dual timelocks `(t0, t1)`, `SafeERC20` handling, fee-on-transfer check, CEI ordering, pending `nonReentrant` / `MAX_LOCK_DURATION` (PR #1244) |
| Private Transport & Identity Pinning | [`private_link.rs`](../../rust/crates/mastercoin-swap/src/private_link.rs) | `TorStrict` / `TorAllTraffic` / `LoopbackOnly` fail-closed routing, `mastercoin://link` checksum & key pinning, ephemeral ECDH + RFC 8439 ChaCha20-Poly1305 AEAD, fixed-bucket padding, replay cache |
| Crash-Safe Persistence | [`journal.rs`](../../rust/crates/mastercoin-swap/src/journal.rs) | `SwapJournal` schema validation, `MAX_JOURNAL_FILE_BYTES` cap, atomic write-fsync-rename, Unix `0600` perms, address-reuse guards, secret zeroization on drop/scrub |
| Direct BTC <-> EVM Swap Engine | [`btc_evm_swap.rs`](../../rust/crates/mastercoin-swap/src/btc_evm_swap.rs) | 2-of-2 MuSig2 Taproot adaptor handshake, 6-conf mainnet floor, `live_confs + safety_blocks < csv_btc_blocks`, 26h post-BTC EVM force-inclusion margin, canonical ERC-20 pinning, bytecode hash pinning |
| Desktop Swap Bridge (PR #1243, merged) | [`swap_bridge.rs`](../../rust/crates/mastercoin-desktop/src/swap_bridge.rs) | Numeric-loopback-only direct connections (no `"localhost"`), fail-closed SOCKS5 for `.onion`/clearnet, zero secret leakage in `/api/v1/swap/list`, zero-fee quote enforcement |
| Desktop Swap Studio (open PR #1258) | *Not on `main` yet* — `rust/crates/mastercoin-desktop/src/swap_studio.rs` | Review on PR #1258 branch once rebased onto `main`: preflight safety receipt rendering and recovery health endpoints |

Supporting specifications and tests:
- [`MULTICHAIN-XMR-SWAP-SPEC.md`](MULTICHAIN-XMR-SWAP-SPEC.md) (check its
  top-of-file implementation errata)
- [`SWAP-PREFLIGHT-SPEC.md`](SWAP-PREFLIGHT-SPEC.md)
- [`CLEARINGHOUSE-AND-PRIVATE-LINK.md`](CLEARINGHOUSE-AND-PRIVATE-LINK.md)
- [`SECURITY-REVIEW-CHECKLIST.md`](SECURITY-REVIEW-CHECKLIST.md)
- [`MastercoinXmrEvmSwap.t.sol`](../../contracts/evm/test/MastercoinXmrEvmSwap.t.sol)
- [`security_hardening.test.mjs`](../../rust/crates/mastercoin-desktop/ui/security_hardening.test.mjs)

### Known Code-Level Inventory Notes on `main`

- **`mastercoin-swap` has 42 `unsafe { ... }` blocks across 10 files** (0
  `unsafe fn`, 0 `unsafe impl`, 0 `unsafe trait`):
  - `write_volatile(..., 0)` zeroization helpers (`secp340.rs`, `dleq.rs`,
    `daemon.rs`, `journal.rs`, `monero_leg.rs`, `private_link.rs`,
    `bin/mastercoin-swap.rs`).
  - `String::as_bytes_mut()` for scrubbing secret/auth buffers before drop
    (`daemon.rs`, `private_link.rs`, `bin/mastercoin-swap.rs`, `btc_rpc.rs`,
    `journal.rs`, `monero_leg.rs`, `live.rs`, `ln_leg.rs`).
  - Windows `BCryptGenRandom` FFI call in `dleq.rs`.
- **Specific finding for reviewers:** [`ln_leg.rs`](../../rust/crates/mastercoin-swap/src/ln_leg.rs)
  (`zeroize_secret_string`, line 987–997) overwrites bytes via plain `*b = 0`
  before `s.clear()` rather than `write_volatile` + `compiler_fence`, so the
  compiler may optimize the wipe away.
- **Zero external crates:** `rust/crates/mastercoin-swap/Cargo.toml` declares
  only local `path = ...` workspace dependencies.

---

## 4. Reproducible Verification Commands

Run from the repository root:

```sh
# 1. Offline swap-garden verifier (unsafe allowlist/ratchet, Cargo deps,
#    desktop UI XSS sinks, EVM contract hardening status, optional CT gate)
python3 contrib/mastercoin/tools/swap_garden_status.py --markdown

# 2. Tool unit tests (stdlib unittest, no pytest required)
python3 -m unittest discover -s contrib/mastercoin/tools/tests -t . -p 'test_*.py' -v

# 3. Repo-wide cohesion & doc-link checks
python3 contrib/mastercoin/tools/check_doc_links.py
python3 contrib/mastercoin/tools/audit_codebase_cohesion.py

# 4. Rust swap + desktop unit and integration tests (release mode recommended)
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-swap -p mastercoin-desktop

# 5. Desktop UI static security hardening tests (Node.js)
node --test rust/crates/mastercoin-desktop/ui/security_hardening.test.mjs

# 6. Solidity adversarial escrow suite (requires Foundry; run inside contracts/evm)
forge test --match-contract MastercoinXmrEvmSwapTest -vvv

# 7. Live GitHub PR-stack readiness table (optional, requires gh auth)
python3 contrib/mastercoin/tools/swap_garden_status.py --live-prs --markdown
```

---

## 5. How to Report Findings

Post reproducible PoCs, failing vectors, or security observations on
[Issue #299](https://github.com/mastercoin-MSC/mastercoin-core/issues/299).
For private coordinated disclosure of exploitable vulnerabilities, follow
[`SECURITY.md`](../../SECURITY.md) rather than posting live exploit steps publicly.
