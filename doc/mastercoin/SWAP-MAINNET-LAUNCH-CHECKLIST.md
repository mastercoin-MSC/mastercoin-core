# Cross-Chain Atomic Swap Mainnet Launch Checklist

> **Status:** Pre-launch operational & audit checklist for `mastercoin-swap` and `contracts/evm/MastercoinXmrEvmSwap.sol`. Zero Bitcoin L1 or Omni v0.12.0.1 consensus changes. Real-money mainnet swaps remain **disabled by default** until every mandatory gate below is signed off.

Related references:
- [MULTICHAIN-XMR-SWAP-SPEC.md](MULTICHAIN-XMR-SWAP-SPEC.md)
- [SWAP-PREFLIGHT-SPEC.md](SWAP-PREFLIGHT-SPEC.md)
- [CRYPTOGRAPHER-REVIEW-PACKET-299.md](CRYPTOGRAPHER-REVIEW-PACKET-299.md)
- [ATTACK-CARDS.md](ATTACK-CARDS.md)
- [CLEARINGHOUSE-AND-PRIVATE-LINK.md](CLEARINGHOUSE-AND-PRIVATE-LINK.md)
- [SECURITY-REVIEW-CHECKLIST.md](SECURITY-REVIEW-CHECKLIST.md)

---

## 1. Rail Tiers & Mainnet Enablement Policy

| Tier | Rails | Default Mainnet State | Gate Required to Enable |
|------|-------|-----------------------|-------------------------|
| **Tier 1** | BTC Taproot / Omni L1 / Shielded `msc1` ↔ Monero | Hard-gated (`--allow-mainnet` off) | Canary caps + Signet/Stagenet soak evidence + 2-of-2 QA + external audit |
| **Tier 2** | EVM (`MastercoinXmrEvmSwap.sol`: ETH / ERC-20) ↔ Monero | Hard-gated (no deployed mainnet pin) | Foundry CI green + immutable bytecode Keccak-256 pin + Sepolia/Arbitrum Sepolia soak + external Solidity audit |
| **Tier 3** | Solana, LTC/BTC Taproot HTLC, Legacy UTXO HTLC (DOGE/BCH/DASH/ZEC), Lightning, Two-Hop Clearinghouse | **Hard-blocked on mainnet** | Separate dedicated spec, live contract/daemon implementation, soak suite, and independent security audit per rail |

---

## 2. Mandatory Canary Caps & Protocol Invariants

Before accepting any real-value swap on Tier 1 or Tier 2:

- **`protocol_fee_bps == 0`:** zero mandatory protocol tolling (users pay only L1/L2 miner or gas fees).
- **Confirmation floors:** `min_btc_confs >= 6` on Bitcoin Mainnet (`>= 1` on Signet/Testnet/Regtest); `min_xmr_confs >= 10` before any settlement or journal secret scrub.
- **No zero-conf, no self-swaps, no duplicate commitments:** enforce distinct depositor/recipient and distinct `claimCommitment != refundCommitment`.
- **Immutable EVM escrow pin:** verify non-empty runtime bytecode, zero EIP-1167 proxy / executable `DELEGATECALL` / `SELFDESTRUCT` opcodes, and exact `keccak256(runtime_code)` match against the audited deployment.
- **Durable recovery state:** persistent `0700`/`0600` disk journal and active watchtower required before funding any leg; never delete secrets prior to the confirmation floor.
- **Network & DNS isolation:** literal numeric loopback (`127.0.0.1` / `[::1]`) only for local daemons; `.onion` and public clearnet endpoints require local Tor `--socks5`.

---

## 3. Pre-Launch Verification & Soak Commands

Run all mock/unit checks first, then live testnet rehearsals with archived JSON evidence:

```sh
# 1. Rust workspace swap suites (use --release for pure-Rust crypto)
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-swap --no-fail-fast
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-desktop --no-fail-fast

# 2. Tier 2 EVM soak runner (mock + live testnet)
python3 contrib/mastercoin/tools/soak_swap_evm.py --mode mock --evidence-out evm_soak_mock.json
python3 contrib/mastercoin/tools/soak_swap_evm.py --mode live \
  --chain-id 421614 \
  --evm-rpc https://<arbitrum-sepolia-rpc> \
  --escrow 0x<deployed-testnet-escrow> \
  --expected-code-keccak256 0x<audited-runtime-keccak256> \
  --evidence-out evm_soak_arb_sepolia.json

# 3. Pre-flight safety checker & codebase cohesion audit
python3 contrib/mastercoin/tools/verify_swap_safety.py --help
python3 contrib/mastercoin/tools/audit_codebase_cohesion.py
```

*(For Tier 1 Signet + Monero Stagenet crash-recovery drills, run `soak_swap_signet_stagenet.py` once PR #1241 lands on `main`, and keep `Foundry (contracts/evm)` CI green on every change to `contracts/evm/**`.)*

---

## 4. External Audit & Sign-Off Gates

1. **Cryptographic protocol audit:** DLEQ proofs, secp256k1↔ed25519 adaptor soundness, Taproot MuSig2/CSV refund script paths, single-use XMR spend-share isolation, and `PrivateLink` replay/timestamp bounds (see [CRYPTOGRAPHER-REVIEW-PACKET-299.md](CRYPTOGRAPHER-REVIEW-PACKET-299.md)).
2. **Smart-contract audit:** `contracts/evm/MastercoinXmrEvmSwap.sol` (`nonReentrant`, `MAX_LOCK_DURATION`, `ecrecover` fixed-nonce verification, `SafeERC20` handling of legacy no-return USDT, blacklist rescue override, fee-on-transfer rejection).
3. **2-of-2 distinct-lineage QA PASS:** required for every PR touching `mastercoin-swap` or `contracts/evm/`.
4. **Live canary rollout (after audits):** explicit maintainer sign-off (`@voantony`), capped swap sizes, active watchtower monitoring, zero unresolved critical/high findings, and verified recovery-only mode (`--recovery-only`) drill.
5. **Re-run checklist after any change** to escrow bytecode, timelock bounds, confirmation floors, or journal schema version.
