# Mastercoin Cross-Chain Atomic Swap Pre-Flight Safety Specification

> **Status:** Design & verification specification for off-chain wallet, CLI, and daemon pre-flight verifiers (`mastercoin-swap`, `verify_swap_safety.py`, desktop/mobile/browser wallets). Zero Bitcoin L1 or Omni v0.12.0.1 consensus changes.

## 1. Purpose

Non-custodial cross-chain atomic swaps settle directly on Bitcoin L1 without custodians, bridges, or protocol tolls (`protocol_fee_bps == 0`). Because funding transactions are irreversible once mined, every Mastercoin swap client MUST evaluate a deterministic, fail-closed pre-flight safety checklist before signing **any** `ERC20.approve()`, EVM escrow `lock()`, Bitcoin Taproot funding transaction, or UTXO HTLC funding transaction.

This specification defines the canonical fail-closed safety invariants shared across:
- **BTC Taproot <-> EVM (`btc_evm`)** — Arbitrum, Ethereum, Base, Optimism, Polygon, and Sepolia ERC-20/native escrows (`rust/crates/mastercoin-swap`).
- **BTC <-> UTXO (`btc_utxo`)** — Bitcoin, Litecoin (`P2WSH`), and Dogecoin (`P2SH`) dual-secret HTLC swaps.
- **BTC <-> Monero (`btc_xmr`)** — Two-phase non-malleable SegWit funding with DLEQ-verified adaptor signatures.

---

## 2. Mandatory Fail-Closed Invariants

### 2.1 Zero Protocol Toll (`SWAP-INV-01`)
- `protocol_fee_bps` MUST equal `0`.
- Mastercoin imposes zero mandatory protocol tolling or MSC fee gating on atomic swaps; participants pay only underlying L1/L2 miner/validator gas.

### 2.2 Exact Integer Atomic Amounts (`SWAP-INV-02`)
- `btc_amount_sats` and `counter_amount_atomic` MUST be strictly positive exact integers (`> 0`).
- Floating-point numbers, booleans, negative values, and string-encoded scientific notation MUST be rejected.

### 2.3 Confirmation Floor & Zero-Conf Prohibition (`SWAP-INV-03`)
- `btc_min_confs == 0` MUST be rejected on **all** networks (prevents RBF double-spend theft during secret revelation on the counter-chain).
- On **Bitcoin Mainnet**, `btc_min_confs` MUST be `>= 6`.
- On Testnet, Signet, and Regtest, `btc_min_confs` MUST be `>= 1`.

### 2.4 Taproot & Adaptor Rogue-Key / Key-Doubling Guard (`SWAP-INV-04`)
Every x-only secp256k1 public key (`maker_xonly_pubkey`, `taker_xonly_pubkey`, `adaptor_point_t`) MUST:
1. Be exactly 32 bytes (64 hex chars), non-zero, and strictly less than the secp256k1 field prime:
   $$p = \text{0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F}$$
2. Satisfy pairwise distinctness to prevent MuSig2/adaptor rogue-key and single-party key-doubling (`P_agg = 2P`) attacks:
   - `maker_xonly_pubkey != taker_xonly_pubkey`
   - `maker_xonly_pubkey != adaptor_point_t`
   - `taker_xonly_pubkey != adaptor_point_t`

### 2.5 Non-Tautological EVM Escrow Bytecode Pin (`SWAP-INV-05`)
For `btc_evm` swaps, **both** the Alice/depositor side (before `ERC20.approve()` and `lock()`) and the Bob/counterparty side (before funding Bitcoin) MUST verify live on-chain `eth_getCode(escrow_contract_address, "latest")`:
1. `expected_escrow_code_hash` MUST be a 32-byte non-zero Keccak-256 hash and MUST NOT equal the empty EOA hash:
   $$\text{keccak256}(\emptyset) = \text{c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470}$$
2. `observed_escrow_code_hash` MUST be obtained independently from on-chain state (or explicitly supplied by an external observer) and MUST NEVER be silently copied from `expected_escrow_code_hash` when omitted.
3. On **Mainnet**, omitting `observed_escrow_code_hash` (or passing `observed_evm_state = None`) MUST fail closed (`UNSAFE_TO_SIGN`).
4. `observed_escrow_code_hash` MUST NOT equal `keccak256("")` (rejects EOAs and `SELFDESTRUCT`ed contracts) and MUST equal `expected_escrow_code_hash` byte-for-byte.

### 2.6 Asymmetric Timelock Safety Margin (`SWAP-INV-06`)
The party that locks funds **first** MUST always hold a strictly longer refund timeout than the party that locks **second**, leaving a minimum **7,200-second (2-hour / ~12 Bitcoin blocks)** claim buffer so the first-locking party can observe the revealed secret and confirm their claim before the counter-chain refunds:

| Rail | Chain Block Time | Mainnet BTC Floor | Required Safety Margin |
| :--- | :--- | :--- | :--- |
| Bitcoin (`btc`) | 600 s | `btc_timelock_blocks >= 24` | `>= 7,200 s` (12 BTC blocks) |
| Litecoin (`ltc`) | 150 s | `btc_timelock_blocks >= 24` | `>= 7,200 s` (48 LTC blocks) |
| Dogecoin (`doge`) | 60 s | `btc_timelock_blocks >= 24` | `>= 7,200 s` (120 DOGE blocks) |
| EVM (`btc_evm`) | wall-clock seconds | `btc_timelock_blocks >= 24` | `>= 7,200 s` |
| Monero (`btc_xmr`) | 120 s | 2-phase non-malleable funding | refund presig before broadcast |

- If `btc_locks_first == true`: `(btc_timelock_blocks * 600) - counter_timelock_secs >= 7200`.
- If `btc_locks_first == false`: `counter_timelock_secs - (btc_timelock_blocks * 600) >= 7200`.

### 2.7 Gas & L1 Calldata Headroom (`SWAP-INV-07`)
- On L2 EVM rollups such as Arbitrum One, L1 calldata spikes can push `ERC20.approve()` above 100,000 gas; signers MUST apply `gas_limit.max(100_000)` rather than hardcoding a low gas ceiling.

---

## 3. Canonical Reference Vectors

### 3.1 Valid Mainnet `btc_evm` Pre-Flight Sheet (`SAFE_TO_SIGN`)
```json
{
  "rail": "btc_evm",
  "network": "mainnet",
  "protocol_fee_bps": 0,
  "btc_amount_sats": 100000,
  "counter_amount_atomic": 95000000,
  "btc_min_confs": 6,
  "maker_xonly_pubkey": "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
  "taker_xonly_pubkey": "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
  "adaptor_point_t": "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
  "btc_timelock_blocks": 36,
  "evm_timelock_secs": 10800,
  "btc_locks_first": true,
  "escrow_contract_address": "0x1234567890abcdef1234567890abcdef12345678",
  "expected_escrow_code_hash": "1111111111111111111111111111111111111111111111111111111111111111",
  "observed_escrow_code_hash": "1111111111111111111111111111111111111111111111111111111111111111"
}
```

### 3.2 Mandatory Rejection Cases (`UNSAFE_TO_SIGN`)
1. Omitting `observed_escrow_code_hash` on `mainnet` -> **REJECT** (`SWAP-INV-05`).
2. `observed_escrow_code_hash == c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470` -> **REJECT** (EOA / empty bytecode, `SWAP-INV-05`).
3. `adaptor_point_t == maker_xonly_pubkey` or `maker_xonly_pubkey >= SECP256K1_P` -> **REJECT** (`SWAP-INV-04`).
4. `btc_min_confs < 6` on `mainnet` or `btc_min_confs == 0` on any network -> **REJECT** (`SWAP-INV-03`).
5. `btc_locks_first == true` with `btc_timelock_blocks = 36` (21,600 s) and `evm_timelock_secs = 20000` (margin 1,600 s < 7,200 s) -> **REJECT** (`SWAP-INV-06`).
6. `protocol_fee_bps > 0` -> **REJECT** (`SWAP-INV-01`).

---

## 4. Related Specifications
- [MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md) — L1 consensus and protocol boundary rules.
- [REVIVAL-ROADMAP.md](REVIVAL-ROADMAP.md) — Multi-chain swap & wallet rollout status.
