# Zero-Custodian Cross-Chain Clearinghouse & Private Linking (`mastercoin-swap`)

> [!WARNING]
> **EXPERIMENTAL & UNAUDITED SOFTWARE — TESTERS WANTED!**
> All cross-chain atomic swap modules (`BTC ↔ XMR`, `EVM / Arbitrum USDT`, `Solana`, `Lightning`, `LTC`, `DOGE/BCH/DASH`, `Omni L1`, and `Shielded`) and `MastercoinXmrEvmSwap.sol` are **experimental** and have **NOT** undergone an independent external cryptographic or Solidity audit yet.
> - **Test on testnets first** (Bitcoin Signet ↔ Monero Stagenet, Arbitrum Sepolia, Solana Devnet) and **never risk mainnet funds you cannot afford to lose**.
> - **Help us harden this:** if you run a testnet swap, crash-recovery rehearsal, or security review, please share logs, edge cases, or bug reports at [mastercoin-MSC/mastercoin-core/issues](https://github.com/mastercoin-MSC/mastercoin-core/issues).

> **Implementation status (26 Dec 2026 — honest `main` vs. open PR boundary):**
> - **Merged on `main`:** `mastercoin-swap` core (`dleq.rs` 128-round `secp256k1 ↔ ed25519` DLEQ, `secp340.rs`, `taproot_leg.rs`, `omni_leg.rs`, `omni_p2sh_leg.rs`, `shielded_leg.rs`, `monero_leg.rs`, `utxo_leg.rs` Litecoin P2TR, `btc_rpc.rs`, `journal.rs` atomic `0600` persistence, `live.rs`, `daemon.rs`, `watchtower.rs`, `easy_exchange.rs`), `contracts/evm/MastercoinXmrEvmSwap.sol`, plus all Issue [#779](https://github.com/mastercoin-MSC/mastercoin-core/issues/779) multichain PRs:
>   - **PR [#780](https://github.com/mastercoin-MSC/mastercoin-core/pull/780)** (merged) — `EvmAdapter` Slice 3 (zero-dep RLP, EIP-1559 ECDSA signer, Solidity ABI, JSON-RPC; **live-proven on Public Ethereum Sepolia ↔ Public Monero Stagenet**).
>   - **PR [#781](https://github.com/mastercoin-MSC/mastercoin-core/pull/781)** (merged) — `SolanaAdapter` (`SOL` + SPL `USDC`/`USDT`, native same-curve Ed25519 fixed-`R` reveal).
>   - **PR [#782](https://github.com/mastercoin-MSC/mastercoin-core/pull/782)** (merged) — `LightningSwapLeg` (zero-dep BOLT-11 parser/builder + LND/CLN hold-invoice submarine swaps).
>   - **PR [#783](https://github.com/mastercoin-MSC/mastercoin-core/pull/783)** (merged) — `LegacyUtxoHtlcLeg` (`DOGE`, `BCH`, `DASH`; `ZEC-t` intentionally fails closed pending ZIP-244 sighash).
>   - **PR [#786](https://github.com/mastercoin-MSC/mastercoin-core/pull/786)** (merged) — Zero-Custodian Cross-Chain Clearinghouse & Decentralized RFQ Engine (`src/clearinghouse.rs`, BIP-340 signed quotes, 1-hop & 2-hop privacy routing, HTTP/Tor server).
>   - **PR [#788](https://github.com/mastercoin-MSC/mastercoin-core/pull/788)** (merged) — Fail-Closed Private Linking (`src/private_link.rs`, `PrivacyTransportPolicy`, `mastercoin://link?...` URI, RFC 8439 ChaCha20-Poly1305 + ephemeral `secp256k1` ECDH + fixed-bucket padding, encrypted loopback HTTP reverse-tunnel, and 4 CLI commands).
> - **Open, CI-green PRs awaiting review/merge:**
>   - **PR [#873](https://github.com/mastercoin-MSC/mastercoin-core/pull/873)** — Crypto/leg/RPC/journal security audit hardening (incl. symmetric taker rogue-key collapse guard).
>   - **PR [#879](https://github.com/mastercoin-MSC/mastercoin-core/pull/879)** — Live `BTC ↔ XMR` daemon/CLI execution (`POST /swap/fund_btc`, `POST /swap/claim_presig`, `quote`, `watchtower`) and Desktop live swap bridge.
>   - **PR [#885](https://github.com/mastercoin-MSC/mastercoin-core/pull/885)** — Direct 1-hop same-curve `BTC Taproot ↔ Arbitrum USDT` engine, USDT-safe zero-reset `approve`, L2 gas pricing, and escrow bytecode pin.
>   - **PR [#810](https://github.com/mastercoin-MSC/mastercoin-core/pull/810)** & draft **PR [#762](https://github.com/mastercoin-MSC/mastercoin-core/pull/762)** — Mainnet Omni P2SH-CLTV & live Omni/MSC ↔ XMR driver.
>
> All code across `rust/crates/mastercoin-swap/` is **100% `std`-only Rust with zero external `crates.io` dependencies** and **zero `src/` L1 consensus changes**. Nothing activates on mainnet without independent human security review and maintainer sign-off.

---

## 1. Real-World Use Cases

Mastercoin v2 separates **canonical L1 settlement** (Bitcoin + Mastercoin properties) from **trustless cross-chain clearing and private transport**:

1. **Zero-Custodian Cross-Chain Clearinghouse (No CEX, No Bridge Multisig):**
   Swap directly between Bitcoin, Mastercoin L1 properties (`MSC`, `USDT`, Smart Properties), Mastercoin Shielded assets (`sBTC`, `sMSC`, `sUSDT`), Monero (`XMR`), EVM chains (Ethereum, Arbitrum, Base, Optimism, Polygon `ETH`/`USDT`/`USDC`/`DAI`/`WBTC`), Solana (`SOL`, SPL `USDC`/`USDT`), Bitcoin Lightning (`LN-BTC`), and legacy UTXO chains (`DOGE`, `BCH`, `DASH`, `ZEC-t`) — with zero custodians, zero wrapped bridge honeypots, and zero protocol fees.
2. **Privacy-Preserving 2-Hop Settlement (`Chain A → XMR / Shielded Mastercoin → Chain B`):**
   Route value across chains through a privacy hub (`XMR` or Mastercoin Shielded) using strictly staggered timelocks so on-chain graphs on Chain A and Chain B are cryptographically unlinked while every hop remains atomic.
3. **Fail-Closed Private Protocol Linking (`mastercoin://link?...`):**
   Link wallets, dApps, desktop clients, merchant systems, or AI agents into any Mastercoin daemon (`ClearinghouseServer`, `MakerSwapServer`, or Shielded Pool) with **zero clearnet IP/DNS leaks**, pinned `secp256k1` server identity keys (preventing MITM/phishing), ephemeral ECDH + ChaCha20-Poly1305 AEAD, and fixed-bucket traffic padding (`512 B` .. `128 KiB`).
4. **Sovereign Liquidity Provision Behind Tor:**
   Anyone running a node at home can expose a Maker or Clearinghouse behind a Tor v3 `.onion` hidden service using `private-link-serve` — no public IP address, no clearnet DNS, no KYC, and no central coordinator.

---

## 2. End-to-End Architecture

```mermaid
flowchart LR
    Client["Wallet / CLI / Agent\n(PrivateLinkClient)"]
    Tor["Tor SOCKS5 Proxy\n(ATYP=0x03, Zero OS DNS)\nTorStrict Fail-Closed"]
    PL["PrivateLinkServer\n(Ephemeral secp256k1 ECDH +\nRFC 8439 ChaCha20-Poly1305 +\nFixed-Bucket Padding +\nPost-AEAD Replay Cache)"]
    CH["Local Loopback Daemon\n127.0.0.1 Only (SSRF Guard)\nClearinghouse / Maker / Shielded"]
    L1["Bitcoin / Mastercoin L1\n& Shielded Pool"]
    XMR["Monero (XMR)\n2-of-2 Stealth Hub"]
    Chains["External Rails\nEVM / Solana / LN /\nDOGE / BCH / DASH / ZEC-t"]

    Client -->|"mastercoin://link?...\n(Pinned pk + SHA-256 cs)"| Tor
    Tor -->|"Encrypted Padded\nPOST /private/rpc"| PL
    PL -->|"LoopbackOnly\nHTTP Tunnel"| CH
    CH --> L1
    CH --> XMR
    CH --> Chains
```

---

## 3. Supported Settlement Rails & Mechanisms

| Rail / Ecosystem | Module | Settlement Primitive | Status (25 Dec 2026) |
|---|---|---|---|
| **Bitcoin L1 (`BTC`)** | `taproot_leg.rs`, `live.rs` | BIP-340 Schnorr adaptor + BIP-341 Taproot + BIP-68 CSV dual-key refund | **Merged on `main`** ([#232](https://github.com/mastercoin-MSC/mastercoin-core/pull/232), [#30](https://github.com/mastercoin-MSC/mastercoin-core/issues/30) closed; Signet ↔ Stagenet proven) |
| **Mastercoin / Omni L1 (`MSC`, `USDT`, `#N`)** | `omni_leg.rs`, `omni_p2sh_leg.rs` | Class C Omni funding + Taproot/P2SH-CLTV atomic settlement | **Merged on `main`** (Track B live driver in draft [#762](https://github.com/mastercoin-MSC/mastercoin-core/pull/762)) |
| **Mastercoin Shielded (`sBTC`, `sMSC`, `sUSDT`, `#N`)** | `shielded_leg.rs` | Cross-curve shielded lock + 2-party in-pool Shielded DEX | **Merged on `main`** (signet/prototype pool) |
| **Monero (`XMR`)** | `monero_leg.rs`, `dleq.rs` | 2-of-2 additive Ed25519 stealth lock + 128-round `secp256k1 ↔ ed25519` DLEQ + `monero-wallet-rpc` sweep | **Merged on `main`** (Stagenet live-proven with Signet & Sepolia) |
| **EVM (`ETH`, Arbitrum, Base, OP, Polygon `ETH`/`ERC-20`)** | `adapter/evm.rs`, `MastercoinXmrEvmSwap.sol` | `ecrecover(0, 27, GX, mulmod(s, GX, N))` (~3,000 gas) + `(t0, t1)` dual timelocks + zero-dep RLP/EIP-1559/ABI | **Merged on `main`** ([#753](https://github.com/mastercoin-MSC/mastercoin-core/pull/753), [#780](https://github.com/mastercoin-MSC/mastercoin-core/pull/780) Sepolia ↔ Stagenet proven); direct 1-hop BTC ↔ Arb USDT in [#885](https://github.com/mastercoin-MSC/mastercoin-core/pull/885) (experimental, unaudited) |
| **Solana (`SOL`, SPL `USDC`/`USDT`)** | `adapter/solana.rs` | Native same-curve Ed25519 `Ed25519SigVerify` fixed-`R = G` reveal + `(t0, t1)` PDA escrow | **Merged on `main`** ([#781](https://github.com/mastercoin-MSC/mastercoin-core/pull/781); experimental, needs audited program deployment) |
| **Bitcoin Lightning (`LN-BTC`)** | `lightning_leg.rs` | Zero-dep BOLT-11 parser/builder + LND/CLN hold-invoice submarine swaps | **Merged on `main`** ([#782](https://github.com/mastercoin-MSC/mastercoin-core/pull/782); experimental, testnet rehearsal wanted) |
| **Legacy UTXO (`DOGE`, `BCH`, `DASH`, `ZEC-t`)** | `legacy_utxo_leg.rs` | Chain-parameterized P2SH SHA-256 HTLC + CLTV timeout refund (`ZEC-t` fails closed pending ZIP-244) | **Merged on `main`** ([#783](https://github.com/mastercoin-MSC/mastercoin-core/pull/783); experimental, testnet rehearsal wanted) |
| **Clearinghouse RFQ & 2-Hop Router** | `clearinghouse.rs` | BIP-340 signed quotes, multi-rail orderbook, 1-hop & 2-hop privacy routing, HTTP/Tor server | **Merged on `main`** ([#786](https://github.com/mastercoin-MSC/mastercoin-core/pull/786); experimental) |
| **Private Linking (`mastercoin://link`)** | `private_link.rs`, `mastercoin-swap` CLI | Fail-closed Tor (`TorStrict`), pinned `pk` + checksum URI, RFC 8439 ChaCha20-Poly1305 E2EE, fixed-bucket padding, loopback HTTP tunnel | **Merged on `main`** ([#788](https://github.com/mastercoin-MSC/mastercoin-core/pull/788); experimental) |

---

## 4. Private Linking Specification (`mastercoin://link` — PR #788)

### 4.1 Self-Authenticating Connect URI Format

```text
mastercoin://link?ep=<host:port>&pk=<64-hex-xonly-secp256k1>&net=<mainnet|signet|regtest>&caps=<csv>&mode=<tor-strict|loopback-only>&cs=<8-hex-sha256>
```

- **`ep`**: Peer endpoint (`<56-char-v3-base32>.onion:<port>` for `tor-strict`, or `127.0.0.1:<port>` / `[::1]:<port>` for `loopback-only`).
- **`pk`**: Server's pinned 32-byte BIP-340 x-only `secp256k1` identity public key (normalized to even Y). Prevents MITM, fake-peer substitution, and DNS spoofing.
- **`net`**: Network domain (`mainnet`, `signet`, or `regtest`), bound directly into session key derivation and AEAD AAD so cross-network replay is impossible.
- **`caps`**: Comma-separated advertised capabilities (e.g. `clearinghouse,swap,private-transfer`).
- **`mode`**: Strictly cross-validated against `ep` — a `tor-strict` URI pointing to a clearnet IP or hostname is rejected at parse time.
- **`cs`**: 4-byte domain-separated checksum `SHA256("Mastercoin:PrivateLinkURI:v1:" || ep || 0x00 || pk || 0x00 || net || 0x00 || caps || 0x00 || mode)[0..4]`.

### 4.2 Cryptographic & Network Privacy Invariants

1. **Fail-Closed `PrivacyTransportPolicy`**:
   - `TorStrict`: permits **only** validated 56-character Tor v3 `.onion` targets via SOCKS5 `ATYP = 0x03` (zero local OS DNS resolution). Refuses clearnet IPs, clearnet hostnames, v2 `.onion`, and unapproved loopback targets.
   - `TorAllTraffic`: routes every remote target through SOCKS5 (never direct TCP).
   - `LoopbackOnly`: refuses all non-loopback targets (used for local daemons and enforced on `PrivateLinkServer`'s upstream HTTP tunnel to prevent SSRF/open-proxy abuse).
2. **RFC 8439 ChaCha20-Poly1305 AEAD + Ephemeral `secp256k1` ECDH**:
   - Verified against the official **RFC 8439 Section 2.8.2 Known-Answer Test Vector** with constant-time 16-byte MAC comparison.
   - Fresh ephemeral `secp256k1` keypair + 12-byte random nonce per request; separate domain-separated `req_key` and `resp_key`; response nonce is `req_nonce ^ 0xff`.
   - All temporary keys, shared secrets, and padded plaintext buffers are scrubbed using volatile writes + `SeqCst` compiler fence.
3. **Fixed-Bucket Traffic Padding**:
   - Every plaintext request and response is length-prefixed and padded to a fixed power-of-two bucket (`512 B`, `4 KiB`, `16 KiB`, `64 KiB`, or `128 KiB`), hiding operation types and payload sizes from passive traffic analysis.
4. **Post-AEAD Bounded Replay Cache**:
   - `SHA256(eph_pub_33 || nonce_12)` is inserted into a bounded FIFO replay cache (`4,096` entries) **only after** AEAD decryption succeeds — blocking both envelope replay (`409 Conflict`) and unauthenticated cache-eviction DoS.

---

## 5. Operator & User CLI Quickstart

Build `mastercoin-swap` offline (zero external dependencies):

```sh
cargo build --release -p mastercoin-swap --manifest-path rust/Cargo.toml
```

### 5.1 Verify Tor Stream Isolation & Fail-Closed `.onion` Blocking (on `main`)

```sh
./rust/target/release/mastercoin-swap privacy-check --socks5 127.0.0.1:9050
```

### 5.2 Link Any Local Mastercoin Daemon Privately Over Tor + E2EE (PR #788)

1. **Start your local Mastercoin daemon strictly on loopback** (e.g. `maker-serve`, `ClearinghouseServer`, or Shielded Pool on `127.0.0.1:18800`):

```sh
./rust/target/release/mastercoin-swap maker-serve \
  --bind 127.0.0.1:18800 \
  --network signet --xmr-network stagenet \
  --btc-sats 100000 --xmr-piconero 500000000000 \
  --journal-dir ~/.mastercoin-swap/journal
```

2. **Wrap it behind `private-link-serve`** (expose `127.0.0.1:18900` via your Tor Hidden Service `HiddenServicePort 18900 127.0.0.1:18900`):

```sh
./rust/target/release/mastercoin-swap private-link-serve \
  --bind 127.0.0.1:18900 \
  --upstream-http 127.0.0.1:18800 \
  --key-file ~/.mastercoin-swap/private_link.key \
  --advertised-endpoint "<56-char-v3-onion>.onion:18900" \
  --network signet \
  --caps clearinghouse,swap,private-transfer \
  --mode tor-strict
```

This prints your self-authenticating `mastercoin://link?...` URI and persists the peer key with `0600` permissions.

3. **Verify a peer's link URI before connecting**:

```sh
./rust/target/release/mastercoin-swap private-link-verify \
  --uri "mastercoin://link?ep=...&pk=...&net=signet&caps=...&mode=tor-strict&cs=..." \
  --socks5 127.0.0.1:9050
```

4. **Send an encrypted, padded, peer-pinned request over Tor**:

```sh
./rust/target/release/mastercoin-swap private-link-call \
  --uri "mastercoin://link?ep=...&pk=...&net=signet&caps=...&mode=tor-strict&cs=..." \
  --socks5 127.0.0.1:9050 \
  --method GET \
  --path /swap/quote
```

### 5.3 Crash Recovery & Timeout Refunds (on `main`)

```sh
# Inspect all persisted swaps and phases
./rust/target/release/mastercoin-swap list-swaps --journal-dir ~/.mastercoin-swap/journal

# Resume after restart (extracts adaptor secret from confirmed Taproot claim & sweeps XMR)
./rust/target/release/mastercoin-swap resume \
  --journal-dir ~/.mastercoin-swap/journal \
  --swap-id <64-hex-swap-id> \
  --btc-rpc 127.0.0.1:38332 --btc-auth user:pass \
  --xmr-rpc 127.0.0.1:38083 --socks5 127.0.0.1:9050

# Execute BIP-68 CSV timeout refund if counterparty aborts
./rust/target/release/mastercoin-swap refund \
  --journal-dir ~/.mastercoin-swap/journal \
  --swap-id <64-hex-swap-id> \
  --btc-rpc 127.0.0.1:38332 --btc-auth user:pass
```

---

## 6. Verified Live Public Testnet Proofs

### 6.1 Public Ethereum Sepolia ↔ Public Monero Stagenet (25 Dec 2026 — PR #780 / Issue #779)

Executed end-to-end with the zero-dependency Rust `EvmAdapter` against the live immutable `MastercoinXmrEvmSwap.sol` contract deployed on Ethereum Sepolia (`chain_id = 11155111`) and `monerod 0.18.5.5` + `monero-wallet-rpc` on Monero Stagenet:

- **Contract**: [`0xA97e902FC5152d40dA7d8d019A6c68fB7B120eD0`](https://sepolia.etherscan.io/address/0xA97e902FC5152d40dA7d8d019A6c68fB7B120eD0) (deploy tx [`0xc809bb89...dc0f`](https://sepolia.etherscan.io/tx/0xc809bb895b2d06c6ee0af8245e6fcbb13d72d2868a7b66b8af9da35ee690dc0f))
- **Swap 1 — Happy-Path Claim & XMR Sweep** (`swapId = 0xd5c3e45bcf4ea53a4fbf57d6a98b39725ba35cad9efa9f29eb7d88d9c66c412c`):
  - Sepolia `lock()` (`0.005 ETH`, finalized at PoS `safe` block `12,408,112`): [`0x739d3865...8dcf`](https://sepolia.etherscan.io/tx/0x739d3865261572f11444b8cab2dd2b9921cfcd9925cf35040fe68080fe7d8dcf)
  - Monero Stagenet 2-of-2 lock (`0.005 XMR`): [`5f06ad03...e604`](https://stagenet.xmrchain.net/tx/5f06ad035fe143292a6923bc7b9f2602ece97d14b2382cf3c73510b5513ee604)
  - Sepolia `setReady()`: [`0xcc80c383...e03c`](https://sepolia.etherscan.io/tx/0xcc80c3833e12c5af383e70cc0383af313b0c62b11d58e4ea1a190b5d73b4e03c)
  - Sepolia `claim(s_b)` (real EVM `ecrecover` precompile `0x01`): [`0xef654474...9870`](https://sepolia.etherscan.io/tx/0xef654474d6c58a9b2e00e438f1d8cee59c2ec9927b7d79da1538b9fe833c9870)
  - Monero Stagenet sweep (via O(1) `revealedSecret(swapId)` → `(s_a + s_b) mod L_ed` → 10-block unlock → `sweep_all`): [`775321a0...e0aa`](https://stagenet.xmrchain.net/tx/775321a04819bbacb9efd214a19eb684516f64051e3386542705c01e965ae0aa)
- **Swap 2 — Early-Abort Refund Path** (`swapId = 0xa50666f002157272f5bc5bf9e1aada169fe44308c01d2ac849e292a4defbf2cd`):
  - Sepolia `lock()` (`0.002 ETH`): [`0x703fe771...635b`](https://sepolia.etherscan.io/tx/0x703fe7716ac9400619dc290483c0542235df2fc17a5f9dce520ff9fbd234635b)
  - Sepolia `refund(s_a)` (`ecrecover` precompile `0x01` + verified O(1) `revealedSecret` recovery of `s_a`): [`0x4a856688...0819`](https://sepolia.etherscan.io/tx/0x4a85668860e0af47474cd5f394ffa790a41f176b38428a43345251bd0b180819)

### 6.2 Public Bitcoin Signet & Regtest ↔ Public Monero Stagenet (13–19 Dec 2026 — PR #232 / Issue #30)

- **Bitcoin Regtest ↔ Monero Stagenet (PR #232, merged on `main`)**:
  - Monero Stagenet lock: [`0e24d5e8...20d0`](https://stagenet.xmrchain.net/tx/0e24d5e8ed2cb7e5f3954cd0be999431570504369de47dc3ea6b223c40e220d0)
  - Monero Stagenet witness-extracted sweep: [`f874488c...b8e0`](https://stagenet.xmrchain.net/tx/f874488cfd728b4469e31943b8fa0b4c6843144e84d8f7df968c1e54375eb8e0)
- **Public Bitcoin Signet ↔ Monero Stagenet (Issue #30 closed)**:
  - Signet P2TR Lock (`20,000 sats` → `tb1p3uygclnky8qzu8rwvghts5525fg3y8areer5sc6h90l2e3zhjcnqpd86cu`): [`4f804166...813e`](https://mempool.space/signet/tx/4f804166bffa4b7b5471fb5ce5733f43a91fd9579dfaecaaee3eba181302813e)

---

## 7. Related Documentation

- **[MULTICHAIN-XMR-SWAP-SPEC.md](MULTICHAIN-XMR-SWAP-SPEC.md)** — Full cryptographic & Solidity/Anchor specification for `CounterpartySettlementAdapter`, `EvmAdapter`, `SolanaAdapter`, and `BitcoinAdapter`.
- **[M8-SECURITY-AUDIT.md](M8-SECURITY-AUDIT.md)** — Cryptographic audit checklist for `mastercoin-swap`.
- **[PRIVACY-FOUNDATION.md](PRIVACY-FOUNDATION.md)** — Mastercoin Shielded Layer privacy architecture and `mscp1...` / `msc1...` address model.
