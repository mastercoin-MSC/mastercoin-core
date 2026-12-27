# Unified `msc1...` Bech32m Address Specification

- **Status:** Normative Design Spec (Pre-Mainnet Clean Break — Ready for Bounded Implementation)
- **Maintainer Decision:** Antony Vo, 27 Dec 2026
- **Supersedes:** Separate user-facing `mscp1...` / `tmscp1...` / `smscp1...` / `rmscp1...` and `mscq1...` prefixes; open PR `#923` (`docs/recommend-mscp1-default`)
- **Audit Baseline:** `mastercoin-MSC/mastercoin-core` `origin/main` @ `fe10149c3b`
- **Mainnet Activation Gate:** Unchanged — shielded private transfers remain parked at `NEVER_ACTIVATED_BLOCK` behind `#306` and outside review. This spec changes **string address encoding only**; on-chain consensus (`src/omnicore/privatetransfer.cpp`, `mastercoin-ledger-core`, `mastercoin-consensus-ffi`) operates strictly on raw 32-byte digests and requires **zero consensus or WAL changes**.

---

## 1. Executive Decision & Scope

Mastercoin exposes **exactly one unified Bech32m address prefix family** to users, wallets, CLIs, URIs, and APIs:

| Network | Bech32m HRP | User-Facing Prefix | Payload `network_id` | Notes |
| --- | --- | --- | --- | --- |
| **Mainnet** | `msc` | `msc1...` | `0x00` | Production (shielded rail parked behind `#306` / `NEVER_ACTIVATED_BLOCK`) |
| **Testnet** | `tmsc` | `tmsc1...` | `0x01` | Shares `tmsc` HRP with Signet; strictly separated by payload `network_id` (§3.2) |
| **Signet** | `tmsc` | `tmsc1...` | `0x02` | Shares `tmsc` HRP with Testnet; strictly separated by payload `network_id` (§3.2) |
| **Regtest** | `rmsc` | `rmsc1...` | `0x03` | Verified existing convention across `mastercoin-shielded`, `mastercoin-desktop`, `Mastercoin-Qt`, `mastercoin-wire` |

**Hard rules:**
1. **No separate user-facing `mscp1...`, `tmscp1...`, `smscp1...`, `rmscp1...`, `mscq1...`, `tmscq1...`, `rmscq1...`, `smsc1...`, `mscs1...`, `mscpinv1...`, or `msc1:` prefixes.** All legacy prefixes are deleted cleanly pre-mainnet with zero backwards-compatibility shims.
2. **Versioned payload inside one HRP:** Receiver capabilities (`v0` compact Plonky3 STARK shielded receiver; `v1` default unified Shielded + Post-Quantum MCQR receiver) are selected by an explicit leading `version: u8` byte inside the canonical BIP-350 Bech32m payload — never by proliferating HRPs.
3. **Cross-network burn prevention (PR `#757` B-2 preserved):** Because `mastercoin-stark`'s `H_pk` domain-separates on `LedgerNetwork` (`Testnet != Signet`), folding Signet and Testnet onto a shared `tmsc` HRP without an inner network discriminator would reintroduce the B-2 cross-network burn bug. Byte `1` of every compact `v0`/`v1` payload therefore carries `network_id: u8` (`0x00..=0x03`) with a **bijective HRP ↔ `network_id` check** so every one of the 12 ordered cross-network pairs — including Testnet ↔ Signet — fails closed with `WrongNetwork` / `InvalidNetworkBinding`.

### 1.1 Explicitly Out-of-Scope Prefixes (Unchanged)

The following formats are **not** Mastercoin shielded/PQ user receiving addresses and remain untouched:

- **Bitcoin / Omni L1 addresses:** Base58Check (`1...`, `3...`, `m...`, `n...`, `2...`) and BIP-173/350 Bitcoin witness (`bc1q...`, `bc1p...`, `tb1q...`, `tb1p...`, `bcrt1q...`, `bcrt1p...`), including `#65` PQSB-SegWit P2SH-P2WSH vaults (`3...` / `2...`).
- **Config A QSB bare-script identifiers:** `qs1...` / `qst1...` / `qsrt1...` (`src/key_io.cpp`, `mastercoin-wire/src/qsb.rs`, BIP-173 Bech32 `const=1`) and `qsb1...` / `qsbt1...` / `qsbrt1...` payment codes (gated behind `QSB_BLOCK` / `NEVER_ACTIVATED_BLOCK`).
- **Secret wallet recovery codes:** `mscseed1...` (`mastercoin-shielded/src/wallet_store.rs`) — private key backup format, never a receiving address.
- **Protocol / transport tags:** 48-byte Bitcoin L1 `OP_RETURN` checkpoint magic `"MSC1"` (`0x4d534331`) and animated multi-frame QR framing `MSCQR:<i/N>:<chunk>` (QR transport wrapper, unrelated to `mscq1`).

---

## 2. Full `origin/main` Audit (`fe10149c3b`)

Every address HRP, Bech32/Bech32m codec, and validation path currently on `origin/main` was audited across Rust crates, WebAssembly / browser clients, C++ / Qt, Python tools, and docs.

### 2.1 Codec & HRP Audit Matrix

| Surface / File | Current HRPs / Prefixes | Checksum & Wire Format on `main` | Audit Finding / Required Action |
| --- | --- | --- | --- |
| `rust/crates/mastercoin-wire/src/address.rs` | `bc`, `tb`, `bcrt` + Base58Check | BIP-173 Bech32 (v0) & BIP-350 Bech32m (v1), `<= 90` chars | Bitcoin L1 only. Unchanged. |
| `rust/crates/mastercoin-wire/src/qsb.rs` | `qs`, `qst`, `qsrt` | BIP-173 Bech32 (`const = 1`), v0 + 20B `Hash160(script)` | Config A QSB L1 only. Unchanged. |
| `rust/crates/mastercoin-wire/src/pq_hash.rs` | None (`AnyData` `"MCQR"` `0x01 \|\| scheme \|\| pq_root(32)`) | Binary `OP_RETURN` / `AnyData` (`McqrScheme`: `0x01`, `0x02`, `0x03`; non-zero 32B `pq_root`) | Reuse `McqrScheme` + non-zero `pq_root` invariant directly inside `v1` unified `msc1...` addresses. |
| `rust/crates/mastercoin-wire/src/uri.rs` | `mscp1`/`tmscp1`/`smscp1`/`rmscp1`, `msc1`/`tmsc1`/`rmsc1`, `qs1`/`qst1`/`qsrt1`, L1 | `validate_stark_bech32m_address` (BIP-350 Bech32m for `mscp*`); **`validate_hybrid_shielded_address` runs BIP-350 Bech32m polymod on 2,011-char `msc1...`** | **BUG ROOT CAUSE (breaks `wasm_smoke.mjs` CI on `main`)**: commit `1bd09398f7` added Bech32m polymod to `validate_hybrid_shielded_address`, but `mastercoin-shielded` emits 4-byte SHA-256d/SHA3-256 checksums, NOT Bech32m polymod. Delete `mscp*` branch; delegate compact `msc1`/`tmsc1`/`rmsc1` to `unified_addr::decode_unified_address` and transitional 2,011–2,013 char pool strings to canonical 4-byte hash-checksum verification. |
| `rust/crates/mastercoin-stark/src/address.rs` & `src/lib.rs` | `mscp`, `tmscp`, `smscp`, `rmscp` | True BIP-350 Bech32m (`0x2bc8_30a3`), `0x00 \|\| pk_hash(32)` (33B → 64/65 chars) | **Replace entirely** with delegation to `mastercoin-wire::unified_addr` (`msc`, `tmsc`, `rmsc` + `network_id` byte in payload, `v0` = 34B → 65/66 chars). Delete `mscp`/`tmscp`/`smscp`/`rmscp` constants and tests; keep B-2 12-pair cross-network refusal test passing! |
| `rust/crates/mastercoin-private-sender/src/{lib.rs,hardening.rs,bin/*}` | Calls `mastercoin_stark::{encode,decode}_private_address*` | Inherits `mastercoin-stark` codec (plus local `bech32_v0_address` for `tb1q`/`bcrt1q` carrier funding) | Automatically switches to `tmsc1...` / `rmsc1...` once `mastercoin-stark` delegates to `unified_addr`. Update any assertions/help text expecting `smscp1` or length 65. |
| `rust/crates/mastercoin-shielded/src/wallet_daemon.rs` | `msc`, `tmsc`, `rmsc` (`HybridShieldedAddress`) | **NOT Bech32m!** Bech32 alphabet over `0x01 \|\| spend_pk(33) \|\| x25519_pk(32) \|\| mlkem768_ek(1184) \|\| sha256d(4)` = 1,254B → 2,011/2,012 chars | **Version-byte collision with unified `v1` (`0x01`)!** Re-tag transitional pool primary version byte `0x01 -> 0x11` (explicitly quarantined in `0x10..=0x1F`) so `0x00`/`0x01` remain exclusively compact BIP-350 Bech32m. |
| `rust/crates/mastercoin-shielded/src/subaddress.rs` | `msc`, `tmsc`, `rmsc` (`ShieldedSubaddress`, `ShieldedNetwork`) | **NOT Bech32m!** Bech32 alphabet over `0x02 \|\| spend_pk(33) \|\| view_pk(33) \|\| mlkem768_ek(1184) \|\| sha3_256(4)` = 1,255B → 2,012/2,013 chars | Re-tag transitional pool subaddress version byte `0x02 -> 0x12` (quarantined in `0x10..=0x1F`) so `0x02..=0x0F` stay cleanly reserved for future compact Bech32m versions. |
| `rust/crates/mastercoin-shielded/src/wallet_store.rs` | `mscseed1...` | Bech32 alphabet + 4B SHA-256d over `0x01 \|\| seed(32)` | Secret recovery code, not a receiving address. Unchanged. |
| `rust/crates/mastercoin-shielded/src/l1_bridge.rs` | `bc`, `tb`, `bcrt` + Base58Check | BIP-173/350 validation for L1 exit addresses (`validate_segwit_address`) | Bitcoin L1 exit validation only. Unchanged. |
| `rust/crates/mastercoin-tx/src/{builder.rs,main.rs,wallet_quantum.rs}` | `bc`, `tb`, `bcrt`, Base58Check, `qs1` test placeholders, `"MSC1"` 40B OP_RETURN magic | Delegates to `mastercoin_wire::Address` | No `mscp1`/`mscq1` codec present. No code changes required (verify no `mscp1` docstrings). |
| `rust/crates/mastercoin-wasm/src/lib.rs` | `msc1...` (currently emits `HybridShieldedAddress` primary + `ShieldedSubaddress` v2), `qs1...`, L1 | Calls `HybridShieldedAddress`, `ShieldedSubaddress`, `MastercoinPaymentUri` | Add `validate_address_impl` support for unified Bech32m `v0`/`v1` (`msc1`/`tmsc1`/`rmsc1`), add WASM entrypoint or field for unified `v0`/`v1` address validation/generation, and ensure `wasm_build_payment_uri` passes with both unified Bech32m `v0`/`v1` and transitional `0x11`/`0x12` pool addresses. |
| `web/mastercoin-wallet/{app.js,index.html,test/wasm_smoke.mjs}` | `msc1...`, `qs1...`, `bc1...`, `1...` | Calls `mastercoin_wasm.wasm` | **Currently RED in GitHub Actions (`web-wallet-pages.yml` & `release-wallet-bundles.yml`)** at `wasm_smoke.mjs:76` (`wasm_build_payment_uri`). Unblocked once `uri.rs` + `mastercoin-wasm` align with this spec; add unified `v0`/`v1` smoke assertions in `wasm_smoke.mjs`. |
| `web/mastercoin-extension/{uri_parser.js,popup.js,test/*}` | `bc1`, `tb1`, `bcrt1`, Base58 (`uri_parser.js`); `msc1` (`popup.js`) | `uri_parser.js` currently rejects `msc1`/`tmsc1`/`rmsc1` | Extend `uri_parser.js` to accept canonical `msc1`/`tmsc1`/`rmsc1` in `mastercoin:` URIs with strict case/network checks (never `mscp1`/`mscq1`). |
| `rust/crates/mastercoin-desktop/{src/lib.rs,ui/app.js,ui/index.html,tests/easy_exchange_api.rs}` | `msc1`/`tmsc1`/`rmsc1` (`lib.rs`); `mscp1`/`smscp1` hardcoded in `ui/index.html:270-271`, `ui/app.js`, `tests/easy_exchange_api.rs` | `validate_msc1_syntax` checks prefix + charset only (no checksum) | Remove all `mscp1`/`smscp1` UI hints, placeholder values, and test fixtures; upgrade `validate_msc1_syntax` to call `mastercoin_wire::unified_addr` / transitional checksum validation. |
| `rust/crates/mastercoin-mobile-ffi/src/lib.rs` & `mobile/mastercoin_wallet/lib/utils/qr_code.dart` | `msc1`/`tmsc1`/`rmsc1`, `qs1`, `qsb1`, L1 | `validate_address_impl` decodes `HybridShieldedAddress` + `ShieldedSubaddress`; `qr_code.dart` normalizes `msc1`/`tmsc1`/`rmsc1` | Add unified Bech32m `v0`/`v1` recognition to `mastercoin-mobile-ffi::validate_address_impl` (before transitional pool fallback). Remove any `mscp1` references from mobile utils/tests. |
| `rust/crates/mastercoin-swap/src/{pay_intent.rs,safety_receipt.rs,bin/mastercoin-preflight.rs}` & tests | `mscp1`, `smscp1`, `msc1`, `tmsc1`, `qs1`, `qsb1`, `qst1`, `qsrt1` | Prefix-only check in `pay_intent.rs` (missing `rmsc1`, no checksum verify!) | Remove `mscp1`/`smscp1` branches; classify `msc1`/`tmsc1`/`rmsc1` via `mastercoin_wire::unified_addr::decode_unified_address` (falling back to transitional pool check) so `pay_intent` verifies real checksums and distinguishes `v0`/`v1` (pool-less Plonky3) from transitional `0x11`/`0x12` (pool). Update `pay_intent_e2e.rs`, `easy_exchange_e2e.rs`, `safety_receipt_e2e.rs`. |
| `rust/crates/mastercoin-mcp/src/lib.rs` | Mentions `msc1...`, `tmsc1...`, `bc1...`, `tb1...`, `qs1...` in tool schemas | Schema text + generic charset validation | Already uses `msc1`/`tmsc1` (no `mscp1`). Verify schema descriptions reference unified `msc1`/`tmsc1`/`rmsc1`. |
| C++ core / RPC (`src/bech32.{h,cpp}`, `src/chainparams.cpp`, `src/key_io.cpp`, `src/omnicore/privatetransfer.cpp`, `src/omnicore/qsb/*`) | `bc`/`tb`/`bcrt` (`chainparams.cpp`), `qs`/`qst`/`qsrt` (`key_io.cpp`) | `bech32::Decode` enforces BIP-173/350 (`<= 90` chars in `LocateErrors` / `Decode`); `privatetransfer.cpp` never parses addresses | **Zero C++ consensus/RPC changes required.** `privatetransfer.cpp` handles only raw 32-byte `pk_hash` / `AccountId` bytes. `key_io.cpp` handles only Bitcoin L1 + Config A QSB. |
| C++ Qt (`src/qt/shieldeddialog.{h,cpp}`, `src/qt/test/uritests.cpp`, `src/qt/test/lightmodetests.cpp`) | `msc`, `tmsc`, `rmsc` | Custom C++ base32 + 4B SHA-256d parity with `wallet_daemon.rs` (`kShieldedAddrVersion = 1`) | Update `kShieldedAddrVersion = 0x11` to stay in byte-for-byte parity with `wallet_daemon.rs` (and update `uritests.cpp` golden prefix accordingly). Optionally display/validate compact Bech32m `v0`/`v1` in `ShieldedDialog`. |
| Python tools (`contrib/mastercoin/tools/{signet_pq_try_it.py,verify_milestones.py,tests/test_signet_pq_try_it.py}`) | Checks `priv.startswith("smscp1") and len(priv) == 65` | Parses `mastercoin-private-sender` CLI output | Update to `priv.startswith("tmsc1") and len(priv) == 66` (for `v0`) / `119` (for `v1`), rename `alice_smscp1`/`bob_smscp1` JSON keys or keep clean `alice_tmsc1`/`bob_tmsc1` keys, and update framing strings. |
| Docs (`README.md`, `doc/mastercoin/{MASTERCOIN-SPEC.md,ADDRESS-FORMATS.md,VERIFY-MILESTONES.md,SIGNET-PQ-TRY-IT.md,STARK-PRIVATE-TRANSFER-SPEC.md,PRIVACY-FOUNDATION.md,CLEARINGHOUSE-AND-PRIVATE-LINK.md,STARK-BATCHING-DESIGN.md,CRYPTOGRAPHER-REVIEW-PACKET-299.md,README.md}`) | Document two competing prefixes (`mscp1`/`smscp1` vs `msc1`/`tmsc1`) | Conflicting guidance across docs | Update all docs to point to `UNIFIED-MSC1-ADDRESS-SPEC.md` and reflect the single unified `msc1`/`tmsc1`/`rmsc1` address format. |

### 2.2 Root Cause of the `wasm_smoke.mjs` Failure on `main` (and Why Bare Bech32m Must Never Wrap 2,011-Char ML-KEM Payloads)

1. **Observed CI failure (`Web Wallet (GitHub Pages)` run `52118322345`):**
   - `web/mastercoin-wallet/test/wasm_smoke.mjs:53` calls `wasm_wallet_create`, which invokes `ShieldedWallet::address().encode_unified()` (`mastercoin-shielded/src/wallet_daemon.rs`).
   - That encoder emits a **2,011-character** `msc1...` string whose raw bytes end in a **4-byte domain-separated double-SHA-256 checksum** (`Mastercoin:ShieldedAddr:v1:`), *not* a 6-character BIP-350 Bech32m polymod checksum.
   - `wasm_smoke.mjs:76` then passes `created.address` to `wasm_build_payment_uri` → `MastercoinPaymentUri::parse` (`rust/crates/mastercoin-wire/src/uri.rs:730`).
   - Commit `1bd09398f7` (PR `#872`) hardened `validate_hybrid_shielded_address` by running `bech32_polymod(&values) != BECH32M_CONST` on all `msc1...` strings, causing `wasm_smoke.mjs` to fail deterministically with:
     `AssertionError: WASM error: invalid recipient address: invalid Bech32m checksum in shielded address`.
2. **Mathematical BCH(6) Cycle-Length Proof (Why 2,011-Char Strings Must Stay Quarantined from Bech32m Polymod):**
   - As documented in `src/bech32.cpp:150`, the BIP-173 / BIP-350 generator polynomial $g(x)$ over $\mathrm{GF}(32)$ is constructed from powers of a primitive element $e \in \mathrm{GF}(1024)$ of multiplicative order **$1023$** ($e^{1023} = 1$).
   - Consequently, the BCH code guarantees detection of up to 4 character errors for strings $\le 89$ chars and up to 3 errors for strings $\le 1023$ chars, **but fails to detect a 2-character error separated by exactly 1,023 positions** ($e^p + e^{p+1023} = 0$ in characteristic 2) for any string longer than 1,023 chars.
   - Therefore:
     - **Compact unified `msc1...` addresses (`v0` = 65–66 chars, `v1` = 118–119 chars, hard ceiling `128` chars)** sit squarely inside BIP-350's mathematical guarantee and **MUST** use strict BIP-350 Bech32m (`0x2bc8_30a3`).
     - **Transitional ~2,011-char ML-KEM-768 pool strings (`0x11`/`0x12`)** exceed the 1,023-char BCH cycle length and **MUST** continue to be verified by their existing 4-byte cryptographic hash checksums (`SHA-256d` / `SHA3-256`), never bare Bech32m polymod, until the legacy federation pool retires.

### 2.3 Interaction with Open PRs on `mastercoin-MSC/mastercoin-core`

- **PR `#923` (`docs/recommend-mscp1-default`):** **Held / Superseded.** Close once this spec or its implementation PR lands.
- **PR `#934` (`muse/fl-20261227-1230-mcb-fix-pages-bech32m-wasm-smoke`):** Emergency CI unblock for `wasm_smoke.mjs` (validates `0x01`/`0x02` pool checksums in `uri.rs`). Compatible as a short-term CI hotfix; cleanly subsumed by the Muse Code unified-`msc1` implementation PR specified in §5 (which updates transitional pool version tags to `0x11`/`0x12` and routes `v0`/`v1` through `mastercoin-wire::unified_addr`).
- **PR `#933` (`feat/msc1-universal-subaddress-router`, `msc1u...` / `smsc1u...`):** **Must align before merge.** PR `#933` introduces a 4th HRP (`smsc`) and a 5-bit witness-version-28 (`'u'`) framing that diverges from this spec's 3-HRP table and 8-bit `version` byte framing. Before PR `#933` merges, it must drop `smsc` in favor of `tmsc` + inner `network_id` and register its subaddress-router format as a clean `v2` (`0x02`) payload under `mastercoin-wire::unified_addr`.

---

## 3. Normative Specification

### 3.1 Exact Bech32m HRP Table

All canonical Mastercoin user addresses use **BIP-350 Bech32m** (`BECH32M_CONST = 0x2bc8_30a3`) with the standard 32-character Bech32 alphabet `qpzry9x8gf2tvdw0s3jn54khce6mua7l` and separator `'1'`:

| `UnifiedNetwork` | `network_id` (`u8`) | Bech32m HRP | Prefix | Allowed `network_id`s for HRP |
| --- | --- | --- | --- | --- |
| `Mainnet` | `0x00` | `"msc"` | `msc1` | `{0x00}` only |
| `Testnet` | `0x01` | `"tmsc"` | `tmsc1` | `{0x01, 0x02}` (`Testnet` or `Signet`) |
| `Signet` | `0x02` | `"tmsc"` | `tmsc1` | `{0x01, 0x02}` (`Testnet` or `Signet`) |
| `Regtest` | `0x03` | `"rmsc"` | `rmsc1` | `{0x03}` only |

- **Bijective HRP ↔ `network_id` invariant:** Every valid `UnifiedNetwork` maps deterministically to one `(hrp, network_id)` pair. Any decoded address whose `network_id` is not in the allowed set for its HRP (e.g., `msc1...` with `network_id = 0x02`, or `tmsc1...` with `network_id = 0x00`, or `rmsc1...` with `network_id = 0x01`, or any `network_id >= 0x04`) **MUST** fail closed with `UnifiedAddressError::InvalidNetworkBinding`.
- **Network-scoped decode invariant (`decode_unified_address_for`):** Callers sending or receiving funds on a specific chain **MUST** call `decode_unified_address_for(expected_network, addr)` (never bare `decode_unified_address`). Because `Signet` (`0x02`) and `Testnet` (`0x01`) have distinct `network_id` bytes even under the shared `tmsc` HRP, presenting a Testnet `tmsc1...` address to a Signet wallet (or vice versa) **MUST** fail closed with `UnifiedAddressError::WrongNetwork`, preserving 100% of PR `#757` B-2 burn resistance.

### 3.2 Versioned Payload Layout & Registry

The raw byte payload `P` is converted as an 8-bit byte slice into 5-bit Bech32m data words via BIP-173/350 `convert_bits(P, 8, 5, pad = true)` (MSB-first, trailing zero-pad bits strictly `0`), followed by the 6-word BIP-350 Bech32m checksum (`polymod(hrp_expand(hrp) || data || [0; 6]) ^ 0x2bc8_30a3`).

Byte `0` of `P` is the `version: u8` discriminator:

| Version Byte | Name | Checksum Scheme | Exact Raw Payload `P` Layout (bytes) | Decoded Payload Size | Encoded String Length (`msc1` / `tmsc1`,`rmsc1`) | Status / Default Role |
| --- | --- | --- | --- | --- | --- | --- |
| **`0x00` (`v0`)** | `ShieldedStarkV0` | **BIP-350 Bech32m** (`0x2bc8_30a3`) | `version(0x00, 1B) \|\| network_id(1B) \|\| pk_hash(32B)` | **34 B** (55 data words, 3 zero pad bits) | **65 chars** (`msc1`) / **66 chars** (`tmsc1`, `rmsc1`) | **Active.** Compact pool-less Plonky3 STARK shielded receiver (`#751`, strictly `<= 90` chars BIP-350 4-error optimal). |
| **`0x01` (`v1`)** | `ShieldedMcqrV1` | **BIP-350 Bech32m** (`0x2bc8_30a3`) | `version(0x01, 1B) \|\| network_id(1B) \|\| pk_hash(32B) \|\| mcqr_scheme(1B) \|\| mcqr_pq_root(32B)` | **67 B** (108 data words, 4 zero pad bits) | **118 chars** (`msc1`) / **119 chars** (`tmsc1`, `rmsc1`) | **Active — Default Unified Receiver.** Combines `#751` Plonky3 shielded receiver + `#271` hash-only `MCQR` PQ recovery/auth root in one compact Bech32m address. |
| `0x02..=0x0F` | *Reserved Compact Bech32m* | BIP-350 Bech32m | Unassigned (e.g., future `v2` universal subaddress router) | — | `<= 128` chars | **MUST REJECT** (`UnsupportedVersion(v)`). |
| `0x11` *(quarantined)* | `TransitionalPoolPrimary` *(was `0x01` in `wallet_daemon.rs`)* | 4-byte domain-separated `SHA-256d` (`Mastercoin:ShieldedAddr:v1:`) | `0x11 \|\| spend_pk(33) \|\| x25519_pk(32) \|\| mlkem768_ek(1184) \|\| cksum(4)` | **1,254 B** (2,007 data chars) | **2,011 chars** (`msc1`) / **2,012 chars** (`tmsc1`, `rmsc1`) | **Transitional / Deprecated Pre-Mainnet.** Signet federation-pool primary address only; rejected by compact `decode_unified_address`; isolated to pool/WASM compatibility layer. |
| `0x12` *(quarantined)* | `TransitionalPoolSubaddress` *(was `0x02` in `subaddress.rs`)* | 4-byte domain-separated `SHA3-256` (`Mastercoin:ShieldedSubaddr:v2:`) | `0x12 \|\| spend_pk(33) \|\| view_pk(33) \|\| mlkem768_ek(1184) \|\| cksum(4)` | **1,255 B** (2,008 data chars) | **2,012 chars** (`msc1`) / **2,013 chars** (`tmsc1`, `rmsc1`) | **Transitional / Deprecated Pre-Mainnet.** Signet federation-pool subaddress only; rejected by compact `decode_unified_address`. |
| `0x10`, `0x13..=0xFF` | *Unknown / Forbidden* | — | — | — | — | **MUST REJECT** (`UnsupportedVersion(v)`). |

#### Default Receiver Selection Policy
- **Full Mastercoin wallets** (Web WASM, Desktop, Mobile, Qt, CLI when holding an `MCQR` root) **default to `v1` (`0x01`, `ShieldedMcqrV1`)** as the user's primary receiving address — advertising both `#751` Plonky3 shielded receive (`pk_hash`) and `#271` hash-only post-quantum recovery/auth (`mcqr_scheme`, `mcqr_pq_root`) under one single `msc1...` / `tmsc1...` / `rmsc1...` string.
- **Plonky3 STARK-only senders/receivers** (such as `mastercoin-private-sender` when no MCQR root is configured) emit **`v0` (`0x00`, `ShieldedStarkV0`)** and **accept both `v0` and `v1`** as valid shielded payment recipients (extracting `pk_hash` from either `v0` or `v1`, since `v1` is a strict superset of `v0`!).
- **Strict receiver-field invariants:**
  - `pk_hash[0..32]` (**both `v0` and `v1`**):
    1. Must decode to 8 canonical big-endian `u32` BabyBear field limbs: for every $i \in \{0..7\}$, `u32::from_be_bytes(pk_hash[4*i..4*i+4]) < 0x7800_0001` (`BABY_BEAR_P`). Violation → `UnifiedAddressError::NonCanonicalDigest`.
    2. Must NOT be all-zero (`[0u8; 32]`). Violation → `UnifiedAddressError::ZeroPkHash`.
  - `mcqr_scheme` (**`v1` only**):
    - Must match `mastercoin_wire::pq_hash::McqrScheme`:
      - `0x01` = `WotsSha256Merkle` (`WOTS+-SHA256` Merkle root)
      - `0x02` = `SlhDsaSha2_128s` (NIST FIPS 205 `SLH-DSA-SHA2-128s` root)
      - `0x03` = `QsbScriptSha256` (`SHA256(qsb_script_pubkey)` commitment)
    - Any other byte (`0x00`, `0x04..=0xFF`) → `UnifiedAddressError::UnsupportedMcqrScheme(byte)`.
  - `mcqr_pq_root[0..32]` (**`v1` only**):
    - Must NOT be all-zero (`[0u8; 32]`, matching `McqrBinding::new`). Violation → `UnifiedAddressError::ZeroMcqrRoot`.

### 3.3 Strict Canonical Encoding & Fail-Closed Decoding Algorithm

#### Constants
```rust
pub const HRP_MAINNET: &str = "msc";
pub const HRP_TESTNET: &str = "tmsc";
pub const HRP_REGTEST: &str = "rmsc";

pub const UNIFIED_VERSION_SHIELDED_V0: u8 = 0x00;
pub const UNIFIED_VERSION_SHIELDED_MCQR_V1: u8 = 0x01;

pub const V0_PAYLOAD_BYTES: usize = 34; // 1 + 1 + 32
pub const V1_PAYLOAD_BYTES: usize = 67; // 1 + 1 + 32 + 1 + 32

pub const MIN_UNIFIED_BECH32M_LEN: usize = 65;  // msc1 + 55 data + 6 cksum
pub const MAX_UNIFIED_BECH32M_LEN: usize = 128; // fits v0 (65..66) & v1 (118..119) with headroom <= 1023 BCH cycle

pub const TRANSITIONAL_POOL_PRIMARY_VERSION: u8 = 0x11;
pub const TRANSITIONAL_POOL_SUBADDR_VERSION: u8 = 0x12;
pub const MAX_TRANSITIONAL_POOL_ADDR_LEN: usize = 2200;

pub const BECH32M_CONST: u32 = 0x2bc8_30a3;
pub const BABY_BEAR_P: u32 = 0x7800_0001;
```

#### Canonical Encoding (`encode_unified_address`)
1. Validate inputs fail-closed before allocating output:
   - Validate `pk_hash` is canonical BabyBear (`< BABY_BEAR_P` per BE `u32` limb) and non-zero.
   - If `v1`, validate `mcqr_scheme` is a valid `McqrScheme` (`0x01..=0x03`) and `mcqr_pq_root` is non-zero.
2. Select `hrp = network.hrp()` (`"msc"`, `"tmsc"`, `"rmsc"`) and `network_id = network.tag_byte()` (`0x00..=0x03`).
3. Assemble exact `payload` bytes (`34 B` for `v0`, `67 B` for `v1`).
4. Convert `payload` from 8-bit bytes to 5-bit words (`pad = true`, MSB-first, zero-padded LSBs).
5. Compute 6-word BIP-350 Bech32m checksum over `hrp_expand(hrp) || data_words || [0; 6]` with `BECH32M_CONST`.
6. Emit **lowercase** `"{hrp}1{bech32_chars(data_words || checksum)}"`.

#### Fail-Closed Decoding (`decode_unified_address`)
Steps execute in strict order — **zero silent truncation, zero silent trimming, zero permissive fallbacks**:
1. **Empty & Length Bounds:**
   - If `addr.is_empty()` → `Err(Empty)`.
   - If `addr.len() < MIN_UNIFIED_BECH32M_LEN || addr.len() > MAX_UNIFIED_BECH32M_LEN` → `Err(InvalidLength)`.
2. **ASCII Printable & Single-Case Check:**
   - If any byte `b` has `b < 0x21 || b > 0x7E` (rejects whitespace, NUL, controls, and non-ASCII UTF-8) → `Err(InvalidCharacter)`.
   - If both `any(is_ascii_lowercase)` and `any(is_ascii_uppercase)` → `Err(MixedCase)`.
   - Normalize to lowercase `lower` (all-uppercase QR strings decode identically per BIP-350).
3. **Separator & HRP Allowlist:**
   - `sep = lower.rfind('1').ok_or(MissingSeparator)?`.
   - If `sep == 0 || sep + 7 > lower.len()` → `Err(MissingSeparator)`.
   - `hrp = &lower[..sep]`.
   - Match `hrp` strictly against `{"msc", "tmsc", "rmsc"}`; any other HRP (including `"mscp"`, `"tmscp"`, `"smscp"`, `"rmscp"`, `"mscq"`, `"smsc"`, `"msc1"`) → `Err(InvalidHrp)`.
4. **Bech32 Character Decode & BIP-350 Checksum:**
   - Map every byte in `lower[sep + 1..]` through `BECH32_CHARSET`; unknown byte → `Err(InvalidCharacter)`.
   - Compute `polymod(hrp_expand(hrp) || data)`.
   - If `polymod != BECH32M_CONST` (including legacy BIP-173 `polymod == 1`) → `Err(InvalidChecksum)`.
5. **Strict 5-to-8 Bit Conversion (No Non-Zero / Excess Padding):**
   - Decode `data[..data.len() - 6]` with `convert_bits(5, 8, pad = false)`.
   - Reject if remaining `bits >= 5` or `((acc << (8 - bits)) & 0xff) != 0` → `Err(InvalidPadding)`.
   - If decoded `payload.len() < 2` → `Err(InvalidPayloadLength)`.
6. **Version Dispatch & Exact Payload Length (No Truncation, No Trailing Garbage):**
   - `version = payload[0]`, `network_id = payload[1]`.
   - First validate `version`:
     - `0x00`: require `payload.len() == 34` (else `Err(InvalidPayloadLength)`).
     - `0x01`: require `payload.len() == 67` (else `Err(InvalidPayloadLength)`).
     - Any other `v`: `Err(UnsupportedVersion(v))`.
7. **Bijective HRP ↔ `network_id` Binding:**
   - Resolve `(hrp, network_id)` strictly:
     - `("msc",  0x00) => Mainnet`
     - `("tmsc", 0x01) => Testnet`
     - `("tmsc", 0x02) => Signet`
     - `("rmsc", 0x03) => Regtest`
     - Any other pair → `Err(InvalidNetworkBinding)`.
8. **Semantic Field Validation:**
   - Validate `pk_hash = payload[2..34]` is canonical BabyBear (`< BABY_BEAR_P` per BE `u32` limb → else `Err(NonCanonicalDigest)`) and non-zero (`!= [0u8; 32]` → else `Err(ZeroPkHash)`).
   - If `version == 0x01`:
     - Validate `mcqr_scheme = McqrScheme::from_byte(payload[34])` → else `Err(UnsupportedMcqrScheme(payload[34]))`.
     - Validate `mcqr_pq_root = payload[35..67]` is non-zero → else `Err(ZeroMcqrRoot)`.
9. Return `Ok(UnifiedAddress { network, receiver })`.

*(Note on UI ergonomics: CLI/web/Qt/mobile UI layers may `.trim()` clipboard input at the UI boundary before calling `decode_unified_address`, while the protocol codec itself remains strictly non-trimming.)*

---

## 4. Explicit Deprecation & Removal Plan (`mscp1` / `mscq1`)

Because Mastercoin shielded private transfers are **pre-mainnet** (`NEVER_ACTIVATED_BLOCK` on mainnet), this transition is a **clean break with zero backwards-compatibility baggage**:

1. **Immediate Hard Deletion (Zero Dual-Accept Fallback):**
   - **Delete** `HRP_MAINNET = "mscp"`, `HRP_TESTNET = "tmscp"`, `HRP_SIGNET = "smscp"`, `HRP_REGTEST = "rmscp"` from `rust/crates/mastercoin-stark/src/address.rs`.
   - **Delete** `validate_stark_bech32m_address` and all `mscp1`/`tmscp1`/`smscp1`/`rmscp1` prefix dispatch from `rust/crates/mastercoin-wire/src/uri.rs`.
   - **Delete** `mscp1`/`smscp1` branches from `rust/crates/mastercoin-swap/src/pay_intent.rs` and `rust/crates/mastercoin-desktop/ui/{index.html,app.js}`.
   - **Reject** `mscp1...`, `tmscp1...`, `smscp1...`, `rmscp1...`, `mscq1...`, `tmscq1...`, `rmscq1...`, `smsc1...`, `mscs1...`, `mscpinv1...`, and `msc1:` everywhere as `InvalidHrp` — **never** auto-rewrite or silently accept them.
2. **Test Vectors & Live Signet Tooling:**
   - Replace every `mscp1`/`smscp1`/`tmscp1`/`rmscp1` test vector in `mastercoin-stark`, `mastercoin-wire`, `mastercoin-private-sender`, `mastercoin-swap`, `mastercoin-desktop`, and `contrib/mastercoin/tools/{signet_pq_try_it.py,tests/test_signet_pq_try_it.py}` with the canonical `msc1`/`tmsc1`/`rmsc1` vectors from §6.
   - Signet wallets generated before this change re-derive the **exact same `pk_hash`** from the same 32-byte master seed; running `mastercoin-private-sender pq-shielded-receive --wallet <path>` immediately prints the new `tmsc1...` address without moving funds or regenerating seeds.
3. **Transitional Pool Address Retirement Path (`0x11` / `0x12`):**
   - Re-tagging `HybridShieldedAddress` (`0x01 -> 0x11`) and `ShieldedSubaddress` (`0x02 -> 0x12`) removes the version-byte collision with unified `v1` (`0x01`) while keeping `mastercoin-shielded`, `mastercoin-wasm`, `web/mastercoin-wallet`, `mastercoin-desktop`, `mastercoin-mobile-ffi`, and `Mastercoin-Qt` 100% green in CI.
   - Once the federation pool (`mastercoin-shielded-pool`) is retired in favor of pool-less Plonky3 `#751` + `#306`, versions `0x11` and `0x12` can be deleted in a single mechanical commit without touching `v0`/`v1`.
4. **Open PR Cleanup:**
   - Close PR `#923` (`docs/recommend-mscp1-default`) referencing this spec.
   - Align PR `#933` (`smsc1u...`) to drop `smsc` and use `tmsc` + version byte `0x02` before merge.

---

## 5. Bounded File-by-File Implementation Spec (For Muse Code — Single Clean PR)

Muse Code should implement the entire migration in **one bounded PR** on a fresh branch from `origin/main` (e.g., `muse/impl-unified-msc1-address`), touching **only** the files listed below, keeping `rust/` strictly `std`-only (zero new external `crates.io` dependencies) and zero C++ consensus edits.

### Group A — Canonical Single Source of Truth (`mastercoin-wire`)
1. **`rust/crates/mastercoin-wire/src/unified_addr.rs`** *(NEW)*:
   - Implement `UnifiedNetwork` (`Mainnet = 0x00`, `Testnet = 0x01`, `Signet = 0x02`, `Regtest = 0x03`), `UnifiedReceiver` (`ShieldedStarkV0 { pk_hash: [u8; 32] }`, `ShieldedMcqrV1 { pk_hash: [u8; 32], mcqr_scheme: McqrScheme, mcqr_pq_root: [u8; 32] }`), `UnifiedAddress`, `UnifiedAddressError`, `encode_unified_address`, `decode_unified_address`, `decode_unified_address_for`, plus `validate_transitional_pool_msc1` (verifying `0x11` 1,254B SHA-256d and `0x12` 1,255B SHA3-256 checksums using `crate::hash::sha256` and a compact `std`-only `sha3_256` helper in `crate::hash`).
   - Include unit tests for **all 8 valid vectors + all 25 adversarial vectors** from §6.
2. **`rust/crates/mastercoin-wire/src/hash.rs`**:
   - Add zero-dependency `pub fn sha3_256(data: &[u8]) -> [u8; 32]` (Keccak-f[1600], NIST FIPS 202 `0x06` padding) with NIST empty/`"abc"` test vectors so `uri.rs` / `unified_addr.rs` can verify transitional `0x12` subaddress checksums without circular crate deps.
3. **`rust/crates/mastercoin-wire/src/lib.rs`**:
   - Export `pub mod unified_addr;` and re-export `UnifiedAddress`, `UnifiedAddressError`, `UnifiedNetwork`, `UnifiedReceiver`, `decode_unified_address`, `decode_unified_address_for`, `encode_unified_address`.
4. **`rust/crates/mastercoin-wire/src/uri.rs`**:
   - Delete `validate_stark_bech32m_address`, `STARK_ADDRESS_VERSION`, and all `mscp1`/`tmscp1`/`smscp1`/`rmscp1` dispatch.
   - Update `RecipientKind`: replace `StarkPrivate` / `ShieldedHybridPq` comments (keep enum clean: e.g., `UnifiedShieldedV0`, `UnifiedShieldedMcqrV1`, `ShieldedPoolTransitional`, `QsbL1`, `BitcoinL1` — or map `v0`/`v1` to `UnifiedShielded` and `0x11`/`0x12` to `ShieldedHybridPq`).
   - Route `msc1`/`tmsc1`/`rmsc1` in `classify_and_validate_recipient`:
     - If `addr.len() <= MAX_UNIFIED_BECH32M_LEN` → `decode_unified_address(addr)` (strict BIP-350 Bech32m, returning exact `UriNetwork::Mainnet | Testnet | Signet | Regtest`).
     - Else if `(2011..=2013).contains(&addr.len())` → `validate_transitional_pool_msc1(addr)` (strict 4-byte SHA-256d for `0x11` / SHA3-256 for `0x12` — **fixes `wasm_smoke.mjs`!**).
     - Else → fail closed (`InvalidRecipient`).
   - Update `uri.rs` unit tests to use §6 `msc1`/`tmsc1`/`rmsc1` vectors and assert `mscp1`/`smscp1`/`mscq1` URIs are **rejected**.

### Group B — Plonky3 STARK & Private Sender (`mastercoin-stark`, `mastercoin-private-sender`)
5. **`rust/crates/mastercoin-stark/Cargo.toml`**:
   - Add workspace path dependency `mastercoin-wire = { path = "../mastercoin-wire" }` (still zero new external crates; `mastercoin-wire` is `std`-only).
6. **`rust/crates/mastercoin-stark/src/address.rs`** & **`rust/crates/mastercoin-stark/src/lib.rs`**:
   - Replace `HRP_MAINNET`/`HRP_TESTNET`/`HRP_SIGNET`/`HRP_REGTEST` with `"msc"`, `"tmsc"`, `"tmsc"`, `"rmsc"` (re-exported from `mastercoin_wire::unified_addr`).
   - Implement `encode_private_address(network, pk_hash)` via `encode_unified_address(to_unified_net(network), &UnifiedReceiver::ShieldedStarkV0 { pk_hash: pk_hash.to_bytes() })`.
   - Implement `encode_private_mcqr_address(network, pk_hash, mcqr_scheme, mcqr_pq_root)` via `UnifiedReceiver::ShieldedMcqrV1`.
   - Implement `decode_private_address(addr)` & `decode_private_address_for(network, addr)` via `decode_unified_address*`, accepting **both `v0` and `v1`** (extracting `pk_hash` as canonical `StarkDigest`) and preserving all 12 cross-network B-2 refusal pairs (`Testnet != Signet`!).
   - Update unit tests in `address.rs` to assert `msc1` (65 chars), `tmsc1` (66 chars for both Testnet and Signet), `rmsc1` (66 chars), `v1` (118/119 chars), B-2 12-pair refusal, and refusal of `mscp1`/`smscp1`/`mscq1`.
7. **`rust/crates/mastercoin-private-sender/src/{lib.rs,hardening.rs,bin/mastercoin-private-sender.rs,bin/mcpt-gen.rs}`**:
   - Verify CLI outputs `private_address=tmsc1...` / `rmsc1...`, accepts both `v0` and `v1` in `--to`, and update any tests asserting `smscp1` or length 65 (`tmsc1` `v0` is 66 chars).

### Group C — Transitional Pool Alignment, WASM & Web Wallet (`mastercoin-shielded`, `mastercoin-wasm`, `web/`)
8. **`rust/crates/mastercoin-shielded/src/wallet_daemon.rs`**:
   - Change `SHIELDED_ADDR_VERSION: u8 = 0x11` (was `1`). Keep domain `"Mastercoin:ShieldedAddr:v1:"` and 4B SHA-256d checksum (version byte `0x11` is already inside the hashed payload, cleanly separating checksums and preventing `0x01` collision).
9. **`rust/crates/mastercoin-shielded/src/subaddress.rs`**:
   - Change `SHIELDED_SUBADDR_VERSION: u8 = 0x12` (was `2`). Update any hardcoded version assertions in `subaddress.rs` and `tests/subaddress_e2e.rs`.
10. **`rust/crates/mastercoin-wasm/src/lib.rs`**:
    - Update `validate_address_impl` to check `mastercoin_wire::unified_addr::decode_unified_address` **first** (returning `kind: "unified_msc1_v0"` or `"unified_msc1_v1"`, `network`, `private: true`, `quantum_safe: true`, `mcqr_bound: true/false`), before falling back to transitional `HybridShieldedAddress` (`0x11`) / `ShieldedSubaddress` (`0x12`).
    - Add unit test `payment_uri_accepts_unified_v0_v1_and_transitional_pool_addresses` (mirroring `wasm_smoke.mjs` + asserting tampered checksums and `mscp1`/`mscq1` fail closed).
11. **`web/mastercoin-wallet/test/wasm_smoke.mjs`** & **`web/mastercoin-wallet/{index.html,app.js}`**:
    - Keep existing smoke assertions green (`wasm_build_payment_uri` now **passes**!).
    - Add smoke assertions calling `wasm_validate_address` on §6 `V0_MAINNET` (`msc1...`), `V1_MAINNET` (`msc1...`), `V1_SIGNET` (`tmsc1...`), and asserting `ADV_LEGACY_HRP_MSCP`, `ADV_LEGACY_HRP_MSCQ`, and `ADV_BAD_CHECKSUM` return `valid: false`.
12. **`web/mastercoin-extension/uri_parser.js`** & **`web/mastercoin-extension/test/uri_parser_test.mjs`**:
    - Support `msc1`/`tmsc1`/`rmsc1` in `inferAddressNetwork` (strict single-case + length/charset guard, refusing `mscp1`/`mscq1`) and add unit tests.

### Group D — Swap, Desktop, Mobile & C++ Qt Parity
13. **`rust/crates/mastercoin-swap/src/pay_intent.rs`** & **`rust/crates/mastercoin-swap/tests/{pay_intent_e2e.rs,easy_exchange_e2e.rs,safety_receipt_e2e.rs}`**:
    - Remove `mscp1`/`smscp1` prefix entries from `classify_destination`.
    - Validate `msc1`/`tmsc1`/`rmsc1` via `mastercoin_wire::unified_addr::decode_unified_address` (`PaymentRail::MastercoinPlonky3Private`) with transitional fallback (`PaymentRail::MastercoinShieldedPool`). Update tests.
14. **`rust/crates/mastercoin-desktop/src/lib.rs`**, **`ui/app.js`**, **`ui/index.html`**, **`tests/easy_exchange_api.rs`**:
    - Remove all `mscp1`/`smscp1` strings/placeholders in `ui/index.html:270-271`, `ui/app.js`, and tests; replace with valid `msc1...` / `tmsc1...` vectors from §6.
    - Upgrade `validate_msc1_syntax` in `src/lib.rs` to verify canonical checksum via `mastercoin_wire::unified_addr`.
15. **`rust/crates/mastercoin-mobile-ffi/src/lib.rs`** & **`mobile/mastercoin_wallet/`**:
    - Add `decode_unified_address` as branch #1 in `validate_address_impl`. Remove any `mscp1` strings in `mobile/mastercoin_wallet/`.
16. **`src/qt/shieldeddialog.cpp`** & **`src/qt/test/uritests.cpp`**:
    - Update `kShieldedAddrVersion = 0x11` (byte-for-byte parity with `wallet_daemon.rs`) and refresh the deterministic prefix assertion in `uritests.cpp:300`.

### Group E — Verification Scripts & Documentation
17. **`contrib/mastercoin/tools/signet_pq_try_it.py`**, **`contrib/mastercoin/tools/verify_milestones.py`**, **`contrib/mastercoin/tools/tests/test_signet_pq_try_it.py`**:
    - Replace `smscp1` (65 chars) checks with `tmsc1` (66 chars for `v0`, 119 chars for `v1`) and update framing text.
18. **Docs:**
    - `README.md`
    - `doc/mastercoin/MASTERCOIN-SPEC.md`
    - `doc/mastercoin/ADDRESS-FORMATS.md`
    - `doc/mastercoin/VERIFY-MILESTONES.md`
    - `doc/mastercoin/SIGNET-PQ-TRY-IT.md`
    - `doc/mastercoin/STARK-PRIVATE-TRANSFER-SPEC.md`
    - `doc/mastercoin/PRIVACY-FOUNDATION.md`
    - `doc/mastercoin/CLEARINGHOUSE-AND-PRIVATE-LINK.md`
    - `doc/mastercoin/STARK-BATCHING-DESIGN.md`
    - `doc/mastercoin/CRYPTOGRAPHER-REVIEW-PACKET-299.md`
    - `doc/mastercoin/README.md`
    - Update all prefix tables and examples to the single unified `msc1` / `tmsc1` / `rmsc1` format and cross-link `UNIFIED-MSC1-ADDRESS-SPEC.md`.

### Required Verification Commands for Implementation PR
```sh
cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-wire -p mastercoin-stark -p mastercoin-private-sender -p mastercoin-shielded -p mastercoin-wasm -p mastercoin-swap -p mastercoin-desktop -p mastercoin-mobile-ffi
(cd web/mastercoin-wallet && ./build.sh && node test/wasm_smoke.mjs && node test/security_hardening.mjs)
node --test web/mastercoin-extension/test/uri_parser_test.mjs web/mastercoin-extension/test/extension_test.mjs
python3 -m unittest contrib/mastercoin/tools/tests/test_signet_pq_try_it.py -v
python3 contrib/mastercoin/tools/check_doc_links.py
# Confirm zero stale mscp1/mscq1 user-facing references outside deprecation/rejection tests & historical changelogs:
git grep -i -E 'mscp1|smscp1|tmscp1|rmscp1|mscq1|tmscq1|rmscq1' -- rust/ web/ contrib/ doc/mastercoin/ README.md
```

---

## 6. Canonical & Adversarial Test Vectors

All strings below are **exact, mathematically verified BIP-350 Bech32m encodings** (`BECH32M_CONST = 0x2bc8_30a3`) computed from deterministic reference inputs:

- **`pk_hash` (32 bytes, canonical BabyBear `StarkDigest([11, 22, 33, 44, 55, 66, 77, 88])`):**
  `0000000b00000016000000210000002c00000037000000420000004d00000058`
- **`mcqr_scheme` (`1` byte):** `0x01` (`McqrScheme::WotsSha256Merkle`)
- **`mcqr_pq_root` (32 bytes, non-zero):**
  `101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f`

### 6.1 Valid Canonical Vectors (Must Round-Trip)

| Vector ID | Version | Network (`network_id`) | Len | Exact BIP-350 Bech32m String |
| --- | --- | --- | --- | --- |
| `V0_MAINNET` | `0x00` | Mainnet (`0x00`) | 65 | `msc1qqqqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqf2462d` |
| `V0_TESTNET` | `0x00` | Testnet (`0x01`) | 66 | `tmsc1qqqsqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqnwduwg` |
| `V0_SIGNET` | `0x00` | Signet (`0x02`) | 66 | `tmsc1qqpqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqlzm7lc` |
| `V0_REGTEST` | `0x00` | Regtest (`0x03`) | 66 | `rmsc1qqpsqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqaxmudy` |
| `V1_MAINNET` | `0x01` | Mainnet (`0x00`) | 118 | `msc1qyqqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqpzqg3yyc5z5tpwxqergd3c8g7ruszzg3rysjjvfeg9y4zktpd9chsxrnhye` |
| `V1_TESTNET` | `0x01` | Testnet (`0x01`) | 119 | `tmsc1qyqsqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqpzqg3yyc5z5tpwxqergd3c8g7ruszzg3rysjjvfeg9y4zktpd9chsq37a4k` |
| `V1_SIGNET` | `0x01` | Signet (`0x02`) | 119 | `tmsc1qypqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqpzqg3yyc5z5tpwxqergd3c8g7ruszzg3rysjjvfeg9y4zktpd9chsq2m9gc` |
| `V1_REGTEST` | `0x01` | Regtest (`0x03`) | 119 | `rmsc1qypsqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqpzqg3yyc5z5tpwxqergd3c8g7ruszzg3rysjjvfeg9y4zktpd9chsyu7wm2` |

- **Uppercase QR equivalence:** Every vector above converted via `.to_ascii_uppercase()` (e.g., `MSC1QYQQQQQQ...`) **MUST** decode to the exact same `UnifiedAddress` and re-encode to lowercase.

### 6.2 Adversarial Rejection Vectors (Every One Must Fail Closed)

Unless noted, malformed-payload vectors carry **valid recomputed BIP-350 Bech32m checksums** so they specifically exercise the target invariant rather than failing early on checksum verification.

| # | Vector ID | Attack Class | Input String | Expected Error |
| --- | --- | --- | --- | --- |
| 1 | `ADV_EMPTY` | Empty input | `""` | `Empty` |
| 2 | `ADV_BAD_CHECKSUM` | 1-char checksum bitflip | `msc1qqqqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqf2462q` | `InvalidChecksum` |
| 3 | `ADV_PLAIN_BECH32` | Legacy BIP-173 (`const = 1`) instead of Bech32m | `msc1qqqqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkquk9k00` | `InvalidChecksum` |
| 4 | `ADV_CROSS_NET_SIGNET_ON_MAIN` | Cross-network decode (`V0_SIGNET` on `Mainnet`) | `tmsc1qqpqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqlzm7lc` | `WrongNetwork` (via `decode_for(Mainnet)`) |
| 5 | `ADV_CROSS_NET_SIGNET_ON_TEST` | **B-2 same-HRP burn (`V0_SIGNET` on `Testnet`)** | `tmsc1qqpqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqlzm7lc` | `WrongNetwork` (via `decode_for(Testnet)`) |
| 6 | `ADV_CROSS_NET_TEST_ON_SIGNET` | **B-2 same-HRP burn (`V1_TESTNET` on `Signet`)** | `tmsc1qyqsqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqpzqg3yyc5z5tpwxqergd3c8g7ruszzg3rysjjvfeg9y4zktpd9chsq37a4k` | `WrongNetwork` (via `decode_for(Signet)`) |
| 7 | `ADV_HRP_NET_MISMATCH_MSC_SIGNET` | Forged HRP `"msc"` + `network_id = 0x02` | `msc1qqpqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqkp9lhn` | `InvalidNetworkBinding` |
| 8 | `ADV_HRP_NET_MISMATCH_TMSC_MAIN` | Forged HRP `"tmsc"` + `network_id = 0x00` | `tmsc1qqqqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqqftmzx` | `InvalidNetworkBinding` |
| 9 | `ADV_HRP_NET_MISMATCH_RMSC_SIGNET` | Forged HRP `"rmsc"` + `network_id = 0x02` | `rmsc1qqpqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqwpamp2` | `InvalidNetworkBinding` |
| 10 | `ADV_LEGACY_HRP_MSCP` | Retired `mscp1` HRP (valid checksum) | `mscp1qqqqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqtr6ufk` | `InvalidHrp` |
| 11 | `ADV_LEGACY_HRP_SMSCP` | Retired `smscp1` HRP (valid checksum) | `smscp1qqpqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqc4f6f8` | `InvalidHrp` |
| 12 | `ADV_LEGACY_HRP_MSCQ` | Forbidden `mscq1` HRP (valid checksum) | `mscq1qyqqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqpzqg3yyc5z5tpwxqergd3c8g7ruszzg3rysjjvfeg9y4zktpd9chscte2ru` | `InvalidHrp` |
| 13 | `ADV_V0_TRUNCATED_33B` | `v0` truncated to 33 bytes (63 chars) | `msc1qqqqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqq4dfy3g` | `InvalidLength` / `InvalidPayloadLength` |
| 14 | `ADV_V0_TRAILING_35B` | `v0` + 1 trailing `0x00` garbage byte (35 B) | `msc1qqqqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqq8xg30h` | `InvalidPayloadLength` |
| 15 | `ADV_V1_TRUNCATED_66B` | `v1` truncated to 66 bytes | `msc1qyqqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqpzqg3yyc5z5tpwxqergd3c8g7ruszzg3rysjjvfeg9y4zktpd9c6re4s4` | `InvalidPayloadLength` |
| 16 | `ADV_V1_TRAILING_68B` | `v1` + 1 trailing `0x00` garbage byte (68 B) | `msc1qyqqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqpzqg3yyc5z5tpwxqergd3c8g7ruszzg3rysjjvfeg9y4zktpd9chsq3dkry0` | `InvalidPayloadLength` |
| 17 | `ADV_OVERSIZED_130C` | Oversized (`130 > MAX_UNIFIED_BECH32M_LEN = 128`) | `msc1qyqqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqpzqg3yyc5z5tpwxqergd3c8g7ruszzg3rysjjvfeg9y4zktpd9ch6h2at4w46h2at6jytq4` | `InvalidLength` |
| 18 | `ADV_UNKNOWN_VER_02` | Reserved version byte `0x02` | `msc1qgqqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqpundw8` | `UnsupportedVersion(0x02)` |
| 19 | `ADV_UNKNOWN_VER_FF` | Unknown version byte `0xFF` | `tmsc1lupqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqu5ywag` | `UnsupportedVersion(0xFF)` |
| 20 | `ADV_V0_NONZERO_PAD` | `v0` non-zero trailing pad bit (valid checksum) | `msc1qqqqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkp5up0hl` | `InvalidPadding` |
| 21 | `ADV_V1_NONZERO_PAD` | `v1` non-zero trailing pad bit (valid checksum) | `msc1qyqqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqpzqg3yyc5z5tpwxqergd3c8g7ruszzg3rysjjvfeg9y4zktpd9ch3m48zet` | `InvalidPadding` |
| 22 | `ADV_NONCANON_BABYBEAR` | `pk_hash` limb 0 `== BABY_BEAR_P` (`0x78000001`) | `tmsc1qqp8sqqqqyqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqjw2zmz` | `NonCanonicalDigest` |
| 23 | `ADV_ZERO_PK_HASH` | All-zero `pk_hash` (`[0u8; 32]`) | `msc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqfr54m3` | `ZeroPkHash` |
| 24 | `ADV_V1_BAD_MCQR_SCHEME_00` | `v1` invalid `mcqr_scheme = 0x00` | `msc1qyqqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqqzqg3yyc5z5tpwxqergd3c8g7ruszzg3rysjjvfeg9y4zktpd9chsegrje8` | `UnsupportedMcqrScheme(0x00)` |
| 25 | `ADV_V1_BAD_MCQR_SCHEME_04` | `v1` unknown `mcqr_scheme = 0x04` | `msc1qyqqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqyzqg3yyc5z5tpwxqergd3c8g7ruszzg3rysjjvfeg9y4zktpd9chs7d3xky` | `UnsupportedMcqrScheme(0x04)` |
| 26 | `ADV_V1_ZERO_MCQR_ROOT` | `v1` all-zero `mcqr_pq_root` (`[0u8; 32]`) | `msc1qyqqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqpqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkvayzk` | `ZeroMcqrRoot` |
| 27 | `ADV_MIXED_CASE` | Mixed ASCII case (`Msc1...`) | `Msc1qqqqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqf2462d` | `MixedCase` |
| 28 | `ADV_DOUBLE_SEP` | Double separator (`msc11...` → `hrp = "msc1"`) | `msc11qqqqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqf2462d` | `InvalidHrp` |
| 29 | `ADV_INVALID_CHAR` | Character outside Bech32 charset (`'b'`) | `msc1bqqqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqf2462d` | `InvalidCharacter` |
| 30 | `ADV_LEADING_SPACE` | Leading ASCII space (strict codec must not trim) | `" msc1qqqqqqqqpvqqqqqkqqqqqggqqqqzcqqqqqmsqqqqggqqqqzdqqqqqkqf2462d"` | `InvalidCharacter` |

### 6.3 Required Exhaustive B-2 Cross-Network Matrix Test

The implementation PR **MUST** include an exhaustive 16-case (`4 × 4`) test over `ALL_NETWORKS = [Mainnet, Testnet, Signet, Regtest]` for **both `v0` and `v1`**:
- For each `minted` in `ALL_NETWORKS`, derive `pk_hash = hash_pk(minted, &sk)` and encode both `v0` and `v1`.
- For each `presented` in `ALL_NETWORKS`:
  - `presented == minted` → `decode_unified_address_for(presented, &addr)` **MUST** return `Ok(...)`.
  - `presented != minted` (all **12** cross-network pairs, explicitly including `Testnet ↔ Signet`) → `decode_unified_address_for(presented, &addr)` **MUST** return `Err(UnifiedAddressError::WrongNetwork)`.
