# Unified `msc1...` Bech32m Address Specification

- **Status:** Normative Design Spec (Pre-Mainnet Clean Break — Ready for Bounded Implementation)
- **Maintainer Decision:** Antony Vo, 27 Dec 2026 (incorporating the 27 Dec 2026 4:37 PM ET `ADDRESS-FORMATS.md` Addendum)
- **Supersedes:** Separate user-facing `mscp1...` / `smscp1...` / `tmscp1...` / `rmscp1...` and `mscq1...` prefixes; legacy `msc1...` squatting by the deferred Phase-2 off-chain pool prototype; open PR `#923` (`docs/recommend-mscp1-default`)
- **Audit Baseline:** `mastercoin-MSC/mastercoin-core` `origin/main` @ `fe10149c3b`
- **Mainnet Activation Gate:** Unchanged — shielded private transfers remain parked at `NEVER_ACTIVATED_BLOCK` behind `#306` and outside review. This spec changes **string address encoding only**; on-chain consensus (`src/omnicore/privatetransfer.cpp`, `mastercoin-ledger-core`, `mastercoin-consensus-ffi`) operates strictly on raw 32-byte digests and requires **zero consensus or WAL changes**.

---

## 1. Executive Decision & Naming-Inversion Resolution

`doc/mastercoin/ADDRESS-FORMATS.md` exposed an accidental naming inversion on `origin/main`:
- The **compact 64–65 char pool-less Plonky3 STARK address** (`rust/crates/mastercoin-stark/src/address.rs`, `version(0x00) || pk_hash(32)`, the target everyday private transfer address for `#751`) was relegated to `mscp1` / `smscp1` / `tmscp1` / `rmscp1`.
- Meanwhile, the **~2,050-char off-chain federation-pool prototype** (`rust/crates/mastercoin-shielded/src/{subaddress.rs, wallet_daemon.rs}`, deferred Phase-2 pool) was squatting on the flagship `msc1` / `tmsc1` / `rmsc1` prefix.

**Normative Resolution:** Mastercoin exposes **exactly one unified user-facing Bech32m address prefix family** — promoted directly from the pool-less Plonky3 STARK address (`mastercoin-stark`) — while moving the deferred Phase-2 off-chain pool prototype completely off `msc1`:

| Network | Flagship Bech32m HRP (`#751` + `#271`) | User-Facing Prefix | `v0` Length (33 B) | `v1` Length (66 B) | Internal Phase-2 Pool Prototype Prefix *(non-user-facing)* |
| --- | --- | --- | --- | --- | --- |
| **Mainnet** | `msc` | **`msc1...`** | **63 chars** | **116 chars** | `mscpool1...` *(internal / deferred Phase-2)* |
| **Signet** | `smsc` | **`smsc1...`** | **64 chars** | **117 chars** | `smscpool1...` *(internal / prototype)* |
| **Testnet** | `tmsc` | **`tmsc1...`** | **64 chars** | **117 chars** | `tmscpool1...` *(internal / prototype)* |
| **Regtest** | `rmsc` | **`rmsc1...`** | **64 chars** | **117 chars** | `rmscpool1...` *(internal / prototype)* |

**Hard rules:**
1. **One flagship user-facing `msc1` family (`msc1`, `smsc1`, `tmsc1`, `rmsc1`):** Zero separate user-facing `mscp1...`, `smscp1...`, `tmscp1...`, `rmscp1...`, `mscq1...`, `tmscq1...`, `rmscq1...`, `mscs1...`, `mscpinv1...`, or `msc1:` prefixes. All legacy prefixes are deleted cleanly pre-mainnet with zero backwards-compatibility shims.
2. **Strict 4-HRP network bijection (PR `#757` B-2 burn prevention preserved natively):** Because `mastercoin-stark`'s `H_pk` domain-separates on `LedgerNetwork` (`Mainnet`, `Signet`, `Testnet`, `Regtest`), giving each network its own distinct HRP (`msc`, `smsc`, `tmsc`, `rmsc`) binds the network directly into the BIP-350 Bech32m checksum (`hrp_expand(hrp)`). Every one of the **12 ordered cross-network pairs** — including Signet (`smsc1...`) ↔ Testnet (`tmsc1...`) — fails closed visually AND cryptographically without extra payload bytes.
3. **Versioned payload inside one HRP:** Receiver capabilities (`v0` compact pool-less Plonky3 STARK shielded receiver; `v1` default unified Shielded STARK + Post-Quantum MCQR receiver) are selected by an explicit leading `version: u8` byte inside the canonical BIP-350 Bech32m payload — never by proliferating HRPs.
4. **Complete namespace eviction of the Phase-2 pool prototype:** Moving `mastercoin-shielded` (`wallet_daemon.rs` primary v1 and `subaddress.rs` subaddress v2) off `msc1` onto `mscpool1` / `smscpool1` / `tmscpool1` / `rmscpool1` eliminates all namespace and version-byte collisions with `msc1...`: every `msc1` / `smsc1` / `tmsc1` / `rmsc1` string is **guaranteed** to be a compact BIP-350 Bech32m address (`<= 128` chars), and every `mscpool1` / `smscpool1` / `tmscpool1` / `rmscpool1` string is clearly marked internal / Phase-2-prototype and validated by its 4-byte cryptographic hash checksum.

### 1.1 Explicitly Out-of-Scope Prefixes (Unchanged)

The following formats are **not** Mastercoin private/PQ user receiving addresses and remain untouched:

- **Bitcoin / Omni L1 addresses:** Base58Check (`1...`, `3...`, `m...`, `n...`, `2...`) and BIP-173/350 Bitcoin witness (`bc1q...`, `bc1p...`, `tb1q...`, `tb1p...`, `bcrt1q...`, `bcrt1p...`), including **`#65` PQSB-SegWit P2SH-P2WSH L1 vaults (`3...` Mainnet / `2...` Signet)**.
- **Config A QSB bare-script identifiers:** `qs1...` / `qst1...` / `qsrt1...` (`src/key_io.cpp`, `mastercoin-wire/src/qsb.rs`, BIP-173 Bech32 `const=1`) and `qsb1...` / `qsbt1...` / `qsbrt1...` payment codes (gated behind `QSB_BLOCK` / `NEVER_ACTIVATED_BLOCK`).
- **Secret wallet recovery codes:** `mscseed1...` (`mastercoin-shielded/src/wallet_store.rs`) — private key backup format, never a receiving address.
- **Protocol / transport tags:** 48-byte Bitcoin L1 `OP_RETURN` checkpoint magic `"MSC1"` (`0x4d534331`) and animated multi-frame QR framing `MSCQR:<i/N>:<chunk>` (QR transport wrapper, unrelated to `mscq1`).

---

## 2. Full `origin/main` Audit (`fe10149c3b`)

Every address HRP, Bech32/Bech32m codec, and validation path currently on `origin/main` was audited across Rust crates, WebAssembly / browser clients, Flutter mobile, C++ / Qt, Python tools, and docs.

### 2.1 Codec & HRP Audit Matrix

| Surface / File | Current HRPs / Prefixes | Checksum & Wire Format on `main` | Audit Finding / Required Action |
| --- | --- | --- | --- |
| `rust/crates/mastercoin-wire/src/address.rs` | `bc`, `tb`, `bcrt` + Base58Check | BIP-173 Bech32 (v0) & BIP-350 Bech32m (v1), `<= 90` chars | Bitcoin L1 only. Unchanged. |
| `rust/crates/mastercoin-wire/src/qsb.rs` | `qs`, `qst`, `qsrt` | BIP-173 Bech32 (`const = 1`), v0 + 20B `Hash160(script)` | Config A QSB L1 only. Unchanged. |
| `rust/crates/mastercoin-wire/src/pq_hash.rs` | None (`AnyData` `"MCQR"` `0x01 \|\| scheme \|\| pq_root(32)`) | Binary `OP_RETURN` / `AnyData` (`McqrScheme`: `0x01`, `0x02`, `0x03`; non-zero 32B `pq_root`) | Reuse `McqrScheme` + non-zero `pq_root` invariant directly inside `v1` unified `msc1...` addresses. |
| `rust/crates/mastercoin-wire/src/uri.rs` | `mscp1`/`smscp1`/`tmscp1`/`rmscp1`, `msc1`/`tmsc1`/`rmsc1`, `qs1`/`qst1`/`qsrt1`, L1 | `validate_stark_bech32m_address` (BIP-350 Bech32m for `mscp*`); **`validate_hybrid_shielded_address` runs BIP-350 Bech32m polymod on 2,011-char `msc1...`** | **BUG ROOT CAUSE (breaks `wasm_smoke.mjs` CI on `main`)**: commit `1bd09398f7` ran Bech32m polymod on `msc1...` strings produced by `mastercoin-shielded`, which use 4-byte SHA-256d/SHA3-256 checksums, NOT Bech32m polymod. Delete `mscp*` branch; route `msc1`/`smsc1`/`tmsc1`/`rmsc1` strictly to `unified_addr::decode_unified_address` (compact BIP-350 Bech32m) and route `mscpool1`/`smscpool1`/`tmscpool1`/`rmscpool1` to 4-byte SHA-256d/SHA3-256 pool-prototype verification. |
| `rust/crates/mastercoin-stark/src/address.rs` & `src/lib.rs` | `mscp`, `smscp`, `tmscp`, `rmscp` | True BIP-350 Bech32m (`0x2bc8_30a3`), `0x00 \|\| pk_hash(32)` (33 B → 64/65 chars) | **Promote directly to flagship HRPs** (`msc`, `smsc`, `tmsc`, `rmsc`) by delegating to `mastercoin-wire::unified_addr`. Exact 33-byte `v0` payload (`63` chars Mainnet, `64` chars Signet/Testnet/Regtest); also accept `v1` (`116`/`117` chars) on decode and expose `encode_private_mcqr_address`. Delete `mscp`/`smscp`/`tmscp`/`rmscp`; preserve B-2 12-pair cross-network refusal test. |
| `rust/crates/mastercoin-private-sender/src/{lib.rs,hardening.rs,bin/*}` | Calls `mastercoin_stark::{encode,decode}_private_address*` | Inherits `mastercoin-stark` codec (plus local `bech32_v0_address` for `tb1q`/`bcrt1q` carrier funding) | Automatically switches to `smsc1...` (64 chars) / `tmsc1...` / `rmsc1...` / `msc1...` (63 chars) once `mastercoin-stark` delegates to `unified_addr`. Accept both `v0` and `v1` in `--to`. Update any assertions/help text expecting `smscp1` or length 65. |
| `rust/crates/mastercoin-shielded/src/subaddress.rs` | `msc`, `tmsc`, `rmsc` (`ShieldedSubaddress`, `ShieldedNetwork`) | **NOT Bech32m!** Base32 over `0x02 \|\| spend_pk(33) \|\| view_pk(33) \|\| mlkem768_ek(1184) \|\| sha3_256(4)` = 1,255 B | **Move OFF `msc1`!** Change `ShieldedNetwork::hrp()` to `"mscpool"` (Mainnet), `"smscpool"` (Signet), `"tmscpool"` (Testnet), `"rmscpool"` (Regtest) with strict `hrp_matches(self, other) = self == other` and always-on `hrp \|\| ':'` checksum domain separation. Keep `SHIELDED_SUBADDR_VERSION = 2` (zero version-byte churn). Clearly mark internal / Phase-2-prototype. |
| `rust/crates/mastercoin-shielded/src/wallet_daemon.rs` | `msc`, `tmsc`, `rmsc` (`HybridShieldedAddress`) | **NOT Bech32m!** Base32 over `0x01 \|\| spend_pk(33) \|\| x25519_pk(32) \|\| mlkem768_ek(1184) \|\| sha256d(4)` = 1,254 B | Inherits `ShieldedNetwork` (`mscpool` / `smscpool` / `tmscpool` / `rmscpool`). Update `SHIELDED_ADDR_HRP = "mscpool"` and always include `hrp \|\| ':'` in `shielded_addr_checksum_for_hrp`. Keep `SHIELDED_ADDR_VERSION = 1`. |
| `rust/crates/mastercoin-shielded/src/bin/{mastercoin-shielded-bridge.rs,mastercoin-shielded-wallet.rs}` & `tests/{native_btc_sbtc_bridge_e2e.rs,subaddress_e2e.rs,l2_daemon_store_escape_security.rs}` | `msc1`, `tmsc1`, `rmsc1` in CLI flags, help text, and test assertions | Calls `HybridShieldedAddress` & `ShieldedSubaddress` | Update prefix assertions and CLI usage strings to `mscpool1` / `smscpool1` / `tmscpool1` / `rmscpool1` (and add negative test confirming `msc1...` is refused by pool decoders). |
| `rust/crates/mastercoin-shielded/src/wallet_store.rs` | `mscseed1...` | Base32 + 4B SHA-256d over `0x01 \|\| seed(32)` | Secret recovery code, not a receiving address. Unchanged. |
| `rust/crates/mastercoin-shielded/src/l1_bridge.rs` | `bc`, `tb`, `bcrt` + Base58Check | BIP-173/350 L1 exit validation | Bitcoin L1 exit validation only. Unchanged. |
| `rust/crates/mastercoin-tx/src/{builder.rs,main.rs,wallet_quantum.rs}` | `bc`, `tb`, `bcrt`, Base58Check, `qs1`, `"MSC1"` 40B OP_RETURN magic | Delegates to `mastercoin_wire::Address` | No `mscp1`/`mscq1` codec present. Zero code changes required. |
| `rust/crates/mastercoin-wasm/src/lib.rs` | Currently emits `HybridShieldedAddress` (`msc1...`) & `ShieldedSubaddress` (`msc1...`), `qs1...`, L1 | Calls `HybridShieldedAddress`, `ShieldedSubaddress`, `MastercoinPaymentUri` | Add `mastercoin_wire::unified_addr::decode_unified_address` as branch #1 in `validate_address_impl` (`kind: "unified_msc1_v0"` / `"unified_msc1_v1"`), classify `mscpool1`/`smscpool1`/`tmscpool1`/`rmscpool1` as `"shielded_pool_prototype_v1"` / `"shielded_pool_prototype_v2"`, update `wasm_build_payment_uri` tests for both unified `msc1`/`smsc1` and internal `mscpool1`. |
| `web/mastercoin-wallet/{app.js,index.html,test/wasm_smoke.mjs}` | `msc1...`, `qs1...`, `bc1...`, `1...` | Calls `mastercoin_wasm.wasm` | **Currently RED in GitHub Actions (`web-wallet-pages.yml` & `release-wallet-bundles.yml`)** at `wasm_smoke.mjs:76` (`wasm_build_payment_uri`). Unblocked once `uri.rs` validates `mscpool1...` via 4B hash checksums AND `msc1...`/`smsc1...` via `unified_addr`. Update `wasm_smoke.mjs` assertions for `mscpool1...` (pool wallet) + unified `msc1`/`smsc1` (`v0`/`v1`) + `mscp1`/`mscq1` rejection. |
| `web/mastercoin-extension/{uri_parser.js,popup.js,test/*}` | `bc1`/`tb1`/`bcrt1`/Base58 (`uri_parser.js`); `msc1` (`popup.js`, `extension_test.mjs`) | `uri_parser.js` currently rejects `msc1`/`smsc1`/`tmsc1`/`rmsc1` | Extend `uri_parser.js` to accept canonical `msc1`/`smsc1`/`tmsc1`/`rmsc1` (and internal `mscpool1` if needed by popup) with strict single-case checks, rejecting `mscp1`/`mscq1`; update `extension_test.mjs` pool assertions to `mscpool1`. |
| `rust/crates/mastercoin-desktop/{src/lib.rs,ui/app.js,ui/index.html,tests/easy_exchange_api.rs}` | `msc1`/`tmsc1`/`rmsc1` (`lib.rs`); `mscp1`/`smscp1` hardcoded in `ui/index.html:270-271`, `ui/app.js`, `tests/easy_exchange_api.rs` | `validate_msc1_syntax` checks prefix + charset only (no checksum) | Remove all `mscp1`/`smscp1` strings/placeholders/fixtures; validate `msc1`/`smsc1`/`tmsc1`/`rmsc1` via `mastercoin_wire::unified_addr::decode_unified_address`; update internal pool-daemon bridge calls/labels to `mscpool1`/`smscpool1`/`tmscpool1`/`rmscpool1`. |
| `rust/crates/mastercoin-mobile-ffi/src/lib.rs` & `mobile/mastercoin_wallet/{lib/**,test/**}` | `msc1`/`tmsc1`/`rmsc1`, `qs1`, `qsb1`, L1 | `validate_address_impl` decodes `HybridShieldedAddress` + `ShieldedSubaddress`; Flutter `wallet_format.dart` & `qr_code.dart` match `msc1`/`tmsc1`/`rmsc1` | Add `decode_unified_address` as branch #1 in `mastercoin-mobile-ffi::validate_address_impl`; update pool prototype assertions & Dart helpers to recognize both flagship `msc1`/`smsc1`/`tmsc1`/`rmsc1` and internal `mscpool1`/`smscpool1`/`tmscpool1`/`rmscpool1`. |
| `rust/crates/mastercoin-swap/src/{pay_intent.rs,safety_receipt.rs,bin/mastercoin-preflight.rs}` & tests | `mscp1`, `smscp1`, `msc1`, `tmsc1`, `qs1`, `qst1`, `qsrt1`, `qsb1` | Prefix-only check in `pay_intent.rs` (missing `rmsc1`, no checksum verify!) | Delete `mscp1`/`smscp1` branches; classify `msc1`/`smsc1`/`tmsc1`/`rmsc1` via `mastercoin_wire::unified_addr::decode_unified_address` (`PaymentRail::MastercoinPlonky3Private`); classify `mscpool1`/`smscpool1`/`tmscpool1`/`rmscpool1` via pool checksum check (`PaymentRail::MastercoinShieldedPool`). Update `pay_intent_e2e.rs`, `easy_exchange_e2e.rs`, `safety_receipt_e2e.rs`. |
| `rust/crates/mastercoin-mcp/src/lib.rs` | Mentions `msc1...`, `tmsc1...`, `bc1...`, `tb1...`, `qs1...` in tool schemas | Schema text + generic charset validation | Update schema descriptions to reference unified `msc1`/`smsc1`/`tmsc1`/`rmsc1` (zero `mscp1`). |
| C++ core / RPC (`src/bech32.{h,cpp}`, `src/chainparams.cpp`, `src/key_io.cpp`, `src/omnicore/privatetransfer.cpp`, `src/omnicore/qsb/*`) | `bc`/`tb`/`bcrt` (`chainparams.cpp`), `qs`/`qst`/`qsrt` (`key_io.cpp`) | `bech32::Decode` enforces BIP-173/350; `privatetransfer.cpp` never parses addresses | **Zero C++ consensus/RPC changes required.** `privatetransfer.cpp` handles only raw 32-byte `pk_hash` / `AccountId` bytes. `key_io.cpp` handles only Bitcoin L1 + Config A QSB. |
| C++ Qt (`src/qt/shieldeddialog.{h,cpp}`, `src/qt/test/uritests.cpp`, `src/qt/test/lightmodetests.cpp`) | `msc`, `tmsc`, `rmsc` | Custom C++ base32 + 4B SHA-256d parity with `wallet_daemon.rs` | Update `activeShieldedHrp()` & `computeShieldedAddrChecksum()` to `mscpool` / `smscpool` / `tmscpool` / `rmscpool` with always-on `hrp \|\| ':'` domain tag (byte-for-byte parity with `wallet_daemon.rs`), and refresh `uritests.cpp` & `lightmodetests.cpp` assertions. |
| Python tools (`contrib/mastercoin/tools/{signet_pq_try_it.py,verify_milestones.py,tests/test_signet_pq_try_it.py}`) | Checks `priv.startswith("smscp1") and len(priv) == 65` and pool `tmsc1` | Parses `mastercoin-private-sender` & `mastercoin-shielded-wallet` CLI output | Update Plonky3 check to `priv.startswith("smsc1") and len(priv) == 64` (for `v0`, or `117` for `v1`), rename `alice_smscp1`/`bob_smscp1` → `alice_smsc1`/`bob_smsc1`, and update internal pool check from `tmsc1` → `smscpool1`. |
| Docs (`README.md`, `doc/mastercoin/{ADDRESS-FORMATS.md,MASTERCOIN-SPEC.md,VERIFY-MILESTONES.md,SIGNET-PQ-TRY-IT.md,STARK-PRIVATE-TRANSFER-SPEC.md,PRIVACY-FOUNDATION.md,CLEARINGHOUSE-AND-PRIVATE-LINK.md,STARK-BATCHING-DESIGN.md,CRYPTOGRAPHER-REVIEW-PACKET-299.md,DESKTOP-AND-QUANTUM-GUIDE.md,MOBILE-WALLET-DESIGN.md,README.md}`) | Document inverted `mscp1`/`smscp1` vs `msc1`/`tmsc1` prefixes | Conflicting guidance across docs | `ADDRESS-FORMATS.md` is rewritten in this PR; update all remaining docs in the implementation sweep to reference `UNIFIED-MSC1-ADDRESS-SPEC.md` and the single unified `msc1`/`smsc1`/`tmsc1`/`rmsc1` format. |

### 2.2 Root Cause of the `wasm_smoke.mjs` Failure on `main` (and Why Bare Bech32m Must Never Wrap ~2,015-Char ML-KEM Pool Payloads)

1. **Observed CI failure (`Web Wallet (GitHub Pages)` run `52118322345`):**
   - `web/mastercoin-wallet/test/wasm_smoke.mjs:53` calls `wasm_wallet_create`, which invokes `ShieldedWallet::address().encode_unified()` (`mastercoin-shielded/src/wallet_daemon.rs`).
   - That encoder emits a ~2,011-char string whose raw bytes end in a **4-byte domain-separated double-SHA-256 checksum** (`Mastercoin:ShieldedAddr:v1:`), *not* a 6-character BIP-350 Bech32m polymod checksum.
   - `wasm_smoke.mjs:76` passes `created.address` to `wasm_build_payment_uri` → `MastercoinPaymentUri::parse` (`rust/crates/mastercoin-wire/src/uri.rs:730`).
   - Commit `1bd09398f7` (PR `#872`) hardened `validate_hybrid_shielded_address` by running `bech32_polymod(&values) != BECH32M_CONST` on all `msc1...` strings, causing `wasm_smoke.mjs` to fail deterministically with:
     `AssertionError: WASM error: invalid recipient address: invalid Bech32m checksum in shielded address`.
2. **Mathematical BCH(6) Cycle-Length Proof (Why Moving the Pool Prototype off `msc1` Permanently Solves This):**
   - As documented in `src/bech32.cpp:150`, the BIP-173 / BIP-350 generator polynomial $g(x)$ over $\mathrm{GF}(32)$ is constructed from powers of a primitive element $e \in \mathrm{GF}(1024)$ of multiplicative order **$1023$** ($e^{1023} = 1$).
   - Consequently, the BCH code guarantees detection of up to 4 character errors for strings $\le 89$ chars and up to 3 errors for strings $\le 1023$ chars, **but fails to detect a 2-character error separated by exactly 1,023 positions** ($e^p + e^{p+1023} = 0$ in characteristic 2) for any string longer than 1,023 chars.
   - Moving the ~2,015-char ML-KEM-768 pool prototype off `msc1` onto `mscpool1` / `smscpool1` / `tmscpool1` / `rmscpool1` gives a razor-clean mathematical boundary:
     - **Flagship unified `msc1` / `smsc1` / `tmsc1` / `rmsc1` (`v0` = 63–64 chars, `v1` = 116–117 chars, hard ceiling `128` chars)** sit squarely inside BIP-350's mathematical guarantee (`v0` is inside the 4-error-detection $\le 89$-char optimum; `v1` is well inside the 1,023-char cycle) and **MUST** use strict BIP-350 Bech32m (`0x2bc8_30a3`).
     - **Internal Phase-2 pool prototype strings (`mscpool1` / `smscpool1` / `tmscpool1` / `rmscpool1`, 2,015–2,017 chars)** exceed the 1,023-char BCH cycle length and **MUST** continue to be verified by their existing 4-byte cryptographic hash checksums (`SHA-256d` / `SHA3-256`), never bare Bech32m polymod.

### 2.3 Interaction with Open PRs on `mastercoin-MSC/mastercoin-core`

- **PR `#923` (`docs/recommend-mscp1-default`):** **Held / Superseded.** Close referencing this spec and rewritten `doc/mastercoin/ADDRESS-FORMATS.md`.
- **PR `#934` (`muse/fl-20261227-1230-mcb-fix-pages-bech32m-wasm-smoke`):** Emergency CI hotfix for `wasm_smoke.mjs`. Compatible as a temporary stopgap; cleanly superseded by the bounded unified-`msc1` implementation PR specified in §5 (which moves `mastercoin-shielded` to `mscpool1`/`smscpool1`/`tmscpool1`/`rmscpool1` and routes `msc1`/`smsc1`/`tmsc1`/`rmsc1` strictly to `mastercoin-wire::unified_addr`).
- **PR `#933` (`feat/msc1-universal-subaddress-router`, `msc1u...` / `smsc1u...`):** **Must align before merge.** PR `#933` already uses `msc` / `smsc` / `tmsc` / `rmsc`, which aligns with this spec's 4-HRP table; however, its custom 5-bit witness-version-28 (`'u'`) framing diverges from §3.2's canonical 8-bit `version: u8` framing. Before PR `#933` merges, it must register its subaddress-router payload as **`v2` (`0x02`)** under `mastercoin-wire::unified_addr`.

---

## 3. Normative Specification

### 3.1 Exact Bech32m HRP Table

#### Flagship User-Facing Unified Addresses (BIP-350 Bech32m, `BECH32M_CONST = 0x2bc8_30a3`)
All canonical Mastercoin private/PQ receiving addresses use **BIP-350 Bech32m** with the standard 32-character Bech32 alphabet `qpzry9x8gf2tvdw0s3jn54khce6mua7l`, separator `'1'`, and a strict 1-to-1 bijection between `UnifiedNetwork` (`LedgerNetwork`) and HRP:

| `UnifiedNetwork` | Bech32m HRP | User-Facing Prefix | `v0` Length (33 B) | `v1` Length (66 B) |
| --- | --- | --- | --- | --- |
| `Mainnet` | `"msc"` | **`msc1...`** | **63 chars** | **116 chars** |
| `Signet` | `"smsc"` | **`smsc1...`** | **64 chars** | **117 chars** |
| `Testnet` | `"tmsc"` | **`tmsc1...`** | **64 chars** | **117 chars** |
| `Regtest` | `"rmsc"` | **`rmsc1...`** | **64 chars** | **117 chars** |

- **Network-scoped decode invariant (`decode_unified_address_for`):** Callers sending or receiving funds on a specific chain **MUST** call `decode_unified_address_for(expected_network, addr)` (never bare `decode_unified_address`). Every one of the **12 ordered cross-network pairs** (`Mainnet`, `Signet`, `Testnet`, `Regtest` with `minted != presented`) **MUST** fail closed with `UnifiedAddressError::WrongNetwork`, preserving 100% of PR `#757` B-2 burn resistance.

#### Internal / Deferred Phase-2 Off-Chain Pool Prototype Addresses (`mastercoin-shielded` ONLY — Non-User-Facing)
Evicted completely off `msc1` so zero ambiguity exists anywhere in Mastercoin:

| `ShieldedNetwork` | Pool Prototype HRP | Pool Prefix | Checksum & Wire Format |
| --- | --- | --- | --- |
| `Mainnet` *(internal/deferred)* | `"mscpool"` | `mscpool1...` | Base32 over `v1` primary (1,254 B, 4B `SHA-256d` w/ `hrp:` domain → 2,015 chars) or `v2` subaddr (1,255 B, 4B `SHA3-256` w/ `hrp:` domain → 2,016 chars) |
| `Signet` *(prototype)* | `"smscpool"` | `smscpool1...` | Same (2,016 / 2,017 chars) |
| `Testnet` *(prototype)* | `"tmscpool"` | `tmscpool1...` | Same (2,016 / 2,017 chars) |
| `Regtest` *(prototype)* | `"rmscpool"` | `rmscpool1...` | Same (2,016 / 2,017 chars) |

- **Symmetric HRP-bound domain separation for pool checksums:** Always hash `DOMAIN || hrp || ':' || payload` for all four pool HRPs (`mscpool`, `smscpool`, `tmscpool`, `rmscpool`) and enforce `ShieldedNetwork::hrp_matches(self, other) = self == other` (strict 4-way equality, separating `smscpool1` from `tmscpool1`).
- **Strict isolation:** `decode_unified_address` **MUST** reject `mscpool1`/`smscpool1`/`tmscpool1`/`rmscpool1` with `UnifiedAddressError::InvalidHrp`, and `ShieldedRecipient::decode_unified_any` **MUST** reject `msc1`/`smsc1`/`tmsc1`/`rmsc1` so pool and pool-less addresses can never cross-decode.

### 3.2 Versioned Payload Layout & Registry (Flagship `msc1` / `smsc1` / `tmsc1` / `rmsc1`)

The raw byte payload `P` is converted as an 8-bit byte slice into 5-bit Bech32m data words via BIP-173/350 `convert_bits(P, 8, 5, pad = true)` (MSB-first, trailing zero-pad bits strictly `0`), followed by the 6-word BIP-350 Bech32m checksum (`polymod(hrp_expand(hrp) || data || [0; 6]) ^ 0x2bc8_30a3`).

Byte `0` of `P` is the `version: u8` discriminator:

| Version Byte | Variant | Checksum Scheme | Exact Raw Payload `P` Layout (bytes) | Decoded Payload Size | Encoded String Length (`msc1` / `smsc1`,`tmsc1`,`rmsc1`) | Status / Default Role |
| --- | --- | --- | --- | --- | --- | --- |
| **`0x00` (`v0`)** | `ShieldedStarkV0` | **BIP-350 Bech32m** (`0x2bc8_30a3`) | `version(0x00, 1B) \|\| pk_hash(32B)` | **33 B** (53 data words, 1 zero pad bit) | **63 chars** (`msc1`) / **64 chars** (`smsc1`, `tmsc1`, `rmsc1`) | **Active — Exact `#751` Wire Layout.** Compact pool-less Plonky3 STARK shielded receiver (byte-for-byte identical payload to `mastercoin-stark/src/address.rs`, strictly `<= 89` chars BIP-350 4-error optimal). |
| **`0x01` (`v1`)** | `ShieldedMcqrV1` | **BIP-350 Bech32m** (`0x2bc8_30a3`) | `version(0x01, 1B) \|\| pk_hash(32B) \|\| mcqr_scheme(1B) \|\| mcqr_pq_root(32B)` | **66 B** (106 data words, 2 zero pad bits) | **116 chars** (`msc1`) / **117 chars** (`smsc1`, `tmsc1`, `rmsc1`) | **Active — Default Unified Receiver for Full Wallets.** Combines `#751` Plonky3 shielded receiver + `#271` hash-only `MCQR` PQ recovery/auth root in one compact Bech32m address. |
| `0x02..=0xFF` | *Reserved / Unknown* | — | Reserved (`0x02` reserved for PR `#933` universal subaddress router once aligned) | — | — | **MUST REJECT** (`UnsupportedVersion(v)`). |

#### Default Receiver Selection Policy
- **Full Mastercoin wallets** (Web WASM, Desktop, Mobile, Qt, CLI when holding an `MCQR` root) **default to `v1` (`0x01`, `ShieldedMcqrV1`)** — advertising both `#751` Plonky3 shielded receive (`pk_hash`) and `#271` hash-only post-quantum recovery/auth (`mcqr_scheme`, `mcqr_pq_root`) under one single `msc1...` / `smsc1...` / `tmsc1...` / `rmsc1...` string.
- **Pool-less Plonky3 STARK-only tools** (such as `mastercoin-private-sender` when no MCQR root is configured) emit **`v0` (`0x00`, `ShieldedStarkV0`)** (63/64 chars) and **accept both `v0` and `v1`** as valid shielded payment recipients (`pk_hash` sits at `payload[1..33]` in both `v0` and `v1`, making `v1` a strict superset of `v0`!).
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
pub const HRP_SIGNET: &str = "smsc";
pub const HRP_TESTNET: &str = "tmsc";
pub const HRP_REGTEST: &str = "rmsc";

pub const POOL_PROTO_HRP_MAINNET: &str = "mscpool";
pub const POOL_PROTO_HRP_SIGNET: &str = "smscpool";
pub const POOL_PROTO_HRP_TESTNET: &str = "tmscpool";
pub const POOL_PROTO_HRP_REGTEST: &str = "rmscpool";

pub const UNIFIED_VERSION_SHIELDED_V0: u8 = 0x00;
pub const UNIFIED_VERSION_SHIELDED_MCQR_V1: u8 = 0x01;

pub const V0_PAYLOAD_BYTES: usize = 33; // 1 + 32
pub const V1_PAYLOAD_BYTES: usize = 66; // 1 + 32 + 1 + 32

pub const MIN_UNIFIED_BECH32M_LEN: usize = 63;  // msc1 + 53 data + 6 cksum
pub const MAX_UNIFIED_BECH32M_LEN: usize = 128; // fits v0 (63..64) & v1 (116..117), well below 1023 BCH cycle

pub const BECH32M_CONST: u32 = 0x2bc8_30a3;
pub const BABY_BEAR_P: u32 = 0x7800_0001;
```

#### Canonical Encoding (`encode_unified_address`)
1. Validate inputs fail-closed before allocating output:
   - Validate `pk_hash` is canonical BabyBear (`< BABY_BEAR_P` per BE `u32` limb) and non-zero.
   - If `v1`, validate `mcqr_scheme` is a valid `McqrScheme` (`0x01..=0x03`) and `mcqr_pq_root` is non-zero.
2. Select `hrp = network.hrp()` (`"msc"`, `"smsc"`, `"tmsc"`, `"rmsc"`).
3. Assemble exact `payload` bytes (`33 B` for `v0`, `66 B` for `v1`).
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
   - Map `hrp` strictly via bijection:
     - `"msc"` → `Mainnet`
     - `"smsc"` → `Signet`
     - `"tmsc"` → `Testnet`
     - `"rmsc"` → `Regtest`
     - Anything else (including `"mscp"`, `"smscp"`, `"tmscp"`, `"rmscp"`, `"mscq"`, `"mscpool"`, `"smscpool"`, `"tmscpool"`, `"rmscpool"`, `"msc1"`) → `Err(InvalidHrp)`.
4. **Bech32 Character Decode & BIP-350 Checksum:**
   - Map every byte in `lower[sep + 1..]` through `BECH32_CHARSET`; unknown byte → `Err(InvalidCharacter)`.
   - Compute `polymod(hrp_expand(hrp) || data)`.
   - If `polymod != BECH32M_CONST` (including legacy BIP-173 `polymod == 1`) → `Err(InvalidChecksum)`.
5. **Strict 5-to-8 Bit Conversion (No Non-Zero / Excess Padding):**
   - Decode `data[..data.len() - 6]` with `convert_bits(5, 8, pad = false)`.
   - Reject if remaining `bits >= 5` or `((acc << (8 - bits)) & 0xff) != 0` → `Err(InvalidPadding)`.
   - If decoded `payload.is_empty()` → `Err(InvalidPayloadLength)`.
6. **Version Dispatch & Exact Payload Length (No Truncation, No Trailing Garbage):**
   - `version = payload[0]`.
   - `0x00`: require `payload.len() == 33` (else `Err(InvalidPayloadLength)`).
   - `0x01`: require `payload.len() == 66` (else `Err(InvalidPayloadLength)`).
   - Any other `v`: `Err(UnsupportedVersion(v))`.
7. **Semantic Field Validation:**
   - Validate `pk_hash = payload[1..33]` is canonical BabyBear (`< BABY_BEAR_P` per BE `u32` limb → else `Err(NonCanonicalDigest)`) and non-zero (`!= [0u8; 32]` → else `Err(ZeroPkHash)`).
   - If `version == 0x01`:
     - Validate `mcqr_scheme = McqrScheme::from_byte(payload[33])` → else `Err(UnsupportedMcqrScheme(payload[33]))`.
     - Validate `mcqr_pq_root = payload[34..66]` is non-zero → else `Err(ZeroMcqrRoot)`.
8. Return `Ok(UnifiedAddress { network, receiver })`.

*(Note on UI ergonomics: CLI/web/Qt/mobile UI layers may `.trim()` clipboard input at the UI boundary before calling `decode_unified_address`, while the protocol codec itself remains strictly non-trimming.)*

---

## 4. Explicit Deprecation & Removal Plan (`mscp1` / `mscq1` & Legacy Pool `msc1`)

Because Mastercoin shielded private transfers are **pre-mainnet** (`NEVER_ACTIVATED_BLOCK` on mainnet), this transition is a **clean break with zero backwards-compatibility baggage**:

1. **Immediate Hard Deletion of `mscp1` / `mscq1` (Zero Dual-Accept Fallback):**
   - **Delete** `HRP_MAINNET = "mscp"`, `HRP_TESTNET = "tmscp"`, `HRP_SIGNET = "smscp"`, `HRP_REGTEST = "rmscp"` from `rust/crates/mastercoin-stark/src/address.rs`.
   - **Delete** `validate_stark_bech32m_address` and all `mscp1`/`smscp1`/`tmscp1`/`rmscp1` prefix dispatch from `rust/crates/mastercoin-wire/src/uri.rs`.
   - **Delete** `mscp1`/`smscp1` branches from `rust/crates/mastercoin-swap/src/pay_intent.rs` and `rust/crates/mastercoin-desktop/ui/{index.html,app.js}`.
   - **Reject** `mscp1...`, `smscp1...`, `tmscp1...`, `rmscp1...`, `mscq1...`, `tmscq1...`, `rmscq1...`, `mscs1...`, `mscpinv1...`, and `msc1:` everywhere as `InvalidHrp` — **never** auto-rewrite or silently accept them.
2. **Immediate Eviction of Phase-2 Off-Chain Pool Prototype from `msc1` → `mscpool1`:**
   - Rename `mastercoin-shielded`'s `ShieldedNetwork` HRPs from `msc` / `tmsc` / `rmsc` to **`mscpool` / `smscpool` / `tmscpool` / `rmscpool`** in `subaddress.rs`, `wallet_daemon.rs`, `src/qt/shieldeddialog.cpp`, `mastercoin-wire/src/uri.rs`, and all dependent wallet/CLI/test files.
   - **Reject** any ~2,011-char string starting with `msc1` / `tmsc1` / `rmsc1` (zero backwards-compat fallback for pre-mainnet prototype pool addresses).
3. **Test Vectors & Live Signet Tooling:**
   - Replace every `mscp1`/`smscp1`/`tmscp1`/`rmscp1` test vector in `mastercoin-stark`, `mastercoin-wire`, `mastercoin-private-sender`, `mastercoin-swap`, `mastercoin-desktop`, and `contrib/mastercoin/tools/{signet_pq_try_it.py,tests/test_signet_pq_try_it.py}` with the canonical `msc1`/`smsc1`/`tmsc1`/`rmsc1` vectors from §6.
   - Signet wallets generated before this change re-derive the **exact same `pk_hash`** from the same 32-byte master seed; running `mastercoin-private-sender pq-shielded-receive --wallet <path>` immediately prints the new 64-char `smsc1...` address without moving funds or regenerating seeds.
4. **Open PR Cleanup:**
   - Close PR `#923` (`docs/recommend-mscp1-default`) referencing this spec and rewritten `doc/mastercoin/ADDRESS-FORMATS.md`.
   - Supersede PR `#934` once the bounded implementation PR lands.
   - Align PR `#933` (`msc1u...` / `smsc1u...`) to register as `v2` (`0x02`) under `mastercoin-wire::unified_addr` before merge.

---

## 5. Bounded File-by-File Implementation Spec (For Muse Code — Single Clean PR)

Muse Code should implement the entire migration in **one bounded PR** on a fresh branch from `origin/main` (e.g., `muse/impl-unified-msc1-address`), touching **only** the files listed below, keeping `rust/` strictly `std`-only (zero new external `crates.io` dependencies) and zero C++ consensus edits.

### Group A — Canonical Single Source of Truth (`mastercoin-wire`)
1. **`rust/crates/mastercoin-wire/src/unified_addr.rs`** *(NEW)*:
   - Implement `UnifiedNetwork` (`Mainnet`, `Signet`, `Testnet`, `Regtest` → HRPs `"msc"`, `"smsc"`, `"tmsc"`, `"rmsc"`), `UnifiedReceiver` (`ShieldedStarkV0 { pk_hash: [u8; 32] }`, `ShieldedMcqrV1 { pk_hash: [u8; 32], mcqr_scheme: McqrScheme, mcqr_pq_root: [u8; 32] }`), `UnifiedAddress`, `UnifiedAddressError`, `encode_unified_address`, `decode_unified_address`, `decode_unified_address_for`, plus `validate_pool_prototype_address` (verifying internal `mscpool1`/`smscpool1`/`tmscpool1`/`rmscpool1` 4-byte `SHA-256d` / `SHA3-256` checksums with `hrp:` domain separation).
   - Include unit tests for **all 8 valid vectors (+ uppercase QR parity) + all 33 adversarial vectors** from §6, plus the exhaustive 16-case (`4 × 4`) B-2 cross-network matrix for both `v0` and `v1`.
2. **`rust/crates/mastercoin-wire/src/hash.rs`**:
   - Add zero-dependency `pub fn sha3_256(data: &[u8]) -> [u8; 32]` (Keccak-f[1600], NIST FIPS 202 `0x06` padding) with NIST empty/`"abc"` test vectors so `unified_addr.rs` / `uri.rs` can verify internal `mscpool1` v2 subaddress checksums without circular crate dependencies.
3. **`rust/crates/mastercoin-wire/src/lib.rs`**:
   - Export `pub mod unified_addr;` and re-export `UnifiedAddress`, `UnifiedAddressError`, `UnifiedNetwork`, `UnifiedReceiver`, `decode_unified_address`, `decode_unified_address_for`, `encode_unified_address`.
4. **`rust/crates/mastercoin-wire/src/uri.rs`**:
   - Delete `validate_stark_bech32m_address`, `validate_hybrid_shielded_address`, `STARK_ADDRESS_VERSION`, and all `mscp1`/`smscp1`/`tmscp1`/`rmscp1` dispatch.
   - Route `classify_and_validate_recipient` cleanly by HRP (zero length-multiplexing hacks!):
     - `msc1` / `smsc1` / `tmsc1` / `rmsc1` → `unified_addr::decode_unified_address(addr)` → `RecipientKind::StarkPrivate` (or `UnifiedShielded`) with exact `UriNetwork::{Mainnet, Signet, Testnet, Regtest}`.
     - `mscpool1` / `smscpool1` / `tmscpool1` / `rmscpool1` → `unified_addr::validate_pool_prototype_address(addr)` (4B SHA-256d / SHA3-256 checksum — **permanently fixes `wasm_smoke.mjs`!**) → `RecipientKind::ShieldedHybridPq`.
     - `qs1` / `qst1` / `qsrt1` → `decode_qsb_address` → `RecipientKind::QsbL1`.
     - Bitcoin L1 → `Address::parse` → `RecipientKind::BitcoinL1`.
   - Update `uri.rs` unit tests to use §6 `msc1`/`smsc1`/`tmsc1`/`rmsc1` vectors, `mscpool1` pool vectors, and assert `mscp1`/`smscp1`/`mscq1` URIs fail closed.

### Group B — Flagship Plonky3 STARK & Private Sender (`mastercoin-stark`, `mastercoin-private-sender`)
5. **`rust/crates/mastercoin-stark/Cargo.toml`**:
   - Add workspace path dependency `mastercoin-wire = { path = "../mastercoin-wire" }` (still zero new external crates; `mastercoin-wire` is `std`-only).
6. **`rust/crates/mastercoin-stark/src/address.rs`** & **`rust/crates/mastercoin-stark/src/lib.rs`**:
   - Update `HRP_MAINNET = "msc"`, `HRP_SIGNET = "smsc"`, `HRP_TESTNET = "tmsc"`, `HRP_REGTEST = "rmsc"` (re-exported from `mastercoin_wire::unified_addr`).
   - Implement `encode_private_address(network, pk_hash)` via `encode_unified_address(to_unified_net(network), &UnifiedReceiver::ShieldedStarkV0 { pk_hash: pk_hash.to_bytes() })`.
   - Implement `encode_private_mcqr_address(network, pk_hash, mcqr_scheme, mcqr_pq_root)` via `UnifiedReceiver::ShieldedMcqrV1`.
   - Implement `decode_private_address(addr)` & `decode_private_address_for(network, addr)` via `decode_unified_address*`, accepting **both `v0` (63/64 chars) and `v1` (116/117 chars)** (extracting `pk_hash` as canonical `StarkDigest`) and preserving all 12 cross-network B-2 refusal pairs.
   - Update unit tests in `address.rs` to assert `msc1` (63 chars), `smsc1` / `tmsc1` / `rmsc1` (64 chars), `v1` (116/117 chars), B-2 12-pair refusal, and refusal of `mscp1`/`smscp1`/`mscq1`/`mscpool1`.
7. **`rust/crates/mastercoin-private-sender/src/{lib.rs,hardening.rs,bin/mastercoin-private-sender.rs,bin/mcpt-gen.rs}`**:
   - Verify CLI outputs `private_address=smsc1...` (64 chars) / `rmsc1...` / `msc1...` (63 chars), accepts both `v0` and `v1` in `--to`, and update any tests/help text expecting `smscp1` or length 65.

### Group C — Evict Phase-2 Off-Chain Pool Prototype Off `msc1` (`mastercoin-shielded`, `src/qt/`)
8. **`rust/crates/mastercoin-shielded/src/subaddress.rs`**:
   - Change `ShieldedNetwork::hrp()` / `prefix()` / `split_prefix()` to `"mscpool"` (`mscpool1`), `"smscpool"` (`smscpool1`), `"tmscpool"` (`tmscpool1`), `"rmscpool"` (`rmscpool1`) and `hrp_matches(self, other) = self == other`.
   - Update `SHIELDED_SUBADDR_HRP = "mscpool"`, `SHIELDED_SUBADDR_HRP_SIGNET = "smscpool"`, `SHIELDED_SUBADDR_HRP_TESTNET = "tmscpool"`, `SHIELDED_SUBADDR_HRP_REGTEST = "rmscpool"`.
   - Always include `hrp || ':'` in `subaddr_checksum_for_hrp`. Mark module doc clearly as internal / Phase-2-prototype.
9. **`rust/crates/mastercoin-shielded/src/wallet_daemon.rs`**:
   - Update `SHIELDED_ADDR_HRP = "mscpool"`, always include `hrp || ':'` in `shielded_addr_checksum_for_hrp`, and update doc comments/error strings from `msc1`/`tmsc1`/`rmsc1` to `mscpool1`/`smscpool1`/`tmscpool1`/`rmscpool1`.
10. **`rust/crates/mastercoin-shielded/src/bin/{mastercoin-shielded-bridge.rs,mastercoin-shielded-wallet.rs}`** & **`rust/crates/mastercoin-shielded/tests/{native_btc_sbtc_bridge_e2e.rs,subaddress_e2e.rs,l2_daemon_store_escape_security.rs}`**:
    - Update pool prefix assertions and CLI usage strings to `mscpool1` / `smscpool1` / `tmscpool1` / `rmscpool1`, and add a regression check verifying `msc1...` is refused by pool decoders.
11. **`src/qt/shieldeddialog.{h,cpp}`**, **`src/qt/test/uritests.cpp`**, **`src/qt/test/lightmodetests.cpp`**:
    - Update `activeShieldedHrp()` (`mscpool` / `smscpool` / `tmscpool` / `rmscpool`) and `computeShieldedAddrChecksum()` (always hash `hrp || ':'`) for byte-for-byte parity with `wallet_daemon.rs`, and update `uritests.cpp` & `lightmodetests.cpp` prefix assertions.

### Group D — WASM, Web Wallet, Extension, Swap, Desktop, Mobile & MCP
12. **`rust/crates/mastercoin-wasm/src/lib.rs`**:
    - Add `mastercoin_wire::unified_addr::decode_unified_address` as branch #1 in `validate_address_impl` (`kind: "unified_msc1_v0"` or `"unified_msc1_v1"`, `network`, `private: true`, `quantum_safe: true`, `mcqr_bound: true/false`), before internal pool fallback (`mscpool1`/`smscpool1`/`tmscpool1`/`rmscpool1`).
    - Update `wasm_wallet_create` / `wasm_wallet_subaddress` tests for `mscpool1...` and add unit tests verifying `wasm_build_payment_uri` + `wasm_validate_address` on both §6 `msc1`/`smsc1` (`v0`/`v1`) and `mscpool1` addresses while rejecting `mscp1`/`mscq1` and tampered checksums.
13. **`web/mastercoin-wallet/{test/wasm_smoke.mjs,app.js,index.html}`**:
    - Update `wasm_smoke.mjs` pool assertions to `mscpool1` (now **GREEN** in CI!) AND add smoke assertions calling `wasm_validate_address` + `wasm_build_payment_uri` on §6 `V0_MAINNET` (`msc1...`), `V1_MAINNET` (`msc1...`), `V1_SIGNET` (`smsc1...`), and asserting `ADV_LEGACY_HRP_MSCP`, `ADV_LEGACY_HRP_MSCQ`, and `ADV_BAD_CHECKSUM` return `valid: false`.
14. **`web/mastercoin-extension/{uri_parser.js,popup.js,test/uri_parser_test.mjs,test/extension_test.mjs}`**:
    - Support canonical `msc1`/`smsc1`/`tmsc1`/`rmsc1` in `uri_parser.js` (strict single-case + charset check, refusing `mscp1`/`mscq1`); update `extension_test.mjs` pool-wallet assertions to `mscpool1`.
15. **`rust/crates/mastercoin-swap/src/{pay_intent.rs,safety_receipt.rs,bin/mastercoin-preflight.rs}`** & **`rust/crates/mastercoin-swap/tests/{pay_intent_e2e.rs,easy_exchange_e2e.rs,safety_receipt_e2e.rs}`**:
    - Delete `mscp1`/`smscp1` branches in `classify_destination`.
    - Classify `msc1`/`smsc1`/`tmsc1`/`rmsc1` via `mastercoin_wire::unified_addr::decode_unified_address` (`PaymentRail::MastercoinPlonky3Private`); classify `mscpool1`/`smscpool1`/`tmscpool1`/`rmscpool1` via `validate_pool_prototype_address` (`PaymentRail::MastercoinShieldedPool`). Update all swap E2E tests.
16. **`rust/crates/mastercoin-desktop/{src/lib.rs,ui/app.js,ui/index.html,tests/easy_exchange_api.rs}`**:
    - Remove all `mscp1`/`smscp1` strings/placeholders/fixtures (`ui/index.html:270-271`, `ui/app.js`, `easy_exchange_api.rs`); validate `msc1`/`smsc1`/`tmsc1`/`rmsc1` via `mastercoin_wire::unified_addr::decode_unified_address`; update internal pool-daemon bridge labels/prefixes to `mscpool1`/`smscpool1`/`tmscpool1`/`rmscpool1`.
17. **`rust/crates/mastercoin-mobile-ffi/src/lib.rs`** & **`mobile/mastercoin_wallet/{lib/utils/wallet_format.dart,lib/utils/qr_code.dart,lib/screens/*.dart,test/*.dart}`**:
    - Add `decode_unified_address` as branch #1 in `mastercoin-mobile-ffi::validate_address_impl`; update Dart `detectAddressRail` & `qr_code.dart` to recognize `msc1`/`smsc1`/`tmsc1`/`rmsc1` (primary) and `mscpool1`/`smscpool1`/`tmscpool1`/`rmscpool1` (internal pool prototype); update tests.
18. **`rust/crates/mastercoin-mcp/src/lib.rs`**:
    - Update tool schema descriptions to reference unified `msc1`/`smsc1`/`tmsc1`/`rmsc1`.

### Group E — Verification Scripts & Remaining Docs
19. **`contrib/mastercoin/tools/{signet_pq_try_it.py,verify_milestones.py,tests/test_signet_pq_try_it.py}`**:
    - Update Plonky3 Signet check from `smscp1` (65 chars) → `smsc1` (64 chars for `v0`, 117 chars for `v1`), rename `alice_smscp1`/`bob_smscp1` → `alice_smsc1`/`bob_smsc1`, and update internal pool check from `tmsc1` → `smscpool1`.
20. **Remaining Docs Sweep** *(note: `doc/mastercoin/ADDRESS-FORMATS.md` is already rewritten in this PR)*:
    - `README.md`
    - `doc/mastercoin/MASTERCOIN-SPEC.md`
    - `doc/mastercoin/VERIFY-MILESTONES.md`
    - `doc/mastercoin/SIGNET-PQ-TRY-IT.md`
    - `doc/mastercoin/STARK-PRIVATE-TRANSFER-SPEC.md`
    - `doc/mastercoin/PRIVACY-FOUNDATION.md`
    - `doc/mastercoin/CLEARINGHOUSE-AND-PRIVATE-LINK.md`
    - `doc/mastercoin/STARK-BATCHING-DESIGN.md`
    - `doc/mastercoin/CRYPTOGRAPHER-REVIEW-PACKET-299.md`
    - `doc/mastercoin/DESKTOP-AND-QUANTUM-GUIDE.md`
    - `doc/mastercoin/MOBILE-WALLET-DESIGN.md`
    - `doc/mastercoin/README.md`

### Required Verification Commands for Implementation PR
```sh
cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-wire -p mastercoin-stark -p mastercoin-private-sender -p mastercoin-shielded -p mastercoin-wasm -p mastercoin-swap -p mastercoin-desktop -p mastercoin-mobile-ffi
(cd web/mastercoin-wallet && ./build.sh && node test/wasm_smoke.mjs && node test/security_hardening.mjs)
node --test web/mastercoin-extension/test/uri_parser_test.mjs web/mastercoin-extension/test/extension_test.mjs
python3 -m unittest contrib/mastercoin/tools/tests/test_signet_pq_try_it.py -v
python3 contrib/mastercoin/tools/check_doc_links.py
# Confirm zero stale mscp1/mscq1 user-facing references outside deprecation/rejection tests & historical changelogs:
git grep -i -E 'mscp1|smscp1|tmscp1|rmscp1|mscq1|tmscq1|rmscq1' -- rust/ web/ mobile/ contrib/ doc/mastercoin/ README.md
```

---

## 6. Canonical & Adversarial Test Vectors

All strings below are **exact, mathematically verified BIP-350 Bech32m encodings** (`BECH32M_CONST = 0x2bc8_30a3`) computed from deterministic reference inputs matching `rust/crates/mastercoin-stark/src/address.rs`:

- **`pk_hash` (32 bytes, canonical BabyBear `StarkDigest([11, 22, 33, 44, 55, 66, 77, 88])`):**
  `0000000b00000016000000210000002c00000037000000420000004d00000058`
- **`mcqr_scheme` (`1` byte):** `0x01` (`McqrScheme::WotsSha256Merkle`)
- **`mcqr_pq_root` (32 bytes, non-zero):**
  `101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f`

### 6.1 Valid Canonical Vectors (Must Round-Trip)

| Vector ID | Version | Network (HRP) | Len | Exact BIP-350 Bech32m String |
| --- | --- | --- | --- | --- |
| `V0_MAINNET` | `0x00` | Mainnet (`msc`) | 63 | `msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6` |
| `V0_SIGNET` | `0x00` | Signet (`smsc`) | 64 | `smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swf7tvu` |
| `V0_TESTNET` | `0x00` | Testnet (`tmsc`) | 64 | `tmsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sgclhu0` |
| `V0_REGTEST` | `0x00` | Regtest (`rmsc`) | 64 | `rmsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sjpr0e8` |
| `V1_MAINNET` | `0x01` | Mainnet (`msc`) | 116 | `msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9ul680km` |
| `V1_SIGNET` | `0x01` | Signet (`smsc`) | 117 | `smsc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9u0hpdln` |
| `V1_TESTNET` | `0x01` | Testnet (`tmsc`) | 117 | `tmsc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9ue4ujr3` |
| `V1_REGTEST` | `0x01` | Regtest (`rmsc`) | 117 | `rmsc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9uxyc8mq` |

- **Uppercase QR equivalence:** Every vector above converted via `.to_ascii_uppercase()` (e.g., `MSC1QYQQQQQT...`) **MUST** decode to the exact same `UnifiedAddress` and re-encode to lowercase.

### 6.2 Adversarial Rejection Vectors (Every One Must Fail Closed)

Unless noted, malformed-payload vectors carry **valid recomputed BIP-350 Bech32m checksums** so they specifically exercise the target invariant rather than failing early on checksum verification.

| # | Vector ID | Attack Class | Input String | Expected Error |
| --- | --- | --- | --- | --- |
| 1 | `ADV_EMPTY` | Empty input | `""` | `Empty` |
| 2 | `ADV_BAD_CHECKSUM` | 1-char checksum bitflip | `msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfrq` | `InvalidChecksum` |
| 3 | `ADV_PLAIN_BECH32` | Legacy BIP-173 (`const = 1`) instead of Bech32m | `msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sktt9xc` | `InvalidChecksum` |
| 4 | `ADV_CROSS_NET_SIGNET_ON_MAIN` | Cross-network decode (`V0_SIGNET` on `Mainnet`) | `smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swf7tvu` | `WrongNetwork` (via `decode_for(Mainnet)`) |
| 5 | `ADV_CROSS_NET_SIGNET_ON_TEST` | **B-2 burn (`V0_SIGNET` on `Testnet`)** | `smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swf7tvu` | `WrongNetwork` (via `decode_for(Testnet)`) |
| 6 | `ADV_CROSS_NET_TEST_ON_SIGNET` | **B-2 burn (`V1_TESTNET` on `Signet`)** | `tmsc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9ue4ujr3` | `WrongNetwork` (via `decode_for(Signet)`) |
| 7 | `ADV_CROSS_NET_REG_ON_SIGNET` | **B-2 burn (`V0_REGTEST` on `Signet`)** | `rmsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sjpr0e8` | `WrongNetwork` (via `decode_for(Signet)`) |
| 8 | `ADV_LEGACY_HRP_MSCP` | Retired `mscp1` HRP (valid checksum) | `mscp1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s4tsk07` | `InvalidHrp` |
| 9 | `ADV_LEGACY_HRP_SMSCP` | Retired `smscp1` HRP (valid checksum) | `smscp1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s8ymq8z` | `InvalidHrp` |
| 10 | `ADV_LEGACY_HRP_TMSCP` | Retired `tmscp1` HRP (valid checksum) | `tmscp1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s22y4g4` | `InvalidHrp` |
| 11 | `ADV_LEGACY_HRP_RMSCP` | Retired `rmscp1` HRP (valid checksum) | `rmscp1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9stx38ck` | `InvalidHrp` |
| 12 | `ADV_LEGACY_HRP_MSCQ` | Forbidden `mscq1` HRP (valid checksum) | `mscq1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9uzy3yv0` | `InvalidHrp` |
| 13 | `ADV_POOL_HRP_REJECTED` | Internal `mscpool1` HRP rejected by unified decoder | `mscpool1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swgpkk9` | `InvalidHrp` |
| 14 | `ADV_TOO_SHORT_62C` | Below `MIN_UNIFIED_BECH32M_LEN = 63` (32 B on `msc1`) | `msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqqqfphmr6` | `InvalidLength` |
| 15 | `ADV_V0_TRUNCATED_32B` | `v0` truncated to 32 bytes (63 chars on `smsc1`) | `smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqqq54qyxv` | `InvalidPayloadLength` |
| 16 | `ADV_V0_TRAILING_34B` | `v0` + 1 trailing `0x00` garbage byte (34 B) | `msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqqrh2ljw` | `InvalidPayloadLength` |
| 17 | `ADV_V1_TRUNCATED_65B` | `v1` truncated to 65 bytes | `msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfwr5h608` | `InvalidPayloadLength` |
| 18 | `ADV_V1_TRAILING_67B` | `v1` + 1 trailing `0x00` garbage byte (67 B) | `msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9uqqraar9p` | `InvalidPayloadLength` |
| 19 | `ADV_OVERSIZED_129C` | Oversized (`129 > MAX_UNIFIED_BECH32M_LEN = 128`) | `msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw97424242424242s06j0ed` | `InvalidLength` |
| 20 | `ADV_UNKNOWN_VER_02` | Reserved version byte `0x02` | `msc1qgqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s7qc79a` | `UnsupportedVersion(0x02)` |
| 21 | `ADV_UNKNOWN_VER_FF` | Unknown version byte `0xFF` | `smsc1luqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s8qju0q` | `UnsupportedVersion(0xFF)` |
| 22 | `ADV_V0_NONZERO_PAD` | `v0` non-zero trailing pad bit (valid checksum) | `msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq937p0u7g` | `InvalidPadding` |
| 23 | `ADV_V1_NONZERO_PAD` | `v1` non-zero trailing pad bit (valid checksum) | `msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9azvn6tf` | `InvalidPadding` |
| 24 | `ADV_NONCANON_BABYBEAR` | `pk_hash` limb 0 `== BABY_BEAR_P` (`0x78000001`) | `smsc1qpuqqqqpqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swxmux3` | `NonCanonicalDigest` |
| 25 | `ADV_ZERO_PK_HASH` | All-zero `pk_hash` (`[0u8; 32]`) | `msc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq09pgzh` | `ZeroPkHash` |
| 26 | `ADV_V1_BAD_MCQR_SCHEME_00` | `v1` invalid `mcqr_scheme = 0x00` | `msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqqszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9uzdycsu` | `UnsupportedMcqrScheme(0x00)` |
| 27 | `ADV_V1_BAD_MCQR_SCHEME_04` | `v1` unknown `mcqr_scheme = 0x04` | `msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9spqszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9uax5adz` | `UnsupportedMcqrScheme(0x04)` |
| 28 | `ADV_V1_ZERO_MCQR_ROOT` | `v1` all-zero `mcqr_pq_root` (`[0u8; 32]`) | `msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9qqvpy` | `ZeroMcqrRoot` |
| 29 | `ADV_MIXED_CASE` | Mixed ASCII case (`Msc1...`) | `Msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6` | `MixedCase` |
| 30 | `ADV_DOUBLE_SEP` | Double separator (`msc11...` → `hrp = "msc1"`) | `msc11qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6` | `InvalidHrp` |
| 31 | `ADV_INVALID_CHAR` | Character outside Bech32 charset (`'b'`) | `msc1bqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6` | `InvalidCharacter` |
| 32 | `ADV_LEADING_SPACE` | Leading ASCII space (strict codec must not trim) | `" msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6"` | `InvalidCharacter` |
| 33 | `ADV_MISSING_SEP` | 63 chars with no `'1'` separator | `mscqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq` | `MissingSeparator` |

### 6.3 Required Exhaustive B-2 Cross-Network Matrix Test

The implementation PR **MUST** include an exhaustive 16-case (`4 × 4`) test over `ALL_NETWORKS = [Mainnet, Signet, Testnet, Regtest]` for **both `v0` and `v1`**:
- For each `minted` in `ALL_NETWORKS`, derive `pk_hash = hash_pk(minted, &sk)` and encode both `v0` and `v1`.
- For each `presented` in `ALL_NETWORKS`:
  - `presented == minted` → `decode_unified_address_for(presented, &addr)` **MUST** return `Ok(...)`.
  - `presented != minted` (all **12** cross-network pairs, explicitly including `Signet ↔ Testnet`) → `decode_unified_address_for(presented, &addr)` **MUST** return `Err(UnifiedAddressError::WrongNetwork)`.
