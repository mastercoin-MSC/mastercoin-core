# Mastercoin Browser Extension (Chrome · Brave · Edge — Manifest V3)

Zero-`npm` Manifest V3 browser wallet extension powered by Mastercoin's Rust WebAssembly core (`rust/crates/mastercoin-wasm`). The shielded prototype path stays `std`-only; the Signet `smsc1` view reuses the Plonky3 boundary crates `mastercoin-stark` and `mastercoin-ledger-core`.

## Features
- **Encrypted `MCW1` Vault:** Passphrase-encrypted vault stored locally in `chrome.storage.local` — byte-for-byte portable with **Mastercoin Desktop**, **Mastercoin Mobile**, and **Mastercoin Web PWA**.
- **Per-Origin Unlinkable Subaddresses:** Approving a site in the popup derives a fresh, unlinkable `msc1...` hybrid-PQ subaddress dedicated to that origin.
- **Zero Secret Leakage:** Web pages can only call a strict allowlist on `window.mastercoin`; raw seeds, passphrases, and `MCW1` vault bytes are never exposed to content scripts or dApps.
- **Strict MV3 Security:** `storage`-only permission, HTTPS + loopback-only content script injection, and strict `script-src 'self' 'wasm-unsafe-eval'; object-src 'none'` CSP.

## Build & Load Unpacked (30 seconds)

```sh
# 1. Install wasm32 target once
rustup target add wasm32-unknown-unknown

# 2. Build mastercoin_wasm.wasm + stage dist/ + SHA256SUMS.txt
bash web/mastercoin-extension/build.sh

# 3. Run automated MV3 & live WASM tests
node --test web/mastercoin-extension/test/extension_test.mjs
```

Then in **Chrome / Brave / Edge**:
1. Open `chrome://extensions`
2. Enable **Developer mode** (top right)
3. Click **Load unpacked** and select `web/mastercoin-extension/dist/`

## dApp Integrator API (`window.mastercoin`)

```js
// Request connection (triggers user approval prompt in the Mastercoin popup)
const { address } = await window.mastercoin.connect();

// Classify any Mastercoin / Bitcoin / QSB / Shielded address via Rust WASM
const info = await window.mastercoin.classifyAddress(address);

// Build a universal mastercoin: payment URI
const { uri } = await window.mastercoin.buildPaymentUri({
  asset_id: 31, // USDT
  amount: 2500000000, // 25.00 in 1e8 atomic units
  accepted_rails: ["btc", "xmr", "arb-usdt"],
});
```
