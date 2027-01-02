# Mastercoin Universal Wallet-Commerce Bridge

Zero-dependency pure ESM JavaScript (`Node.js 22+` and modern browsers) connector and cross-wallet interop suite for Mastercoin commerce apps (**POS**, **Subscriptions**, **Classifieds**, **Property MLS**, **Shopify/WooCommerce storefronts**).

- **Zero external npm/CDN dependencies** (includes pure-JS FIPS 180-4 SHA-256)
- **Zero `innerHTML` / DOM sinks** and **zero secret/private-key handling**
- **Fail-closed pre-validation** on every checkout URI, subscription mandate, loopback URL, and RFC 9162 Merkle receipt

## Architecture

```
+-----------------------------------------------------------------------------+
|  Merchant & Commerce Web Apps                                               |
|  (POS, Subscriptions, Classifieds, Property MLS, Shopify / WooCommerce)     |
+--------------------------------------+--------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------+
|  wallet_provider_client.mjs (Zero-Dep ESM Fail-Closed Pre-Validator)        |
|  - detectMastercoinWallets(env)                                             |
|  - requestCommerceCheckout({ uri, network, provider, ... })                 |
|    * Strict mastercoin://pay?, mastercoin://escrow?, mastercoin-draft://pay?|
|    * Rejects retired prefixes, Exodus, cross-net, duplicates, draft-spoof   |
|  - requestSubscriptionApproval({ mandate, provider })                       |
|    * Enforces subscriptions.rs (protocolFeeBps === 0, BigInt caps, window)  |
|  - verifyReceiptAcrossWallets({ receipt, provider })                        |
|    * Offline RFC 9162 SHA-256 (0x00/0x01) Merkle verifier + cross-check     |
+------+--------------------+--------------------+--------------------+-------+
       |                    |                    |                    |
       v                    v                    v                    v
+--------------+    +---------------+    +---------------+    +---------------+
| 1. Extension |    | 2. Desktop    |    | 3. Mobile FFI |    | 4. Web PWA    |
| window.      |    | 127.0.0.1     |    | Universal Link|    | wallet.       |
| mastercoin   |    | Loopback ONLY |    | / mastercoin: |    | mastercoin.org|
| (postMessage)|    | (SSRF-guarded)|    | (iOS/Android) |    | (HTTPS handoff|
+--------------+    +---------------+    +---------------+    +---------------+
```

## Developer Integration Matrix (All 4 Mastercoin Wallet Surfaces)

| Capability / Surface | 1. Browser Extension (`window.mastercoin`) | 2. Web Wallet PWA (`wallet.mastercoin.org`) | 3. Desktop (`mastercoin-desktop`) | 4. Mobile FFI (`mastercoin-mobile`) |
| --- | --- | --- | --- | --- |
| **Detection Signal** | `window.mastercoin?.isMastercoin === true` | Always available (universal HTTPS fallback) | Explicit `desktopBridgeUrl` strictly on `127.0.0.1:<port>` | Mobile UA (`iPhone`/`iPad`/`Android`) or `env.mobile === true` |
| **Transport** | Scoped `window.postMessage` (`mastercoin-provider-v1`) | HTTPS deep-link (`https://wallet.mastercoin.org/?action=...`) | Loopback HTTP POST (`http://127.0.0.1:<port>/v1/commerce/checkout`) | HTTPS Universal Link (`https://wallet.mastercoin.org/app`) or `mastercoin://` |
| **Signed Checkout (`mastercoin://pay?`, `escrow?`)** | `provider.requestFreebayCheckout(uri)` | `?action=checkout&net=...&uri=...` | `POST /v1/commerce/checkout` (`isDraft: false`) | Universal Link / `mastercoin://` handoff into mobile FFI parser |
| **Unsigned Draft (`mastercoin-draft://pay?`)** | `provider.requestDraftCheckout(uri, parsed)` *(never spoofed to signed)* | `?action=draft-checkout&net=...&uri=...` | `POST /v1/commerce/checkout` (`isDraft: true`) | Universal Link draft handoff (explicit unsigned badge in mobile UI) |
| **Subscriptions (`subscriptions.rs`)** | `provider.requestSubscriptionMandate(mandate)` | `?action=subscription-mandate&protocolFeeBps=0&...` | Local `SubscriptionBook` approval modal | Mobile FFI `SubscriptionBook` mandate approval |
| **Receipt Verification (RFC 9162)** | Local SHA-256 (`0x00`/`0x01`) + `provider.verifyCommerceReceipt` fail-closed cross-check | Offline local SHA-256 (`0x00`/`0x01`) verification | Offline local SHA-256 + optional desktop Ductor anchor check | Offline local SHA-256 + mobile FFI Ductor anchor verification |
| **Security Boundary** | Never auto-signs; popup confirmation required | HTTPS-only; no credentials or fragments in base URL | **SSRF fail-closed:** rejects `localhost`, `[::1]`, `0.0.0.0`, `127.0.0.2`, RFC1918, metadata IPs, userinfo | Rejects retired prefixes (`mscp1`/`tmscp1`/`mscq1`/`mscpool1`) & Exodus |

## Quick Usage

```js
import {
  detectMastercoinWallets,
  requestCommerceCheckout,
  requestSubscriptionApproval,
  verifyReceiptAcrossWallets,
} from "./wallet_provider_client.mjs";

const env = detectMastercoinWallets(globalThis);
const provider = env.surfaces.extension.provider;

// 1. Commerce checkout (routes to extension, desktop loopback, or PWA fallback)
const checkout = await requestCommerceCheckout({
  uri: signedCommerceUri,
  network: "mainnet",
  provider,
});

// 2. Non-custodial subscription mandate (enforces protocolFeeBps === 0 & BigInt caps)
const sub = await requestSubscriptionApproval({
  mandate,
  provider,
});

// 3. Offline RFC 9162 receipt verification with fail-closed provider cross-check
const receiptCheck = await verifyReceiptAcrossWallets({
  receipt,
  provider,
});
```

## Verification

Run the zero-dependency interop and adversarial security suite with Node.js 22+:

```sh
node --test contrib/mastercoin/wallet-commerce-bridge/test_wallet_commerce_interop.mjs
```
