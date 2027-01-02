# `@mastercoin/commerce-sdk`

Zero-dependency **Browser + Node.js 22+ ESM** SDK for Mastercoin Commerce:

- **Canonical Payment Links (`src/payment_link.mjs`)**: Build, strictly parse, and validate `mastercoin-draft://pay?` URIs with exact `BigInt` atomic amounts, canonical parameter ordering, 4-byte domain-separated SHA-256 checksum (`Mastercoin:CommerceLinkCS:v1\0`), strict RFC 3986 percent-encoding, retired prefix rejection (`mscp1`, `tmscp1`, `smscp1`, `rmscp1`, `mscq1`, `mscpool1`), and cross-network mismatch detection.
- **Federated Merchant Catalogs (`src/catalog.mjs`)**: Build and fail-closed validate `.well-known/mastercoin-catalog.json` manifests aligned with [`doc/mastercoin/FEDERATED-COMMERCE-DISCOVERY.md`](../../doc/mastercoin/FEDERATED-COMMERCE-DISCOVERY.md), deterministic canonical JSON serialization, SHA-256 catalog digest, GS1 Mod-10 GTIN-14 validation & shard routing, and RFC 9162 catalog Merkle root computation.
- **Untrusted Multi-Indexer Discovery (`src/discovery.mjs`)**: Scatter-gather merger with cross-seller `(seller_pubkey, listing_id)` composite keying, monotonic irrevocable tombstone suppression, quorum verification, misbehavior strike accounting, and strict SSRF/origin URL guards (`https://` public DNS hosts only).
- **Federated Sorter Registry & WoT Re-Ranker (`src/sorters.mjs`)**: Portable `SorterRegistry` (subscribe, pin, mute, auto-quarantine, SSRF/Tor v3 validation), deterministic pure-integer honesty scorecard (`evaluateSorters`), and local Web-of-Trust overlay (`rankListingsWithWoT`) that hard-blocks revoked sellers and ignores untrusted paid/sponsored boost fields.
- **Mastercoin Records / `DCAN` v1 Provenance (`src/records.mjs`)**: Exact 65-byte `DCAN` v1 anchor & 75-byte Class C `OP_RETURN` codec (`ductor_anchor.rs` parity), RFC 9162 `sj-chain-hash-v1` Merkle inclusion proofs, anti-stranger-release legal-hold checkout gate (`verifyRecordForCheckout`), and zero-PII ownership/warranty transfer bundles (`buildRecordTransferBundle`).
- **Selective-Disclosure Receipts (`src/receipt.mjs`)**: Offline receipt verifier with exact `BigInt` line-item/total/payout reconciliation, RFC 9162 §2.1 domain-separated (`0x00`/`0x01`) Merkle inclusion proof verification byte-for-byte compatible with `rust/crates/mastercoin-escrow/src/receipt_merkle.rs`, and formula-injection-safe CSV export.

## Installation & Requirements

- **Runtime:** Node.js `>= 22.0.0` or any modern browser (pure ESM, zero `node:*` imports, zero dependencies).
- **License:** MIT

## Quickstart

```js
import {
  buildPaymentLink,
  parsePaymentLink,
  buildCatalog,
  validateCatalog,
  computeCatalogDigest,
  mergeIndexerResponses,
  validateCatalogUrl,
  buildReceiptMerkleTree,
  verifyReceipt,
  exportReceiptsToCsv,
} from "./src/index.mjs";

// 1. Build & verify a canonical draft payment link
const uri = buildPaymentLink({
  asset: "USD",
  amt: 1999n,
  net: "mainnet",
  rails: ["btc-ln", "msc-shielded"],
  exp: 1800000000n,
  dest: "msc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
  memo: "Order #42",
});
const parsed = parsePaymentLink(uri, { expectedNetwork: "mainnet" });
console.log(parsed.amt); // 1999n

// 2. Validate a catalog URL against SSRF & private IPs
validateCatalogUrl("https://shop.example.com/.well-known/mastercoin-catalog.json");

// 3. Build & verify a .well-known/mastercoin-catalog.json manifest
const sellerPk =
  "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const catalog = buildCatalog({
  merchant_pubkey: sellerPk,
  origin: "https://shop.example.com",
  revision: 1,
  issued_at_unix: 1750000000,
  expires_at_unix: 1750086400,
  network: "mainnet",
  entries: [
    {
      listing_id: "widget-001",
      seller_pubkey: sellerPk,
      title: "Hardware Wallet",
      price_atomic: "9900",
      asset: "USD",
      category: "electronics",
      network: "mainnet",
      created_at_unix: 1750000000,
      expires_at_unix: 1752592000,
    },
  ],
});
const check = validateCatalog(catalog, {
  expectedOrigin: "https://shop.example.com",
  expectedNetwork: "mainnet",
  nowUnix: 1750000100,
});
console.log(check.valid, computeCatalogDigest(catalog));

// 4. Verify an RFC 9162 selective-disclosure receipt & export safe CSV
const chainHashes = ["11".repeat(32), "22".repeat(32), "33".repeat(32)];
const tree = buildReceiptMerkleTree(chainHashes);
const receipt = {
  receipt_id: "rcpt-1001",
  network: "mainnet",
  seller_pubkey: sellerPk,
  asset: "USD",
  timestamp_unix: 1750000500,
  line_items: [
    { sku: "widget-001", quantity: 2n, unit_price_atomic: 9900n, line_total_atomic: 19800n },
  ],
  subtotal_atomic: 19800n,
  tax_atomic: 200n,
  total_atomic: 20000n,
  merkle_proof: {
    index: 1,
    count: 3,
    chain_hash: chainHashes[1],
    path: tree.inclusionPath(1),
    checkpoint_root: tree.root,
  },
};
console.log(verifyReceipt(receipt, { expectedNetwork: "mainnet", trustedRoots: [tree.root] }));
console.log(exportReceiptsToCsv([receipt]));
```

## Running Tests

```sh
node --test sdk/mastercoin-commerce-js/test/commerce_sdk.test.mjs
```
