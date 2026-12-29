# Sovereign Vault & Attestation Demo

Static, offline-capable browser demo for enterprise / real-world-asset and
verifiable personal-record vaults. It sits on Mastercoin's shipped
`PropertyVault`, Record Contract v1, legal-hold fence, and Bitcoin L1 `DCAN` v1
RFC 9162 proofs.

This is a **Lane 2 non-consensus** surface: zero L1 consensus changes, zero
`src/` C++ edits, and no dependency on the parallel `sovereign_vault.rs` Slice 1.

## What it shows

1. **Create** a local-first encrypted record (property deed, medical directive,
   or insurance policy) with WebCrypto AES-256-GCM. Demo fields are synthetic.
   Raw values never leave the browser.
2. **Anchor** salted RFC 9162 attribute claims into a 65-byte `DCAN` v1 payload
   (`mastercoin-sovereign-vault/v1`) and the matching Class C `OP_RETURN` bytes.
   PropertyVault / legal-hold status is displayed beside the commitment.
3. **Selective disclosure** of exactly one attribute (for example
   `policy_active=true` or `owner_verified=true`) as a portable JSON proof bundle.
4. **Offline verify** of that bundle against the L1 `DCAN` commitment. The page
   uses `wasm_verify_l1_anchor` when `mastercoin_wasm.wasm` is present, and a
   pure-JS RFC 9162 SHA-256 fallback otherwise. Outcomes: `PASS`, `TAMPERED`,
   `LEGAL-HOLD`.

## Run locally (zero build step)

```sh
cd web/sovereign-vault-demo
python3 -m http.server 8088
# open http://127.0.0.1:8088/
```

The page uses the pure-JS verifier by default. To exercise `wasm_verify_l1_anchor`,
build the module, copy it next to `index.html`, and open `?wasm=1`:

Optional WASM path (after building the wallet/WASM crate):

```sh
rustup target add wasm32-unknown-unknown
cargo build --release --manifest-path rust/Cargo.toml -p mastercoin-wasm --target wasm32-unknown-unknown
cp rust/target/wasm32-unknown-unknown/release/mastercoin_wasm.wasm web/sovereign-vault-demo/
```

## Smoke test

```sh
node web/sovereign-vault-demo/test/smoke.mjs
```

The smoke test runs create → anchor → selective proof → verify → tamper-reject
with the same `vault.js` crypto the page uses.

## Wire formats

Salted attribute chain hash:

```text
hex(SHA-256(
  "mastercoin-sovereign-vault/v1\0attr\0"
  || u32_be(index)
  || salt[32]
  || u32_be(len(name)) || name
  || u32_be(len(value)) || value
))
```

RFC 9162 leaf / node hashing matches `mastercoin-wire` Ductor `DCAN` v1:

- leaf: `SHA-256("\x00sj-chain-hash-v1\n" || chain_hash)`
- node: `SHA-256(0x01 || left[32] || right[32])`

`wasm_verify_l1_anchor` returns JSON `{valid, domain, root_hex, error}`.

Canonical encodings accepted by both the JS fallback and the Rust verifier:

- `index` and `count` are JSON integers
- `salt_hex` is 64 lowercase hex characters
- attribute `name` / `value` and `domain` are capped by UTF-8 byte length (64 / 256 / 128)
- `legal_hold`, when present, is a JSON boolean
- Class C scripts are the canonical 75-byte direct-push form (`6a49…`)

Shared negative vectors live in `test/canonical_vectors.json`.
