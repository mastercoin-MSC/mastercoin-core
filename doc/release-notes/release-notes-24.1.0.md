# Mastercoin Core 24.1.0 Release Notes (DRAFT — Pending Maintainer Sign-Off & Oracle Hashes)

Mastercoin Core version `v24.1.0` is the first GPG-signed release on the maintained Bitcoin Core 24.1 + Omni Core `v0.12.0.1` consensus-compatible line (superseding legacy Omni Core `v0.12.0.1`).

Downloads and signed checksums are published at:
- <https://github.com/mastercoin-MSC/mastercoin-core/releases/tag/v24.1.0>

Please report bugs or security issues via:
- Issues: <https://github.com/mastercoin-MSC/mastercoin-core/issues>
- Security policy & GPG key: `SECURITY.md` (`5E2B CEFB ED00 B4FE 2F58 0628 11C9 6EA5 94D5 694D`)

---

## Consensus Compatibility Guarantee

- **Absolute Omni Core `v0.12.0.1` L1 consensus compatibility:** `v24.1.0` preserves all mainnet `v0.12.0.1` parsing, validation, and balance/DEX/MetaDEx state rules.
- **No accidental block-999,999 activations:** Legacy `999999` activation sentinels have been replaced with `NEVER_ACTIVATED_BLOCK` (`INT_MAX`) (#13). All new consensus features remain gated at `NEVER_ACTIVATED_BLOCK` on `main`.
- **Optional MSC usage / protocol fees:** Mastercoin (MSC, Property #1) is optional for most transactions. One legacy exception remains: Send-To-Owners (STO) charges a per-recipient fee in MSC (or TMSC for test-ecosystem properties). This fee is planned for removal in a future consensus change; after activation, STO will pay only the normal Bitcoin transaction fee. See [MASTERCOIN-SPEC.md](../mastercoin/MASTERCOIN-SPEC.md) section 2.1.

---

## Packaged Binaries & User-Facing Aliases

Each platform archive (`x86_64-linux-gnu.tar.gz`, `arm64-apple-darwin.tar.gz` / `.dmg`, `win64.zip` / `-win64-setup.exe`) ships:
- **L1 Node, CLI & GUI:** `mastercoind` (`omnicored`), `mastercoin-cli` (`omnicore-cli`), `mastercoin-qt` (`omnicore-qt` / `Mastercoin-Qt.app` on macOS), `bitcoin-tx`, `bitcoin-wallet` (plus `bitcoin-util.exe` on Windows). Underlying `omni_*` RPC names are preserved for compatibility.
- **Rust Tooling Suite (zero external `crates.io` deps on core wallet/protocol crates):** `mastercoin-desktop`, `mastercoin-tx`, `mastercoin-proxy`, `mastercoin-indexer`, `mastercoin-issuer`, `mastercoin-escrow` (`mastercoin-dlc`, `mastercoin-wot`), `mastercoin-sponsor`, `mastercoin-swap`, `mastercoin-mcp`, `mastercoin-pqsb`, `mastercoin-private-sender`, `mastercoin-shielded`, `mastercoin-shielded-pool`, `mastercoin-shielded-wallet`, `mastercoin-shielded-bridge`, and `mastercoin-shielded-operator`.

---

## Verifying Release Artifacts & Signatures

1. Import the release signing key from `SECURITY.md` (fingerprint `5E2B CEFB ED00 B4FE 2F58 0628 11C9 6EA5 94D5 694D`):
   ```sh
   gpg --import SECURITY.md
   gpg --fingerprint "5E2B CEFB ED00 B4FE 2F58 0628 11C9 6EA5 94D5 694D"
   ```
2. Verify the detached signature and bundle hashes from a clean directory:
   ```sh
   gpg --verify SHA256SUMS.asc SHA256SUMS
   sha256sum --ignore-missing -c SHA256SUMS
   ```
3. Or run the repository's zero-dependency release verifier (checks bundle structure, binary/alias completeness, SHA-256 sums, and isolated GPG verification against `SECURITY.md`):
   ```sh
   python3 contrib/mastercoin/tools/verify_release_artifacts.py <release_dir> --tag v24.1.0 --gpg-verify
   ```

### Reproducibility Scope (Honest Disclosure)
- **C++ L1 binaries (`omnicored`, `omnicore-cli`, `omnicore-qt`, `bitcoin-tx`, `bitcoin-wallet`):** Reproducibly buildable via Guix (`contrib/guix/guix-build`) across 5 non-macOS targets (`x86_64-linux-gnu`, `aarch64-linux-gnu`, `arm-linux-gnueabihf`, `riscv64-linux-gnu`, `x86_64-w64-mingw32`); reference Guix attestation record in `doc/mastercoin/reproducible-build.md` and `doc/mastercoin/guix-8daa6a7c695d-SHA256SUMS` (13/13 artifacts matched).
- **CI release bundles (`.github/workflows/release.yml`):** Signed by the maintainer's GPG key (`SHA256SUMS.asc`), with static `depends/` linking verified for Linux portability; macOS bundles and bundled Rust binaries are currently built outside Guix and are not yet Guix-reproducible.

---

## Stage 0 Mainnet Consensus-Hash Oracle Checkpoints (#425, #448)

> **PRE-FREEZE PLACEHOLDER — DO NOT PUBLISH UNTIL CROSS-CHECKED:** Populate this table only after independent Omni Core `v0.12.0.1` vs Mastercoin Core `v24.1.0` full-replay hashes agree at the chosen cutover height (see `doc/mastercoin/release/24.1-ORACLE-VERIFICATION.md`).

| Field | Value |
|-------|-------|
| Height | `PENDING (target >= 980,413 after v0.12.0.1 cross-check)` |
| Block Hash | `PENDING` |
| `omni_getcurrentconsensushash` | `PENDING` |
| `omni_getmetadexhash` | `PENDING` |
| `omni_getbalanceshash` (Property 1 — OMNI/MSC) | `PENDING` |
| `omni_getbalanceshash` (Property 2 — TOMNI) | `PENDING` |
| `omni_getbalanceshash` (Property 31 — USDT) | `PENDING` |
| Independent Replays Matched | `PENDING (minimum 2 independent full replays)` |

---

## Changelog Summary

Full grouped PR inventory from `v0.12.0.1` through freeze is maintained in `doc/mastercoin/release/24.1-CHANGELOG-DRAFT.md` (to be frozen at the exact release tag commit per `doc/mastercoin/release/24.1-RELEASE-CHECKLIST.md` Step 1.4).
