# Mastercoin Core 24.1.0rc1 Release Notes

**Release candidate. Run it alongside your existing Omni Core node first. New features are experimental and disabled on mainnet.**

Mastercoin Core 24.1.0rc1 is a release candidate of the maintained Omni Core /
Mastercoin node: Bitcoin Core 24.1 with the Omni Layer (Mastercoin) protocol.
It continues the Omni Core `v0.12.0.1` line, the last upstream Omni Core
release (27 Feb 2023). Its Omni-compatible consensus is checked by a full
mainnet replay (see [Consensus checkpoints](#consensus-checkpoints)).

Downloads and signed checksums:
- <https://github.com/mastercoin-MSC/mastercoin-core/releases>

Report bugs at <https://github.com/mastercoin-MSC/mastercoin-core/issues>.
Security reports and the signing key are in `SECURITY.md`.

---

## What changed since Omni Core v0.12.0.1

Only work merged to `main` is listed. The grouped inventory is
`doc/mastercoin/release/24.1-CHANGELOG-DRAFT.md`; it is frozen at the release
commit before publication.

### Base and maintenance

- Rebased onto Bitcoin Core 24.1.
- Activation sentinels of `999999` replaced with `NEVER_ACTIVATED_BLOCK`, and
  an explicit never-activated guard in `IsFeatureActivated`, so no new feature
  can activate by block height on mainnet by accident (#13, #301).
- Bitcoin Core fix for CVE-2024-52911 (ConnectBlock destruction order) (#324).
- Omni RPCs synchronized with pending validation callbacks, ported from
  OmniLayer/omnicore#1342 (#763).
- Persistence load crash (`bad_lexical_cast`) fixed (#800).
- `-datacarriersize` honored in Class C size checks (#28).
- `getTotalTokens` tally loop skips `PENDING` (#69).
- Signet no longer inherits mainnet consensus checkpoints (#89).
- Persisted-state fast restart from `MP_persist`, with fail-closed fallback to
  a full reparse if the persisted state fails its hash check (#697 and
  follow-ups).
- Reproducible builds with Guix for the C++ binaries on five non-macOS
  targets, and release bundles for Linux x86_64, macOS arm64 and Windows
  x86_64 (`doc/mastercoin/reproducible-build.md`, `.github/workflows/release.yml`).

### Known consensus fixes not in this candidate

Two consensus bug fixes are open and **not merged**: Class B freeze/unfreeze
payload decoding (#1061) and resolving confirmed inputs from block undo data
when `-txindex` is off (#1062). They are slated for the second
release candidate (24.1 rc2). Until they merge, this candidate behaves like current
`main` in those cases.

### Experimental features

These are included in the tree or bundles but are not part of the
Omni-compatible L1 behaviour of this candidate. Each one is
**experimental, Signet only, not audited, don't use real funds**:

- Shielded transfers and the shielded pool, wallet and bridge (Rust crates
  under the `rust/crates/mastercoin-shielded` crate and related crates): experimental, Signet only, not
  audited, don't use real funds.
- STARK shielded transfers and batching (`mastercoin-stark`,
  `mastercoin-batcher`): experimental, Signet only, not audited, don't use
  real funds.
- Atomic swaps (`mastercoin-swap`, XMR/BTC and other legs): experimental,
  Signet only, not audited, don't use real funds.
- Quantum-Safe Bitcoin (QSB) recognition and tooling: experimental, Signet
  only, not audited, don't use real funds. QSB consensus recognition sits
  behind `QSB_BLOCK`, which is not activated on mainnet.
- Pegged currencies (`FEATURE_PEGGED`, Types 57-62): experimental, Signet
  only, not audited, don't use real funds. Not activated on mainnet.
- Private-sender transfers carried in taproot scripts (#767): experimental,
  Signet only, not audited, don't use real funds.

New consensus features stay at `NEVER_ACTIVATED_BLOCK` on mainnet.

---

## Send-To-Owners (STO) fee

Today an STO charges a per-recipient fee in MSC (or TMSC for test-ecosystem
properties). MSC is otherwise not required for anything.

Removing that fee is built in draft PR #1100 as new feature ID 28. It is
**not merged and not activated**. If the maintainer approves activation in a
separate change, an STO will pay only the normal Bitcoin transaction fee.
Until then, STO behaves exactly as in Omni Core `v0.12.0.1`.

---

## Known limits

- This is a release candidate. Run it alongside an existing Omni Core node
  before relying on it.
- The consensus checkpoints below come from the full mainnet replay
  completed 1 Jan 2027. At block 980413 our hash differs from the value
  reported by Adam's Omni Core 0.12.0.1 node; see Consensus checkpoints.
- #1061 and #1062 are not included (see above).
- Guix reproducibility covers the C++ binaries on non-macOS targets. The
  macOS bundles and the bundled Rust binaries are built outside Guix.
- Experimental features listed above are not audited.

---

## Verifying downloads

1. Import the signing key from `SECURITY.md` and check its fingerprint.
2. Verify the detached signature and the file hashes:
   ```sh
   gpg --verify SHA256SUMS.asc SHA256SUMS
   sha256sum --ignore-missing -c SHA256SUMS
   ```
3. Or run `python3 contrib/mastercoin/tools/verify_release_artifacts.py <dir> --tag <tag> --gpg-verify`.

The signing steps for the maintainer are in
`doc/mastercoin/release/SIGNING-SHA256SUMS.md` (added separately).

---

## Consensus checkpoints

`omni_getcurrentconsensushash` values captured from the full mainnet replay
of this release's code, completed 1 Jan 2027 at tip 982194 with zero
consensus-hash mismatches across the whole scan
(`doc/mastercoin/release/24.1-ORACLE-VERIFICATION.md`).

The table shows each Mastercoin checkpoint beside Omni Core `v0.12.0.1`'s
consensus hash at the same height. The Omni value is filled in only from a
real source: Adam's Omni Core 0.12.0.1 node output, the checkpoints embedded
in upstream `src/omnicore/rules.cpp`, or our own run of the 0.12.0.1 binary.
Any other height says "Omni value pending".

Anchor: at block 982029 (block hash
`00000000000000000000ad9bea0f3b9f7c20afc0abae8eb1f3100f69ec5ea786`), Adam's
Omni Core 0.12.0.1 node reported consensus hash
`06a9c746a9c7bfacc34cc5c8b1069dec5e0e4d470085ec2ac06b9310609fc049` on
29 Dec 2026. Our maintained build's consensus hash at 982029, reconstructed
offline from its state snapshot, is the same value.

| Height | Block hash | Mastercoin consensus hash | Omni Core 0.12.0.1 consensus hash | Omni comparison |
|---|---|---|---|---|
| 562708 | `0000000000000000001e8a2aeca536b0ee2b97ae85f83980f00a329dd93ac557` | `f06698346373e7e7df1fa4227f45695d05fcf26096e7200499af23644a1ed762` | `f06698346373e7e7df1fa4227f45695d05fcf26096e7200499af23644a1ed762` (upstream rules.cpp checkpoint) | Match |
| 980413 | `00000000000000000000df5fbb056d433d97a2bcac526ca243cf451fb6b92f94` | `1ce1212edc3279449a7c70488b02e6eaa5abe146ba2bef9c93f6d2f0060b925e` | Adam's node reported a different value at this height | Differs: the clean replay, run with #1061 and #1062 included, reproduced our value exactly; see the oracle verification doc |
| 982029 | `00000000000000000000ad9bea0f3b9f7c20afc0abae8eb1f3100f69ec5ea786` | `06a9c746a9c7bfacc34cc5c8b1069dec5e0e4d470085ec2ac06b9310609fc049` | `06a9c746a9c7bfacc34cc5c8b1069dec5e0e4d470085ec2ac06b9310609fc049` | Match |
| 982194 (replay tip) | `000000000000000000010fe55d5c84cac9ba69fb42b1713461be9b6a769d1213` | `d593ddbbde7d9509980bf3bb76cc6fb2732c461e9ca81b2b1756f8806e5a901c` | Omni value pending | Replay tip at capture, 1 Jan 2027 |


