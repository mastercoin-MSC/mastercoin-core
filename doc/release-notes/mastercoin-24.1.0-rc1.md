# Mastercoin Core 24.1.0rc1 Release Notes (DRAFT)

**Release candidate. Run it alongside your existing Omni Core node first. New features are experimental and disabled on mainnet.**

Mastercoin Core 24.1.0rc1 is a release candidate of the maintained Omni Core /
Mastercoin node: Bitcoin Core 24.1 with the Omni Layer (Mastercoin) protocol.
It continues the Omni Core `v0.12.0.1` line, the last upstream Omni Core
release (27 Feb 2023). Its Omni-compatible consensus is checked by a full
mainnet replay (see [Consensus checkpoints](#consensus-checkpoints)).

This draft is not a release. Nothing is tagged or published until the
maintainer approves it (issue #448).

Downloads and signed checksums, once published:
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
when `-txindex` is off (#1062). They wait on the combined mainnet replay and
maintainer approval. Until they merge, this candidate behaves like current
`main` in those cases.

### Experimental features

These are included in the tree or bundles but are not part of the
Omni-compatible L1 behaviour of this candidate. Each one is
**experimental, Signet only, not audited, don't use real funds**:

- Shielded transfers and the shielded pool, wallet and bridge (Rust crates
  under `rust/crates/mastercoin-shielded*`): experimental, Signet only, not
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
- The consensus checkpoint table below is empty until the mainnet replay
  finishes and its hashes are cross-checked.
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

`omni_getcurrentconsensushash` values captured from the full mainnet replay,
to be published only after at least two independent replays agree at each
height (`doc/mastercoin/release/24.1-ORACLE-VERIFICATION.md`). Capture them
with `contrib/mastercoin/capture-consensus-checkpoints.py`.

> **TODO (replay output):** replace every `PENDING` cell with the replay
> results once the combined mainnet replay reaches the tip and the
> cross-check against reference Omni Core `v0.12.0.1` is recorded. Do not
> publish this table while any cell is `PENDING`.

| Height | Block hash | Consensus hash | MetaDEx hash | Balances hash (1, MSC) | Status |
|---|---|---|---|---|---|
| PENDING | PENDING | PENDING | PENDING | PENDING | TODO: replay output |
| PENDING (tip) | PENDING | PENDING | PENDING | PENDING | TODO: replay output |
