<h1 align="center">
  <img src="doc/mastercoin/assets/mastercoin-logo.svg" alt="Mastercoin Core" width="144" height="144" /><br />
  Mastercoin Core
</h1>

Mastercoin Core is the maintained forward implementation of
[Omni Core](https://github.com/OmniLayer/omnicore), the reference client for the
Mastercoin / Omni Layer protocol on Bitcoin (`GENESIS_BLOCK = 249498`, 2013).
It runs on the same Bitcoin chain, preserves the same property IDs, and targets
100% mainnet L1 consensus compatibility with Omni Core `v0.12.0.1` — paired with
a modern, private-by-default, post-quantum-capable, modular Rust
L2 and commerce stack (13 pure-`std` zero-`crates.io` crates, 7 RustCrypto-custody crates via `mastercoin-shielded`, and 7 Plonky3 STARK boundary crates).

> "The original vision was to take Bitcoin and build on top of it. People
> who I know who do computer science would recognize the analogy of building
> protocols on top of each other. For instance, we have ethernet, which is a
> pretty low-level communication protocol and on top of that we run TCP/IP
> and on top of that, we run HTTP."
> — J.R. Willett, inventor of Mastercoin

That was the HTTP era — every transfer on L1 in the clear. Mastercoin v2 is the
HTTPS progression: **one sovereign anchor, one protocol layer, every chain plugged in**:

- **One anchor (Bitcoin L1):** Mastercoin is a protocol layer, not a competing L1 chain. Canonical issuance and settlement stay anchored to Bitcoin's finality and security.
- **One protocol layer:** A quantum-safe Bitcoin L1 vault door ([QSB / PQSB, #65](doc/mastercoin/PQSB-SIGNET-REHEARSAL-65.md) — works on Bitcoin today without a soft fork; grinding applies only at the L1 vault boundary), everyday pool-less private hash-only STARK transfers ([Plonky3 `mscp1...` / `smscp1...`, #751](doc/mastercoin/ADDRESS-FORMATS.md) — zero grinding, zero central pool server, Signet rehearsal active and Mainnet parked behind [#306](https://github.com/mastercoin-MSC/mastercoin-core/issues/306)), and permissionless protocol-enforced bonded pegged currencies ([`PEG-DESIGN.md`, #38](doc/mastercoin/PEG-DESIGN.md) — no issuer whitelist, no unbacked printing, parked behind `PEGGED_FEATURE_BLOCK`).
- **Every chain plugged in:** Pair-agnostic non-custodial atomic swaps (`mastercoin-swap`, BIP-340 Schnorr adaptors + cross-curve `secp256k1 ↔ ed25519` DLEQ proofs) and portable hash-only Plonky3 proofs let value move between Mastercoin and other blockchains without custodial bridges — keeping one canonical ledger anchored to Bitcoin.

### Why Bitcoin (and not Ethereum) as the global settlement clock?

Ethereum beats Bitcoin on raw slot speed (~12 s vs. ~10 min), cheap blob data availability, and native L1 zero-knowledge proof verification (which gives Ethereum rollups trustless L1-enforced forced exits today, whereas Bitcoin still needs #306 / BitVM / consensus-pool work for unilateral exits). Mastercoin still anchors its settlement clock to **Bitcoin** because a good global clock and a good application computer optimize for opposite things:

- **A clock shouldn't have a roadmap (ossification = credible neutrality).** Ethereum actively evolves through regular hard forks, gas repricings, and foundation/core-dev coordination — useful for a smart-contract platform, risky for a 50-year settlement base. Bitcoin's extreme conservatism makes its base rules hard for any foundation, validator cartel, or jurisdiction to rewrite.
- **Thermodynamic ordering (PoW) vs. capital/regulatory capture (PoS).** Bitcoin ties block ordering to unforgeable energy expenditure with objective fork choice (a node returning offline after a decade verifies the heaviest chain purely from math, without weak-subjectivity checkpoints), whereas PoS concentrates validation across large staking pools, custodians, and regulated block builders.
- **Minimal attack surface.** Bitcoin runs no general-purpose L1 VM, so the settlement clock is decoupled from EVM exploits, global state bloat, and complex smart-contract MEV. Anchoring compact Mastercoin commitments onto Bitcoin buys Bitcoin's neutrality without asking Bitcoin to become a world computer.
- **Use each chain for what it does best.** Mastercoin does not ask users to abandon Ethereum, Arbitrum, or Monero: **Bitcoin serves as the immutable, uncapturable sovereign clock**, while ETH, Arbitrum stablecoins, and Monero plug in via non-custodial atomic swaps and unified wallet rails for fast liquidity and existing ecosystems. *(See [MASTERCOIN-SPEC.md](doc/mastercoin/MASTERCOIN-SPEC.md#14-why-bitcoin-is-the-global-settlement-clock) and [COST-MODEL.md](doc/mastercoin/COST-MODEL.md).)*

> **Experimental software:** `main` is an active integration branch (Bitcoin
> Core 24.1 base; prerelease `v24.1.0rc1` was published on 1 Jan 2027 after a
> full mainnet replay to tip `982,194` — see
> [release notes](doc/release-notes/mastercoin-24.1.0-rc1.md); block `980,413`
> differs from Adam's Omni Core `0.12.0.1` node pending `#1061`/`#1062`
> reconciliation, and the two-replay oracle runbook remains open under
> `#425`/`#449`). Use on mainnet at your own risk.

---

## Protocol Specification (Mastercoin v2)

Start with the canonical specification and architecture suite:

- **[Mastercoin v2 Protocol Specification (`doc/mastercoin/MASTERCOIN-SPEC.md`)](doc/mastercoin/MASTERCOIN-SPEC.md)** — L1 / L2 / Dual layer placement matrix, `MSC` (`#1`) zero-tax monetary model and what MSC is (and is not) used for, canonical feature-gate and transaction-type registries, 10/10 completion matrix for the 2013 whitepaper, and the modern post-whitepaper stack.
- **[Address Formats Guide (`doc/mastercoin/ADDRESS-FORMATS.md`)](doc/mastercoin/ADDRESS-FORMATS.md)** — Quick-reference table explaining when to use L1 Bitcoin addresses (`1...`/`3...`), PQSB quantum-safe vaults (`3...`/`2...`, #65), pool-less Plonky3 private addresses (`mscp1...`/`smscp1...`, #751), and pool-based hybrid-PQ shielded addresses (`msc1...`/`tmsc1...`).
- **[Documentation Index (`doc/mastercoin/README.md`)](doc/mastercoin/README.md)** — Subsystem specs for pegged currencies, savings & rate-limited wallets, DAC voting, L2 DLC conditional contracts, hybrid-PQ shielded privacy, Quantum-Safe Bitcoin (`QSB`), atomic swaps, and BitVM bridges.
- **[Why Mastercoin Matters](https://github.com/mastercoin-MSC/why-mastercoin-matters)** — The public research and briefing record (separate repository): why this protocol matters to the world, the evidence behind each claim, governance organised for perpetuity, and an open research programme for humans and AI agents.
- **[Revival Roadmap (`doc/mastercoin/REVIVAL-ROADMAP.md`)](doc/mastercoin/REVIVAL-ROADMAP.md)** — Sequenced Phase 0–5 plan and merge/activation gates.
- **[Feature Gate Inventory (`doc/mastercoin/FEATURE-GATES.md`)](doc/mastercoin/FEATURE-GATES.md)** & **[Whitepaper Audit (`doc/mastercoin/WHITEPAPER-AUDIT.md`)](doc/mastercoin/WHITEPAPER-AUDIT.md)** — Machine-checked disposition of all 35 `rules.{h,cpp}` activation gates (20 active, 13 planned, 2 retired; [F-1 parser fix](doc/mastercoin/FEATURE-GATE-PARSER-FIX-SPEC.md) implemented, failing closed on any `FEATURE_*` constant missing a parsed gate) and source-level audit of *The Second Bitcoin Whitepaper*.

## Plug in and contribute

Helping is designed to be trivial to start and bounded by default:

1. **Pick one card** in [`doc/mastercoin/ATTACK-CARDS.md`](doc/mastercoin/ATTACK-CARDS.md) — the open attack issues under [#299](https://github.com/mastercoin-MSC/mastercoin-core/issues/299) are the same shelf, as issues.
2. **Point your AI — or yourself — at it with a budget you set.** *"Use up the rest of my plan before it resets tonight, on this one card"* is a complete instruction.
3. **Stop when the budget ends and report what you did.** A partial, honest report is a contribution.

The limits are part of the design: review capacity is the project's bottleneck, so contributions arrive one card at a time, as small single-purpose units that a reviewer of a different lineage than the author can verdict. Sized contributions get verdicts; sprawling ones wait. Everyone who lands work is credited by name in the next Update, and work that changes the safety or direction of the protocol earns a recorded contributor award at the maintainer's discretion — signed, Bitcoin-anchored, and listed in the Hall of Contributors (first award: [Alexis, 2027-001](https://mastercoin.org/contributors/awards/2027-001-alexis/)).

### Mastercoin Core vs. Legacy Omni Core (`v0.12.0.1`)

| Area | Legacy Omni Core (`v0.12.0.1`) | Mastercoin Core (`main`) | Current Maturity |
| --- | --- | --- | --- |
| **Bitcoin Core base** | Bitcoin Core 0.20 line | Bitcoin Core 24.1 (`port/core-v32.1` CMake port in progress) | **Built & CI-tested** on `main` |
| **Mainnet L1 consensus** | Omni `v0.12.0.1` (12 unactivated features left at block `999999`, ~Apr 2027 — [OmniCore #1330](https://github.com/OmniLayer/omnicore/issues/1330)) | Targets 100% `v0.12.0.1` consensus compatibility; `999999` placeholders replaced with `NEVER_ACTIVATED_BLOCK`; `FEATURE_BETTING` & `FEATURE_FEES` retired; `SendToMany` overflow/crash fixes ([#1340](https://github.com/OmniLayer/omnicore/pull/1340), [#1341](https://github.com/OmniLayer/omnicore/pull/1341)) | **Built** (`v24.1.0rc1` published 1 Jan 2027; clean replay matches `562,708` / `982,029`, while `980,413` differs from Adam's `0.12.0.1` node pending `#1061`/`#1062` reconciliation) |
| **Desktop & Light Mode** | Classic `omnicore-qt` (full sync required) | **Mastercoin-Qt** (`omnicore-qt`, installed alias `mastercoin-qt`) + **`mastercoin-desktop`**: Quantum (`Alt+0`), Shielded (`Alt+8`), Commerce (`Alt+9`), **`-light` 0-Download Light Mode**, `MCW1` encrypted backups | **Built & GUI-CI tested** |
| **Quantum-Safe Bitcoin (QSB)** | Not supported | Hash-based `QSB_BLOCK` / `QSB_ID_V2_BLOCK` spend authorization (`qs1`/`qst1`/`qsrt1`, `qsb1` payment codes, encrypted `wallet.dat` persistence, 2-helper Class C spends, public-only GPU grind export) | **Built, gated** (`NEVER_ACTIVATED_BLOCK` for L1 QSB; BTC-only PQSB-SegWit [#65](https://github.com/mastercoin-MSC/mastercoin-core/issues/65) closed & confirmed on mainnet block `981,797` and Signet `rehearsal56` block `336,864`; `bits80`, 33 ECDSA checks binding 105 `HASH160` commitments) |
| **Hybrid-PQ Privacy Layer** | None (all transfers public on L1) | `mastercoin-stark` (Plonky3 hash-based PQ soundness + authorization) vs. `mastercoin-shielded` M2 (**PQ `ML-KEM-768 + X25519` note/memo encryption only**; 64-bit Bulletproofs, Triptych rings, and asset surjection proofs are **classical `secp256k1`**; pool-prototype addresses evicted onto `mscpool1...`/`smscpool1...`), native BTC `force_exit.rs` (**classical `secp256k1` P2WSH today**; hybrid QSB escape leaf proposed in PR [#1204](https://github.com/mastercoin-MSC/mastercoin-core/pull/1204)), compliance disclosure, 2-of-3 Tor quorum, `"MSC1"` L1 anchors | **Built on `main`** (awaiting external crypto audit & multi-operator testnet pilot). Federation pool is **signet/prototype-only**; consensus-enforced pool is design only, not built ([doc](doc/mastercoin/design/SHIELDED-CONSENSUS-POOL.md)) |
| **Cross-Chain Atomic Swaps & Clearinghouse** | None | `mastercoin-swap`: pair-agnostic `SwapLeg` engine, BIP-340 Schnorr adaptors, hardened 128-round `secp256k1 ↔ ed25519` DLEQ proofs, crash-safe `0600` journal & live `BTC/MSC/Shielded ↔ XMR` execution ([`CLEARINGHOUSE-AND-PRIVATE-LINK.md`](doc/mastercoin/CLEARINGHOUSE-AND-PRIVATE-LINK.md)) | **BTC/XMR merged on `main`** ([#30](https://github.com/mastercoin-MSC/mastercoin-core/issues/30) closed, PR [#232](https://github.com/mastercoin-MSC/mastercoin-core/pull/232), Signet ↔ Stagenet proven); multi-chain adapters, Clearinghouse RFQ & E2EE `private_link` open & CI-green in [#779](https://github.com/mastercoin-MSC/mastercoin-core/issues/779) (PRs [#780](https://github.com/mastercoin-MSC/mastercoin-core/pull/780)–[#783](https://github.com/mastercoin-MSC/mastercoin-core/pull/783), [#786](https://github.com/mastercoin-MSC/mastercoin-core/pull/786), [#788](https://github.com/mastercoin-MSC/mastercoin-core/pull/788); Sepolia ↔ Stagenet live-proven) |
| **Rust Workspace (`rust/`) — Commerce, Swaps, STARKs, Perps & Wallets** | None | 27 workspace crates: **13 pure-`std` zero-`crates.io` crates** (`mastercoin-bitvm`, `mastercoin-bitvm-watcher`, `mastercoin-channel-escrow`, `mastercoin-escrow`, `mastercoin-indexer`, `mastercoin-issuer`, `mastercoin-perps`, `mastercoin-pqsb`, `mastercoin-proxy`, `mastercoin-rail-router`, `mastercoin-sponsor`, `mastercoin-tx`, `mastercoin-wire`) + **1 direct RustCrypto-custody crate** (`mastercoin-shielded`: `chacha20poly1305`, `argon2` — 23 `crates.io` packages) **with 6 transitive dependents** (`mastercoin-badge`, `mastercoin-desktop`, `mastercoin-hyperliquid`, `mastercoin-mcp`, `mastercoin-mobile-ffi`, `mastercoin-swap`) + **7 Plonky3 STARK boundary crates** (`mastercoin-stark`, `mastercoin-consensus-ffi`, `mastercoin-batcher`, `mastercoin-private-sender`, `mastercoin-private-view`, `mastercoin-wasm`, and currently zero-external-dep `mastercoin-ledger-core`) | **Built & CI-verified** |
| **Whitepaper L1 Extensions** | Unimplemented stubs | Bonded pegged currencies ([`PEG-DESIGN.md`](doc/mastercoin/PEG-DESIGN.md), [#38](https://github.com/mastercoin-MSC/mastercoin-core/issues/38)), guardian-reversible savings ([`REVERSIBLE-SENDS.md`](doc/mastercoin/design/REVERSIBLE-SENDS.md)), rate-limited addresses ([`RATE-LIMITED-ADDRESSES.md`](doc/mastercoin/design/RATE-LIMITED-ADDRESSES.md)), Tier 2 binding DAC execution ([`DAC-VOTING-DESIGN.md`](doc/mastercoin/DAC-VOTING-DESIGN.md)) | **Pegged C++ merged** ([#79](https://github.com/mastercoin-MSC/mastercoin-core/pull/79), 15 Dec 2026); reversible sends & rate-limited addresses **specified** ([#95](https://github.com/mastercoin-MSC/mastercoin-core/pull/95)); all gated at `NEVER_ACTIVATED_BLOCK` |

Canonical binary naming: the autotools primary targets are **`omnicore-qt`**
(`Mastercoin-Qt.app` on macOS, `omnicore-qt.exe` on Windows), **`omnicored`**,
and **`omnicore-cli`**, and Guix/CI release artifacts ship those `omnicore-*`
names. The **`mastercoin-qt`**, **`mastercoind`**, and **`mastercoin-cli`**
names are installed aliases alongside them (relative symlinks on Unix, copies
on Windows). `omni_*` JSON-RPC methods and the `"omni"` Class C marker remain
intact for drop-in compatibility. *(This repository was `voantony/omnicore`
until 11 Dec 2026.)*

---

## Building

### 1. Rust workspace (`rust/`) — fastest start

The 27-crate Rust workspace consists of:
- **13 pure-`std` crates with zero `crates.io` dependencies (direct &
  transitive):** `mastercoin-bitvm`, `mastercoin-bitvm-watcher`,
  `mastercoin-channel-escrow`, `mastercoin-escrow`, `mastercoin-indexer`,
  `mastercoin-issuer`, `mastercoin-perps`, `mastercoin-pqsb`,
  `mastercoin-proxy`, `mastercoin-rail-router`, `mastercoin-sponsor`,
  `mastercoin-tx`, `mastercoin-wire`.
- **1 direct RustCrypto-custody crate + 6 transitive dependents:**
  `mastercoin-shielded` pins `chacha20poly1305` and `argon2` for wallet catalog
  encryption (23 `crates.io` packages in `rust/Cargo.lock`), inherited
  transitively by `mastercoin-badge`, `mastercoin-desktop`,
  `mastercoin-hyperliquid`, `mastercoin-mcp`, `mastercoin-mobile-ffi`, and
  `mastercoin-swap`.
- **7 Plonky3 STARK boundary crates** (pinned in `rust/Cargo.lock` and enforced
  by `contrib/mastercoin/tools/audit_codebase_cohesion.py`): `mastercoin-stark`
  (direct Plonky3 deps), `mastercoin-consensus-ffi`, `mastercoin-batcher`,
  `mastercoin-private-sender`, `mastercoin-private-view`, `mastercoin-wasm`
  (the latter four also depend on `mastercoin-shielded`), and
  `mastercoin-ledger-core` (currently zero direct or transitive external deps):

```sh
cargo build --release --manifest-path rust/Cargo.toml
```

### 2. C++ L1 node (`omnicored`, alias `mastercoind`) & `Mastercoin-Qt` (`omnicore-qt`, alias `mastercoin-qt`)

Full platform notes live in [doc/build-unix.md](doc/build-unix.md) and
[doc/mastercoin/DESKTOP-AND-QUANTUM-GUIDE.md](doc/mastercoin/DESKTOP-AND-QUANTUM-GUIDE.md).
On Ubuntu / Debian:

```sh
sudo apt-get install build-essential libtool autotools-dev automake pkg-config \
  bsdmainutils python3 libevent-dev libboost-dev libsqlite3-dev libdb5.3++-dev
```

Headless daemon (with BDB, matching Linux CI):

```sh
./autogen.sh
./configure --without-gui --disable-bench --with-incompatible-bdb
make -j"$(nproc)"
```

Headless daemon (SQLite wallet only, without BDB):

```sh
./autogen.sh
./configure --without-gui --disable-bench --without-bdb --with-sqlite=yes --disable-zmq
make -j"$(nproc)"
```

With the **Mastercoin-Qt** desktop GUI (`src/qt/omnicore-qt`, installed alias
`src/qt/mastercoin-qt`; launchable with `-light` for 0-Download Light Mode):

```sh
sudo apt-get install qtbase5-dev qttools5-dev qttools5-dev-tools libqrencode-dev
./autogen.sh
./configure --disable-bench --with-incompatible-bdb --with-gui=qt5
make -j"$(nproc)"
```

---

## Testing

### Rust workspace, Shielded PoC & live regtest E2E

```sh
# 1. All 27 Rust workspace crates (13 pure-std zero-crates.io + 1 direct / 6 transitive RustCrypto-custody + 7 Plonky3 STARK boundary; --release runs pure-Rust crypto in ~2s):
cargo test --release --manifest-path rust/Cargo.toml

# 2. Shielded PoC (build the Rust poc-rs binary BEFORE running the Python suite):
cargo build --release --manifest-path contrib/mastercoin/poc-rs/Cargo.toml
python3 -m unittest discover -s contrib/mastercoin/poc -t . -p 'test_*.py'
cargo test --release --manifest-path contrib/mastercoin/poc-rs/Cargo.toml

# 3. Full-stack live regtest E2E (~10s; requires built omnicored + release Rust bins):
cargo build --release --manifest-path rust/Cargo.toml \
  --bin mastercoin-proxy --bin mastercoin-tx \
  --bin mastercoin-issuer --bin mastercoin-sponsor --bin mastercoin-indexer
python3 contrib/mastercoin/tools/regtest_rust_e2e.py
```

### C++ unit & Omni functional suites

```sh
make -j"$(nproc)" check
python3 test/functional/test_runner.py \
  omni_activemarkets.py omni_addresstxhistory.py omni_blocktxbatch.py \
  omni_calculate_fee.py omni_capture_checkpoints.py omni_clientexpiry.py \
  omni_crowdsale.py omni_deactivation.py omni_delegation.py \
  omni_dexversionsspec.py omni_exoduscrowdsale.py omni_fast_sync_snapshot.py \
  omni_feecache.py omni_forceexit_drill.py omni_forceexit_signet.py \
  omni_freedexspec.py omni_freeze.py omni_funded_send.py \
  omni_getcoin_txindex.py omni_metadexphase3.py omni_metadexprices.py \
  omni_nonfungibletokens.py omni_peg_phase_b.py omni_peg_reorg.py \
  omni_privatepool_cli.py omni_privatetransfer.py \
  omni_property_ledger_report.py omni_qsb_address.py omni_qsb_roundtrip.py \
  omni_referenceamount.py omni_reorg.py omni_rest.py omni_rpclogging.py \
  omni_safeaddress.py omni_sendtomany_limit.py omni_signet.py \
  omni_snapshot.py omni_stov1.py
```

*(Note: `omni_freedexspec.py` skips automatically when compiled without BDB.
For C++ parser libFuzzer harnesses, see [doc/mastercoin/fuzzing-omni.md](doc/mastercoin/fuzzing-omni.md).)*

## How this code is made

- **Development is AI-assisted.** Almost all of the code in this repository was
  written and checked with AI tools.
- **The Lead Maintainer is accountable.** Antony Vo, Lead Maintainer, is
  accountable for what gets merged.
- **Automated QA is not independent review.** The automated QA that checks pull
  requests is also done by AI, so it does not count as independent review.
- **Mainnet needs outside review.** Nothing new is activated on mainnet without
  outside human review and an audit. Until then, QSB and the Mastercoin v2
  features stay signet-only. Consensus changes are held to the review rule in
  [CONTRIBUTING.md](CONTRIBUTING.md#consensus-review-rule). One narrow
  exception: a consensus bug fix that restores the intended behaviour may
  be approved by the Lead Maintainer without an outside human after a full
  mainnet replay and the other conditions in that rule. New rules and
  activations still always need the outside human.

---

## Contributing & Spec Review

Outside contributors and protocol reviewers are actively wanted across
**Rust** (`rust/crates/`), **C++** (L1 consensus review, wallet/fee
improvements, Core 32.1 CMake port), **cryptography & security review**
(`mastercoin-shielded`, `mastercoin-swap`, `PEG-DESIGN.md`, `QSB`, BitVM),
**QA / fuzzing / Guix verification**, and **documentation**.

Read **[CONTRIBUTING.md](CONTRIBUTING.md)** for full details. See
[Why C++ and Rust](CONTRIBUTING.md#why-c-and-rust) for the reason the
project uses both languages. You do not need permission to start:

**Join the official Mastercoin Discord:**
[https://discord.gg/MDj3gHpMA9](https://discord.gg/MDj3gHpMA9) — a permanent
invite (never expires, unlimited uses) that lands in `#general`:

- **`#announcements`** — releases, live Signet/mainnet milestones, security advisories (read-only)
- **`#general`** — introductions, protocol discussion, community Q&A
- **`#engineering`** — Mastercoin Core, Plonky3 STARK shielded transfers, MCQR post-quantum signatures, trustless swaps, MCP & wallet tooling
- **`#contributors`** — onboarding, `good first issue` help, PR reviews

GitHub Issues and Discussions remain the searchable record for proposals,
decisions, and rationale. Report security vulnerabilities privately as
described in [Security](#security) below, not on Discord.

1. **Review or critique the v2 spec:** Post feedback in
   **[GitHub Discussions](https://github.com/mastercoin-MSC/mastercoin-core/discussions)**
   or on open design threads — pegged currencies
   ([#38](https://github.com/mastercoin-MSC/mastercoin-core/issues/38)), BitVM
   watcher economics ([#59](https://github.com/mastercoin-MSC/mastercoin-core/issues/59)),
   multi-chain atomic swaps, clearinghouse & private linking ([#779](https://github.com/mastercoin-MSC/mastercoin-core/issues/779)),
   QSB security audit ([#118](https://github.com/mastercoin-MSC/mastercoin-core/issues/118)),
   and product direction ([#70](https://github.com/mastercoin-MSC/mastercoin-core/issues/70)).
2. **Pick up a starter or open task:** Browse issues labeled
   [`good first issue`](https://github.com/mastercoin-MSC/mastercoin-core/labels/good%20first%20issue)
   (or verify reproducible builds in
   [#211](https://github.com/mastercoin-MSC/mastercoin-core/issues/211)) and
   leave a quick comment noting what you are working on.
3. **Open a pull request against `main`:** Sign off commits with DCO
   (`git commit -s` — no CLA) and include your test counts. PRs confined to
   `rust/`, `contrib/mastercoin/`, tests, or docs move on a fast lane once CI
   and independent QA pass; consensus and `src/` changes start with a design
   issue and ship parked at `NEVER_ACTIVATED_BLOCK`.

If you ran a Mastercoin or Omni node, issued a property, or contributed to
`OmniLayer/omnicore` over the past decade, your operational experience is
especially welcome — see [#92](https://github.com/mastercoin-MSC/mastercoin-core/issues/92).

---

## Status & Verification

`main` builds on upstream Omni Core `develop` (`9352212e8`, Bitcoin Core 24.1)
plus upstream bug-fix PRs filed from this fork
([#1323](https://github.com/OmniLayer/omnicore/pull/1323)–[#1329](https://github.com/OmniLayer/omnicore/pull/1329),
[#1331](https://github.com/OmniLayer/omnicore/pull/1331)–[#1332](https://github.com/OmniLayer/omnicore/pull/1332),
[#1335](https://github.com/OmniLayer/omnicore/pull/1335)–[#1341](https://github.com/OmniLayer/omnicore/pull/1341)),
including fixes for the block-`999999` (~April 2027) mainnet placeholder hazard
([#1330](https://github.com/OmniLayer/omnicore/issues/1330)), `SendToMany`
amount validation/overflow and Class C size bounds
([#1340](https://github.com/OmniLayer/omnicore/pull/1340),
[#1341](https://github.com/OmniLayer/omnicore/pull/1341)), NFT range overlap
([#1333](https://github.com/OmniLayer/omnicore/issues/1333)), empty fee-cache
distribution ([#1334](https://github.com/OmniLayer/omnicore/issues/1334)), GCC
13–15 compatibility, height-gated steward authority rotation
(`AUTHORITY_ROTATION_BLOCK`), and the 27-crate `rust/` + `contrib/mastercoin/`
v2 stack.

**Verified in CI on `main` (December 2026):**

- **Linux CI:** `make check` + all 38 `omni_*.py` functional tests.
- **Mastercoin-Qt GUI CI:** Qt5 offscreen GUI suite.
- **Rust Crates CI:** `cargo test --release` across `ubuntu-latest` and `windows-latest`.
- **Shielded Layer CI:** `contrib/mastercoin/poc-rs` + Python M1–M8 and `contrib/mastercoin/tools` suites.
- **Cross-Platform Release Packaging:** Linux `x86_64`, macOS `arm64`, and Windows `x86_64` build bundles (`.github/workflows/release.yml`), plus primary multi-target Guix hashes (`doc/mastercoin/guix-8daa6a7c695d-SHA256SUMS`).

**Not proven yet (pre-release gates):**

- **Stage 0 consensus-hash oracle reconciliation** — prerelease `v24.1.0rc1`
  was published on 1 Jan 2027 after a full mainnet replay to tip `982,194`
  ([release notes](doc/release-notes/mastercoin-24.1.0-rc1.md)). The clean
  replay matches `562,708` and `982,029`, while block `980,413` differs from
  Adam's Omni Core `0.12.0.1` node pending `#1061`/`#1062` reconciliation; the
  two-replay oracle runbook (`doc/mastercoin/release/24.1-ORACLE-VERIFICATION.md`)
  remains open under `#425`/`#449`.
- **Independent second-builder Guix attestation**
  ([#211](https://github.com/mastercoin-MSC/mastercoin-core/issues/211)) before
  tagging the first public release.

---

## Branches

- `main` (default): maintained Bitcoin Core 24.1 + Omni `v0.12.0.1`-compatible L1 + Rust v2 stack. Open all pull requests here.
- `maintained`: legacy branch name being retired in favor of `main`.
- `port/core-v32.1`: Bitcoin Core 32.1 CMake port line (Stage 1 CMake baseline landed at `de927bbe`).

## Security

Report security vulnerabilities privately to `antonyvo [at] mastercoin.org` (PGP
fingerprint and public key in [SECURITY.md](SECURITY.md)) or via GitHub private
vulnerability reporting. Do not open public issues for security vulnerabilities.

## Support development

Donations help fund building out this Mastercoin fork, including the desktop
wallet. They are optional.

**GitHub Sponsors:** [github.com/sponsors/voantony](https://github.com/sponsors/voantony)

**Venmo:** `@Antony-Vo` ([venmo.com/u/Antony-Vo](https://venmo.com/u/Antony-Vo), US)

**PayPal:** [paypal.me/voantony](https://paypal.me/voantony)

**Crypto:**

| Coin | Address |
| --- | --- |
| Bitcoin (BTC) | `bc1pug8q2ceda7f3p30ezptg2mnz4khg9d5v9fd6p454qqs20zdyzw8qnuf8cx` |
| Ethereum (ETH, and tokens on EVM chains) | `0xf9439c4330427E45017A3c4454137474DEbB3E36` |
| Monero (XMR) | `84iCefzmu82Ha9eHPyRpsKPLcuEkBxBRxZm1FSx72T5S1CULgQkabtf9K8Lwxf6NFaLvUoJPqAqvL1EgaSvR7rMbJhKupfr` |

Please double-check the address before you send. Crypto transfers can't be reversed.

## License and credits

MIT, the same as upstream. See [COPYING](COPYING) and
[src/omnicore/COPYING.md](src/omnicore/COPYING.md).

Mastercoin Core builds on the work of the Omni Core developers and the
Bitcoin Core developers.
