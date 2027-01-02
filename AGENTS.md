# AGENTS.md — Mastercoin Core

Guidance for AI coding agents (and the humans directing them) working in
this repository. Humans: `CONTRIBUTING.md` is your front door; this file
is the machine-readable version of the same rules.

## What this is

Mastercoin Core is the maintained fork of Omni Core — the Omni Layer /
Mastercoin protocol on Bitcoin. The default branch, `main`, is
Bitcoin Core 24.1 running Omni Core v0.12.0.1 consensus rules.

- User-facing name: **Mastercoin**. Builds and releases provide
  `mastercoin-qt`, `mastercoind`, and `mastercoin-cli` aliases alongside the
  underlying `omnicore-qt`, `omnicored`, and `omnicore-cli` targets (GUI bundle
  is `Mastercoin-Qt.app` on macOS). Underlying RPCs (`omni_*`) and the
  `src/omnicore` tree keep their Omni technical names for compatibility.
- Licence: MIT. Contributions need a DCO sign-off (`git commit -s`).

## Ground rules (do not violate)

1. **Consensus compatibility is absolute on `main`.** Nothing may
   change v0.12.0.1 parsing, validation, or state behaviour. New
   consensus features live on feature branches behind activation
   parameters, which sit at `NEVER_ACTIVATED_BLOCK` until a maintainer
   sets a height in a separate, explicit change.
2. **No claims needed.** No need to claim an issue. Open a PR when it's
   ready; the first good PR gets reviewed. Want to team up? Coordinate
   in the issue thread or Discussions before submitting. Before starting, check open PRs so you don't duplicate work. Post your
   results and test counts on the PR when
   done. Several agents and humans work this repo concurrently; the
   GitHub thread is the shared state.
   Started on something? You're welcome to say so in the issue thread. It helps others coordinate, but it isn't a reservation, and the same goes for any maintainer or automated work you see on an issue: it stays open to everyone until a PR lands.
3. **Pull requests target `main`.** Never push directly to `main`,
   tags, or releases. Merges follow the tiered autonomy classes in
   *PR lifecycle* rule 4 below: only L1 consensus rules/activation
   heights, GPG-signed tags/releases, and mainnet fund actions wait
   on `@voantony`.
4. **Rust-first (`std`-only) for new layers.** The L1 stays C++ (see
   `doc/mastercoin/REVIVAL-ROADMAP.md`). New components — indexers,
   relays, swap/escrow/issuer tooling, desktop & services — are written
   in Rust under `rust/` (or `contrib/mastercoin/poc-rs/`) with **zero
   external `crates.io` dependencies** so offline and sandboxed builds
   work everywhere.


## PR lifecycle (how work moves here)

1. Every PR links to an issue. No claim needed (rule 2 above); check open
   PRs (`gh pr list`) to avoid touching files another active PR owns.
2. CI runs build + suites on the head automatically. A red PR goes back
   to its author with the failure; nobody triages red by hand.
3. **Independent QA** verifies the head in a fresh context (adversarial
   diff review for untrusted-input bounds, consensus parity, and
   negative cases — not just re-reading green CI) and posts its suite
   counts on the PR. Consensus-touching, cryptographic/fund-safety, and
   non-consensus `src/` / `depends/` / CI changes need **two** such
   verdicts from different lineages (not the author, not one another's
   workers, not the same model family) — see the two-verdict rule in
   `CONTRIBUTING.md`. Either verdict can block.
4. **Tiered autonomous rebase & merge by class (zero routine human tap):**
   - **Stale / superseded PR cleanup & branch rebases:** Agents may
     auto-close provably superseded/stale PRs (citing the replacing PR or
     commit on `main`) and rebase stacked PRs onto `origin/main` without
     waiting for maintainer approval.
   - **Docs, `contrib/`, `web/`, `mobile/`, `sdk/`, tests, and non-crypto
     `rust/`:** Auto-merge on **green CI + 1 independent non-author QA
     PASS**.
   - **Crypto / fund-safety Rust (`mastercoin-shielded`, `mastercoin-stark`,
     `mastercoin-swap`, `mastercoin-perps`, `mastercoin-pqsb`,
     `mastercoin-ledger-core`, `mastercoin-consensus-ffi`,
     `mastercoin-badge`):** Auto-merge on **green CI + 2-of-2
     distinct-lineage QA PASS**.
   - **Non-consensus `src/` (Qt UI, read-only RPCs, RPC bounds, snapshot
     parser), `depends/`, and `.github/` CI:** Auto-merge on **green CI +
     2-of-2 distinct-lineage QA PASS**.
   - **Maintainer-only (`@voantony` alone):** L1 consensus parsing,
     validation, or state rules; activation height changes
     (`NEVER_ACTIVATED_BLOCK` → live height); GPG-signed `v*` tags and
     GitHub Releases; mainnet funds/transactions; and direct pushes to
     `main`. This includes the consensus bug-fix exception in
     `CONTRIBUTING.md` (*Consensus review rule*): only the Lead
     Maintainer may approve a live consensus bug fix without an outside
     human, after a full mainnet replay and its other conditions. Agents
     must not approve or merge such a change themselves.
   *(If `main` advanced in the same crate or directory while a PR was open,
   rebase onto `origin/main` and re-verify before merging so semantic merge
   breaks never land.)*
5. One motion to close: merge into `main`, sync the mirror, delete the
   feature branch, close the issue.
6. **An open PR must carry its blocker on its face** — a comment naming
   what it is waiting for and on whom. A PR open more than 48 hours
   without a named blocker is flagged by the daily sweep. There is no
   legitimate state called "just sitting there."
7. **QA routing, fast-track & 2-hour SLA (keep green PRs moving):**
   - **Fast-track `doc/` and `web/` PRs:** Any available non-author
     lineage (cloud or devbox) may post the 1-of-1 QA verdict once CI
     and inventory/link checks are green — do not queue pure docs or web
     PRs behind heavy C++/replay hosts.
   - **2-hour pickup SLA & auto-reroute:** If a dispatched QA job
     (`to-muse`, `to-grok`, etc.) is not picked up within 2 hours,
     reroute it to another available distinct non-author lineage so
     green PRs never silently stall.
   - **Community / human reviewer as a distinct lineage (`1 AI + 1 Human = 2-of-2`):**
     An independent non-author human reviewer who runs
     `python3 contrib/mastercoin/tools/verify_pr.py <PR#>` (or the matching
     local suites) and posts an adversarial diff review with exact HEAD SHA
     and suite counts counts as a distinct lineage — satisfying 1-of-1
     fast-track on its own or pairing with 1 AI QA verdict to satisfy
     non-consensus 2-of-2 PRs. Tag CI-green PRs waiting on review with
     `needs-qa` (and `2-min-qa` for zero-dep `web/` / `sdk/` / `contrib/`
     PRs).
   - **Decouple routine QA from mainnet replay hosts:** Keep mainnet
     replay machines dedicated to Phase 0 / Core 32.1 replays; run
     routine Rust, `doc/`, and `web/` QA on cloud/devbox workers.

## Build and test — `main` (Core 24.1 line, autotools)

```sh
./autogen.sh
./configure
make -j"$(nproc)"
make check                                   # unit + suite level
# Incremental unit / fuzz targets from repo root require -C src:
make -C src -j"$(nproc)" test/test_omnicore test/fuzz/fuzz
src/test/test_omnicore --report_level=short  # Omni unit tests
                                             # (Boost here rejects
                                             # --report_level=summary)
test/functional/test_runner.py               # functional tests
```

## Build and test — Rust workspace, contrib suites & live regtest E2E

```sh
# 1. Rust workspace (no root Cargo.toml — pass --manifest-path; use
#    --release so pure-Rust big-int crypto runs in ~2s instead of ~2m):
cargo test --release --manifest-path rust/Cargo.toml

# 2. Order matters for contrib PoC: build the Rust PoC binary BEFORE
#    the Python suite, or 13 Python tests fail for environmental reasons.
cargo build --release --manifest-path contrib/mastercoin/poc-rs/Cargo.toml
python3 -m pytest contrib/mastercoin/poc/    # Python PoC suite
cargo test --release --manifest-path contrib/mastercoin/poc-rs/Cargo.toml

# 3. Full-stack live non-custodial regtest E2E (omnicored + proxy +
#    issuer + tx + gasless sponsor + MetaDEx swap, ~10s, stdlib Python):
cargo build --release --manifest-path rust/Cargo.toml \
  --bin mastercoin-proxy --bin mastercoin-tx \
  --bin mastercoin-issuer --bin mastercoin-sponsor --bin mastercoin-indexer
python3 contrib/mastercoin/tools/regtest_rust_e2e.py
```

## Protocol & harness gotchas (read before writing tx builders or tests)

- **Class C reference output selection (`src/omnicore/omnicore.cpp`):**
  `omnicored` picks the **highest-`vout`** spendable output as the
  Class C recipient reference and **explicitly skips `ExodusAddress`**
  (`1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P` /
  `mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`). Placing BTC change after the
  recipient output or using Exodus as a placeholder recipient silently
  misroutes tokens to `change_address`.
- **Mirrored shielded modules:** twelve modules (`bulletproofs.rs`,
  `keccak.rs`, `merkle.rs`, `pq_kem.rs`, `secp256k1.rs`, `sha256.rs`,
  `shielded.rs`, `shielded_m2.rs`, `shielded_v2.rs`, `surjection.rs`,
  `triptych.rs`, `wal.rs`) exist in both `contrib/mastercoin/poc-rs/src/`
  and `rust/crates/mastercoin-shielded/src/`. Keep mirrored edits identical;
  `contrib/mastercoin/tools/check_shielded_mirror.py` enforces byte-for-byte
  parity in the shielded CI and fails on any new same-named file that is not
  registered in its `MIRRORED` / `ALLOWED_DIVERGENT` lists.
- **Dual wallet / `--disable-wallet` `omnicored` builds:** Regtest
  harnesses should tolerate JSON-RPC `-32601` on `createwallet` and call
  `syncwithvalidationinterfacequeue` after `generatetoaddress` before
  reading `omni_*` state.

## The Core 32.1 port line

The `port/core-v32.1` branch is CMake-based (autotools was removed
upstream in Core 30). Configure with `-DENABLE_IPC=OFF` unless Cap'n
Proto ≥ 1.0 is installed; the 32.1 line makes the multiprocess IPC
dependency default-on, the 24.1 line does not have it.

## Layout

- `src/omnicore/` — the L1 protocol: parsing, validation, state, RPCs
  (plus libFuzzer targets in `src/test/fuzz/omni_*.cpp`).
- `rust/` — the Rust workspace. Most crates are `std`-only. The Plonky3
  boundary, enforced by `contrib/mastercoin/tools/audit_codebase_cohesion.py`,
  is `mastercoin-stark`, `mastercoin-ledger-core`, `mastercoin-consensus-ffi`,
  `mastercoin-private-sender`, `mastercoin-private-view`, `mastercoin-batcher`,
  and `mastercoin-wasm`. `mastercoin-private-view` and `mastercoin-wasm`
  reuse the stark hash crates and ledger-core WAL parser for the Signet
  `smsc1` view.
- `contrib/mastercoin/` — proofs of concept (`poc/`, `poc-rs/`), Web UI
  assets (`ui/`), and verification/fuzz tooling (`tools/regtest_rust_e2e.py`,
  `tools/gen_omni_fuzz_corpus.py`, `tools/feature_gate_inventory.py`).
- `doc/mastercoin/` — the design record: `REVIVAL-ROADMAP.md`,
  `COMMERCE-PRIMITIVES.md`, `PEG-DESIGN.md`, `BITVM-BRIDGE.md`,
  `BITVM-WATCHER-DESIGN.md`, `PRIVACY-FOUNDATION.md`, `QSB-ADOPTION.md`,
  `fuzzing-omni.md`.

## Where the live questions are

- Value proposition & product direction: issue #70.
- Pegged currencies: issue #38. Atomic swaps: issue #30.
- Quantum-safe authorization (QSB): issues #41, #65.
- BitVM watcher critique: issue #59.
- Contributors & OmniCore maintainers welcome: issues #60, #92.
