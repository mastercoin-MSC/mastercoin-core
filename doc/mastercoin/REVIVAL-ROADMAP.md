# Mastercoin Revival Roadmap

Sequenced plan adopted 11 Dec 2026 (Antony Vo). Each item names its owner
workstream and its gate. The base line is `maintained` (Bitcoin Core 24.1,
v0.12.0.1 consensus rules); the stable v0.12.0.1 line is
`muse/20261210-2325-se-muse-omnicore-maintained-branch-stable` @ 4c2d24bb.

## Phase 0 — Credible base (in progress)

1. **Ship the 24.1 line properly.** Guix reproducible builds (5 targets),
   unsigned binaries + GPG-signed SHA256SUMS (key in SECURITY.md).
   Gate: CI green on pushes to `maintained`. Owner: Muse workstream 4/6.
2. **Stage 0 replay proof.** MacBook mainnet replay of `maintained`
   capturing `omni_getconsensushash` values as the consensus oracle.
   Gate: replay completes; hashes published with the release notes.
   Owner: Muse (Mac lane). In progress (~22% at adoption).
3. **Core 32.1 port.** Branch `port/core-v32.1` (Stage 1 CMake landed,
   de927bbe). Stages gated on the port plan: green builds, full suites,
   scripted regtest scenario matching the Stage 0 baseline, zero diff in
   rules.cpp activations. Owner: Muse workstream 3.

## Phase 1 — Retire the dead-feature overhang

4. **Sentinel cleanup, finished.** PR #13 replaced the block-999999
   placeholders with INT_MAX on `maintained`. Remaining: formally retire
   or re-scope the parked features that will never ship, in step with
   upstream's coordinated disclosure timeline (Send-to-Many disclosure:
   acknowledged by upstream 11 Dec 2026; upstream is weighing removal of
   never-activated transaction types). Gate: no activation placeholder
   remains that is not a real, dated intention. Owner: Muse + upstream
   coordination (Antony).

## Phase 2 — Transaction friction (no consensus changes)

5. **Track 2a — hardened RPC/ZMQ proxy.** Build the hardened
   read+broadcast proxy specified in OMNILAB-EVAL.md §2(a) (closes the
   stock whitelist_proxy gaps: no client auth, no TLS, no rate limits,
   prefix allowlist). Implemented in zero-dependency Rust as
   `rust/crates/mastercoin-proxy`. Gate: spec conformance +
   rate-limit/auth/zero-retry-broadcast tests.
6. **Track 2b — offline Class C tx builder.** Implement the offline
   builder workflow in OMNILAB-EVAL.md §2(b): payload construction,
   P2SH-SegWit (`3...`) assembly, offline signing, proxy broadcast.
   Implemented in zero-dependency Rust as `rust/crates/mastercoin-wire` +
   `rust/crates/mastercoin-tx`. Gate: golden-vector parity with
   `create_payload_tests.cpp` / `script_dust_tests.cpp` and regtest
   end-to-end against `maintained` (Track 3 matrix in OMNILAB-EVAL.md §3
   is the test surface).
7. **Wallet fee ergonomics.** Fee estimation that understands Class C
   sizing (model in `contrib/mastercoin/size.py`, ported to
   `mastercoin-wire::vsize`), and funded-send as a first-class wallet
   flow. Owner: Muse. Gate: functional tests on regtest.

## Phase 3 — The whitepaper, completed

8. **Whitepaper feature audit.** Inventory what the original Mastercoin
   whitepaper promised against what already exists in the tree (much may
   already be implemented): savings/reversible sends, rate-limited
   addresses, data feeds, pegged currencies, bets/CFDs. Spec sketches:
   Gemini workstream (task-exchange notes). Owner: Gemini (specs),
   Muse (tree audit). Gate: audit table published; each feature marked
   exists / partial / missing with file references.
9. **Ship the closest two or three.** Behind clean, dated activations on
   their own feature branches — never directly on `maintained`.
   Gate: per-feature design + activation review by Antony.
9a. **First activations chosen (Antony, 11 Dec 2026): Non-Fungible Tokens
   (types 5/201) and Delegated Issuance (types 73/74).** Both are fully
   implemented on `maintained` and gated only by `NEVER_ACTIVATED`
   mainnet entries; the NFT pair is features 16 + 20 (20 is the
   RPC-layer issuance gate), delegated issuance is feature 17. Send To
   Many (type 7 / feature 19) is explicitly excluded. Regtest drill +
   mainnet runbook: job 20261211-1548 on branch
   `muse/20261211-1548-activation-drill` — drill outcome (2026-12-12):
   PASSED on regtest. Stock build passed `omni_delegation`,
   `omni_nonfungibletokens`, `omni_deactivation`; the gated-regtest
   drill build passed the new `omni_activation_drill` test (both sides
   of each gate proven, incl. deactivation rollback of feature 17).
   Runbook: `doc/mastercoin/ACTIVATION-RUNBOOK.md`. The mainnet
   activation transactions themselves wait on the authority rotation
   (new multisig whitelisted in `activation.cpp`) and are broadcast by
   Antony as a separate effort. Gate: drill passed on regtest;
   mainnet broadcast is Antony's, after the rotation release ships.

## Phase 4 — Privacy layer

10. **Private, cheap layer (PR #12 direction).** Peg in by an ordinary
    Omni send, move the claim off-chain, peg out for settlement.
    OMNILAB-EVAL.md §1 verdict: the OmniBOLT codebase is rejected (its
    settlement is type 7, never activated on mainnet; its LND fork is
    frozen at v0.14.2 since Aug 2023) — the live candidates are the
    shielded federation pool (LAYER-NOTE recommendation) and RGB as
    fallback. Gate: Antony's review of PR #12's open questions.

## Phase 5 — Issuers and exchange

11. **Issuer tooling — pilot target: a private stablecoin on Mastercoin,
    settled on the Bitcoin network (named target, Antony, 11 Dec 2026).**
    The Track 2a proxy is the backend; add the operational layer for
    managed-property issuers (fee handling, freezing workflows,
    reporting). The pilot thesis: issuers are moving toward privacy as a
    feature (Circle's USDCx on Aleo is the proof of appetite), and
    Mastercoin is the only stack that pairs a decade-live managed-property
    issuance layer (grant/revoke, freezing) with a shielded transfer
    layer that is private by default yet auditable by the issuer
    (auditor view-key export, Phase 4) — private for users, auditable
    for the issuer's compliance desk, settled on Bitcoin. Gate: one
    issuer pilot, structured as a private stablecoin issuance.
12. **DEX, in evidence order.** (a) Metadex UX on existing consensus;
    (b) atomic swaps (no activation needed); (c) external venue routes
    (e.g. Hyperliquid) — DEFERRED by Antony until the DEX design review
    (Gemini) has been presented; do not let a bridged listing lock the
    architecture by sunk cost.

## Rust-first architecture policy (adopted 11 Dec 2026)

- **L1 consensus anchor stays C++ through Phase 0:** `src/omnicore/`
  remains the reference L1 engine while 24.1 ships, Stage 0 mainnet
  replay completes, and `port/core-v32.1` lands.
- **All new Mastercoin layers are Rust-first:** Zero-dependency Cargo
  workspace under `rust/` (`mastercoin-wire`, `mastercoin-tx`,
  `mastercoin-proxy`) plus `contrib/mastercoin/poc-rs`
  (`mastercoin-shielded`).
- **Post-Stage-0 trigger for standalone Rust L1 indexer:** Once the
  Stage 0 `omni_getconsensushash` checkpoint oracle is published, use it
  as an automated differential-test harness to build a standalone Rust
  Omni indexer (talking to unmodified `bitcoind` via RPC/ZMQ, reusing
  `mastercoin-wire`), retiring the perpetual Bitcoin Core fork tax.

## Standing gates

- Nothing merges to `maintained` without verification on its current
  head and Antony's tap. Consensus-touching work only on feature
  branches. No public disclosure material outside the coordinated
  process.
