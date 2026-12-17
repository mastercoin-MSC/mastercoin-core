# Codebase consistency & cohesion audit (#384)

Audit date: 16 Dec 2026 · Base: `main` @ `e5cecd076b` · Auditor: Muse (Mac seat) · QA: Muse

Scope: the seven dimensions in #384. Audit only — this document proposes fixes; it changes no code or behaviour. Ratings: **wrong-today** (states a falsehood now), **drift-risk** (will diverge), **cosmetic**.

Reproduce any row with the command shown in its section.

## 1. Mirrored-module parity — PASS, no drift

Command: `python3 contrib/mastercoin/tools/check_shielded_mirror.py` → `OK: 12 mirrored shielded modules in byte-for-byte parity` (exit 0). Independent byte comparison (`sha256`, `cmp`) of the seven modules named in #384 agrees:

| Module | poc-rs lines | shielded lines | Identical |
|---|---|---|---|
| pq_kem | 1141 | 1141 | yes |
| wal | 327 | 327 | yes |
| keccak | 303 | 303 | yes |
| triptych | 615 | 615 | yes |
| shielded_m2 | 703 | 703 | yes |
| shielded_v2 | 850 | 850 | yes |
| secp256k1 | 1138 | 1138 | yes |

Evidence: [contrib/mastercoin/poc-rs/src/](/contrib/mastercoin/poc-rs/src/) vs [rust/crates/mastercoin-shielded/src/](/rust/crates/mastercoin-shielded/src/); registry at [check_shielded_mirror.py](/contrib/mastercoin/tools/check_shielded_mirror.py) `MIRRORED` (12 modules — the #384 seven plus bulletproofs, merkle, sha256, shielded, surjection).

- **F1.1 (cosmetic):** the guard covers 12 modules but #384 and older notes name seven, so a reader can't tell the full mirrored set without opening the script. Fix: link the `MIRRORED` list from `AGENTS.md`.

## 2. Naming & terminology

Settled convention ([AGENTS.md](/AGENTS.md)): user-facing name **Mastercoin**; build provides `mastercoin-qt`/`mastercoind`/`mastercoin-cli` as aliases alongside the underlying `omnicore-qt`/`omnicored`/`omnicore-cli` targets; `omni_*` RPCs and `src/omnicore` retained.

Ground truth: [src/Makefile.am:87](/src/Makefile.am:87) `bin_PROGRAMS += omnicored` (and `omnicore-cli` at :95) are the compiled binaries; `mastercoind`/`mastercoin-cli`/`mastercoin-qt` are symlink/copy aliases created by `all-local` ([src/Makefile.am:1118-1140](/src/Makefile.am:1118)).

- **F2.1 (wrong-today):** [ISSUER-QUICKSTART.md:8](/doc/mastercoin/ISSUER-QUICKSTART.md:8) says “this tree builds `mastercoind` and `mastercoin-cli` (`omnicored`/`omnicore-cli` still work as legacy aliases)” — inverted: `omnicored` is the built binary, `mastercoind` is the alias. Same inversion risk at [ISSUER-QUICKSTART.md:132](/doc/mastercoin/ISSUER-QUICKSTART.md:132). This is the #364 divergence #384 predicted.
- **F2.2 (wrong-today):** [RELEASE-READINESS.md:83](/doc/mastercoin/RELEASE-READINESS.md:83) lists user-facing binaries as (`omnicored`, `omnicore-cli`, `bitcoin-tx`, `bitcoin-wallet`, …), while [README.md:55](/README.md:55) and AGENTS.md present `mastercoind`/`mastercoin-cli` as primary. The two #364/#365 docs disagree with each other and with the README. RELEASE-READINESS itself flags the tension at :261-265.
- **F2.3 (drift-risk):** man pages still describe the upstream daemon: [doc/man/bitcoind.1](/doc/man/bitcoind.1) `.TH BITCOIND "1" "May 2023" "bitcoind v24.1.0"` / “Start Bitcoin Core”; no `omnicored.1`/`mastercoind.1` exists. `--help`/GUI strings audited clean by comparison (`Mastercoin-Qt` at [src/qt/bitcoin.cpp:509](/src/qt/bitcoin.cpp:509)).
- **F2.4 (cosmetic):** asset taxonomy is consistent where checked — “Mastercoin-layer asset; MSC = property #1” at [PQB-USE-CASE.md:46](/doc/mastercoin/PQB-USE-CASE.md:46), [README.md:35](/doc/mastercoin/README.md:35). No counter-example found.

## 3. Documentation graph

Command: link/index cross-check over `doc/mastercoin/**/*.md` (49 links in the index).

- **F3.1 (drift-risk):** 4 files on disk are absent from [doc/mastercoin/README.md](/doc/mastercoin/README.md): `FIRST-PR.md`, `MOBILE-WALLET-DESIGN.md` (#229), `QSB-V2-GRIND-REDUCTION.md`, `QT5-HOMEBREW-PLAN.md` (time-bound: Homebrew `qt@5` disable 19 May 2027). Orphaned docs rot unseen.
- **F3.2 (wrong-today):** 10 broken relative links, all in [design/SHIELDED-CONSENSUS-POOL.md](/doc/mastercoin/design/SHIELDED-CONSENSUS-POOL.md) pointing at sibling names (`BITVM-BRIDGE.md`, `PRIVACY-FOUNDATION.md`, `MASTERCOIN-SPEC.md`, `FEES.md`, …) that live one directory up and need `../`.
- **F3.3 (wrong-today):** [README.md:14](/doc/mastercoin/README.md:14) claims “68 Rust service configuration fields”; the repo's own check reports 72: `operator_config_inventory.py --check … --require-mcp-redaction` → `in sync (13 C++ flags, 72 Rust fields)`. The index hand-copies a generated number.
- **F3.4 (wrong-today):** [REVIVAL-ROADMAP.md:168](/doc/mastercoin/REVIVAL-ROADMAP.md:168) says FEATURE-GATES covers “all 32 gates (18 active…)”; the generated inventory says 33 gates (19 active, 12 planned, 2 retired). See §4.
- **F3.5 (cosmetic):** supersession is mostly explicit (e.g. `design/RATE-LIMITED-ADDRESSES.md` supersedes the root sketch, per README §2); early notes `DESIGN.md`/`LAYER-NOTE.md`/`FEES.md` are grouped as “Early L2 exploration notes” but carry no superseded banner — add one line each rather than consolidating now.

## 4. Feature-gate inventory vs code — PASS, with doc echoes stale

Commands (both exit 0 on `main`):

```
python3 contrib/mastercoin/tools/feature_gate_inventory.py --check doc/mastercoin/FEATURE-GATES.md
# check: doc/mastercoin/FEATURE-GATES.md is in sync (33 gates)
python3 contrib/mastercoin/tools/operator_config_inventory.py --check doc/mastercoin/OPERATOR-CONFIG.md --require-mcp-redaction
# check: … in sync (13 C++ flags, 72 Rust fields)
```

- **F4.1 (no defect):** the FREEDEX class of error is already handled — [rules.cpp:279](/src/omnicore/rules.cpp:279) sets `FREEDEX_FEATURE_BLOCK = NEVER_ACTIVATED_BLOCK` as the pre-activation default, [FEATURE-GATES.md:23](/doc/mastercoin/FEATURE-GATES.md:23) records “active from 627250 (on-chain activation)”, and the tool encodes this in `MAINNET_ONCHAIN_ACTIVATIONS` ([feature_gate_inventory.py:192](/contrib/mastercoin/tools/feature_gate_inventory.py:192)). Dynamic activation lives in `ActivateFeature()` ([rules.cpp:627](/src/omnicore/rules.cpp:627)); every `NEVER` mainnet gate carries a Phase-1 disposition (UNPARSED: None).
- **F4.2 (wrong-today):** the stale echoes in F3.3/F3.4 are the only gate-inventory inconsistencies — the generated files are right, the hand-written summaries are wrong. Fix order should delete hand-copied counts, not regenerate harder.

## 5. RPC surface consistency — three lists, three sizes

Ground truth (command tables `{category, name, actor}` in `src/omnicore/*.cpp`): **118** implemented `omni_*` (categories: 40 data retrieval, 33 payload creation, 33 transaction creation, 6 raw, 3 hidden, 2 util, 1 configuration) plus 6 `qsb`-category commands. Proxy allowlist ([allowlist.rs](/rust/crates/mastercoin-proxy/src/allowlist.rs)): **48**. Indexer served set (`match` arms in [server.rs](/rust/crates/mastercoin-indexer/src/server.rs)): **22**.

| List | Count | Source |
|---|---|---|
| Implemented (node) | 118 | `src/omnicore/rpc.cpp`, `rpctx.cpp`, `rpcrawtx.cpp`, … |
| Proxy allowlist | 48 | `rust/crates/mastercoin-proxy/src/allowlist.rs` |
| Indexer served | 22 | `rust/crates/mastercoin-indexer/src/server.rs` |

- **F5.1 (drift-risk):** 6 names are allowlisted by the proxy and/or served by the indexer but have **no node implementation** in the command tables: `omni_getpegstatus`, `omni_getpqrecovery`, `omni_getproposal`, `omni_listproposals`, `omni_verifypqclaim` (both), plus proxy-only `omni_getfuturemethod` and indexer-only `omni_getstatehash`. Either they're planned (then mark them planned in one registry) or dead (then remove). Today a proxy client gets an upstream “method not found” with no doc saying so.
- **F5.2 (drift-risk):** `omni_getstatehash` is served by the indexer but absent from the proxy allowlist — the one served method a proxied wallet cannot reach.
- **F5.3 (cosmetic):** 117 of 118 implemented commands have `RPCHelpMan` help; the exception is the legacy handler `omni_listblockstransactions` ([rpc.cpp:2414](/src/omnicore/rpc.cpp:2414), table at :3462). Help coverage is otherwise complete.
- **F5.4 (wrong-today):** QSB commands register under category `"qsb"` ([qsb_rpc.cpp:1177-1182](/src/omnicore/qsb/qsb_rpc.cpp:1177)) while every Omni command uses `"omni layer (…)"` — the rpc_help category mismatch noted in #384. `help` output therefore groups one feature family inconsistently.

## 6. Rust workspace conventions

Workspace: 12 crates ([rust/Cargo.toml](/rust/Cargo.toml)) — note [RELEASE-READINESS.md:249](/doc/mastercoin/RELEASE-READINESS.md:249) already flags docs saying “11 crates” (drift-risk, folds into F3).

- **F6.1 (drift-risk):** error handling is uniformly `Result<_, String>` (no `anyhow`/`thiserror` in any crate manifest) — consistent by accident, not by policy; nothing stops the next crate diverging. Counts of `Result<_, String>` returns range 9 (proxy, swap) to 291 (escrow).
- **F6.2 (drift-risk):** no logging facade anywhere (no `log`/`tracing` dependency); diagnostics are `eprintln!`/`println!` with per-crate density from 0 (wire, mobile-ffi) to 157 (shielded: 75+82). The same failure is loud in one service and silent in another.
- **F6.3 (drift-risk):** process exit behaviour diverges: `std::process::exit` appears 34× in desktop, 9× in mcp, 2× in escrow, 0× elsewhere — identical CLI misuse exits fatally in one crate and returns an error in another. Binary shapes also vary: most crates ship a bare `main`, shielded ships four named bins, escrow two, wire/mobile-ffi none (libraries — correct, but undocumented).

## 7. Test layout

- **F7.1 (cosmetic):** three conventions coexist and are internally consistent: C++ Boost suites (`src/test/*_tests.cpp`, `src/omnicore/test/*_tests.cpp`), Rust (`crates/*/tests/*_e2e.rs` plus unit tests), Python (`test/functional/*.py`, `contrib/mastercoin/tools/tests/test_*.py`). Naming (`*_tests.cpp` / `*_e2e.rs` / `test_*.py`) is regular within each world.
- **F7.2 (drift-risk):** no single runner documents all three worlds; `contrib/mastercoin/tools/tests/` (7 files) is invisible from the top-level test docs. A contributor can run one world green and never learn the others exist.

## Proposed fix order (by class)

1. **wrong-today docs (tier-(a), docs-only PRs):** F2.1, F2.2, F3.2, F3.3, F3.4, F5.4 wording — correct the inverted binary description, reconcile #364/#365 binary lists, fix the 10 `../` links, delete hand-copied counts (68→generated, 32→33).
2. **drift-risk registries:** F5.1/F5.2 — one generated RPC registry (implemented/proxy/indexer/planned) with a `--check` in the style of the gate inventory; F1.1/F7.2 — point AGENTS/test docs at the existing guards.
3. **drift-risk conventions (code, normal flow, separate decisions):** F6.1–F6.3 — adopt a written Rust convention (error type, logging, exit codes, bin naming) before the next crate lands; F2.3 — generate or rename man pages.
4. **cosmetic:** F3.1 (index the 4 orphans), F3.5 (superseded banners), F5.3 (help for `omni_listblockstransactions`).

No code changes in this audit; each class above lands as its own small PR.
