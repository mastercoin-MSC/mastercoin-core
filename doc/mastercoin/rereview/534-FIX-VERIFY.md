# Verify pack — PR #589 (#534 public supply check compile fix)

- **QA verdict:** PENDING — Muse owns QA verdicts. This pack is evidence
  only; it does not declare a QA pass.
- **Job:** `20261219-1924-mcb-fix-534-supply-check` (author seat, Lenovo,
  19 Dec 2026); verified by job `20261219-2062-mcb-verify-534-506-539`
  (Mac seat, 19 Dec 2026). Docs only — no PR branch was modified.
- **This pack's branch:** `muse/20261219-2062-verify-534-506-539` from
  `origin/main` `084df34991e1f84fb86fc325f4e3667ef629813e`.

## 1. Pinned head and diff

| Item | Value |
|---|---|
| PR | [#589](https://github.com/mastercoin-MSC/mastercoin-core/pull/589), draft, OPEN, MERGEABLE |
| Branch | `muse/20261219-1924-534-supply-check-compile-fix` |
| Pinned head | `7d94c32e0a4ee224dfad1d6c72e5dfea3b2cca4f` (matches `origin/...` and PR `headRefOid` at fetch) |
| Head subject | `fix(shielded): #534 public supply check compile fix (private VaultDescriptor fields) rebased on main` |
| Merge-base | `084df34991...` = fetched `origin/main` (ahead 1, behind 0) |
| Diff | 6 files, +1641 / −0 (see below) |

Files changed: `doc/mastercoin/design/SUPPLY-CHECK.md` (+292),
`rust/crates/mastercoin-shielded/examples/supply_scenario.rs` (+26),
`rust/crates/mastercoin-shielded/src/bin/mastercoin-supply-check.rs` (+95),
`rust/crates/mastercoin-shielded/src/lib.rs` (+1, `pub mod supply_check;`),
`rust/crates/mastercoin-shielded/src/supply_check.rs` (+1030),
`rust/crates/mastercoin-shielded/tests/supply_check_e2e.rs` (+197).
No `force_exit.rs` change; no consensus, activation, or wallet code change.

What the change is: a new read-only public supply checker over a
public-data-only text view (vault UTXOs, confirmed exits, published epoch
anchors). Compile-fix aspect verified in code: `supply_check.rs` reaches
vaults only through the public constructor `VaultDescriptor::new(...)` and
`wallet_verify_vault(...)` byte-equality gates; no private
`VaultDescriptor` field access. Bin exit codes: PASS 0, FAIL 1, parse/usage
error 2.

## 2. CI status (visible via PR checks at fetch)

All 7 checks pass on the pinned head (GitHub Actions is the tester of
record for this repo):

- Shielded Layer poc-rs (ubuntu-latest) pass 34s; (windows-latest) pass 1m0s
  — run `50559908632`
- Workspace (macos-latest) pass 24m21s; (ubuntu-latest) pass 26m33s;
  (windows-latest) pass 24m20s — run `50559908632`
- build-and-test-qt pass 2m0s — run `50559908679`
- shielded-tests pass 1m31s — run `50559908643`

## 3. Targeted tests run on this seat (Mac)

Checkout of the pinned head, then (cargo via `~/.cargo/bin`):

- `cargo test --manifest-path rust/Cargo.toml -p mastercoin-shielded --test supply_check_e2e`
  → **5 passed, 0 failed** (`peg_in_transfer_exit_passes_through_tool`,
  `under_backed_anchored_state_fails_through_tool`, `vanished_backing_fails_e6`,
  `tampered_nullifier_fails_pairing`, `double_bound_vault_fails`).
- `cargo test --manifest-path rust/Cargo.toml -p mastercoin-shielded --lib supply_check`
  → **4 passed, 0 failed** (positive, negative, E6, text roundtrip).

Two pre-existing `pool_server.rs` unused-import warnings appear on this
base; untouched by this PR. Full suites were not run on this Mac (per job
rules); CI above covers the workspace.

## 4. Security checklist (item by item)

Rule A (attack tests): **PASS.** Concrete attacks refused by name:
under-backed anchored note (tool exit 1, "under-backed binding" —
1,000,000-sat note on a 10,000-sat output), vanished backing (E6),
tampered (vault, nullifier) pair (X1), double-bound vault
(one-note-one-vault). Positive peg-in → rotate → exit scenario passes
through the real binary (locked_live=110000, exited_backed=100000).

- B1 balances/CLTV: **PASS** — per-exit check requires
  `locktime >= script CLTV` (absolute height parsed from the script).
- B2 witness outputs: **N/A** — off-chain verifier; descriptors rebuilt as
  `VaultOuterForm::P2wsh` and gated by `wallet_verify_vault` exact
  script/SPK equality. No witness-output handling added.
- B3 reorgs/journal: **N/A with residual** — tool has no chain connection
  and evaluates the supplied final UTXO view (design §3 states this);
  reorg safety rests on the operator supplying a post-confirmation view.
- B4 replay: **PASS** — duplicate nullifier, double exit of one vault,
  and duplicate UTXO outpoint all fail.
- B5 nullifiers bound to note: **PASS** — `derive_nullifier(note, vault)`
  equality required per exit.
- B6 anchors vs real roots: **PASS** — cumulative registry root recomputed
  from published leaves and compared to each anchored payload root;
  pairwise equivocation detection over published checkpoints.
- B7 network bound: **PASS** — `network_tag` feeds `BindingRegistry` and
  every `binding_leaf`; a wrong tag fails closed on root mismatch. Note:
  bin default tag is 0; deployment must pass the pool's real tag.
- B8 untrusted counts capped: **FAIL (minor)** — parser and bin impose no
  file-size/record-count caps (`read_to_string` whole file; equivocation
  and successor pairing are O(n²)). Impact is local-tool self-DoS only
  (the view file is operator-supplied), but literally uncapped. Suggested
  follow-up: cap lines/records/bytes before parsing.
- B9 reserve before broadcast: **N/A** — read-only, broadcasts nothing.
- B10 bounds (0 / max): **PASS with note** — denominations must be ladder
  members (0 refused); payout+anchor+fee uses `checked_add` (overflow →
  value-leak FAIL); zero-payout exit refused. Epoch/lifetime totals use
  `saturating_add`, reachable only with absurd record counts and bounded
  in practice by per-binding E4 equality.
- B11 exact script pushes: **PASS** — canonical-witness parser demands
  exact opcodes/push lengths and rejects trailing bytes; a non-canonical
  CLTV push that slipped the standalone parser is still refused by the
  `wallet_verify_vault` byte-equality rebuild.
- B12 mutation check: **PASS** — the tool is the mutation detector;
  tampered-nullifier and double-bind mutations are refused in tests.
- Rule C audit claims: **PASS** — design doc states "not activated on any
  live pool, not audited"; no certification claim in diff.
- Quarantine: **PASS** — no EVM/Arbitrum, QSB, #38/#294, covenant
  prototype, or activation change; `FORCE_EXIT_ACTIVATION_BLOCK`
  untouched (still `i32::MAX`).

## 5. Remaining defects / residuals (report only; no code changed here)

1. **E1 attestation is signer-set membership only.** The view format
   carries operator pubkeys, not Schnorr signatures, so the tool checks
   "≥2 distinct expected operators listed", not cryptographic quorum.
   Disclosed in SUPPLY-CHECK.md §3.1 (production `verify_quorum` happens
   before publication). A tool PASS must not be read as tool-verified
   quorum.
2. **Completeness rests on attestation** (doc residual R1): notes never
   anchored are invisible to any public check; coverage is
   2-of-3 quorum + wallet-side verification, vaulted notes only.
3. **No input caps** (B8 minor above) and `saturating_add` totals
   (theoretical). Both are follow-up hardening, not correctness breaks
   at epoch scale.
4. **Harness is synthetic** (`force_exit::L1Harness`, synthetic keys), not
   the bitcoind functional drill (absent on this base; disclosed in the
   e2e test header). No live system was touched by the tests.
