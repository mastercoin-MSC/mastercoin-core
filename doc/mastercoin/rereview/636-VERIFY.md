# PR #636 — Verify-the-verify pack (packs for #621 and #622)

- Pack under review: PR #636 `docs(rereview): verify packs for PRs #621 and #622`, draft, base `main`.
- Pack head (re-pinned 19 Dec 2026 via `gh pr view 636`): `03b2810067720cccc09d8d263a415701ccec2ad3`. Pack base `origin/main` = `084df34991e1f84fb86fc325f4e3667ef629813e` (reproduced with `git rev-parse origin/main`). Pack diff: 2 docs only (`621-VERIFY.md`, `622-VERIFY.md`) — confirmed with `git diff --stat`.
- Underlying heads, also re-pinned via `gh pr view`: #621 `d373631610f9ca238f065d56512fa0a6631cc62a` (3 files, +215/−3 — diff stat reproduced), #622 `d2cbc669da707c90f4df22af770f51e6ece3e994` (4 files, +614/−35 — reproduced).
- This branch changes docs only; no code was modified (mutation probes below ran in disposable worktrees and were reverted; `git status` clean afterwards). This pack reports reproduction evidence only and makes no audit claim. Muse owns the QA verdicts.

## 1. Headline reproduction — #621 `RotationConfirmed` has no production caller (REPRODUCED)

`git grep` on the pinned #621 head (`d3736316`), `rust/` tree:

| Hit | Location | Kind |
|---|---|---|
| `TransferState` enum, `from_rotation`, `RotationConfirmed` construction | `force_exit.rs:810–935` (def. `:817`, ctor `:837`, variant built `:846`) | definition only |
| `TransferState::from_rotation(...)` calls | `force_exit.rs:1978–2005` | inside `unconfirmed_transfer_never_reports_final` unit test only |
| `TransferState::accepted_unconfirmed()` calls | `pool_server.rs:1565` (`process_transfer`), `:1642` (`process_epoch_submit`) | production — provisional only |
| `transfer_state` / `PROVISIONAL` assertions in `tests/` | none | no integration pin (pack defect 5) |

No pool, wallet, status, or any other production path constructs `RotationConfirmed`. The pack's defect 1 — "the confirmed half is unreachable in production; DB-1 is implemented as a type, not as behaviour" — reproduces exactly. Supporting reads also reproduce: `ROTATION_CONFIRMATIONS = 6` (`force_exit.rs:148`), `rotation_is_final` (`:792`) shared with `exposure_for`; provisional `json_fields()` emits only `transfer_state`/`final`/`confirmations` while the R-A3 warning lives only in `Display` (pack defect 4); `GET /v2/status`, `GET /v2/notes`, `POST /v2/epoch/flush` carry no `transfer_state` (pack defect 2); `from_rotation` trusts caller-supplied txid/block/depth with no L1 check (pack defect 3).

## 2. Test counts — run here on the pinned heads (foreground, `cargo 1.100.1`)

Worktrees `/tmp/wt621` (at `d3736316`) and `/tmp/wt622` (at `d2cbc669`), commands as quoted in the packs:

| Pack claim | Command (in `rust/`) | Result here |
|---|---|---|
| #621 single test ok | `cargo test -p mastercoin-shielded --lib unconfirmed_transfer_never_reports_final` | **ok — 1 passed** (`force_exit::tests::unconfirmed_transfer_never_reports_final`) |
| #621 all 8 `force_exit` lib tests ok | `cargo test -p mastercoin-shielded --lib force_exit` | **ok — 8 passed; 0 failed** |
| #622 `rotation_confirmation` 5/5 | `cargo test -p mastercoin-shielded --test rotation_confirmation` | **ok — 5 passed** |
| #622 `rotation_binding` 6/6 | `cargo test -p mastercoin-shielded --test rotation_binding` | **ok — 6 passed** |
| #622 `force_exit` lib 7/7 | `cargo test -p mastercoin-shielded --lib force_exit` | **ok — 7 passed** (7 `#[test]` in the file; #621's head has 8, the extra being the new DB-1 test) |
| #622 `exit_l1` 12/12 | `cargo test -p mastercoin-shielded --test exit_l1` | **ok — 12 passed** (14.4 s; slowest suite here) |

Every quoted count reproduces on the head claimed. Two pack statements were **not** re-run here and are flagged, not endorsed: (a) #621's `pool_and_wallet_e2e` sandbox `bind … Operation not permitted` environmental-failure note (no HTTP-level test was attempted in this job; the unit-level evidence above does not cover it), and (b) the packs' prose characterisations of individual test bodies beyond names/counts (test names and assertion targets were read; bodies were not re-audited line by line).

Mutation probes (checklist item 12) — re-run here in the worktrees, then reverted:

- #621: replacing the `rotation_is_final(confirmations)` guard in `from_rotation` with `if true` makes `unconfirmed_transfer_never_reports_final` **fail** (`ROTATION-CONFIRMED` vs expected `PROVISIONAL`). Pack claim reproduced.
- #622: neutering the `rotation_is_final` gate in `confirm_rotation` makes `rotation_that_never_confirms_leaves_old_vault_spendable` **fail** (`Ok(0)` vs `Err(RotationNotConfirmed)` at 0 confirmations). Reproduced.
- #622: making `drop_confirmed_exit` return `Ok(())` makes `confirmed_exit_presented_for_dropping_is_refused_and_logged` **fail**. Reproduced.

## 3. #622 defect spot-checks (code read on `d2cbc669`)

| Pack defect | Finding here |
|---|---|
| 1. New scan branch untested | Reproduced: `ConfirmedExitForUnboundVault` occurs only in `exit_l1.rs:752` (variant) and `:835` (recording site); no occurrence in any test file. The 12 passing `exit_l1` tests do not exercise it. |
| 2. `drop_confirmed_exit` dead in production; silent skips remain | Reproduced: in `src/` the symbol appears only at its definition (`force_exit.rs:1798`) and doc comments; callers are all in `rotation_confirmation.rs`. In `extract_exits`, an unbound-vault spend is recorded only when it carries an MCEX marker **and** the vault is superseded or a pending destination (`exit_l1.rs:824–838`); marker-free superseded spends and unknown-vault spends fall through the bare `continue`. (Live-vault marker-free spends are recorded as `VaultSpendWithoutMarker` — outside the pack's claim, which is scoped to unbound vaults.) |
| 3. Drop path ignores pending destinations | Reproduced: `drop_confirmed_exit` resolves the note via `bound_note_for_vault` else `superseded_note_for_vault` only (`force_exit.rs:1803–1806`); a pending new vault yields `BindingMismatch` with no `refused_drops` entry, disagreeing with the scan layer. |
| 4. Finalisation bound to no L1 tx | Reproduced: `PendingRotation` (`force_exit.rs:1055`) stores note/old/new/denomination and no txid; `confirm_rotation` (`:1411`) trusts the caller's `confirmations`. No un-confirm/rollback path exists after finality. |
| 5. `rotate()` silently re-meaned | Reproduced: `rotate` is now a stage-only alias of `begin_rotation` (`:1371–1386`); in-repo tests were updated to `confirm_note_rotation`, so the suite is consistent; the signature gives no signal, as packed. |
| 6. Pending state in-memory only | Reproduced: `pending: Vec<PendingRotation>` with no serialization/persistence symbols in the file; a crash loses the reservation while the old binding stays live (fail-safe direction, as packed). |
| Merge note ("merging #621 + #622 will need a conflict resolution in `force_exit.rs`") | **Does not reproduce as stated:** `git merge-tree --write-tree d3736316 d2cbc669` completes cleanly (tree written, no conflict list). The changes are in different regions and three-way merge succeeds unaided today. Treat the note as "watch this file", not as a required manual resolution. Only non-reproducing claim found in either pack. |

Claim-1/claim-2 code behaviour otherwise reads as packed: `begin_rotation` stages without touching live bindings/leaves/`root()`; `confirm_rotation` refuses below 6 confirmations, re-checks spent exclusion (`DoubleClaim`), and replaces the leaf in place at finality; `drop_confirmed_exit` verifies pair-derived nullifier and exact `EXIT_MARKER ‖ nullifier` OP_RETURN, appends to `refused_drops`, and has no `Ok` path.

## 4. Security checklist — walked per underlying PR

Verdicts are this job's assessment of the pinned heads; "agrees" means the #636 pack's corresponding verdict was checked and holds.

### PR #621 (DB-1 provisional surfacing)

| # | Item | Verdict | Reason |
|---|---|---|---|
| 1 | Balances to addresses not coins; absolute CLTV not CSV | N/A — agrees | Surfacing only; no vault script, CLTV, or balance logic in the diff. |
| 2 | Mainnet Omni ignores witness outputs; P2PKH/P2SH only | N/A — agrees | No Omni parsing touched (Rust shielded crate only). |
| 3 | Reorg/rollback of every credit | N/A — agrees, with the pack's caveat | No credit path changed; the type trusts caller depth, and with no production caller (§1) nothing recomputes state across a reorg. The caveat is the substance; N/A is correct for the diff itself. |
| 4 | Replay of deposits/bundles/leaves | N/A — agrees | No deposit/bundle/leaf handling changed. |
| 5 | Nullifiers/seeds bound to the note | N/A — agrees | No nullifier/seed derivation changed. |
| 6 | Anchors checked against real roots | N/A — agrees | No anchor/root logic changed. |
| 7 | Network bound and compared | N/A — agrees | No network-tag handling changed. |
| 8 | Untrusted counts capped before allocating | N/A — agrees | `confirmations` is a compared `u32` scalar, never an allocation size. |
| 9 | Crash consistency; reserve before broadcast | N/A — agrees | No broadcast/persistence path changed. |
| 10 | Bounds at 0xffff / i64::MAX / zero | PASS — agrees | Plain `>= 6` on `u32`; tests cover 0, sub-threshold, and threshold depths (re-run §2). |
| 11 | Exact script push encodings; OP_FALSE; pinned preimages | N/A — agrees | No script construction changed. |
| 12 | Mutation check | PASS — agrees, now independently reproduced | Depth-guard deletion fails the new unit test (§2). |

### PR #622 (rotation retirement / confirmed-exit drop safety)

| # | Item | Verdict | Reason |
|---|---|---|---|
| 1 | Balances to addresses not coins; absolute CLTV not CSV | N/A — agrees | No vault script or CLTV logic changed. |
| 2 | Mainnet Omni ignores witness outputs; P2PKH/P2SH only | N/A — agrees | No Omni parsing touched. |
| 3 | Reorg/rollback of every credit | FAIL — agrees | Caller-supplied confirmation count with no txid binding (defect 4) and no un-confirm path: a reorged-out rotation cannot be rolled back in the registry. |
| 4 | Replay of deposits/bundles/leaves | PASS — agrees | Spent/nullifier exclusion re-checked at `confirm_rotation`; second pending rotation and reserved-destination re-binding refused; covered by the re-run tests. |
| 5 | Nullifiers/seeds bound to the note | PASS — agrees | Drop/import/confirm paths re-derive `derive_nullifier(note, vault)` from the registry pair and refuse mismatches (read in code). |
| 6 | Anchors checked against real roots | PASS — agrees, scoped | `root()` unchanged while staged and `audit()` validates pending records; tests assert it (re-run). No L1 anchor is checked — that gap is defect 4 / item 3, not this item. |
| 7 | Network bound and compared | N/A — agrees | No network-tag handling changed. |
| 8 | Untrusted counts capped before allocating | N/A — agrees | Scalar comparison only; `pending` grows one record per bound note. |
| 9 | Crash consistency; reserve before broadcast | FAIL — agrees | Destination reservation is memory-only (defect 6); nothing durable is reserved before a rotation broadcast. Fail-safe direction noted, but not crash-consistent. |
| 10 | Bounds at 0xffff / i64::MAX / zero | PASS — agrees | Gate exercised at 0/1/5/6 in tests (re-run); plain `u32` comparison. |
| 11 | Exact script push encodings; OP_FALSE; pinned preimages | N/A — agrees | No script construction changed; the drop path does compare exact `EXIT_MARKER ‖ nullifier` bytes. |
| 12 | Mutation check | PASS — agrees, now independently reproduced | Both critical gates fail their tests when neutered (§2). |

## 5. Bottom line for QA

- #621 headline (confirmed state unreachable in production): **reproduced by grep and code read**. The pack's "provisional half correct, confirmed half unwired" summary stands.
- #622 claims 1–2 and defects 1–6: **reproduced** by code read, grep, and re-run tests; the sole overstatement is the merge-conflict process note (§3), which does not affect any behavioural claim.
- Test status: all quoted targeted counts **re-run and passing** on the pinned heads (§2); the #621 HTTP-level suite remains **NOT TESTED** in this job (environmental claim flagged, §2). No audit claim is made here; verdicts belong to Muse QA.
