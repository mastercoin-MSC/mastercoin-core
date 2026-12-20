# PR #621 — verification pack (DB-1 provisional-state surfacing)

- PR: #621 `feat(shielded): #306 DB-1 provisional transfer state surfacing`
- PR branch: `muse/2129-306-db1-provisional-surfacing`
- PR head (re-pinned via `origin/pr/621` / `refs/pull/621/head` on 19 Dec 2026): `d373631610f9ca238f065d56512fa0a6631cc62a`
- Base: `origin/main` at `084df34991e1f84fb86fc325f4e3667ef629813e`
- This verification branch: `muse/20261219-2229-mcb-verify-621-622-rerun-verify-621-622-rerun` (docs only; no code changed)
- Scope of the PR (3 files, +215/−3): `doc/mastercoin/design/FORCE-EXIT.md`, `rust/crates/mastercoin-shielded/src/force_exit.rs` (new `TransferState`), `rust/crates/mastercoin-shielded/src/pool_server.rs` (`transfer_state` fields on two responses)

This pack reports what the code does and which tests exist. It makes no audit or red-team claim. Verdicts are left to Muse QA.

## DB-1 ruling under test

Ruling (19 Dec 2026, Option 2): a transfer IS a rotation. Until the L1 rotation confirms into a fresh vault naming the recipient, the transfer must surface as PROVISIONAL (never final/complete) with the disclosed R-A3 previous-holder exposure; only a rotation-confirmed transfer may surface as confirmed, and then with its rotation tx and block.

## What the code actually surfaces

- `TransferState::from_rotation(confirmations, rotation_tx, rotation_block)` in `force_exit.rs` returns `RotationConfirmed` only when both `rotation_tx` and `rotation_block` are `Some` **and** `rotation_is_final(confirmations)` holds (`confirmations >= ROTATION_CONFIRMATIONS`, `ROTATION_CONFIRMATIONS = 6`, the same constant/threshold `exposure_for` already used on `main`). Every other input returns `Provisional`. This part is fail-closed and matches the ruling.
- `TransferState::accepted_unconfirmed()` is `Provisional { confirmations: 0 }`; `is_final()` is true only for `RotationConfirmed`; the provisional `Display` string states PROVISIONAL plus the R-A3 exposure, and the confirmed `Display`/`json_fields` include the rotation tx hex and block. Provisional JSON never contains `rotation_tx`. This matches the ruling at the type level.
- Pool wiring: `POST /v2/transfer` (`process_transfer`) and `POST /v2/epoch/submit` (`process_epoch_submit`) now merge `TransferState::accepted_unconfirmed().json_fields()` into the success response, so acceptance reads `"transfer_state":"PROVISIONAL","final":false,"confirmations":0`. Acceptance is therefore never surfaced as final. This matches the ruling for those two responses.

## Defects and gaps (reported, not fixed)

1. **The confirmed half is unreachable in production.** `TransferState::from_rotation` has no caller outside its own unit test (`git grep` on the PR head shows only the definition and the test). Nothing in the pool, wallet, or any status path ever constructs `RotationConfirmed`, so no real surface can ever show `ROTATION-CONFIRMED` with tx/block, and no code recomputes a transfer's state as its rotation gains confirmations. DB-1's "only a rotation-confirmed transfer may be shown as confirmed, and then it must show its rotation tx and block" is implemented as a type, not as behaviour.
2. **Surfacing scope is narrower than the PR's own doc claims.** The added `FORCE-EXIT.md` text says "anywhere a transfer's state is exposed (status queries, endpoint responses, wallet strings)". Only the two POST responses above changed. `GET /v2/status`, `GET /v2/notes`, `POST /v2/epoch/flush`, and the swap endpoints carry no `transfer_state`, and no wallet string was changed (no wallet file is in the diff).
3. **Confirmation evidence is caller-asserted, not verified.** `from_rotation` trusts caller-supplied txid/block/depth; it does not check that the tx exists on L1, spends the old vault, or creates a fresh vault naming the recipient. Any 32-byte value at depth ≥ 6 surfaces as ROTATION-CONFIRMED. Acceptable for a pure surfacing helper only if a future caller verifies the evidence first; today there is no such caller (see defect 1).
4. **Provisional JSON drops the R-A3 exposure.** `json_fields()` for `Provisional` emits only `transfer_state`/`final`/`confirmations`; the R-A3 warning exists only in the `Display` string. A wallet consuming the JSON fields alone does not receive the disclosed exposure the ruling requires to travel with the provisional state.
5. **No integration test pins the pool JSON.** The single new test is a unit test of `TransferState`; no test asserts that `/v2/transfer` or `/v2/epoch/submit` responses actually contain `transfer_state` (grep of `tests/` on the PR head finds no `transfer_state`/`PROVISIONAL` assertion).

## Tests run by this verification (PR head, foreground)

Command: `cargo test --manifest-path rust/Cargo.toml -p mastercoin-shielded --lib unconfirmed_transfer_never_reports_final` and `--lib force_exit`.

- `force_exit::tests::unconfirmed_transfer_never_reports_final` — **ok** (1 passed). It covers depths `0..ROTATION_CONFIRMATIONS` with no evidence, depth-without-evidence, tx-only, block-only, and tx+block at depth 5 and 0 (all PROVISIONAL, never final, no `rotation_tx` in JSON), plus full evidence at depth 6 (ROTATION-CONFIRMED with tx/block in both `Display` and JSON).
- All 8 `force_exit` lib tests — **ok** (including the pre-existing rotation/exposure tests).
- `pool_and_wallet_e2e` — **NOT TESTED as a pass**: the socket-binding test fails in this sandbox with `bind 127.0.0.1:0: Operation not permitted`, and the identical failure occurs on unmodified `origin/main`, so it is environmental, not a PR regression. No HTTP-level assertion of the new fields was possible here.
- Mutation probe (verification-only, reverted): deleting the `rotation_is_final(confirmations)` guard from `from_rotation` made `unconfirmed_transfer_never_reports_final` **fail**, so the depth gate is genuinely pinned by the test.

## Security checklist (item by item)

| # | Item | Result | Reason |
|---|------|--------|--------|
| 1 | Balances belong to addresses not coins; absolute CLTV not CSV | N/A | No vault script, CLTV, or balance logic changed; surfacing only. |
| 2 | Mainnet Omni ignores witness outputs; P2PKH/P2SH only; reject Exodus/lock/empty | N/A | No Omni parsing touched (Rust shielded crate only). |
| 3 | Reorg/rollback of every credit | N/A | No credit path; note defect 3 — the type trusts caller depth, so a reorg below 6 is only handled if a caller recomputes state, which no caller does yet. |
| 4 | Replay of deposits/bundles/leaves | N/A | No deposit/bundle/leaf handling changed. |
| 5 | Nullifiers/seeds bound to the note | N/A | No nullifier or seed derivation changed. |
| 6 | Anchors checked against real roots | N/A | No anchor/root logic changed; `state_root` in responses is unchanged behaviour. |
| 7 | Network bound and compared | N/A | No network-tag handling changed. |
| 8 | Untrusted counts capped before allocating | N/A | `confirmations` is a scalar `u32` compared, never used to size an allocation. |
| 9 | Crash consistency; reserve before broadcast | N/A | No broadcast or persistence path changed. |
| 10 | Bounds at 0xffff / i64::MAX / zero | PASS | Threshold logic is a plain `>= 6` comparison on `u32`; tests cover 0, sub-threshold, and threshold depths with no arithmetic that can overflow. |
| 11 | Exact script push encodings; OP_FALSE empty push; pinned preimage sizes | N/A | No script construction changed. |
| 12 | Mutation check: deleting a critical increment fails a test | PASS | Verified above: removing the depth guard fails the new unit test. |

## Bottom line for QA

The provisional-at-acceptance half of DB-1 is correctly implemented and fail-closed at the type level, and the two wired pool responses can no longer read as final. The confirmed half (defects 1–2) is not wired to any production surface, so as merged this PR would leave every transfer permanently PROVISIONAL with no path to ROTATION-CONFIRMED. Defects are reported here per instructions; no code was changed on this branch.
