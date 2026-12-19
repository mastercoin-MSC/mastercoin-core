# PR #514 QA evidence pack — signet live test of the #306 exit

- PR branch: `muse/20261219-1140-306-signet-live-test`
- Pinned head audited: `fd493256db77a5391f30218434488de3f1665e0c` (`test(shielded): signet live test of the #306 exit — harness + run report`), verified as `HEAD` of this job's stacked branch before any work.
- Scope of the PR (net vs `origin/main`): `rust/crates/mastercoin-shielded/src/force_exit.rs` (rotation binding), `rust/crates/mastercoin-shielded/tests/rotation_binding.rs`, `rust/crates/mastercoin-shielded/tests/exit_signet_live.rs`, `doc/mastercoin/design/306-SIGNET-LIVE-TEST.md`, rotation paragraph in `doc/mastercoin/design/FORCE-EXIT.md`. Production code only; no `src/` (C++) change.
- This pack: independent QA on this job's branch, stacked on the PR branch. No PR code was modified and no defect below was fixed here.

## Defects found (stated plainly, at the top)

### D-QA1 — Fidelity defect: the rotated vault is never the vault that exits (rotation → exit chain is not end-to-end)

The harness's two legs share an outpoint and a nullifier, but not a vault script, so the run — even when funded and green — does not prove that a holder exits the vault a note was rotated into.

Reproduction from `rust/crates/mastercoin-shielded/tests/exit_signet_live.rs` at the pinned head:

1. The funded vault-B (`vault_b`, lines 228–231) is built with `VaultDescriptor::new`, `rebind_count = 0`, `cltv_height = target_cltv`, and `exit_preimage_hash = sha256(preimage_b)`. The peg-in tx (lines 248–249) funds its `script_pubkey()` at funding vout 1 (`op_b`).
2. The rotation leg (lines 287–290) calls `plan_note_rotation`, whose rotated descriptor is `vault_a.rebind(B, sha256(preimage_b_rot))` (`plan_rotation`/`rebind` in `src/force_exit.rs`): `rebind_count = 1`, `cltv_height = target_cltv - 1_008` (`CLTV_DECREMENT_STEP`), `exit_preimage_hash = sha256(preimage_b_rot)`. Its witness script therefore differs from `vault_b`'s in CLTV height and preimage hash, so its P2WSH `script_pubkey` differs from the script the funded UTXO at `op_b` actually pays to.
3. `accept_note` (lines 316–320) is then run against `vault_b` (the funded, unrotated descriptor), not against `rotation.new_exit_package.vault`.
4. The exit leg (line 339) builds a fresh `ExitPackage` on `vault_b`/`preimage_b` — not `rotation.new_exit_package` — and exits that. Spending the funded UTXO with the rotated package would fail: `serialize_exit_tx` sighashes the rotated witness script against a UTXO committed to `vault_b`'s script.

The discontinuity is masked because `BindingRegistry` binds only `(note, outpoint, denomination)` and `derive_nullifier` (`src/force_exit.rs:557`) depends only on `(note, outpoint)` — both legs therefore produce the same registry entry and the same nullifier, and `scan_block_at_height`/`import_scanned_exit` succeed. The PR report discloses the underlying cause (gap G3: no cooperative-branch serializer, so no on-L1 rotation spend can be built; §4 step 4 keeps the descriptors as "separate labeled artifacts"), but the harness still lets a green run read as "rotate, then exit the rotated vault". Verdict wording must not credit that chain: what a green run proves is (a) registry-level rotation binding against real outpoints, and (b) a unilateral exit of an independently funded B vault. The rotated descriptor is constructed and verified, but it is never funded and never exited.

### D-QA2 — Harness bug: following the harness's own printed minimum funding produces a zero-value change output that its own mempool gate rejects

`exit_signet_live.rs:172,194` accepts any funding UTXO `>= need = 2*10_000 + 600 = 20_600` sats, and line 250 always emits a third output `fund_value - 2*DENOM - FUNDING_FEE`. At exactly the printed minimum (`cargo test … -- --nocapture` prints "minimum funding: 20600 sats in ONE utxo"), that output is **0 sats** — a non-OP_RETURN zero-value output, below every dust bound, so the funding tx fails the harness's own `testmempoolaccept` assertion at line 258. The PR report's human instructions (claim 21,000 sats → change 400) avoid it, but the harness-printed minimum and the harness-enforced minimum disagree. Reproduction is arithmetic only: `20_600 - 20_000 - 600 = 0`. Fix belongs to the PR author (raise the enforced minimum or drop the change output at zero); not fixed here.

### D-QA3 — Weak negatives: stale-A "refusal" is by construction, and the pre-CLTV refusal can be silently skipped

- Negative 1 (lines 328–330) scans the *funding* block and asserts `scan.exits.is_empty()`. That block contains no vault spend by construction, so the assertion cannot fail and is not an attempted stale-A exit. No stale-A exit transaction is ever built, broadcast, or refused by the node; the UTXO half is admitted `NOT_RUNNABLE` (G3), and the registry half is asserted directly at lines 293–295 (`bound_note_for_vault(op_a) == None`, superseded) — which is a real registry check, but it is a state assertion, not an exit attempt.
- The pre-CLTV negative (lines 341–348) only asserts `CltvNotMature` when `tip < target_cltv` at that instant. If funding confirmation takes ≥ `SIGNET306_CLTV_OFFSET_BLOCKS` (default 6) blocks, the condition is false, no `EVIDENCE` line is emitted, and the negative silently does not run. It should be logged as skipped when not exercised.

None of D-QA1–D-QA3 is a production-code defect: `force_exit.rs`/`exit_l1.rs` behaved as documented in every path traced below. They bound what the signet run can be credited with.

## Build result

**NOT RUN in this sandbox — no Rust toolchain is available here.** Verbatim:

```
cargo : The term 'cargo' is not recognized as the name of a cmdlet, function, script file, or operable program. Check
the spelling of the name, or if a path was included, verify that the path is correct and try again.
```

(`cargo`/`rustc` absent from PATH; `~/.cargo` and `~/.rustup` do not exist in the sandbox.) The host runner's build of this stacked branch is the deciding build evidence; this pack does not claim a local build pass. Static corroboration instead: test-target test counts counted from source at the pinned head — `exit_signet_live` 1, `rotation_binding` 6, `exit_l1` 10, `exit_l1_regtest_e2e` 1 — match the PR report §2 claim ("10 passed + 6 passed" for `exit_l1` + `rotation_binding` on the stacked tree). That claim itself was not re-executed here.

## Fidelity audit (step 2): production paths vs substitutions

Traced every production call the harness makes. All serializer, registry, ledger, and signing bytes come from production functions; the substitutions are test scaffolding around them, named here:

| Harness step | Production code driven | Substitution / scaffolding |
|---|---|---|
| Peg-in descriptors | `VaultDescriptor::new`, `script_pubkey()` (`force_exit.rs:378,461`) | **D1 (disclosed in PR):** `funding_height` back-dated (`tip0 + 6 - 26_208`) so `validate` yields a 6-block CLTV. The descriptor's `funding_height` field is false; nothing in production checks it against the chain. Real 26,208-block ladder semantics are not exercised. |
| Peg-in funding tx | `mastercoin_wire` `Transaction`, `sign_p2wpkh_input` (real ECDSA), node `testmempoolaccept`/`sendrawtransaction` | Holder keys are deterministic `sha256(seed)` test keys (signet-only; acceptable). Funding UTXO arrives from a faucet via env vars. Change-output bug: D-QA2. |
| Exit packages / registry bind | `ExitPackage::new`, `derive_nullifier`, `BindingRegistry::bind` (`force_exit.rs:557,577,1095`) | Note commitment is a synthetic `0x02 ‖ sha256(seed)` value, not a shielded-pool note (PR gap G5: no transfer→rebind production link). |
| Rotation (leg R) | `plan_note_rotation` → `plan_rotation` + `VaultDescriptor::rebind` + `BindingRegistry::rotate`, `quorum_checkpoint`, `BindingRegistry::prove`, `accept_note` (`force_exit.rs:802,860,1162,1320,1410`) | **D-QA1:** rotated descriptor never funded/exited; `accept_note` and the exit run against the separately funded `vault_b`. Operator keys are `synthetic_pubkey` (a production-exported test helper, `force_exit.rs:207`); the checkpoint "quorum" is a pubkey list counted by `wallet_verify_binding` — production's possession model, no operator signatures exist anywhere in this design. |
| Operator death | — | Structural only: operator secrets never exist in the process (stronger than key deletion for the unilateral path, but the cooperative branch is never exercised live, and no operator process is stopped because none exists). |
| Holder exit (leg E) | `build_unilateral_exit`, `serialize_exit_tx`, `parse_exit_transaction` (`exit_l1.rs:317,469`; fee model `180 vB × rate`, `force_exit.rs:639`), node mempool gate as-built, `gettxout` reconciliation | None in the exit bytes themselves. This is the strongest leg: as-built bytes must pass an external node's standardness policy with no fix-ups. |
| Evidence + import | `scan_block_at_height`, `import_scanned_exit` (`exit_l1.rs`), `ExitLedger` spent note/nullifier sets | Registry keyed by outpoint only, which is what masks D-QA1. |
| Negative 2 (double exit) | Fresh-fee second exit via production serializer; node refusal; `DoubleClaim` on re-import | Sound: `OmniRpcClient::call_raw` (`l1_bridge.rs:146-151`) returns `Err` on non-200/RPC error, so `retry.is_err()` (line 401) is a real node refusal, not a transport artifact. |

No test-only substitute logic stands in for production behaviour in the serializer, registry, ledger, or evidence producer. The substitutions are: D1 back-dating, synthetic operator/note material, structural operator death, and the D-QA1 leg discontinuity.

## Test runs (step 3)

No live signet pass was run in this job (per instructions). The regtest/unit components could not be executed here (no toolchain, above), so every row is **NOT RUN in this sandbox**; the host runner's targeted build/test is the deciding evidence. Expected shape from source at the pinned head:

| Target | Tests (from source) | Gating | Outcome here |
|---|---|---|---|
| `exit_signet_live` | 1 (`exit_signet_live`) | Skips cleanly without `REQUIRE_SIGNET306` (prints funding instructions) | NOT RUN |
| `rotation_binding` | 6 | None | NOT RUN |
| `exit_l1` | 10 | None | NOT RUN |
| `exit_l1_regtest_e2e` | 1 (`exit_l1_regtest_e2e`) | Skips without an `omnicored` binary / `REQUIRE_EXIT_L1_REGTEST=1` | NOT RUN |

The PR author's recorded result for the first three rows' production base (§2: `exit_l1` 10 + `rotation_binding` 6 passed, 0 failed on the stacked tree) is consistent with the source-level counts but is **author-reported, not independently re-run here** — it is not counted as QA evidence in this pack.

## Live-run evidence reconciliation (step 4)

There is nothing to reconcile against a chain: PR #514's run report (§5) records **BLOCKED at faucet funding**, and states "no signet txids exist yet". No funding, rotation, or exit txid, and no observed amount, appears anywhere on the PR branch (checked: the run report, the harness, and the commit message). Any verdict must therefore treat the live run as **not yet performed**, not as passed-with-evidence-missing.

The planned/asserted arithmetic that a future run will be judged against was checked independently (all values sats):

| Quantity | PR/harness value | Check |
|---|---|---|
| Exit payout | 8,640 | `10_000 - (180 × 2) - 1_000 = 8_640` ✓; harness asserts `payout + anchor + fee == DENOM` (line 352), matching `validate_exit_tx`'s `AmountMismatch` rule (`exit_l1.rs:299-306`) |
| Exit fee | 360 | `180 vB × 2 sat/vB`, production fee model `force_exit.rs:639` ✓ |
| CPFP anchor | 1,000 | `CPFP_ANCHOR_SATS` (`force_exit.rs:137`), enforced by serializer (`exit_l1.rs:290`) ✓ |
| Funding need | 20,600 | `2 × 10_000 + 600` ✓ (but see D-QA2: at exactly 20,600 the change output is 0) |
| Report's human funding | 21,000 → change 400 | `21_000 - 20_600 = 400` ✓; 400 is above the P2WPKH dust bound, 0 is not |
| Faucet math (report §5) | 3 × 10,000 claims → one 21,000 payment | Internally consistent; faucet availability/captcha claims are external observations, unverifiable from this sandbox |
| CLTV target | `tip0 + 6` | D1 formula `descriptor_funding_height = tip0 + 6 - 26_208`, then `cltv = funding_height + 26_208` (`force_exit.rs:386-388`); harness asserts `cltv_height() == target_cltv` (lines 232-233) ✓ arithmetic, with the disclosed false `funding_height` |

Node-sync figures in §5 (headers 335,908; blocks 3,917 → 162,973) and the two `tb1q…` addresses are author-recorded observations; the addresses are at least structurally consistent with the harness's deterministic keys and `Network::Testnet` encoding (`exit_signet_live.rs:82-100`), but no node was reachable from this sandbox to confirm them.

## What remains unverified

1. **Everything executable.** Build and all four test targets above are NOT RUN here (no Rust toolchain in the sandbox); the host runner's build/test of the stacked branch is outstanding and is the deciding evidence.
2. **The live signet run itself** — peg-in confirmation, mempool acceptance of the as-built exit under real signet policy, CLTV wait, exit confirmation, evidence scan/import, and negative 2 against a real node. Blocked on a human faucet claim per the PR report; not attempted here per instructions.
3. **Rotation → exit continuity** — not merely unverified but, per D-QA1, not what the harness as written proves; crediting it requires a production cooperative serializer (PR gap G3) or a harness redesign the PR author owns.
4. **The real CLTV ladder** (26,208 blocks, decrement steps, floor) on any live network — excluded by D1 by construction; regtest/library tests are the only evidence.
5. **Cooperative branch, operator signatures, and the shielded-note layer above the vault** — no production surface exists to test (PR gaps G3/G4/G5); the quorum checkpoint is a pubkey-possession model throughout.
6. **Author-recorded externals** — faucet states, node sync progress, and the §2 green-suite claim were not independently reproduced.

## Verdict guidance

Production code (`force_exit` rotation binding) is statically sound on every path traced, and the exit leg is a genuine production-only path. But this PR's headline deliverable — a live signet run — has not happened, its harness contains D-QA1/D-QA2/D-QA3 above, and no executable evidence was produced in this job. **Do not merge on live-test credit.** Reasonable dispositions: land the harness + report as a blocked-run record with the defect notes attached, or hold until the funded run is executed and §5 is completed with real txids reconciled against the table above.
