# PR #626 — Verify pack (census C1/C6/C8/C30)

- PR: #626 `fix(shielded): #306 holder-harm census remaining items C1/C6/C8/C30`, draft, base `main`.
- Head re-pinned 19 Dec 2026 from `origin/muse/2156-306-census-fixes` and `gh pr view 626`: `bdb974f5c5b8a140502c2444dff65143a518daab` (agrees). Base `origin/main` = `084df34991e1f84fb86fc325f4e3667ef629813e`.
- Commits: `9d477bdf3d` (C30), `4de9ab8462` (C8), `bdb974f5c5` (C1/C6). 11 files, +350/-52.
- Verdict-ready summary: **DO NOT MERGE as-is — the head does not compile** (see §1). All four census fixes read correctly (§2), but no targeted test could run. Muse owns the QA verdict; this pack only supplies evidence.
- Census source: `doc/mastercoin/design/PRIVILEGE-CENSUS.md` (commit `bbb13a88bf`). Holder-harm cross-ref: `doc/mastercoin/evidence/306-HOLDER-HARM-INVENTORY.md` (G11 ≡ C30, P34 ≡ C8 root).

## 1. Build — FAIL (blocking)

Command (foreground, Mac, cargo 1.100.1 at `~/.cargo/bin`):

```text
$ cargo test -p mastercoin-shielded --test native_btc_sbtc_bridge_e2e census_
error[E0063]: missing field `pegin_deposit_ids` in initializer of `ShieldedPoolState`
   --> crates/mastercoin-shielded/src/pool_server.rs:504:26
```

`bdb974f5c5` adds field `pegin_deposit_ids` to `ShieldedPoolState` (pool_server.rs:225) and initialises it in `ShieldedPoolState::new`, but the staged-clone literal in `flush_epoch` (`Self { pool_id, allowed_assets, …, swaps }`, ~line 504) was not updated, so the crate fails to compile. Fix is one line (`pegin_deposit_ids: self.pegin_deposit_ids.clone(),` — or empty set if staged state must not consume deposits; maintainer to choose semantics). Until fixed: **NOT TESTED** — every targeted test below is blocked by this error, not by test failures. The PR's own commits state `NOT TESTED locally: no cargo toolchain in this sandbox`; this pack confirms the host build is the tester of record and that the current head cannot pass it.

## 2. Census item vs fix (code read on the PR head)

| Item | Census claim (PRIVILEGE-CENSUS.md) | Fix on head | Discharges? |
|---|---|---|---|
| C1 | `POST /v2/pegin` (pool_server.rs:306,1423): admin Bearer submits commitment+note_pk+envelope; checks bearer+33B+on-curve only, no L1/deposit proof; unbacked mint devalues holders | `process_pegin` now requires `deposit_id`; `ShieldedPoolState::peg_in_bound` validates `<64-hex txid>[:<vout>]`, refuses consumed deposit ids and duplicate commitments; bridge sends real txid (Omni) / `txid:vout` (native BTC) | **Partially** — replay/verbatim-replay closed; residues named in code and accurate: invented fresh deposit id by bridge admin not stopped (pool is value-blind), deposit set is in-memory only (not WAL-persisted, so restart re-opens replay) |
| C6 | `OmniRpcClient::omni_send/send_to_address_btc` (l1_bridge.rs:201,219): RPC holder can broadcast arbitrary Omni/BTC from peg reserve; checks only string safety/amount≤21M | Both methods now refuse **before any RPC**: zero amount, property-0 `omni_send`, malformed destination (`validate_exit_address`), Exodus destinations (`reject_exodus_destination`, mainnet + testnet forms) | **Partially** — in-layer guards correct and pre-RPC; residue named in code and accurate: direct omnicored RPC holder unaffected; full closure needs multisig reserve (deployment, not this code) |
| C8 | `frozen_exit_addresses` in `flush_pegouts_for_epoch` (l1_bridge.rs:305,743): frozen exits diverted to `blocked`, never re-queued, dequeue persisted before broadcast — exit lost, funds stay in reserve (≡ inventory P34) | Frozen exits now stay in `pending_pegouts` (`blocked` is a report-only clone; comment warns callers not to re-queue); on mid-flush broadcast error the never-attempted tail is re-queued + persisted; attempted exit stays dequeued (no-double-pay) | **Yes, for the stated claim** — freeze no longer dequeues; mid-flush tail preserved. Attempted-exit ambiguity is the conservative choice and is documented in code |
| C30 | `QuorumCheckpoint` bare `Vec` of pubkeys; `wallet_verify_binding` counts listed keys, no signature verification; forged checkpoint anchors fake binding root (≡ inventory G11) | `signer_pubkeys` replaced by `CheckpointAttestation { pubkey, 65-byte SchnorrProof }` over `checkpoint_signing_context(pool_id, epoch, root)`; verifier counts only distinct expected operators with valid Schnorr sigs; `attest_binding_checkpoint()` added for operators/tests | **Yes** — pubkey-listing forgery, wrong-root sigs, duplicated single attestation, and non-operator signers all refused with `CheckpointNotAuthenticated` in tests (see §3). `FORCE_EXIT_ACTIVATION_BLOCK` unchanged (`i32::MAX`, verified in diff) |

## 3. Targeted tests — NOT RUN (blocked by §1)

Tests present on the head (read, not executed):

- `census_c1_pegin_deposit_binding_and_replay_refused` and `census_c6_reserve_send_guards_refuse_before_rpc` in `native_btc_sbtc_bridge_e2e.rs` — cover malformed/replayed/reused deposit ids and pre-RPC refusals (zero, property-0, Exodus, malformed).
- C8 regression inside the native-BTC bridge e2e: frozen exit remains queued and pays after unfreeze (second `sendtoaddress` call asserted).
- C30: inline tests in `force_exit.rs` (forged pubkey-only, wrong-root, duplicated attestation) plus updated `qa_findings_fix.rs`, `redteam_trio.rs`, `rotation_binding.rs` using real `attest_binding_checkpoint` attestations.
- Existing peg-in callers updated to unique `deposit_id`s (`pool_and_wallet_e2e.rs`, `privacy_full_stack_e2e.rs`, `subaddress_e2e.rs`, `network_timing_equalization.rs` fresh-note-per-iteration).

Exact rerun once §1 is fixed: `cargo test -p mastercoin-shielded --test native_btc_sbtc_bridge_e2e census_` plus `cargo test -p mastercoin-shielded` targeted files `qa_findings_fix redteam_trio rotation_binding`. This pack makes no pass/fail claim for them.

## 4. Security checklist (job §B items 1–12)

| # | Item | Verdict | Reason |
|---|---|---|---|
| 1 | Balances belong to addresses not coins; absolute CLTV not CSV | N/A | No balance/coin or timelock semantics changed; `FORCE_EXIT_ACTIVATION_BLOCK` untouched |
| 2 | Mainnet Omni ignores witness outputs; P2PKH/P2SH only, reject Exodus/lock/empty | PASS (narrow) | C6 rejects Exodus destinations pre-RPC; no output-type parsing changed in this PR, so broader rule not re-verified here |
| 3 | Reorg/rollback of every credit | FAIL (residue) | C1 deposit set is in-memory only; a pool restart forgets consumed deposits, so replay-after-restart is open. Named in code; must be WAL-persisted before mainnet reliance |
| 4 | Replay of deposits/bundles/leaves | PASS (in-process) / FAIL (restart) | Deposit-id + commitment replay refused in-process (C1); restart replay open per #3 |
| 5 | Nullifiers/seeds bound to the note | N/A | No nullifier/seed construction changed |
| 6 | Anchors checked against real roots | PASS | C30 verifies Schnorr attestations over `(pool_id, epoch, root)` and binding Merkle proof against the anchored root |
| 7 | Network bound and compared | PASS | C30 context binds pool_id+epoch+root; C1 ids are chain-agnostic strings (no network field) — acceptable only because pool-side L1 verification remains the named residue |
| 8 | Untrusted counts capped before allocating | N/A | No new untrusted-length allocation; attestation vec length is operator-supplied, verified element-wise |
| 9 | Crash consistency — reserve before broadcast | PASS | C8: frozen exits never dequeued; mid-flush tail re-queued and persisted before returning the error |
| 10 | Bounds at 0xffff / i64::MAX / zero | PASS (touched paths) | Zero amounts refused (C6); vout suffix length-capped (≤10 digits) in `validate_pegin_deposit_id` |
| 11 | Exact script push encodings, OP_FALSE empty push, pinned preimage sizes | N/A | No script construction changed |
| 12 | Mutation check — deleting a critical increment fails a test | FAIL (not demonstrated) | Attack tests exist per item, but none was executed (§1); no mutation run performed. Rerun after the compile fix |

## 5. Scope and honesty

Docs-only verify job; no PR-branch code was modified. No audit or red-team claim is made: §2 reports which checks exist in code, §3 reports that they did not run. Build status: **FAIL (E0063)**. Test status: **NOT TESTED**.
