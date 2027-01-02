# Issue #306 — Unilateral Quorum-Death Exit Mainnet-Gate Spec & Adversarial Test Vectors

> **Status:** Reconciled implementation & verification gate specification (Refs #306, #751, #913). Complements [FORCE-EXIT.md](FORCE-EXIT.md) (baseline v2 vault design), [SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md), and [QUORUM-DEATH-EXIT-PROBLEM.md](../QUORUM-DEATH-EXIT-PROBLEM.md) without modifying `src/` or L1 consensus rules.
>
> **Scope boundary:** `main` already ships:
> - `VaultDescriptor::witness_script()` (`rust/crates/mastercoin-shielded/src/force_exit.rs:496`) and `derive_nullifier()` (`force_exit.rs:615`),
> - `exit_l1.rs` wire serialization, validation, and branch-based block scanning (`classify_vault_spend`, `extract_exits`, `scan_confirmed_block`),
> - `exit_wallet.rs` payout-floor enforcement (`MIN_PAYOUT_SATS = 5_460`, `exit_wallet.rs:85`),
> - `vault_tx.rs` CPFP fee-bump builder (`build_cpfp_exit_bump_tx`, `vault_tx.rs:563`),
> - `spent_registry.rs` canonical spent-note registry (`SpentRegistry`, `spent_registry.rs:248`, merged in #1064), and
> - PRs #857 (L1 consensus-pool full-tree Unshield + seed recovery) and #865 (live vault funding/rotation/CPFP builders).
> - Seed-only vault recovery (`recover_vaults_from_seed` / `recover_vaults_from_seed_on_network` in `exit_wallet.rs`, open PR #1189) addresses C3 (holder archival loss).
>
> This specification pins the **exact mainnet-gate contract, failure-mode checklist, and deterministic test vectors** required to prove unilateral holder escape when all 3 quorum operators vanish permanently.

---

## 1. Threat Model & Hard Mainnet-Gate Invariants

Assume **total, permanent quorum death** (all 3 operators offline forever; zero operator signatures available) plus hostile Bitcoin mempool fee spikes (`500 sat/vB`) and shallow Bitcoin L1 reorgs across `cltv_height`.

### 1.1 Canonical v2 Vault Script (`QDE-INV-01`)
Every covered BTC vault UTXO MUST be a P2WSH (`OP_0 <32B SHA256(witnessScript)>`) locking the exact canonical v2 `witnessScript` (`force_exit.rs:496`):
```text
OP_IF
    <holder_pk_33B> OP_CHECKSIGVERIFY
    OP_2 <op1_33B> <op2_33B> <op3_33B> OP_3 OP_CHECKMULTISIG
OP_ELSE
    <cltv_height_minimal_CScriptNum> OP_CHECKLOCKTIMEVERIFY OP_DROP
    OP_SHA256 <exit_preimage_hash_32B> OP_EQUALVERIFY
    <holder_pk_33B> OP_CHECKSIG
OP_ENDIF
```
- **No operator-only spend path:** Even the cooperative `OP_IF` branch requires `<holder_pk>` (`OP_CHECKSIGVERIFY`), eliminating silent operator-only theft pre-CLTV.
- **Unilateral `OP_ELSE` witness stack (bottom -> top):**
  `[ <holder_der_sig_sighash_all>, <exit_preimage_32B>, <empty_vector []>, <witnessScript> ]`
  - The `OP_IF` branch selector MUST be the **empty vector** (`[]`, zero bytes) — the only `MINIMALIF`-standard encoding of false (`exit_l1.rs:394, 512`). A one-byte `0x00` push is non-minimal, fails relay policy, and is rejected by the parser.
- **Transaction fields required for BIP-65 validity:**
  - `tx.version == 2`
  - `vin[0].nSequence == EXIT_SEQUENCE` (`0xFFFF_FFFE`, `force_exit.rs:658`) **verbatim**. `0xFFFF_FFFE` enables `nLockTime` without signaling BIP-125 RBF (which requires `<= 0xFFFF_FFFD`). Serialization (`exit_l1.rs:291-293`), wire parsing (`exit_l1.rs:499-500`), and wallet validation (`exit_wallet.rs:523-524`) refuse any value other than `EXIT_SEQUENCE` (including `0xFFFF_FFFD` and `0xFFFF_FFFF`).
  - `tx.nLockTime == cltv_height` (`< 500_000_000`, block-height domain)

### 1.2 Durable Holder Receipt & C3 Seed-Only Recovery (`QDE-INV-02`)
A wallet MUST NOT treat any shield or cooperative vault rotation as finalized until an encrypted, `fsync`-atomic WAL record persists all fields required to reconstruct `VaultDescriptor` (`force_exit.rs:329-342`) and derive the pair-bound nullifier (`force_exit.rs:615`):
`{ network, outpoint, note_commitment_33B, denomination_sats, holder_pk_33B, operator_pubkeys[3], cltv_height, funding_height, rebind_count, exit_preimage_32B, exit_preimage_hash_32B, witness_script_sha256, nullifier_32B }`.
- On startup or after crash, `wallet_verify_vault()` MUST re-derive `witness_script()` and confirm `P2WSH == on-chain scriptPubKey` before marking the note covered.
- **C3 Seed-Only Recovery (PR #1189, `exit_wallet.rs`):** To prevent permanent loss when local WAL backups rot or devices die (constraint C3 in [QUORUM-DEATH-EXIT-PROBLEM.md](../QUORUM-DEATH-EXIT-PROBLEM.md)), `recover_vaults_from_seed` / `recover_vaults_from_seed_on_network` deterministically derives `holder_sk`/`holder_pk`, `exit_preimage`, `note_commitment`, and payout/anchor addresses from the holder's seed and scans candidate L1 P2WSH UTXOs (`CandidateVaultUtxo`) across the 25-step CLTV height grid (`cltv_k = funding_height + 26_208 - k * 1_008`, `k in 0..25`), reconstructing the exact 219-byte `witness_script`, `cltv_height`, pair-bound `nullifier`, and ready-to-exit `ExitPosition` without any operator cooperation or local WAL file.

### 1.3 Fee-Spike Survivability via CPFP Without Breaking Payout Floor (`QDE-INV-03`)
Because `vin[0].nSequence` is pinned verbatim to `EXIT_SEQUENCE` (`0xFFFF_FFFE`), **RBF replacement is not used** on the unilateral escape transaction. Fee recovery under mempool congestion is **CPFP-only**:
- **CPFP path (`vault_tx.rs:563`, `build_cpfp_exit_bump_tx`):** The escape transaction includes a dedicated 1,000-sat CPFP anchor output (`CPFP_ANCHOR_SATS`) alongside the holder payout output. Under high feerates (e.g., `500 sat/vB`), the holder attaches a wallet-funded CPFP child spending the anchor output (or payout output) to lift the effective package feerate without mutating the parent escape tx or reducing the payout below `MIN_PAYOUT_SATS` (`5_460` sats = `10 * DUST_LIMIT_SATS`, `exit_wallet.rs:85`).

### 1.4 Branch-Based Classification, Canonical `SpentRegistry` & Reorg Safety (`QDE-INV-04`)
- **Builder `MCEX` output:** Standard locally built exit transactions carry the 38-byte zero-value `OP_RETURN` `0x6a 0x24 "MCEX" <32-byte nullifier>` (`parse_mcex_opreturn` at `exit_l1.rs:241`), which serves as optional indexing evidence.
- **Security-critical classification rule (529-F1/F2, `exit_l1.rs:996-1045`):** `extract_exits` / `scan_confirmed_block` classifies covered vault spends **solely by the witness branch taken** (`classify_vault_spend` -> `VaultSpendBranch::UnilateralExit`), **NOT** by the presence or contents of the `MCEX` `OP_RETURN`. The `MCEX` marker is uncovenanted: omitting, corrupting, or duplicating it MUST NOT leave the shielded note live for a second exit or pool spend.
  - On any proven `VaultSpendBranch::UnilateralExit`, `extract_exits` derives the 32-byte exit nullifier deterministically from the registry's bound `(note_commitment, vault_outpoint)` pair via `derive_nullifier(note_commitment, vault_outpoint)` (`force_exit.rs:615`).
  - Conversely, a proven `VaultSpendBranch::Cooperative` (`OP_IF`) spend produces **no** exit evidence even if an `MCEX` marker is appended, so a rotation can never be turned into a note burn.
- **Canonical spent-note registry (`SpentRegistry`, `spent_registry.rs:248`, #1064):** Both shielded pool spends and L1 force-exits consult the single `SpentRegistry`. Vault-bound notes pin their canonical Triptych linking tag `J = sk^-1 * U` (with a Chaum-Pedersen DLEQ proof) at binding time; an L1 unilateral exit marks both the pair-derived `MCEX` nullifier and the pinned `J` spent (and ring-bans the note), while a pool spend of `J` marks the bound note pool-spent so it cannot subsequently exit on L1.
- **CLTV boundary:** `tip_height == cltv_height - 1` MUST be rejected as non-final by Bitcoin Core; `tip_height == cltv_height` MUST be accepted into mempool and mined.
- **Reorg across `cltv_height` (new wallet state-machine work to be implemented):** If a 1-to-6 block reorg drops tip below `cltv_height` after an escape was mined, the wallet MUST retain the signed escape package (tracking a pending-escape state until confirmation depth is restored) and re-broadcast automatically once tip re-attains `cltv_height`; the spent-note registry MUST roll back the tentative nullifier mark on block disconnect and re-apply cleanly on re-confirmation (zero double-debit, zero stuck lock).

---

## 2. Adversarial Failure-Mode Checklist (Must Have Automated Regression Tests)

| ID | Failure Mode | Expected Fail-Closed Behavior |
| :--- | :--- | :--- |
| **FM-1** | `vin[0].nSequence != EXIT_SEQUENCE` (`0xFFFF_FFFE`), e.g. `0xFFFF_FFFF` or `0xFFFF_FFFD` | `validate_exit_tx` (`exit_l1.rs:291-293`), wire parser (`exit_l1.rs:499-500`), and `exit_wallet.rs:523-524` refuse; `0xFFFF_FFFF` also fails regtest `testmempoolaccept` with `non-final` / CLTV failure. |
| **FM-2** | Branch selector is `[0x01]` (`OP_IF`) or non-empty `[0x00]` instead of `[]` (`OP_ELSE`) | `[0x01]` fails `OP_CHECKMULTISIG` without operator sigs; `[0x00]` is rejected by `MINIMALIF` (`exit_l1.rs:512`); `classify_vault_spend` does not misclassify. |
| **FM-3** | Non-minimal `CScriptNum` encoding of `cltv_height` (e.g. 4-byte padded `04 30 bc 0d 00` for `900144`) | Rejected by `wallet_verify_vault` AND Bitcoin Core `SCRIPT_VERIFY_MINIMALDATA`. |
| **FM-4** | Reordered or duplicate `operator_pubkeys` (or off-curve/uncompressed pubkey) | `VaultDescriptor::validate()` (`force_exit.rs:358-374`) rejects duplicates/off-curve; reordered keys fail P2WSH `scriptPubKey` match. |
| **FM-5** | `exit_preimage` wrong length (`!= 32 B`) or `SHA256(preimage) != exit_preimage_hash` | Builder refuses to broadcast; Bitcoin Script fails `OP_EQUALVERIFY`. |
| **FM-6** | Missing, non-minimal, or corrupted `MCEX` `OP_RETURN` (e.g. `OP_PUSHDATA1` for 36 B, wrong nullifier, or omitted) | `parse_mcex_opreturn` (`exit_l1.rs:241`) returns `None` and `validate_exit_tx` (`exit_l1.rs:274`) rejects locally built malformed txs; on-chain `extract_exits` (`exit_l1.rs:996-1045`) **still** classifies any `VaultSpendBranch::UnilateralExit` spend and derives the pair-bound nullifier via `derive_nullifier` so omitting/corrupting `MCEX` cannot keep the note live (529-F1/F2). |
| **FM-7** | Fee spike reduces payout below `MIN_PAYOUT_SATS` (`5_460` sats, `exit_wallet.rs:85`) | Builder refuses to silently burn payout (`exit_wallet.rs:378, 527, 595`); switches to CPFP child-funding via `build_cpfp_exit_bump_tx` (`vault_tx.rs:563`). |
| **FM-8** | Stale pre-rotation vault escape attempted after cooperative rotation confirmed on L1 | Rejected as missing/spent UTXO; wallet marks old vault `SUPERSEDED` and targets only the active rotated outpoint. |

---

## 3. Deterministic Reference Test Vectors (Byte-Exact Against `force_exit.rs` & `exit_l1.rs`)

### TV-1: Canonical v2 `VaultDescriptor` & P2WSH `scriptPubKey`
- `form`: `VaultOuterForm::P2wsh` (`force_exit.rs:329-342`)
- `denomination_sats`: `100_000` (example covered vault denomination; does not alter `witness_script`)
- `funding_height`: `873_936`, `rebind_count`: `0` (example metadata; does not alter `witness_script`)
- `holder_pubkey`: `0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798`
- `op1`: `02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5`
- `op2`: `02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9`
- `op3`: `03774ae7f858a9411e5ef4246b70c65aac5649980be5c17891bbec17895da008cb`
- `cltv_height`: `900144` -> minimal `CScriptNum` push: `0330bc0d`
- `exit_preimage` (32 B): `4242424242424242424242424242424242424242424242424242424242424242`
- `exit_preimage_hash = SHA256(exit_preimage)`: `425ed4e4a36b30ea21b90e21c712c649e8214c29b7eaf68089d1039c6e55384c`
- **Expected `witness_script` (219 bytes):**
  ```text
  63210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ad522102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee52102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f92103774ae7f858a9411e5ef4246b70c65aac5649980be5c17891bbec17895da008cb53ae670330bc0db175a820425ed4e4a36b30ea21b90e21c712c649e8214c29b7eaf68089d1039c6e55384c88210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac68
  ```
- **Expected `SHA256(witness_script)`:** `7f32194b4139afb5e15edc61dca59703f307f7cfd6035e6f04318517940f81f0`
- **Expected P2WSH `scriptPubKey` (34 bytes):**
  ```text
  00207f32194b4139afb5e15edc61dca59703f307f7cfd6035e6f04318517940f81f0
  ```
- *Regtest note:* Substituting a relative regtest `cltv_height` changes the `CScriptNum` push in `witness_script` and therefore changes the P2WSH `scriptPubKey`; live regtest drills MUST recompute `witness_script()` and P2WSH for the chosen regtest `cltv_height`.

### TV-2: Canonical `MCEX` `OP_RETURN` Wire-Format Vector (38 bytes)
- Fixture `nullifier` (32 B): `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`
- **Expected `scriptPubKey` (38 bytes):**
  ```text
  6a244d434558aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  ```
- *Note:* TV-2 pins the wire encoding for `parse_mcex_opreturn` (`exit_l1.rs:241`). Live exits never use a fixed fixture nullifier; their nullifier is always `derive_nullifier(note_commitment, vault_outpoint)` (`force_exit.rs:615`).

### TV-3: CLTV Boundary Drill (Live Regtest / Signet)
1. Fund a TV-1-shaped P2WSH outpoint (`100_000` sats, recomputing `witness_script` and P2WSH if using a regtest `cltv_height`) with all 3 operator daemons **killed/absent**.
2. At `tip_height = cltv_height - 1`: `testmempoolaccept` of the signed `OP_ELSE` escape tx (`nLockTime = cltv_height`, `nSequence = EXIT_SEQUENCE` = `0xFFFF_FFFE`, empty `[]` `MINIMALIF` selector) MUST return `allowed: false` (`non-final`).
3. Mine 1 block (`tip_height == cltv_height`): `sendrawtransaction` MUST succeed with 0 operator interaction; `scan_confirmed_block` (`exit_l1.rs:1073`) MUST classify the spend as `VaultSpendBranch::UnilateralExit` (`exit_l1.rs:852`) and emit `ConfirmedExitEvidence` carrying `derive_nullifier(note_commitment, vault_outpoint)` (even if the `MCEX` `OP_RETURN` is omitted or corrupted), updating `SpentRegistry` (`spent_registry.rs:248`).

### TV-4: Non-Minimal `CScriptNum` Rejection
- Replace `0330bc0d` in TV-1 `witness_script` with 4-byte non-minimal `0430bc0d00`.
- `wallet_verify_vault()` MUST reject as non-canonical; Bitcoin Core standardness MUST reject under `MINIMALDATA`.

### TV-5: Operator-Order Tamper Rejection
- Swap `op1` and `op2` in TV-1 while presenting TV-1's `p2wsh_spk`.
- `wallet_verify_vault()` MUST reject (`scriptPubKey` mismatch) and mark vault uncovered.

### TV-6: Reorg Across `cltv_height` + CPFP Escape Recovery
- Mine TV-3 escape at `H = cltv_height`, then `invalidateblock` at `H` (simulating a 1-block reorg back to `cltv_height - 1`), verify the wallet retains the signed escape package (new wallet reorg-tracking state) and `SpentRegistry` rolls back the tentative nullifier mark, then re-mine 2 blocks with a `build_cpfp_exit_bump_tx` CPFP child at `500 sat/vB` effective package feerate and confirm final balance recovery (`payout >= MIN_PAYOUT_SATS`) + exact single nullifier consumption.

---

## 4. Acceptance Criteria for Closing #306 Mainnet Gate

1. **Completed prerequisites on `main`:** PRs **#857**, **#865**, and **#1064** (`SpentRegistry`) are merged.
2. **Merge C3 seed-only vault recovery:** Merge PR **#1189** (`recover_vaults_from_seed` in `exit_wallet.rs`) after 2-of-2 distinct-lineage QA.
3. **Live regtest E2E harness:** Add `contrib/mastercoin/tools/regtest_quorum_death_exit_e2e.py` (or Rust integration test under `mastercoin-shielded/tests/`) executing **TV-1 through TV-6** and **FM-1 through FM-8** against real `omnicored -regtest` with all 3 operator processes terminated.
4. **Live Signet rehearsal:** Run one live Signet rehearsal of TV-1..TV-3 (zero operators online at escape time) and record the confirmed Signet funding + unilateral `OP_ELSE` escape txids on issue #306 and issue #751.
