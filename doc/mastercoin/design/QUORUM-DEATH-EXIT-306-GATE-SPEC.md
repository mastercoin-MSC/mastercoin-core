# Issue #306 — Unilateral Quorum-Death Exit Mainnet-Gate Spec & Adversarial Test Vectors

> **Status:** Reconciled implementation & verification gate specification (Refs #306, #751, #913, #1216). Reconciled against `origin/main` (`2174c8f`). Complements [FORCE-EXIT.md](FORCE-EXIT.md) (baseline v2 vault design), [SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md), and [QUORUM-DEATH-EXIT-PROBLEM.md](../QUORUM-DEATH-EXIT-PROBLEM.md) without modifying `src/` or L1 consensus rules.
>
> **Scope boundary — already merged on `main` (`2174c8f`):**
> - `VaultDescriptor::witness_script()` (`rust/crates/mastercoin-shielded/src/force_exit.rs:496`), `wallet_verify_vault()` (`force_exit.rs:536`), `derive_nullifier()` (`force_exit.rs:615`), and `CPFP_ANCHOR_SATS = 1_000` (`force_exit.rs:148`).
> - PR **#1195** (`446e9b0`): `EXIT_SEQUENCE = 0xFFFF_FFFD` (`force_exit.rs:661`), enabling **both** BIP-125 opt-in RBF and BIP-65 `nLockTime` on unilateral exits while keeping BIP-68 disabled.
> - `exit_l1.rs` wire serialization, validation, and branch-based block scanning (`parse_mcex_opreturn` `:241`, `validate_exit_tx` `:274`, `parse_exit_transaction` `:484`, `VaultSpendBranch` `:852`, `classify_vault_spend` `:962`, `extract_exits` `:1015-1061`, `scan_confirmed_block` `:1073`).
> - `exit_wallet.rs` payout-floor enforcement (`MIN_PAYOUT_SATS = 5_460`, `exit_wallet.rs:85`) and `parse_unsigned_exit_raw` (`exit_wallet.rs:504`).
> - `vault_tx.rs` CPFP fee-bump builder (`build_cpfp_exit_bump_tx`, `vault_tx.rs:563`).
> - PR **#1064** (`d89ad60`): canonical spent-note registry (`SpentRegistry`, `spent_registry.rs:248`, `check_exit` `:386`, `record_exit_spend` `:479`).
> - PR **#1047** (`f5442d9`): fail-closed vault-bound in-pool spends, unpaid M2 public-exit refusal, and pool-wide note-commitment uniqueness.
> - PRs **#857** (L1 consensus-pool full-tree Unshield + seed recovery) and **#865** (live vault funding/rotation/CPFP builders).
> - Merged integration suites: `canonical_spent_registry_306.rs` (16 Gate-1 attack tests), `exit_import_nullifier_release.rs` (post-import fail-closed reorg non-rollback), `exit_l1_regtest_e2e.rs` (live regtest zero-operator exit), and `exit_l1_signet_e2e.rs` (custom Signet rotation + operator-death exit).
>
> **Queued PRs (open, not yet merged onto `2174c8f`):**
> - PR **#1189** (`exit_wallet.rs`): C3 seed-only vault recovery (`recover_vaults_from_seed` / `recover_vaults_from_seed_on_network`).
> - PR **#1204** (`exit_wallet.rs`, `force_exit.rs`): opt-in Hybrid QSB post-quantum escape leaf for vaults.
> - PR **#1221** (`signet_vault_drill.rs`, `mastercoin-shielded-exit` CLI): Signet/Regtest vault drill with non-mainnet 6-block rehearsal CLTV and arbitrary `tb1q`/`tb1p` destination exit recovery.
> - PR **#1222** (`web/mastercoin-btc-exit/`): Signet BTC Shield & Emergency Exit Lab (zero-dep browser UI matching `#1221` golden vectors).
> - Milestone **#1216**: live Public Signet rehearsal proving shielded BTC stay-private + unilateral exit to any address.
>
> This specification pins the **exact mainnet-gate contract, C1–C5 constraint scorecard, failure-mode checklist, and deterministic test vectors** required to prove unilateral holder escape when all 3 quorum operators vanish permanently. Mainnet activation remains parked at `NEVER_ACTIVATED_BLOCK` (`@voantony`-only).

---

## 1. Threat Model & Hard Mainnet-Gate Invariants

Assume **total, permanent quorum death** (all 3 operators offline forever; zero operator signatures available) plus hostile Bitcoin mempool fee spikes (`500 sat/vB`) and Bitcoin L1 reorgs across `cltv_height` (both shallow pre-import reorgs and deep post-import reorgs).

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
  - The `OP_IF` branch selector MUST be the **empty vector** (`[]`, zero bytes) — the only `MINIMALIF`-standard encoding of false (`exit_l1.rs:394, 512`). A one-byte `0x00` push is non-minimal, fails relay policy, and is rejected by `parse_exit_transaction`.
- **Transaction fields required for BIP-65 + BIP-125 validity:**
  - `tx.version == 2`
  - `vin[0].nSequence == EXIT_SEQUENCE` (`0xFFFF_FFFD`, `force_exit.rs:661`, merged in **#1195**) **verbatim**. `0xFFFF_FFFD` simultaneously enables **BIP-125 opt-in RBF** (`<= 0xFFFF_FFFD`) **and** **BIP-65 `nLockTime`** (`!= 0xFFFF_FFFF`), while keeping BIP-68 relative locktime disabled (bit 31 set). Serialization (`exit_l1.rs:291-293`), wire parsing (`exit_l1.rs:499-500`), and unsigned wallet parsing (`exit_wallet.rs:523-524`) refuse any value other than `EXIT_SEQUENCE` (including `0xFFFF_FFFE` and `0xFFFF_FFFF`).
  - `tx.nLockTime == cltv_height` (`< 500_000_000`, block-height domain)

### 1.2 Durable Holder Receipt, C3 Seed-Only Recovery & C1–C5 Scorecard (`QDE-INV-02`)
A wallet MUST NOT treat any shield or cooperative vault rotation as finalized until an encrypted, `fsync`-atomic WAL record persists all fields required to reconstruct `VaultDescriptor` (`force_exit.rs:329-342`) and derive the pair-bound nullifier (`force_exit.rs:615`):
`{ network, outpoint, note_commitment_33B, denomination_sats, holder_pk_33B, operator_pubkeys[3], cltv_height, funding_height, rebind_count, exit_preimage_32B, exit_preimage_hash_32B, witness_script_sha256, nullifier_32B }`.
- On startup or after crash, `wallet_verify_vault()` (`force_exit.rs:536`) MUST re-derive `witness_script()` and confirm `P2WSH == on-chain scriptPubKey` before marking the note covered.
- **C3 Seed-Only Recovery (open PR #1189, `exit_wallet.rs`):** To prevent permanent loss when local WAL backups rot or devices die (constraint C3 in [QUORUM-DEATH-EXIT-PROBLEM.md](../QUORUM-DEATH-EXIT-PROBLEM.md)), `recover_vaults_from_seed` / `recover_vaults_from_seed_on_network` deterministically derives `holder_sk`/`holder_pk`, `exit_preimage`, `note_commitment`, and payout/anchor addresses from the holder's seed and scans candidate L1 P2WSH UTXOs (`CandidateVaultUtxo`) across the 25-step CLTV height grid (`cltv_k = funding_height + 26_208 - k * 1_008`, `k in 0..25`), reconstructing the exact 219-byte `witness_script`, `cltv_height`, pair-bound `nullifier`, and ready-to-exit `ExitPosition` without any operator cooperation or local WAL file.

#### C1–C5 Constraint Scorecard (per [QUORUM-DEATH-EXIT-PROBLEM.md](../QUORUM-DEATH-EXIT-PROBLEM.md))

| Constraint | Status | Mechanism / Bounded Relaxation |
| :--- | :--- | :--- |
| **C1 — No live quorum** | **Holds** | P2WSH `OP_ELSE` unilateral branch (`force_exit.rs:496`); zero operator signatures required after `cltv_height`. |
| **C2 — Bitcoin stores commitments, not data** | **Holds** | BTC vault escape needs only the 219 B `witnessScript` + 32 B preimage (re-derived from seed + L1 UTXO set); shielded STARK proofs travel off-chain with payments. |
| **C3 — Unreliable archivist** | **Holds (with #1189)** | Deterministic seed-only recovery (`recover_vaults_from_seed`) across the 25-step CLTV ladder reconstructs exitable vaults without a local WAL file. |
| **C4 — Freshness** | **Relaxes (named & bounded)** | Holds across anchored/rotated epochs via canonical `SpentRegistry` (**#1064**). Relaxes during the **pre-rotation intra-epoch window** between off-chain note receipt and the next cooperative vault rotation: the recipient cannot unilaterally exit on L1 until the vault rotates to their `holder_pubkey` (verified as DB-1 in `exit_l1_signet_e2e.rs`). |
| **C5 — L1 reality** | **Holds** | Single BIP-65 CLTV P2WSH spend with BIP-125 RBF (`0xFFFF_FFFD`) + CPFP child bumping — no multi-week interactive BitVM challenge game. BIP-125 Rule-3 pinning defense and L1 mempool ECDSA post-quantum exposure (without Bitcoin soft forks; opt-in Hybrid QSB escape in open PR **#1204**) are disclosed explicitly below. |

### 1.3 Dual Fee-Spike Survivability: BIP-125 RBF + CPFP Without Breaking Payout Floor (`QDE-INV-03`)
Because `vin[0].nSequence == EXIT_SEQUENCE == 0xFFFF_FFFD` (**#1195**), the unilateral escape transaction supports **both** direct BIP-125 RBF replacement and CPFP child fee-bumping:
1. **Direct BIP-125 RBF replacement:** While `payout_sats >= MIN_PAYOUT_SATS` (`5_460` sats = `10 * DUST_LIMIT_SATS`, `exit_wallet.rs:85`) and `anchor_sats == CPFP_ANCHOR_SATS` (`1_000` sats, `force_exit.rs:148`), the holder may broadcast a higher-fee replacement exit transaction spending the same vault outpoint directly, without needing an external fee UTXO.
2. **BIP-125 Rule-3 third-party pinning defense:** Because output 0 pays the chosen exit destination immediately, exiting directly to an untrusted third-party address allows that recipient to attach low-fee unconfirmed descendants that pin output 0 under BIP-125 Rule 3. Exit tooling MUST advise holders to exit to a **holder-controlled cold address first** (`bc1q`/`bc1p` on mainnet, `tb1q`/`tb1p` on Signet), then forward after confirmation.
3. **CPFP child path (`vault_tx.rs:563`, `build_cpfp_exit_bump_tx`):** Required whenever high feerates (e.g., `500 sat/vB`, where `267 vB * 500 = 133,500` sats exceeds small vaults) would push `payout_sats` below `MIN_PAYOUT_SATS`. The escape transaction carries a dedicated `1,000`-sat CPFP anchor output (`vout 2`, `CPFP_ANCHOR_SATS`), and the holder attaches a wallet-funded CPFP child spending `vout 2` plus an external fee UTXO to lift the effective package feerate without mutating the parent escape tx or burning the payout below `MIN_PAYOUT_SATS`.

### 1.4 Branch-Based Classification, Canonical `SpentRegistry` & Two-Phase Reorg Safety (`QDE-INV-04`)
- **Builder `MCEX` output:** Standard locally built exit transactions carry the 38-byte zero-value `OP_RETURN` `0x6a 0x24 "MCEX" <32-byte nullifier>` (`parse_mcex_opreturn` at `exit_l1.rs:241`), which serves as optional indexing evidence.
- **Security-critical classification rule (529-F1/F2, `exit_l1.rs:1015-1061`, doc `:996-1014`):** `extract_exits` / `scan_confirmed_block` classifies covered vault spends **solely by the witness branch taken** (`classify_vault_spend` `:962` -> `VaultSpendBranch::UnilateralExit` `:852`), **NOT** by the presence or contents of the `MCEX` `OP_RETURN`. The `MCEX` marker is uncovenanted: omitting, corrupting, or duplicating it MUST NOT leave the shielded note live for a second exit or pool spend.
  - On any proven `VaultSpendBranch::UnilateralExit`, `extract_exits` derives the 32-byte exit nullifier deterministically from the registry's bound `(note_commitment, vault_outpoint)` pair via `derive_nullifier(note_commitment, vault_outpoint)` (`force_exit.rs:615`).
  - Conversely, a proven `VaultSpendBranch::Cooperative` (`OP_IF`) spend produces **no** exit evidence even if an `MCEX` marker is appended, so a rotation can never be turned into a note burn.
- **Canonical spent-note registry (`SpentRegistry`, `spent_registry.rs:248`, #1064):** Both shielded pool spends and L1 force-exits consult the single `SpentRegistry` (`check_exit` `:386`, `record_exit_spend` `:479`). Vault-bound notes pin their canonical Triptych linking tag `J = sk^-1 * U` (with a Chaum-Pedersen DLEQ proof and pool-bound denomination value proof) at binding time; an L1 unilateral exit marks both the pair-derived `MCEX` nullifier and the pinned `J` spent (and ring-bans the note), while a pool spend of `J` marks the bound note pool-spent so it cannot subsequently exit on L1.
- **CLTV boundary:** `tip_height == cltv_height - 1` MUST be rejected as non-final by Bitcoin Core; `tip_height == cltv_height` MUST be accepted into mempool and mined.
- **Two-phase reorg safety (matching `exit_l1.rs` and `tests/exit_import_nullifier_release.rs`):**
  - **Phase A — Pre-import shallow reorg (`confirmations < min_confs`, default `6`):** `scan_confirmed_block` (`exit_l1.rs:1073`) and `import_scanned_exit` refuse shallow, wrong-block, or orphaned exits (`InsufficientConfirmations`, `WrongBlock`, `ReorgedOut`; `exit_l1::producer_reorged_out_exit_not_importable`, `exit_l1_regtest_e2e.rs:431-449`), leaving `SpentRegistry` untouched. The holder wallet retains its `ExitPackage` (or reconstructs it via **#1189** seed-only recovery) and re-broadcasts once tip re-attains `cltv_height` (using BIP-125 RBF or CPFP).
  - **Phase B — Post-import deep reorg (`confirmations >= min_confs` already imported):** `SpentRegistry` and `ExitLedger` are **strictly forward-append-only (fail-closed monotonic retirement)** with no rollback API. Reorging away a confirming block after confirmed import MUST NOT restore either the pair-derived exit nullifier or the pinned canonical Triptych tag `J` (`tests/exit_import_nullifier_release.rs`), explicitly prioritizing zero double-spend over liveness.

---

## 2. Adversarial Failure-Mode Checklist (Must Have Automated Regression Tests)

| ID | Failure Mode | Expected Fail-Closed Behavior |
| :--- | :--- | :--- |
| **FM-1** | `vin[0].nSequence != EXIT_SEQUENCE` (`0xFFFF_FFFD`), e.g. `0xFFFF_FFFE` or `0xFFFF_FFFF` | `validate_exit_tx` (`exit_l1.rs:291-293`), `parse_exit_transaction` (`exit_l1.rs:499-500`), and `parse_unsigned_exit_raw` (`exit_wallet.rs:523-524`) refuse; `0xFFFF_FFFF` also fails regtest `testmempoolaccept` with `non-final` / CLTV failure. |
| **FM-2** | Branch selector is `[0x01]` (`OP_IF`) or non-empty `[0x00]` instead of `[]` (`OP_ELSE`) | `[0x01]` fails `OP_CHECKMULTISIG` without operator sigs; `[0x00]` is rejected by `MINIMALIF` (`exit_l1.rs:512`); `classify_vault_spend` (`exit_l1.rs:962`) intentionally evaluates consensus `script_bool` (`exit_l1.rs:869-876`, `:971`), classifying `[0x00]` as `UnilateralExit` so a miner-included non-minimal false selector can never evade exit extraction and nullifier retirement (while `[0x01]` is classified `Cooperative`). |
| **FM-3** | Non-minimal `CScriptNum` encoding of `cltv_height` (e.g. 4-byte padded `04 30 bc 0d 00` for `900144`) | Rejected by `wallet_verify_vault` (`force_exit.rs:536`) AND Bitcoin Core `SCRIPT_VERIFY_MINIMALDATA`. |
| **FM-4** | Reordered or duplicate `operator_pubkeys` (or off-curve/uncompressed pubkey) | `validate_quorum` (`force_exit.rs:358-374`) invoked by `VaultDescriptor::validate()` (`force_exit.rs:411`) rejects duplicates/off-curve/holder-as-operator; reordered keys fail P2WSH `scriptPubKey` match. |
| **FM-5** | `exit_preimage` wrong length (`!= 32 B`) or `SHA256(preimage) != exit_preimage_hash` | Builder refuses to broadcast; Bitcoin Script fails `OP_EQUALVERIFY`. |
| **FM-6** | Missing, non-minimal, or corrupted `MCEX` `OP_RETURN` (e.g. `OP_PUSHDATA1` for 36 B, wrong nullifier, or omitted) | `parse_mcex_opreturn` (`exit_l1.rs:241`) returns `None` and `validate_exit_tx` (`exit_l1.rs:274`) rejects locally built malformed txs; on-chain `extract_exits` (`exit_l1.rs:1015-1061`) **still** classifies any `VaultSpendBranch::UnilateralExit` spend and derives the pair-bound nullifier via `derive_nullifier` so omitting/corrupting `MCEX` cannot keep the note live (529-F1/F2), while `VaultSpendBranch::Cooperative` produces zero exit evidence even with `MCEX`. |
| **FM-7** | Fee spike reduces payout below `MIN_PAYOUT_SATS` (`5_460` sats, `exit_wallet.rs:85`) | Builder refuses to silently burn payout (`exit_wallet.rs:378, 527, 595`); supports direct BIP-125 RBF replacement (`0xFFFF_FFFD`) while above the floor, and switches to CPFP child-funding via `build_cpfp_exit_bump_tx` (`vault_tx.rs:563`) when vault fee alone would breach `MIN_PAYOUT_SATS`. |
| **FM-8** | Stale pre-rotation vault escape attempted after cooperative rotation confirmed on L1 | Rejected as missing/spent UTXO; `BindingRegistry` marks old vault superseded and targets only the active rotated outpoint (old holder refused on rotated vault; new holder exits unilaterally at decremented CLTV). |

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
- *Regtest/Signet note:* Substituting a relative regtest or Signet rehearsal `cltv_height` changes the `CScriptNum` push in `witness_script` and therefore changes the P2WSH `scriptPubKey`; live drills MUST recompute `witness_script()` and P2WSH for the chosen `cltv_height`.

### TV-2: Canonical `MCEX` `OP_RETURN` Wire-Format Vector (38 bytes)
- Fixture `nullifier` (32 B): `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`
- **Expected `scriptPubKey` (38 bytes):**
  ```text
  6a244d434558aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  ```
- *Note:* TV-2 pins the wire encoding for `parse_mcex_opreturn` (`exit_l1.rs:241`). Live exits never use a fixed fixture nullifier; their nullifier is always `derive_nullifier(note_commitment, vault_outpoint)` (`force_exit.rs:615`).

### TV-3: CLTV Boundary Drill (Live Regtest / Signet)
1. Fund a TV-1-shaped P2WSH outpoint (`100_000` sats, recomputing `witness_script` and P2WSH if using a regtest or Signet rehearsal `cltv_height`) with all 3 operator daemons **killed/absent**.
2. At `tip_height = cltv_height - 1`: `testmempoolaccept` of the signed `OP_ELSE` escape tx (`nLockTime = cltv_height`, `nSequence = EXIT_SEQUENCE` = `0xFFFF_FFFD`, empty `[]` `MINIMALIF` selector) MUST return `allowed: false` (`non-final`).
3. Mine 1 block (`tip_height == cltv_height`): `sendrawtransaction` MUST succeed with 0 operator interaction; `scan_confirmed_block` (`exit_l1.rs:1073`) MUST classify the spend as `VaultSpendBranch::UnilateralExit` (`exit_l1.rs:852`) and emit `ConfirmedExitEvidence` carrying `derive_nullifier(note_commitment, vault_outpoint)` (even if the `MCEX` `OP_RETURN` is omitted or corrupted), updating `SpentRegistry` (`spent_registry.rs:248`).

### TV-4: Non-Minimal `CScriptNum` Rejection
- Replace `0330bc0d` in TV-1 `witness_script` with 4-byte non-minimal `0430bc0d00`.
- `wallet_verify_vault()` MUST reject as non-canonical; Bitcoin Core standardness MUST reject under `MINIMALDATA`.

### TV-5: Operator-Order Tamper Rejection
- Swap `op1` and `op2` in TV-1 while presenting TV-1's `p2wsh_spk`.
- `wallet_verify_vault()` MUST reject (`scriptPubKey` mismatch) and mark vault uncovered.

### TV-6a: Pre-Import Shallow Reorg (`< MIN_CONFS`) + RBF / CPFP Recovery
- Mine TV-3 escape at `H = cltv_height` (below `MIN_CONFS = 6`), then `invalidateblock` at `H` (simulating a shallow reorg back to `cltv_height - 1`).
- Verify `scan_confirmed_block` / `import_scanned_exit` refuses import (`InsufficientConfirmations`, `WrongBlock`, or `ReorgedOut`, matching `exit_l1_regtest_e2e.rs:431-449`), leaving `SpentRegistry` untouched.
- Re-broadcast after tip re-attains `cltv_height` via either direct BIP-125 RBF replacement (if `payout >= MIN_PAYOUT_SATS`) or a `build_cpfp_exit_bump_tx` CPFP child at `500 sat/vB` effective package feerate, and confirm final balance recovery (`payout >= MIN_PAYOUT_SATS`) + exact single nullifier consumption after `MIN_CONFS`.

### TV-6b: Post-Import Deep Reorg (`>= MIN_CONFS`) — Fail-Closed Monotonic Retirement
- Mine TV-3 escape at `H = cltv_height`, bury to `MIN_CONFS = 6`, and import via `import_scanned_exit` / `pool.import_confirmed_l1_exit`.
- Reorg away `H` and optionally re-mine the same escape tx on the replacement fork to `MIN_CONFS = 6`.
- Verify `import_scanned_exit` rejects the orphaned block as `ReorgedOut`, rejects the re-mined evidence as `DoubleClaim`, and leaves **both** the pair-derived exit nullifier and the pinned canonical Triptych tag `J` permanently retired (zero rollback, zero pool spend, zero double exit — matching `tests/exit_import_nullifier_release.rs`).

---

## 4. Acceptance Criteria for Closing #306 Mainnet Gate

1. **Completed prerequisites on `main` (`2174c8f`):** PRs **#857**, **#865**, **#1047**, **#1064** (`SpentRegistry`), and **#1195** (`EXIT_SEQUENCE = 0xFFFF_FFFD` BIP-125 RBF + BIP-65 CLTV) are merged, along with `canonical_spent_registry_306.rs`, `exit_import_nullifier_release.rs`, `exit_l1_regtest_e2e.rs`, and `exit_l1_signet_e2e.rs`.
2. **Merge executable vector / hardening suite:** Add and merge `quorum_death_exit_306_vectors.rs` (executable **TV-1, TV-2, TV-4, TV-5, FM-1..FM-8**, and Attack Card #8 all-parties-dead swap-lock walk), canonical-`J` post-import reorg coverage in `exit_import_nullifier_release.rs`, and the live `canonical_pin` + CPFP child RBF tightenings.
3. **Merge queued recovery & Signet UX PRs:** Merge **#1189** (C3 seed-only vault recovery), **#1204** (opt-in Hybrid QSB post-quantum escape leaf), **#1221** (Signet/Regtest drill CLI + arbitrary `tb1q`/`tb1p` exit), and **#1222** (Signet BTC Shield & Emergency Exit Lab) after required QA gates.
4. **Live Public Signet rehearsal (Milestone #1216):** Run one live Public Signet rehearsal of **TV-1..TV-3** (non-mainnet 6-block rehearsal CLTV profile; mainnet remains immutable at `26,208` blocks and `NEVER_ACTIVATED_BLOCK` remains `@voantony`-only) with zero operators online at escape time, and record the confirmed Signet funding + unilateral `OP_ELSE` escape txids on issue **#306**, issue **#751**, and Milestone **#1216**.
