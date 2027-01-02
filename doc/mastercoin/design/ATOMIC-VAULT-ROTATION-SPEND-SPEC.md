# Atomic Vault-Backed Spend + Cooperative L1 Rotation Specification (#306 / #1171 / #299)

> **TL;DR — Spec at a Glance**
>
> | Field | Summary |
> |---|---|
> | **Purpose** | Specifies the cryptographically coupled, fail-closed **Atomic Vault-Backed Spend + Cooperative L1 Rotation** protocol so a vault-bound shielded BTC note `(C_old, pk_old, J_old, V_old)` can circulate in-pool to a transferee `(C_new, pk_new, J_new, V_new)` while atomically rotating its Bitcoin L1 P2WSH backing vault `V_old -> V_new` — restoring live vault-backed circulation safely after PR #1254's fail-closed guard. |
> | **Status** | Implementation-ready specification (post-PR #1254 design gate). Zero Bitcoin or Mastercoin L1 consensus changes; pure-Rust `std`-only implementation surface in `mastercoin-shielded`. Mainnet shielded activation remains parked at `NEVER_ACTIVATED_BLOCK`. |
> | **Prerequisites** | PR #1254 (`SpentError::VaultBoundNoteCannotSpendInPool`, `WAL_REC_BLIND_KEY = 0x0A`, `WAL_REC_SOLVENCY_FAULT = 0x0B`, blinded `Mastercoin:VaultExitRoot:v2`, nullifier-aware exit eviction). |
> | **Wire / WAL Surface** | 2-phase commit + ECDSA↔Schnorr adaptor coupling (`EcdsaAdaptorPreSig` on `T_rot` + 2-party `AdaptorBalancePreSig` on `ShieldedTransferM2`); new WAL records `WAL_REC_VAULT_SPEND_LOCK = 0x0C`, `WAL_REC_VAULT_SPEND_FINALIZE = 0x0D`, `WAL_REC_VAULT_SPEND_ABORT = 0x0E`. |
> | **Code Entrypoints** | [`spent_registry.rs`](../../../rust/crates/mastercoin-shielded/src/spent_registry.rs), [`force_exit.rs`](../../../rust/crates/mastercoin-shielded/src/force_exit.rs), [`pool_server.rs`](../../../rust/crates/mastercoin-shielded/src/pool_server.rs), [`vault_tx.rs`](../../../rust/crates/mastercoin-shielded/src/vault_tx.rs), [`exit_l1.rs`](../../../rust/crates/mastercoin-shielded/src/exit_l1.rs), [`swap_lock.rs`](../../../rust/crates/mastercoin-shielded/src/swap_lock.rs) |
> | **Read Next** | [FORCE-EXIT.md](FORCE-EXIT.md), [../QUORUM-DEATH-EXIT-PROBLEM.md](../QUORUM-DEATH-EXIT-PROBLEM.md), [../CRYPTOGRAPHER-REVIEW-PACKET-299.md](../CRYPTOGRAPHER-REVIEW-PACKET-299.md), [../ATTACK-CARDS.md](../ATTACK-CARDS.md) |

---

## 1. Context & Problem Statement: Why PR #1254 Fails Closed

### 1.1 The Attack Card #1 (`#1171`) Solvency Break

Under the segregated-vault force-exit architecture ([FORCE-EXIT.md](FORCE-EXIT.md) §§9–12, implemented in [`force_exit.rs`](../../../rust/crates/mastercoin-shielded/src/force_exit.rs), [`spent_registry.rs`](../../../rust/crates/mastercoin-shielded/src/spent_registry.rs), and [`pool_server.rs`](../../../rust/crates/mastercoin-shielded/src/pool_server.rs)), a vault-backed note minted by `ShieldedPoolState::peg_in_vault_backed` carries two simultaneous capabilities over the same denomination $d \in \{10^4, 10^5, 10^6, 10^7\}$ sats:

1. **In-pool shielded spending capability:** knowledge of `note_sk` (`pk_old = note_sk * G`), Pedersen opening `C_old = d * H_BTC + r_old * G`, and canonical Triptych linking tag $J_{\text{old}} = \text{sk}_{\text{old}}^{-1} \cdot U$ pinned via `CanonicalNullifierProof` (Chaum-Pedersen DLEQ).
2. **Unilateral Bitcoin L1 exit capability:** knowledge of L1 vault key `vk_old` (`holder_pubkey_old = vk_old * G`) and 32-byte `exit_preimage_old` over the canonical P2WSH UTXO `V_old`:
   ```text
   OP_IF
       <holder_pubkey_old> OP_CHECKSIGVERIFY
       OP_2 <op1> <op2> <op3> OP_3 OP_CHECKMULTISIG
   OP_ELSE
       <cltv_old> OP_CHECKLOCKTIMEVERIFY OP_DROP
       OP_SHA256 <SHA256(exit_preimage_old)> OP_EQUALVERIFY
       <holder_pubkey_old> OP_CHECKSIG
   OP_ENDIF
   ```

As demonstrated in Attack Card #1 ([ATTACK-CARDS.md](../ATTACK-CARDS.md), issue `#1171`, credited to `hypothesis-next`), allowing a live vault-bound note to spend via plain in-pool `submit_transfer_m2` / `queue_transfer_m2` / `lock_adaptor_swap` without consuming `V_old` on Bitcoin L1 creates a fundamental **L1/L2 solvency split**:

1. **Unbacked L2 liability:** A plain in-pool spend of `J_old` recorded `J_old` in `SpentRegistry::canonical` and `C_old` in `SpentRegistry::pool_spent_notes`, then minted an unbound successor note `C_new` in `notes` / `note_tree` — while **`V_old` remained unspent on Bitcoin L1 under `holder_pubkey_old`'s unilateral `OP_ELSE` control**.
2. **Deadlocked rotation:** Because `BindingRegistry::rotate` refuses any note with `ledger.is_note_spent(&C_old)` (`ForceExitError::DoubleClaim`), `V_old` could never be rotated after `C_old` was spent in-pool.
3. **Unstoppable L1 drain at `cltv_old`:** Because Bitcoin Script has no operator-only sweep path ([FORCE-EXIT.md](FORCE-EXIT.md) §9.3, ruling 5), `holder_old` could wait until `cltv_old` and unilaterally spend `V_old` on L1 — reclaiming the BTC while `C_new` remained live (or already spent/pegged out) inside the pool. `import_confirmed_l1_exit` could refuse to record the exit in `SpentRegistry`, but Bitcoin L1 consensus had already settled the BTC out of the pool.

Conversely, standalone `ShieldedPoolState::rotate_bound_vault` moves `V_old -> V_new` while keeping the **unchanged** note commitment `C_old`, and therefore must call `SpentRegistry::retire_pinned_for_rotation(&C_old)` (`SpentError::NullifierRetiredByRotation`) so `holder_old` cannot spend `C_old` behind the transferee using the still-known bearer key `sk_old`. That leaves the rotated note **exit-only** (no further in-pool spends).

### 1.2 PR #1254's Fail-Closed Baseline

PR #1254 closed the Attack Card #1 breaks fail-closed across three surfaces:

1. **Live vault-bound in-pool spend guard + durable solvency-fault halt:** `SpentRegistry` refuses any direct in-pool spend (`submit_transfer_m2`, `queue_transfer_m2`, `flush_epoch`, `lock_adaptor_swap`) of a nullifier pinned to a live L1 vault with **`SpentError::VaultBoundNoteCannotSpendInPool`**. Plain notes using vault-bound notes as Triptych decoys and unilateral L1 force-exits remain fully functional. As belt-and-suspenders for legacy pre-guard WALs, if `import_confirmed_l1_exit` observes a confirmed L1 exit for a vault whose note was already pool-spent, the pool persists `WAL_REC_SOLVENCY_FAULT` (`0x0B`) / `SolvencyFaultRecord`, commits it into `state_root()`, exposes `solvency_halted` / `solvency_fault_count` on `GET /v2/status`, and halts further pool spends across restarts.
2. **Blinded `state_root()` vault & pin commitments:** Server-held 32-byte OS-CSPRNG key persisted in `WAL_REC_BLIND_KEY` (`0x0A`) keys the `Mastercoin:VaultExitRoot:v2` digest over `exit_registry.root()`, per-pin `(commitment, nullifier)` entries, and `rotation_retired` nullifiers — defeating brute-force linking via public `/v2/status` + `/v2/notes`.
3. **Nullifier-aware exit eviction & swap settlement re-checks:** `import_confirmed_l1_exit` evicts queued transfers and locked swaps by canonical nullifier in addition to decoy-ring membership, preventing same-key twins on disjoint rings from wedging `flush_epoch` or settling after an L1 exit.

### 1.3 Goal of This Specification

This document specifies the **Atomic Vault-Backed Spend + Cooperative L1 Rotation** primitive required to re-enable live in-pool circulation of vault-backed BTC notes **without weakening a single invariant of PR #1254 or [FORCE-EXIT.md](FORCE-EXIT.md)**. Every vault-backed spend atomically transitions:

$$(C_{\text{old}}, \mathrm{pk}_{\text{old}}, J_{\text{old}}, V_{\text{old}}) \;\xrightarrow{\;\text{L2 Triptych + L1 } T_{\text{rot}}\;}\; (C_{\text{new}}, \mathrm{pk}_{\text{new}}, J_{\text{new}}, V_{\text{new}})$$

such that:
- **No L2 settlement without L1 finality:** `C_new` is never minted into `notes`/`note_tree` until `T_rot` (consuming `V_old` via `OP_IF` and creating `V_new` at `vout 0`) is confirmed on Bitcoin L1 to `ROTATION_CONFIRMATIONS = 6` blocks.
- **No L1 rotation without retiring `J_old`:** Operators never co-sign `T_rot` until `J_old` is durably locked in `WAL_REC_VAULT_SPEND_LOCK`, and the L1 confirmation of `T_rot` deterministically reveals the adaptor secret $t$ enabling permissionless L2 finalization (permanently burning `J_old` and minting/pinning `(C_new, pk_new, J_new, V_new)`).
- **No deadlocked exit or unbacked liability:** At every state — including operator disappearance, sender abort, shallow reorg, or L1 exit race — exactly one holder controls unilateral L1 exit over the live vault UTXO, and total live L2 vault-backed claims never exceed unspent L1 vault backing.

---

## 2. Cryptographic Construction & Wire Transcript

### 2.1 Notation, Group Parameters & Existing Primitives

All group operations run on `secp256k1` (prime order $N$, standard generator $G$, Triptych linking generator $U = \text{generator\_u}()$, BTC asset Pedersen generator $H_{\text{BTC}} = \text{asset\_generator}(0)$) using existing pure-Rust constant-time primitives in [`secp256k1.rs`](../../../rust/crates/mastercoin-shielded/src/secp256k1.rs), [`triptych.rs`](../../../rust/crates/mastercoin-shielded/src/triptych.rs), [`shielded_m2.rs`](../../../rust/crates/mastercoin-shielded/src/shielded_m2.rs), [`spent_registry.rs`](../../../rust/crates/mastercoin-shielded/src/spent_registry.rs), [`swap_lock.rs`](../../../rust/crates/mastercoin-shielded/src/swap_lock.rs), and [`vault_tx.rs`](../../../rust/crates/mastercoin-shielded/src/vault_tx.rs).

| Symbol | Type / Size | Definition |
|---|---|---|
| $A$ (Sender) | Old holder | Knows `sk_old`, `r_old`, L1 vault key `vk_old` (`holder_pk_old = vk_old * G`), `exit_preimage_old` |
| $B$ (Transferee) | New holder | Generates fresh `sk_new`, `(r_a, r_v)`, L1 vault key `vk_new` (`holder_pk_new = vk_new * G`), `exit_preimage_new` |
| $O = \{O_1, O_2, O_3\}$ | 2-of-3 quorum | Operator keys committed in `old_vault.operator_pubkeys()` (strictly distinct from `holder_pk_old` and `holder_pk_new`) |
| $d$ | `u64` | Exact vault denomination $\in \{10\_000, 100\_000, 1\_000\_000, 10\_000\_000\}$ sats |
| $V_{\text{old}}, V_{\text{new}}$ | `(Outpoint, VaultDescriptor)` | Source and rotated P2WSH vaults; `V_new.descriptor == V_old.descriptor.rebind(holder_pk_new, SHA256(exit_preimage_new))` |
| $C_{\text{old}}, C_{\text{new}}$ | `[u8; 33]` | Pedersen note commitments: $C_{\text{new}} = d \cdot A_{\text{new}} + r_v \cdot G = d \cdot H_{\text{BTC}} + r_{\text{new}} \cdot G$, where $A_{\text{new}} = H_{\text{BTC}} + r_a \cdot G$ and $r_{\text{new}} = (d \cdot r_a + r_v) \bmod N$ |
| $J_{\text{old}}, J_{\text{new}}$ | `[u8; 33]` | Canonical Triptych nullifiers: $J = \text{sk}^{-1} \cdot U$ |
| $t, T$ | `Scalar`, `[u8; 33]` | One-time adaptor secret $t \in \mathbb{Z}_N^*$ sampled by $A$, adaptor point $T = t \cdot G$ |
| `fee_utxo` | `FundingUtxo` | Pool/sponsor-owned P2WPKH UTXO spent as Input 1 of `T_rot` (preserves exact vault denomination $d$ on vout 0 and enables L1 `T_cancel` mutual exclusion) |

### 2.2 Scope of Single-Vault vs. Batched Transfers

The base primitive specified here is a **1-in, 1-out exact-denomination vault-to-vault spend**:
- `tx_m2.inputs.len() == 1` (spending `C_old` / `J_old` of denomination $d$),
- `tx_m2.outputs.len() == 1` (minting `C_new` / `J_new` of the same denomination $d$),
- `tx_m2.exits.is_empty()` (enforcing `ensure_no_public_exits`).

Multi-vault payments (e.g., paying `1_100_000` sats as one `1_000_000`-sat vault + one `100_000`-sat vault) compose as $m \le \text{VAULT\_BATCH\_SIZE} = 32$ independent single-vault locks whose `T_rot` inputs/outputs MAY share one batched L1 transaction (with per-vault `vout = i` and independent `lock_id_i` referencing `(txid(T_rot_batch), i)`), falling back cleanly to 1-vault-per-tx if any sender fails to complete. Splitting or merging across denominations requires a cooperative peg-out + fresh direct-to-vault peg-in (`rebind_count = 0`), because stock Bitcoin Script cannot enforce cross-denomination vault conservation without covenants ([FORCE-EXIT.md](FORCE-EXIT.md) §9.4).

### 2.3 L1 Cooperative Rotation Transaction `T_rot`

`T_rot` is a SegWit v0 (`nVersion = 2`, `nLockTime = 0`) Bitcoin transaction with deterministic, witness-independent `txid`:

- **Inputs:**
  - **Input 0:** `previous_output = V_old_outpoint`, `script_sig = []`, `nSequence = 0xFFFF_FFFD` (BIP-125 opt-in RBF). Witness on broadcast:
    `["", op_sig_1, op_sig_2, holder_sig_adapted, [0x01], old_vault.witness_script()]`
    where `op_sig_1`, `op_sig_2` are ordered in exact `old_vault.operator_pubkeys()` script order, all three signatures use `SIGHASH_ALL` (`0x01`), low-$S$ canonical DER encoding, and `exit_l1::classify_vault_spend(&tx.inputs[0]) == VaultSpendBranch::Cooperative`.
  - **Input 1:** `previous_output = fee_utxo.outpoint`, `script_sig = []`, `nSequence = 0xFFFF_FFFD`. Witness on broadcast: `[fee_sig, fee_pubkey]` (P2WPKH owned by the pool / fee sponsor).
- **Outputs:**
  - **Output 0 (`V_new`):** `value = d` (`old_vault.denomination_sats()`), `script_pubkey = new_vault.script_pubkey()` (`OP_0 <SHA256(new_vault.witness_script())>`).
  - **Output 1 (Fee change / Pool CPFP anchor, REQUIRED when `fee_utxo.value_sats >= fee_sats + CPFP_ANCHOR_SATS`):** `value = fee_utxo.value_sats - fee_sats` ($\ge 1\_000$ sats), `script_pubkey = pool_fee_change_p2wpkh`.
  - **Output 2 (Optional Transferee CPFP anchor):** `value = CPFP_ANCHOR_SATS` (`1_000` sats, funded out of `fee_utxo`), `script_pubkey = b_cpfp_p2wpkh`, allowing $B$ to CPFP-bump `T_rot` unilaterally without pool cooperation and without altering `txid(T_rot)`.
  - **Forbidden outputs:** `T_rot` MUST NOT carry any `MCEX` `OP_RETURN` output.

Because SegWit v0 excludes witness bytes from `txid`, **`V_new_outpoint = Outpoint { tx_hash: T_rot.txid_bytes(), vout: 0 }` is completely determined before any signature or proof is produced.**

**CLTV ladder precondition:** `old_vault.rebind(holder_pk_new, preimage_hash_new)` enforces:
$$\text{cltv}_{\text{new}} = \text{cltv}_{\text{old}} - 1\_008 > \text{funding\_height} + 2\_016, \qquad \text{rebind\_count}_{\text{new}} = \text{rebind\_count}_{\text{old}} + 1 \le 23$$
At `rebind_count == 23`, the next decrement would hit `funding_height + 2_016 <= floor` and fail closed with `ForceExitError::CltvScheduleExhausted` ([`force_exit.rs`](../../../rust/crates/mastercoin-shielded/src/force_exit.rs)).

**CLTV lock admission margin:** To prevent griefing races right against `cltv_old`, the pool MUST refuse a new lock if:
$$\text{l1\_tip\_height} + \text{CLTV\_LOCK\_MARGIN} \ge \text{old\_vault.cltv\_height()}, \qquad \text{CLTV\_LOCK\_MARGIN} = 144 \text{ blocks}$$

### 2.4 Required Cryptographic Proofs (Four Coupled Statements)

Every `VaultSpendLockRequest` MUST carry and pass all four proofs BEFORE `WAL_REC_VAULT_SPEND_LOCK` is written:

#### Proof 1 — Triptych / M2 Spend Proof of `J_old` (Unsigned Balance Slot)

A `ShieldedTransferM2` (`tx_m2_unsigned`, `version = 0x22`, `pool_id = state.pool_id`, `inputs.len() == 1`, `outputs.len() == 1`, `exits.is_empty()`):

1. `inputs[0]`:
   - `ring_indices`: strictly ascending unique indices of length `decoy_ring_size` (power of 2 $\ge 2$). At lock time, `ensure_ring_not_exited(0, &ring_indices)` MUST pass AND the live pool index of `C_old` MUST appear in `ring_indices`.
   - `nullifier == J_old`: MUST be pinned in `SpentRegistry` to `C_old` (`note_for_pinned(&J_old) == Some(C_old)`), MUST NOT be in `canonical`, `pending`, `swap_reservations`, `rotation_retired`, or `vault_spend_locks`, and `C_old` MUST have a live binding to `V_old_outpoint` in `exit_registry` whose pinned `vault_binding_digest` matches `old_vault`.
   - `c_in_blinded`: $C_{\text{in}}' = C_{\text{old}} + z_{\text{in}} \cdot G$ for fresh $z_{\text{in}} \leftarrow_R \mathbb{Z}_N^*$.
   - `proof`: `InputProofV2::Triptych(tp)` verified by `verify_transfer_m2_zk_core` over `tx_digest || 0u16`.
2. `outputs[0]`:
   - `(C_new, A_new, pk_new, envelope_new, range_proof, surjection_proof)`: verified by `verify_transfer_m2_zk_core` (64-bit Bulletproof over $A_{\text{new}}$ + 1-of-$K$ `v3` AssetSurjection proof over `allowed_assets`).
   - `tx_m2_unsigned.balance_proof` is populated with a placeholder (ignored until replaced by `completed_balance_sig` at finalization); `verify_transfer_m2_zk_core` returns `(tx_digest, P_bal)` where $P_{\text{bal}} = C_{\text{in}}' - C_{\text{new}}$.

#### Proof 2 — Fresh Canonical-Nullifier DLEQ Pin for `J_new`

Produced locally by transferee $B$ via `spent_registry::prove_canonical_nullifier(sk_new, &C_new)` ([`spent_registry.rs`](../../../rust/crates/mastercoin-shielded/src/spent_registry.rs)):

- Proves knowledge of $\text{sk}_{\text{new}}$ such that $\text{pk}_{\text{new}} = \text{sk}_{\text{new}} \cdot G$ and $U = \text{sk}_{\text{new}} \cdot J_{\text{new}}$ (equivalently $J_{\text{new}} = \text{sk}_{\text{new}}^{-1} \cdot U$).
- Fiat-Shamir challenge:
  $$e_{\text{dleq}} = H_{\text{scalar}}(\texttt{"Mastercoin:CanonicalNullifier:DLEQ:v1"},\; C_{\text{new}} \,\|\, \text{pk}_{\text{new}} \,\|\, J_{\text{new}} \,\|\, U \,\|\, R_G \,\|\, R_J)$$
- Verification: `verify_canonical_nullifier(&C_new, &pk_new, &J_new, &dleq_new) == true` and `J_new != J_old`, `pk_new != pk_old`, plus global freshness of `(C_new, pk_new, J_new)` (Section 5.1).

#### Proof 3 — Fresh Denomination Value-Opening Schnorr Proof for `C_new`

Produced locally by transferee $B$ using `r_new = (d * r_a + r_v) mod N` via `spent_registry::prove_vault_value_opening(r_new, &ctx)` ([`spent_registry.rs`](../../../rust/crates/mastercoin-shielded/src/spent_registry.rs)):

- Statement: knowledge of $r_{\text{new}} \in \mathbb{Z}_N^*$ such that $C_{\text{new}} - d \cdot H_{\text{BTC}} = r_{\text{new}} \cdot G$, proving `C_new` opens to **exact asset `BTC_ASSET_ID = 0`** and **exact denomination `d = new_vault.denomination_sats()`**.
- Exact Fiat-Shamir context (`vault_value_proof_context`):
  $$\text{ctx}_{\text{val}} = \texttt{"Mastercoin:VaultValueOpening:v1"} \,\|\, \text{pool\_id} \,\|\, \text{network\_tag} \,\|\, V_{\text{new}}.\text{tx\_hash} \,\|\, V_{\text{new}}.\text{vout}_{\text{BE}} \,\|\, d_{\text{BE}} \,\|\, C_{\text{new}} \,\|\, \text{pk}_{\text{new}} \,\|\, J_{\text{new}}$$
- Binding `V_new_outpoint` (`txid(T_rot)`, `0`) into `ctx_val` prevents replaying `value_proof` against any other vault or replacement transaction.

> **Why Proofs 1 + 3 together enforce exact conservation without exposing $r_{\text{old}}$ or $r_{\text{new}}$:** Proof 3 proves $C_{\text{new}} = d \cdot H_{\text{BTC}} + r_{\text{new}} \cdot G$; the existing vault bind proved $C_{\text{old}} = d \cdot H_{\text{BTC}} + r_{\text{old}} \cdot G$; Proof 1's Triptych proof proves $C_{\text{in}}' = C_{\text{old}} + z_{\text{in}} \cdot G$; hence $P_{\text{bal}} = C_{\text{in}}' - C_{\text{new}} = (r_{\text{old}} + z_{\text{in}} - r_{\text{new}}) \cdot G$ lies strictly in $\langle G \rangle$ (zero asset/amount residual).

#### Proof 4 — Cross-Protocol Adaptor Coupling (`EcdsaAdaptorPreSig` $\leftrightarrow$ 2-Party `AdaptorBalancePreSig`)

To cryptographically bind L1 broadcast of `T_rot` to L2 completion of `tx_m2` under one shared secp256k1 adaptor point $T = t \cdot G$ ($t \leftarrow_R \mathbb{Z}_N^*$ sampled by $A$):

1. **ECDSA Adaptor Pre-Signature on `T_rot` Input 0 (`holder_sig_presig`):**
   Let $m_{\text{rot}} = \text{bip143\_p2wsh\_sighash}(T_{\text{rot}}, 0, \text{old\_ws}, d)$ and $z = m_{\text{rot}} \bmod N$.
   - $A$ samples CSPRNG nonce $k_{\text{ec}} \leftarrow_R \mathbb{Z}_N^*$ (independent of all other nonces), computes:
     $$R' = k_{\text{ec}} \cdot G, \qquad R = k_{\text{ec}} \cdot T = (k_{\text{ec}} \cdot t) \cdot G, \qquad r = R_x \bmod N \ne 0$$
   - $A$ constructs Chaum-Pedersen DLEQ proof $\pi_{\text{ec}}$ that $\log_G(R') = \log_T(R)$ with domain separator:
     $$e_{\text{ec}} = H_{\text{scalar}}(\texttt{"Mastercoin:EcdsaAdaptorDLEQ:v1"},\; m_{\text{rot}} \,\|\, \text{holder\_pk}_{\text{old}} \,\|\, T \,\|\, R' \,\|\, R \,\|\, K_G \,\|\, K_T)$$
   - $A$ computes pre-signature scalar:
     $$\tilde{s}_{\text{ec}} = k_{\text{ec}}^{-1}(z + r \cdot \text{vk}_{\text{old}}) \bmod N \ne 0$$
   - **Public verification (`verify_ecdsa_adaptor_presig`):** verify $R', R, T$ are on-curve non-infinity, $r = R_x \bmod N \ne 0$, $\tilde{s}_{\text{ec}} \in (0, N)$, verify $\pi_{\text{ec}}$, and check:
     $$\tilde{s}_{\text{ec}}^{-1} \cdot (z \cdot G + r \cdot \text{holder\_pk}_{\text{old}}) \stackrel{?}{=} R'$$
   - **Adaptation by $A$ upon receiving valid $(\sigma_{O_1}, \sigma_{O_2}, \sigma_{\text{fee}})$:**
     $$s_{\text{raw}} = \tilde{s}_{\text{ec}} \cdot t^{-1} \bmod N, \qquad s_{\text{ec}} = \begin{cases} N - s_{\text{raw}} & \text{if } s_{\text{raw}} > N/2 \\ s_{\text{raw}} & \text{otherwise (BIP-62 low-}S\text{)} \end{cases}$$
     Encode $(r, s_{\text{ec}})$ as strict DER + `SIGHASH_ALL` (`0x01`) for `T_rot.inputs[0].witness[3]`.
   - **Permissionless extraction from confirmed `T_rot` (`extract_ecdsa_adaptor_secret`):**
     Given $(r, s_{\text{ec}})$ in `T_rot.inputs[0].witness[3]`, compute $t_1 = \tilde{s}_{\text{ec}} \cdot s_{\text{ec}}^{-1} \bmod N$ and $t_2 = N - t_1$; select $t \in \{t_1, t_2\}$ satisfying $t \cdot G == T$ (reject if neither matches).

2. **2-Party Commit-Reveal `AdaptorBalancePreSig` on `tx_m2` (`Mastercoin:Balance:v1`):**
   Using the exact `AdaptorBalancePreSig` format already verified in [`swap_lock.rs`](../../../rust/crates/mastercoin-shielded/src/swap_lock.rs):
   - $A$ holds $dr_A = r_{\text{old}} + z_{\text{in}}$ ($P_A = dr_A \cdot G = C_{\text{in}}' - d \cdot H_{\text{BTC}}$); $B$ holds $dr_B = -r_{\text{new}}$ ($P_B = dr_B \cdot G = -(C_{\text{new}} - d \cdot H_{\text{BTC}})$); $P_{\text{bal}} = P_A + P_B = C_{\text{in}}' - C_{\text{new}}$.
   - **Commit-reveal nonce exchange (rogue-nonce prevention):**
     1. $A$ samples $k_A \leftarrow_R \mathbb{Z}_N^*$, $R_A = k_A \cdot G$, sends commitment $h_A = \text{SHA256}(\texttt{"Mastercoin:VaultSpendNonce:v1"} \,\|\, \text{tx\_digest} \,\|\, R_A \,\|\, T)$ to $B$.
     2. $B$ samples $k_B \leftarrow_R \mathbb{Z}_N^*$, $R_B = k_B \cdot G$, sends $R_B$ to $A$.
     3. $A$ reveals $(R_A, T)$ to $B$; $B$ verifies $h_A$ and checks $R_{\text{nonce}} = R_A + R_B$ and $R_{\text{total}} = R_{\text{nonce}} + T$ are non-infinity.
     4. Both compute $e = H_{\text{scalar}}(\texttt{"Mastercoin:Balance:v1"},\; \text{tx\_digest} \,\|\, P_{\text{bal}} \,\|\, R_{\text{total}})$.
     5. $B$ computes $s_B = k_B - e \cdot dr_B \bmod N$ and sends $s_B$ to $A$. (**Mandatory single-use wallet rule:** $B$ MUST NEVER sign more than one partial $s_B$ for a given $C_{\text{new}}$, closing concurrent Wagner/ROS extraction against $r_{\text{new}}$.)
     6. $A$ verifies $s_B \cdot G + e \cdot P_B == R_B$, computes $s_A = k_A - e \cdot dr_A \bmod N$, and forms `AdaptorBalancePreSig { r_nonce: R_nonce, r_total: R_total, s_hat: (s_A + s_B) mod N }`.
   - **Public verification:** `swap_lock::verify_adaptor_balance_presig(P_bal, T, &tx_digest, &balance_presig) == true`.
   - **Completion from extracted $t$:** `swap_lock::complete_adaptor_balance_sig(&balance_presig, &t, &T)` yields standard `SchnorrProof { r_point: R_total, s: (s_hat + t) mod N }` that passes `verify_schnorr(P_bal, &completed_sig, &tx_digest)` and `extract_adaptor_balance_secret`.

### 2.5 End-to-End Wire Transcript (Rounds 1–5)

```mermaid
sequenceDiagram
    participant A as Sender A (Old Holder)
    participant B as Transferee B (New Holder)
    participant P as Pool Coordinator (WAL)
    participant O as 2-of-3 Operators
    participant L1 as Bitcoin L1

    Note over A,P: Round 1 — Lease Fee UTXO & Draft T_rot
    A->>P: RequestFeeLease(V_old_outpoint, target_feerate)
    P-->>A: FeeLease(fee_utxo, fee_change_spk, lock_expiry_height, pool_tip_height)
    A->>B: VaultSpendProposal(V_old, old_vault, fee_utxo, fee_change_spk, ring_indices, C_in_blinded)

    Note over B: Round 2 — Transferee Builds Fresh Note, New Vault & Proofs
    B->>B: Derive (vk_new, preimage_new, sk_new, r_a, r_v) from seed
    B->>B: Compute new_vault = old_vault.rebind(vk_new*G, SHA256(preimage_new))
    B->>B: Verify wallet_verify_vault & verify_rotation_outputs; fix V_new = (txid(T_rot), 0)
    B->>B: Persist local ExitPackage(V_new, new_vault, preimage_new, C_new)
    B->>B: Prove DLEQ(J_new) & value_proof(C_new, V_new) & Bulletproof/Surjection
    B-->>A: TransfereeBundle(new_vault, C_new, A_new, pk_new, envelope_new, range_pf, surj_pf, J_new, dleq_new, val_pf, R_B)

    Note over A,B: Round 3 — 2-Party Adaptor Coupling (Commit-Reveal)
    A->>B: NonceCommit(h_A = SHA256("Mastercoin:VaultSpendNonce:v1" || tx_digest || R_A || T))
    B-->>A: NonceReveal(R_B)
    A->>B: NonceAndAdaptorReveal(R_A, T, EcdsaAdaptorPreSig(T_rot))
    B->>B: Verify h_A, verify_ecdsa_adaptor_presig, check tx_digest
    B-->>A: PartialBalanceSig(s_B)
    A->>A: Verify s_B, aggregate s_hat = s_A + s_B, assemble VaultSpendLockRequest

    Note over A,P: Round 4 — Phase-1 Durable Lock (Idle -> RotationLocked)
    A->>P: POST /v2/vault-spend/lock (VaultSpendLockRequest)
    P->>P: Verify Proofs 1..4, freshness, CLTV margin, old_vault digest
    P->>P: fsync WAL_REC_VAULT_SPEND_LOCK (0x0C) — J_old locked, C_new/pk_new/J_new reserved
    P-->>O: Forward lock_id + WAL proof + T_rot skeleton
    O->>O: Verify lock_id in RotationLocked + V_old unspent on L1
    O-->>P: (op_sig_1, op_sig_2, fee_utxo_sig)
    P-->>A: PartiallySignedRotation(lock_id, op_sig_1, op_sig_2, fee_utxo_sig)

    Note over A,L1: Round 5 — Adapt, Broadcast & Phase-2 Finalization
    A->>A: Verify op_sig_1, op_sig_2, fee_utxo_sig; adapt holder_sig using t
    A->>L1: Broadcast signed T_rot (V_old -> V_new)
    L1-->>P: Block confirms T_rot (1..5 confs: RotationLocked -> L1Confirmed)
    L1-->>P: 6 confs reached (ROTATION_CONFIRMATIONS)
    P->>P: Extract t from T_rot witness -> complete balance_proof -> verify_transfer_m2
    P->>P: fsync WAL_REC_VAULT_SPEND_FINALIZE (0x0D) — burn J_old, mint C_new, rebind V_old->V_new, pin J_new
    P-->>B: FinalizedReceipt(lock_id, note_idx, binding_idx, QuorumCheckpoint)
    B->>B: T4 Gate: verify V_new unspent on L1 + BindingProof under QuorumCheckpoint
```

**Lock identifier (`lock_id`):** deterministic 32-byte commitment:
$$\text{lock\_id} = \text{SHA256}(\texttt{"Mastercoin:VaultSpendLock:v1"} \,\|\, \text{pool\_id} \,\|\, V_{\text{old}} \,\|\, V_{\text{new}} \,\|\, J_{\text{old}} \,\|\, C_{\text{new}} \,\|\, J_{\text{new}} \,\|\, T \,\|\, \text{expiry\_height}_{\text{BE}})$$

---

## 3. Fail-Closed State Machine & C1–C5 Preservation Proof

### 3.1 State Diagram & Exhaustive Transitions

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> RotationLocked: lock_vault_spend()\n[All 4 proofs valid, CLTV margin OK,\nWAL_REC_VAULT_SPEND_LOCK fsync'd]

    RotationLocked --> L1Confirmed: record_vault_spend_l1_confirmed()\n[T_rot observed in best-chain block,\n1 <= depth < 6, Cooperative OP_IF,\nvout 0 == new_vault(d)]

    L1Confirmed --> RotationLocked: handle_vault_spend_reorg()\n[Shallow reorg < 6 confs:\nconfirming block left best chain]

    L1Confirmed --> Finalized: finalize_vault_spend()\n[T_rot depth >= 6 (ROTATION_CONFIRMATIONS),\nextracted t completes balance_proof,\nWAL_REC_VAULT_SPEND_FINALIZE fsync'd]

    RotationLocked --> Aborted: abort_vault_spend(CancelConfirmed)\n[T_cancel spending fee_utxo confirmed >= 6 confs,\nV_old still unspent on L1,\nWAL_REC_VAULT_SPEND_ABORT fsync'd]

    RotationLocked --> Aborted: import_confirmed_l1_exit(V_old)\n[V_old spent via OP_ELSE unilateral exit >= 1 conf;\nWAL_REC_L1_EXIT_IMPORT + WAL_REC_VAULT_SPEND_ABORT;\nJ_old & C_old permanently burned]

    L1Confirmed --> Aborted: import_confirmed_l1_exit(V_old)\n[Reorg replaced T_rot with OP_ELSE exit of V_old;\nJ_old & C_old permanently burned]

    Finalized --> [*]: Terminal (C_old burned; C_new live & bound to V_new)
    Aborted --> [*]: Terminal (Cancel: J_old unlocked; L1Exit: J_old burned)
```

### 3.2 Complete Transition Rules (Fail-Closed Guards)

| Current State | Trigger / Path | Preconditions (ALL mandatory before mutation) | State & Registry Effect | WAL Record |
|---|---|---|---|---|
| `Idle` | `lock_vault_spend` | Pool not `solvency_halted`; `V_old` live & pinned to `C_old`/`J_old`; `J_old` unlocked & unspent; `rebind_count < 23`; `tip + 144 < cltv_old`; `(C_new, pk_new, J_new)` globally fresh; `T_rot` valid (`vout 0 == new_vault(d)`, `input 0 == V_old`, `input 1 == fee_utxo`, no `MCEX`); Proofs 1–4 verify | Insert `VaultSpendLockRecord` (`RotationLocked`); insert `J_old` into `vault_spend_locks`; reserve `(C_new, pk_new, J_new)` and `fee_utxo` | `0x0C` (`LOCK`) |
| `RotationLocked` | `record_vault_spend_l1_confirmed` | Raw block verified in best chain (header + Merkle root, `exit_l1.rs`); `T_rot` present with `classify_vault_spend == Cooperative`, `vout 0 == new_vault.script_pubkey()`, value `== d`, witness extracts $t$ with $t \cdot G == T$ | In-memory status -> `L1Confirmed { block_hash, block_height, extracted_sig }` (no note minted yet; idempotent on restart via rescan) | *(none — derived from chain)* |
| `L1Confirmed` | `handle_vault_spend_reorg` | Confirming `block_hash` is no longer on best chain (`ReorgedOut`) | Revert status -> `RotationLocked`; `J_old` stays locked, `C_new` was never minted | *(none)* |
| `L1Confirmed` | `finalize_vault_spend` | Re-verify `T_rot` in best chain at `depth >= ROTATION_CONFIRMATIONS (6)`; verify `completed_balance_sig` extracts $t$ matching $T$ AND passes `verify_schnorr(P_bal, sig, tx_digest)`; `C_old` NOT L1-exited; `J_old` still locked by this `lock_id` | Burn `J_old` (`canonical.insert(J_old)`, `pool_spent_notes.insert(C_old)`); append `(C_new, pk_new, env_new)` to `notes` & `note_tree`; `exit_registry.rotate_spend((C_old, V_old) -> (C_new, V_new))`; pin `J_new -> C_new`; update `vault_descriptors`; status -> `Finalized` | `0x0D` (`FINALIZE`) |
| `RotationLocked` | `abort_vault_spend(CancelConfirmed)` | `T_cancel` spends `fee_utxo` (NOT `V_old`) and is confirmed on best chain at `depth >= ROTATION_CONFIRMATIONS (6)` (or `l1_tip >= expiry_height` AND `T_cancel` confirmed); `V_old` unspent on L1 | Remove `J_old` from `vault_spend_locks` (returning `C_old` to `Idle` spendable state); release `(C_new, pk_new, J_new)` reservations; status -> `Aborted(CancelConfirmed)` | `0x0E` (`ABORT`) |
| `RotationLocked` / `L1Confirmed` | `import_confirmed_l1_exit(V_old)` | Confirmed L1 block contains `OP_ELSE` unilateral exit of `V_old` | Record `C_old`/`J_old` permanently L1-exited (`l1_exited_notes`, `canonical`); remove `J_old` from `vault_spend_locks`; release `(C_new, pk_new, J_new)` reservations; status -> `Aborted(L1ExitConfirmed)` | `0x09` + `0x0E` |
| `Finalized` | Deep Reorg (`> 6` confs) dropping `T_rot` | `T_rot` confirming block evicted after `Finalized` | **Subcase A:** `T_rot` still valid → immediately rebroadcast `T_rot` (and CPFP bump) so `V_new` re-confirms at identical `(txid(T_rot), 0)`. **Subcase B:** Conflicting `OP_ELSE` exit of `V_old` or `T_cancel` confirmed on winning chain → record **`WAL_REC_SOLVENCY_FAULT` (`0x0B`)**, set `solvency_halted = true`, halt all further pool spends fail-closed | `0x0B` (Subcase B only) |
| **Any State** | **Quorum Death** (all operators permanently disappear) | Operators stop responding forever | **In `Idle` or `RotationLocked` (before `T_rot` confirms):** `V_old` is unspent on L1; $A$ exits unilaterally via `OP_ELSE` at `cltv_old`; $B$ never accepted `C_new` (T4). **In `L1Confirmed` or `Finalized` (after `T_rot` confirms):** `V_new` is on L1; $B$ already holds `ExitPackage` (and seed derivation) and exits unilaterally via `OP_ELSE` at `cltv_new = cltv_old - 1008`! | *(no pool needed)* |

### 3.3 Proof of C1–C5 Preservation & Zero Unbacked Liability

Scoring explicitly against the five constraints and rubric of [QUORUM-DEATH-EXIT-PROBLEM.md](../QUORUM-DEATH-EXIT-PROBLEM.md):

| Constraint | Status | Concrete Mechanism & Invariant Proof |
|---|---|---|
| **C1 — No live quorum** | **Holds** | Both `V_old` and `V_new` use canonical P2WSH `VaultDescriptor` (`OP_ELSE` = holder key + preimage + CLTV, zero operator keys). Because `T_rot` atomically consumes `V_old` and creates `V_new` in a single Bitcoin UTXO transition, at every Bitcoin block height $h$ **exactly one** of `V_old` (controlled solely by $A$) or `V_new` (controlled solely by $B$) is in the Bitcoin UTXO set. If all 3 operators die in any state, the live UTXO's owner exits unilaterally on L1 with zero operators or watchtowers. |
| **C2 — Bitcoin stores commitments, not data** | **Holds** | Neither `V_old` nor `V_new` requires any STARK/Triptych proof or pool tree data on Bitcoin L1 to exit. Path 2 needs only `(outpoint, VaultDescriptor, exit_preimage, holder_sk)` (~350 bytes total). `T_rot` adds zero `OP_RETURN` data. |
| **C3 — Unreliable archivist (holder loses local files)** | **Holds (seed-recoverable)** | Both $A$ and $B$ derive `(vk, exit_preimage)` deterministically from their 32-byte wallet seed (`exit_wallet::derive_exit_preimage` / `recover_vaults_from_seed`, [`exit_wallet.rs`](../../../rust/crates/mastercoin-shielded/src/exit_wallet.rs)). Because `rebind_count` lies in the bounded 24-step grid ($k \in [0, 23]$) with fixed `DENOMINATIONS_SATS` and known `operator_pubkeys`, $B$ recovers `V_new` purely from seed + chain scan even if local `ExitPackage` files are lost after `T_rot` confirms. *(Bounded caveat: $B$ must retain the 32-byte seed and the 3 public `operator_pubkeys`.)* |
| **C4 — Freshness (no double-spend / post-anchor limbo)** | **Holds** | `J_old` is locked in `WAL_REC_VAULT_SPEND_LOCK` BEFORE operators release `T_rot` signatures, and `J_old` CANNOT unlock until `T_cancel` (consuming `fee_utxo`) confirms to 6 blocks on Bitcoin L1 (making `T_rot` consensus-impossible). Conversely, `C_new` CANNOT mint until `T_rot` confirms to 6 blocks on L1 (making `V_old`'s exit consensus-impossible). Thus Bitcoin's UTXO mutual exclusion over `(V_old, fee_utxo)` eliminates post-anchor limbo: it is impossible for both `C_old`/`V_old` and `C_new`/`V_new` to be simultaneously claimable (modulo deep Bitcoin reorgs $> 6$ blocks, explicitly bounded by `WAL_REC_SOLVENCY_FAULT`). |
| **C5 — L1 reality (no multi-week challenge game; fee-bumping)** | **Holds (bounded by CLTV wait)** | Unilateral exit requires **zero challenge window** and zero online watchtower defense — once `cltv_height` is reached, one single `OP_ELSE` transaction settles unconditionally, with BIP-125 RBF (`EXIT_SEQUENCE = 0xFFFF_FFFD`) and a `1_000`-sat holder-controlled CPFP anchor (`build_cpfp_exit_bump_tx`). *(Bounded relaxation inherited from [FORCE-EXIT.md](FORCE-EXIT.md) §11.3: if operators die immediately after `T_rot`, $B$ waits until `cltv_new` — up to ~6 months on a fresh vault, decrementing by 1,008 blocks per rotation.)* |

**Theorem (Solvency Preservation):** Let $L_{\text{vault}}$ be the sum of denominations of all live (unspent, unexited) vault-bound L2 notes in `ShieldedPoolState`, and $B_{\text{L1}}$ be the sum of satoshis in unspent canonical P2WSH vault UTXOs tracked in `exit_registry` on Bitcoin L1 (assuming no Bitcoin reorg deeper than `ROTATION_CONFIRMATIONS = 6`). Every transition in Section 3.2 preserves $L_{\text{vault}} \le B_{\text{L1}}$:
- `Idle -> RotationLocked`: $L_{\text{vault}}$ unchanged (`C_old` still locked, `C_new` not minted); $B_{\text{L1}}$ unchanged (`V_old` unspent).
- `RotationLocked -> L1Confirmed`: `V_old` spent and `V_new` created of identical value $d$, so $B_{\text{L1}}$ unchanged; $L_{\text{vault}}$ unchanged.
- `L1Confirmed -> Finalized`: `C_old` burned ($-d$), `C_new` minted ($+d$), net $\Delta L_{\text{vault}} = 0$; `V_new` confirmed at 6 blocks with value $d$, net $\Delta B_{\text{L1}} = 0$.
- `RotationLocked -> Aborted(CancelConfirmed)`: `V_old` still unspent, `T_rot` dead, `J_old` unlocked, `C_new` never minted; net $\Delta L_{\text{vault}} = \Delta B_{\text{L1}} = 0$.
- `RotationLocked / L1Confirmed -> Aborted(L1ExitConfirmed)`: `V_old` exited on L1 ($-d$), `C_old` permanently marked L1-exited ($-d$), `C_new` never minted; net $\Delta L_{\text{vault}} = \Delta B_{\text{L1}} = -d$. $\blacksquare$

---

## 4. Exact Rust API & WAL Record Schema

All new code lives in `rust/crates/mastercoin-shielded/src/` with **zero external `crates.io` dependencies** (`std`-only), preserving 12/12 mirror parity (`check_shielded_mirror.py`) because `spent_registry.rs`, `force_exit.rs`, `pool_server.rs`, `vault_tx.rs`, and `exit_l1.rs` are crate-only (non-mirrored) modules.

### 4.1 New `SpentError` & `SpentRegistry` Surface (`spent_registry.rs`)

Add one error variant (extending PR #1254's `SpentError::VaultBoundNoteCannotSpendInPool`) and dedicated vault-spend lock tracking inside `SpentRegistry`:

```rust
// In spent_registry.rs
pub enum SpentError {
    // ... existing variants + PR #1254's VaultBoundNoteCannotSpendInPool ...
    /// The canonical nullifier is reserved by an active atomic vault-spend lock
    /// (RotationLocked / L1Confirmed) or collides with a lock's reserved output nullifier.
    VaultSpendLocked,
}

// Private fields added to SpentRegistry:
//   vault_spend_input_locks: BTreeMap<[u8; 33], [u8; 32]>,  // J_old -> lock_id
//   vault_spend_output_pins: BTreeMap<[u8; 33], [u8; 32]>,  // J_new -> lock_id
//   vault_spend_output_cms:  BTreeMap<[u8; 33], [u8; 32]>,  // C_new -> lock_id
```

Required crate-internal methods on `SpentRegistry`:
- `pub fn is_vault_spend_locked(&self, nullifier_j: &[u8; 33]) -> bool`
- `pub(crate) fn lock_vault_spend(&mut self, lock_id: [u8; 32], old_cm: &[u8; 33], old_j: [u8; 33], new_cm: &[u8; 33], new_pk: &[u8; 33], new_j: [u8; 33], new_proof: &CanonicalNullifierProof) -> SpentResult<()>`
  - Verifies `note_for_pinned(&old_j) == Some(*old_cm)`; checks `old_j` not in `canonical | pending | swap_reservations | rotation_retired | vault_spend_input_locks | vault_spend_output_pins`; verifies `validate_pin(new_cm, new_pk, &new_j, new_proof)` and `new_j != old_j`; checks `new_j` and `new_cm` absent from all live & lock maps; inserts reservations atomically.
- `pub(crate) fn finalize_vault_spend(&mut self, lock_id: &[u8; 32], old_cm: &[u8; 33], old_j: [u8; 33], new_cm: &[u8; 33], new_pk: &[u8; 33], new_j: [u8; 33], new_proof: &CanonicalNullifierProof) -> SpentResult<()>`
  - Verifies `vault_spend_input_locks.get(&old_j) == Some(lock_id)` and `!self.l1_exited_notes.contains(old_cm)`; removes lock reservations; inserts `old_j` into `canonical` and `*old_cm` into `pool_spent_notes` (WITHOUT inserting `old_cm` into `l1_exited_notes`, so `old_cm` stays a valid decoy!); calls `pin_canonical_nullifier(new_cm, new_pk, &new_j, new_proof)`!
- `pub(crate) fn abort_vault_spend(&mut self, lock_id: &[u8; 32], old_j: &[u8; 33], new_cm: &[u8; 33], new_j: &[u8; 33]) -> bool`
  - Removes entries ONLY if bound to `lock_id`. Note: if called during `record_exit_spend` for `old_cm`, `old_j` is simultaneously inserted into `canonical` and `old_cm` into `l1_exited_notes`.
- Update `check_pool_nullifier` / `is_spent_or_queued`: also check `vault_spend_input_locks` and `vault_spend_output_pins` (returning `SpentError::VaultSpendLocked`).
- Update `check_exit`: an active `vault_spend_input_locks` entry MUST NOT block `record_exit_spend` for `old_cm` (just like `swap_reservations` does not block a confirmed L1 exit — Bitcoin L1 is permissionless, and `import_confirmed_l1_exit` aborts the lock).

### 4.2 New `BindingRegistry::rotate_spend` Method (`force_exit.rs`)

Because `BindingRegistry::rotate` keeps `note_commitment` unchanged, add a dedicated checked method that atomically transitions `(old_cm, old_vault_outpoint) -> (new_cm, new_vault_outpoint)`:

```rust
// In force_exit.rs (impl BindingRegistry)
#[allow(clippy::too_many_arguments)]
pub fn rotate_spend(
    &mut self,
    old_note_commitment: &[u8; 33],
    old_vault_outpoint: &Outpoint,
    old_vault: &VaultDescriptor,
    new_note_commitment: &[u8; 33],
    new_vault_outpoint: &Outpoint,
    new_vault: &VaultDescriptor,
    expected_new_holder: &[u8; 33],
    authorizing_holder_pubkey: &[u8; 33],
    ledger: &ExitLedger,
) -> FxResult<u64>
```

Atomicity & invariants checked BEFORE any mutation:
1. `old_note_commitment != new_note_commitment` and `old_vault_outpoint != new_vault_outpoint`.
2. Neither `old_note_commitment` nor `new_note_commitment` is spent in `ledger`, and `old_note_commitment` is NOT L1-exited; neither pair-derived nullifier is spent.
3. `(old_note_commitment, old_vault_outpoint, denom)` is the live binding at `idx`, and `vault_binding_digest(old_vault) == expected_digest`.
4. `authorizing_holder_pubkey == old_vault.holder_pubkey()` (verified by `EcdsaAdaptorPreSig` / `T_rot` witness in caller).
5. `verify_rotation_outputs(old_vault, new_vault, expected_new_holder, new_vault.exit_preimage_hash())` passes.
6. `new_note_commitment` is absent from `by_note`; `new_vault_outpoint` is absent from `by_vault` and `!is_superseded_vault(new_vault_outpoint)`.
7. Mutation in place at `idx`:
   - `self.leaves[idx] = binding_leaf(new_note_commitment, new_vault_outpoint, denom, self.network_tag);`
   - `self.by_note.remove(old_note_commitment); self.by_note.insert(*new_note_commitment, idx);`
   - `self.by_vault.remove(&(old_vault_outpoint.tx_hash, old_vault_outpoint.vout)); self.by_vault.insert((new_vault_outpoint.tx_hash, new_vault_outpoint.vout), idx);`
   - `self.bindings[idx] = (*new_note_commitment, *new_vault_outpoint, denom);`
   - `self.vault_digests[idx] = Some(vault_binding_digest(new_vault)?);`
   - `self.superseded.push((*old_note_commitment, *old_vault_outpoint, denom));`
   - Preserves `BindingRegistry::audit()` 100% identically!

### 4.3 Core Rust Types & `ShieldedPoolState` API (`pool_server.rs` + `vault_spend.rs`)

```rust
/// Constant margin before `old_vault.cltv_height()` inside which new locks are refused.
pub const CLTV_LOCK_MARGIN: u32 = 144;
/// Maximum concurrent active vault-spend locks retained in pool state (DoS cap).
pub const MAX_ACTIVE_VAULT_SPEND_LOCKS: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EcdsaAdaptorPreSig {
    pub r_prime: [u8; 33],        // k * G
    pub r_adapted: [u8; 33],      // k * T
    pub s_tilde: Scalar,          // k^-1 * (z + r * vk_old) mod N
    pub dleq_k_g: [u8; 33],       // Chaum-Pedersen commitment on G
    pub dleq_k_t: [u8; 33],       // Chaum-Pedersen commitment on T
    pub dleq_s: Scalar,           // Chaum-Pedersen response
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultSpendLockRequest {
    pub old_outpoint: Outpoint,
    pub new_outpoint: Outpoint,       // Must equal (txid(t_rot_unsigned), 0)
    pub fee_utxo: Outpoint,           // Input 1 of t_rot_unsigned (pool/sponsor owned)
    pub new_holder_pubkey: [u8; 33],
    pub new_preimage_hash: [u8; 32],
    pub network_tag: u8,
    pub lock_expiry_height: u32,
    pub adaptor_point_t: [u8; 33],    // T = t * G
    pub holder_ecdsa_presig: EcdsaAdaptorPreSig,
    pub balance_presig: AdaptorBalancePreSig,
    pub tx_m2_bytes: Vec<u8>,         // Serialized ShieldedTransferM2 (1-in, 1-out, 0 exits)
    pub new_canonical_nullifier: [u8; 33],
    pub new_canonical_proof: CanonicalNullifierProof,
    pub new_value_proof: SchnorrProof,
    pub t_rot_unsigned_bytes: Vec<u8>, // Canonical SegWit-stripped unsigned T_rot
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultSpendAbortReason {
    CancelConfirmed = 0x01,
    L1ExitConfirmed = 0x02,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultSpendStatus {
    RotationLocked,
    L1Confirmed {
        block_hash: [u8; 32],
        block_height: u32,
        extracted_balance_sig: SchnorrProof,
    },
    Finalized {
        confirming_block_hash: [u8; 32],
        confirming_block_height: u32,
        completed_balance_sig: SchnorrProof,
        new_note_index: usize,
        binding_index: u64,
    },
    Aborted {
        reason: VaultSpendAbortReason,
        evidence_txid: [u8; 32],
    },
}

/// Verified L1 confirmation evidence for T_rot (constructed ONLY by `exit_l1` block scanner).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmedRotationEvidence {
    pub block_hash: [u8; 32],
    pub block_height: u32,
    pub confirmations: u32,
    pub old_outpoint: Outpoint,
    pub new_outpoint: Outpoint,
    pub t_rot_raw: Vec<u8>, // Full signed T_rot verified in block Merkle tree
}

/// Verified L1 confirmation evidence for T_cancel (spending fee_utxo without spending V_old).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmedCancelEvidence {
    pub block_hash: [u8; 32],
    pub block_height: u32,
    pub confirmations: u32,
    pub fee_utxo: Outpoint,
    pub cancel_txid: [u8; 32],
}
```

Methods added to `ShieldedPoolState`:
- `pub fn lock_vault_spend(&mut self, req: &VaultSpendLockRequest, current_l1_height: u32) -> Result<[u8; 32], String>`
- `pub fn record_vault_spend_l1_confirmed(&mut self, lock_id: &[u8; 32], ev: &ConfirmedRotationEvidence) -> Result<(), String>`
- `pub fn handle_vault_spend_reorg(&mut self, lock_id: &[u8; 32], orphaned_block_hash: &[u8; 32]) -> Result<(), String>`
- `pub fn finalize_vault_spend(&mut self, lock_id: &[u8; 32], ev: &ConfirmedRotationEvidence) -> Result<(usize, u64), String>`
- `pub fn abort_vault_spend(&mut self, lock_id: &[u8; 32], ev: &ConfirmedCancelEvidence) -> Result<(), String>`

HTTP API surface on `ShieldedPoolServer` (all subject to `ResponsePacer`, `ConcurrencyCap`, and off-lock Phase-2 ZK verification per `MSC-MED-03`):
- `POST /v2/vault-spend/lock` — submits `VaultSpendLockRequest`; returns `{"ok":true,"lock_id":"...","state_root":"..."}`.
- `POST /v2/vault-spend/finalize` — submits `(lock_id, ConfirmedRotationEvidence)`; permissionless once `T_rot` reaches 6 confs (or triggered automatically by the pool's L1 scanner).
- `POST /v2/vault-spend/abort` — admin/scanner-triggered with `ConfirmedCancelEvidence` (`>= 6` confs).
- `GET /v2/vault-spend/<lock_id_hex>` — returns non-sensitive lock status (`RotationLocked | L1Confirmed | Finalized | Aborted`) without leaking unblinded `(C_old, J_old, C_new)` correlations to unauthenticated callers.

**Blinded `state_root()` commitment (PR #1254 parity):**
When `!self.vault_spend_locks.is_empty()`, `state_root()` appends a keyed digest using the **same server-held 32-byte `WAL_REC_BLIND_KEY`** under domain tag `b"Mastercoin:VaultSpendLocksRoot:v1"`, hashing `blind_key || lock_count || for each (lock_id, rec) { lock_id || status_tag || ... }`. This guarantees deterministic WAL crash replay while preserving PR #1254's defense against `/v2/status` + `/v2/notes` brute-force linkability.

### 4.4 Exact WAL Record Schema (`0x0C`, `0x0D`, `0x0E`)

Existing WAL record tags in [`pool_server.rs`](../../../rust/crates/mastercoin-shielded/src/pool_server.rs) + PR #1254 occupy `0x01..=0x0B`:
- `0x01..=0x09`: `PEGIN`, `TRANSFER_M2`, `EPOCH`, `SWAP_LOCK`, `SWAP_CLAIM`, `SWAP_REFUND`, `VAULT_BIND`, `VAULT_ROTATE`, `L1_EXIT_IMPORT`
- `0x0A`: `WAL_REC_BLIND_KEY` (PR #1254)
- `0x0B`: `WAL_REC_SOLVENCY_FAULT` (PR #1254)

All multi-byte integers are **big-endian**; every record is wrapped in `wal.rs`'s CRC32/SHA-256 framed length-prefixed envelope and bounded by `MAX_WAL_RECORD_LEN` ([`wal.rs`](../../../rust/crates/mastercoin-shielded/src/wal.rs)). Strict canonical parsing refuses any truncated payload, scalar $\ge N$, off-curve point, or trailing byte.

#### `WAL_REC_VAULT_SPEND_LOCK` (`0x0C`)

| Offset / Field | Size (bytes) | Description |
|---|---|---|
| `tag` | `1` | `0x0C` |
| `lock_id` | `32` | Deterministic `lock_id` (re-verified on replay) |
| `network_tag` | `1` | Must match `exit_registry.network_tag()` |
| `old_outpoint` | `36` | `tx_hash (32)` \|\| `vout (u32 BE)` |
| `new_outpoint` | `36` | `tx_hash (32)` \|\| `vout (u32 BE)` (must equal `txid(t_rot), 0`) |
| `fee_utxo` | `36` | `tx_hash (32)` \|\| `vout (u32 BE)` |
| `new_holder_pubkey` | `33` | Compressed secp256k1 point |
| `new_preimage_hash` | `32` | `SHA256(exit_preimage_new)` |
| `lock_expiry_height` | `4` | `u32 BE` Bitcoin L1 height |
| `adaptor_point_t` | `33` | Compressed `T = t * G` |
| `holder_ecdsa_presig` | `196` | `r_prime (33)` \|\| `r_adapted (33)` \|\| `s_tilde (32)` \|\| `dleq_k_g (33)` \|\| `dleq_k_t (33)` \|\| `dleq_s (32)` |
| `balance_presig` | `98` | `r_nonce (33)` \|\| `r_total (33)` \|\| `s_hat (32)` |
| `new_canonical_nullifier` | `33` | Compressed `J_new` |
| `new_canonical_proof` | `98` | `r_g (33)` \|\| `r_j (33)` \|\| `s (32)` |
| `new_value_proof` | `65` | `r_point (33)` \|\| `s (32)` |
| `t_rot_len` | `4` | `u32 BE` (bounded $\le 4\_096$ bytes) |
| `t_rot_unsigned_bytes` | `t_rot_len` | Canonical unsigned `T_rot` |
| `tx_m2_len` | `4` | `u32 BE` (bounded $\le 262\_144$ bytes) |
| `tx_m2_bytes` | `tx_m2_len` | Canonical serialized `ShieldedTransferM2` |

*Fixed header = 742 bytes; typical total $\approx$ 4–6 KiB (well below `MAX_WAL_RECORD_LEN`). On replay, all 4 cryptographic proofs and `lock_id` are re-verified identically (skipping only wall-clock `current_l1_height` margin check, since historical tip height is not in the WAL).*

#### `WAL_REC_VAULT_SPEND_FINALIZE` (`0x0D`) — Fixed 133 bytes

| Offset / Field | Size (bytes) | Description |
|---|---|---|
| `tag` | `1` | `0x0D` |
| `lock_id` | `32` | Must exist in `vault_spend_locks` with status `RotationLocked` or `L1Confirmed` |
| `confirming_block_hash` | `32` | Internal-order Bitcoin block hash containing `T_rot` |
| `confirming_block_height` | `4` | `u32 BE` confirming block height |
| `completed_balance_sig` | `65` | `r_point (33)` \|\| `s (32)` (`SchnorrProof` verified via `extract_adaptor_balance_secret` against `balance_presig` and `T`) |

*On replay: verifies `completed_balance_sig` extracts $t$ with $t \cdot G == T$, verifies `C_old` is not L1-exited, executes atomic `finalize_vault_spend` on `SpentRegistry`, `BindingRegistry::rotate_spend`, `notes`, `note_tree`, and `vault_descriptors`. Deliberately does NOT re-run `ensure_ring_not_exited` on decoys (Section 5.1).*

#### `WAL_REC_VAULT_SPEND_ABORT` (`0x0E`) — Fixed 66 bytes

| Offset / Field | Size (bytes) | Description |
|---|---|---|
| `tag` | `1` | `0x0E` |
| `lock_id` | `32` | Must exist in `vault_spend_locks` with status `RotationLocked` or `L1Confirmed` |
| `reason` | `1` | `0x01` = `CancelConfirmed`, `0x02` = `L1ExitConfirmed` |
| `evidence_txid` | `32` | `cancel_txid` (for `0x01`) or L1 exit txid / `V_old.tx_hash` (for `0x02`) |

*On replay: verifies `reason` is valid (`0x01` or `0x02`); for `0x02`, asserts `exit_ledger.is_note_spent(&old_cm)` is already true (since `WAL_REC_L1_EXIT_IMPORT` precedes `0x0E`); releases lock reservations cleanly.*

---

## 5. Security Analysis & `#299` External Cryptographer Audit Checklist

### 5.1 Same-Key Twins & Decoy-Exit Griefing

1. **Same-key twin prevention (`pk_new` collision):** Because $J = \text{sk}^{-1} \cdot U$ is a deterministic function of `note_pk` alone, admitting `C_new` with a `note_pk` already used by any existing note, pending epoch output, locked swap output, or active vault-spend lock would create two notes sharing one canonical nullifier $J$.
   - **Rule:** `lock_vault_spend` MUST enforce global `note_pk` uniqueness across `self.notes`, `self.pending_epoch_txs` outputs, `Locked` `self.swaps` outputs, AND active `self.vault_spend_locks` outputs, in addition to `C_new` and `J_new` freshness. Furthermore, `pk_new != pk_old` and `J_new != J_old` are mandatory.
2. **Decoy-exit griefing immunity (critical subtle invariant):**
   - Suppose `lock_id` is in `RotationLocked` with `T_rot` already broadcast on Bitcoin L1, and an **unrelated** vault `V_other` ($C_{\text{other}} \ne C_{\text{old}}$) that happened to be chosen as a Triptych decoy in `tx_m2.inputs[0].ring_indices` force-exits on L1 before `T_rot` reaches 6 confirmations.
   - If `finalize_vault_spend` blindly re-ran `ensure_ring_not_exited` over `ring_indices`, an adversary holding a `10_000`-sat vault could brick `finalize_vault_spend` AFTER `T_rot` confirmed on L1!
   - **Why skipping decoy-only ring re-exclusion at `finalize_vault_spend` is sound:** Unlike an unpinned note, `J_old` is **cryptographically DLEQ-pinned** to `C_old` (`verify_canonical_nullifier`), and `C_old` is unique in `pins`. By Triptych soundness + DLEQ soundness, the real spent note in `tx_m2` is provably `C_old` — it CANNOT be any decoy $C_{\text{other}} \ne C_{\text{old}}$. Therefore:
     - `lock_vault_spend` runs `ensure_ring_not_exited` at admission AND verifies `C_old` is in `ring_indices`.
     - `import_confirmed_l1_exit` aborts `lock_id` **ONLY** if the exited vault is `V_old` (or its pinned note/nullifier matches `C_old` / `J_old` / `J_new`), NOT when an unrelated decoy `C_other != C_old` exits.
     - `finalize_vault_spend` checks `!l1_exited_notes.contains(&C_old)` and `vault_spend_input_locks.get(&J_old) == Some(lock_id)`.

### 5.2 L1 Exit Race During `RotationLocked`

Suppose sender $A$ opens a lock near `cltv_old` and simultaneously broadcasts their unilateral `OP_ELSE` exit of `V_old`:
1. **Admission defense:** `CLTV_LOCK_MARGIN = 144` blocks (~24h) prevents opening locks when `cltv_old` is imminent.
2. **Consensus mutual exclusion:** Both `T_rot` and the unilateral exit spend `V_old`. Bitcoin consensus guarantees **at most one** can confirm.
3. **If the unilateral exit confirms:** `exit_l1::scan_confirmed_block` classifies `inputs[0]` as `VaultSpendBranch::UnilateralExit` and invokes `import_confirmed_l1_exit`, which records `C_old`/`J_old` permanently L1-exited AND aborts `lock_id` (`WAL_REC_VAULT_SPEND_ABORT`, `reason = L1ExitConfirmed`). `C_new` is never minted and `T_rot` is permanently invalid.
4. **If `T_rot` confirms:** `exit_l1::classify_vault_spend` classifies `inputs[0]` as `VaultSpendBranch::Cooperative` (never triggering `import_confirmed_l1_exit`), the unilateral exit is permanently invalid, and at 6 confs `finalize_vault_spend` completes cleanly.

### 5.3 Fee-Bumping `T_rot` Without Breaking `V_new_outpoint`

Because `V_new_outpoint = (txid(T_rot), 0)` is committed inside `vault_value_proof_context` (Proof 3) and `ExitPackage`:
- **Primary mechanism — CPFP (zero `txid` mutation):** `T_rot` includes Input 1 (`fee_utxo` owned by the pool/sponsor) and Output 1 (`fee_change_spk`, $\ge 1\_000$ sats) — plus optional Output 2 (`1_000`-sat P2WPKH anchor owned by $B$). Either party can attach a CPFP child transaction paying arbitrary fee rates without touching `T_rot`'s inputs/outputs, `txid(T_rot)`, `V_new_outpoint`, or the 2-of-3 operator signatures. To mitigate mempool pinning, `T_rot` SHOULD target BIP-431 (TRUC / `v3` package relay) compatibility once supported by deployment peers and MUST keep vsize minimal ($\approx 280\text{–}310$ vB).
- **Secondary mechanism — RBF replacement (abort + re-lock):** Direct RBF replacement of `T_rot` mutates `txid(T_rot)` and therefore invalidates `V_new_outpoint` and `value_proof`. Accordingly, RBF replacement is ONLY permitted by either (a) cancelling via `T_cancel` (spending `fee_utxo` with a higher fee rate), waiting 6 confs, calling `abort_vault_spend`, and initiating a fresh lock at the new fee rate, or (b) in a future v2 extension, an atomic `supersede_vault_spend_lock` that re-uses the exact same `(V_old, fee_utxo)` conflict pair so Bitcoin consensus still guarantees at most one `T_rot` variant confirms.

### 5.4 Reorg Handling for `T_rot`

- **Shallow reorg ($1 \le \text{depth} < 6$):** Lock is only in `L1Confirmed`, never `Finalized`. `handle_vault_spend_reorg` transitions `L1Confirmed -> RotationLocked`; zero L2 notes were minted, zero rollback of `note_tree` or `SpentRegistry` is needed. Because `T_rot` is already signed, any node immediately rebroadcasts it.
- **Deep reorg ($\text{depth} \ge 6$, after `Finalized`):** Outside Bitcoin's 6-conf finality assumption ([FORCE-EXIT.md](FORCE-EXIT.md) §2), handled fail-closed:
  - If `T_rot` remains unspent-input-valid on the new chain: rebroadcast immediately (`V_new_outpoint` is invariant to block placement).
  - If a competing spend of `V_old` (e.g., unilateral exit) or `T_cancel` confirmed on the winning chain: the L1 scanner triggers PR #1254's **`WAL_REC_SOLVENCY_FAULT` (`0x0B`)**, immediately setting `solvency_halted = true` and halting all subsequent pool spends until operator/auditor intervention.

### 5.5 Honest Privacy Trade-Off Table

No privacy guarantee is overstated ([FORCE-EXIT.md](FORCE-EXIT.md) §11.3; [PRIVACY-OPERATOR-VISIBILITY.md](../PRIVACY-OPERATOR-VISIBILITY.md)):

| Observer | Plain M2 Transfer (Unbound Note) | Standalone `rotate_bound_vault` (Exit-Only) | **Atomic Vault-Backed Spend (This Spec)** |
|---|---|---|---|
| **Bitcoin L1 Passive Observer** | Sees nothing per transfer (only batched `MSC1` root anchor) | Sees `V_old -> V_new` P2WSH spend, exact denomination $d$, timing, and decremented CLTV on-chain (on exit) | **Same as standalone rotation:** sees `V_old -> V_new` on-chain spend, exact denomination $d$, and timing (mitigated only by fixed power-of-10 denominations and optional `VAULT_BATCH_SIZE = 32` batching) |
| **Pool Coordinator / 2-of-3 Operators** | Sees decoy ring (`1/R`) + revealed `J`, NOT real note or amount | Learns exact `(C_old, V_old -> V_new, holder_old -> holder_new, d)` | **Learns exact spend graph `(C_old, J_old, V_old) -> (C_new, J_new, V_new, d)`** because `J_old` and `J_new` are DLEQ-pinned and `V_old -> V_new` is co-signed. Does **NOT** learn `sk_new`, `r_old`, `r_new`, `vk_new`, or `exit_preimage_new` |
| **Public `/v2/status` + `/v2/notes` Observer** | Sees `(C, pk, env)` and `J` (unlinkable within ring size $R$) | Blinded via `WAL_REC_BLIND_KEY` (`Mastercoin:VaultExitRoot:v2`) | **Blinded via `WAL_REC_BLIND_KEY`** (`Mastercoin:VaultSpendLocksRoot:v1` + `Mastercoin:VaultExitRoot:v2`); `C_old` remains a valid decoy in future rings (never placed in `l1_exited_notes`). *Caveat:* L1 `T_rot` confirmation time vs. `/v2/notes` appearance time of `C_new` leaks timing correlation unless `C_new` publication is epoch-batched |
| **Sender $A$ vs. Transferee $B$** | Sender knows `C_new`, `r_new`, and `pk_new` | Sender knows `C_old` and `sk_old` (which is why `J_old` had to be retired!) | $A$ learns `C_new`, `pk_new`, `V_new` (inherent to paying $B$ and verifying `T_rot`), **never** learns `sk_new`, `r_new`, `vk_new`, or `exit_preimage_new`. $B$ **never** learns `r_old`, `sk_old`, `vk_old`, or `exit_preimage_old`. $A$ cannot spend `C_new` or exit `V_new`; $B$'s *subsequent* spends remain shielded from $A$ on L2 (still linkable on L1 via `V_new` UTXO chain) |

> **Honest Claim Boundary:** Atomic Vault-Backed Spend provides **quorum-death-safe, non-custodial BTC circulation** with **blinding of private note secrets and public pool-API linkability**, NOT L1 UTXO-graph anonymity or operator-blind circulation. For full L1 graph privacy on native Mastercoin assets, use the consensus-enforced Plonky3 STARK pool ([LEDGER-CORE-SPEC.md](LEDGER-CORE-SPEC.md), [SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md)).

### 5.6 `#299` Independent External Cryptographer Audit Checklist

Reviewers targeting this specification and its subsequent `mastercoin-shielded` implementation under [CRYPTOGRAPHER-REVIEW-PACKET-299.md](../CRYPTOGRAPHER-REVIEW-PACKET-299.md) should attempt to break the following 10 concrete attack vectors:

1. **ECDSA-to-Schnorr adaptor cross-protocol soundness:** Can a malicious $A$ craft `(EcdsaAdaptorPreSig, AdaptorBalancePreSig)` sharing $T$ that passes both `verify_ecdsa_adaptor_presig` and `verify_adaptor_balance_presig`, yet yields an on-chain `T_rot` witness whose extracted $t$ fails to complete `balance_proof` (including BIP-62 low-$S$ negation edge cases $s_{\text{raw}} > N/2$ and $r = R_x \bmod N$ wraparound)?
2. **2-party Schnorr balance aggregation (rogue-nonce / ROS / Wagner):** Can $A$ manipulate $(R_A, T)$ after seeing $R_B$ (testing `h_A` commitment enforcement) or coerce $B$ into signing two partial `s_B` values for one `C_new` to extract $r_{\text{new}}$?
3. **Value-opening / denomination mismatch:** Can $A$ or $B$ pass `verify_transfer_m2_zk_core` + `verify_vault_value_opening` with a non-BTC asset ID ($\ne 0$), a mismatched denomination ($d' \ne d$), or a replayed `value_proof` copied from another vault/txid/network?
4. **Abort vs. broadcast race (`T_rot` vs. `T_cancel`):** Can $A$ force the pool to execute `abort_vault_spend` while `T_rot` can still confirm on L1, or spend `V_old` twice across two locks? Verify `abort_vault_spend` refuses ANY abort lacking `ConfirmedCancelEvidence` at $\ge 6$ confs (or `ConfirmedExitEvidence` on `V_old`).
5. **Same-key twin collision:** Can an attacker bind `C_new` with a `pk_new` already present in `notes`, `pending_epoch_txs`, `Locked` `swaps`, or another active `vault_spend_locks` entry, or pass `pk_new == pk_old`?
6. **Decoy-exit griefing during `RotationLocked`:** If an unrelated vault `V_other` present in `tx_m2`'s decoy ring force-exits on L1 after `WAL_REC_VAULT_SPEND_LOCK` (before `T_rot` reaches 6 confs), does `finalize_vault_spend` still succeed cleanly both live and across WAL crash replay?
7. **L1 unilateral exit race during `RotationLocked`:** If $A$ races an `OP_ELSE` exit of `V_old` against `T_rot`, verify that (a) `CLTV_LOCK_MARGIN = 144` refuses imminent locks, (b) if `OP_ELSE` wins, `import_confirmed_l1_exit` permanently burns `C_old`/`J_old` and aborts the lock without minting `C_new`, and (c) `T_rot` (`OP_IF`) is never misclassified as an exit.
8. **CLTV floor boundary (`rebind_count == 23` vs `24`):** Verify `rebind_count == 23` (`cltv_new = funding_height + 3_024`) succeeds while `rebind_count == 24` (`funding_height + 2_016 <= floor`) fails closed with `CltvScheduleExhausted` before any lock is written.
9. **Shallow vs. deep reorg & WAL crash recovery:** Verify torn-tail truncation (`recover_wal_truncate`) and exact `state_root()` byte-for-byte determinism across `0x0C` -> crash -> replay, `0x0C + 0x0D` -> crash -> replay, `0x0C + 0x0E` -> crash -> replay, shallow reorg `< 6` confs (`L1Confirmed -> RotationLocked`), and deep reorg `>= 6` confs triggering `WAL_REC_SOLVENCY_FAULT`.
10. **Blinded `state_root()` non-leakage:** Given public `GET /v2/status` (`state_root`), `GET /v2/notes`, and L1 `T_rot` transactions, verify an observer without `WAL_REC_BLIND_KEY` cannot brute-force match `(lock_id, C_old, J_old, C_new, V_old, V_new)` against `state_root`.
