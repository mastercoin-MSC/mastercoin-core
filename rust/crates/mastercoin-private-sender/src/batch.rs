//! Self-batching offline sender for `MCPT` v2 (`STARK-BATCHING-DESIGN`
//! §4, slice 2A-4).
//!
//! Option A (`BatchTransferAir`) is strictly for **self-owned batches**:
//! the prover already holds every spending key in the batch (wallet
//! multi-send, payroll, exchange/merchant withdrawals, note
//! consolidation). Users must NEVER send spending keys (`sk`) or
//! private witnesses to third-party batchers. This module enforces
//! that invariant fail-closed:
//!
//! * `network == LedgerNetwork::Mainnet` is refused before any work.
//! * `1 <= N <= MAX_BATCH_TRANSFERS` (100) and `1 <= R <= MAX_BATCH_ROOTS`
//!   (8) are enforced before proving.
//! * When `forbid_foreign_sk` is set (the default), every input note
//!   witness in every item must carry the caller's own
//!   `owned_secret_key`; any foreign spending key refuses the whole
//!   batch. Dummy inputs are included in the check, so callers must
//!   construct dummies from the owned key (with fresh salts) — see
//!   [`Wallet::build_self_batch_request`].
//!
//! Proving/verification use the frozen slice 2A-2 API in
//! `mastercoin-stark`: `prove_private_batch` (the batch prover) and
//! `verify_batch_stark_proof` (the batch verifier). Those are the
//! `prove_private_transfer_batch` / `verify_private_transfer_batch`
//! pair for `MCPT` v2; the single-transfer `prove_private_transfer`
//! in the same crate is the v1 prover and is not used here. No new
//! dependencies, no `mastercoin-stark` changes.

use mastercoin_ledger_core::{
    shield_signing_bytes, LedgerNetwork, PrivateDeltaMode, PrivateTransferStatement, ShieldAuth,
    MAX_BATCH_ROOTS, MAX_BATCH_TRANSFERS, MAX_ENCRYPTED_MEMO_BYTES,
    MAX_STARK_BATCH_PROOF_BYTES,
};
use mastercoin_stark::digest::StarkDigest;
use mastercoin_stark::{
    prove_private_batch, verify_batch_stark_proof, BatchTransferInput, InputNoteWitness,
    OutputNoteWitness, TransferWitness,
};

use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

use crate::{
    decode_recipient, der_to_compact, parse_pubkey33, random_digest, SResult, Wallet,
    MAX_STANDARD_TX_WEIGHT,
};

/// Bitcoin Core standardness ceiling in virtual bytes
/// (`MAX_STANDARD_TX_WEIGHT / 4`).
pub const MAX_STANDARD_VBYTES: usize = MAX_STANDARD_TX_WEIGHT / 4;
/// Taproot commit transaction size in vB (1 P2WPKH input, 1 P2TR
/// commit output, 1 P2WPKH change output; design §2.1). Amortized
/// across all `N` transfers in a batch.
pub const COMMIT_VBYTES: usize = 153;
/// PR #767 `MCPT` v1 reveal size in vB (measured, design §2.2).
pub const V1_REVEAL_VBYTES: usize = 60_203;
/// PR #767 `MCPT` v1 total (commit + reveal) per transaction in vB.
pub const V1_TOTAL_VBYTES: usize = 60_356;

/// Length of a Bitcoin CompactSize encoding of `n`.
pub fn compact_size_len(n: usize) -> usize {
    if n < 253 {
        1
    } else if n <= 0xFFFF {
        3
    } else if n <= 0xFF_FF_FF_FF {
        5
    } else {
        9
    }
}

/// Header + entries wire length for a `MCPT` v2 batch (design §3.1):
/// `14 + 32*R + proof_len` header plus per-entry
/// `136 + 113 (Shield) / 41 (Unshield) / 0 (Transfer)` plus the total
/// encrypted-memo bytes. The 136-byte base entry is
/// `asset(4) || mode(1) || root_idx(1) || nullifiers(64) ||
/// new_commitments(64) || memo_len(2)`.
pub fn batch_wire_len(
    proof_len: usize,
    num_transfers: usize,
    num_roots: usize,
    shield_count: usize,
    unshield_count: usize,
    memo_bytes_total: usize,
) -> usize {
    14 + num_roots * 32
        + proof_len
        + num_transfers * 136
        + shield_count * 113
        + unshield_count * 41
        + memo_bytes_total
}

/// Tapscript carrier leaf length for a wire of `wire_len` bytes:
/// `2 (OP_0 OP_IF) + sum(push headers + slices) + 35
/// (OP_ENDIF <32B key> OP_CHECKSIG)` with 520-byte slices
/// (design §2.1). Each full slice carries a 3-byte push header; the
/// final partial slice carries 1/2/3 bytes by its length.
pub fn carrier_leaf_len(wire_len: usize) -> usize {
    let full = wire_len / 520;
    let rem = wire_len % 520;
    let rem_push = if rem == 0 {
        0
    } else if rem <= 75 {
        rem + 1
    } else if rem <= 255 {
        rem + 2
    } else {
        rem + 3
    };
    2 + full * 523 + rem_push + 35
}

/// Exact Taproot script-path reveal weight (WU) for a carrier wire
/// of `wire_len` bytes (design §2.1): base transaction 82 B
/// (328 WU) plus witness
/// `102 + CompactSize(leaf_len) + leaf_len` WU.
pub fn taproot_reveal_weight(wire_len: usize) -> usize {
    let leaf_len = carrier_leaf_len(wire_len);
    328 + 102 + compact_size_len(leaf_len) + leaf_len
}

/// Exact Taproot reveal virtual size for a carrier wire length.
pub fn taproot_reveal_vbytes_from_wire(wire_len: usize) -> usize {
    (taproot_reveal_weight(wire_len) + 3) / 4
}

/// Estimated Taproot reveal vB for a batch proof (design §2 & §7).
///
/// `proof_len` is the measured `P3B2` proof length; the wire length
/// is derived with [`batch_wire_len`] from the batch composition,
/// then converted with the exact BIP-141/BIP-341 formula of §2.1
/// (the same formula that reproduces the v1 60,203 vB anchor and
/// the 397,235 B standardness boundary). Note that §7's printed
/// reveal column used the coarser `wire * 0.252 + 153` approximation
/// from the measurement harness; the exact values returned here are
/// systematically ~80–110 vB lower at the §7 proof sizes, which the
/// unit tests pin explicitly.
pub fn estimate_taproot_reveal_vbytes(
    proof_len: usize,
    num_transfers: usize,
    num_roots: usize,
    shield_count: usize,
    unshield_count: usize,
    memo_bytes_total: usize,
) -> usize {
    let wire = batch_wire_len(
        proof_len,
        num_transfers,
        num_roots,
        shield_count,
        unshield_count,
        memo_bytes_total,
    );
    taproot_reveal_vbytes_from_wire(wire)
}

/// One self-owned batch to prove. All witnesses must be owned by
/// the holder of `owned_secret_key` (see module docs).
#[derive(Clone, Debug)]
pub struct SelfBatchBuildRequest {
    pub network: LedgerNetwork,
    /// Snapshot roots (`1..=MAX_BATCH_ROOTS`), all valid before the
    /// batch; every item's `merkle_root` must be in this table.
    pub roots: Vec<[u8; 32]>,
    /// Transfers in strict wire order `0..N-1`.
    pub items: Vec<BatchTransferInput>,
    /// The caller's own spending key. Never transmitted anywhere;
    /// used only for the local foreign-key check.
    pub owned_secret_key: StarkDigest,
    /// Refuse any witness whose input spending key is not
    /// `owned_secret_key`. Defaults to `true`; clearing it is an
    /// explicit, caller-visible weakening of the self-owned
    /// invariant and is never done by the CLI.
    pub forbid_foreign_sk: bool,
    /// Encrypted memos aligned with `items` (empty = no memos).
    /// Each memo must be `<= MAX_ENCRYPTED_MEMO_BYTES`.
    pub encrypted_memos: Vec<Vec<u8>>,
}

impl SelfBatchBuildRequest {
    pub fn new(
        network: LedgerNetwork,
        roots: Vec<[u8; 32]>,
        items: Vec<BatchTransferInput>,
        owned_secret_key: StarkDigest,
    ) -> Self {
        SelfBatchBuildRequest {
            network,
            roots,
            items,
            owned_secret_key,
            forbid_foreign_sk: true,
            encrypted_memos: Vec::new(),
        }
    }

    pub fn with_forbid_foreign_sk(mut self, forbid: bool) -> Self {
        self.forbid_foreign_sk = forbid;
        self
    }

    pub fn with_encrypted_memos(mut self, memos: Vec<Vec<u8>>) -> Self {
        self.encrypted_memos = memos;
        self
    }
}

/// A proved and self-verified self-owned batch plus its exact
/// Bitcoin L1 fee accounting.
#[derive(Clone, Debug)]
pub struct SelfBatchArtifact {
    pub network: LedgerNetwork,
    pub roots: Vec<[u8; 32]>,
    /// Index into `roots` for each statement, in wire order.
    pub root_indices: Vec<u8>,
    pub statements: Vec<PrivateTransferStatement>,
    /// Compact canonical `P3B2` proof bytes.
    pub stark_proof: Vec<u8>,
    pub encrypted_memos: Vec<Vec<u8>>,
    pub num_transfers: usize,
    pub shield_count: usize,
    pub transfer_count: usize,
    pub unshield_count: usize,
    pub memo_bytes_total: usize,
    /// `MCPT` v2 wire length implied by the composition (§3.1).
    pub wire_bytes: usize,
    pub reveal_weight: usize,
    pub reveal_vbytes: usize,
    /// Commit transaction vB (153), amortized over the batch.
    pub commit_vbytes: usize,
    /// `reveal_vbytes + commit_vbytes`.
    pub total_vbytes: usize,
}

impl SelfBatchArtifact {
    pub fn proof_len(&self) -> usize {
        self.stark_proof.len()
    }

    /// `(reveal + commit) / N` — the per-transfer L1 cost.
    pub fn amortized_vbytes_per_tx(&self) -> f64 {
        self.total_vbytes as f64 / self.num_transfers as f64
    }

    /// Compression versus one unbatched PR #767 v1 transaction
    /// (`60,356 vB` total per tx).
    pub fn savings_vs_v1(&self) -> f64 {
        V1_TOTAL_VBYTES as f64 / self.amortized_vbytes_per_tx()
    }

    /// Reveal weight as a percentage of Bitcoin's 400,000 WU
    /// (100,000 vB) standardness cap.
    pub fn percent_of_standardness_cap(&self) -> f64 {
        self.reveal_weight as f64 * 100.0 / MAX_STANDARD_TX_WEIGHT as f64
    }

    /// Re-verify the batch proof against the statements (fail-closed).
    pub fn verify(&self) -> SResult<()> {
        verify_self_batch(
            self.network,
            &self.roots,
            &self.statements,
            &self.stark_proof,
        )
    }
}

/// Verify a batch proof, refusing Mainnet with a sender-level
/// message before delegating to `verify_batch_stark_proof`.
pub fn verify_self_batch(
    network: LedgerNetwork,
    roots: &[[u8; 32]],
    statements: &[PrivateTransferStatement],
    stark_proof: &[u8],
) -> SResult<()> {
    if network == LedgerNetwork::Mainnet {
        return Err("mainnet refused: PRIVATE_TRANSFER is off on mainnet".into());
    }
    verify_batch_stark_proof(network, roots, statements, stark_proof)
        .map_err(|e| format!("batch verification failed: {e:?}"))
}

/// Build (prove + self-verify) a self-owned batch. Fail-closed on
/// Mainnet, empty/oversized batches, bad root tables, oversized
/// memos, and (by default) foreign spending keys — all before any
/// proving work.
pub fn build_self_batch(request: &SelfBatchBuildRequest) -> SResult<SelfBatchArtifact> {
    if request.network == LedgerNetwork::Mainnet {
        return Err("mainnet refused: PRIVATE_TRANSFER is off on mainnet".into());
    }
    let n = request.items.len();
    if n == 0 {
        return Err("empty batch refused: need 1..=100 transfers".into());
    }
    if n > MAX_BATCH_TRANSFERS {
        return Err(format!(
            "batch of {n} transfers exceeds MAX_BATCH_TRANSFERS ({MAX_BATCH_TRANSFERS})"
        ));
    }
    if request.roots.is_empty() || request.roots.len() > MAX_BATCH_ROOTS {
        return Err(format!(
            "root table must hold 1..={MAX_BATCH_ROOTS} roots, got {}",
            request.roots.len()
        ));
    }
    if !request.encrypted_memos.is_empty() && request.encrypted_memos.len() != n {
        return Err("encrypted_memos must be empty or aligned with items".into());
    }
    for memo in &request.encrypted_memos {
        if memo.len() > MAX_ENCRYPTED_MEMO_BYTES {
            return Err(format!(
                "encrypted memo of {} bytes exceeds MAX_ENCRYPTED_MEMO_BYTES ({MAX_ENCRYPTED_MEMO_BYTES})",
                memo.len()
            ));
        }
    }
    if request.forbid_foreign_sk {
        for (idx, item) in request.items.iter().enumerate() {
            for (slot, input) in item.witness.inputs.iter().enumerate() {
                if input.secret_key != request.owned_secret_key {
                    return Err(format!(
                        "foreign spending key in batch item {idx} input {slot}: \
                         refusing (--forbid-foreign-sk); self-batches may only \
                         prove notes owned by the caller's own wallet"
                    ));
                }
            }
        }
    }

    let (statements, stark_proof) =
        prove_private_batch(request.network, &request.roots, &request.items)
            .map_err(|e| format!("batch proving failed: {e:?}"))?;
    if stark_proof.len() > MAX_STARK_BATCH_PROOF_BYTES {
        return Err(format!(
            "batch proof of {} bytes exceeds MAX_STARK_BATCH_PROOF_BYTES ({MAX_STARK_BATCH_PROOF_BYTES})",
            stark_proof.len()
        ));
    }
    verify_batch_stark_proof(
        request.network,
        &request.roots,
        &statements,
        &stark_proof,
    )
    .map_err(|e| format!("batch self-verification failed: {e:?}"))?;

    let mut root_indices = Vec::with_capacity(n);
    for item in &request.items {
        let idx = request
            .roots
            .iter()
            .position(|r| r == &item.merkle_root)
            .ok_or("batch item root is not in the root table")?;
        root_indices.push(idx as u8);
    }
    let shield_count = request
        .items
        .iter()
        .filter(|i| i.mode == PrivateDeltaMode::Shield)
        .count();
    let unshield_count = request
        .items
        .iter()
        .filter(|i| i.mode == PrivateDeltaMode::Unshield)
        .count();
    let transfer_count = n - shield_count - unshield_count;
    let memos: Vec<Vec<u8>> = if request.encrypted_memos.is_empty() {
        vec![Vec::new(); n]
    } else {
        request.encrypted_memos.clone()
    };
    let memo_bytes_total: usize = memos.iter().map(Vec::len).sum();
    let wire_bytes = batch_wire_len(
        stark_proof.len(),
        n,
        request.roots.len(),
        shield_count,
        unshield_count,
        memo_bytes_total,
    );
    let reveal_weight = taproot_reveal_weight(wire_bytes);
    if reveal_weight >= MAX_STANDARD_TX_WEIGHT {
        return Err(format!(
            "batch reveal weight {reveal_weight} WU is not standard (cap {MAX_STANDARD_TX_WEIGHT})"
        ));
    }
    let reveal_vbytes = (reveal_weight + 3) / 4;
    Ok(SelfBatchArtifact {
        network: request.network,
        roots: request.roots.clone(),
        root_indices,
        statements,
        stark_proof,
        encrypted_memos: memos,
        num_transfers: n,
        shield_count,
        transfer_count,
        unshield_count,
        memo_bytes_total,
        wire_bytes,
        reveal_weight,
        reveal_vbytes,
        commit_vbytes: COMMIT_VBYTES,
        total_vbytes: reveal_vbytes + COMMIT_VBYTES,
    })
}

/// Canonical `MCPT` v2 batch wire (design §3.1, big-endian, zero
/// trailing bytes) for `artifact`. `shield_auths` must be aligned
/// with the entries; Shield entries take their nonce/signature from
/// it (zero-filled when absent, which consensus will refuse — the
/// wallet CLI always supplies real Shield authorizations).
pub fn encode_batch_wire(
    artifact: &SelfBatchArtifact,
    shield_auths: &[Option<ShieldAuth>],
) -> SResult<Vec<u8>> {
    if !shield_auths.is_empty() && shield_auths.len() != artifact.num_transfers {
        return Err("shield_auths must be empty or aligned with entries".into());
    }
    let mut out = Vec::with_capacity(artifact.wire_bytes);
    out.extend_from_slice(b"MCPT");
    out.push(2u8);
    out.push(artifact.network.tag_byte());
    out.extend_from_slice(&(artifact.num_transfers as u16).to_be_bytes());
    out.push(0u8); // flags: must be zero
    out.push(artifact.roots.len() as u8);
    for root in &artifact.roots {
        out.extend_from_slice(root);
    }
    out.extend_from_slice(&(artifact.stark_proof.len() as u32).to_be_bytes());
    out.extend_from_slice(&artifact.stark_proof);
    for (i, stmt) in artifact.statements.iter().enumerate() {
        out.extend_from_slice(&stmt.asset.to_be_bytes());
        out.push(stmt.mode.tag_byte());
        out.push(artifact.root_indices[i]);
        out.extend_from_slice(&stmt.nullifiers[0]);
        out.extend_from_slice(&stmt.nullifiers[1]);
        out.extend_from_slice(&stmt.new_commitments[0]);
        out.extend_from_slice(&stmt.new_commitments[1]);
        match stmt.mode {
            PrivateDeltaMode::Shield => {
                let from = stmt
                    .bound_account
                    .ok_or("shield entry missing bound account")?;
                let (nonce, signature) = match shield_auths.get(i) {
                    Some(Some(auth)) => (auth.nonce, auth.signature),
                    _ => (0u64, [0u8; 64]),
                };
                out.extend_from_slice(&stmt.delta_amount.to_be_bytes());
                out.extend_from_slice(&from);
                out.extend_from_slice(&nonce.to_be_bytes());
                out.extend_from_slice(&signature);
            }
            PrivateDeltaMode::Unshield => {
                let to = stmt
                    .bound_account
                    .ok_or("unshield entry missing bound account")?;
                out.extend_from_slice(&stmt.delta_amount.to_be_bytes());
                out.extend_from_slice(&to);
            }
            PrivateDeltaMode::Transfer => {}
        }
        let memo = &artifact.encrypted_memos[i];
        out.extend_from_slice(&(memo.len() as u16).to_be_bytes());
        out.extend_from_slice(memo);
    }
    if out.len() != artifact.wire_bytes {
        return Err(format!(
            "batch wire length mismatch: encoded {}, estimated {}",
            out.len(),
            artifact.wire_bytes
        ));
    }
    Ok(out)
}

// --- Wallet-constructed self-batches ---

/// One wallet-level batch instruction for
/// [`Wallet::build_self_batch_request`]. Amounts are in base units;
/// `to_pk` defaults to the wallet's own key (self-send /
/// consolidation) and `unshield_to` is required for Unshield.
#[derive(Clone, Debug)]
pub struct WalletBatchSpec {
    pub mode: PrivateDeltaMode,
    pub asset: u32,
    pub amount: u64,
    pub to_pk: Option<StarkDigest>,
    pub unshield_to: Option<[u8; 33]>,
}

impl Wallet {
    /// Build a [`SelfBatchBuildRequest`] spending only this wallet's
    /// own notes, against the wallet's current note-tree root
    /// (snapshot-root rule: no item spends a note created by an
    /// earlier item in the same batch). Shield items use dummy
    /// inputs derived from the wallet's own spending key, so the
    /// resulting request satisfies the `forbid_foreign_sk` check.
    pub fn build_self_batch_request(
        &self,
        specs: &[WalletBatchSpec],
    ) -> SResult<SelfBatchBuildRequest> {
        if self.network == LedgerNetwork::Mainnet {
            return Err("mainnet refused".into());
        }
        if specs.is_empty() {
            return Err("empty batch refused: need 1..=100 transfers".into());
        }
        if specs.len() > MAX_BATCH_TRANSFERS {
            return Err(format!(
                "batch of {} transfers exceeds MAX_BATCH_TRANSFERS ({MAX_BATCH_TRANSFERS})",
                specs.len()
            ));
        }
        let (sk, my_pk) = self.stark_keypair();
        let tree = self.tree();
        let root = tree.root().to_bytes();
        let mut used_notes: Vec<usize> = Vec::new();
        let mut items: Vec<BatchTransferInput> = Vec::with_capacity(specs.len());
        for spec in specs {
            if spec.amount == 0 {
                return Err("amount must be positive".into());
            }
            let dummy = |w: &Wallet| {
                InputNoteWitness::dummy(sk, random_digest(w.network))
            };
            let (inputs, in_total): ([InputNoteWitness; 2], u64) = match spec.mode {
                PrivateDeltaMode::Shield => ([dummy(self), dummy(self)], 0),
                _ => {
                    // Select unspent, not-yet-batched notes (<= 2).
                    let mut picked: Vec<usize> = Vec::new();
                    let mut total = 0u64;
                    for (i, note) in self.notes.iter().enumerate() {
                        if used_notes.contains(&i) {
                            continue;
                        }
                        if !note.spent && note.asset == spec.asset && note.amount > 0 {
                            picked.push(i);
                            total = total
                                .checked_add(note.amount)
                                .ok_or("input note total overflow")?;
                            if total >= spec.amount {
                                break;
                            }
                        }
                        if picked.len() == 2 {
                            break;
                        }
                    }
                    if total < spec.amount {
                        return Err(format!(
                            "insufficient private balance for asset {}: have {total}, need {}",
                            spec.asset, spec.amount
                        ));
                    }
                    let mut ins: Vec<InputNoteWitness> = Vec::new();
                    for &i in &picked {
                        let note = &self.notes[i];
                        let (bits, sibs) = tree.path(note.leaf);
                        ins.push(InputNoteWitness {
                            is_dummy: false,
                            amount: note.amount,
                            secret_key: sk,
                            salt: note.salt,
                            path_bits: bits,
                            siblings: sibs,
                        });
                    }
                    used_notes.extend_from_slice(&picked);
                    while ins.len() < 2 {
                        ins.push(dummy(self));
                    }
                    ([ins[0].clone(), ins[1].clone()], total)
                }
            };
            let salt0 = random_digest(self.network);
            let salt1 = random_digest(self.network);
            let (outputs, bound, delta): ([OutputNoteWitness; 2], Option<[u8; 33]>, u64) =
                match spec.mode {
                    PrivateDeltaMode::Shield => {
                        let pk = spec.to_pk.unwrap_or(my_pk);
                        (
                            [
                                OutputNoteWitness { amount: spec.amount, pk_hash: pk, salt: salt0 },
                                OutputNoteWitness { amount: 0, pk_hash: my_pk, salt: salt1 },
                            ],
                            Some(self.btc_key()?.compressed_pubkey()),
                            spec.amount,
                        )
                    }
                    PrivateDeltaMode::Transfer => {
                        let pk = spec.to_pk.unwrap_or(my_pk);
                        let change = in_total - spec.amount;
                        (
                            [
                                OutputNoteWitness { amount: spec.amount, pk_hash: pk, salt: salt0 },
                                OutputNoteWitness { amount: change, pk_hash: my_pk, salt: salt1 },
                            ],
                            None,
                            0,
                        )
                    }
                    PrivateDeltaMode::Unshield => {
                        let change = in_total - spec.amount;
                        (
                            [
                                OutputNoteWitness { amount: change, pk_hash: my_pk, salt: salt0 },
                                OutputNoteWitness { amount: 0, pk_hash: my_pk, salt: salt1 },
                            ],
                            Some(
                                spec.unshield_to
                                    .ok_or("unshield needs a bound account pubkey")?,
                            ),
                            spec.amount,
                        )
                    }
                };
            items.push(BatchTransferInput {
                asset: spec.asset,
                mode: spec.mode,
                delta_amount: delta,
                bound_account: bound,
                merkle_root: root,
                witness: TransferWitness { inputs, outputs },
            });
        }
        Ok(SelfBatchBuildRequest::new(
            self.network,
            vec![root],
            items,
            sk,
        ))
    }
}

/// Shield authorizations for every Shield entry in `artifact`,
/// with sequential nonces from the wallet's current shield nonce
/// (design §3.3). Non-Shield entries get `None`.
pub fn shield_auths_for_artifact(
    wallet: &Wallet,
    artifact: &SelfBatchArtifact,
) -> SResult<Vec<Option<ShieldAuth>>> {
    let key = wallet.btc_key()?;
    let from = key.compressed_pubkey();
    let mut nonce = wallet.shield_nonce;
    let mut out = Vec::with_capacity(artifact.num_transfers);
    for stmt in &artifact.statements {
        if stmt.mode == PrivateDeltaMode::Shield {
            let msg = shield_signing_bytes(
                wallet.network,
                &from,
                stmt.asset,
                stmt.delta_amount,
                nonce,
                &stmt.new_commitments,
            );
            let der = key.sign_ecdsa_der(&sha256(&msg));
            out.push(Some(ShieldAuth {
                from,
                nonce,
                signature: der_to_compact(&der)?,
            }));
            nonce = nonce
                .checked_add(1)
                .ok_or("shield nonce overflow")?;
        } else {
            out.push(None);
        }
    }
    Ok(out)
}

/// Fail-closed `--batch-size` check applied BEFORE any `Vec` allocation
/// so an oversized CLI argument cannot trigger OOM.
pub fn validate_batch_size(batch_size: usize) -> SResult<usize> {
    if batch_size == 0 {
        return Err("empty batch refused: --batch-size must be >= 1".into());
    }
    if batch_size > MAX_BATCH_TRANSFERS {
        return Err(format!(
            "batch of {batch_size} transfers exceeds MAX_BATCH_TRANSFERS ({MAX_BATCH_TRANSFERS})"
        ));
    }
    Ok(batch_size)
}

/// Strict recursive-descent JSON parser for `--batch-spec` (std-only,
/// zero external dependencies).
///
/// Accepts either `{"asset": 1, "entries": [ ... ]}` or a bare JSON
/// array `[ ... ]`. Each entry object is parsed independently so JSON
/// key order never matters. Supported entry fields:
/// - `"mode"` (required): `"shield" | "transfer" | "unshield"`
/// - `"amount"` (required): positive `u64` base units
/// - `"asset"` (optional): `u32` property ID (defaults to top-level
///   `"asset"` or `ASSET_MSC`; values `> u32::MAX` are rejected)
/// - `"to"` (optional, `shield`/`transfer` only): private address for
///   `network` (e.g. `smscp1...`/`rmscp1...`/`tmscp1...`) OR 64-char
///   hex canonical `StarkDigest`
/// - `"unshield_to"` (optional, `unshield` only): 33-byte compressed
///   secp256k1 pubkey hex
///
/// Unknown keys, duplicate keys, mismatched recipient fields (`"to"`
/// on `unshield`, `"unshield_to"` on `shield`/`transfer`), invalid
/// recipients, non-canonical field values, and trailing tokens fail
/// closed — recipients are never silently dropped or redirected.
pub fn parse_batch_spec_json(
    network: LedgerNetwork,
    text: &str,
) -> SResult<(u32, Vec<WalletBatchSpec>)> {
    if network == LedgerNetwork::Mainnet {
        return Err("mainnet refused: PRIVATE_TRANSFER is off on mainnet".into());
    }
    let mut p = JsonParser::new(text);
    let root = p.parse_value(0)?;
    p.skip_ws();
    if !p.is_eof() {
        return Err("batch spec: trailing characters after JSON value".into());
    }

    let (default_asset, entries) = match root {
        JsonValue::Array(items) => (crate::ASSET_MSC, items),
        JsonValue::Object(fields) => {
            let mut asset: Option<u32> = None;
            let mut entries: Option<Vec<JsonValue>> = None;
            for (k, v) in fields {
                match k.as_str() {
                    "asset" => {
                        if asset.is_some() {
                            return Err("batch spec: duplicate top-level 'asset' field".into());
                        }
                        asset = Some(json_as_u32(&v, "asset")?);
                    }
                    "entries" => {
                        if entries.is_some() {
                            return Err("batch spec: duplicate top-level 'entries' field".into());
                        }
                        match v {
                            JsonValue::Array(arr) => entries = Some(arr),
                            _ => return Err("batch spec: 'entries' must be a JSON array".into()),
                        }
                    }
                    other => {
                        return Err(format!("batch spec: unknown top-level field '{other}'"));
                    }
                }
            }
            let entries = entries.ok_or("batch spec: missing 'entries' array")?;
            (asset.unwrap_or(crate::ASSET_MSC), entries)
        }
        _ => return Err("batch spec: root must be a JSON object or array".into()),
    };

    if entries.is_empty() {
        return Err("batch spec: no entries found".into());
    }
    if entries.len() > MAX_BATCH_TRANSFERS {
        return Err(format!(
            "batch spec of {} entries exceeds MAX_BATCH_TRANSFERS ({MAX_BATCH_TRANSFERS})",
            entries.len()
        ));
    }

    let mut specs = Vec::with_capacity(entries.len());
    for (idx, item) in entries.into_iter().enumerate() {
        let fields = match item {
            JsonValue::Object(f) => f,
            _ => return Err(format!("batch spec: entry {idx} must be a JSON object")),
        };
        let mut mode: Option<PrivateDeltaMode> = None;
        let mut amount: Option<u64> = None;
        let mut entry_asset: Option<u32> = None;
        let mut to_raw: Option<String> = None;
        let mut unshield_to_raw: Option<String> = None;

        for (k, v) in fields {
            match k.as_str() {
                "mode" => {
                    if mode.is_some() {
                        return Err(format!("batch spec: entry {idx} has duplicate 'mode'"));
                    }
                    let s = json_as_str(&v, "mode")?;
                    mode = Some(match s {
                        "shield" => PrivateDeltaMode::Shield,
                        "transfer" => PrivateDeltaMode::Transfer,
                        "unshield" => PrivateDeltaMode::Unshield,
                        other => return Err(format!("batch spec: unknown mode {other}")),
                    });
                }
                "amount" => {
                    if amount.is_some() {
                        return Err(format!("batch spec: entry {idx} has duplicate 'amount'"));
                    }
                    let a = json_as_u64(&v, "amount")?;
                    if a == 0 {
                        return Err(format!("batch spec: entry {idx} amount must be positive"));
                    }
                    amount = Some(a);
                }
                "asset" => {
                    if entry_asset.is_some() {
                        return Err(format!("batch spec: entry {idx} has duplicate 'asset'"));
                    }
                    entry_asset = Some(json_as_u32(&v, "asset")?);
                }
                "to" => {
                    if to_raw.is_some() {
                        return Err(format!("batch spec: entry {idx} has duplicate 'to'"));
                    }
                    to_raw = Some(json_as_str(&v, "to")?.to_string());
                }
                "unshield_to" => {
                    if unshield_to_raw.is_some() {
                        return Err(format!(
                            "batch spec: entry {idx} has duplicate 'unshield_to'"
                        ));
                    }
                    unshield_to_raw = Some(json_as_str(&v, "unshield_to")?.to_string());
                }
                other => {
                    return Err(format!(
                        "batch spec: entry {idx} has unknown field '{other}'"
                    ));
                }
            }
        }

        let mode = mode.ok_or_else(|| format!("batch spec: entry {idx} missing 'mode'"))?;
        let amount = amount.ok_or_else(|| format!("batch spec: entry {idx} missing 'amount'"))?;

        let to_pk = match to_raw {
            Some(ref s) => {
                if mode == PrivateDeltaMode::Unshield {
                    return Err(format!(
                        "batch spec: entry {idx} cannot set 'to' on unshield (use 'unshield_to')"
                    ));
                }
                Some(parse_private_recipient(network, s).map_err(|e| {
                    format!("batch spec: entry {idx} invalid 'to': {e}")
                })?)
            }
            None => None,
        };
        let unshield_to = match unshield_to_raw {
            Some(ref s) => {
                if mode != PrivateDeltaMode::Unshield {
                    return Err(format!(
                        "batch spec: entry {idx} cannot set 'unshield_to' on non-unshield mode"
                    ));
                }
                Some(parse_pubkey33(s).map_err(|e| {
                    format!("batch spec: entry {idx} invalid 'unshield_to': {e}")
                })?)
            }
            None => None,
        };

        specs.push(WalletBatchSpec {
            mode,
            asset: entry_asset.unwrap_or(default_asset),
            amount,
            to_pk,
            unshield_to,
        });
    }

    Ok((default_asset, specs))
}

fn parse_private_recipient(network: LedgerNetwork, s: &str) -> SResult<StarkDigest> {
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        let raw = hex::decode(s).map_err(|_| "invalid hex pk_hash")?;
        let arr: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| "pk_hash must be 32 bytes")?;
        return StarkDigest::from_bytes(&arr)
            .map_err(|_| "non-canonical BabyBear limbs in pk_hash".to_string());
    }
    decode_recipient(network, s)
}

const MAX_JSON_DEPTH: usize = 8;

enum JsonValue {
    U64(u64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

fn json_as_u64(v: &JsonValue, name: &str) -> SResult<u64> {
    match v {
        JsonValue::U64(n) => Ok(*n),
        _ => Err(format!("batch spec: '{name}' must be an unsigned integer")),
    }
}

fn json_as_u32(v: &JsonValue, name: &str) -> SResult<u32> {
    let n = json_as_u64(v, name)?;
    u32::try_from(n).map_err(|_| format!("batch spec: '{name}' value {n} exceeds u32::MAX"))
}

fn json_as_str<'a>(v: &'a JsonValue, name: &str) -> SResult<&'a str> {
    match v {
        JsonValue::Str(s) => Ok(s.as_str()),
        _ => Err(format!("batch spec: '{name}' must be a string")),
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> SResult<JsonValue> {
        if depth > MAX_JSON_DEPTH {
            return Err("batch spec: JSON nesting too deep".into());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(JsonValue::Str),
            Some(b'0'..=b'9') => self.parse_u64().map(JsonValue::U64),
            Some(b'-') => Err("batch spec: negative numbers are not allowed".into()),
            Some(_) => Err("batch spec: unexpected JSON token".into()),
            None => Err("batch spec: unexpected end of JSON".into()),
        }
    }

    fn parse_object(&mut self, depth: usize) -> SResult<JsonValue> {
        self.pos += 1; // '{'
        let mut fields = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(fields));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err("batch spec: expected string key in JSON object".into());
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("batch spec: expected ':' after object key".into());
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            fields.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(fields));
                }
                _ => return Err("batch spec: expected ',' or '}' in JSON object".into()),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> SResult<JsonValue> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let val = self.parse_value(depth)?;
            items.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err("batch spec: expected ',' or ']' in JSON array".into()),
            }
        }
    }

    fn parse_string(&mut self) -> SResult<String> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.peek().ok_or("batch spec: truncated escape")?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        _ => return Err("batch spec: unsupported JSON string escape".into()),
                    }
                }
                0x00..=0x1F => return Err("batch spec: unescaped control character in string".into()),
                _ => {
                    // Preserve UTF-8 cleanly by decoding from the original &str slice.
                    let start = self.pos - 1;
                    let s = std::str::from_utf8(&self.bytes[start..])
                        .map_err(|_| "batch spec: invalid UTF-8")?;
                    let ch = s.chars().next().ok_or("batch spec: truncated UTF-8")?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err("batch spec: unterminated JSON string".into())
    }

    fn parse_u64(&mut self) -> SResult<u64> {
        let start = self.pos;
        if self.peek() == Some(b'0') {
            self.pos += 1;
            if matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("batch spec: leading zeros not allowed in JSON numbers".into());
            }
        } else {
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err("batch spec: fractional/exponent numbers are not allowed".into());
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "batch spec: invalid number")?;
        s.parse::<u64>()
            .map_err(|_| format!("batch spec: integer '{s}' overflows u64"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_ledger_core::BABY_BEAR_P;
    use mastercoin_stark::keypair_from_seed;
    use mastercoin_stark::poseidon2::empty_root;
    use mastercoin_stark::NoteTree;

    fn digest_seed(tag: u32) -> StarkDigest {
        StarkDigest([
            tag.wrapping_mul(17).wrapping_add(1) % BABY_BEAR_P,
            tag.wrapping_mul(31).wrapping_add(2) % BABY_BEAR_P,
            tag.wrapping_mul(47).wrapping_add(3) % BABY_BEAR_P,
            tag.wrapping_mul(61).wrapping_add(4) % BABY_BEAR_P,
            tag.wrapping_mul(73).wrapping_add(5) % BABY_BEAR_P,
            tag.wrapping_mul(89).wrapping_add(6) % BABY_BEAR_P,
            tag.wrapping_mul(101).wrapping_add(7) % BABY_BEAR_P,
            tag.wrapping_mul(113).wrapping_add(8) % BABY_BEAR_P,
        ])
    }

    #[test]
    fn taproot_exact_formula_reproduces_design_anchors() {
        // V4: v1 Shield wire 238,958 B -> 60,203 vB reveal.
        assert_eq!(taproot_reveal_vbytes_from_wire(238_958), 60_203);
        assert_eq!(taproot_reveal_vbytes_from_wire(238_820), 60_168);
        // V3: standardness boundary.
        assert_eq!(taproot_reveal_weight(397_235), 399_999);
        assert!(taproot_reveal_weight(397_235) < MAX_STANDARD_TX_WEIGHT);
        assert_eq!(taproot_reveal_weight(397_236), 400_000);
        assert!(taproot_reveal_weight(397_236) >= MAX_STANDARD_TX_WEIGHT);
        // §2.3 analytical Phase 2A (pure transfers, R=1).
        assert_eq!(estimate_taproot_reveal_vbytes(75_114, 1, 1, 0, 0, 0), 19_051);
        assert_eq!(estimate_taproot_reveal_vbytes(88_975, 5, 1, 0, 0, 0), 22_673);
        assert_eq!(estimate_taproot_reveal_vbytes(95_517, 10, 1, 0, 0, 0), 24_489);
        assert_eq!(estimate_taproot_reveal_vbytes(118_544, 100, 1, 0, 0, 0), 33_357);
        // §7 measured P3B2 sizes under the exact formula (the §7
        // printed column used wire*0.252+153; exact is lower).
        assert_eq!(estimate_taproot_reveal_vbytes(84_730, 1, 1, 0, 0, 0), 21_469);
        assert_eq!(estimate_taproot_reveal_vbytes(124_930, 100, 1, 0, 0, 0), 34_963);
        // Wire-length composition: Shield +113, Unshield +41, memo passthrough.
        assert_eq!(batch_wire_len(1_000, 5, 2, 2, 1, 96), 14 + 64 + 1_000 + 680 + 226 + 41 + 96);
    }

    /// Owned setup: one key owns three pre-batch notes
    /// (100k, 50k, 30k) in a tree; returns everything a mixed
    /// batch needs.
    struct OwnedSetup {
        net: LedgerNetwork,
        sk: StarkDigest,
        pk: StarkDigest,
        other_pk: StarkDigest,
        root_empty: [u8; 32],
        root_funded: [u8; 32],
        tree: NoteTree,
        salts: [StarkDigest; 3],
        amounts: [u64; 3],
    }

    fn owned_setup() -> OwnedSetup {
        let net = LedgerNetwork::Regtest;
        let (sk, pk) = keypair_from_seed(net, &[0x42; 32]);
        let (_osk, other_pk) = keypair_from_seed(net, &[0x24; 32]);
        let root_empty = empty_root(net).to_bytes();
        let salts = [digest_seed(500), digest_seed(501), digest_seed(502)];
        let amounts = [100_000u64, 50_000, 30_000];
        let mut tree = NoteTree::new(net);
        for i in 0..3 {
            let cm = OutputNoteWitness { amount: amounts[i], pk_hash: pk, salt: salts[i] }
                .commitment(net, 1);
            tree.push(cm);
        }
        let root_funded = tree.root().to_bytes();
        OwnedSetup { net, sk, pk, other_pk, root_empty, root_funded, tree, salts, amounts }
    }

    fn shield_item(s: &OwnedSetup, tag: u32, amt: u64, acct: [u8; 33]) -> BatchTransferInput {
        BatchTransferInput {
            asset: 1,
            mode: PrivateDeltaMode::Shield,
            delta_amount: amt,
            bound_account: Some(acct),
            merkle_root: s.root_empty,
            witness: TransferWitness {
                inputs: [
                    InputNoteWitness::dummy(s.sk, digest_seed(tag)),
                    InputNoteWitness::dummy(s.sk, digest_seed(tag + 1)),
                ],
                outputs: [
                    OutputNoteWitness { amount: amt - 1, pk_hash: s.pk, salt: digest_seed(tag + 2) },
                    OutputNoteWitness { amount: 1, pk_hash: s.pk, salt: digest_seed(tag + 3) },
                ],
            },
        }
    }

    fn spend_item(
        s: &OwnedSetup,
        note_idx: usize,
        mode: PrivateDeltaMode,
        delta: u64,
        bound: Option<[u8; 33]>,
        out0_amt: u64,
        out0_pk: StarkDigest,
        tag: u32,
    ) -> BatchTransferInput {
        let (bits, sibs) = s.tree.path(note_idx);
        let in_amt = s.amounts[note_idx];
        // Transfer: outputs are (payment, change). Unshield:
        // outputs are (remaining change, 0) and `delta` leaves.
        let (o0, o1) = match mode {
            PrivateDeltaMode::Transfer => (out0_amt, in_amt - out0_amt),
            PrivateDeltaMode::Unshield => (out0_amt, 0u64),
            PrivateDeltaMode::Shield => unreachable!(),
        };
        BatchTransferInput {
            asset: 1,
            mode,
            delta_amount: delta,
            bound_account: bound,
            merkle_root: s.root_funded,
            witness: TransferWitness {
                inputs: [
                    InputNoteWitness {
                        is_dummy: false,
                        amount: in_amt,
                        secret_key: s.sk,
                        salt: s.salts[note_idx],
                        path_bits: bits,
                        siblings: sibs,
                    },
                    InputNoteWitness::dummy(s.sk, digest_seed(tag)),
                ],
                outputs: [
                    OutputNoteWitness { amount: o0, pk_hash: out0_pk, salt: digest_seed(tag + 1) },
                    OutputNoteWitness {
                        amount: o1,
                        pk_hash: s.pk,
                        salt: digest_seed(tag + 2),
                    },
                ],
            },
        }
    }

    #[test]
    fn self_batch_n5_mixed_shield_transfer_unshield_proves_and_verifies() {
        let s = owned_setup();
        let acct: [u8; 33] = [0x02; 33];
        // N=5 mixed: Shield, Transfer, Unshield, Transfer, Shield.
        // Unshield spends note 1 (50k): change 10k, delta 40k.
        let mut unshield = spend_item(&s, 1, PrivateDeltaMode::Unshield, 40_000, Some(acct), 10_000, s.pk, 620);
        unshield.witness.outputs[0].amount = 10_000;
        unshield.witness.outputs[1].amount = 0;
        let items = vec![
            shield_item(&s, 600, 25_000, acct),
            spend_item(&s, 0, PrivateDeltaMode::Transfer, 0, None, 65_536, s.other_pk, 610),
            unshield,
            spend_item(&s, 2, PrivateDeltaMode::Transfer, 0, None, 20_000, s.other_pk, 630),
            shield_item(&s, 640, 10_000, acct),
        ];
        let roots = vec![s.root_empty, s.root_funded];
        let request = SelfBatchBuildRequest::new(s.net, roots.clone(), items, s.sk);
        assert!(request.forbid_foreign_sk, "forbid_foreign_sk must default to true");
        let artifact = build_self_batch(&request).expect("N=5 mixed self-batch must prove");
        assert_eq!(artifact.num_transfers, 5);
        assert_eq!(artifact.shield_count, 2);
        assert_eq!(artifact.transfer_count, 2);
        assert_eq!(artifact.unshield_count, 1);
        assert_eq!(artifact.statements.len(), 5);
        eprintln!(
            "N=5 mixed self-batch: P3B2={} B, wire={} B, reveal={} vB ({} WU, {:.1}% of cap), total={} vB, amortized={:.1} vB/tx, savings vs v1={:.1}x",
            artifact.proof_len(),
            artifact.wire_bytes,
            artifact.reveal_vbytes,
            artifact.reveal_weight,
            artifact.percent_of_standardness_cap(),
            artifact.total_vbytes,
            artifact.amortized_vbytes_per_tx(),
            artifact.savings_vs_v1(),
        );
        assert!(artifact.proof_len() <= MAX_STARK_BATCH_PROOF_BYTES);
        assert!(artifact.reveal_weight < MAX_STANDARD_TX_WEIGHT);
        assert_eq!(
            artifact.reveal_vbytes,
            estimate_taproot_reveal_vbytes(
                artifact.proof_len(),
                5,
                2,
                2,
                1,
                0,
            )
        );
        // Independent verification through the frozen verifier.
        artifact.verify().expect("artifact must verify");
        verify_batch_stark_proof(s.net, &roots, &artifact.statements, &artifact.stark_proof)
            .expect("verify_batch_stark_proof must accept");
        // Batch wire encodes to exactly the estimated length.
        let wire = encode_batch_wire(&artifact, &[]).expect("encode batch wire");
        assert_eq!(wire.len(), artifact.wire_bytes);
        assert_eq!(&wire[0..4], b"MCPT");
        assert_eq!(wire[4], 2);
    }

    #[test]
    fn self_batch_refuses_mainnet_empty_foreign_and_oversized() {
        let s = owned_setup();
        let acct: [u8; 33] = [0x02; 33];
        // Mainnet refused (before proving).
        let (msk, _mpk) = keypair_from_seed(LedgerNetwork::Mainnet, &[0x42; 32]);
        let main_root = empty_root(LedgerNetwork::Mainnet).to_bytes();
        let mut main_setup = owned_setup();
        main_setup.net = LedgerNetwork::Mainnet;
        let main_items = vec![shield_item(&main_setup, 700, 1_000, acct)];
        // Rebuild the shield item under Mainnet hashes.
        let main_item = BatchTransferInput {
            asset: 1,
            mode: PrivateDeltaMode::Shield,
            delta_amount: 1_000,
            bound_account: Some(acct),
            merkle_root: main_root,
            witness: main_items[0].witness.clone(),
        };
        let err = build_self_batch(&SelfBatchBuildRequest::new(
            LedgerNetwork::Mainnet,
            vec![main_root],
            vec![main_item],
            msk,
        ))
        .unwrap_err();
        assert!(err.contains("mainnet refused"), "got: {err}");

        // Empty batch refused.
        let err = build_self_batch(&SelfBatchBuildRequest::new(
            s.net,
            vec![s.root_empty],
            Vec::new(),
            s.sk,
        ))
        .unwrap_err();
        assert!(err.contains("empty batch"), "got: {err}");

        // Foreign-key witness refused under the default invariant.
        let (fsk, _fpk) = keypair_from_seed(s.net, &[0x99; 32]);
        let mut foreign = spend_item(&s, 0, PrivateDeltaMode::Transfer, 0, None, 10_000, s.other_pk, 800);
        foreign.witness.inputs[0].secret_key = fsk;
        let err = build_self_batch(&SelfBatchBuildRequest::new(
            s.net,
            vec![s.root_empty, s.root_funded],
            vec![foreign],
            s.sk,
        ))
        .unwrap_err();
        assert!(err.contains("foreign spending key"), "got: {err}");
        assert!(err.contains("forbid-foreign-sk"), "got: {err}");

        // N > MAX_BATCH_TRANSFERS refused before proving.
        let many: Vec<BatchTransferInput> = (0..(MAX_BATCH_TRANSFERS + 1))
            .map(|i| shield_item(&s, 900 + (i as u32) * 4, 1_000, acct))
            .collect();
        let err = build_self_batch(&SelfBatchBuildRequest::new(
            s.net,
            vec![s.root_empty],
            many,
            s.sk,
        ))
        .unwrap_err();
        assert!(err.contains("MAX_BATCH_TRANSFERS"), "got: {err}");
    }

    #[test]
    fn batch_spec_json_preserves_key_order_recipients_and_rejects_bad_inputs() {
        let net = LedgerNetwork::Regtest;
        let sender = Wallet::generate(net);
        let recipient = Wallet::generate(net);
        let recipient_addr = recipient.private_address();
        let recipient_pk = recipient.stark_keypair().1;
        let recipient_pk_hex = hex::encode(&recipient_pk.to_bytes());
        let recipient_btc = recipient.btc_key().unwrap().compressed_pubkey();
        let recipient_btc_hex = hex::encode(&recipient_btc);
        let sender_pk = sender.stark_keypair().1;
        let sender_btc = sender.btc_key().unwrap().compressed_pubkey();
        assert_ne!(recipient_pk, sender_pk);
        assert_ne!(recipient_btc, sender_btc);

        // (a) Order-independent keys: "amount" before "mode" must never steal the next entry's amount.
        let reordered = format!(
            r#"{{"asset": 31, "entries": [
                {{"amount": 500, "mode": "transfer", "to": "{recipient_addr}"}},
                {{"amount": 999999, "mode": "transfer", "to": "{recipient_pk_hex}"}},
                {{"unshield_to": "{recipient_btc_hex}", "amount": 1234, "mode": "unshield"}},
                {{"mode": "shield", "amount": 777, "to": "{recipient_addr}"}}
            ]}}"#
        );
        let (asset, specs) = parse_batch_spec_json(net, &reordered).expect("valid spec");
        assert_eq!(asset, 31);
        assert_eq!(specs.len(), 4);
        assert_eq!(specs[0].mode, PrivateDeltaMode::Transfer);
        assert_eq!(specs[0].amount, 500);
        assert_eq!(specs[0].asset, 31);
        assert_eq!(specs[0].to_pk, Some(recipient_pk));
        assert_eq!(specs[1].mode, PrivateDeltaMode::Transfer);
        assert_eq!(specs[1].amount, 999_999);
        assert_eq!(specs[1].to_pk, Some(recipient_pk));
        assert_eq!(specs[2].mode, PrivateDeltaMode::Unshield);
        assert_eq!(specs[2].amount, 1_234);
        assert_eq!(specs[2].unshield_to, Some(recipient_btc));
        assert_eq!(specs[3].mode, PrivateDeltaMode::Shield);
        assert_eq!(specs[3].amount, 777);
        assert_eq!(specs[3].to_pk, Some(recipient_pk));

        // (b) Verify recipients are respected in build_self_batch_request (never redirected to self).
        let req = sender
            .build_self_batch_request(&[specs[3].clone()])
            .expect("shield to recipient");
        assert_eq!(req.items[0].witness.outputs[0].pk_hash, recipient_pk);
        assert_ne!(req.items[0].witness.outputs[0].pk_hash, sender_pk);

        // Cross-network private address must be rejected.
        let signet_addr = Wallet::generate(LedgerNetwork::Signet).private_address();
        let bad_net = format!(r#"[{{"mode":"transfer","amount":100,"to":"{signet_addr}"}}]"#);
        assert!(parse_batch_spec_json(net, &bad_net).is_err());

        // Mismatched recipient fields fail closed.
        let to_on_unshield = format!(r#"[{{"mode":"unshield","amount":100,"to":"{recipient_addr}"}}]"#);
        assert!(parse_batch_spec_json(net, &to_on_unshield).is_err());
        let unshield_on_xfer =
            format!(r#"[{{"mode":"transfer","amount":100,"unshield_to":"{recipient_btc_hex}"}}]"#);
        assert!(parse_batch_spec_json(net, &unshield_on_xfer).is_err());

        // Unknown / duplicate keys and trailing junk fail closed.
        assert!(parse_batch_spec_json(net, r#"[{"mode":"shield","amount":10,"bogus":1}]"#).is_err());
        assert!(parse_batch_spec_json(net, r#"[{"mode":"shield","amount":10,"amount":20}]"#).is_err());
        assert!(parse_batch_spec_json(net, r#"[{"mode":"shield","amount":10}] trailing"#).is_err());

        // (c) asset > u32::MAX must be rejected (no silent truncation to asset 1).
        let big_asset = r#"{"asset": 4294967297, "entries": [{"mode": "shield", "amount": 100}]}"#;
        let err = parse_batch_spec_json(net, big_asset).unwrap_err();
        assert!(err.contains("u32::MAX"), "got: {err}");
        let big_entry_asset = r#"[{"mode": "shield", "amount": 100, "asset": 4294967297}]"#;
        assert!(parse_batch_spec_json(net, big_entry_asset).is_err());

        // (d) --batch-size cap fails closed before any Vec allocation (including usize::MAX).
        assert!(validate_batch_size(0).is_err());
        assert_eq!(validate_batch_size(1).unwrap(), 1);
        assert_eq!(validate_batch_size(MAX_BATCH_TRANSFERS).unwrap(), MAX_BATCH_TRANSFERS);
        let err = validate_batch_size(MAX_BATCH_TRANSFERS + 1).unwrap_err();
        assert!(err.contains("MAX_BATCH_TRANSFERS"), "got: {err}");
        assert!(validate_batch_size(usize::MAX).is_err());
    }
}
