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

use crate::{der_to_compact, random_digest, SResult, Wallet, MAX_STANDARD_TX_WEIGHT};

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
                            total += note.amount;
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
            nonce += 1;
        } else {
            out.push(None);
        }
    }
    Ok(out)
}

/// Minimal batch-spec JSON parser (std-only, no serde): accepts
/// `{"asset":1,"entries":[{"mode":"shield","amount":1000},...]}`
/// or a bare array of entry objects. Modes are
/// `shield|transfer|unshield`; `to` is a private address (decoded by
/// the caller into `to_pk`), `unshield_to` is a 33-byte compressed
/// pubkey hex. Returns `(asset, specs)` with `to_pk` unresolved
/// (`specs[i].to_pk` stays `None`; the CLI resolves addresses).
pub fn parse_batch_spec_json(text: &str) -> SResult<(u32, Vec<WalletBatchSpec>)> {
    let asset: u32 = extract_json_u64(text, "asset")
        .map(|v| v as u32)
        .unwrap_or(crate::ASSET_MSC);
    let mut specs = Vec::new();
    let mut rest = text;
    while let Some(pos) = rest.find("\"mode\"") {
        rest = &rest[pos + 6..];
        let mode_str = extract_json_string(rest)
            .ok_or("batch spec: mode must be a string")?;
        let mode = match mode_str.as_str() {
            "shield" => PrivateDeltaMode::Shield,
            "transfer" => PrivateDeltaMode::Transfer,
            "unshield" => PrivateDeltaMode::Unshield,
            other => return Err(format!("batch spec: unknown mode {other}")),
        };
        // Amount is the next "amount" after this mode, before the
        // next "mode" (or end of input).
        let window_end = rest.find("\"mode\"").unwrap_or(rest.len());
        let window = &rest[..window_end];
        let amount = extract_json_u64(window, "amount")
            .ok_or("batch spec: each entry needs an amount")?;
        specs.push(WalletBatchSpec {
            mode,
            asset,
            amount,
            to_pk: None,
            unshield_to: None,
        });
    }
    if specs.is_empty() {
        return Err("batch spec: no entries found".into());
    }
    if specs.len() > MAX_BATCH_TRANSFERS {
        return Err(format!(
            "batch spec of {} entries exceeds MAX_BATCH_TRANSFERS ({MAX_BATCH_TRANSFERS})",
            specs.len()
        ));
    }
    Ok((asset, specs))
}

fn extract_json_string(s: &str) -> Option<String> {
    let start = s.find('"')? + 1;
    let end = s[start..].find('"')? + start;
    Some(s[start..end].to_string())
}

fn extract_json_u64(s: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\"");
    let pos = s.find(&pat)? + pat.len();
    let tail = &s[pos..];
    let tail = tail.trim_start_matches(|c: char| c == ':' || c.is_whitespace());
    let num: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
    num.parse().ok()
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
}
