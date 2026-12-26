//! 48-byte pool-bound `MSC1` BIP-125 RBF epoch-anchor transaction builder (`~169 vB` P2WPKH /
//! `170 vB` P2TR) and zero-block-storage SPV block-header + Merkle inclusion proof verifier
//! (`R4` hash-by-default light-client settlement court).
//!
//! Matches `mastercoin_shielded::wal::{checkpoint_pool_tag, encode_checkpoint_opreturn}` (M4.1)
//! byte-for-byte without touching any `MIRRORED` shielded file or introducing any replay store.

use mastercoin_wire::dust::get_dust_threshold;
use mastercoin_wire::hash::{hash160, sha256, sha256d};
use mastercoin_wire::script::{
    is_unspendable, p2pkh_script_pubkey, p2sh_p2wpkh_redeem_script, p2sh_script_pubkey,
    p2tr_script_pubkey, p2wpkh_script_pubkey, MAX_OP_RETURN_RELAY, MSC1_CHECKPOINT_MARKER,
    OP_RETURN,
};
use mastercoin_wire::tx::{Transaction, TxIn, TxOut, MAX_MONEY_SATS};
use mastercoin_wire::vsize::{estimate_vsize, fee_sats, output_size_for_script, InputType};
use mastercoin_wire::{Address, Network};

use crate::builder::{BuiltTransaction, SpendingKind, UtxoInput};
use crate::quantum_hygiene::{enforce_builder_quantum_hygiene, QuantumHygienePolicy};
use crate::sighash::{
    sign_p2pkh_input, sign_p2sh_p2wpkh_input, sign_p2tr_keypath_input, sign_p2wpkh_input, PrevOut,
};

/// M4.1 pool-bound `MSC1` payload size: `"MSC1"(4) || pool_tag(8) || epoch_u32_be(4) || state_root(32)`.
pub const POOL_CHECKPOINT_PAYLOAD_LEN: usize = 48;

/// Exact canonical `OP_RETURN` scriptPubKey length for a 48-byte `MSC1` payload (`0x6a || 0x30 || 48B`).
pub const POOL_CHECKPOINT_SCRIPT_LEN: usize = 50;

/// BIP-125 opt-in Replace-By-Fee sequence (`< 0xffff_fffe`), preserving `nLockTime` anti-fee-sniping.
pub const RBF_SEQUENCE: u32 = 0xffff_fffd;

/// Consensus `LOCKTIME_THRESHOLD` separating block-height locktimes (`< 500_000_000`) from Unix timestamps.
pub const LOCKTIME_HEIGHT_THRESHOLD: u32 = 500_000_000;

/// Upper bound on sponsor funding inputs in a single epoch anchor transaction (`SECURITY-CHECKLIST.md` Rule B.8).
pub const MAX_ANCHOR_SPONSOR_INPUTS: usize = 64;

/// Maximum Merkle inclusion proof depth accepted from untrusted proxy/peer responses (`2^32` txs/block ceiling).
pub const MAX_SPV_MERKLE_DEPTH: usize = 32;

/// Maximum contiguous 80-byte Bitcoin block headers verified in one SPV anchor call (`Rule B.8`).
pub const MAX_SPV_HEADER_CHAIN_LEN: usize = 4096;

/// Truncated 8-byte pool tag: `SHA256("Mastercoin:CheckpointPoolTag:v1" || pool_id)[..8]`.
///
/// Byte-for-byte identical to `mastercoin_shielded::wal::checkpoint_pool_tag`.
pub fn checkpoint_pool_tag(pool_id: &[u8; 32]) -> [u8; 8] {
    let mut buf = [0u8; 31 + 32];
    buf[..31].copy_from_slice(b"Mastercoin:CheckpointPoolTag:v1");
    buf[31..].copy_from_slice(pool_id);
    let digest = sha256(&buf);
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&digest[..8]);
    tag
}

/// Encode the 48-byte M4.1 pool-bound `MSC1` checkpoint payload:
/// `"MSC1" (4 B) || pool_tag (8 B) || epoch (u32 BE, 4 B) || state_root (32 B)`.
pub fn encode_pool_checkpoint_payload(
    pool_id: &[u8; 32],
    epoch: u32,
    state_root: &[u8; 32],
) -> [u8; POOL_CHECKPOINT_PAYLOAD_LEN] {
    let mut out = [0u8; POOL_CHECKPOINT_PAYLOAD_LEN];
    out[0..4].copy_from_slice(&MSC1_CHECKPOINT_MARKER);
    out[4..12].copy_from_slice(&checkpoint_pool_tag(pool_id));
    out[12..16].copy_from_slice(&epoch.to_be_bytes());
    out[16..48].copy_from_slice(state_root);
    out
}

/// Build the exact 50-byte canonical minimal-push `OP_RETURN` scriptPubKey for a 48-byte `MSC1` anchor.
pub fn pool_checkpoint_opreturn_script(
    pool_id: &[u8; 32],
    epoch: u32,
    state_root: &[u8; 32],
) -> Vec<u8> {
    let payload = encode_pool_checkpoint_payload(pool_id, epoch, state_root);
    let mut script = Vec::with_capacity(POOL_CHECKPOINT_SCRIPT_LEN);
    script.push(OP_RETURN);
    script.push(POOL_CHECKPOINT_PAYLOAD_LEN as u8); // exact minimal push opcode 0x30 (48 bytes)
    script.extend_from_slice(&payload);
    assert_eq!(script.len(), POOL_CHECKPOINT_SCRIPT_LEN);
    assert!(script.len() <= MAX_OP_RETURN_RELAY);
    script
}

/// Decode a 50-byte canonical pool-bound `MSC1` `OP_RETURN` scriptPubKey into
/// `(pool_tag, epoch, state_root)`.
///
/// Enforces exact minimal push encoding (`0x6a 0x30 <48B>`, `SECURITY-CHECKLIST.md` Rule B.11):
/// non-minimal `OP_PUSHDATA1 0x30`, `OP_PUSHDATA2`, multi-push splits, trailing opcodes, and
/// legacy 40-byte un-pooled `MSC1` scripts are rejected fail-closed.
pub fn decode_pool_checkpoint_opreturn_script(
    script: &[u8],
) -> Result<([u8; 8], u32, [u8; 32]), String> {
    if script.len() != POOL_CHECKPOINT_SCRIPT_LEN {
        return Err(format!(
            "pool MSC1 anchor script must be exactly {} bytes (canonical 0x6a 0x30 <48B>), got {}",
            POOL_CHECKPOINT_SCRIPT_LEN,
            script.len()
        ));
    }
    if script[0] != OP_RETURN || script[1] != (POOL_CHECKPOINT_PAYLOAD_LEN as u8) {
        return Err(
            "pool MSC1 anchor script violates canonical minimal push encoding (expected 0x6a 0x30)"
                .to_string(),
        );
    }
    let payload = &script[2..POOL_CHECKPOINT_SCRIPT_LEN];
    if payload[0..4] != MSC1_CHECKPOINT_MARKER {
        return Err("pool MSC1 anchor payload is missing MSC1 magic".to_string());
    }
    let mut pool_tag = [0u8; 8];
    pool_tag.copy_from_slice(&payload[4..12]);
    let epoch = u32::from_be_bytes([payload[12], payload[13], payload[14], payload[15]]);
    let mut state_root = [0u8; 32];
    state_root.copy_from_slice(&payload[16..48]);
    Ok((pool_tag, epoch, state_root))
}

/// Request parameters for assembling (and optionally offline-signing) a BIP-125 RBF-enabled
/// 48-byte pool-bound `MSC1` L1 epoch anchor transaction (`169 vB` P2WPKH / `170 vB` P2TR).
#[derive(Debug, Clone)]
pub struct BuildPoolAnchorRequest {
    /// Expected Bitcoin network; bound and checked against `change_address` and signing keys (`Rule B.7`).
    pub expected_network: Network,
    /// 32-byte canonical shielded pool identifier (must be non-zero).
    pub pool_id: [u8; 32],
    /// Monotonic pool epoch committed by this anchor.
    pub epoch: u32,
    /// 32-byte cumulative `ShieldedPoolState::state_root()` (must be non-zero).
    pub state_root: [u8; 32],
    /// Sponsor / relayer BTC funding UTXOs (`1..=MAX_ANCHOR_SPONSOR_INPUTS`).
    pub sponsor_inputs: Vec<UtxoInput>,
    /// Change destination (quantum-ratcheted hashed-at-rest address under `StrictAtRest`).
    pub change_address: Address,
    /// Fee rate in `sat/vB` (`>= 1`).
    pub fee_rate_sat_vb: u64,
    /// Relay dust floor in `sat/kvB` (e.g. `DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB = 3_000`).
    pub min_relay_fee_sat_kvb: u64,
    /// Block-height `nLockTime` (`< LOCKTIME_HEIGHT_THRESHOLD`, `0` if disabled).
    pub anti_fee_sniping_height: u32,
    /// Quantum-hygiene guard (`QuantumHygienePolicy::StrictAtRest` for production sponsor ratchets).
    pub hygiene_policy: QuantumHygienePolicy,
}

fn derive_anchor_prevouts(inputs: &[UtxoInput]) -> Result<Vec<PrevOut>, String> {
    let mut prevouts = Vec::with_capacity(inputs.len());
    for (idx, u) in inputs.iter().enumerate() {
        let sk = u.secret_key.as_ref().ok_or_else(|| {
            format!(
                "BIP-341 Taproot signing requires scriptPubKey/key for all inputs (input {} has no secret_key)",
                idx
            )
        })?;
        let spk = match u.kind {
            SpendingKind::P2pkh => p2pkh_script_pubkey(&hash160(&sk.sec1_pubkey_bytes())),
            SpendingKind::P2shP2wpkh => {
                if !sk.compressed {
                    return Err("P2SH-P2WPKH requires compressed secret key".to_string());
                }
                let redeem = p2sh_p2wpkh_redeem_script(&hash160(&sk.compressed_pubkey()));
                p2sh_script_pubkey(&hash160(&redeem))
            }
            SpendingKind::P2wpkh => {
                if !sk.compressed {
                    return Err("P2WPKH requires compressed secret key".to_string());
                }
                p2wpkh_script_pubkey(&hash160(&sk.compressed_pubkey()))
            }
            SpendingKind::P2tr => {
                if !sk.compressed {
                    return Err("P2TR requires compressed secret key".to_string());
                }
                p2tr_script_pubkey(&sk.taproot_output_xonly())
            }
        };
        prevouts.push(PrevOut {
            value_sats: u.value_sats,
            script_pubkey: spk,
        });
    }
    Ok(prevouts)
}

/// Assemble (and optionally offline-sign) a 48-byte pool-bound `MSC1` L1 epoch anchor transaction
/// with BIP-125 opt-in RBF (`nSequence = 0xffff_fffd`) set prior to sighash signing.
pub fn build_pool_checkpoint_tx_rbf(
    req: &BuildPoolAnchorRequest,
) -> Result<BuiltTransaction, String> {
    if req.pool_id == [0u8; 32] {
        return Err("pool_id must not be all-zero".to_string());
    }
    if req.state_root == [0u8; 32] {
        return Err("state_root must not be all-zero".to_string());
    }
    if req.sponsor_inputs.is_empty() {
        return Err("at least one sponsor UTXO is required".to_string());
    }
    if req.sponsor_inputs.len() > MAX_ANCHOR_SPONSOR_INPUTS {
        return Err(format!(
            "sponsor_inputs count {} exceeds MAX_ANCHOR_SPONSOR_INPUTS ({})",
            req.sponsor_inputs.len(),
            MAX_ANCHOR_SPONSOR_INPUTS
        ));
    }
    if req.fee_rate_sat_vb == 0 {
        return Err("fee_rate_sat_vb must be >= 1".to_string());
    }
    if req.anti_fee_sniping_height >= LOCKTIME_HEIGHT_THRESHOLD {
        return Err(format!(
            "anti_fee_sniping_height {} must be a block height (< {})",
            req.anti_fee_sniping_height, LOCKTIME_HEIGHT_THRESHOLD
        ));
    }
    if req.change_address.network != req.expected_network {
        return Err(format!(
            "change_address network {:?} does not match expected_network {:?}",
            req.change_address.network, req.expected_network
        ));
    }

    let change_spk = req.change_address.script_pubkey();
    if change_spk.is_empty() || is_unspendable(&change_spk) {
        return Err("change_address scriptPubKey must be spendable".to_string());
    }

    for (idx, inp) in req.sponsor_inputs.iter().enumerate() {
        if inp.value_sats == 0 || inp.value_sats > MAX_MONEY_SATS {
            return Err(format!(
                "sponsor_inputs[{}] value_sats {} out of valid range 1..=MAX_MONEY",
                idx, inp.value_sats
            ));
        }
        if let Some(ref sk) = inp.secret_key {
            if sk.network.wif_version() != req.expected_network.wif_version() {
                return Err(format!(
                    "sponsor_inputs[{}] signing key network {:?} conflicts with expected_network {:?}",
                    idx, sk.network, req.expected_network
                ));
            }
        }
    }

    enforce_builder_quantum_hygiene(
        req.hygiene_policy,
        &req.sponsor_inputs,
        &[],
        &[],
        &req.change_address,
    )?;

    let payload = encode_pool_checkpoint_payload(&req.pool_id, req.epoch, &req.state_root);
    let op_return_script = pool_checkpoint_opreturn_script(&req.pool_id, req.epoch, &req.state_root);

    let total_in: u64 = req
        .sponsor_inputs
        .iter()
        .try_fold(0u64, |acc, u| acc.checked_add(u.value_sats))
        .ok_or_else(|| "sponsor input value overflow".to_string())?;
    if total_in > MAX_MONEY_SATS {
        return Err(format!(
            "total sponsor input value {} sat exceeds MAX_MONEY",
            total_in
        ));
    }

    let input_types: Vec<InputType> = req
        .sponsor_inputs
        .iter()
        .map(|u| u.kind.to_vsize_input_type())
        .collect();

    let op_ret_out_size = output_size_for_script(op_return_script.len());
    let change_out_size = output_size_for_script(change_spk.len());
    let min_change_dust = get_dust_threshold(&change_spk, req.min_relay_fee_sat_kvb);

    let base_out_sizes = [op_ret_out_size];
    let with_change_sizes = [op_ret_out_size, change_out_size];

    let vsize_with_change =
        estimate_vsize(&input_types, &with_change_sizes).map_err(|e| e.to_string())?;
    let fee_with_change = fee_sats(vsize_with_change, req.fee_rate_sat_vb);

    let (outputs, change_sats, actual_fee, modeled_vsize) = if total_in
        >= fee_with_change
            .checked_add(min_change_dust)
            .ok_or_else(|| "fee + dust overflow".to_string())?
    {
        let change = total_in - fee_with_change;
        (
            vec![
                TxOut {
                    value: 0,
                    script_pubkey: op_return_script,
                },
                TxOut {
                    value: change,
                    script_pubkey: change_spk,
                },
            ],
            change,
            fee_with_change,
            vsize_with_change,
        )
    } else {
        let vsize_no_change =
            estimate_vsize(&input_types, &base_out_sizes).map_err(|e| e.to_string())?;
        let min_fee_no_change = fee_sats(vsize_no_change, req.fee_rate_sat_vb);
        if total_in < min_fee_no_change {
            return Err(format!(
                "insufficient sponsor funds for pool MSC1 anchor: total_in={} sat, required={} sat (at {} sat/vB for {} vB)",
                total_in, min_fee_no_change, req.fee_rate_sat_vb, vsize_no_change
            ));
        }
        (
            vec![TxOut {
                value: 0,
                script_pubkey: op_return_script,
            }],
            0,
            total_in,
            vsize_no_change,
        )
    };

    let mut tx = Transaction {
        version: 2,
        inputs: req
            .sponsor_inputs
            .iter()
            .map(|u| TxIn {
                previous_output: u.outpoint.clone(),
                script_sig: Vec::new(),
                sequence: RBF_SEQUENCE,
                witness: Vec::new(),
            })
            .collect(),
        outputs,
        lock_time: req.anti_fee_sniping_height,
    };

    let has_signed_p2tr = req
        .sponsor_inputs
        .iter()
        .any(|u| u.kind == SpendingKind::P2tr && u.secret_key.is_some());
    let prevouts = if has_signed_p2tr {
        Some(derive_anchor_prevouts(&req.sponsor_inputs)?)
    } else {
        None
    };

    let mut signed_count = 0usize;
    for (idx, u) in req.sponsor_inputs.iter().enumerate() {
        if let Some(ref sk) = u.secret_key {
            match u.kind {
                SpendingKind::P2shP2wpkh => {
                    sign_p2sh_p2wpkh_input(&mut tx, idx, u.value_sats, sk)?;
                }
                SpendingKind::P2pkh => {
                    sign_p2pkh_input(&mut tx, idx, sk)?;
                }
                SpendingKind::P2wpkh => {
                    sign_p2wpkh_input(&mut tx, idx, u.value_sats, sk)?;
                }
                SpendingKind::P2tr => {
                    sign_p2tr_keypath_input(&mut tx, idx, prevouts.as_ref().unwrap(), sk)?;
                }
            }
            signed_count += 1;
        }
    }

    let signed = signed_count == req.sponsor_inputs.len();
    let actual_vsize = tx.vsize();

    Ok(BuiltTransaction {
        tx,
        payload_hex: mastercoin_wire::hex::encode(&payload),
        signed,
        reference_sats: 0,
        change_sats,
        fee_sats: actual_fee,
        modeled_vsize,
        actual_vsize,
    })
}

/// Standard 80-byte Bitcoin block header used by zero-block-storage light clients to verify
/// `MSC1` L1 epoch anchor inclusion without trusting `mastercoin-proxy` or pool operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpvBlockHeader {
    pub raw: [u8; 80],
}

impl SpvBlockHeader {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != 80 {
            return Err(format!(
                "Bitcoin block header must be exactly 80 bytes, got {}",
                bytes.len()
            ));
        }
        let mut raw = [0u8; 80];
        raw.copy_from_slice(bytes);
        Ok(Self { raw })
    }

    /// Assemble an 80-byte Bitcoin block header from standard consensus fields.
    pub fn from_fields(
        version: i32,
        prev_block_le: [u8; 32],
        merkle_root_le: [u8; 32],
        timestamp: u32,
        bits: u32,
        nonce: u32,
    ) -> Self {
        let mut raw = [0u8; 80];
        raw[0..4].copy_from_slice(&version.to_le_bytes());
        raw[4..36].copy_from_slice(&prev_block_le);
        raw[36..68].copy_from_slice(&merkle_root_le);
        raw[68..72].copy_from_slice(&timestamp.to_le_bytes());
        raw[72..76].copy_from_slice(&bits.to_le_bytes());
        raw[76..80].copy_from_slice(&nonce.to_le_bytes());
        Self { raw }
    }

    /// Internal little-endian `prev_block` hash (`bytes[4..36]`).
    pub fn prev_block_le(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(&self.raw[4..36]);
        out
    }

    /// Internal little-endian `merkle_root` (`bytes[36..68]`).
    pub fn merkle_root_le(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(&self.raw[36..68]);
        out
    }

    /// Compact difficulty target `nBits` (`bytes[72..76]`, little-endian `u32`).
    pub fn bits(&self) -> u32 {
        u32::from_le_bytes([self.raw[72], self.raw[73], self.raw[74], self.raw[75]])
    }

    /// Internal little-endian block hash `sha256d(header_80)`.
    pub fn block_hash_le(&self) -> [u8; 32] {
        sha256d(&self.raw)
    }

    /// Verify `sha256d(header_80) <= compact_target(nBits)` (`arith_uint256::SetCompact` rules).
    pub fn verify_pow(&self) -> Result<[u8; 32], String> {
        let target_be = compact_bits_to_target_be(self.bits())?;
        let hash_le = self.block_hash_le();
        let mut hash_be = hash_le;
        hash_be.reverse();
        if hash_be > target_be {
            return Err("SPV block header fails proof-of-work target (hash > nBits target)".to_string());
        }
        Ok(hash_le)
    }
}

/// Decode Bitcoin compact `nBits` into a 32-byte big-endian target, rejecting negative, zero,
/// and overflowing encodings identically to Bitcoin Core `arith_uint256::SetCompact`.
pub fn compact_bits_to_target_be(bits: u32) -> Result<[u8; 32], String> {
    let size = ((bits >> 24) & 0xff) as usize;
    let mantissa = bits & 0x007f_ffff;
    if mantissa == 0 {
        return Err("invalid nBits compact target: zero mantissa".to_string());
    }
    if (bits & 0x0080_0000) != 0 {
        return Err("invalid nBits compact target: negative sign bit set".to_string());
    }
    if size > 34 || (mantissa > 0xff && size > 33) || (mantissa > 0xffff && size > 32) {
        return Err("invalid nBits compact target: 256-bit overflow".to_string());
    }

    let mut target_be = [0u8; 32];
    let b2 = ((mantissa >> 16) & 0xff) as u8;
    let b1 = ((mantissa >> 8) & 0xff) as u8;
    let b0 = (mantissa & 0xff) as u8;

    if size >= 1 && (size - 1) < 32 {
        target_be[32 - size] = b2;
    }
    if size >= 2 && (size - 2) < 32 {
        target_be[33 - size] = b1;
    }
    if size >= 3 && (size - 3) < 32 {
        target_be[34 - size] = b0;
    }
    if target_be == [0u8; 32] {
        return Err("invalid nBits compact target: underflows to zero".to_string());
    }
    Ok(target_be)
}

/// Single sibling step in a Bitcoin transaction Merkle inclusion branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MerkleProofStep {
    /// 32-byte internal-order sibling hash at this tree level.
    pub sibling_le: [u8; 32],
    /// `true` if `sibling_le` sits to the right of the running hash (`H(cur || sibling)`),
    /// `false` if to the left (`H(sibling || cur)`).
    pub sibling_is_right: bool,
}

/// Verified SPV proof result for a 48-byte pool-bound `MSC1` L1 epoch anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedPoolAnchor {
    pub pool_tag: [u8; 8],
    pub epoch: u32,
    pub state_root: [u8; 32],
    pub anchor_txid_le: [u8; 32],
    pub anchor_block_hash_le: [u8; 32],
    pub confirmations: usize,
}

/// Verify an `MSC1` L1 epoch anchor transaction against a contiguous chain of 80-byte Bitcoin
/// block headers (`header_chain[0]` = anchor confirmation block, `header_chain[1..]` = child
/// headers building cumulative confirmations).
///
/// Enforces:
/// 1. Bounded untrusted counts (`MAX_SPV_MERKLE_DEPTH`, `MAX_SPV_HEADER_CHAIN_LEN`, `Rule B.8`).
/// 2. Valid `sha256d <= nBits` PoW on every header and contiguous `prev_block` linkage.
/// 3. Exact Merkle branch inclusion of `anchor_tx.txid_bytes()` into `header_chain[0].merkle_root_le()`,
///    rejecting duplicate-sibling malleability (`cur == step.sibling_le`, CVE-2012-2459).
/// 4. Exactly one canonical 50-byte `0x6a 0x30 "MSC1"...` output with `value == 0` matching
///    `checkpoint_pool_tag(expected_pool_id)` and non-zero `state_root` (`Rules B.6, B.11`).
pub fn verify_spv_pool_anchor(
    anchor_tx: &Transaction,
    merkle_branch: &[MerkleProofStep],
    header_chain: &[SpvBlockHeader],
    expected_pool_id: &[u8; 32],
    min_confirmations: usize,
) -> Result<VerifiedPoolAnchor, String> {
    if *expected_pool_id == [0u8; 32] {
        return Err("expected_pool_id must not be all-zero".to_string());
    }
    if min_confirmations == 0 {
        return Err("min_confirmations must be >= 1".to_string());
    }
    if merkle_branch.len() > MAX_SPV_MERKLE_DEPTH {
        return Err(format!(
            "merkle_branch depth {} exceeds MAX_SPV_MERKLE_DEPTH ({})",
            merkle_branch.len(),
            MAX_SPV_MERKLE_DEPTH
        ));
    }
    if header_chain.is_empty() || header_chain.len() > MAX_SPV_HEADER_CHAIN_LEN {
        return Err(format!(
            "header_chain length {} must be in 1..={}",
            header_chain.len(),
            MAX_SPV_HEADER_CHAIN_LEN
        ));
    }
    if header_chain.len() < min_confirmations {
        return Err(format!(
            "insufficient SPV confirmations: got {}, required {}",
            header_chain.len(),
            min_confirmations
        ));
    }
    if anchor_tx.inputs.is_empty() || anchor_tx.outputs.is_empty() {
        return Err("anchor_tx must have non-empty inputs and outputs".to_string());
    }

    let mut prev_hash = header_chain[0].verify_pow()?;
    let anchor_block_hash_le = prev_hash;
    for (idx, hdr) in header_chain.iter().enumerate().skip(1) {
        if hdr.prev_block_le() != prev_hash {
            return Err(format!(
                "broken SPV header chain link at depth {}: prev_block mismatch",
                idx
            ));
        }
        prev_hash = hdr.verify_pow()?;
    }

    let anchor_txid_le = anchor_tx.txid_bytes();
    let mut cur = anchor_txid_le;
    for (depth, step) in merkle_branch.iter().enumerate() {
        if cur == step.sibling_le {
            return Err(format!(
                "duplicate Merkle sibling hash at depth {} refused (CVE-2012-2459 protection)",
                depth
            ));
        }
        let mut pair = [0u8; 64];
        if step.sibling_is_right {
            pair[..32].copy_from_slice(&cur);
            pair[32..].copy_from_slice(&step.sibling_le);
        } else {
            pair[..32].copy_from_slice(&step.sibling_le);
            pair[32..].copy_from_slice(&cur);
        }
        cur = sha256d(&pair);
    }
    if cur != header_chain[0].merkle_root_le() {
        return Err("SPV Merkle inclusion proof does not match block header merkle_root".to_string());
    }

    let expected_tag = checkpoint_pool_tag(expected_pool_id);
    let mut decoded_anchor: Option<([u8; 8], u32, [u8; 32])> = None;

    for (vout_idx, txo) in anchor_tx.outputs.iter().enumerate() {
        if txo.script_pubkey.first() == Some(&OP_RETURN) {
            // Check whether this OP_RETURN carries or claims an MSC1 marker anywhere in bytes 2..10
            let looks_like_msc1 = txo
                .script_pubkey
                .windows(4)
                .take(8)
                .any(|w| w == MSC1_CHECKPOINT_MARKER);
            if looks_like_msc1 {
                if txo.value != 0 {
                    return Err(format!(
                        "MSC1 anchor vout[{}] must have 0 sat value, got {}",
                        vout_idx, txo.value
                    ));
                }
                let parsed = decode_pool_checkpoint_opreturn_script(&txo.script_pubkey)?;
                if decoded_anchor.is_some() {
                    return Err(
                        "equivocating anchor transaction carries multiple MSC1 outputs".to_string(),
                    );
                }
                decoded_anchor = Some(parsed);
            }
        }
    }

    let (pool_tag, epoch, state_root) = decoded_anchor
        .ok_or_else(|| "anchor transaction contains no canonical 48-byte MSC1 output".to_string())?;
    if pool_tag != expected_tag {
        return Err("MSC1 anchor pool_tag does not match expected_pool_id".to_string());
    }
    if state_root == [0u8; 32] {
        return Err("MSC1 anchor state_root must not be all-zero".to_string());
    }

    Ok(VerifiedPoolAnchor {
        pool_tag,
        epoch,
        state_root,
        anchor_txid_le,
        anchor_block_hash_le,
        confirmations: header_chain.len(),
    })
}
