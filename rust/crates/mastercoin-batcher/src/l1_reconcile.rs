//! Automatic Bitcoin L1 `MCPT` Nullifier Ingestion & Reorg-Safe Reconciliation.
//!
//! Scans confirmed Bitcoin L1 blocks through [`ConfirmedChainView`] (backed by
//! [`RpcChainView`] against `omnicored` or any deterministic mock chain in tests),
//! extracts canonical Taproot `MCPT` private-transfer carriers matching
//! `src/omnicore/privatetransfer.cpp` byte-for-byte, **cryptographically verifies
//! every carrier's Plonky3 STARK proof** before trusting any nullifier, and produces
//! an immutable [`L1ReconcileBatch`] for [`crate::ZeroFeeSequencer::apply_l1_reconcile_batch`].
//!
//! Security properties:
//! - **Anti-DoS / anti-poisoning:** unproved or malformed `MCPT` Taproot witness
//!   envelopes posted on Bitcoin L1 are silently ignored — only a genuinely
//!   Plonky3-STARK-verified `PrivateTransfer` on the matching `LedgerNetwork` can
//!   ever mark a nullifier spent via L1 reconciliation.
//! - **Exact C++ carrier parity:** matches `HasCanonicalPrivateTransferWitness` +
//!   `ExtractPrivateTransferWire` in `src/omnicore/privatetransfer.cpp` (exact
//!   3-item witness `[sig(64B), leaf, control(33B)]`, leaf version `0xc0`, minimal
//!   520-byte pushes inside `OP_0 OP_IF ... OP_ENDIF <32B xonly> OP_CHECKSIG`,
//!   `control[1..33] == xonly`, `MAX_MCPT_WIRE_BYTES = 262_144 + 512 + 1024`).
//! - **Reorg detection & monotonic nullifiers:** verifies the previous reconciled
//!   block hash before advancing and fails closed with [`L1ReconcileError::ReorgDetected`]
//!   if the chain reorganized; previously ingested L1 nullifiers are never un-spent.
//! - **Off-lock execution:** all RPC I/O, block Merkle verification, and Plonky3
//!   STARK verification execute outside `Mutex<ZeroFeeSequencer>`.

use mastercoin_consensus_ffi::wire;
use mastercoin_ledger_core::{LedgerNetwork, PrivateProofVerifier};
use mastercoin_shielded::exit_l1::{parse_block, ConfirmedChainView};
use mastercoin_stark::Plonky3PrivateVerifier;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::tx::Transaction;

/// Matches `MAX_MCPT_WIRE_BYTES` in `src/omnicore/privatetransfer.cpp`.
pub const MAX_MCPT_WIRE_BYTES: usize = 262_144 + 512 + 1_024;
/// Matches `SLICE_BYTES` in `src/omnicore/privatetransfer.cpp` (Bitcoin 520-byte push limit).
pub const MCPT_SLICE_BYTES: usize = 520;
/// Hard cap on blocks scanned in a single reconciliation pass (bounds per-poll latency/memory).
pub const MAX_L1_SCAN_BLOCKS_PER_PASS: u32 = 256;
/// Default minimum confirmations required before an L1 `MCPT` transfer is ingested.
pub const DEFAULT_L1_MIN_CONFIRMATIONS: u32 = 6;
/// Hard cap on persisted L1-ingested nullifier records in a sequencer snapshot.
pub const MAX_L1_INGESTED_NULLIFIERS: usize = 1_000_000;
/// Hard cap on persisted L1 conflict records in a sequencer snapshot.
pub const MAX_L1_CONFLICTS: usize = 65_536;

/// One STARK-verified confirmed L1 `MCPT` transaction extracted from a Bitcoin block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedL1McptTx {
    /// Bitcoin transaction ID in internal byte order (`Transaction::txid_bytes()`).
    pub l1_txid: [u8; 32],
    /// Confirmed block height where `l1_txid` was mined.
    pub block_height: u32,
    /// `sha256(wire_bytes)` — matches `ZeroFeeReceipt::transfer_digest` so a benign
    /// user self-escape of an already-sequenced transfer is distinguished from a
    /// conflicting double-spend carrying a different digest.
    pub transfer_digest: [u8; 32],
    /// Non-zero input nullifiers proven spent by this L1 `PrivateTransfer`.
    pub nullifiers: Vec<[u8; 32]>,
}

/// Durable record of a confirmed L1 nullifier ingested into the sequencer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L1NullifierRecord {
    pub transfer_digest: [u8; 32],
    pub l1_txid: [u8; 32],
    pub block_height: u32,
}

/// Durable record of a confirmed L1↔L2 double-spend conflict on a nullifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L1NullifierConflict {
    pub nullifier: [u8; 32],
    pub l1_txid: [u8; 32],
    pub l1_height: u32,
    pub l1_transfer_digest: [u8; 32],
    pub sequencer_transfer_digest: [u8; 32],
}

/// Output of an off-lock L1 block scan ready to commit into [`crate::ZeroFeeSequencer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L1ReconcileBatch {
    /// Expected cursor `(height, block_hash)` that was verified before scanning
    /// (checked again under lock as a TOCTOU guard).
    pub expected_prev_cursor: Option<(u32, [u8; 32])>,
    /// New cursor `(height, block_hash)` reached at the end of this scan, if any block was scanned.
    pub new_cursor: Option<(u32, [u8; 32])>,
    /// Number of confirmed blocks scanned in this pass.
    pub blocks_scanned: u32,
    /// Tip height observed on the Bitcoin chain view.
    pub tip_height: u32,
    /// All Plonky3-STARK-verified `MCPT` transfers extracted from the scanned blocks.
    pub verified_txs: Vec<VerifiedL1McptTx>,
}

/// Summary returned after committing an [`L1ReconcileBatch`] into [`crate::ZeroFeeSequencer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L1ReconcileReport {
    pub blocks_scanned: u32,
    pub tip_height: u32,
    pub reconciled_height: Option<u32>,
    pub new_nullifiers_ingested: usize,
    pub benign_self_escapes: usize,
    pub new_conflicts_recorded: usize,
    pub conflict_halted: bool,
}

/// Failure modes for L1 nullifier scanning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum L1ReconcileError {
    InvalidParams(&'static str),
    Chain(String),
    MalformedBlock { height: u32, reason: String },
    BlockHashMismatch { height: u32 },
    ReorgDetected {
        height: u32,
        expected_hash: [u8; 32],
        actual_hash: Option<[u8; 32]>,
    },
}

impl std::fmt::Display for L1ReconcileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidParams(m) => write!(f, "invalid L1 reconcile params: {m}"),
            Self::Chain(m) => write!(f, "L1 chain view error: {m}"),
            Self::MalformedBlock { height, reason } => {
                write!(f, "malformed L1 block at height {height}: {reason}")
            }
            Self::BlockHashMismatch { height } => {
                write!(f, "L1 block hash mismatch at height {height}")
            }
            Self::ReorgDetected { height, .. } => {
                write!(
                    f,
                    "L1 reorg detected at reconciled height {height}: best-chain block hash changed (fail closed; operator rescan required)"
                )
            }
        }
    }
}

impl std::error::Error for L1ReconcileError {}

/// Parse one canonical minimal push at `pos` inside a Taproot `MCPT` leaf script.
/// Matches `ParsePush` in `src/omnicore/privatetransfer.cpp` byte-for-byte.
fn parse_minimal_push(leaf: &[u8], pos: usize) -> Option<(usize, usize)> {
    let b = *leaf.get(pos)?;
    if (1..=75).contains(&b) {
        return Some((usize::from(b), 1));
    }
    if b == 0x4c {
        let len = usize::from(*leaf.get(pos + 1)?);
        if len < 76 {
            return None; // non-minimal
        }
        return Some((len, 2));
    }
    if b == 0x4d {
        let lo = usize::from(*leaf.get(pos + 1)?);
        let hi = usize::from(*leaf.get(pos + 2)?);
        let len = lo | (hi << 8);
        if len < 256 {
            return None; // non-minimal
        }
        return Some((len, 3));
    }
    None
}

/// Extract `(wire_bytes, xonly_pubkey)` from a canonical `MCPT` Taproot leaf script:
/// `OP_0 OP_IF <520-byte minimal pushes> OP_ENDIF <32-byte xonly> OP_CHECKSIG`.
/// Matches `ExtractPrivateTransferWire` in `src/omnicore/privatetransfer.cpp` byte-for-byte.
pub fn extract_mcpt_wire_from_tapscript(leaf: &[u8]) -> Option<(Vec<u8>, [u8; 32])> {
    if leaf.len() < 2 + 1 + 1 + 1 + 32 + 1 || leaf[0] != 0x00 || leaf[1] != 0x63 {
        return None;
    }
    let mut pos = 2usize;
    let mut slices: Vec<(usize, usize)> = Vec::new();
    loop {
        if pos >= leaf.len() {
            return None; // unterminated envelope
        }
        if leaf[pos] == 0x68 {
            pos += 1; // OP_ENDIF
            break;
        }
        let (len, hdr) = parse_minimal_push(leaf, pos)?;
        if len == 0 || len > MCPT_SLICE_BYTES {
            return None;
        }
        let start = pos.checked_add(hdr)?;
        let end = start.checked_add(len)?;
        if end > leaf.len() {
            return None;
        }
        slices.push((start, len));
        pos = end;
    }
    if slices.is_empty() {
        return None;
    }
    for &( _, len) in &slices[..slices.len() - 1] {
        if len != MCPT_SLICE_BYTES {
            return None; // non-final slice must be full 520 bytes
        }
    }
    // Exactly <0x20> <32-byte xonly> <0xac OP_CHECKSIG> and nothing after.
    if pos.checked_add(34)? != leaf.len() || leaf[pos] != 0x20 || leaf[pos + 33] != 0xac {
        return None;
    }
    let mut xonly = [0u8; 32];
    xonly.copy_from_slice(&leaf[pos + 1..pos + 33]);

    let total_len: usize = slices.iter().map(|(_, l)| *l).sum();
    if total_len < 5 || total_len > MAX_MCPT_WIRE_BYTES {
        return None;
    }
    let mut wire = Vec::with_capacity(total_len);
    for (start, len) in slices {
        wire.extend_from_slice(&leaf[start..start + len]);
    }
    if &wire[0..4] != b"MCPT" || wire[4] != 1 {
        return None;
    }
    Some((wire, xonly))
}

/// Extract a canonical `MCPT` wire from input 0's witness stack of a Bitcoin transaction.
/// Matches `HasCanonicalPrivateTransferWitness` in `src/omnicore/privatetransfer.cpp`:
/// witness MUST be `[64-byte sig, leaf, 33-byte control_block]` with leaf version `0xc0`
/// and `control_block[1..33] == xonly`.
pub fn extract_canonical_mcpt_wire_from_tx(tx: &Transaction) -> Option<Vec<u8>> {
    let inp0 = tx.inputs.first()?;
    let stack = &inp0.witness;
    if stack.len() != 3 || stack[0].len() != 64 || stack[2].len() != 33 {
        return None;
    }
    if (stack[2][0] & 0xfe) != 0xc0 {
        return None;
    }
    let (wire, xonly) = extract_mcpt_wire_from_tapscript(&stack[1])?;
    if stack[2][1..33] != xonly {
        return None;
    }
    Some(wire)
}

/// Build the canonical single-leaf Taproot `MCPT` witness script (`OP_0 OP_IF <slices> OP_ENDIF <xonly> OP_CHECKSIG`).
/// Useful for callers/tests constructing L1 escape reveal transactions matching `mastercoin-private-sender`.
pub fn encode_mcpt_tapscript_leaf(wire: &[u8], xonly: &[u8; 32]) -> Result<Vec<u8>, String> {
    if wire.is_empty() || wire.len() > MAX_MCPT_WIRE_BYTES {
        return Err("MCPT wire length out of bounds".into());
    }
    let mut leaf = Vec::with_capacity(wire.len() + 64);
    leaf.push(0x00); // OP_0
    leaf.push(0x63); // OP_IF
    for chunk in wire.chunks(MCPT_SLICE_BYTES) {
        let len = chunk.len();
        if len <= 75 {
            leaf.push(len as u8);
        } else if len <= 255 {
            leaf.push(0x4c);
            leaf.push(len as u8);
        } else {
            leaf.push(0x4d);
            leaf.push((len & 0xff) as u8);
            leaf.push(((len >> 8) & 0xff) as u8);
        }
        leaf.extend_from_slice(chunk);
    }
    leaf.push(0x68); // OP_ENDIF
    leaf.push(0x20); // push 32
    leaf.extend_from_slice(xonly);
    leaf.push(0xac); // OP_CHECKSIG
    Ok(leaf)
}

/// Parse a raw serialized Bitcoin block (Merkle-root checked) and extract all
/// **Plonky3-STARK-verified** `MCPT` transfers for `expected_network`.
///
/// Malformed or unproved `MCPT` candidates are skipped rather than erroring so an
/// attacker cannot DoS block scanning or poison victim nullifiers with fake L1 carriers.
pub fn extract_verified_l1_mcpt_transfers_from_block(
    raw_block: &[u8],
    expected_network: LedgerNetwork,
    block_height: u32,
) -> Result<([u8; 32], Vec<VerifiedL1McptTx>), L1ReconcileError> {
    let parsed = parse_block(raw_block).map_err(|e| L1ReconcileError::MalformedBlock {
        height: block_height,
        reason: e.to_string(),
    })?;
    let mut out = Vec::new();
    // Skip coinbase (index 0): coinbase has no spendable P2TR input carrier.
    for tx in parsed.txs.iter().skip(1) {
        let Some(wire_bytes) = extract_canonical_mcpt_wire_from_tx(tx) else {
            continue;
        };
        let Ok((net, pt)) = wire::decode(&wire_bytes) else {
            continue;
        };
        if net != expected_network {
            continue;
        }
        if Plonky3PrivateVerifier
            .verify_private_transfer(expected_network, &pt.statement, &pt.stark_proof)
            .is_err()
        {
            continue;
        }
        let nullifiers: Vec<[u8; 32]> = pt
            .statement
            .nullifiers
            .into_iter()
            .filter(|nf| *nf != [0u8; 32])
            .collect();
        if nullifiers.is_empty() {
            continue;
        }
        out.push(VerifiedL1McptTx {
            l1_txid: tx.txid_bytes(),
            block_height,
            transfer_digest: sha256(&wire_bytes),
            nullifiers,
        });
    }
    Ok((parsed.block_hash, out))
}

/// Scan up to `max_blocks` newly confirmed Bitcoin L1 blocks (depth `>= min_confirmations`)
/// completely **off-lock**, verifying every `MCPT` carrier's Plonky3 STARK proof and
/// checking ancestor block hash continuity against reorgs.
pub fn scan_confirmed_l1_mcpt_blocks(
    chain: &dyn ConfirmedChainView,
    expected_network: LedgerNetwork,
    min_confirmations: u32,
    last_reconciled: Option<(u32, [u8; 32])>,
    start_height: u32,
    max_blocks: u32,
) -> Result<L1ReconcileBatch, L1ReconcileError> {
    if min_confirmations == 0 {
        return Err(L1ReconcileError::InvalidParams(
            "min_confirmations must be >= 1",
        ));
    }
    if max_blocks == 0 || max_blocks > MAX_L1_SCAN_BLOCKS_PER_PASS {
        return Err(L1ReconcileError::InvalidParams(
            "max_blocks must be in 1..=MAX_L1_SCAN_BLOCKS_PER_PASS",
        ));
    }

    // Reorg guard: verify the previously reconciled block hash is still on the best chain.
    if let Some((prev_h, prev_hash)) = last_reconciled {
        let actual = chain
            .block_hash_at_height(prev_h)
            .map_err(L1ReconcileError::Chain)?;
        if actual != Some(prev_hash) {
            return Err(L1ReconcileError::ReorgDetected {
                height: prev_h,
                expected_hash: prev_hash,
                actual_hash: actual,
            });
        }
    }

    let tip_height = chain.tip_height().map_err(L1ReconcileError::Chain)?;
    let Some(confirmed_tip) = tip_height.checked_sub(min_confirmations - 1) else {
        return Ok(L1ReconcileBatch {
            expected_prev_cursor: last_reconciled,
            new_cursor: None,
            blocks_scanned: 0,
            tip_height,
            verified_txs: Vec::new(),
        });
    };

    let from_height = match last_reconciled {
        Some((h, _)) => match h.checked_add(1) {
            Some(next) => next,
            None => {
                return Ok(L1ReconcileBatch {
                    expected_prev_cursor: last_reconciled,
                    new_cursor: None,
                    blocks_scanned: 0,
                    tip_height,
                    verified_txs: Vec::new(),
                });
            }
        },
        None => start_height,
    };

    if from_height > confirmed_tip {
        return Ok(L1ReconcileBatch {
            expected_prev_cursor: last_reconciled,
            new_cursor: None,
            blocks_scanned: 0,
            tip_height,
            verified_txs: Vec::new(),
        });
    }

    let to_height = confirmed_tip.min(from_height.saturating_add(max_blocks - 1));
    let mut verified_txs = Vec::new();
    let mut last_cursor = None;
    let mut scanned = 0u32;

    for h in from_height..=to_height {
        let Some(expected_hash) = chain
            .block_hash_at_height(h)
            .map_err(L1ReconcileError::Chain)?
        else {
            return Err(L1ReconcileError::Chain(format!(
                "missing block hash at height {h}"
            )));
        };
        let Some(raw_block) = chain
            .raw_block(&expected_hash)
            .map_err(L1ReconcileError::Chain)?
        else {
            return Err(L1ReconcileError::Chain(format!(
                "missing raw block at height {h}"
            )));
        };
        let (parsed_hash, mut txs) =
            extract_verified_l1_mcpt_transfers_from_block(&raw_block, expected_network, h)?;
        if parsed_hash != expected_hash {
            return Err(L1ReconcileError::BlockHashMismatch { height: h });
        }
        verified_txs.append(&mut txs);
        last_cursor = Some((h, parsed_hash));
        scanned += 1;
    }

    Ok(L1ReconcileBatch {
        expected_prev_cursor: last_reconciled,
        new_cursor: last_cursor,
        blocks_scanned: scanned,
        tip_height,
        verified_txs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_wire::tx::{OutPoint, TxIn, TxOut};

    #[test]
    fn tapscript_extraction_matches_cpp_strict_minimal_push_rules() {
        let mut wire = Vec::with_capacity(600);
        wire.extend_from_slice(b"MCPT");
        wire.push(1);
        wire.resize(600, 0xAB);
        let xonly = [0x42u8; 32];

        let leaf = encode_mcpt_tapscript_leaf(&wire, &xonly).unwrap();
        let (extracted, ex_key) = extract_mcpt_wire_from_tapscript(&leaf).unwrap();
        assert_eq!(extracted, wire);
        assert_eq!(ex_key, xonly);

        let mut control = vec![0xc0u8];
        control.extend_from_slice(&xonly);
        let tx = Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint {
                    txid: [0x11; 32],
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: 0xffff_fffd,
                witness: vec![vec![0x33; 64], leaf.clone(), control.clone()],
            }],
            outputs: vec![TxOut {
                value: 1000,
                script_pubkey: vec![0x51],
            }],
            lock_time: 0,
        };
        assert_eq!(extract_canonical_mcpt_wire_from_tx(&tx), Some(wire.clone()));

        // Control block xonly mismatch -> refused.
        let mut bad_ctrl = control.clone();
        bad_ctrl[5] ^= 0x01;
        let mut bad_tx = tx.clone();
        bad_tx.inputs[0].witness[2] = bad_ctrl;
        assert!(extract_canonical_mcpt_wire_from_tx(&bad_tx).is_none());

        // Annex (4 witness items) -> refused.
        let mut annex_tx = tx.clone();
        annex_tx.inputs[0].witness.push(vec![0x50, 0x01]);
        assert!(extract_canonical_mcpt_wire_from_tx(&annex_tx).is_none());

        // Non-minimal OP_PUSHDATA1 for short payload -> refused.
        let mut non_minimal = vec![0x00, 0x63, 0x4c, 10];
        non_minimal.extend_from_slice(b"MCPT\x0100000");
        non_minimal.extend_from_slice(&[0x68, 0x20]);
        non_minimal.extend_from_slice(&xonly);
        non_minimal.push(0xac);
        assert!(extract_mcpt_wire_from_tapscript(&non_minimal).is_none());

        // Non-final short slice -> refused.
        let mut short_first = vec![0x00, 0x63, 5];
        short_first.extend_from_slice(b"MCPT\x01");
        short_first.push(4);
        short_first.extend_from_slice(b"ABCD");
        short_first.extend_from_slice(&[0x68, 0x20]);
        short_first.extend_from_slice(&xonly);
        short_first.push(0xac);
        assert!(extract_mcpt_wire_from_tapscript(&short_first).is_none());

        // Trailing garbage after OP_CHECKSIG -> refused.
        let mut trailing = leaf.clone();
        trailing.push(0x51);
        assert!(extract_mcpt_wire_from_tapscript(&trailing).is_none());
    }
}
