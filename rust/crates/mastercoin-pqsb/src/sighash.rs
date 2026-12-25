//! BIP 143 chained digests over OP_CODESEPARATOR suffixes.
//!
//! The published construction obtains h+1 digests z_0..z_h from one
//! spending transaction because each OP_CODESEPARATOR redefines the
//! `scriptCode` that later CHECKSIGs sign over (BIP 143: the
//! subscript is the witness script from just after the most recently
//! executed OP_CODESEPARATOR). This prototype has no CHECKSIGs yet,
//! but it defines its digest chain in exactly those terms so the
//! grind/prove/verify logic is exercised against the real chaining
//! semantics, not an ad-hoc hash combination:
//!
//!   z_0 = BIP143(tx, scriptCode = whole witness script)
//!   z_k = BIP143(tx, scriptCode = suffix after the k-th separator)
//!
//! `nLockTime` enters every BIP 143 preimage verbatim and
//! `vin[0].nSequence` enters via both `hashSequence` and the input's
//! own sequence field, so varying the grind nonce (see `nonce.rs`)
//! re-rolls the whole chain at once — while the transaction's single
//! OP_RETURN stays free for the Omni Class C payload, which is the
//! Mastercoin-specific reason the nonce lives there (design doc
//! section 2.1).
//!
//! The BIP 143 computation itself reuses the workspace's audited
//! implementation in `mastercoin-tx` (which documents the
//! post-separator subscript convention this module relies on); this
//! module adds only suffix extraction and length discipline.

use mastercoin_tx::sighash::{bip143_p2wsh_sighash, SIGHASH_ALL};
use mastercoin_wire::hash::{sha256, sha256d, Sha256};
use mastercoin_wire::tx::{write_compact_size, Transaction};

use crate::error::PqsbError;
use crate::nonce::GrindNonce;
use crate::script::codeseparator_suffix_starts;

/// Precomputed invariant BIP 143 `SIGHASH_ALL` prefix/suffix buffers for a
/// grind template where only `nLockTime` and `vin[0].nSequence` vary per trial
/// (`stamp_nonce` semantics).
///
/// Eliminates per-trial `Transaction` cloning, `OP_CODESEPARATOR` scans,
/// repeated `hashPrevouts`/`hashOutputs` double-SHA256 hashing, and heap
/// allocations, and shares the 64-byte block-0 SHA-256 midstate
/// (`nVersion || hashPrevouts || hashSequence[0..28]`) across any digests
/// `z_k` evaluated for a trial.
#[derive(Clone)]
pub struct PreparedBip143Chain {
    input_index: usize,
    /// First 36 bytes of every BIP 143 preimage: `nVersion (4 LE) || hashPrevouts (32)`.
    head36: [u8; 36],
    /// Template of all input sequence bytes (`inputs.len() * 4` bytes); empty when single-input.
    sequences_template: Vec<u8>,
    /// Per-position `k in 0..=positions`: `outpoint (36) || CompactSize(|scriptCode_k|) || scriptCode_k`.
    script_prefixes: Vec<Vec<u8>>,
    /// Fixed 52-byte BIP 143 tail template:
    /// `amount (8 LE) || inp_sequence (4 LE) || hashOutputs (32) || locktime (4 LE) || SIGHASH_ALL (4 LE)`.
    tail52_template: [u8; 52],
}

/// Stack-allocated per-trial BIP 143 digest evaluator sharing the block-0
/// SHA-256 midstate across `z_0..z_h` so the grinder can probe the shortest
/// `D=58` tail positions (`z_8`, `z_7`) first and skip `z_0..z_6` on 99.68%+ of trials.
pub struct TrialDigestContext<'a> {
    chain: &'a PreparedBip143Chain,
    block0_midstate: Sha256,
    hash_seq_tail4: [u8; 4],
    tail52: [u8; 52],
}

impl PreparedBip143Chain {
    pub fn new(
        template: &Transaction,
        input_index: usize,
        witness_script: &[u8],
        amount_sats: u64,
        positions: usize,
    ) -> Result<Self, PqsbError> {
        if template.inputs.is_empty() {
            return Err(PqsbError::InvalidTemplate(
                "template has no inputs to stamp a sequence onto".into(),
            ));
        }
        if input_index >= template.inputs.len() {
            return Err(PqsbError::InvalidTemplate(format!(
                "input_index {input_index} out of bounds ({} inputs)",
                template.inputs.len()
            )));
        }
        let starts = codeseparator_suffix_starts(witness_script).ok_or_else(|| {
            PqsbError::InvalidTemplate("witness script has a truncated push".into())
        })?;
        if starts.len() != positions {
            return Err(PqsbError::InvalidTemplate(format!(
                "witness script holds {} OP_CODESEPARATORs but {positions} positions are required",
                starts.len()
            )));
        }

        let mut prevouts = Vec::with_capacity(template.inputs.len() * 36);
        let mut sequences_template = Vec::with_capacity(template.inputs.len() * 4);
        for inp in &template.inputs {
            prevouts.extend_from_slice(&inp.previous_output.txid);
            prevouts.extend_from_slice(&inp.previous_output.vout.to_le_bytes());
            sequences_template.extend_from_slice(&inp.sequence.to_le_bytes());
        }
        let hash_prevouts = sha256d(&prevouts);
        if template.inputs.len() == 1 {
            sequences_template.clear();
        }

        let mut outputs = Vec::new();
        for txo in &template.outputs {
            outputs.extend_from_slice(&txo.value.to_le_bytes());
            write_compact_size(&mut outputs, txo.script_pubkey.len());
            outputs.extend_from_slice(&txo.script_pubkey);
        }
        let hash_outputs = sha256d(&outputs);

        let mut head36 = [0u8; 36];
        head36[0..4].copy_from_slice(&template.version.to_le_bytes());
        head36[4..36].copy_from_slice(&hash_prevouts);

        let inp = &template.inputs[input_index];
        let mut outpoint36 = [0u8; 36];
        outpoint36[0..32].copy_from_slice(&inp.previous_output.txid);
        outpoint36[32..36].copy_from_slice(&inp.previous_output.vout.to_le_bytes());

        let mut script_prefixes = Vec::with_capacity(positions + 1);
        for suffix_start in std::iter::once(0usize).chain(starts.iter().copied()) {
            let script_code = &witness_script[suffix_start..];
            if script_code.is_empty() {
                return Err(PqsbError::InvalidTemplate(
                    "empty scriptCode suffix after final OP_CODESEPARATOR".into(),
                ));
            }
            let mut prefix = Vec::with_capacity(36 + 5 + script_code.len());
            prefix.extend_from_slice(&outpoint36);
            write_compact_size(&mut prefix, script_code.len());
            prefix.extend_from_slice(script_code);
            script_prefixes.push(prefix);
        }

        let mut tail52_template = [0u8; 52];
        tail52_template[0..8].copy_from_slice(&amount_sats.to_le_bytes());
        tail52_template[8..12].copy_from_slice(&inp.sequence.to_le_bytes());
        tail52_template[12..44].copy_from_slice(&hash_outputs);
        tail52_template[44..48].copy_from_slice(&template.lock_time.to_le_bytes());
        tail52_template[48..52].copy_from_slice(&SIGHASH_ALL.to_le_bytes());

        Ok(Self {
            input_index,
            head36,
            sequences_template,
            script_prefixes,
            tail52_template,
        })
    }

    #[inline]
    pub fn begin_trial(&self, nonce: GrindNonce) -> TrialDigestContext<'_> {
        let seq0_le = nonce.sequence_vin0.to_le_bytes();
        let hash_sequence = if self.sequences_template.is_empty() {
            sha256d(&seq0_le)
        } else {
            let mut h = Sha256::new();
            h.update(&seq0_le);
            h.update(&self.sequences_template[4..]);
            sha256(&h.finalize())
        };

        let mut block0 = [0u8; 64];
        block0[0..36].copy_from_slice(&self.head36);
        block0[36..64].copy_from_slice(&hash_sequence[0..28]);
        let mut block0_midstate = Sha256::new();
        block0_midstate.update(&block0);

        let mut hash_seq_tail4 = [0u8; 4];
        hash_seq_tail4.copy_from_slice(&hash_sequence[28..32]);

        let mut tail52 = self.tail52_template;
        if self.input_index == 0 {
            tail52[8..12].copy_from_slice(&seq0_le);
        }
        tail52[44..48].copy_from_slice(&nonce.locktime.to_le_bytes());

        TrialDigestContext {
            chain: self,
            block0_midstate,
            hash_seq_tail4,
            tail52,
        }
    }
}

impl<'a> TrialDigestContext<'a> {
    #[inline]
    pub fn digest(&self, index: usize) -> [u8; 32] {
        let mut h = self.chain.block0_midstate_clone(&self.block0_midstate);
        h.update(&self.hash_seq_tail4);
        h.update(&self.chain.script_prefixes[index]);
        h.update(&self.tail52);
        sha256(&h.finalize())
    }
}

impl PreparedBip143Chain {
    #[inline(always)]
    fn block0_midstate_clone(&self, mid: &Sha256) -> Sha256 {
        mid.clone()
    }
}

/// Compute the chained digests `z_0..z_h` for the P2SH-P2WSH spend of
/// `input_index` in `tx`, where `witness_script` contains exactly `h`
/// OP_CODESEPARATOR opcodes (as schedule v0 builds). Returns `h+1`
/// digests. The suffix after the last separator must be non-empty
/// (schedule v0 ends with OP_1 after its final separator).
pub fn chained_bip143_digests(
    tx: &Transaction,
    input_index: usize,
    witness_script: &[u8],
    amount_sats: u64,
    positions: usize,
) -> Result<Vec<[u8; 32]>, PqsbError> {
    if input_index >= tx.inputs.len() {
        return Err(PqsbError::InvalidTemplate(format!(
            "input_index {input_index} out of bounds ({} inputs)",
            tx.inputs.len()
        )));
    }
    let starts = codeseparator_suffix_starts(witness_script)
        .ok_or_else(|| PqsbError::InvalidTemplate("witness script has a truncated push".into()))?;
    if starts.len() != positions {
        return Err(PqsbError::InvalidTemplate(format!(
            "witness script holds {} OP_CODESEPARATORs but {positions} positions are required",
            starts.len()
        )));
    }
    let mut out = Vec::with_capacity(positions + 1);
    for suffix_start in std::iter::once(0usize).chain(starts.iter().copied()) {
        let script_code = &witness_script[suffix_start..];
        if script_code.is_empty() {
            return Err(PqsbError::InvalidTemplate(
                "empty scriptCode suffix after final OP_CODESEPARATOR".into(),
            ));
        }
        let digest = bip143_p2wsh_sighash(tx, input_index, script_code, amount_sats)
            .map_err(PqsbError::InvalidTemplate)?;
        out.push(digest);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::SecretPool;
    use crate::params::PuzzleParams;
    use crate::script::{build_prototype_witness_script, wrap_p2sh_p2wsh, CommitmentPool};
    use mastercoin_wire::script::p2pkh_script_pubkey;
    use mastercoin_wire::tx::{OutPoint, TxIn, TxOut};

    fn fixture() -> (Transaction, Vec<u8>, PuzzleParams) {
        let puzzle = PuzzleParams::prototype_test();
        let secrets = SecretPool::from_seed(&[3u8; 32], puzzle.pool_size).unwrap();
        let pool = CommitmentPool::new_sized(secrets.commitments(), puzzle.pool_size).unwrap();
        let script = build_prototype_witness_script(&pool, &puzzle).unwrap();
        let wrapper = wrap_p2sh_p2wsh(&script).unwrap();
        let tx = Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint { txid: [0x11; 32], vout: 1 },
                script_sig: wrapper.script_sig(),
                sequence: 0xFFFF_FFFD,
                witness: vec![],
            }],
            outputs: vec![TxOut {
                value: 10_000,
                script_pubkey: p2pkh_script_pubkey(&[0x22; 20]),
            }],
            lock_time: 1_796_000_000,
        };
        (tx, script, puzzle)
    }

    #[test]
    fn chain_has_h_plus_1_distinct_digests() {
        let (tx, script, puzzle) = fixture();
        let digests = chained_bip143_digests(&tx, 0, &script, 20_000, puzzle.positions).unwrap();
        assert_eq!(digests.len(), puzzle.positions + 1);
        let mut sorted = digests.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), digests.len(), "suffix digests must differ");
        // z_0 is the plain BIP 143 sighash over the full script.
        assert_eq!(
            digests[0],
            bip143_p2wsh_sighash(&tx, 0, &script, 20_000).unwrap()
        );
    }

    #[test]
    fn nonce_fields_reroll_the_whole_chain() {
        let (tx, script, puzzle) = fixture();
        let base = chained_bip143_digests(&tx, 0, &script, 20_000, puzzle.positions).unwrap();

        let mut by_locktime = tx.clone();
        by_locktime.lock_time -= 1;
        let rolled = chained_bip143_digests(&by_locktime, 0, &script, 20_000, puzzle.positions).unwrap();
        assert!(base.iter().zip(rolled.iter()).all(|(a, b)| a != b));

        let mut by_sequence = tx.clone();
        by_sequence.inputs[0].sequence -= 1;
        let rolled = chained_bip143_digests(&by_sequence, 0, &script, 20_000, puzzle.positions).unwrap();
        assert!(base.iter().zip(rolled.iter()).all(|(a, b)| a != b));

        // Amount is committed too (a fee change re-grinds).
        let rolled = chained_bip143_digests(&tx, 0, &script, 20_001, puzzle.positions).unwrap();
        assert!(base.iter().zip(rolled.iter()).all(|(a, b)| a != b));
    }

    #[test]
    fn bad_shapes_are_refused() {
        let (tx, script, puzzle) = fixture();
        assert!(chained_bip143_digests(&tx, 1, &script, 1, puzzle.positions).is_err());
        assert!(chained_bip143_digests(&tx, 0, &script, 1, puzzle.positions + 1).is_err());
        // Script ending at a separator => empty final suffix.
        let mut bad = script.clone();
        bad.truncate(bad.len() - 1); // drop trailing OP_1
        assert!(chained_bip143_digests(&tx, 0, &bad, 1, puzzle.positions).is_err());
    }

    #[test]
    fn prepared_bip143_chain_matches_reference_across_nonces_and_multi_input() {
        let (tx, _proto_script, _puzzle) = fixture();
        let keys = crate::segwit_v0::SegwitKeyMaterial::from_seed_105(
            &[0x4Au8; 32],
            mastercoin_wire::Network::Regtest,
        )
        .unwrap();
        let pub_lock = keys
            .public_lock(crate::ThresholdSchedule::rehearsal_56())
            .unwrap();
        let ws = &pub_lock.witness_script;

        // 1. Single-input parity across sequence + locktime rerolls.
        let prepared = PreparedBip143Chain::new(&tx, 0, ws, 50_000, 8).unwrap();
        for &trial in &[0u64, 1, 2, 17, 4095, (1u64 << 31) + 7] {
            let nonce = crate::grinder::nonce_at(tx.lock_time + 1, trial).unwrap();
            let mut cand = tx.clone();
            cand.lock_time = nonce.locktime;
            cand.inputs[0].sequence = nonce.sequence_vin0;
            let expected = chained_bip143_digests(&cand, 0, ws, 50_000, 8).unwrap();
            let ctx = prepared.begin_trial(nonce);
            for k in 0..=8 {
                assert_eq!(
                    ctx.digest(k),
                    expected[k],
                    "single-input digest mismatch at trial={trial}, suffix={k}"
                );
            }
        }

        // 2. Multi-input parity when grinding input 0 or signing input 1 while vin[0].sequence rolls.
        let mut multi = tx.clone();
        multi.inputs.push(TxIn {
            previous_output: OutPoint {
                txid: [0x99; 32],
                vout: 3,
            },
            script_sig: pub_lock.wrapper.script_sig(),
            sequence: 0xFFFF_FFFE,
            witness: vec![],
        });
        for input_index in [0usize, 1usize] {
            let prep_multi =
                PreparedBip143Chain::new(&multi, input_index, ws, 77_777, 8).unwrap();
            for &trial in &[0u64, 5, (1u64 << 31) + 3] {
                let nonce = crate::grinder::nonce_at(multi.lock_time + 1, trial).unwrap();
                let mut cand = multi.clone();
                cand.lock_time = nonce.locktime;
                cand.inputs[0].sequence = nonce.sequence_vin0;
                let expected =
                    chained_bip143_digests(&cand, input_index, ws, 77_777, 8).unwrap();
                let ctx = prep_multi.begin_trial(nonce);
                for k in 0..=8 {
                    assert_eq!(
                        ctx.digest(k),
                        expected[k],
                        "multi-input (idx={input_index}) digest mismatch at trial={trial}, suffix={k}"
                    );
                }
            }
        }

        assert!(PreparedBip143Chain::new(&tx, 1, ws, 50_000, 8).is_err());
        assert!(PreparedBip143Chain::new(&tx, 0, ws, 50_000, 9).is_err());
    }
}

