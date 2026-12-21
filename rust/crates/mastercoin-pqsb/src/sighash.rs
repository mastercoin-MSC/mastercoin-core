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

use mastercoin_tx::sighash::bip143_p2wsh_sighash;
use mastercoin_wire::tx::Transaction;

use crate::error::PqsbError;
use crate::script::codeseparator_suffix_starts;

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
}
