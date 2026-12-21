//! CPU reference grinder over (nLockTime, vin[0].nSequence).
//!
//! The grinder clones a prepared Class C template, stamps each
//! candidate nonce into the two BIP 143-committed grind fields,
//! recomputes the chained digests, and asks the prover's predicate
//! whether all positions catch with an acceptable mu. The Omni
//! OP_RETURN output is part of the fixed template and is never
//! touched — the single standard OP_RETURN slot stays the payload's
//! (design doc section 2.1).
//!
//! This CPU loop only needs to be *correct*: published rates put
//! production grinding on GPUs, while the prototype's test parameters
//! need on the order of 10^2 candidates. Nothing here is constant
//! time and nothing needs to be — the candidate search operates on
//! public sighashes; secrecy lives in the pool, whose sorted target
//! table the prover owns (clean-room derivation in `keygen.rs`).
//!
//! Result handling rule (also a delivery rule for this project):
//! a grind hit is *flushed to its destination before any best-effort
//! cleanup of temporary state*. [`persist_hit_record`] writes and
//! flushes synchronously; callers must persist/log the returned
//! [`PrototypeGrindHit`] before deleting templates, temp files, or
//! other scratch. A hit that is lost to over-eager cleanup costs a
//! fresh grind — and on the one-time-lock path, a burned pool.

use std::io::Write;

use mastercoin_wire::tx::Transaction;

use crate::distance::chained_pairs;
use crate::error::PqsbError;
use crate::nonce::GrindNonce;
use crate::params::{PqsbParams, PuzzleParams};
use crate::prover::{DistanceProver, PositionSelection};
use crate::sighash::chained_bip143_digests;

/// The grind outcome at published shape: the winning nonce plus the
/// sighash chain it induces (kept from sub-job 1's interface).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrindHit {
    pub nonce: GrindNonce,
    /// h+1 = 9 chained digests z_0..z_8 for the winning candidate.
    pub digests: [[u8; 32]; 9],
    /// Candidates tried before the hit (telemetry; also the empirical
    /// check against `SecurityProfile::log2_expected_owner_trials`).
    pub trials: u64,
}

/// The grind outcome at prototype shape: everything the release path
/// needs, already selected and mu-audited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrototypeGrindHit {
    pub nonce: GrindNonce,
    /// positions+1 chained digests for the winning candidate.
    pub digests: Vec<[u8; 32]>,
    /// The audited selection (mu already <= the parameter bound).
    pub selection: PositionSelection,
    /// 1-based count of candidates tried, including the winner.
    pub trials: u64,
    /// The winning candidate transaction (nonce fields stamped,
    /// witness not yet attached).
    pub candidate: Transaction,
}

/// Deterministic candidate enumeration: trial `k` (0-based) walks the
/// 2^31 BIP 68-disabled sequences down from 0xFFFF_FFFF, then steps
/// the locktime down from `median_time_past`. Every value stays
/// inside the safe space of `nonce.rs` until the locktime floor is
/// reached (after ~2^31 * 1.3e9 trials — far beyond any profile's
/// expected search, and reported as an error, never wrapped).
pub fn nonce_at(median_time_past: u32, trial: u64) -> Result<GrindNonce, PqsbError> {
    // The BIP 68-disabled sequence space holds exactly 2^31 values
    // (0x8000_0000..=0xFFFF_FFFF); enumerate it fastest, then step
    // the locktime down from `median_time_past - 1` (BIP 113 strict `< MTP`).
    // This map is injective: no candidate repeats.
    let seq_steps = (trial & 0x7FFF_FFFF) as u32;
    let lock_steps = u32::try_from(trial >> 31).map_err(|_| {
        PqsbError::InvalidNonce("trial index overflowed 32-bit locktime step range".into())
    })?;
    let sequence_vin0 = 0xFFFF_FFFFu32 - seq_steps;
    let locktime = median_time_past
        .checked_sub(1)
        .and_then(|ceil| ceil.checked_sub(lock_steps))
        .ok_or_else(|| PqsbError::InvalidNonce("locktime underflowed the epoch".into()))?;
    let nonce = GrindNonce {
        locktime,
        sequence_vin0,
    };
    nonce.validate(median_time_past)?;
    Ok(nonce)
}

/// Stamp a nonce into a template clone. The template must have at
/// least one input; only `vin[0]`'s sequence varies (prototype
/// spends are single-input by design, keeping Omni's `vin[0]`
/// attribution unambiguous).
pub fn stamp_nonce(template: &Transaction, nonce: GrindNonce) -> Result<Transaction, PqsbError> {
    if template.inputs.is_empty() {
        return Err(PqsbError::InvalidTemplate(
            "template has no inputs to stamp a sequence onto".into(),
        ));
    }
    let mut tx = template.clone();
    tx.lock_time = nonce.locktime;
    tx.inputs[0].sequence = nonce.sequence_vin0;
    Ok(tx)
}

/// Grind a prepared template against a prover until all positions
/// catch with `mu <= puzzle.max_mu`, or the trial budget runs out.
///
/// The returned hit is complete before this function returns;
/// callers persist/log it *before* any temp cleanup (module rule):
/// nothing in this function deletes or truncates anything, and the
/// candidate transaction travels inside the hit by value.
pub fn grind_transaction(
    template: &Transaction,
    input_index: usize,
    witness_script: &[u8],
    amount_sats: u64,
    prover: &DistanceProver,
    median_time_past: u32,
    max_trials: u64,
) -> Result<PrototypeGrindHit, PqsbError> {
    let puzzle: PuzzleParams = *prover.puzzle();
    if input_index >= template.inputs.len() {
        return Err(PqsbError::InvalidTemplate(format!(
            "input_index {input_index} out of bounds ({} inputs)",
            template.inputs.len()
        )));
    }
    for trial in 0..max_trials {
        let nonce = nonce_at(median_time_past, trial)?;
        let candidate = stamp_nonce(template, nonce)?;
        let digests = chained_bip143_digests(
            &candidate,
            input_index,
            witness_script,
            amount_sats,
            puzzle.positions,
        )?;
        let pairs = chained_pairs(&digests);
        if let Some(selection) = prover.select_pairs(&pairs)? {
            if selection.mu <= puzzle.max_mu {
                return Ok(PrototypeGrindHit {
                    nonce,
                    digests,
                    selection,
                    trials: trial + 1,
                    candidate,
                });
            }
            // Caught but too permutable: this candidate is a miss for
            // release purposes. Keep grinding; never relax max_mu.
        }
    }
    Err(PqsbError::GrindExhausted { trials: max_trials })
}

/// Serialize a compact hit record and flush it *before* returning —
/// the flush-before-cleanup rule as code. `record` is caller-owned
/// text (e.g. a JSON line); this function guarantees the bytes are
/// handed to the sink and `flush()` has returned before any caller
/// cleanup that follows can run.
pub fn persist_hit_record<W: Write>(sink: &mut W, record: &[u8]) -> std::io::Result<()> {
    sink.write_all(record)?;
    sink.flush()
}

/// Grinder interface at published shape (sub-job 1). The CPU
/// prototype grinds `Transaction` templates via
/// [`grind_transaction`]; this trait is retained for the future
/// GPU/binary-template grinder so existing consumers keep compiling.
pub trait Grinder {
    fn grind(
        &self,
        params: &PqsbParams,
        template: &[u8],
        median_time_past: u32,
    ) -> Result<GrindHit, PqsbError>;
}

/// Fail-closed stub retained from sub-job 1.
#[derive(Debug, Default)]
pub struct SkeletonGrinder;

impl Grinder for SkeletonGrinder {
    fn grind(
        &self,
        _params: &PqsbParams,
        _template: &[u8],
        _median_time_past: u32,
    ) -> Result<GrindHit, PqsbError> {
        Err(PqsbError::NotImplemented("binary-template grinder"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::SecretPool;
    use crate::params::SecurityProfile;
    use crate::script::{build_prototype_witness_script, wrap_p2sh_p2wsh, CommitmentPool};
    use mastercoin_wire::script::{omni_class_c_script, p2pkh_script_pubkey};
    use mastercoin_wire::tx::{OutPoint, TxIn, TxOut};
    use mastercoin_wire::Network;

    const MTP: u32 = 1_796_000_000;

    #[test]
    fn skeleton_grinder_refuses() {
        let params = PqsbParams::new(SecurityProfile::Bits80, Network::Regtest).unwrap();
        let g = SkeletonGrinder;
        assert!(matches!(
            g.grind(&params, &[], 1_796_000_000),
            Err(PqsbError::NotImplemented(_))
        ));
    }

    #[test]
    fn nonce_enumeration_stays_in_the_safe_space() {
        for trial in [0u64, 1, 2, 1000, (1 << 31) - 1, 1 << 31, (1 << 32) + 5] {
            let n = nonce_at(MTP, trial).unwrap();
            n.validate(MTP).unwrap();
            assert!(n.sequence_vin0 >= crate::nonce::SEQUENCE_BIP68_DISABLED_MIN);
            assert!(n.locktime < MTP && n.locktime >= crate::nonce::LOCKTIME_TIMESTAMP_MIN);
        }
        // Distinct trials give distinct stamps in the tested range.
        let a = nonce_at(MTP, 7).unwrap();
        let b = nonce_at(MTP, 8).unwrap();
        assert_ne!(a, b);
        assert_eq!(nonce_at(MTP, 0).unwrap().sequence_vin0, 0xFFFF_FFFF);
        assert_eq!(nonce_at(MTP, 0).unwrap().locktime, MTP - 1);
        // Literal upper-bound trials must fail closed instead of truncating/wrapping.
        assert!(nonce_at(MTP, 1u64 << 63).is_err());
        assert!(nonce_at(MTP, u64::MAX).is_err());
    }

    fn trivial_setup() -> (Transaction, Vec<u8>, DistanceProver) {
        let puzzle = PuzzleParams::prototype_trivial();
        let secrets = SecretPool::from_seed(&[9u8; 32], puzzle.pool_size).unwrap();
        let pool = CommitmentPool::new_sized(secrets.commitments(), puzzle.pool_size).unwrap();
        let script = build_prototype_witness_script(&pool, &puzzle).unwrap();
        let wrapper = wrap_p2sh_p2wsh(&script).unwrap();
        let template = Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint { txid: [0x33; 32], vout: 0 },
                script_sig: wrapper.script_sig(),
                sequence: 0xFFFF_FFFF,
                witness: vec![],
            }],
            outputs: vec![
                TxOut {
                    value: 0,
                    script_pubkey: omni_class_c_script(&[0u8; 16], true).unwrap(),
                },
                TxOut {
                    value: 546,
                    script_pubkey: p2pkh_script_pubkey(&[0x44; 20]),
                },
            ],
            lock_time: MTP,
        };
        let prover = DistanceProver::new(secrets, puzzle).unwrap();
        (template, script, prover)
    }

    #[test]
    fn grind_hits_at_trivial_difficulty_and_leaves_op_return_alone() {
        let (template, script, prover) = trivial_setup();
        let hit = grind_transaction(&template, 0, &script, 50_000, &prover, MTP, 200_000)
            .expect("trivial parameters must hit quickly");
        assert!(hit.trials >= 1);
        assert!(hit.selection.mu <= prover.puzzle().max_mu);
        // The winner's nonce fields are exactly the reported hit...
        assert_eq!(hit.candidate.lock_time, hit.nonce.locktime);
        assert_eq!(hit.candidate.inputs[0].sequence, hit.nonce.sequence_vin0);
        hit.nonce.validate(MTP).unwrap();
        // ...and the fixed template (including the single Omni
        // OP_RETURN output) is byte-identical everywhere else.
        assert_eq!(hit.candidate.outputs, template.outputs);
        assert_eq!(hit.candidate.inputs[0].script_sig, template.inputs[0].script_sig);
        let op_returns = hit
            .candidate
            .outputs
            .iter()
            .filter(|o| o.script_pubkey.first() == Some(&0x6a))
            .count();
        assert_eq!(op_returns, 1, "the Omni OP_RETURN slot stays single");
        // Digests in the hit recompute from the candidate (no stale
        // chain from an earlier trial).
        let recomputed = chained_bip143_digests(
            &hit.candidate,
            0,
            &script,
            50_000,
            prover.puzzle().positions,
        )
        .unwrap();
        assert_eq!(recomputed, hit.digests);
    }

    #[test]
    fn grind_exhaustion_is_a_loud_error() {
        let (template, script, prover) = trivial_setup();
        // A budget of zero candidates can never hit.
        assert_eq!(
            grind_transaction(&template, 0, &script, 50_000, &prover, MTP, 0),
            Err(PqsbError::GrindExhausted { trials: 0 })
        );
    }

    #[test]
    fn persist_flushes_before_returning() {
        // The flush-before-cleanup rule: the recorder must observe
        // write(full record) then flush, in that order, before
        // persist_hit_record returns.
        #[derive(Default)]
        struct Recorder {
            events: Vec<String>,
            buf: Vec<u8>,
        }
        impl Write for Recorder {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                self.events.push(format!("write:{}", data.len()));
                self.buf.extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.events.push("flush".into());
                Ok(())
            }
        }
        let mut rec = Recorder::default();
        persist_hit_record(&mut rec, b"hit-record").unwrap();
        assert_eq!(rec.buf, b"hit-record".to_vec());
        assert_eq!(rec.events.last().map(String::as_str), Some("flush"));
        assert!(rec.events[0].starts_with("write:"));
    }
}
