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

/// Atomically replace `path` with `record`: write a sibling temp
/// file, flush + `sync_all()` it, then rename it over `path`. A
/// crash leaves either the whole old record or the whole new one,
/// never a torn write — the durability a burned one-time lock's
/// only spend record needs.
pub fn persist_hit_record_atomic(
    path: &std::path::Path,
    record: &[u8],
) -> std::io::Result<()> {
    let mut tmp_os = path.as_os_str().to_owned();
    tmp_os.push(".tmp");
    let tmp_path = std::path::PathBuf::from(tmp_os);
    {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        persist_hit_record(&mut f, record)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp_path, path)?;
    // Best-effort directory sync so the rename itself is durable;
    // opening a directory as a file fails on some platforms
    // (Windows), where the file sync above is what we can guarantee.
    sync_parent_dir_best_effort(path);
    Ok(())
}

fn sync_parent_dir_best_effort(path: &std::path::Path) {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Ok(dir) = std::fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
    }
}

/// Pre-burn writability probe for `--hit-out` that exercises the
/// *same* sibling-`.tmp` write + `sync_all` + rename path
/// [`persist_hit_record_atomic`] will use after the grind, without
/// touching `path` itself: the probe payload lands on a sibling
/// `.probe` file that is removed again before returning.
///
/// Merely opening `path` is not enough: a directory (or a locked or
/// read-only file) sitting at `path.tmp`, or a filesystem that
/// refuses the rename, would pass such a probe and then strand a
/// burned one-time lock when the post-grind persist fails. Callers
/// must run this probe *before* burning anything, and must still
/// treat a post-burn persist failure as non-fatal (the transaction
/// on stdout is then the only copy) — the probe cannot close the
/// race where `.tmp` breaks between probe and persist.
pub fn probe_hit_out_atomic(path: &std::path::Path) -> std::io::Result<()> {
    // A directory (or other non-file) at the target itself must
    // refuse here: the post-grind rename over it would fail only
    // after the burn. Same for a directory blocking `.tmp`.
    if let Ok(md) = std::fs::metadata(path) {
        if !md.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "--hit-out target exists and is not a regular file",
            ));
        }
    }
    let mut tmp_os = path.as_os_str().to_owned();
    tmp_os.push(".tmp");
    let tmp_path = std::path::PathBuf::from(tmp_os);
    if let Ok(md) = std::fs::metadata(&tmp_path) {
        if md.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "--hit-out .tmp sibling is a directory",
            ));
        }
    }
    // Probe with unique create_new scratch names so a pre-existing
    // `<path>.tmp`/`<path>.probe` file is never truncated or deleted.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let uniq = format!(".probe-{}-{nanos}", std::process::id());
    let mut scratch_os = path.as_os_str().to_owned();
    scratch_os.push(format!("{uniq}.tmp"));
    let scratch_tmp = std::path::PathBuf::from(scratch_os);
    let mut landed_os = path.as_os_str().to_owned();
    landed_os.push(format!("{uniq}.landed"));
    let landed = std::path::PathBuf::from(landed_os);
    let result = (|| -> std::io::Result<()> {
        {
            let mut f = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&scratch_tmp)?;
            persist_hit_record(&mut f, b"{}\n")?;
            f.sync_all()?;
        }
        std::fs::rename(&scratch_tmp, &landed)?;
        sync_parent_dir_best_effort(path);
        std::fs::remove_file(&landed)?;
        sync_parent_dir_best_effort(path);
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&scratch_tmp);
        let _ = std::fs::remove_file(&landed);
    }
    result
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

    #[test]
    fn atomic_persist_replaces_wholly_and_leaves_no_temp() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("mastercoin-pqsb-atomic-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hit.json");
        persist_hit_record_atomic(&path, b"{\"stage\":\"hit\"}\n").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"{\"stage\":\"hit\"}\n".to_vec());
        // The finalized record (with tx_hex) replaces the hit record
        // wholly; no temp file and no torn prefix remain.
        persist_hit_record_atomic(&path, b"{\"tx_hex\":\"abcd\"}\n").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"{\"tx_hex\":\"abcd\"}\n".to_vec());
        let names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["hit.json".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn fresh_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("mastercoin-pqsb-{tag}-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn atomic_probe_preserves_existing_record_and_leaves_no_scratch() {
        let dir = fresh_dir("probe-ok");
        let path = dir.join("hit.json");
        std::fs::write(&path, b"existing-record").unwrap();
        probe_hit_out_atomic(&path).unwrap();
        // The probe must not truncate or replace the caller's file...
        assert_eq!(std::fs::read(&path).unwrap(), b"existing-record".to_vec());
        // ...and must leave neither .tmp nor .probe behind.
        let names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["hit.json".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_probe_refuses_when_tmp_sibling_is_blocked() {
        // Attack (burn-and-strand): `path` itself is openable, so a
        // naive open() probe passes, but the sibling `.tmp` the
        // atomic persist needs is a directory. The probe must
        // refuse *before* any burn, exactly where
        // persist_hit_record_atomic would fail after it.
        let dir = fresh_dir("probe-blocked");
        let path = dir.join("hit.json");
        std::fs::write(&path, b"existing-record").unwrap();
        std::fs::create_dir_all(dir.join("hit.json.tmp")).unwrap();
        assert!(
            probe_hit_out_atomic(&path).is_err(),
            "probe must refuse when the .tmp sibling is blocked"
        );
        assert!(
            persist_hit_record_atomic(&path, b"x").is_err(),
            "persist must fail on the same blocked .tmp (probe/persist parity)"
        );
        // Neither failure may have destroyed the existing record.
        assert_eq!(std::fs::read(&path).unwrap(), b"existing-record".to_vec());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_probe_refuses_directory_target_and_preserves_probe_sibling() {
        // B-4: an existing directory at the target must refuse
        // pre-burn (rename over it fails only after the burn), and
        // the probe must not clobber a pre-existing `.probe` file.
        let dir = fresh_dir("probe-dirtarget");
        let target_dir = dir.join("outdir");
        std::fs::create_dir_all(&target_dir).unwrap();
        assert!(probe_hit_out_atomic(&target_dir).is_err());
        let path = dir.join("hit.json");
        std::fs::write(dir.join("hit.json.probe"), b"keep-me").unwrap();
        std::fs::write(dir.join("hit.json.tmp"), b"keep-tmp").unwrap();
        probe_hit_out_atomic(&path).unwrap();
        assert_eq!(
            std::fs::read(dir.join("hit.json.probe")).unwrap(),
            b"keep-me".to_vec()
        );
        assert_eq!(
            std::fs::read(dir.join("hit.json.tmp")).unwrap(),
            b"keep-tmp".to_vec()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_probe_refuses_missing_parent_directory() {
        let dir = fresh_dir("probe-missing");
        let path = dir.join("no_such_dir").join("hit.json");
        assert!(probe_hit_out_atomic(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
