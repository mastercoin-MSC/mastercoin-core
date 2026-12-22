//! Off-chain verifier mirror (sub-job 2).
//!
//! On-chain verification in the full construction is stock Bitcoin
//! Script; this Rust verifier is the *mirror* used to check a
//! prover's output before broadcast and to give the regtest harness
//! (Gate 1) an independent implementation to diff against
//! `omnicored`'s Script execution. It re-derives everything from the
//! commitments and digests and trusts nothing the prover computed:
//!
//! 1. witness shape (one 32-byte opening per position, policy sizes);
//! 2. each opening's HASH160 is in the pool, at a *distinct* index;
//! 3. each opened scalar catches its position's challenge value
//!    under the exact predicate, with the claimed-independent t
//!    recomputed by `distance::scalar_catches`;
//! 4. the mu audit over the opened entries is within the parameter
//!    bound;
//! 5. optionally (`verify_with_script`), the schedule-v0 witness
//!    script itself executes to a single true item under the
//!    minimal interpreter in `script_eval.rs`.
//!
//! A mirror that silently accepts everything would be worse than
//! none: every failure is `Ok(false)` for shape-valid-but-wrong
//! material, or a loud `Err` for structurally impossible input.

use crate::distance::{chained_pairs, challenge_d, scalar_catches, Catch};
use crate::error::PqsbError;
use crate::params::{PqsbParams, PuzzleParams};
use crate::prover::{audit_mu, SpendWitness};
use crate::script::{
    CommitmentPool, MAX_STANDARD_WITNESS_ITEM_SIZE, MAX_STANDARD_WITNESS_STACK_ITEMS,
};
use crate::script_eval::eval_witness_script;

/// Off-chain verification mirror interface (published shape).
pub trait Verifier {
    /// Verifies witness material against a commitment pool and the
    /// sighash digests of the exact transaction being authorized.
    /// `digests` are the h+1 chained BIP 143 sighashes.
    fn verify(
        &self,
        params: &PqsbParams,
        pool: &CommitmentPool,
        digests: &[[u8; 32]],
        witness: &SpendWitness,
    ) -> Result<bool, PqsbError>;
}

/// Full mirror checks of a prototype spend. Returns the reconstructed
/// catches on success (useful diagnostics: which entries opened, at
/// what t) — or `Ok(None)` if any check fails. Structural nonsense
/// (wrong digest count, pool size mismatch) is an `Err`.
///
/// Note what verification needs: only commitments and digests. The
/// openings in the witness *are* the scalars in this prototype, so
/// the predicate check reads each scalar from its opening. The mu
/// audit's scalar view is likewise rebuilt from the witness itself,
/// never from prover state.
pub fn verify_prototype_spend(
    puzzle: &PuzzleParams,
    pool: &CommitmentPool,
    digests: &[[u8; 32]],
    witness: &SpendWitness,
) -> Result<Option<Vec<Catch>>, PqsbError> {
    if pool.commitments.len() != puzzle.pool_size {
        return Err(PqsbError::InvalidParams(format!(
            "pool holds {} commitments but parameters require {}",
            pool.commitments.len(),
            puzzle.pool_size
        )));
    }
    if digests.len() != puzzle.positions + 1 {
        return Err(PqsbError::InvalidWitness(format!(
            "expected {} chained digests, got {}",
            puzzle.positions + 1,
            digests.len()
        )));
    }
    // 1. Shape.
    if witness.items.len() != puzzle.positions
        || witness.items.len() > MAX_STANDARD_WITNESS_STACK_ITEMS
    {
        return Ok(None);
    }
    if witness
        .items
        .iter()
        .any(|i| i.len() != 32 || i.len() > MAX_STANDARD_WITNESS_ITEM_SIZE)
    {
        return Ok(None);
    }
    // 2. Distinct pool membership per position.
    let mut indices: Vec<usize> = Vec::with_capacity(witness.items.len());
    for item in &witness.items {
        let Some(idx) = pool.index_of_opening(item) else {
            return Ok(None);
        };
        if indices.contains(&idx) {
            return Ok(None); // same entry opened twice
        }
        indices.push(idx);
    }
    // 3. Per-position predicate, recomputed from the openings.
    let pairs = chained_pairs(digests);
    let mut catches: Vec<Catch> = Vec::with_capacity(pairs.len());
    for (pos, pair) in pairs.iter().enumerate() {
        let mut scalar = [0u8; 32];
        scalar.copy_from_slice(&witness.items[pos]);
        let s = crate::u256::U256::from_be_bytes(&scalar).reduce_mod_q();
        // An opening that reduces mod q must still be the committed
        // scalar; reduction changing the value means the committed
        // bytes were >= q, which keygen refuses — reject here too.
        if s.to_be_bytes() != scalar {
            return Ok(None);
        }
        let d = challenge_d(pair);
        let Some((positive, t)) = scalar_catches(d, s, puzzle.half_width) else {
            return Ok(None);
        };
        catches.push(Catch {
            pool_index: indices[pos],
            positive,
            t: t.to_be_bytes(),
        });
    }
    // 4. Mu audit over the opened entries. `audit_mu` reads the
    // scalar view only at selected indices, so rebuild a sparse view
    // from the witness: opened scalars at their pool indices, zeros
    // elsewhere (never read).
    let mut view: Vec<[u8; 32]> = vec![[0u8; 32]; puzzle.pool_size];
    for (pos, &idx) in indices.iter().enumerate() {
        view[idx].copy_from_slice(&witness.items[pos]);
    }
    let mu = audit_mu(&view, &pairs, &catches, puzzle);
    if mu == 0 || mu > puzzle.max_mu {
        return Ok(None);
    }
    Ok(Some(catches))
}

/// The mirror checks plus schedule-v0 script execution.
pub fn verify_with_script(
    puzzle: &PuzzleParams,
    pool: &CommitmentPool,
    witness_script: &[u8],
    digests: &[[u8; 32]],
    witness: &SpendWitness,
) -> Result<bool, PqsbError> {
    if verify_prototype_spend(puzzle, pool, digests, witness)?.is_none() {
        return Ok(false);
    }
    eval_witness_script(witness_script, &witness.items)
}

/// The verifier at published shape.
#[derive(Debug, Clone, Copy)]
pub struct DistanceVerifier {
    pub puzzle: PuzzleParams,
}

impl Verifier for DistanceVerifier {
    fn verify(
        &self,
        params: &PqsbParams,
        pool: &CommitmentPool,
        digests: &[[u8; 32]],
        witness: &SpendWitness,
    ) -> Result<bool, PqsbError> {
        let expected = PuzzleParams::published(params.profile);
        if expected != self.puzzle {
            return Err(PqsbError::InvalidParams(
                "verifier parameters do not match the lock profile's published parameters".into(),
            ));
        }
        Ok(verify_prototype_spend(&self.puzzle, pool, digests, witness)?.is_some())
    }
}

/// Fail-closed stub retained from sub-job 1.
#[derive(Debug, Default)]
pub struct SkeletonVerifier;

impl Verifier for SkeletonVerifier {
    fn verify(
        &self,
        _params: &PqsbParams,
        _pool: &CommitmentPool,
        _digests: &[[u8; 32]],
        _witness: &SpendWitness,
    ) -> Result<bool, PqsbError> {
        Err(PqsbError::NotImplemented("skeleton verifier"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::distance::chained_pairs;
    use crate::keygen::SecretPool;
    use crate::params::{SecurityProfile, POOL_SIZE_N};
    use crate::prover::DistanceProver;
    use crate::script::build_prototype_witness_script;
    use crate::u256::U256;
    use mastercoin_wire::Network;

    #[test]
    fn skeleton_verifier_affirms_nothing() {
        let params = PqsbParams::new(SecurityProfile::Bits96, Network::Regtest).unwrap();
        let distinct: Vec<[u8; 20]> = (0..POOL_SIZE_N)
            .map(|i| {
                let mut c = [0u8; 20];
                c[0] = (i + 1) as u8;
                c
            })
            .collect();
        let pool = CommitmentPool::new(distinct).unwrap();
        let digests = [[9u8; 32]; 9];
        let witness = SpendWitness { items: vec![vec![1u8; 71]; 44] };
        let v = SkeletonVerifier;
        assert!(matches!(
            v.verify(&params, &pool, &digests, &witness),
            Err(PqsbError::NotImplemented(_))
        ));
    }

    /// Plant a full prototype spend without grinding: walk a digest
    /// chain backwards from chosen even scalars (same trick as the
    /// prover tests), then prove and verify.
    fn planted_fixture() -> (PuzzleParams, SecretPool, CommitmentPool, Vec<[u8; 32]>, SpendWitness) {
        let puzzle = PuzzleParams::new(16, 3, U256::from_u64(5000), 8).unwrap();
        let pool = SecretPool::from_scalars(
            (0..16)
                .map(|i| U256::from_u64(2 * (1000 + 1_000_000 * i as u64)).to_be_bytes())
                .collect(),
        )
        .unwrap();
        let commitments = CommitmentPool::new_sized(pool.commitments(), 16).unwrap();
        // entries 1, 5, 9 with t = 2 each; s and t even => d even.
        let entries = [1usize, 5, 9];
        let mut digests: Vec<[u8; 32]> = Vec::new();
        let mut z = U256::from_u64(987_654_321);
        digests.push(z.to_be_bytes());
        for &idx in &entries {
            let s = U256::from_be_bytes(pool.scalar(idx));
            let d = s.add_mod_q(U256::from_u64(2));
            z = z.sub_mod_q(d.shr(1));
            digests.push(z.to_be_bytes());
        }
        let prover = DistanceProver::new(pool.clone(), puzzle).unwrap();
        let pairs = chained_pairs(&digests);
        let sel = prover.select_pairs(&pairs).unwrap().expect("planted");
        let witness = prover.assemble_pairs(&sel).unwrap();
        (puzzle, pool, commitments, digests, witness)
    }

    #[test]
    fn verifier_accepts_planted_spend_and_script() {
        let (puzzle, _pool, commitments, digests, witness) = planted_fixture();
        let hints = verify_prototype_spend(&puzzle, &commitments, &digests, &witness)
            .unwrap()
            .expect("valid spend");
        assert_eq!(hints.len(), 3);
        // Selected indices may differ from the planted ones if another
        // scalar also catches (audit allows mu<=8 here), but every
        // hint must re-verify and indices must be distinct.
        let mut seen = Vec::new();
        for h in &hints {
            assert!(!seen.contains(&h.pool_index));
            seen.push(h.pool_index);
        }
        let script = build_prototype_witness_script(&commitments, &puzzle).unwrap();
        assert!(verify_with_script(&puzzle, &commitments, &script, &digests, &witness).unwrap());
    }

    #[test]
    fn verifier_rejects_forgeries() {
        let (puzzle, pool, commitments, digests, witness) = planted_fixture();

        // (a) Opening not in the pool.
        let mut w = witness.clone();
        w.items[0] = vec![0xEE; 32];
        assert_eq!(verify_prototype_spend(&puzzle, &commitments, &digests, &w).unwrap(), None);

        // (b) Same opening twice (distinctness) — even if it catches
        // one position, reuse is refused.
        let mut w = witness.clone();
        w.items[1] = w.items[0].clone();
        assert_eq!(verify_prototype_spend(&puzzle, &commitments, &digests, &w).unwrap(), None);

        // (c) Wrong transaction: flip one digest byte (the mempool
        // redirect attack at mirror level). The tampered position
        // must stop catching (overwhelmingly; L=5000 here).
        let mut d2 = digests.clone();
        d2[1][0] ^= 0xFF;
        assert_eq!(verify_prototype_spend(&puzzle, &commitments, &d2, &witness).unwrap(), None);

        // (d) A different pool scalar that is in the pool but does
        // not catch position 0.
        let in_pool_but_wrong = {
            let opened: Vec<&Vec<u8>> = witness.items.iter().collect();
            (0..pool.len())
                .map(|i| pool.scalar(i))
                .find(|s| !opened.iter().any(|o| o.as_slice() == s.as_slice()))
                .unwrap()
        };
        let mut w = witness.clone();
        w.items[0] = in_pool_but_wrong.to_vec();
        assert_eq!(verify_prototype_spend(&puzzle, &commitments, &digests, &w).unwrap(), None);

        // (e) Shape attacks: missing item, short item.
        let mut w = witness.clone();
        w.items.pop();
        assert_eq!(verify_prototype_spend(&puzzle, &commitments, &digests, &w).unwrap(), None);
        let mut w = witness.clone();
        w.items[0] = vec![1u8; 31];
        assert_eq!(verify_prototype_spend(&puzzle, &commitments, &digests, &w).unwrap(), None);

        // (f) Structural nonsense is an Err, not Ok(None).
        assert!(verify_prototype_spend(&puzzle, &commitments, &digests[..2], &witness).is_err());
    }

    #[test]
    fn verifier_enforces_mu_bound() {
        // Same planted spend, but demand max_mu = 0-ish discipline via
        // a stricter parameter set: rebuild with max_mu=1 and wide L
        // where the audit in the fixture verifiably exceeds 1 only if
        // the fixture's own mu does. Deterministic core assertion:
        // with L huge (2^248) and clustered tiny scalars, many
        // orderings catch, so max_mu=1 verification must fail.
        let wide = PuzzleParams::new(16, 3, U256::pow2(248), 1).unwrap();
        let (puzzle, _pool, commitments, digests, witness) = planted_fixture();
        if verify_prototype_spend(&puzzle, &commitments, &digests, &witness)
            .unwrap()
            .is_some()
        {
            // At wide L the same openings catch (t=2 <= L), so the
            // only possible failure left is the mu bound. The tiny
            // clustered scalars make mu > 1 (each d is within 2^248
            // of several +/- targets among the opened set's
            // neighbourhoods: d values are ~2e6..2e7, opened scalars
            // ~2e6..1.8e7 — all pairwise within 2^248, and their
            // negations are within d + s of d cyclically).
            assert_eq!(
                verify_prototype_spend(&wide, &commitments, &digests, &witness).unwrap(),
                None,
                "mu>1 must be refused at max_mu=1"
            );
        }
    }
}
