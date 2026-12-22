//! Pure-hash Distance Puzzle prover (sub-job 2).
//!
//! The prover owns the secret scalar pool. Its job, per design doc
//! section 1.1: given a challenge set (from the grinder's winning
//! nonce), find one catching scalar per position via sorted lookup
//! over the pool's signed targets, audit all orderings of the opened
//! entries for the profile's mu bound, then assemble the witness
//! openings. The search loop is pure integer comparison against the
//! published predicate â€” written from that definition, not from any
//! existing solver (clean-room rule; see `keygen.rs` for the solver
//! table's provenance note).
//!
//! One-time discipline: [`DistanceProver::prove_with_lock`] burns the
//! lock via `begin_spend` *before* touching secret material, so a
//! failed prove (no catch, mu too high, parameter mismatch) still
//! retires the pool.
//!
//! Prototype scope: witness items are the 32-byte scalar openings
//! themselves. The full construction's ECDSA witness assembly
//! (Sigma values, A/B keys for the CHECKSIG blocks) is not part of
//! the pure-hash prototype; see `keygen.rs` and the milestone doc.

use crate::distance::{catch_at, challenge_d, Catch, ChallengeSet, DigestPair};
use crate::error::PqsbError;
use crate::keygen::{SecretPool, SolverTable};
use crate::lock::OneTimeLock;
use crate::params::{PuzzleParams, POSITIONS_H};

/// A complete selection at published shape: one catch per position,
/// in position order, with the mu the permutation audit measured.
/// Release requires `mu <= profile.mu()` â€” that inequality is
/// load-bearing in the forgery bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selection {
    pub catches: [Catch; POSITIONS_H],
    pub mu: u32,
}

/// A complete selection at arbitrary (prototype) shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PositionSelection {
    pub catches: Vec<Catch>,
    pub mu: u32,
}

/// Witness material for one spend: one 32-byte opening per position,
/// in position order. (Script schedule v0 consumes openings from the
/// top of the witness stack; membership is order-independent, and the
/// off-chain verifier binds item i to position i.)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendWitness {
    pub items: Vec<Vec<u8>>,
}

/// Prover interface at published shape (h=8). Implementations must
/// consume the one-time lock via `begin_spend` before releasing any
/// witness material.
pub trait Prover {
    /// Finds a valid selection for a challenge set, or reports that
    /// this candidate nonce does not catch on all positions (the
    /// common case; the grinder simply tries the next nonce).
    fn select(
        &self,
        lock: &OneTimeLock,
        challenges: &ChallengeSet,
    ) -> Result<Option<Selection>, PqsbError>;

    /// Assembles witness items from an audited selection.
    fn assemble(&self, selection: &Selection) -> Result<SpendWitness, PqsbError>;
}

/// Count injective assignments of distinct pool entries to positions
/// from per-position candidate lists (backtracking; first complete
/// assignment is returned by [`find_assignment`]).
fn find_assignment(candidates: &[Vec<Catch>]) -> Option<Vec<Catch>> {
    fn dfs(
        pos: usize,
        candidates: &[Vec<Catch>],
        used: &mut Vec<bool>,
        chosen: &mut Vec<Catch>,
    ) -> bool {
        if pos == candidates.len() {
            return true;
        }
        for c in &candidates[pos] {
            if !used[c.pool_index] {
                used[c.pool_index] = true;
                chosen.push(*c);
                if dfs(pos + 1, candidates, used, chosen) {
                    return true;
                }
                chosen.pop();
                used[c.pool_index] = false;
            }
        }
        false
    }
    let pool_span = candidates
        .iter()
        .flat_map(|v| v.iter().map(|c| c.pool_index))
        .max()
        .map(|m| m + 1)
        .unwrap_or(0);
    let mut used = vec![false; pool_span];
    let mut chosen = Vec::with_capacity(candidates.len());
    if dfs(0, candidates, &mut used, &mut chosen) {
        Some(chosen)
    } else {
        None
    }
}

/// The mu audit: count orderings (bijections) of the *selected* pool
/// entries under which every position still catches. At published
/// parameters the release rule is mu <= 1 (or <= 2 for the 95-bit
/// profile); at weak prototype parameters the bound is the test
/// parameter's `max_mu`. Cost is h! predicate-matrix lookups in the
/// worst case with DFS pruning â€” 8! = 40,320 at published shape.
pub fn audit_mu(
    pool_scalars: &[crate::distance::Scalar],
    pairs: &[DigestPair],
    selected: &[Catch],
    puzzle: &PuzzleParams,
) -> u32 {
    let h = pairs.len();
    // catch_ok[pos][k]: does selected entry k (by its pool_index)
    // catch position pos? Only selected indices are ever read from
    // `pool_scalars`, so callers (the verifier) may pass a sparse
    // view rebuilt from a witness.
    let mut ok: Vec<Vec<bool>> = Vec::with_capacity(h);
    for pair in pairs {
        let d = challenge_d(pair);
        let row: Vec<bool> = selected
            .iter()
            .map(|c| {
                catch_at(c.pool_index, &pool_scalars[c.pool_index], d, puzzle.half_width).is_some()
            })
            .collect();
        ok.push(row);
    }
    fn count(pos: usize, ok: &[Vec<bool>], used: &mut Vec<bool>) -> u32 {
        if pos == ok.len() {
            return 1;
        }
        let mut total = 0u32;
        for k in 0..ok[pos].len() {
            if ok[pos][k] && !used[k] {
                used[k] = true;
                total = total.saturating_add(count(pos + 1, ok, used));
                used[k] = false;
            }
        }
        total
    }
    let mut used = vec![false; selected.len()];
    count(0, &ok, &mut used)
}

/// The pure-hash prover. Holds the secret pool and its sorted solver
/// table; all selection logic is integer comparison.
#[derive(Debug)]
pub struct DistanceProver {
    pool: SecretPool,
    table: SolverTable,
    puzzle: PuzzleParams,
}

impl DistanceProver {
    pub fn new(pool: SecretPool, puzzle: PuzzleParams) -> Result<Self, PqsbError> {
        if pool.len() != puzzle.pool_size {
            return Err(PqsbError::InvalidParams(format!(
                "pool holds {} scalars but parameters require {}",
                pool.len(),
                puzzle.pool_size
            )));
        }
        if puzzle.positions > POSITIONS_H {
            return Err(PqsbError::InvalidParams(format!(
                "positions {} exceeds the mu-audit bound of {POSITIONS_H} (factorial audit)",
                puzzle.positions
            )));
        }
        let table = SolverTable::new(&pool);
        Ok(Self { pool, table, puzzle })
    }

    pub fn pool(&self) -> &SecretPool {
        &self.pool
    }

    pub fn puzzle(&self) -> &PuzzleParams {
        &self.puzzle
    }

    /// Select distinct catches for one candidate's chained pairs.
    /// `Ok(None)` is the ordinary grind miss. On success the mu audit
    /// has been computed (but not yet compared against `max_mu` â€”
    /// use [`PositionSelection`] with `mu` checked by the release
    /// path, or call [`Self::prove_with_lock`]).
    pub fn select_pairs(
        &self,
        pairs: &[DigestPair],
    ) -> Result<Option<PositionSelection>, PqsbError> {
        if pairs.len() != self.puzzle.positions {
            return Err(PqsbError::InvalidParams(format!(
                "expected {} chained pairs, got {}",
                self.puzzle.positions,
                pairs.len()
            )));
        }
        let mut candidates: Vec<Vec<Catch>> = Vec::with_capacity(pairs.len());
        for pair in pairs {
            let d = challenge_d(pair);
            let cands = self.table.candidates_for(&self.pool, d, self.puzzle.half_width);
            if cands.is_empty() {
                return Ok(None);
            }
            candidates.push(cands);
        }
        let Some(catches) = find_assignment(&candidates) else {
            return Ok(None);
        };
        let mu = audit_mu(self.pool.scalars(), pairs, &catches, &self.puzzle);
        Ok(Some(PositionSelection { catches, mu }))
    }

    /// Assemble witness openings from a selection, enforcing distinct
    /// pool indices (defence in depth: `select_pairs` already
    /// guarantees this, but `assemble` trusts no caller).
    pub fn assemble_pairs(&self, selection: &PositionSelection) -> Result<SpendWitness, PqsbError> {
        if selection.catches.len() != self.puzzle.positions {
            return Err(PqsbError::InvalidWitness(format!(
                "selection has {} catches for {} positions",
                selection.catches.len(),
                self.puzzle.positions
            )));
        }
        let mut items = Vec::with_capacity(selection.catches.len());
        let mut seen: Vec<usize> = Vec::new();
        for c in &selection.catches {
            if c.pool_index >= self.pool.len() {
                return Err(PqsbError::InvalidWitness(format!(
                    "pool index {} out of range",
                    c.pool_index
                )));
            }
            if seen.contains(&c.pool_index) {
                return Err(PqsbError::InvalidWitness(format!(
                    "pool index {} opened twice in one selection",
                    c.pool_index
                )));
            }
            seen.push(c.pool_index);
            items.push(self.pool.scalar(c.pool_index).to_vec());
        }
        Ok(SpendWitness { items })
    }

    /// Burn-first release path: burn the one-time lock, *then* select
    /// and assemble. Every failure after the first line still leaves
    /// the lock burned. Enforces `mu <= puzzle.max_mu`.
    pub fn prove_with_lock(
        &self,
        lock: &mut OneTimeLock,
        pairs: &[DigestPair],
    ) -> Result<SpendWitness, PqsbError> {
        let lock_params = lock.begin_spend()?; // burn first, always
        let expected = PuzzleParams::published(lock_params.profile);
        if expected != self.puzzle {
            return Err(PqsbError::InvalidParams(format!(
                "lock profile {:?} implies pool={} positions={} max_mu={}, prover holds pool={} positions={} max_mu={}; refusing (lock remains burned)",
                lock_params.profile,
                expected.pool_size,
                expected.positions,
                expected.max_mu,
                self.puzzle.pool_size,
                self.puzzle.positions,
                self.puzzle.max_mu
            )));
        }
        let selection = self
            .select_pairs(pairs)?
            .ok_or_else(|| PqsbError::InvalidWitness(
                "challenge set does not catch on all positions".into(),
            ))?;
        if selection.mu > self.puzzle.max_mu {
            return Err(PqsbError::InvalidWitness(format!(
                "mu audit counted {} valid orderings, release bound is {}",
                selection.mu, self.puzzle.max_mu
            )));
        }
        self.assemble_pairs(&selection)
    }
}

impl Prover for DistanceProver {
    fn select(
        &self,
        lock: &OneTimeLock,
        challenges: &ChallengeSet,
    ) -> Result<Option<Selection>, PqsbError> {
        // `select` is the pure query half of the trait (it takes
        // &OneTimeLock and therefore cannot burn); the burning
        // release path is `prove_with_lock`. Still validate the lock
        // context so a mismatched query fails loudly.
        let expected = PuzzleParams::published(lock.params().profile);
        if expected != self.puzzle {
            return Err(PqsbError::InvalidParams(
                "prover parameters do not match the lock profile's published parameters".into(),
            ));
        }
        let Some(sel) = self.select_pairs(&challenges.pairs)? else {
            return Ok(None);
        };
        let mut catches = [Catch {
            pool_index: 0,
            positive: true,
            t: [0u8; 32],
        }; POSITIONS_H];
        catches.copy_from_slice(&sel.catches);
        Ok(Some(Selection { catches, mu: sel.mu }))
    }

    fn assemble(&self, selection: &Selection) -> Result<SpendWitness, PqsbError> {
        self.assemble_pairs(&PositionSelection {
            catches: selection.catches.to_vec(),
            mu: selection.mu,
        })
    }
}

/// Fail-closed stub retained from sub-job 1 for API consumers that
/// must be physically unable to produce a spend (e.g. read-only
/// tooling). New spend paths use [`DistanceProver`].
#[derive(Debug, Default)]
pub struct SkeletonProver;

impl Prover for SkeletonProver {
    fn select(
        &self,
        _lock: &OneTimeLock,
        _challenges: &ChallengeSet,
    ) -> Result<Option<Selection>, PqsbError> {
        Err(PqsbError::NotImplemented("skeleton prover"))
    }

    fn assemble(&self, _selection: &Selection) -> Result<SpendWitness, PqsbError> {
        Err(PqsbError::NotImplemented("skeleton prover"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::distance::DigestPair;
    use crate::params::{PqsbParams, SecurityProfile};
    use crate::u256::U256;
    use mastercoin_wire::Network;

    #[test]
    fn skeleton_prover_refuses_every_spend() {
        let lock = OneTimeLock::new(
            PqsbParams::new(SecurityProfile::Bits80, Network::Regtest).unwrap(),
        );
        let challenges = ChallengeSet {
            pairs: [DigestPair { z0: [0u8; 32], z1: [1u8; 32] }; POSITIONS_H],
        };
        let prover = SkeletonProver;
        assert!(matches!(
            prover.select(&lock, &challenges),
            Err(PqsbError::NotImplemented(_))
        ));
    }

    /// Build chained digests that plant a catch at every position:
    /// choose even scalars/t so d = s + t is even, then walk the
    /// chain backwards with z_{i+1} = z_i - d/2 (mod q).
    fn planted_pairs(pool: &SecretPool, entries: &[usize]) -> Vec<DigestPair> {
        let mut pairs = Vec::new();
        let mut z = U256::from_u64(123_456_789);
        for &idx in entries {
            let s = U256::from_be_bytes(pool.scalar(idx));
            // s is even by construction in these tests; t = 2.
            let d = s.add_mod_q(U256::from_u64(2));
            let half = d.shr(1);
            // shr(1) is exact halving only for the integer d when the
            // add did not wrap mod q; test scalars are tiny, so fine.
            let z_next = z.sub_mod_q(half);
            pairs.push(DigestPair {
                z0: z.to_be_bytes(),
                z1: z_next.to_be_bytes(),
            });
            z = z_next;
        }
        pairs
    }

    fn tiny_even_pool(n: usize) -> SecretPool {
        SecretPool::from_scalars(
            (0..n)
                .map(|i| U256::from_u64(2 * (1000 + 10_000 * i as u64)).to_be_bytes())
                .collect(),
        )
        .unwrap()
    }

    #[test]
    fn prover_selects_planted_published_shape() {
        // Published shape (105/8, Bits80 L) with planted challenges:
        // selection, per-catch verification, and a real mu audit over
        // 8 positions â€” no grind involved, runs in milliseconds.
        let puzzle = PuzzleParams::published(SecurityProfile::Bits80);
        let pool = tiny_even_pool(puzzle.pool_size);
        let prover = DistanceProver::new(pool.clone(), puzzle).unwrap();
        let entries = [0usize, 10, 20, 30, 40, 50, 60, 70];
        let pairs = planted_pairs(&pool, &entries);
        let sel = prover.select_pairs(&pairs).unwrap().expect("planted must select");
        assert_eq!(sel.catches.len(), POSITIONS_H);
        // Distinct indices, every catch re-verified from scratch.
        let mut idx: Vec<usize> = sel.catches.iter().map(|c| c.pool_index).collect();
        idx.sort_unstable();
        idx.dedup();
        assert_eq!(idx.len(), POSITIONS_H);
        for (c, pair) in sel.catches.iter().zip(pairs.iter()) {
            let d = crate::distance::challenge_d(pair);
            assert!(crate::distance::verify_catch(
                pool.scalar(c.pool_index),
                d,
                puzzle.half_width,
                c
            ));
        }
        assert!(sel.mu >= 1, "identity ordering must count");
        let witness = prover.assemble_pairs(&sel).unwrap();
        assert_eq!(witness.items.len(), POSITIONS_H);
        for (item, c) in witness.items.iter().zip(sel.catches.iter()) {
            assert_eq!(item.as_slice(), pool.scalar(c.pool_index).as_slice());
        }
    }

    #[test]
    fn prover_miss_is_none_not_error() {
        let puzzle = PuzzleParams::prototype_test();
        let pool = SecretPool::from_seed(&[5u8; 32], puzzle.pool_size).unwrap();
        let prover = DistanceProver::new(pool, puzzle).unwrap();
        // Digests chosen with no relation to the pool at a *tiny* L
        // via a dedicated prover, so a miss is overwhelmingly certain
        // but the assertion that matters is the Ok(None) contract.
        let hard = PuzzleParams::new(16, 3, U256::from_u64(1000), 1).unwrap();
        let pool2 = SecretPool::from_seed(&[5u8; 32], 16).unwrap();
        let prover2 = DistanceProver::new(pool2, hard).unwrap();
        let pairs = vec![
            DigestPair { z0: [1u8; 32], z1: [2u8; 32] },
            DigestPair { z0: [3u8; 32], z1: [4u8; 32] },
            DigestPair { z0: [5u8; 32], z1: [6u8; 32] },
        ];
        assert_eq!(prover2.select_pairs(&pairs).unwrap(), None);
        // Wrong pair count is an error, never a silent miss.
        assert!(prover.select_pairs(&pairs[..2]).is_err());
    }

    #[test]
    fn prove_with_lock_burns_first_on_failure() {
        // Checklists 4/9: a failed prove still burns, and a second
        // attempt is LockAlreadyUsed â€” never a retry on the same pool.
        let puzzle = PuzzleParams::published(SecurityProfile::Bits80);
        let pool = tiny_even_pool(puzzle.pool_size);
        let prover = DistanceProver::new(pool, puzzle).unwrap();
        let pairs = vec![DigestPair { z0: [8u8; 32], z1: [9u8; 32] }; POSITIONS_H];
        let mut lock = OneTimeLock::new(
            PqsbParams::new(SecurityProfile::Bits80, Network::Regtest).unwrap(),
        );
        // This challenge set will not select with mu <= 1 at these
        // parameters; whatever the exact error, the lock must burn.
        let _ = prover.prove_with_lock(&mut lock, &pairs);
        assert_eq!(lock.state(), crate::lock::LockState::Burned);
        assert_eq!(
            prover.prove_with_lock(&mut lock, &pairs),
            Err(PqsbError::LockAlreadyUsed)
        );
    }

    #[test]
    fn prove_with_lock_burns_first_on_profile_mismatch() {
        // Prototype prover + published-profile lock: parameter
        // mismatch is reported *after* the burn.
        let puzzle = PuzzleParams::prototype_test();
        let pool = SecretPool::from_seed(&[5u8; 32], puzzle.pool_size).unwrap();
        let prover = DistanceProver::new(pool, puzzle).unwrap();
        let mut lock = OneTimeLock::new(
            PqsbParams::new(SecurityProfile::Bits96, Network::Regtest).unwrap(),
        );
        let pairs = vec![DigestPair { z0: [0u8; 32], z1: [1u8; 32] }; 3];
        assert!(matches!(
            prover.prove_with_lock(&mut lock, &pairs),
            Err(PqsbError::InvalidParams(_))
        ));
        assert_eq!(lock.state(), crate::lock::LockState::Burned);
    }

    #[test]
    fn assemble_rejects_duplicate_opening() {
        let puzzle = PuzzleParams::prototype_test();
        let pool = SecretPool::from_seed(&[5u8; 32], puzzle.pool_size).unwrap();
        let prover = DistanceProver::new(pool, puzzle).unwrap();
        let dup = Catch {
            pool_index: 2,
            positive: true,
            t: U256::ONE.to_be_bytes(),
        };
        let sel = PositionSelection {
            catches: vec![dup, dup, Catch { pool_index: 3, ..dup }],
            mu: 1,
        };
        assert!(matches!(
            prover.assemble_pairs(&sel),
            Err(PqsbError::InvalidWitness(_))
        ));
    }

    #[test]
    fn mu_audit_counts_planted_swap() {
        // Two positions, two scalars placed so both catch both
        // positions at a wide L: mu must be 2, not 1.
        let puzzle = PuzzleParams::new(2, 2, U256::from_u64(1_000_000), 4).unwrap();
        let pool = tiny_even_pool(2); // s = 2000, 22000
        let pairs = planted_pairs(&pool, &[0, 1]);
        let selected = vec![
            Catch { pool_index: 0, positive: true, t: U256::from_u64(2).to_be_bytes() },
            Catch { pool_index: 1, positive: true, t: U256::from_u64(2).to_be_bytes() },
        ];
        // d_0 = 2002 (near s0 by 2, near s1=22000? |2002-22000| = 19998
        // <= 1_000_000 yes; also near -s1? doesn't matter) and
        // d_1 = 22002 likewise within 1e6 of both. So both orderings
        // catch and mu == 2.
        assert_eq!(audit_mu(pool.scalars(), &pairs, &selected, &puzzle), 2);
    }
}

