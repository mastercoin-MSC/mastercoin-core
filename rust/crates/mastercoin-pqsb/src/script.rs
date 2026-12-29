//! Witness-script (`schedule-v0` prototype), opcode helpers, and BIP 141
//! `P2SH-P2WSH` wrapper construction.
//!
//! **Looking for the full 2,526-byte, 201-counted-op, 105-commitment, 3-pin,
//! 33-ECDSA-check on-chain `PQSB-SegWit` witness script?** See
//! [`crate::segwit_v0::build_published_witness_script`]. This module retains
//! the shared [`CommitmentPool`], [`P2shP2wshWrapper`], [`count_ops`], and
//! [`codeseparator_suffix_starts`] primitives together with sub-job 2's
//! small-parameter `schedule-v0` membership builder
//! ([`build_prototype_witness_script`]).
//!
//! What this module builds instead is an original *prototype schedule
//! v0* of our own design, small enough to be obviously correct:
//!
//! * The witness supplies one 32-byte opening per position.
//! * For each position the script HASH160s the top opening and checks
//!   set membership against every pool commitment with an
//!   OVER/EQUAL/BOOLOR accumulation, then VERIFYs the accumulator.
//! * One OP_CODESEPARATOR terminates each position block, giving the
//!   h+1 chained scriptCode suffixes the BIP 143 digest chain in
//!   `sighash.rs` is defined over (the separator is a no-op in
//!   execution; the real construction's paired CHECKSIGs are where it
//!   would bite on-chain).
//! * A trailing OP_1 leaves exactly one true item (BIP 141 cleanstack).
//!
//! Costs: 3 counted ops per commitment per position. At prototype
//! parameters (N=16, h=3) that is 156 counted ops in a ~1.2 kB script â€”
//! inside standard P2WSH policy. At published parameters (105, 8) it
//! is 2,552 counted ops, far outside policy, and the builder *refuses*
//! rather than emitting a nonstandard script while claiming the
//! published profile. The distance relation itself (catch, distinct
//! indices, t bounds, mu audit) is enforced in this prototype by the
//! off-chain verifier mirror; on-chain, schedule v0 enforces pool
//! membership of the openings only. Closing that gap is the published
//! schedule's job and remains gated work â€” see the milestone doc.
//! Schedule v0 must never be described as the published script.

use mastercoin_wire::hash::{hash160, sha256};
use mastercoin_wire::script::p2sh_script_pubkey;

use crate::error::PqsbError;
use crate::params::{PqsbParams, PuzzleParams};

/// One pool commitment: HASH160 of the opening.
pub type Commitment = [u8; 20];
/// SHA256(opening): the tag a multi-position pin checks via RIPEMD160.
pub type Tag = [u8; 32];

pub const OP_0: u8 = 0x00;
pub const OP_1: u8 = 0x51;
pub const OP_2: u8 = 0x52;
pub const OP_3: u8 = 0x53;
pub const OP_4: u8 = 0x54;
pub const OP_VERIFY: u8 = 0x69;
pub const OP_2DROP: u8 = 0x6d;
pub const OP_3DUP: u8 = 0x6f;
pub const OP_2OVER: u8 = 0x70;
pub const OP_DUP: u8 = 0x76;
pub const OP_NIP: u8 = 0x77;
pub const OP_OVER: u8 = 0x78;
pub const OP_PICK: u8 = 0x79;
pub const OP_ROLL: u8 = 0x7a;
pub const OP_ROT: u8 = 0x7b;
pub const OP_SIZE: u8 = 0x82;
pub const OP_EQUAL: u8 = 0x87;
pub const OP_EQUALVERIFY: u8 = 0x88;
pub const OP_ABS: u8 = 0x90;
pub const OP_ADD: u8 = 0x93;
pub const OP_SUB: u8 = 0x94;
pub const OP_BOOLOR: u8 = 0x9b;
pub const OP_RIPEMD160: u8 = 0xa6;
pub const OP_HASH160: u8 = 0xa9;
pub const OP_CODESEPARATOR: u8 = 0xab;
pub const OP_CHECKSIG: u8 = 0xac;
pub const OP_CHECKSIGVERIFY: u8 = 0xad;

/// Standard P2WSH relay-policy ceilings (Bitcoin Core policy, not
/// consensus): script size, counted ops, witness stack elements, and
/// per-element size for the *spend* to be relayed by default nodes.
pub const MAX_STANDARD_WITNESS_SCRIPT_SIZE: usize = 3_600;
pub const MAX_OPS_PER_SCRIPT: usize = 201;
pub const MAX_STANDARD_WITNESS_STACK_ITEMS: usize = 100;
pub const MAX_STANDARD_WITNESS_ITEM_SIZE: usize = 80;

/// The commitment pool that the witness script checks membership
/// against, in pool order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitmentPool {
    pub commitments: Vec<Commitment>,
}

impl CommitmentPool {
    /// Bound-checked construction at the published pool size
    /// (checklist item 8): the pool size is a construction constant,
    /// not a count trusted from input bytes.
    pub fn new(commitments: Vec<Commitment>) -> Result<Self, PqsbError> {
        if commitments.len() != crate::params::POOL_SIZE_N {
            return Err(PqsbError::InvalidParams(format!(
                "commitment pool must hold exactly {} entries, got {}",
                crate::params::POOL_SIZE_N,
                commitments.len()
            )));
        }
        Self::validate_entries(&commitments)?;
        Ok(Self { commitments })
    }

    /// Pool for arbitrary (prototype) parameters. Same entry hygiene;
    /// size is checked against the caller's `PuzzleParams` by the
    /// builders/verifier instead of the published constant.
    pub fn new_sized(commitments: Vec<Commitment>, expected: usize) -> Result<Self, PqsbError> {
        if commitments.len() != expected {
            return Err(PqsbError::InvalidParams(format!(
                "commitment pool must hold exactly {expected} entries, got {}",
                commitments.len()
            )));
        }
        Self::validate_entries(&commitments)?;
        Ok(Self { commitments })
    }

    fn validate_entries(commitments: &[Commitment]) -> Result<(), PqsbError> {
        if commitments.iter().any(|c| c.iter().all(|&b| b == 0)) {
            return Err(PqsbError::InvalidParams(
                "all-zero commitment in pool (empty-script class); refusing".into(),
            ));
        }
        for i in 0..commitments.len() {
            if commitments[..i].contains(&commitments[i]) {
                return Err(PqsbError::InvalidParams(format!(
                    "duplicate commitment at pool index {i}"
                )));
            }
        }
        Ok(())
    }

    /// Index of the commitment equal to HASH160(opening), if present.
    pub fn index_of_opening(&self, opening: &[u8]) -> Option<usize> {
        let h = hash160(opening);
        self.commitments.iter().position(|c| *c == h)
    }
}

/// Counted-op total of a schedule-v0 script for `positions` blocks
/// over `pool_size` commitments, using the same rule as
/// [`count_ops`]: HASH160 + VERIFY + NIP per block plus
/// OVER/EQUAL/BOOLOR per commitment. OP_0, pushes, OP_1, and
/// OP_CODESEPARATOR: OP_CODESEPARATOR *is* > OP_16 and therefore
/// counts under Bitcoin Core's GetOpCount â€” it is included below.
pub fn prototype_script_ops(pool_size: usize, positions: usize) -> usize {
    // per block: HASH160, NIP, VERIFY, CODESEPARATOR = 4, plus 3*N
    positions * (4 + 3 * pool_size)
}

/// Builds a prototype schedule-v0 witness script (see module docs).
///
/// Refuses (with `ScriptPolicy`) if the result would exceed standard
/// P2WSH relay policy â€” which is precisely what happens at the
/// published 105/8 parameters, by design of this honest accounting.
pub fn build_prototype_witness_script(
    pool: &CommitmentPool,
    puzzle: &PuzzleParams,
) -> Result<Vec<u8>, PqsbError> {
    if pool.commitments.len() != puzzle.pool_size {
        return Err(PqsbError::InvalidParams(format!(
            "pool holds {} commitments but parameters require {}",
            pool.commitments.len(),
            puzzle.pool_size
        )));
    }
    let ops = prototype_script_ops(puzzle.pool_size, puzzle.positions);
    // Exact serialized size: per block HASH160(1) + OP_0(1) +
    // N * (OVER 1 + push20 21 + EQUAL 1 + BOOLOR 1) + NIP(1) +
    // VERIFY(1) + CODESEPARATOR(1); plus trailing OP_1(1).
    let size = puzzle.positions * (5 + puzzle.pool_size * 24) + 1;
    if ops > MAX_OPS_PER_SCRIPT {
        return Err(PqsbError::ScriptPolicy(format!(
            "schedule-v0 script would need {ops} counted ops > {MAX_OPS_PER_SCRIPT} policy at N={} h={} (and {size} bytes); the published pool-depth schedule is required at this size and is not implemented here",
            puzzle.pool_size, puzzle.positions
        )));
    }
    if size > MAX_STANDARD_WITNESS_SCRIPT_SIZE {
        return Err(PqsbError::ScriptPolicy(format!(
            "schedule-v0 script would be {size} bytes > {MAX_STANDARD_WITNESS_SCRIPT_SIZE} policy at N={} h={}",
            puzzle.pool_size, puzzle.positions
        )));
    }
    if puzzle.positions > MAX_STANDARD_WITNESS_STACK_ITEMS {
        return Err(PqsbError::ScriptPolicy(format!(
            "witness would need {} opening items > {MAX_STANDARD_WITNESS_STACK_ITEMS} policy",
            puzzle.positions
        )));
    }

    let mut script = Vec::with_capacity(size);
    for _ in 0..puzzle.positions {
        // Consume the top opening: hash it, membership-test the hash
        // against the whole pool with an OR accumulator held above
        // the hash ([.., hash, acc] invariant), drop the hash, and
        // VERIFY the accumulator.
        script.push(OP_HASH160);
        script.push(OP_0);
        for c in &pool.commitments {
            script.push(OP_OVER);
            script.push(20);
            script.extend_from_slice(c);
            script.push(OP_EQUAL);
            script.push(OP_BOOLOR);
        }
        script.push(OP_NIP);
        script.push(OP_VERIFY);
        script.push(OP_CODESEPARATOR);
    }
    script.push(OP_1);
    debug_assert_eq!(script.len(), size);
    debug_assert_eq!(count_ops(&script), Some(ops));
    Ok(script)
}

/// Builds the witness script for a validated published-parameter
/// lock. In this prototype the only schedule is v0, which cannot fit
/// N=105/h=8 inside relay policy, so this returns `ScriptPolicy`
/// stating exactly that (sub-job 1 returned `NotImplemented`; the
/// refusal is now a *computed* fact, with the numbers in the message).
pub fn build_witness_script(
    params: &PqsbParams,
    pool: &CommitmentPool,
) -> Result<Vec<u8>, PqsbError> {
    let puzzle = PuzzleParams::published(params.profile);
    build_prototype_witness_script(pool, &puzzle)
}

/// Count ops the Bitcoin way (`CScript::GetOpCount`): every opcode
/// byte greater than OP_16 (0x60) outside push payloads counts one,
/// except OP_CHECKMULTISIG variants (absent here). Returns None on a
/// truncated push.
pub fn count_ops(script: &[u8]) -> Option<usize> {
    let mut ops = 0usize;
    let mut i = 0usize;
    while i < script.len() {
        let op = script[i];
        i += 1;
        match op {
            0x01..=0x4b => {
                i += op as usize;
                if i > script.len() {
                    return None;
                }
            }
            0x4c => {
                if i >= script.len() {
                    return None;
                }
                let len = script[i] as usize;
                i += 1 + len;
                if i > script.len() {
                    return None;
                }
            }
            0x4d => {
                if i.checked_add(2).map_or(true, |end| end > script.len()) {
                    return None;
                }
                let len = u16::from_le_bytes([script[i], script[i + 1]]) as usize;
                i = i.checked_add(2)?.checked_add(len)?;
                if i > script.len() {
                    return None;
                }
            }
            0x4e => {
                if i.checked_add(4).map_or(true, |end| end > script.len()) {
                    return None;
                }
                let len = u32::from_le_bytes([script[i], script[i + 1], script[i + 2], script[i + 3]])
                    as usize;
                i = i.checked_add(4)?.checked_add(len)?;
                if i > script.len() {
                    return None;
                }
            }
            _ => {
                if op > 0x60 {
                    ops += 1;
                }
            }
        }
    }
    Some(ops)
}

/// Byte offsets just past each OP_CODESEPARATOR *opcode* (push
/// payloads are skipped, so a commitment byte equal to 0xab is never
/// mistaken for a separator). These offsets define the BIP 143
/// scriptCode suffixes for the chained digests.
pub fn codeseparator_suffix_starts(script: &[u8]) -> Option<Vec<usize>> {
    let mut starts = Vec::new();
    let mut i = 0usize;
    while i < script.len() {
        let op = script[i];
        i += 1;
        match op {
            0x01..=0x4b => {
                i = i.checked_add(op as usize)?;
                if i > script.len() {
                    return None;
                }
            }
            0x4c => {
                if i >= script.len() {
                    return None;
                }
                let len = script[i] as usize;
                i = i.checked_add(1)?.checked_add(len)?;
                if i > script.len() {
                    return None;
                }
            }
            0x4d => {
                if i.checked_add(2).map_or(true, |end| end > script.len()) {
                    return None;
                }
                let len = u16::from_le_bytes([script[i], script[i + 1]]) as usize;
                i = i.checked_add(2)?.checked_add(len)?;
                if i > script.len() {
                    return None;
                }
            }
            0x4e => {
                if i.checked_add(4).map_or(true, |end| end > script.len()) {
                    return None;
                }
                let len = u32::from_le_bytes([script[i], script[i + 1], script[i + 2], script[i + 3]])
                    as usize;
                i = i.checked_add(4)?.checked_add(len)?;
                if i > script.len() {
                    return None;
                }
            }
            OP_CODESEPARATOR => starts.push(i),
            _ => {}
        }
    }
    Some(starts)
}

/// BIP 141 nested-SegWit wrapper material for a witness script:
/// redeemScript = OP_0 <SHA256(script)> (34 B), funded as P2SH so
/// Omni's classical solver attributes the prevout (design doc
/// section 2; the attribution itself is Gate 1's regtest burden).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2shP2wshWrapper {
    /// The 32-byte witness program (SHA256 of the witness script).
    pub witness_program: [u8; 32],
    /// The 34-byte redeemScript pushed in the spend's scriptSig.
    pub redeem_script: Vec<u8>,
    /// HASH160(redeem_script): the P2SH script hash.
    pub script_hash: [u8; 20],
    /// The 23-byte P2SH scriptPubKey that funds the lock:
    /// OP_HASH160 <script_hash> OP_EQUAL.
    pub script_pubkey: Vec<u8>,
}

impl P2shP2wshWrapper {
    /// scriptSig for the spend input: a single push of the 34-byte
    /// redeemScript (BIP 141 nested SegWit; push-only).
    pub fn script_sig(&self) -> Vec<u8> {
        let mut s = Vec::with_capacity(1 + self.redeem_script.len());
        s.push(self.redeem_script.len() as u8);
        s.extend_from_slice(&self.redeem_script);
        s
    }
}

/// Derives wrapper material from a built witness script.
pub fn wrap_p2sh_p2wsh(witness_script: &[u8]) -> Result<P2shP2wshWrapper, PqsbError> {
    if witness_script.is_empty() {
        return Err(PqsbError::InvalidParams(
            "empty witness script cannot be wrapped".into(),
        ));
    }
    if witness_script.len() > MAX_STANDARD_WITNESS_SCRIPT_SIZE {
        return Err(PqsbError::ScriptPolicy(format!(
            "witness script is {} bytes > {MAX_STANDARD_WITNESS_SCRIPT_SIZE} policy",
            witness_script.len()
        )));
    }
    let witness_program = sha256(witness_script);
    let mut redeem_script = Vec::with_capacity(34);
    redeem_script.push(OP_0);
    redeem_script.push(32);
    redeem_script.extend_from_slice(&witness_program);
    let script_hash = hash160(&redeem_script);
    let script_pubkey = p2sh_script_pubkey(&script_hash);
    Ok(P2shP2wshWrapper {
        witness_program,
        redeem_script,
        script_hash,
        script_pubkey,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::SecretPool;
    use crate::params::{PqsbParams, SecurityProfile, POOL_SIZE_N};
    use mastercoin_wire::Network;

    fn prototype_pool() -> (SecretPool, CommitmentPool, PuzzleParams) {
        let puzzle = PuzzleParams::prototype_test();
        let secrets = SecretPool::from_seed(&[7u8; 32], puzzle.pool_size).unwrap();
        let pool = CommitmentPool::new_sized(secrets.commitments(), puzzle.pool_size).unwrap();
        (secrets, pool, puzzle)
    }

    #[test]
    fn wrong_sized_pool_is_refused() {
        assert!(CommitmentPool::new(vec![]).is_err());
        assert!(CommitmentPool::new(vec![[1u8; 20]; POOL_SIZE_N - 1]).is_err());
        // NOTE: sub-job 1 accepted 105 identical commitments; sub-job 2
        // refuses duplicates, so build 105 distinct entries here.
        let distinct: Vec<Commitment> = (0..POOL_SIZE_N)
            .map(|i| {
                let mut c = [0u8; 20];
                c[0] = (i + 1) as u8;
                c
            })
            .collect();
        assert!(CommitmentPool::new(distinct.clone()).is_ok());
        let mut dup = distinct.clone();
        dup[1] = dup[0];
        assert!(CommitmentPool::new(dup).is_err());
        assert!(CommitmentPool::new(
            (0..=POOL_SIZE_N)
                .map(|i| {
                    let mut c = [0u8; 20];
                    c[0] = (i + 1) as u8;
                    c[1] = (i / 256) as u8;
                    c
                })
                .collect::<Vec<_>>()
        )
        .is_err());
        assert!(CommitmentPool::new_sized(vec![[1u8; 20]; 3], 4).is_err());
    }

    #[test]
    fn zero_commitment_is_refused() {
        assert!(CommitmentPool::new(vec![[0u8; 20]; POOL_SIZE_N]).is_err());
    }

    #[test]
    fn prototype_script_shape_and_policy() {
        let (_secrets, pool, puzzle) = prototype_pool();
        let script = build_prototype_witness_script(&pool, &puzzle).unwrap();
        // Exact size formula and op accounting agree with a generic
        // recount over the bytes (independent second route).
        assert_eq!(script.len(), 3 * (5 + 16 * 24) + 1);
        assert_eq!(count_ops(&script), Some(156));
        assert_eq!(prototype_script_ops(16, 3), 156);
        assert!(script.len() <= MAX_STANDARD_WITNESS_SCRIPT_SIZE);
        // Structure: first byte HASH160, last byte OP_1, one
        // code-separator suffix per position, h+1 suffixes total.
        assert_eq!(script[0], OP_HASH160);
        assert_eq!(*script.last().unwrap(), OP_1);
        let starts = codeseparator_suffix_starts(&script).unwrap();
        assert_eq!(starts.len(), puzzle.positions);
        // The pool's commitments are embedded verbatim.
        for c in &pool.commitments {
            assert!(script.windows(20).any(|w| w == c.as_slice()));
        }
    }

    #[test]
    fn published_parameters_refuse_with_computed_policy_error() {
        // The sub-job 1 honesty check, upgraded: the refusal at
        // published parameters is now a computed policy fact
        // (2,552 counted ops > 201), not a blanket NotImplemented.
        let params = PqsbParams::new(SecurityProfile::Bits88, Network::Regtest).unwrap();
        let distinct: Vec<Commitment> = (0..POOL_SIZE_N)
            .map(|i| {
                let mut c = [0u8; 20];
                c[0] = (i + 1) as u8;
                c
            })
            .collect();
        let pool = CommitmentPool::new(distinct).unwrap();
        match build_witness_script(&params, &pool) {
            Err(PqsbError::ScriptPolicy(m)) => assert!(m.contains("2552"), "got: {m}"),
            other => panic!("expected ScriptPolicy refusal, got {other:?}"),
        }
    }

    #[test]
    fn wrapper_derivation_is_bip141_exact() {
        let (_secrets, pool, puzzle) = prototype_pool();
        let script = build_prototype_witness_script(&pool, &puzzle).unwrap();
        let w = wrap_p2sh_p2wsh(&script).unwrap();
        assert_eq!(w.witness_program, sha256(&script));
        assert_eq!(w.redeem_script.len(), 34);
        assert_eq!(w.redeem_script[0], OP_0);
        assert_eq!(w.redeem_script[1], 32);
        assert_eq!(&w.redeem_script[2..], w.witness_program.as_slice());
        assert_eq!(w.script_hash, hash160(&w.redeem_script));
        assert_eq!(w.script_pubkey, p2sh_script_pubkey(&w.script_hash));
        assert_eq!(w.script_pubkey.len(), 23);
        let sig = w.script_sig();
        assert_eq!(sig.len(), 35);
        assert_eq!(sig[0], 34);
        assert_eq!(&sig[1..], w.redeem_script.as_slice());
        assert!(wrap_p2sh_p2wsh(&[]).is_err());
    }

    #[test]
    fn separator_inside_push_payload_is_not_a_separator() {
        // A 20-byte push whose payload starts with 0xab must not be
        // counted as OP_CODESEPARATOR by either scanner.
        let mut script = vec![20u8];
        script.extend_from_slice(&[OP_CODESEPARATOR; 20]);
        script.push(OP_CODESEPARATOR);
        assert_eq!(codeseparator_suffix_starts(&script).unwrap(), vec![22]);
        assert_eq!(count_ops(&script), Some(1));
        assert_eq!(count_ops(&[20u8, 1, 2]), None); // truncated push
    }
}

