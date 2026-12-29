//! Canonical spent-note registry (#306, Gate 1 for #751).
//!
//! ONE registry owns the spent-fact for the shielded pool and the L1
//! force-exit path. Before this module, `ShieldedPoolState` kept a
//! Triptych nullifier set (`BTreeSet<[u8; 33]>`) while `ExitLedger`
//! kept a separate pair-derived nullifier set (`BTreeSet<[u8; 32]>`)
//! plus a spent-note set, with no shared writer: an exit blocked a
//! later pool spend (ring check), but a pool spend first left the
//! note exitable on L1 (pool-spend + L1-exit double-spend).
//!
//! The canonical nullifier is the Triptych linking tag
//! `J = sk^-1 * U` ([`compute_triptych_nullifier`]) — the one
//! derivation both paths now consult:
//! - Pool spends present `J` directly (Triptych proof-output).
//! - Vault-bound notes PIN their `J` at binding time, proven by a
//!   Chaum-Pedersen DLEQ proof that `log_G(note_pk) == log_J(U)`
//!   (same `note_sk`), so a holder cannot pin a decoy nullifier and
//!   later pool-spend under the real one. The L1 exit path marks
//!   the pinned `J` spent; a pool spend of a pinned `J` marks the
//!   bound note exit-spent. The pair-derived 32-byte `MCEX`
//!   nullifier remains the L1 evidence identifier, stored here as
//!   part of the same registry — it is not a second spent registry.
//!
//! Privacy note: pinning reveals `J` for a vault-bound note to the
//! pool operator at binding time. The operator already learns the
//! note <-> vault <-> holder binding at peg-in; the pin additionally
//! lets it recognise that note's later pool spend. Non-vault notes
//! are never pinned and keep full Triptych unlinkability.
//!
//! This module changes no STARK parameter or statement encoding
//! (`mastercoin-ledger-core` / `mastercoin-stark` are untouched)
//! and no Triptych proof encoding: `J` derivation is unchanged.

use std::collections::{BTreeMap, BTreeSet};

use crate::secp256k1::{
    hash_scalar, mul_g, mul_g_ct, point_add, random_scalar_from_urandom, scalar_mul,
    scalar_mul_ct, AffinePoint, Scalar,
};
use crate::triptych::{compute_triptych_nullifier, generator_u};

const DLEQ_DOMAIN: &[u8] = b"Mastercoin:CanonicalNullifier:DLEQ:v1";

/// Why the canonical registry refused a spend, exit, or pin.
/// Callers assert on the exact variant: a refusal for a proof or
/// bounds failure must never masquerade as a double-spend refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpentError {
    /// The canonical Triptych nullifier `J` is already spent
    /// (by a pool spend, a settled swap, or an L1 exit of its
    /// pinned note).
    CanonicalNullifierSpent,
    /// The pair-derived L1 `MCEX` exit nullifier is already spent.
    ExitNullifierSpent,
    /// The note commitment is already spent on either path.
    NoteSpent,
    /// The canonical nullifier is reserved by a queued epoch
    /// transfer or an unsettled swap lock.
    NullifierReserved,
    /// A pin for this note (or this canonical nullifier) already
    /// exists with a different counterpart.
    ConflictingPin,
    /// The DLEQ proof does not bind the pinned nullifier to the
    /// note public key under the note secret key.
    InvalidCanonicalProof,
}

impl std::fmt::Display for SpentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for SpentError {}

pub type SpentResult<T> = Result<T, SpentError>;

/// Chaum-Pedersen DLEQ proof that `log_G(note_pk) == log_J(U)`,
/// i.e. one secret `sk` with `note_pk = sk*G` and `U = sk*J`
/// (equivalently `J = sk^-1 * U`, the Triptych nullifier).
/// Encoding follows `prove_schnorr`'s convention (`s = k - e*sk`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalNullifierProof {
    pub r_g: [u8; 33],
    pub r_j: [u8; 33],
    pub s: Scalar,
}

fn dleq_challenge(
    note_commitment: &[u8; 33],
    note_pk: &[u8; 33],
    nullifier_j: &[u8; 33],
    r_g: &[u8; 33],
    r_j: &[u8; 33],
) -> Scalar {
    hash_scalar(
        DLEQ_DOMAIN,
        &[
            note_commitment,
            note_pk,
            nullifier_j,
            &generator_u().to_bytes(),
            r_g,
            r_j,
        ],
    )
}

/// Holder side: compute the canonical nullifier `J` for a note and
/// prove it is the Triptych nullifier of `note_sk`. Returns
/// `(J_bytes, proof)` to present at vault binding time.
pub fn prove_canonical_nullifier(
    mut note_sk: Scalar,
    note_commitment: &[u8; 33],
) -> ([u8; 33], CanonicalNullifierProof) {
    let j_pt = compute_triptych_nullifier(note_sk);
    let j_bytes = j_pt.to_bytes();
    let note_pk = mul_g_ct(note_sk).to_bytes();
    let mut k = random_scalar_from_urandom();
    let r_g = mul_g_ct(k).to_bytes();
    let r_j = scalar_mul_ct(k, j_pt).to_bytes();
    let e = dleq_challenge(note_commitment, &note_pk, &j_bytes, &r_g, &r_j);
    let s = k.sub(e.mul(note_sk));
    unsafe {
        core::ptr::write_volatile(&mut k, Scalar::ZERO);
        core::ptr::write_volatile(&mut note_sk, Scalar::ZERO);
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    (j_bytes, CanonicalNullifierProof { r_g, r_j, s })
}

/// Verifier side: `J` is the canonical Triptych nullifier of the
/// secret behind `note_pk`, bound to `note_commitment`.
pub fn verify_canonical_nullifier(
    note_commitment: &[u8; 33],
    note_pk: &[u8; 33],
    nullifier_j: &[u8; 33],
    proof: &CanonicalNullifierProof,
) -> bool {
    if !proof.s.is_canonical() {
        return false;
    }
    let parse = |b: &[u8; 33]| -> Option<AffinePoint> {
        match AffinePoint::from_bytes(b) {
            Ok(p) if p.is_on_curve() && !p.infinity => Some(p),
            _ => None,
        }
    };
    let (Some(pk), Some(j), Some(r_g), Some(r_j)) = (
        parse(note_pk),
        parse(nullifier_j),
        parse(&proof.r_g),
        parse(&proof.r_j),
    ) else {
        return false;
    };
    let e = dleq_challenge(
        note_commitment,
        note_pk,
        nullifier_j,
        &proof.r_g,
        &proof.r_j,
    );
    point_add(mul_g(proof.s), scalar_mul(e, pk)) == r_g
        && point_add(scalar_mul(proof.s, j), scalar_mul(e, generator_u())) == r_j
}

/// The sole owner of the spent-fact. Every pool spend, swap
/// lock/settle, epoch queue reservation, and L1 exit import reads
/// or writes through this type; no other spent set exists in the
/// pool or the exit ledger. All state is private: the only writers
/// are the `record_*` / reservation methods below, each of which
/// runs its refusal checks before any mutation.
#[derive(Clone, Debug, Default)]
pub struct SpentRegistry {
    /// Spent canonical nullifiers `J` (pool spends, settled swaps,
    /// and L1 exits of pinned notes all land here).
    canonical: BTreeSet<[u8; 33]>,
    /// Spent pair-derived L1 `MCEX` exit nullifiers (evidence ids).
    exit_nullifiers: BTreeSet<[u8; 32]>,
    /// Notes known spent on either path, by commitment. The exit
    /// path always knows its note; the pool path learns it only
    /// through a vault pin (reverse lookup of the spent `J`).
    spent_notes: BTreeSet<[u8; 33]>,
    /// Audit record: exit nullifier -> first spending vault.
    first_spent_by: BTreeMap<[u8; 32], ([u8; 32], u32)>,
    /// Vault-bound note commitment -> its pinned canonical `J`.
    pins: BTreeMap<[u8; 33], [u8; 33]>,
    /// Canonical nullifiers reserved by queued epoch transfers.
    pending: BTreeSet<[u8; 33]>,
    /// Subset of `canonical` inserted by unsettled swap locks;
    /// releasable only while present here (see `release_swap_lock`).
    swap_reservations: BTreeSet<[u8; 33]>,
}

impl SpentRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    // --- read-only views ---
    pub fn canonical_nullifiers(&self) -> &BTreeSet<[u8; 33]> {
        &self.canonical
    }
    pub fn exit_nullifiers(&self) -> &BTreeSet<[u8; 32]> {
        &self.exit_nullifiers
    }
    pub fn spent_notes(&self) -> &BTreeSet<[u8; 33]> {
        &self.spent_notes
    }
    pub fn first_spent_by(&self) -> &BTreeMap<[u8; 32], ([u8; 32], u32)> {
        &self.first_spent_by
    }
    pub fn pending_nullifiers(&self) -> &BTreeSet<[u8; 33]> {
        &self.pending
    }
    pub fn pinned_nullifier(&self, note_commitment: &[u8; 33]) -> Option<[u8; 33]> {
        self.pins.get(note_commitment).copied()
    }
    pub fn is_canonical_spent(&self, nullifier_j: &[u8; 33]) -> bool {
        self.canonical.contains(nullifier_j)
    }
    pub fn is_exit_nullifier_spent(&self, exit_nullifier: &[u8; 32]) -> bool {
        self.exit_nullifiers.contains(exit_nullifier)
    }
    pub fn is_note_spent(&self, note_commitment: &[u8; 33]) -> bool {
        self.spent_notes.contains(note_commitment)
    }
    pub fn is_pending(&self, nullifier_j: &[u8; 33]) -> bool {
        self.pending.contains(nullifier_j)
    }
    /// Spent or queued: the pre-existing pool admission predicate,
    /// now answered by the one registry.
    pub fn is_spent_or_queued(&self, nullifier_j: &[u8; 33]) -> bool {
        self.is_canonical_spent(nullifier_j) || self.is_pending(nullifier_j)
    }

    fn note_for_pinned(&self, nullifier_j: &[u8; 33]) -> Option<[u8; 33]> {
        self.pins
            .iter()
            .find(|(_, j)| *j == nullifier_j)
            .map(|(cm, _)| *cm)
    }

    // --- consult-before-apply checks (typed registry reasons) ---

    /// Pool path admission for one input nullifier.
    pub fn check_pool_nullifier(&self, nullifier_j: &[u8; 33]) -> SpentResult<()> {
        if self.is_canonical_spent(nullifier_j) {
            return Err(SpentError::CanonicalNullifierSpent);
        }
        if self.is_pending(nullifier_j) {
            return Err(SpentError::NullifierReserved);
        }
        Ok(())
    }

    /// Exit path admission for one (note, exit nullifier) pair.
    /// Refuses if the note was exit-spent before, if this exact
    /// exit nullifier was spent before, or if the note's pinned
    /// canonical nullifier was already SETTLED pool-spent. An
    /// unsettled swap lock does not block a confirmed L1 exit:
    /// the exit is permissionless on Bitcoin, so the registry
    /// records it and the pool voids the lock (the reservation
    /// converts to a permanent exit spend below).
    pub fn check_exit(
        &self,
        note_commitment: &[u8; 33],
        exit_nullifier: &[u8; 32],
    ) -> SpentResult<()> {
        if self.is_note_spent(note_commitment) {
            return Err(SpentError::NoteSpent);
        }
        if self.is_exit_nullifier_spent(exit_nullifier) {
            return Err(SpentError::ExitNullifierSpent);
        }
        if let Some(j) = self.pinned_nullifier(note_commitment) {
            if self.is_canonical_spent(&j) && !self.swap_reservations.contains(&j) {
                return Err(SpentError::CanonicalNullifierSpent);
            }
        }
        Ok(())
    }

    /// Pin admission without mutation (staged bind validation).
    pub fn validate_pin(
        &self,
        note_commitment: &[u8; 33],
        note_pk: &[u8; 33],
        nullifier_j: &[u8; 33],
        proof: &CanonicalNullifierProof,
    ) -> SpentResult<()> {
        if !verify_canonical_nullifier(note_commitment, note_pk, nullifier_j, proof) {
            return Err(SpentError::InvalidCanonicalProof);
        }
        if let Some(existing) = self.pins.get(note_commitment) {
            if existing != nullifier_j {
                return Err(SpentError::ConflictingPin);
            }
            return Ok(());
        }
        if self.note_for_pinned(nullifier_j).is_some() {
            return Err(SpentError::ConflictingPin);
        }
        if self.is_note_spent(note_commitment) {
            return Err(SpentError::NoteSpent);
        }
        if self.is_canonical_spent(nullifier_j) {
            return Err(SpentError::CanonicalNullifierSpent);
        }
        Ok(())
    }

    // --- sole writers ---

    /// Record a validated pin. `validate_pin` must have passed
    /// against this registry state; re-checked cheaply here for
    /// the conflict half so no caller can insert blindly.
    pub fn pin_canonical_nullifier(
        &mut self,
        note_commitment: &[u8; 33],
        nullifier_j: &[u8; 33],
    ) -> SpentResult<()> {
        if let Some(existing) = self.pins.get(note_commitment) {
            if existing != nullifier_j {
                return Err(SpentError::ConflictingPin);
            }
            return Ok(());
        }
        if self.note_for_pinned(nullifier_j).is_some() {
            return Err(SpentError::ConflictingPin);
        }
        self.pins.insert(*note_commitment, *nullifier_j);
        Ok(())
    }

    /// Record a settled pool spend. If the nullifier is pinned to
    /// a vault-bound note, that note becomes exit-spent in the
    /// same write — this is what refuses a later L1 exit.
    pub fn record_pool_spend(&mut self, nullifier_j: [u8; 33]) -> SpentResult<()> {
        if self.is_canonical_spent(&nullifier_j) {
            return Err(SpentError::CanonicalNullifierSpent);
        }
        self.canonical.insert(nullifier_j);
        self.pending.remove(&nullifier_j);
        if let Some(cm) = self.note_for_pinned(&nullifier_j) {
            self.spent_notes.insert(cm);
        }
        Ok(())
    }

    /// Record a verified L1 exit. Marks the note, the exit
    /// nullifier, and (when pinned) the canonical nullifier spent
    /// in one write — this is what refuses a later pool spend.
    pub fn record_exit_spend(
        &mut self,
        note_commitment: &[u8; 33],
        exit_nullifier: [u8; 32],
        first_vault: ([u8; 32], u32),
    ) -> SpentResult<()> {
        self.check_exit(note_commitment, &exit_nullifier)?;
        self.spent_notes.insert(*note_commitment);
        self.exit_nullifiers.insert(exit_nullifier);
        self.first_spent_by.insert(exit_nullifier, first_vault);
        if let Some(j) = self.pinned_nullifier(note_commitment) {
            self.canonical.insert(j);
            self.pending.remove(&j);
            self.swap_reservations.remove(&j);
        }
        Ok(())
    }

    /// Reserve a nullifier for a queued epoch transfer.
    pub fn reserve_pending(&mut self, nullifier_j: [u8; 33]) {
        self.pending.insert(nullifier_j);
    }
    pub fn clear_pending(&mut self) {
        self.pending.clear();
    }
    /// Replace the pending set wholesale (post-exit queue purge).
    pub fn rebuild_pending(&mut self, pending: BTreeSet<[u8; 33]>) {
        self.pending = pending;
    }

    /// Record an adaptor-swap lock: the nullifier blocks other
    /// spends immediately, but the pinned note is NOT exit-spent
    /// until the swap settles.
    pub fn record_swap_lock(&mut self, nullifier_j: [u8; 33]) -> SpentResult<()> {
        if self.is_canonical_spent(&nullifier_j) {
            return Err(SpentError::CanonicalNullifierSpent);
        }
        self.canonical.insert(nullifier_j);
        self.swap_reservations.insert(nullifier_j);
        Ok(())
    }

    /// Settle a swap (claim or refund): the spend becomes
    /// permanent, including the pinned note's exit-spent mark.
    pub fn settle_swap_lock(&mut self, nullifier_j: &[u8; 33]) {
        self.swap_reservations.remove(nullifier_j);
        if let Some(cm) = self.note_for_pinned(nullifier_j) {
            self.spent_notes.insert(cm);
        }
    }

    /// Release an UNSETTLED swap lock reservation cancelled
    /// without settlement (the pre-existing doomed-swap purge).
    /// A settled spend is no longer in `swap_reservations`, so a
    /// confirmed spend can never be released through this path.
    pub fn release_swap_lock(&mut self, nullifier_j: &[u8; 33]) -> bool {
        if self.swap_reservations.remove(nullifier_j) {
            self.canonical.remove(nullifier_j);
            true
        } else {
            false
        }
    }
}

