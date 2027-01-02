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
//!   the pinned `J` spent and ring-bans the note; a pool spend of
//!   a pinned `J` marks the bound note pool-spent (exit-refusing,
//!   but still a valid decoy — the two note sets are separate).
//!   The pair-derived 32-byte `MCEX`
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
    asset_generator, hash_scalar, mul_g, mul_g_ct, point_add, point_sub,
    random_scalar_from_urandom, scalar_mul, scalar_mul_ct, AffinePoint, Scalar,
};
use crate::shielded::{prove_schnorr, verify_schnorr, SchnorrProof};
use crate::triptych::{compute_triptych_nullifier, generator_u};

const DLEQ_DOMAIN: &[u8] = b"Mastercoin:CanonicalNullifier:DLEQ:v1";
const VALUE_PROOF_DOMAIN: &[u8] = b"Mastercoin:VaultValueOpening:v1";
/// Omni asset id of BTC itself; vault denominations are BTC sats.
const BTC_ASSET_ID: u32 = 0;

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
    /// The Schnorr proof does not show the note commitment opens
    /// to the vault denomination (`C - denom*H_BTC = r*G`).
    InvalidValueProof,
    /// The canonical nullifier was retired for pool spends by a
    /// vault rotation: the note is exit-only via the rotated
    /// vault, so the old holder's bearer key cannot pool-spend.
    NullifierRetiredByRotation,
    /// The canonical nullifier is pinned to an active L1 force-exit
    /// vault: in-pool spends are refused until an atomic
    /// spend+vault-rotation primitive exists, preventing a holder
    /// from spending in-pool and still exiting unilaterally on L1.
    VaultBoundNoteCannotSpendInPool,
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

/// Fiat-Shamir context for the vault value-opening proof, bound to
/// the pool, network, vault outpoint, denomination, note and pin
/// so a proof made for one vault/note cannot be replayed for
/// another. The DLEQ pin proof alone proves nothing about the
/// Pedersen opening of `note_commitment`; this context is what
/// the value proof below is checked against.
#[allow(clippy::too_many_arguments)]
pub fn vault_value_proof_context(
    pool_id: &[u8; 32],
    network_tag: u8,
    vault_tx_hash: &[u8; 32],
    vault_vout: u32,
    denomination_sats: u64,
    note_commitment: &[u8; 33],
    note_pk: &[u8; 33],
    nullifier_j: &[u8; 33],
) -> Vec<u8> {
    let mut ctx = Vec::with_capacity(VALUE_PROOF_DOMAIN.len() + 32 + 1 + 32 + 4 + 8 + 33 + 33 + 33);
    ctx.extend_from_slice(VALUE_PROOF_DOMAIN);
    ctx.extend_from_slice(pool_id);
    ctx.push(network_tag);
    ctx.extend_from_slice(vault_tx_hash);
    ctx.extend_from_slice(&vault_vout.to_be_bytes());
    ctx.extend_from_slice(&denomination_sats.to_be_bytes());
    ctx.extend_from_slice(note_commitment);
    ctx.extend_from_slice(note_pk);
    ctx.extend_from_slice(nullifier_j);
    ctx
}

/// Holder side: prove knowledge of the blinding `r` with
/// `note_commitment - denomination*H_BTC = r*G`, i.e. the
/// commitment really commits to the vault denomination of BTC.
pub fn prove_vault_value_opening(blinding: Scalar, context: &[u8]) -> SchnorrProof {
    prove_schnorr(blinding, context)
}

/// Verifier side for [`prove_vault_value_opening`].
pub fn verify_vault_value_opening(
    note_commitment: &[u8; 33],
    denomination_sats: u64,
    proof: &SchnorrProof,
    context: &[u8],
) -> bool {
    let Ok(cm) = AffinePoint::from_bytes(note_commitment) else {
        return false;
    };
    if !cm.is_on_curve() || cm.infinity {
        return false;
    }
    let denom_pt = scalar_mul(Scalar::from_u64(denomination_sats), asset_generator(BTC_ASSET_ID));
    let excess = point_sub(cm, denom_pt);
    if excess.infinity || !excess.is_on_curve() {
        return false;
    }
    verify_schnorr(excess, proof, context)
}

/// The sole owner of the spent-fact. Every pool spend, swap
/// lock/settle, epoch queue reservation, and L1 exit import reads
/// or writes through this type; no other spent set exists in the
/// pool or the exit ledger. All state is private and every writer
/// is `pub(crate)`: external holders of `&mut SpentRegistry` (or
/// of the `ExitLedger` embedding it) cannot pin, spend, or burn
/// anything directly — pins enter only under a verified DLEQ
/// proof and exit spends only through the evidence-verified
/// ledger import.
#[derive(Clone, Debug, Default)]
pub struct SpentRegistry {
    /// Spent canonical nullifiers `J` (pool spends, settled swaps,
    /// and L1 exits of pinned notes all land here).
    canonical: BTreeSet<[u8; 33]>,
    /// Spent pair-derived L1 `MCEX` exit nullifiers (evidence ids).
    exit_nullifiers: BTreeSet<[u8; 32]>,
    /// Notes force-exited on L1, by commitment. ONLY these notes
    /// are banned from Triptych decoy rings: the pool never
    /// learned an unpinned exited note's `J`, so ring exclusion
    /// is the only thing stopping its in-pool double-spend.
    l1_exited_notes: BTreeSet<[u8; 33]>,
    /// Pinned notes spent IN-POOL (settled transfer or swap), by
    /// commitment. Kept strictly separate from `l1_exited_notes`:
    /// a pool-spent note's `J` is already in `canonical`, which
    /// alone refuses both its re-spend and its L1 exit, so it
    /// must remain a valid Triptych decoy — banning it from
    /// rings would deanonymize its spend and brick unrelated
    /// queued transfers and locked swaps whose rings contain it.
    pool_spent_notes: BTreeSet<[u8; 33]>,
    /// Audit record: exit nullifier -> first spending vault.
    first_spent_by: BTreeMap<[u8; 32], ([u8; 32], u32)>,
    /// Vault-bound note commitment -> its pinned canonical `J`.
    pins: BTreeMap<[u8; 33], [u8; 33]>,
    /// Reverse pin index (pinned `J` -> note commitment), kept in
    /// lockstep with `pins` so the bijection is structural.
    note_by_nullifier: BTreeMap<[u8; 33], [u8; 33]>,
    /// Canonical nullifiers reserved by queued epoch transfers.
    pending: BTreeSet<[u8; 33]>,
    /// Subset of `canonical` inserted by unsettled swap locks;
    /// releasable only while present here (see `release_swap_lock`).
    swap_reservations: BTreeSet<[u8; 33]>,
    /// Pinned nullifiers retired for pool spends by vault
    /// rotation. The note keeps its commitment and pin, but only
    /// the L1 exit path (via the rotated vault) remains: the
    /// previous holder's bearer `note_sk`/`J` can no longer
    /// pool-spend behind the new holder.
    rotation_retired: BTreeSet<[u8; 33]>,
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
    /// L1-exited notes only — the ring-banned set. In-pool-spent
    /// pinned notes are NOT here (see `pool_spent_notes`); they
    /// stay valid Triptych decoys.
    pub fn spent_notes(&self) -> &BTreeSet<[u8; 33]> {
        &self.l1_exited_notes
    }
    /// Pinned notes spent in-pool, by commitment. Exit-refusal
    /// and audit only; never a decoy-ring exclusion input.
    pub fn pool_spent_notes(&self) -> &BTreeSet<[u8; 33]> {
        &self.pool_spent_notes
    }
    /// All canonical pins (note commitment -> pinned `J`).
    pub fn pins(&self) -> &BTreeMap<[u8; 33], [u8; 33]> {
        &self.pins
    }
    /// Pinned nullifiers retired for pool spends by rotation.
    pub fn rotation_retired_nullifiers(&self) -> &BTreeSet<[u8; 33]> {
        &self.rotation_retired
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
    /// Spent on EITHER path (L1 exit, or in-pool spend of a
    /// pinned note). This is the exit/rotation/pin refusal
    /// predicate; decoy-ring exclusion uses `spent_notes()`
    /// (L1-exited only) instead.
    pub fn is_note_spent(&self, note_commitment: &[u8; 33]) -> bool {
        self.l1_exited_notes.contains(note_commitment)
            || self.pool_spent_notes.contains(note_commitment)
    }
    pub fn is_pending(&self, nullifier_j: &[u8; 33]) -> bool {
        self.pending.contains(nullifier_j)
    }
    pub fn is_rotation_retired(&self, nullifier_j: &[u8; 33]) -> bool {
        self.rotation_retired.contains(nullifier_j)
    }
    /// Whether `nullifier_j` is pinned to a vault-bound note.
    pub fn is_vault_bound_nullifier(&self, nullifier_j: &[u8; 33]) -> bool {
        self.note_by_nullifier.contains_key(nullifier_j)
    }
    /// Whether `nullifier_j` currently holds an active unsettled
    /// adaptor-swap reservation (not permanently spent by an L1 exit
    /// or settled spend, and not rotation-retired).
    pub fn is_swap_reserved(&self, nullifier_j: &[u8; 33]) -> bool {
        self.swap_reservations.contains(nullifier_j)
            && self.canonical.contains(nullifier_j)
            && !self.rotation_retired.contains(nullifier_j)
    }
    /// Spent, queued, or rotation-retired: the non-vault spent/queued
    /// predicate consulted by vault rotation and legacy WAL replay.
    /// Live pool admission MUST call [`Self::check_pool_nullifier`],
    /// which additionally refuses active vault-bound pins.
    pub fn is_spent_or_queued(&self, nullifier_j: &[u8; 33]) -> bool {
        self.is_canonical_spent(nullifier_j)
            || self.is_pending(nullifier_j)
            || self.is_rotation_retired(nullifier_j)
    }

    fn note_for_pinned(&self, nullifier_j: &[u8; 33]) -> Option<[u8; 33]> {
        self.note_by_nullifier.get(nullifier_j).copied()
    }

    // --- consult-before-apply checks (typed registry reasons) ---

    /// Live pool path admission for one input nullifier: refuses
    /// already-spent, rotation-retired, queued, and active
    /// vault-bound nullifiers.
    pub fn check_pool_nullifier(&self, nullifier_j: &[u8; 33]) -> SpentResult<()> {
        if self.is_canonical_spent(nullifier_j) {
            return Err(SpentError::CanonicalNullifierSpent);
        }
        if self.is_rotation_retired(nullifier_j) {
            return Err(SpentError::NullifierRetiredByRotation);
        }
        if self.is_pending(nullifier_j) {
            return Err(SpentError::NullifierReserved);
        }
        if self.is_vault_bound_nullifier(nullifier_j) {
            return Err(SpentError::VaultBoundNoteCannotSpendInPool);
        }
        Ok(())
    }

    /// Settlement-time check for an unsettled adaptor-swap input
    /// nullifier (claim or refund): refuses unless the nullifier still
    /// holds its active swap reservation. An L1 exit consuming the
    /// same canonical nullifier revokes the reservation and leaves it
    /// permanently spent in `canonical`.
    pub fn check_swap_settlement_nullifier(&self, nullifier_j: &[u8; 33]) -> SpentResult<()> {
        if self.is_rotation_retired(nullifier_j) {
            return Err(SpentError::NullifierRetiredByRotation);
        }
        if !self.is_swap_reserved(nullifier_j) {
            return Err(SpentError::CanonicalNullifierSpent);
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
        if self.is_pending(nullifier_j) {
            return Err(SpentError::NullifierReserved);
        }
        Ok(())
    }

    // --- sole writers (crate-internal only) ---

    /// Record a pin, verifying the DLEQ proof unconditionally:
    /// no caller, internal or external, can insert an unverified
    /// pin. (`validate_pin` remains available for staged,
    /// no-mutation admission before WAL writes.)
    pub(crate) fn pin_canonical_nullifier(
        &mut self,
        note_commitment: &[u8; 33],
        note_pk: &[u8; 33],
        nullifier_j: &[u8; 33],
        proof: &CanonicalNullifierProof,
    ) -> SpentResult<()> {
        self.validate_pin(note_commitment, note_pk, nullifier_j, proof)?;
        if self.pins.contains_key(note_commitment) {
            return Ok(()); // identical re-pin, validated above
        }
        self.pins.insert(*note_commitment, *nullifier_j);
        self.note_by_nullifier.insert(*nullifier_j, *note_commitment);
        Ok(())
    }

    /// Record a settled live pool spend. Refuses already-spent,
    /// rotation-retired, and active vault-bound nullifiers.
    pub(crate) fn record_pool_spend(&mut self, nullifier_j: [u8; 33]) -> SpentResult<()> {
        if self.is_canonical_spent(&nullifier_j) {
            return Err(SpentError::CanonicalNullifierSpent);
        }
        if self.is_rotation_retired(&nullifier_j) {
            return Err(SpentError::NullifierRetiredByRotation);
        }
        if self.is_vault_bound_nullifier(&nullifier_j) {
            return Err(SpentError::VaultBoundNoteCannotSpendInPool);
        }
        self.canonical.insert(nullifier_j);
        self.pending.remove(&nullifier_j);
        Ok(())
    }

    /// Record a historical pool spend during legacy WAL replay only.
    /// Pre-guard WALs may contain a vault-bound pool spend; replaying it
    /// marks the pinned note in `pool_spent_notes` so any subsequent
    /// conflicting L1 exit triggers the solvency-fault halt.
    pub(crate) fn record_pool_spend_legacy_replay(
        &mut self,
        nullifier_j: [u8; 33],
    ) -> SpentResult<()> {
        if self.is_canonical_spent(&nullifier_j) {
            return Err(SpentError::CanonicalNullifierSpent);
        }
        if self.is_rotation_retired(&nullifier_j) {
            return Err(SpentError::NullifierRetiredByRotation);
        }
        self.canonical.insert(nullifier_j);
        self.pending.remove(&nullifier_j);
        if let Some(cm) = self.note_for_pinned(&nullifier_j) {
            self.pool_spent_notes.insert(cm);
        }
        Ok(())
    }

    /// Record a verified L1 exit. Marks the note L1-exited
    /// (ring-banned), the exit nullifier, and (when pinned) the
    /// canonical nullifier spent in one write — this is what
    /// refuses a later pool spend.
    pub(crate) fn record_exit_spend(
        &mut self,
        note_commitment: &[u8; 33],
        exit_nullifier: [u8; 32],
        first_vault: ([u8; 32], u32),
    ) -> SpentResult<()> {
        self.check_exit(note_commitment, &exit_nullifier)?;
        self.l1_exited_notes.insert(*note_commitment);
        self.exit_nullifiers.insert(exit_nullifier);
        self.first_spent_by.insert(exit_nullifier, first_vault);
        if let Some(j) = self.pinned_nullifier(note_commitment) {
            self.canonical.insert(j);
            self.pending.remove(&j);
            self.swap_reservations.remove(&j);
            self.rotation_retired.remove(&j);
        }
        Ok(())
    }

    /// Reserve a nullifier for a queued epoch transfer.
    pub(crate) fn reserve_pending(&mut self, nullifier_j: [u8; 33]) {
        self.pending.insert(nullifier_j);
    }
    pub(crate) fn clear_pending(&mut self) {
        self.pending.clear();
    }
    /// Replace the pending set wholesale (post-exit queue purge).
    pub(crate) fn rebuild_pending(&mut self, pending: BTreeSet<[u8; 33]>) {
        self.pending = pending;
    }

    /// Retire a pinned note's canonical nullifier for pool
    /// spends after its vault rotates to a new holder. The pin
    /// and commitment stay; only the L1 exit via the rotated
    /// vault remains spendable. Refuses if the nullifier is
    /// already spent or queued (rotation must refuse first);
    /// a note with no pin (legacy unpinned bind) is a no-op.
    pub(crate) fn retire_pinned_for_rotation(
        &mut self,
        note_commitment: &[u8; 33],
    ) -> SpentResult<()> {
        let Some(j) = self.pinned_nullifier(note_commitment) else {
            return Ok(());
        };
        if self.is_canonical_spent(&j) {
            return Err(SpentError::CanonicalNullifierSpent);
        }
        if self.is_pending(&j) {
            return Err(SpentError::NullifierReserved);
        }
        if self.is_note_spent(note_commitment) {
            return Err(SpentError::NoteSpent);
        }
        self.rotation_retired.insert(j);
        Ok(())
    }

    /// Record a live adaptor-swap lock: refuses already-spent,
    /// rotation-retired, pending, and active vault-bound nullifiers.
    pub(crate) fn record_swap_lock(&mut self, nullifier_j: [u8; 33]) -> SpentResult<()> {
        self.check_pool_nullifier(&nullifier_j)?;
        self.canonical.insert(nullifier_j);
        self.swap_reservations.insert(nullifier_j);
        Ok(())
    }

    /// Record a historical adaptor-swap lock during legacy WAL replay only.
    pub(crate) fn record_swap_lock_legacy_replay(
        &mut self,
        nullifier_j: [u8; 33],
    ) -> SpentResult<()> {
        if self.is_canonical_spent(&nullifier_j) {
            return Err(SpentError::CanonicalNullifierSpent);
        }
        if self.is_rotation_retired(&nullifier_j) {
            return Err(SpentError::NullifierRetiredByRotation);
        }
        if self.is_pending(&nullifier_j) {
            return Err(SpentError::NullifierReserved);
        }
        self.canonical.insert(nullifier_j);
        self.swap_reservations.insert(nullifier_j);
        Ok(())
    }

    /// Settle a swap (claim or refund): re-verifies that the nullifier
    /// still holds an active swap reservation (rejecting any nullifier
    /// whose reservation was revoked by a confirmed L1 exit) before
    /// making the spend permanent.
    pub(crate) fn settle_swap_lock(&mut self, nullifier_j: &[u8; 33]) -> SpentResult<()> {
        self.check_swap_settlement_nullifier(nullifier_j)?;
        self.swap_reservations.remove(nullifier_j);
        if let Some(cm) = self.note_for_pinned(nullifier_j) {
            self.pool_spent_notes.insert(cm);
        }
        Ok(())
    }

    /// Record a verified L1 exit that conflicted with an already-settled
    /// in-pool spend (solvency-fault belt-and-suspenders): ring-bans the
    /// note, records the exit nullifier, and clears any residual pending
    /// or swap reservation on the pinned canonical nullifier.
    pub(crate) fn record_conflicting_exit_fault(
        &mut self,
        note_commitment: &[u8; 33],
        exit_nullifier: [u8; 32],
        first_vault: ([u8; 32], u32),
    ) {
        self.l1_exited_notes.insert(*note_commitment);
        self.exit_nullifiers.insert(exit_nullifier);
        self.first_spent_by
            .entry(exit_nullifier)
            .or_insert(first_vault);
        if let Some(j) = self.pinned_nullifier(note_commitment) {
            self.canonical.insert(j);
            self.pending.remove(&j);
            self.swap_reservations.remove(&j);
            self.rotation_retired.remove(&j);
        }
    }

    /// Release an UNSETTLED swap lock reservation cancelled
    /// without settlement (the pre-existing doomed-swap purge).
    /// A settled spend is no longer in `swap_reservations`, so a
    /// confirmed spend can never be released through this path.
    pub(crate) fn release_swap_lock(&mut self, nullifier_j: &[u8; 33]) -> bool {
        if self.swap_reservations.remove(nullifier_j) {
            self.canonical.remove(nullifier_j);
            true
        } else {
            false
        }
    }
}

