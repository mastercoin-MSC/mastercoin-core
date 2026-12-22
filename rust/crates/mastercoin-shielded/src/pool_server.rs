//! Production Rust Shielded Pool Server (`ShieldedPoolState` + `ShieldedPoolServer`).
//!
//! Zero-dependency HTTP/1.1 federation coordinator backed by crash-safe WAL persistence
//! (`wal.rs`), single-nullifier Triptych-only M2 verification (`shielded_m2.rs`),
//! incremental Merkle note tree (`merkle.rs`), 2-of-3 operator quorum checkpoints
//! (`operator.rs`), and 48-byte pool-bound `MSC1` L1 `OP_RETURN` encoding.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::{Duration, Instant};

use mastercoin_wire::hex;

use crate::force_exit::{
    BindingRegistry, ConfirmedExitEvidence, ExitLedger, FxResult, NoteRotation, Outpoint,
    SpentOracle, VaultDescriptor, EXIT_PREIMAGE_LEN,
};
use crate::merkle::{hash_note_leaf, IncrementalMerkleTree};
use crate::operator::{QuorumCheckpoint, QuorumCoordinator};
use crate::secp256k1::{
    hash_scalar, mul_g, mul_g_ct, point_add, scalar_mul, scalar_mul_ct, AffinePoint,
    Scalar,
};
use crate::triptych::{compute_triptych_nullifier, generator_u};
use crate::sha256::Sha256;
use crate::shielded::SchnorrProof;
use crate::shielded_m2::{verify_transfer_m2, ShieldedTransferM2};
use crate::shielded_v2::triptych_depth;
use crate::swap_lock::{
    extract_adaptor_balance_secret, verify_shielded_adaptor_lock, ShieldedAdaptorLockM2,
    ShieldedPoolSwapRecord, ShieldedSwapStatus,
};
use crate::timing::{
    drain_and_shed_overload, next_grid_tick, read_http_request_with_deadline,
    write_http_json_graceful, ConcurrencyCap, HttpReadOutcome, PoolTimingPolicy, ResponsePacer,
    WorkerTracker, DEFAULT_HTTP_BODY_READ_TIMEOUT, DEFAULT_HTTP_HEADER_READ_TIMEOUT,
    DEFAULT_MAX_CONCURRENT_HTTP_CONNS, DEFAULT_MAX_CONNS_PER_PEER, DEFAULT_MAX_HTTP_INTAKE_CONNS,
};
use crate::wal::{
    append_wal_record, encode_checkpoint_opreturn, recover_wal_truncate, MAX_WAL_RECORD_LEN,
};
use crate::zeroize::{ct_eq_bytes, zeroize_bytes, zeroize_u64s, SecretBytes};

const WAL_REC_PEGIN: u8 = 0x01;
const WAL_REC_TRANSFER_M2: u8 = 0x02;
const WAL_REC_EPOCH: u8 = 0x03;
const WAL_REC_SWAP_LOCK: u8 = 0x04;
const WAL_REC_SWAP_CLAIM: u8 = 0x05;
const WAL_REC_SWAP_REFUND: u8 = 0x06;
/// #306 slice 2: bound-lineage registration. B-3/B-4 layout
/// (#759 round 2): `commitment || note_pk || link_token || proof`
/// where `proof` is the 131-byte `LinkTokenBindingProof`; replay
/// re-verifies the proof and FAILS CLOSED on the old short
/// (`commitment || link_token`) layout, which carried no proof.
const WAL_REC_REGISTER_LINEAGE: u8 = 0x07;
/// #306 slice 2: verified L1-exit spent mark. B-2 layout (#759
/// round 2): `commitment || pair_nullifier || height_be ||
/// block_hash`; replay fails closed on the old layout without
/// the confirming block hash.
const WAL_REC_L1_EXIT_SPENT: u8 = 0x08;
/// #306 slice 3: reorg rollback of one L1-exit spent mark. B-2
/// layout: `commitment || pair_nullifier || height_be ||
/// block_hash` (the exact tuple the spent mark recorded).
/// Without this record a rolled-back exit would resurrect as
/// spent on WAL replay.
const WAL_REC_L1_EXIT_ROLLBACK: u8 = 0x09;
/// B-4 (#759 round 2): ONE atomic bound peg-in frame —
/// `commitment || note_pk || link_token || proof || env_len_be
/// || envelope` — replacing the old two-frame
/// register-then-pegin sequence a crash could split. Tag 0x0A
/// is unused by landed records (0x01..=0x09 above).
const WAL_REC_PEGIN_BOUND: u8 = 0x0A;

const SCHNORR_PROOF_LEN: usize = 65;

fn validate_wal_operator_id(op_id: &str) -> Result<(), String> {
    if op_id.is_empty() {
        return Err("empty operator_id in WAL epoch record".to_string());
    }
    if op_id
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'"' || b == b'\\')
    {
        return Err("invalid characters in WAL epoch operator_id".to_string());
    }
    Ok(())
}

/// Encode an entire flushed epoch (shuffled M2 transfer batch + quorum checkpoint)
/// into a single checksummed WAL frame so crash/I/O failures cannot split transfers
/// from their epoch checkpoint.
fn encode_wal_epoch_record(batch: &[Vec<u8>], cp: &QuorumCheckpoint) -> Result<Vec<u8>, String> {
    let tx_count = u32::try_from(batch.len())
        .map_err(|_| "too many batch transfers for WAL epoch record".to_string())?;
    let att_count = u16::try_from(cp.attestations.len())
        .map_err(|_| "too many operator attestations for WAL record".to_string())?;
    let mut rec = Vec::with_capacity(1 + 4 + 32 + 4 + 2 + cp.attestations.len() * 80);
    rec.push(WAL_REC_EPOCH);
    rec.extend_from_slice(&cp.epoch.to_be_bytes());
    rec.extend_from_slice(&cp.state_root);
    rec.extend_from_slice(&tx_count.to_be_bytes());
    for tx_bytes in batch {
        let tx_len = u32::try_from(tx_bytes.len())
            .map_err(|_| "transfer too large for WAL epoch record".to_string())?;
        rec.extend_from_slice(&tx_len.to_be_bytes());
        rec.extend_from_slice(tx_bytes);
    }
    rec.extend_from_slice(&att_count.to_be_bytes());
    for (op_id, sig) in &cp.attestations {
        validate_wal_operator_id(op_id)?;
        let op_bytes = op_id.as_bytes();
        let op_len = u16::try_from(op_bytes.len())
            .map_err(|_| "operator_id too long for WAL record".to_string())?;
        if sig.len() != SCHNORR_PROOF_LEN {
            return Err(format!(
                "invalid attestation signature length {} (expected {SCHNORR_PROOF_LEN})",
                sig.len()
            ));
        }
        let sig_len = SCHNORR_PROOF_LEN as u16;
        rec.extend_from_slice(&op_len.to_be_bytes());
        rec.extend_from_slice(op_bytes);
        rec.extend_from_slice(&sig_len.to_be_bytes());
        rec.extend_from_slice(sig);
    }
    if rec.len() > MAX_WAL_RECORD_LEN {
        return Err(format!(
            "encoded WAL epoch record ({} bytes) exceeds MAX_WAL_RECORD_LEN ({MAX_WAL_RECORD_LEN})",
            rec.len()
        ));
    }
    Ok(rec)
}

fn decode_wal_epoch_record(
    rec: &[u8],
    pool_id: [u8; 32],
) -> Result<(Vec<Vec<u8>>, QuorumCheckpoint), String> {
    if rec.len() < 1 + 4 + 32 + 4 + 2 || rec[0] != WAL_REC_EPOCH {
        return Err("truncated WAL epoch record".to_string());
    }
    let epoch = u32::from_be_bytes(rec[1..5].try_into().unwrap());
    let state_root: [u8; 32] = rec[5..37].try_into().unwrap();
    let tx_count = u32::from_be_bytes(rec[37..41].try_into().unwrap()) as usize;
    let mut pos = 41usize;
    let mut batch = Vec::with_capacity(tx_count.min(1024));
    for _ in 0..tx_count {
        if pos + 4 > rec.len() {
            return Err("truncated WAL epoch transfer length".to_string());
        }
        let tx_len = u32::from_be_bytes(rec[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if tx_len == 0 || tx_len > rec.len() - pos {
            return Err("truncated WAL epoch transfer bytes".to_string());
        }
        batch.push(rec[pos..pos + tx_len].to_vec());
        pos += tx_len;
    }
    if pos + 2 > rec.len() {
        return Err("truncated WAL epoch attestation count".to_string());
    }
    let att_count = u16::from_be_bytes(rec[pos..pos + 2].try_into().unwrap()) as usize;
    pos += 2;
    let mut attestations = BTreeMap::new();
    for _ in 0..att_count {
        if pos + 2 > rec.len() {
            return Err("truncated WAL epoch operator_id length".to_string());
        }
        let op_len = u16::from_be_bytes(rec[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if op_len == 0 || pos + op_len > rec.len() {
            return Err("invalid WAL epoch operator_id".to_string());
        }
        let op_id = std::str::from_utf8(&rec[pos..pos + op_len])
            .map_err(|_| "invalid UTF-8 operator_id in WAL epoch record".to_string())?
            .to_string();
        validate_wal_operator_id(&op_id)?;
        pos += op_len;
        if pos + 2 > rec.len() {
            return Err("truncated WAL epoch signature length".to_string());
        }
        let sig_len = u16::from_be_bytes(rec[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if sig_len != SCHNORR_PROOF_LEN || pos + sig_len > rec.len() {
            return Err("invalid WAL epoch signature bytes".to_string());
        }
        let sig = rec[pos..pos + sig_len].to_vec();
        pos += sig_len;
        if attestations.insert(op_id, sig).is_some() {
            return Err("duplicate operator_id in WAL epoch record".to_string());
        }
    }
    if pos != rec.len() {
        return Err("WAL epoch record has trailing bytes".to_string());
    }
    Ok((
        batch,
        QuorumCheckpoint {
            pool_id,
            epoch,
            state_root,
            attestations,
        },
    ))
}

/// Stored shielded note entry inside the federation pool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolNoteRecord {
    pub commitment: [u8; 33],
    pub note_pk: [u8; 33],
    pub envelope_bytes: Vec<u8>,
}

/// Link token for a Triptych key image (#306 plan section 2.2):
/// `H("Mastercoin:306:KeyImageLink:v1" || key_image)`. Only this
/// hash is stored against a bound lineage — never the raw key image
/// (which the pool only learns if/when a spend presents it).
pub fn key_image_link_token(key_image: &[u8; 33]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"Mastercoin:306:KeyImageLink:v1");
    h.update(key_image);
    h.finalize()
}

/// Domain separator for the registration-time link-token binding
/// proof (B-3, #759 round 2).
pub const LINK_TOKEN_BINDING_DOMAIN: &[u8] = b"Mastercoin:306:LinkTokenBinding:v1";

/// Registration-time proof that a holder-supplied `link_token`
/// really belongs to the pegged-in note (B-3). Construction:
/// standard Chaum-Pedersen DLEQ. With `note_pk = sk*G` and the
/// Triptych key image `J = sk^-1 * U` (so `sk * J = U`), the
/// holder proves `log_G(note_pk) == log_J(U)` — both discrete
/// logs are the note secret `sk` — and the verifier additionally
/// checks `link_token == key_image_link_token(&J)`. The key
/// image `J` is therefore revealed to the pool at bind time.
/// Privacy consequence: `J` is revealed at spend time anyway (it
/// IS the spend nullifier); revealing it earlier lets the pool
/// operator — who already sees the peg-in — link that peg-in to
/// the note's later spend, but publishes nothing new to anyone
/// else and does not link two different notes to each other.
/// A hidden-`J` ZK variant was rejected: no such proof system
/// exists in this std-only crate, and inventing one is out of
/// scope. Serialized form: `J || A || B || z` (131 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkTokenBindingProof {
    pub key_image: [u8; 33],
    pub a_point: [u8; 33],
    pub b_point: [u8; 33],
    pub z: [u8; 32],
}

impl LinkTokenBindingProof {
    pub const LEN: usize = 33 + 33 + 33 + 32;

    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0..33].copy_from_slice(&self.key_image);
        out[33..66].copy_from_slice(&self.a_point);
        out[66..99].copy_from_slice(&self.b_point);
        out[99..131].copy_from_slice(&self.z);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != Self::LEN {
            return Err(format!(
                "link-token binding proof must be {} bytes, got {}",
                Self::LEN,
                bytes.len()
            ));
        }
        Ok(Self {
            key_image: bytes[0..33].try_into().unwrap(),
            a_point: bytes[33..66].try_into().unwrap(),
            b_point: bytes[66..99].try_into().unwrap(),
            z: bytes[99..131].try_into().unwrap(),
        })
    }
}

fn link_binding_challenge(
    note_commitment: &[u8; 33],
    note_pk: &[u8; 33],
    key_image: &[u8; 33],
    link_token: &[u8; 32],
    a_point: &[u8; 33],
    b_point: &[u8; 33],
) -> Scalar {
    let u_bytes = generator_u().to_bytes();
    hash_scalar(
        LINK_TOKEN_BINDING_DOMAIN,
        &[
            note_commitment,
            note_pk,
            key_image,
            &u_bytes,
            link_token,
            a_point,
            b_point,
        ],
    )
}

/// Holder (wallet) side: build the binding proof for the note
/// whose spend secret is `note_sk`. Returns the proof; the
/// matching token is `key_image_link_token(&proof.key_image)`.
/// The nonce is derived deterministically from the secret
/// (RFC-6979 style) so no OS randomness is needed and the same
/// note always produces the same proof. `note_sk` must be
/// non-zero (every real note key is).
pub fn prove_link_token_binding(
    mut note_sk: Scalar,
    note_commitment: &[u8; 33],
) -> LinkTokenBindingProof {
    let note_pk = mul_g_ct(note_sk).to_bytes();
    let key_image = compute_triptych_nullifier(note_sk).to_bytes();
    let link_token = key_image_link_token(&key_image);
    let mut sk_bytes = note_sk.to_be_bytes();
    let mut k = hash_scalar(
        b"Mastercoin:306:LinkTokenBinding:Nonce:v1",
        &[&sk_bytes, note_commitment, &key_image],
    );
    let j_pt = AffinePoint::from_bytes(&key_image).expect("own key image is on curve");
    // B-4: `k` is as secret as `note_sk` (`z = k + c*note_sk`),
    // so both nonce multiplications are constant-time and every
    // secret copy is scrubbed before returning.
    let a_point = mul_g_ct(k).to_bytes();
    let b_point = scalar_mul_ct(k, j_pt).to_bytes();
    let c = link_binding_challenge(
        note_commitment,
        &note_pk,
        &key_image,
        &link_token,
        &a_point,
        &b_point,
    );
    let z = k.add(c.mul(note_sk));
    zeroize_bytes(&mut sk_bytes);
    zeroize_u64s(&mut k.0);
    zeroize_u64s(&mut note_sk.0);
    LinkTokenBindingProof {
        key_image,
        a_point,
        b_point,
        z: z.to_be_bytes(),
    }
}

/// Convenience for holders/tests: `(link_token, proof)` for a
/// note secret, exactly as a wallet computes them at peg-in.
pub fn link_token_binding_for_sk(
    note_sk: Scalar,
    note_commitment: &[u8; 33],
) -> ([u8; 32], LinkTokenBindingProof) {
    let proof = prove_link_token_binding(note_sk, note_commitment);
    (key_image_link_token(&proof.key_image), proof)
}

/// Pool side: verify that `link_token` is bound to `note_pk`
/// under `note_commitment` (B-3). Rejects forged tokens, tokens
/// of another note, malformed/off-curve points, out-of-range
/// scalars, and proofs replayed from another commitment or
/// note key (all are inside the Fiat-Shamir transcript).
pub fn verify_link_token_binding(
    note_commitment: &[u8; 33],
    note_pk: &[u8; 33],
    link_token: &[u8; 32],
    proof: &LinkTokenBindingProof,
) -> Result<(), String> {
    if !ct_eq_bytes(&key_image_link_token(&proof.key_image), link_token) {
        return Err("link_token does not match the proof key image (B-3 binding)".into());
    }
    let parse = |b: &[u8; 33], what: &str| -> Result<AffinePoint, String> {
        let p = AffinePoint::from_bytes(b)
            .map_err(|e| format!("link-token binding {what}: {e}"))?;
        if !p.is_on_curve() {
            return Err(format!("link-token binding {what} not on secp256k1"));
        }
        Ok(p)
    };
    let pk_pt = parse(note_pk, "note_pk")?;
    let j_pt = parse(&proof.key_image, "key image")?;
    let a_pt = parse(&proof.a_point, "A")?;
    let b_pt = parse(&proof.b_point, "B")?;
    let z = Scalar::from_be_bytes_exact(&proof.z)
        .filter(|s| !s.is_zero())
        .ok_or_else(|| "link-token binding z out of range".to_string())?;
    let c = link_binding_challenge(
        note_commitment,
        note_pk,
        &proof.key_image,
        link_token,
        &proof.a_point,
        &proof.b_point,
    );
    // z*G == A + c*note_pk  and  z*J == B + c*U  (Chaum-Pedersen).
    if mul_g(z) != point_add(a_pt, scalar_mul(c, pk_pt)) {
        return Err("link-token binding DLEQ failed against note_pk (B-3)".into());
    }
    if scalar_mul(z, j_pt) != point_add(b_pt, scalar_mul(c, generator_u())) {
        return Err("link-token binding DLEQ failed against key image (B-3)".into());
    }
    Ok(())
}

/// How a bound lineage was spent (#306 plan section 2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpentHow {
    PoolSpend,
    L1Exit,
}

/// Lifecycle of one vault-bound note lineage. The `Reserved{epoch}`
/// provisional state of plan section 2.4 is slice 2 (Job 4) work;
/// slice 1 reservations live at token level (queued spends) only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineageState {
    Unspent,
    /// `height` is the L1 confirmation height for `L1Exit`; it is 0
    /// for `PoolSpend` (the pool has epochs, not chain heights).
    Spent { how: SpentHow, height: u32 },
}

/// One vault-bound note lineage, keyed by its immutable note
/// commitment (#306 plan sections 2.1-2.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineageRecord {
    pub generation: u32,
    pub live_link_token: [u8; 32],
    pub state: LineageState,
    /// Prior generations' tokens, refused as spent forever. Slice 1
    /// never retires a token (rotation-confirm is Job 4); the field
    /// is part of the record so Job 4 needs no shape change.
    pub retired_link_tokens: BTreeSet<[u8; 32]>,
}

/// The ONE canonical spent registry (#306 plan section 2.1), owned
/// by [`ShieldedPoolState`]. Every spend path in this module asks
/// this registry and writes spent facts here in the same mutation
/// that updates the derived indexes — no code path in this module
/// reads `ExitLedger`'s spent sets or a private pool nullifier set
/// to decide spendability. `ExitLedger` is demoted to a verification
/// helper (`verify_confirmed_exit` returns the verified triple).
///
/// V3 fence (plan section 2.7): no note with a vault binding may be
/// spent through any path that does not register its
/// spend-nullifier's link token with this registry at bind time.
///
/// Scope after slice 3: lineage registrations, L1-exit spent marks
/// and per-exit reorg rollbacks are WAL-recorded before mutation
/// (`WAL_REC_REGISTER_LINEAGE` / `WAL_REC_L1_EXIT_SPENT` /
/// `WAL_REC_L1_EXIT_ROLLBACK`) and restored by `replay_from_wal`, so
/// the cross-path exclusion survives restart and a reorged-out exit
/// un-spends on BOTH the ledger and this registry in one pool call
/// (`rollback_confirmed_l1_exit`); pool-spend facts are replayable
/// because replay re-runs the same transfer path. The peg-in bind
/// wiring (plan Job 6 / #650 D1) is `peg_in_bound` /
/// `peg_in_with_link_token` below, and rotation planning consults
/// this registry through `SpentOracle` (#650 D3). Still
/// outstanding (plan Jobs 2/4): DB-1 lineage `Reserved`/confirm/
/// abort transitions, rotation token retirement, bulk reorg
/// `unwind_to_height` (slice 3 rolls back one verified exit at a
/// time, as the L1 scanner reports it), signature-bound rotation,
/// and daemon e2e production wiring.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpentRegistry {
    /// Raw spent key images the pool has actually seen presented.
    spent_key_images: BTreeSet<[u8; 33]>,
    /// Canonical spent index: link tokens of every spent key image,
    /// including L1-exited lineages whose raw key image the pool
    /// has never seen.
    spent_link_tokens: BTreeSet<[u8; 32]>,
    /// Link tokens reserved by queued (unflushed) spends — the
    /// former `pending_nullifiers`, in token form.
    reserved_link_tokens: BTreeSet<[u8; 32]>,
    spent_pair_nullifiers: BTreeSet<[u8; 32]>,
    /// B-2 (#759 round 2) + #761 B-3: pair_nullifier ->
    /// (note_commitment, confirming block_hash, height, txid).
    /// Rollback must match this exact tuple; a pair can never
    /// un-spend another note, and a stale scan can never
    /// un-spend a later re-confirmed exit.
    l1_exit_records: BTreeMap<[u8; 32], ([u8; 33], [u8; 32], u32, [u8; 32])>,
    spent_commitments: BTreeSet<[u8; 33]>,
    lineages: BTreeMap<[u8; 33], LineageRecord>,
    token_to_lineage: BTreeMap<[u8; 32], [u8; 33]>,
}

impl SpentRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Raw spent key images actually presented to this pool
    /// (compatibility view; L1-exited bound notes appear in the
    /// token/pair/commitment indexes, not here).
    pub fn spent_key_images(&self) -> &BTreeSet<[u8; 33]> {
        &self.spent_key_images
    }

    pub fn is_key_image_spent(&self, key_image: &[u8; 33]) -> bool {
        self.spent_key_images.contains(key_image)
            || self
                .spent_link_tokens
                .contains(&key_image_link_token(key_image))
    }

    pub fn is_key_image_spent_or_reserved(&self, key_image: &[u8; 33]) -> bool {
        self.is_key_image_spent(key_image)
            || self
                .reserved_link_tokens
                .contains(&key_image_link_token(key_image))
    }

    pub fn reserve_key_image(&mut self, key_image: &[u8; 33]) {
        self.reserved_link_tokens
            .insert(key_image_link_token(key_image));
    }

    pub fn clear_reservations(&mut self) {
        self.reserved_link_tokens.clear();
    }

    /// Record a pool-side spend of `key_image`. If the image belongs
    /// to a registered lineage, the lineage and its commitment are
    /// marked spent in the same mutation (closes RT-01 Direction B:
    /// a later L1 exit import for that note is refused).
    pub fn mark_pool_spent(&mut self, key_image: &[u8; 33]) {
        let token = key_image_link_token(key_image);
        self.spent_link_tokens.insert(token);
        self.spent_key_images.insert(*key_image);
        self.reserved_link_tokens.remove(&token);
        if let Some(commitment) = self.token_to_lineage.get(&token).copied() {
            self.spent_commitments.insert(commitment);
            if let Some(lineage) = self.lineages.get_mut(&commitment) {
                lineage.state = LineageState::Spent {
                    how: SpentHow::PoolSpend,
                    height: 0,
                };
            }
        }
    }

    /// Register a bound lineage at peg-in bind time (plan section
    /// 2.3). The holder's wallet — the only party that can compute
    /// the key image — supplies `link_token`. Refuses a commitment
    /// or token that is already spent, reserved, or registered.
    /// Every refusal `register_lineage` can raise, checked WITHOUT
    /// mutating, so the pool can WAL-record the registration before
    /// applying it (slice 2 crash-consistency: record, then mutate).
    fn check_lineage_registrable(
        &self,
        note_commitment: &[u8; 33],
        link_token: &[u8; 32],
    ) -> Result<(), String> {
        if self.is_note_spent(note_commitment) {
            return Err("cannot bind a note already spent (canonical spent registry)".into());
        }
        if self.lineages.contains_key(note_commitment) {
            return Err("note lineage already registered".into());
        }
        if self.token_to_lineage.contains_key(link_token) {
            return Err("key-image link token already registered to another lineage".into());
        }
        if self.spent_link_tokens.contains(link_token)
            || self.reserved_link_tokens.contains(link_token)
        {
            return Err("cannot bind a key image already spent or reserved".into());
        }
        Ok(())
    }

    /// Register a bound lineage (see `check_lineage_registrable`
    /// for the refusals; pool callers use `register_bound_note`,
    /// which WAL-records first).
    pub fn register_lineage(
        &mut self,
        note_commitment: &[u8; 33],
        link_token: [u8; 32],
    ) -> Result<(), String> {
        self.check_lineage_registrable(note_commitment, &link_token)?;
        self.token_to_lineage.insert(link_token, *note_commitment);
        self.lineages.insert(
            *note_commitment,
            LineageRecord {
                generation: 0,
                live_link_token: link_token,
                state: LineageState::Unspent,
                retired_link_tokens: BTreeSet::new(),
            },
        );
        Ok(())
    }

    pub fn register_lineage_for_key_image(
        &mut self,
        note_commitment: &[u8; 33],
        key_image: &[u8; 33],
    ) -> Result<(), String> {
        self.register_lineage(note_commitment, key_image_link_token(key_image))
    }

    pub fn is_note_spent(&self, note_commitment: &[u8; 33]) -> bool {
        self.spent_commitments.contains(note_commitment)
            || matches!(
                self.lineages.get(note_commitment).map(|l| l.state),
                Some(LineageState::Spent { .. })
            )
    }

    /// B-5 (#759 round 2): spent OR queued (reserved). A bound
    /// note whose in-pool spend is queued in the pending epoch
    /// must count as spent for rotation, matching the reserved
    /// check in `check_l1_exit_unspent`; otherwise rotation
    /// hands the recipient a binding for a note the next
    /// `flush_epoch` is about to spend.
    pub fn is_note_spent_or_reserved(&self, note_commitment: &[u8; 33]) -> bool {
        self.is_note_spent(note_commitment)
            || self.lineages.get(note_commitment).is_some_and(|l| {
                self.reserved_link_tokens.contains(&l.live_link_token)
                    || self.spent_link_tokens.contains(&l.live_link_token)
                    || l.retired_link_tokens.iter().any(|t| {
                        self.reserved_link_tokens.contains(t)
                            || self.spent_link_tokens.contains(t)
                    })
            })
    }

    /// B-2 + #761 B-3: the recorded (note_commitment,
    /// block_hash, height, txid) for an L1-exit pair
    /// nullifier, if any.
    pub fn l1_exit_record(
        &self,
        pair_nullifier: &[u8; 32],
    ) -> Option<([u8; 33], [u8; 32], u32, [u8; 32])> {
        self.l1_exit_records.get(pair_nullifier).copied()
    }

    pub fn is_pair_nullifier_spent(&self, pair_nullifier: &[u8; 32]) -> bool {
        self.spent_pair_nullifiers.contains(pair_nullifier)
    }

    pub fn lineage(&self, note_commitment: &[u8; 33]) -> Option<&LineageRecord> {
        self.lineages.get(note_commitment)
    }

    /// Pre-check every refusal `mark_l1_exit_spent` can raise, so
    /// the pool import path can validate the registry BEFORE the
    /// (demoted) `ExitLedger` records anything — a refused import
    /// mutates neither side.
    pub fn check_l1_exit_unspent(
        &self,
        note_commitment: &[u8; 33],
        pair_nullifier: &[u8; 32],
    ) -> Result<(), String> {
        if self.is_note_spent(note_commitment)
            || self.spent_pair_nullifiers.contains(pair_nullifier)
        {
            return Err(
                "note already spent (canonical spent registry): L1 exit refused".into(),
            );
        }
        if let Some(lineage) = self.lineages.get(note_commitment) {
            if self.spent_link_tokens.contains(&lineage.live_link_token) {
                return Err(
                    "note already spent in-pool (canonical spent registry): L1 exit refused"
                        .into(),
                );
            }
            // Slice 2: a queued (reserved) in-pool spend also blocks
            // the exit import. Accepting the exit here would burn the
            // lineage under a pending batch and brick the next
            // `flush_epoch` instead of refusing cleanly at import.
            if self.reserved_link_tokens.contains(&lineage.live_link_token) {
                return Err(
                    "note spend already queued in-pool (canonical spent registry): L1 exit refused"
                        .into(),
                );
            }
        }
        Ok(())
    }

    /// Record a verified L1 exit: lineage, live link token,
    /// commitment, and pair-nullifier are all marked spent in ONE
    /// mutation (closes RT-01 Direction A: any later in-pool spend
    /// presenting that key image is refused). A lineage need not be
    /// registered — the commitment/pair facts are still recorded so
    /// the note can never be bound afterwards — but only a
    /// registered lineage can block the in-pool path, which is why
    /// registration at bind time is mandatory (plan section 2.3).
    pub fn mark_l1_exit_spent(
        &mut self,
        note_commitment: &[u8; 33],
        pair_nullifier: [u8; 32],
        height: u32,
    ) -> Result<(), String> {
        // Legacy entry (no confirming block known): records the
        // zero hash/txid, which only an equally hash-less legacy
        // rollback can match. Production scanned imports use
        // `mark_l1_exit_spent_at` with the real block hash and
        // txid (B-2 / #761 B-3).
        self.mark_l1_exit_spent_at(
            note_commitment,
            pair_nullifier,
            height,
            [0u8; 32],
            [0u8; 32],
        )
    }

    /// B-2 + #761 B-3: as `mark_l1_exit_spent`, additionally
    /// binding the pair nullifier to `(note_commitment,
    /// block_hash, height, txid)` so a later rollback must
    /// name that exact tuple.
    pub fn mark_l1_exit_spent_at(
        &mut self,
        note_commitment: &[u8; 33],
        pair_nullifier: [u8; 32],
        height: u32,
        block_hash: [u8; 32],
        txid: [u8; 32],
    ) -> Result<(), String> {
        self.check_l1_exit_unspent(note_commitment, &pair_nullifier)?;
        self.spent_pair_nullifiers.insert(pair_nullifier);
        self.l1_exit_records.insert(
            pair_nullifier,
            (*note_commitment, block_hash, height, txid),
        );
        self.spent_commitments.insert(*note_commitment);
        if let Some(lineage) = self.lineages.get_mut(note_commitment) {
            self.spent_link_tokens.insert(lineage.live_link_token);
            lineage.state = LineageState::Spent {
                how: SpentHow::L1Exit,
                height,
            };
        }
        Ok(())
    }

    /// Pre-check every refusal `rollback_l1_exit_spent` can raise,
    /// so the pool rollback path can validate BEFORE the WAL append
    /// and before the `ExitLedger` un-marks anything — a refused
    /// rollback mutates neither side.
    ///
    /// Eligibility is narrow on purpose: pair-nullifiers are written
    /// ONLY by `mark_l1_exit_spent`, so a present pair proves the
    /// spent fact came from an L1 exit, and a lineage spent
    /// `PoolSpend` can never satisfy it. A pool spend has no L1
    /// block to reorg out and must never be resurrected by an
    /// exit-side rollback.
    pub fn check_l1_exit_rollback(
        &self,
        note_commitment: &[u8; 33],
        pair_nullifier: &[u8; 32],
    ) -> Result<(), String> {
        if !self.spent_pair_nullifiers.contains(pair_nullifier) {
            return Err(
                "no L1 exit recorded for this pair nullifier (canonical spent registry): \
                 rollback refused"
                    .into(),
            );
        }
        // B-2 cross-note binding: a pair nullifier may only ever
        // un-spend the note its own exit spent.
        if let Some((recorded_commitment, _, _, _)) = self.l1_exit_records.get(pair_nullifier) {
            if recorded_commitment != note_commitment {
                return Err(
                    "pair nullifier is bound to a different note (canonical spent \
                     registry): rollback refused"
                        .into(),
                );
            }
        }
        if let Some(lineage) = self.lineages.get(note_commitment) {
            match lineage.state {
                LineageState::Spent { how: SpentHow::L1Exit, .. } => {}
                LineageState::Spent { how: SpentHow::PoolSpend, .. } => {
                    return Err(
                        "note spent in-pool, not by L1 exit (canonical spent registry): \
                         rollback refused"
                            .into(),
                    );
                }
                LineageState::Unspent => {
                    return Err(
                        "L1 exit recorded without a spent lineage (canonical spent \
                         registry): rollback refused"
                            .into(),
                    );
                }
            }
        }
        Ok(())
    }

    /// B-2 + #761 B-3 exact-tuple rollback gate: the caller
    /// must name the `(note_commitment, pair_nullifier,
    /// block_hash, height, txid)` the spent mark recorded. A
    /// stale pre-reorg tuple, a forged block hash, or another
    /// note's pair all refuse, so a still-confirmed
    /// (re-confirmed) exit cannot be un-spent by replaying an
    /// old scan.
    pub fn check_l1_exit_rollback_at(
        &self,
        note_commitment: &[u8; 33],
        pair_nullifier: &[u8; 32],
        block_hash: &[u8; 32],
        height: u32,
        txid: &[u8; 32],
    ) -> Result<(), String> {
        self.check_l1_exit_rollback(note_commitment, pair_nullifier)?;
        match self.l1_exit_records.get(pair_nullifier) {
            Some((c, h, ht, tx))
                if c == note_commitment && h == block_hash && *ht == height && tx == txid => {}
            Some(_) => {
                return Err(
                    "rollback (block_hash, height, txid) does not match the recorded L1 exit \
                     (canonical spent registry): rollback refused"
                        .into(),
                );
            }
            None => {
                return Err(
                    "no block-bound L1 exit record for this pair nullifier (canonical \
                     spent registry): rollback refused"
                        .into(),
                );
            }
        }
        if let Some(lineage) = self.lineages.get(note_commitment) {
            if let LineageState::Spent {
                how: SpentHow::L1Exit,
                height: spent_height,
            } = lineage.state
            {
                if spent_height != height {
                    return Err(
                        "rollback height does not match the spent lineage height \
                         (canonical spent registry): rollback refused"
                            .into(),
                    );
                }
            }
        }
        Ok(())
    }

    /// B-2 + #761 B-3 exact-tuple inverse of
    /// `mark_l1_exit_spent_at`.
    pub fn rollback_l1_exit_spent_at(
        &mut self,
        note_commitment: &[u8; 33],
        pair_nullifier: &[u8; 32],
        block_hash: &[u8; 32],
        height: u32,
        txid: &[u8; 32],
    ) -> Result<(), String> {
        self.check_l1_exit_rollback_at(
            note_commitment,
            pair_nullifier,
            block_hash,
            height,
            txid,
        )?;
        self.rollback_l1_exit_spent_inner(note_commitment, pair_nullifier)
    }

    fn rollback_l1_exit_spent_inner(
        &mut self,
        note_commitment: &[u8; 33],
        pair_nullifier: &[u8; 32],
    ) -> Result<(), String> {
        self.spent_pair_nullifiers.remove(pair_nullifier);
        self.l1_exit_records.remove(pair_nullifier);
        self.spent_commitments.remove(note_commitment);
        if let Some(lineage) = self.lineages.get_mut(note_commitment) {
            self.spent_link_tokens.remove(&lineage.live_link_token);
            lineage.state = LineageState::Unspent;
        }
        Ok(())
    }

    /// Inverse of `mark_l1_exit_spent` for one exit whose
    /// confirming block left the best chain (slice 3 reorg
    /// rollback): pair-nullifier, commitment and the lineage's
    /// live link token are un-spent in ONE mutation and the lineage
    /// returns to `Unspent` (it stays registered — the vault UTXO
    /// is back on L1, so the note is bound and spendable on exactly
    /// one path again). Raw spent key images are never touched: a
    /// lineage eligible here was spent `L1Exit`, which the import
    /// pre-checks prove was never presented to the pool, and an
    /// unregistered note's actual pool spend (plan 2.8 boundary)
    /// keeps its key-image spent fact regardless of this rollback.
    pub fn rollback_l1_exit_spent(
        &mut self,
        note_commitment: &[u8; 33],
        pair_nullifier: &[u8; 32],
    ) -> Result<(), String> {
        self.check_l1_exit_rollback(note_commitment, pair_nullifier)?;
        // Gemini B-2: this legacy hash-less entry may only ever
        // un-spend a legacy hash-less record (`mark_l1_exit_spent`).
        // A block-bound record (`mark_l1_exit_spent_at` with a real
        // block hash or txid) must go through the exact-tuple
        // `rollback_l1_exit_spent_at`, never this shortcut.
        match self.l1_exit_records.get(pair_nullifier) {
            Some((_, block_hash, _, txid))
                if *block_hash == [0u8; 32] && *txid == [0u8; 32] => {}
            Some(_) => {
                return Err(
                    "block-bound L1 exit requires exact-tuple rollback (canonical \
                     spent registry): legacy rollback refused"
                        .into(),
                );
            }
            None => {
                return Err(
                    "no L1 exit record for this pair nullifier (canonical spent \
                     registry): legacy rollback refused"
                        .into(),
                );
            }
        }
        self.rollback_l1_exit_spent_inner(note_commitment, pair_nullifier)
    }

    fn has_exit_facts(&self) -> bool {
        !self.spent_pair_nullifiers.is_empty()
    }
}

/// The canonical registry IS the rotation spent oracle (#650 D3):
/// it sees in-pool spends, queued reservations' spent marks, and
/// L1-exit spent facts, where the exit-only `ExitLedger` sees
/// only the last. `ShieldedPoolState::plan_note_rotation` passes
/// this registry, never the ledger.
impl SpentOracle for SpentRegistry {
    fn note_is_spent(&self, note_commitment: &[u8; 33]) -> bool {
        // B-5: a queued (reserved) spend counts as spent here,
        // so rotation cannot move a binding out from under a
        // pending epoch flush.
        self.is_note_spent_or_reserved(note_commitment)
    }

    fn nullifier_is_spent(&self, nullifier: &[u8; 32]) -> bool {
        self.is_pair_nullifier_spent(nullifier)
    }
}

/// Core deterministic state machine for the M2 shielded federation pool.
pub struct ShieldedPoolState {
    pub pool_id: [u8; 32],
    pub allowed_assets: Vec<u32>,
    pub decoy_ring_size: usize,
    pub notes: Vec<PoolNoteRecord>,
    /// The canonical spent registry (#306): sole owner of spent /
    /// reserved key-image facts (the former `nullifiers` /
    /// `pending_nullifiers` fields) plus bound-note lineages.
    pub spent_registry: SpentRegistry,
    pub note_tree: IncrementalMerkleTree,
    pub epoch: u32,
    pub latest_checkpoint: Option<QuorumCheckpoint>,
    pub wal_path: Option<PathBuf>,
    /// Queued M2 transfers awaiting Fisher-Yates shuffled batch commit on `flush_epoch`.
    pub pending_epoch_txs: Vec<Vec<u8>>,
    /// Active and settled zero-knowledge adaptor swap locks indexed by `swap_id`.
    pub swaps: BTreeMap<[u8; 32], ShieldedPoolSwapRecord>,
}

impl ShieldedPoolState {
    pub fn new(
        pool_id: [u8; 32],
        allowed_assets: Vec<u32>,
        decoy_ring_size: usize,
        wal_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        if triptych_depth(decoy_ring_size).is_none() {
            return Err(format!(
                "decoy_ring_size {} must be a power of two >= 2 (P4-F7)",
                decoy_ring_size
            ));
        }
        if allowed_assets.is_empty() {
            return Err("allowed_assets must be non-empty".to_string());
        }
        Ok(Self {
            pool_id,
            allowed_assets,
            decoy_ring_size,
            notes: Vec::new(),
            spent_registry: SpentRegistry::new(),
            note_tree: IncrementalMerkleTree::new(),
            epoch: 0,
            latest_checkpoint: None,
            wal_path,
            pending_epoch_txs: Vec::new(),
            swaps: BTreeMap::new(),
        })
    }

    /// Compute the deterministic pool state root committing to `pool_id`,
    /// incremental note Merkle root, sorted nullifier set, and (when present)
    /// active/settled zero-knowledge swap locks.
    pub fn state_root(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"Mastercoin:PoolRoot:M2:Rust");
        h.update(&self.pool_id);
        h.update(&self.note_tree.root());
        h.update(&(self.nullifiers().len() as u64).to_be_bytes());
        for nf in self.nullifiers() {
            h.update(nf);
        }
        // L1-exit spent facts join the root only once any exist, so
        // an unbound pool's root stays byte-identical to pre-#306.
        if self.spent_registry.has_exit_facts() {
            h.update(b"Mastercoin:306:ExitSpent:v1");
            h.update(
                &(self.spent_registry.spent_pair_nullifiers.len() as u64).to_be_bytes(),
            );
            for nf in &self.spent_registry.spent_pair_nullifiers {
                h.update(nf);
            }
            h.update(&(self.spent_registry.spent_commitments.len() as u64).to_be_bytes());
            for c in &self.spent_registry.spent_commitments {
                h.update(c);
            }
        }
        if !self.swaps.is_empty() {
            h.update(b"Mastercoin:SwapsRoot:v1");
            h.update(&(self.swaps.len() as u64).to_be_bytes());
            for (swap_id, rec) in &self.swaps {
                h.update(swap_id);
                h.update(&rec.lock.t_secp);
                h.update(&rec.lock.refund_epoch.to_be_bytes());
                h.update(&rec.claim_digest);
                h.update(&rec.refund_digest);
                match &rec.status {
                    ShieldedSwapStatus::Locked => {
                        h.update(&[0x00]);
                    }
                    ShieldedSwapStatus::Claimed {
                        completed_sig,
                        claim_tx_digest,
                    } => {
                        h.update(&[0x01]);
                        h.update(claim_tx_digest);
                        h.update(&completed_sig.r_point);
                        h.update(&completed_sig.s.to_be_bytes());
                    }
                    ShieldedSwapStatus::Refunded { refund_tx_digest } => {
                        h.update(&[0x02]);
                        h.update(refund_tx_digest);
                    }
                }
            }
        }
        h.finalize()
    }

    /// Compatibility view of raw spent key images, now owned by
    /// [`SpentRegistry`] (the former `nullifiers` field, preserved
    /// as a registry query per #306 plan section 2.6).
    pub fn nullifiers(&self) -> &BTreeSet<[u8; 33]> {
        self.spent_registry.spent_key_images()
    }

    /// Register a vault-bound note's key-image link token with the
    /// canonical spent registry (#306 plan section 2.3). The
    /// production peg-in paths call this for the caller:
    /// `peg_in_bound` (library, binds the vault too) and the HTTP
    /// peg-in when the request carries `link_token` (#650 D1).
    /// Slice 2: when a WAL is configured the registration
    /// is recorded BEFORE the registry mutates, so
    /// `replay_from_wal` restores the lineage and a restart can
    /// never make a bound note spendable on both paths again.
    pub fn register_bound_note(
        &mut self,
        note_commitment: &[u8; 33],
        note_pk: &[u8; 33],
        link_token: [u8; 32],
        proof: &LinkTokenBindingProof,
    ) -> Result<(), String> {
        // Gemini B-1 (fail closed): the note must ALREADY be in
        // the pool and every pool note carrying this commitment
        // must carry exactly `note_pk`. Registering a token for a
        // commitment the pool has never admitted — against a
        // caller-invented dummy key — would later let a transfer
        // mint the same commitment under the real key, splitting
        // the lineage token from the spend key (RT-01 both ways).
        // Bound peg-ins that arrive with their note use the atomic
        // `peg_in_with_link_token` path instead.
        let mut found = false;
        for note in self.notes.iter().filter(|n| &n.commitment == note_commitment) {
            found = true;
            if note.note_pk != *note_pk {
                return Err(
                    "link-token binding note_pk does not match the pool note's key \
                     (canonical spent registry): registration refused"
                        .into(),
                );
            }
        }
        if !found {
            return Err(
                "link-token binding for a note commitment not in the pool \
                 (canonical spent registry): registration refused"
                    .into(),
            );
        }
        // B-3: no lineage is registered on a holder's say-so —
        // the DLEQ binding proof is verified first.
        verify_link_token_binding(note_commitment, note_pk, &link_token, proof)?;
        self.spent_registry
            .check_lineage_registrable(note_commitment, &link_token)?;
        if let Some(ref path) = self.wal_path {
            let mut rec = Vec::with_capacity(1 + 33 + 33 + 32 + LinkTokenBindingProof::LEN);
            rec.push(WAL_REC_REGISTER_LINEAGE);
            rec.extend_from_slice(note_commitment);
            rec.extend_from_slice(note_pk);
            rec.extend_from_slice(&link_token);
            rec.extend_from_slice(&proof.to_bytes());
            append_wal_record(path, &rec).map_err(|e| format!("wal: {e}"))?;
        }
        self.spent_registry
            .register_lineage(note_commitment, link_token)
    }

    /// Import a confirmed L1 force-exit into the canonical spent
    /// registry. Verification is entirely `ExitLedger`'s (registry-
    /// sourced bound pair, pair nullifier, OP_RETURN); spent facts
    /// are written to BOTH the ledger's audit record and this
    /// registry, with the registry pre-checked first so a refusal
    /// mutates neither. After a successful import, every pool spend
    /// path refuses the exited note's key image (RT-01 Direction A);
    /// if the note already spent (or is queued to spend) in-pool,
    /// this import is refused (Direction B). Slice 2: the spent
    /// mark is WAL-recorded before either side mutates and restored
    /// by `replay_from_wal`; the caller-owned `ExitLedger` and
    /// `BindingRegistry` are rebuilt from L1 by their owner (Job 6).
    /// Returns `Ok(false)` for `None` evidence.
    pub fn import_confirmed_l1_exit(
        &mut self,
        exit_ledger: &mut ExitLedger,
        binding_registry: &BindingRegistry,
        evidence: Option<&ConfirmedExitEvidence>,
        height: u32,
    ) -> Result<bool, String> {
        self.import_confirmed_l1_exit_at(
            exit_ledger,
            binding_registry,
            evidence,
            height,
            [0u8; 32],
            [0u8; 32],
        )
    }

    /// B-1/B-2 (#759 round 2) + #761 B-3/B-4: import with the
    /// confirming block known. Evidence is verified with the
    /// spent-state-FREE `verify_exit_evidence_only`, so an
    /// `ExitLedger` that already recorded this exit (public
    /// scanned import or a post-restart rescan) can no longer
    /// veto the canonical write with `DoubleClaim`;
    /// `check_l1_exit_unspent` on the `SpentRegistry` is the
    /// SOLE double-claim gate, and the ledger is then mirrored
    /// idempotently. The spent mark records `(commitment,
    /// pair, block_hash, height, txid)` in the registry and
    /// in the WAL frame.
    pub fn import_confirmed_l1_exit_at(
        &mut self,
        exit_ledger: &mut ExitLedger,
        binding_registry: &BindingRegistry,
        evidence: Option<&ConfirmedExitEvidence>,
        height: u32,
        block_hash: [u8; 32],
        txid: [u8; 32],
    ) -> Result<bool, String> {
        let Some(verified) = exit_ledger
            .verify_exit_evidence_only(binding_registry, evidence)
            .map_err(|e| format!("{e:?}"))?
        else {
            return Ok(false);
        };
        self.spent_registry.check_l1_exit_unspent(
            &verified.note_commitment,
            &verified.pair_nullifier,
        )?;
        // #761 B-4: there is deliberately NO mirror-consistency
        // pre-check here. The caller-owned `ExitLedger` is an
        // audit mirror, never a gate: a divergent mirror
        // (exactly one of note/nullifier recorded) must not
        // veto the canonical write and leave a confirmed exit
        // spendable in-pool. `import_confirmed_exit_mirror`
        // below fills whichever side the mirror is missing.
        if let Some(ref path) = self.wal_path {
            let mut rec = Vec::with_capacity(1 + 33 + 32 + 4 + 32 + 32);
            rec.push(WAL_REC_L1_EXIT_SPENT);
            rec.extend_from_slice(&verified.note_commitment);
            rec.extend_from_slice(&verified.pair_nullifier);
            rec.extend_from_slice(&height.to_be_bytes());
            rec.extend_from_slice(&block_hash);
            rec.extend_from_slice(&txid);
            append_wal_record(path, &rec).map_err(|e| format!("wal: {e}"))?;
        }
        self.spent_registry.mark_l1_exit_spent_at(
            &verified.note_commitment,
            verified.pair_nullifier,
            height,
            block_hash,
            txid,
        )?;
        exit_ledger
            .import_confirmed_exit_mirror(binding_registry, evidence)
            .map_err(|e| format!("{e:?}"))?;
        Ok(true)
    }

    /// Roll back ONE previously imported L1 exit whose confirming
    /// block left the best chain (#306 slice 3). This is the exact
    /// inverse of [`Self::import_confirmed_l1_exit`]: the evidence
    /// is re-verified against the binding registry (registry-sourced
    /// bound pair, derived pair-nullifier, OP_RETURN), the registry
    /// rollback is pre-checked, the rollback is WAL-recorded, and
    /// only then do BOTH the `ExitLedger` audit record and this
    /// canonical registry un-spend the note — a refusal anywhere
    /// mutates neither side and appends nothing.
    ///
    /// Eligibility is the registry's, narrow on purpose: only a
    /// spent fact `mark_l1_exit_spent` wrote can roll back, so a
    /// note spent IN-POOL (or never exited) is refused and stays
    /// spent. After a successful rollback the note is spendable on
    /// exactly one path again: the same exit may re-import if it
    /// re-confirms, or the note may spend in-pool. Returns
    /// `Ok(false)` for `None` evidence. Callers gate this on their
    /// own best-chain check (`exit_l1::rollback_reorged_scanned_exit`
    /// does it for scanned exits): this method trusts no height
    /// arithmetic, it only un-writes the one verified exit named.
    pub fn rollback_confirmed_l1_exit(
        &mut self,
        exit_ledger: &mut ExitLedger,
        binding_registry: &BindingRegistry,
        evidence: Option<&ConfirmedExitEvidence>,
    ) -> Result<bool, String> {
        // Legacy form (Gemini B-2, fail closed): may only roll
        // back a legacy hash-less record written by
        // `import_confirmed_l1_exit`. It must NEVER auto-supply
        // the recorded tuple for a block-bound exit — that would
        // un-spend it with zero caller-side verification of the
        // confirming block. Block-bound exits require
        // `rollback_confirmed_l1_exit_at` with the exact tuple.
        let Some(verified) = exit_ledger
            .verify_rollback_exit(binding_registry, evidence)
            .map_err(|e| format!("{e:?}"))?
        else {
            return Ok(false);
        };
        let Some((_, block_hash, height, txid)) = self
            .spent_registry
            .l1_exit_record(&verified.pair_nullifier)
        else {
            // No record at all: fall through to the exact check
            // so the refusal names the missing record.
            return self.rollback_confirmed_l1_exit_at(
                exit_ledger,
                binding_registry,
                evidence,
                [0u8; 32],
                0,
                [0u8; 32],
            );
        };
        if block_hash != [0u8; 32] || txid != [0u8; 32] {
            return Err(
                "block-bound L1 exit requires exact-tuple rollback via \
                 rollback_confirmed_l1_exit_at: legacy rollback refused"
                    .to_string(),
            );
        }
        self.rollback_confirmed_l1_exit_at(
            exit_ledger,
            binding_registry,
            evidence,
            block_hash,
            height,
            txid,
        )
    }

    /// B-2 (#759 round 2) + #761 B-3: rollback naming the
    /// confirming `(block_hash, height, txid)`; the registry
    /// refuses unless they exactly match the recorded spent
    /// tuple. Order: the canonical registry un-spends first,
    /// then the ledger audit record (its removal is
    /// idempotent); a crash between the WAL frame and the
    /// ledger un-mark can no longer wedge a re-import, because
    /// import now verifies evidence spent-state-free and
    /// mirrors idempotently (B-1).
    pub fn rollback_confirmed_l1_exit_at(
        &mut self,
        exit_ledger: &mut ExitLedger,
        binding_registry: &BindingRegistry,
        evidence: Option<&ConfirmedExitEvidence>,
        block_hash: [u8; 32],
        height: u32,
        txid: [u8; 32],
    ) -> Result<bool, String> {
        let Some(verified) = exit_ledger
            .verify_rollback_exit(binding_registry, evidence)
            .map_err(|e| format!("{e:?}"))?
        else {
            return Ok(false);
        };
        self.spent_registry.check_l1_exit_rollback_at(
            &verified.note_commitment,
            &verified.pair_nullifier,
            &block_hash,
            height,
            &txid,
        )?;
        if let Some(ref path) = self.wal_path {
            let mut rec = Vec::with_capacity(1 + 33 + 32 + 4 + 32 + 32);
            rec.push(WAL_REC_L1_EXIT_ROLLBACK);
            rec.extend_from_slice(&verified.note_commitment);
            rec.extend_from_slice(&verified.pair_nullifier);
            rec.extend_from_slice(&height.to_be_bytes());
            rec.extend_from_slice(&block_hash);
            rec.extend_from_slice(&txid);
            append_wal_record(path, &rec).map_err(|e| format!("wal: {e}"))?;
        }
        self.spent_registry.rollback_l1_exit_spent_at(
            &verified.note_commitment,
            &verified.pair_nullifier,
            &block_hash,
            height,
            &txid,
        )?;
        exit_ledger
            .rollback_confirmed_exit(binding_registry, evidence)
            .map_err(|e| format!("{e:?}"))?;
        Ok(true)
    }

    /// Return `(commitment, note_pk)` affine pairs for M2 verification.
    pub fn ring_points(&self) -> Result<Vec<(AffinePoint, AffinePoint)>, String> {
        let mut out = Vec::with_capacity(self.notes.len());
        for n in &self.notes {
            let c = AffinePoint::from_bytes(&n.commitment).map_err(|e| e.to_string())?;
            let p = AffinePoint::from_bytes(&n.note_pk).map_err(|e| e.to_string())?;
            out.push((c, p));
        }
        Ok(out)
    }

    /// Gemini B-1: every newly minted output commitment (M2
    /// transfer, swap claim/refund) must be FRESH — not already a
    /// pool note, not a registered lineage, not spent in the
    /// canonical registry, and not repeated within the same
    /// batch. Re-minting an existing commitment under a different
    /// `note_pk` would split the registered link token from the
    /// real spend key and reopen RT-01 in both directions.
    /// Checked BEFORE any WAL append or state mutation.
    fn check_output_commitments_fresh(
        &self,
        commitments: &[[u8; 33]],
    ) -> Result<(), String> {
        let mut seen: BTreeSet<[u8; 33]> = BTreeSet::new();
        for c in commitments {
            if !seen.insert(*c) {
                return Err(
                    "duplicate output commitment within one transaction: refused"
                        .to_string(),
                );
            }
            if self.notes.iter().any(|n| &n.commitment == c) {
                return Err(
                    "output commitment already exists in pool: refused".to_string(),
                );
            }
            if self.spent_registry.lineage(c).is_some() {
                return Err(
                    "output commitment already has a registered lineage: refused"
                        .to_string(),
                );
            }
            if self.spent_registry.is_note_spent(c) {
                return Err(
                    "output commitment already spent (canonical spent registry): refused"
                        .to_string(),
                );
            }
        }
        Ok(())
    }

    /// Append a peg-in note (validates curve points, persists to WAL if configured).
    /// This is the UNBOUND peg-in (plan 2.8): the note has no vault
    /// binding and no registered lineage. A vault-bound peg-in must
    /// go through [`Self::peg_in_bound`], which registers the
    /// lineage in the same call (#650 D1).
    pub fn peg_in(
        &mut self,
        commitment: [u8; 33],
        note_pk: [u8; 33],
        envelope_bytes: Vec<u8>,
    ) -> Result<usize, String> {
        // B-4: the unbound path must not silently re-admit a
        // commitment that already has a bound lineage — that
        // would resurrect a spendable copy of a bound (possibly
        // spent) note. Duplicate/spent are refused in
        // `apply_pegin_inner` for every path.
        if self.spent_registry.lineage(&commitment).is_some() {
            return Err(
                "pegin commitment already has a registered lineage: unbound peg-in refused"
                    .to_string(),
            );
        }
        self.apply_pegin_inner(commitment, note_pk, envelope_bytes, true)
    }

    /// Peg in a note AND register its key-image lineage with the
    /// canonical spent registry in ONE call (#306 plan 2.3, #650
    /// D1). Before this entry point existed, registration was a
    /// separate manual step only tests performed, so a
    /// bound-but-unregistered note stayed spendable on BOTH the
    /// in-pool M2 path and the L1 force-exit path (RT-01).
    ///
    /// Ordering is fail-closed: every refusal (off-curve points,
    /// duplicate pool commitment, unregistrable lineage) is
    /// checked before anything mutates, and the lineage
    /// registration — WAL-recorded by `register_bound_note` —
    /// lands BEFORE the note enters the pool, so no observable
    /// state ever holds a spendable note whose lineage the
    /// registry does not know. If the peg-in itself then fails
    /// (WAL I/O only; the points already validated), the lineage
    /// stays registered and the commitment can never be silently
    /// re-pegged unbound.
    pub fn peg_in_with_link_token(
        &mut self,
        commitment: [u8; 33],
        note_pk: [u8; 33],
        envelope_bytes: Vec<u8>,
        link_token: [u8; 32],
        proof: &LinkTokenBindingProof,
    ) -> Result<usize, String> {
        let c = AffinePoint::from_bytes(&commitment)
            .map_err(|e| format!("pegin commitment: {e}"))?;
        let p = AffinePoint::from_bytes(&note_pk).map_err(|e| format!("pegin note_pk: {e}"))?;
        if !c.is_on_curve() || !p.is_on_curve() {
            return Err("pegin points must be on secp256k1".to_string());
        }
        // B-3: the token is bound to this note key by DLEQ proof
        // before anything registers or mutates.
        verify_link_token_binding(&commitment, &note_pk, &link_token, proof)?;
        if self.notes.iter().any(|n| n.commitment == commitment) {
            return Err("pegin commitment already in pool".to_string());
        }
        if self.spent_registry.is_note_spent(&commitment) {
            return Err("pegin commitment already spent (canonical spent registry)".to_string());
        }
        self.spent_registry
            .check_lineage_registrable(&commitment, &link_token)?;
        // B-4: ONE atomic checksummed WAL frame carries the
        // registration (with its proof) and the peg-in together.
        // A crash can no longer land between two frames and
        // brick the retry with "lineage already registered":
        // either the whole frame replayed (note + lineage both
        // present) or neither did (a clean retry succeeds).
        if let Some(ref path) = self.wal_path {
            let mut rec = Vec::with_capacity(
                1 + 33 + 33 + 32 + LinkTokenBindingProof::LEN + 4 + envelope_bytes.len(),
            );
            rec.push(WAL_REC_PEGIN_BOUND);
            rec.extend_from_slice(&commitment);
            rec.extend_from_slice(&note_pk);
            rec.extend_from_slice(&link_token);
            rec.extend_from_slice(&proof.to_bytes());
            rec.extend_from_slice(&(envelope_bytes.len() as u32).to_be_bytes());
            rec.extend_from_slice(&envelope_bytes);
            append_wal_record(path, &rec).map_err(|e| format!("wal: {e}"))?;
        }
        self.spent_registry
            .register_lineage(&commitment, link_token)?;
        self.apply_pegin_inner(commitment, note_pk, envelope_bytes, false)
    }

    /// The production vault-bound peg-in (#650 D1, plan Job 6):
    /// bind the note to its vault in the caller's
    /// `BindingRegistry` AND peg it into the pool with its lineage
    /// registered, as one call that refuses before mutating either
    /// side. `check_bindable` and the lineage/point pre-checks in
    /// `peg_in_with_link_token` all run first; the final `bind`
    /// re-runs the same checks under `&mut` with no interleaving
    /// mutation, so it cannot refuse after the pool half landed.
    /// Returns `(note_index, binding_index)`.
    #[allow(clippy::too_many_arguments)]
    pub fn peg_in_bound(
        &mut self,
        binding_registry: &mut BindingRegistry,
        commitment: [u8; 33],
        note_pk: [u8; 33],
        envelope_bytes: Vec<u8>,
        vault_outpoint: &Outpoint,
        denomination_sats: u64,
        link_token: [u8; 32],
        proof: &LinkTokenBindingProof,
    ) -> Result<(usize, u64), String> {
        binding_registry
            .check_bindable(&commitment, vault_outpoint)
            .map_err(|e| format!("{e:?}"))?;
        let note_index = self.peg_in_with_link_token(
            commitment,
            note_pk,
            envelope_bytes,
            link_token,
            proof,
        )?;
        let binding_index = binding_registry
            .bind(&commitment, vault_outpoint, denomination_sats)
            .map_err(|e| format!("{e:?}"))?;
        Ok((note_index, binding_index))
    }

    /// Plan a note rotation with the spent decision routed through
    /// THIS pool's canonical [`SpentRegistry`] (#650 D3) — never
    /// the exit-only `ExitLedger`, which cannot see in-pool
    /// spends. A note already spent on either path is refused
    /// with `DoubleClaim` before the binding moves; see
    /// `force_exit::plan_note_rotation` for the rotation itself.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_note_rotation(
        &self,
        binding_registry: &mut BindingRegistry,
        note_commitment: &[u8; 33],
        old: &(Outpoint, VaultDescriptor),
        new_outpoint: Outpoint,
        new_holder: [u8; 33],
        new_preimage: [u8; EXIT_PREIMAGE_LEN],
        authorizing_holder_pubkey: &[u8; 33],
    ) -> FxResult<NoteRotation> {
        crate::force_exit::plan_note_rotation(
            binding_registry,
            &self.spent_registry,
            note_commitment,
            old,
            new_outpoint,
            new_holder,
            new_preimage,
            authorizing_holder_pubkey,
        )
    }

    fn apply_pegin_inner(
        &mut self,
        commitment: [u8; 33],
        note_pk: [u8; 33],
        envelope_bytes: Vec<u8>,
        write_wal: bool,
    ) -> Result<usize, String> {
        let c = AffinePoint::from_bytes(&commitment).map_err(|e| format!("pegin commitment: {e}"))?;
        let p = AffinePoint::from_bytes(&note_pk).map_err(|e| format!("pegin note_pk: {e}"))?;
        if !c.is_on_curve() || !p.is_on_curve() {
            return Err("pegin points must be on secp256k1".to_string());
        }
        // B-4: every peg-in path (unbound, bound, WAL replay)
        // refuses a duplicate commitment and one the canonical
        // registry already spent. (A just-registered bound
        // lineage is unspent by `check_lineage_registrable`, so
        // the bound path is unaffected.)
        if self.notes.iter().any(|n| n.commitment == commitment) {
            return Err("pegin commitment already in pool".to_string());
        }
        if self.spent_registry.is_note_spent(&commitment) {
            return Err("pegin commitment already spent (canonical spent registry)".to_string());
        }
        if write_wal {
            if let Some(ref path) = self.wal_path {
                let mut rec = Vec::with_capacity(1 + 33 + 33 + 4 + envelope_bytes.len());
                rec.push(WAL_REC_PEGIN);
                rec.extend_from_slice(&commitment);
                rec.extend_from_slice(&note_pk);
                rec.extend_from_slice(&(envelope_bytes.len() as u32).to_be_bytes());
                rec.extend_from_slice(&envelope_bytes);
                append_wal_record(path, &rec)?;
            }
        }
        let idx = self.notes.len();
        self.note_tree.append(hash_note_leaf(&commitment, &note_pk));
        self.notes.push(PoolNoteRecord {
            commitment,
            note_pk,
            envelope_bytes,
        });
        Ok(idx)
    }

    /// Verify and commit a single-nullifier Triptych M2 shielded transfer immediately.
    /// Rejects nullifiers already spent OR already reserved in the pending epoch queue.
    pub fn submit_transfer_m2(&mut self, tx_bytes: &[u8]) -> Result<[u8; 32], String> {
        self.apply_transfer_m2_inner(tx_bytes, true)
    }

    /// Queue a verified M2 shielded transfer into the pending epoch batch (not visible in
    /// `/v2/notes` until `flush_epoch` shuffles and commits the batch, breaking timing correlation).
    pub fn queue_transfer_m2(&mut self, tx_bytes: &[u8]) -> Result<[u8; 32], String> {
        let tx = ShieldedTransferM2::deserialize(tx_bytes)?;
        for (i, inp) in tx.inputs.iter().enumerate() {
            if inp.ring_indices.len() != self.decoy_ring_size {
                return Err(format!(
                    "input {} decoy ring size {} != pool decoy_ring_size {}",
                    i,
                    inp.ring_indices.len(),
                    self.decoy_ring_size
                ));
            }
            if self
                .spent_registry
                .is_key_image_spent_or_reserved(&inp.nullifier)
            {
                return Err(format!("input {} nullifier already spent or queued", i));
            }
        }
        let ring_pts = self.ring_points()?;
        verify_transfer_m2(&ring_pts, &self.pool_id, &self.allowed_assets, &tx)?;
        // Gemini B-1: fail fast at queue time too (flush would
        // evict it later via `apply_transfer_m2_inner` anyway).
        let out_commitments: Vec<[u8; 33]> =
            tx.outputs.iter().map(|o| o.commitment).collect();
        self.check_output_commitments_fresh(&out_commitments)?;
        let digest = tx.digest(&ring_pts)?;
        for inp in &tx.inputs {
            self.spent_registry.reserve_key_image(&inp.nullifier);
        }
        self.pending_epoch_txs.push(tx_bytes.to_vec());
        Ok(digest)
    }

    fn apply_transfer_m2_inner(
        &mut self,
        tx_bytes: &[u8],
        write_wal: bool,
    ) -> Result<[u8; 32], String> {
        let tx = ShieldedTransferM2::deserialize(tx_bytes)?;
        for (i, inp) in tx.inputs.iter().enumerate() {
            if inp.ring_indices.len() != self.decoy_ring_size {
                return Err(format!(
                    "input {} decoy ring size {} != pool decoy_ring_size {}",
                    i,
                    inp.ring_indices.len(),
                    self.decoy_ring_size
                ));
            }
            if self
                .spent_registry
                .is_key_image_spent_or_reserved(&inp.nullifier)
            {
                return Err(format!("input {} nullifier already spent or queued (double-spend rejected)", i));
            }
        }
        let ring_pts = self.ring_points()?;
        verify_transfer_m2(&ring_pts, &self.pool_id, &self.allowed_assets, &tx)?;
        // Gemini B-1: refuse re-minting an existing/registered/
        // spent commitment BEFORE the WAL append, so a refused
        // transfer leaves neither a WAL frame nor state behind.
        let out_commitments: Vec<[u8; 33]> =
            tx.outputs.iter().map(|o| o.commitment).collect();
        self.check_output_commitments_fresh(&out_commitments)?;

        if write_wal {
            if let Some(ref path) = self.wal_path {
                let mut rec = Vec::with_capacity(1 + tx_bytes.len());
                rec.push(WAL_REC_TRANSFER_M2);
                rec.extend_from_slice(tx_bytes);
                append_wal_record(path, &rec).map_err(|e| format!("wal: {e}"))?;
            }
        }

        let digest = tx.digest(&ring_pts)?;
        for inp in &tx.inputs {
            self.spent_registry.mark_pool_spent(&inp.nullifier);
        }
        for out in &tx.outputs {
            self.note_tree
                .append(hash_note_leaf(&out.commitment, &out.note_pk));
            self.notes.push(PoolNoteRecord {
                commitment: out.commitment,
                note_pk: out.note_pk,
                envelope_bytes: out.envelope_bytes.clone(),
            });
        }
        Ok(digest)
    }

    /// Shuffle and commit any queued epoch transfers (Fisher-Yates seeded from the OS CSPRNG:
    /// `BCryptGenRandom` on Windows, `/dev/urandom` on Unix),
    /// advance the epoch, collect M-of-N operator signatures if a coordinator is attached,
    /// persist committed batch records and the epoch checkpoint to the WAL,
    /// and return `(QuorumCheckpoint, 48-byte MSC1 OP_RETURN payload)`.
    ///
    /// Fail-closed atomicity: queued transfers are staged in memory and the quorum checkpoint is
    /// collected *before* mutating live pool state or appending to the WAL. If quorum collection
    /// fails (e.g., fewer than M operators reachable), `notes`, `nullifiers`, `epoch`,
    /// `pending_epoch_txs`, and the WAL remain completely unchanged.
    pub fn flush_epoch(
        &mut self,
        coordinator: Option<&QuorumCoordinator>,
    ) -> Result<(QuorumCheckpoint, [u8; 48]), String> {
        let next_epoch = self
            .epoch
            .checked_add(1)
            .ok_or_else(|| "epoch counter overflow".to_string())?;
        let mut batch = self.pending_epoch_txs.clone();
        if batch.len() > 1 {
            // Cryptographic Fisher-Yates shuffle to break submission-time <-> output-index correlation
            let mut rbuf = [0u8; 8];
            for i in (1..batch.len()).rev() {
                crate::secp256k1::fill_os_random(&mut rbuf);
                let j = (u64::from_le_bytes(rbuf) as usize) % (i + 1);
                batch.swap(i, j);
            }
        }
        let mut staged = Self {
            pool_id: self.pool_id,
            allowed_assets: self.allowed_assets.clone(),
            decoy_ring_size: self.decoy_ring_size,
            notes: self.notes.clone(),
            spent_registry: {
                let mut staged_registry = self.spent_registry.clone();
                staged_registry.clear_reservations();
                staged_registry
            },
            note_tree: self.note_tree.clone(),
            epoch: self.epoch,
            latest_checkpoint: None,
            wal_path: None,
            pending_epoch_txs: Vec::new(),
            swaps: self.swaps.clone(),
        };
        // #761 B-2: a transfer invalidated after queueing must
        // never brick every future flush. Each tx is staged
        // against a snapshot; on failure the snapshot is
        // restored, the tx is evicted (its reservation dies
        // with the staged registry, so the holder may
        // resubmit), and the rest of the batch still commits.
        // Only committed txs enter the WAL epoch record.
        let mut committed_batch: Vec<Vec<u8>> = Vec::with_capacity(batch.len());
        for tx_bytes in &batch {
            let saved_notes = staged.notes.clone();
            let saved_registry = staged.spent_registry.clone();
            let saved_tree = staged.note_tree.clone();
            match staged.apply_transfer_m2_inner(tx_bytes, false) {
                Ok(_) => committed_batch.push(tx_bytes.clone()),
                Err(e) => {
                    staged.notes = saved_notes;
                    staged.spent_registry = saved_registry;
                    staged.note_tree = saved_tree;
                    eprintln!("warn: evicting queued transfer at epoch flush: {e}");
                }
            }
        }
        let batch = committed_batch;

        let root = staged.state_root();
        let cp = match coordinator {
            Some(coord) => {
                let (cp, _errs) = coord.collect_checkpoint(self.pool_id, next_epoch, root)?;
                cp
            }
            None => QuorumCheckpoint {
                pool_id: self.pool_id,
                epoch: next_epoch,
                state_root: root,
                attestations: Default::default(),
            },
        };
        let opreturn = encode_checkpoint_opreturn(&self.pool_id, next_epoch, &root);
        let epoch_rec = encode_wal_epoch_record(&batch, &cp)?;

        if let Some(ref path) = self.wal_path {
            append_wal_record(path, &epoch_rec)?;
        }

        self.notes = staged.notes;
        self.spent_registry = staged.spent_registry;
        self.note_tree = staged.note_tree;
        self.pending_epoch_txs.clear();
        self.epoch = next_epoch;
        self.latest_checkpoint = Some(cp.clone());
        Ok((cp, opreturn))
    }

    /// Verify and atomically lock a dual-branch [`ShieldedAdaptorLockM2`], immediately reserving
    /// all input nullifiers so Maker cannot front-run or double-spend while the counterparty leg locks.
    pub fn lock_adaptor_swap(&mut self, lock_bytes: &[u8]) -> Result<[u8; 32], String> {
        self.apply_swap_lock_inner(lock_bytes, true)
    }

    fn apply_swap_lock_inner(
        &mut self,
        lock_bytes: &[u8],
        write_wal: bool,
    ) -> Result<[u8; 32], String> {
        const MAX_POOL_SWAP_RECORDS: usize = 1024;

        let lock = ShieldedAdaptorLockM2::deserialize(lock_bytes)?;
        if self.swaps.contains_key(&lock.swap_id) {
            return Err("swap_id already exists".into());
        }
        let evict_key = if self.swaps.len() >= MAX_POOL_SWAP_RECORDS {
            // Deterministically select one settled swap record (preferring Refunded, then Claimed)
            // in canonical BTreeMap key order, but do NOT mutate `self.swaps` until all ZK checks
            // and WAL persistence succeed so invalid requests never mutate live `state_root()`.
            let candidate = self
                .swaps
                .iter()
                .find(|(_, r)| matches!(r.status, ShieldedSwapStatus::Refunded { .. }))
                .or_else(|| {
                    self.swaps
                        .iter()
                        .find(|(_, r)| matches!(r.status, ShieldedSwapStatus::Claimed { .. }))
                })
                .map(|(k, _)| *k);
            match candidate {
                Some(k) => Some(k),
                None => return Err("pool active locked swap capacity reached".into()),
            }
        } else {
            None
        };
        if lock.refund_epoch <= self.epoch {
            return Err(format!(
                "refund_epoch ({}) must be strictly after current pool epoch ({})",
                lock.refund_epoch, self.epoch
            ));
        }
        for (i, inp) in lock.claim_tx_unsigned.inputs.iter().enumerate() {
            if self
                .spent_registry
                .is_key_image_spent_or_reserved(&inp.nullifier)
            {
                return Err(format!(
                    "swap input {} nullifier already spent or queued",
                    i
                ));
            }
        }
        let ring_pts = self.ring_points()?;
        let (claim_digest, refund_digest, claim_balance_pt) = verify_shielded_adaptor_lock(
            &ring_pts,
            &self.pool_id,
            &self.allowed_assets,
            self.decoy_ring_size,
            &lock,
        )?;

        if write_wal {
            if let Some(ref path) = self.wal_path {
                let mut rec = Vec::with_capacity(1 + lock_bytes.len());
                rec.push(WAL_REC_SWAP_LOCK);
                rec.extend_from_slice(lock_bytes);
                append_wal_record(path, &rec)?;
            }
        }

        if let Some(k) = evict_key {
            self.swaps.remove(&k);
        }
        let swap_id = lock.swap_id;
        for inp in &lock.claim_tx_unsigned.inputs {
            self.spent_registry.mark_pool_spent(&inp.nullifier);
        }
        self.swaps.insert(
            swap_id,
            ShieldedPoolSwapRecord {
                lock,
                claim_digest,
                refund_digest,
                claim_balance_pt,
                status: ShieldedSwapStatus::Locked,
            },
        );
        Ok(swap_id)
    }

    /// Settle the claim branch of a locked swap using `completed_sig` (strictly before `refund_epoch`),
    /// minting Taker's shielded output(s) and recording `completed_sig` so Maker extracts `t`.
    pub fn claim_adaptor_swap(
        &mut self,
        swap_id: &[u8; 32],
        completed_sig: SchnorrProof,
    ) -> Result<[u8; 32], String> {
        self.apply_swap_claim_inner(swap_id, completed_sig, true)
    }

    fn apply_swap_claim_inner(
        &mut self,
        swap_id: &[u8; 32],
        completed_sig: SchnorrProof,
        write_wal: bool,
    ) -> Result<[u8; 32], String> {
        let current_epoch = self.epoch;
        let rec = self
            .swaps
            .get(swap_id)
            .ok_or_else(|| "unknown swap_id".to_string())?;
        if !matches!(rec.status, ShieldedSwapStatus::Locked) {
            return Err("swap already settled".into());
        }
        if current_epoch >= rec.lock.refund_epoch {
            return Err(format!(
                "swap claim window expired at epoch {} (current={})",
                rec.lock.refund_epoch, current_epoch
            ));
        }
        // Verify completed balance signature AND valid adaptor secret extraction against T_secp
        let _secret_check = extract_adaptor_balance_secret(
            &rec.lock.presig,
            &completed_sig,
            rec.claim_balance_pt,
            &rec.claim_digest,
            &rec.lock.t_secp,
        )?;
        let claim_digest = rec.claim_digest;
        let outputs = rec.lock.claim_tx_unsigned.outputs.clone();
        // Gemini B-1: swap outputs obey the same freshness rule.
        let out_commitments: Vec<[u8; 33]> =
            outputs.iter().map(|o| o.commitment).collect();
        self.check_output_commitments_fresh(&out_commitments)?;

        if write_wal {
            if let Some(ref path) = self.wal_path {
                let mut wal_rec = Vec::with_capacity(1 + 32 + 33 + 32);
                wal_rec.push(WAL_REC_SWAP_CLAIM);
                wal_rec.extend_from_slice(swap_id);
                wal_rec.extend_from_slice(&completed_sig.r_point);
                wal_rec.extend_from_slice(&completed_sig.s.to_be_bytes());
                append_wal_record(path, &wal_rec)?;
            }
        }

        for out in &outputs {
            self.note_tree
                .append(hash_note_leaf(&out.commitment, &out.note_pk));
            self.notes.push(PoolNoteRecord {
                commitment: out.commitment,
                note_pk: out.note_pk,
                envelope_bytes: out.envelope_bytes.clone(),
            });
        }
        if let Some(r) = self.swaps.get_mut(swap_id) {
            r.status = ShieldedSwapStatus::Claimed {
                completed_sig,
                claim_tx_digest: claim_digest,
            };
        }
        Ok(claim_digest)
    }

    /// Settle the timeout refund branch of a locked swap once `self.epoch >= refund_epoch`,
    /// minting Maker's fresh blinded Hybrid-PQ refund note(s) and permanently voiding `claim`.
    pub fn refund_adaptor_swap(&mut self, swap_id: &[u8; 32]) -> Result<[u8; 32], String> {
        self.apply_swap_refund_inner(swap_id, true)
    }

    fn apply_swap_refund_inner(
        &mut self,
        swap_id: &[u8; 32],
        write_wal: bool,
    ) -> Result<[u8; 32], String> {
        let current_epoch = self.epoch;
        let rec = self
            .swaps
            .get(swap_id)
            .ok_or_else(|| "unknown swap_id".to_string())?;
        if !matches!(rec.status, ShieldedSwapStatus::Locked) {
            return Err("swap already settled".into());
        }
        if current_epoch < rec.lock.refund_epoch {
            return Err(format!(
                "swap refund locked until epoch {} (current={})",
                rec.lock.refund_epoch, current_epoch
            ));
        }
        let refund_digest = rec.refund_digest;
        let outputs = rec.lock.refund_tx.outputs.clone();
        // Gemini B-1: swap outputs obey the same freshness rule.
        let out_commitments: Vec<[u8; 33]> =
            outputs.iter().map(|o| o.commitment).collect();
        self.check_output_commitments_fresh(&out_commitments)?;

        if write_wal {
            if let Some(ref path) = self.wal_path {
                let mut wal_rec = [0u8; 33];
                wal_rec[0] = WAL_REC_SWAP_REFUND;
                wal_rec[1..33].copy_from_slice(swap_id);
                append_wal_record(path, &wal_rec)?;
            }
        }

        for out in &outputs {
            self.note_tree
                .append(hash_note_leaf(&out.commitment, &out.note_pk));
            self.notes.push(PoolNoteRecord {
                commitment: out.commitment,
                note_pk: out.note_pk,
                envelope_bytes: out.envelope_bytes.clone(),
            });
        }
        if let Some(r) = self.swaps.get_mut(swap_id) {
            r.status = ShieldedSwapStatus::Refunded {
                refund_tx_digest: refund_digest,
            };
        }
        Ok(refund_digest)
    }

    /// Reconstruct pool state deterministically from a WAL file (truncating any torn crash tail).
    pub fn replay_from_wal(
        pool_id: [u8; 32],
        allowed_assets: Vec<u32>,
        decoy_ring_size: usize,
        wal_path: &Path,
    ) -> Result<(Self, usize), String> {
        let (records, torn_bytes) = recover_wal_truncate(wal_path)?;
        let mut state = Self::new(
            pool_id,
            allowed_assets,
            decoy_ring_size,
            Some(wal_path.to_path_buf()),
        )?;
        for rec in records {
            if rec.is_empty() {
                return Err("empty WAL record".to_string());
            }
            match rec[0] {
                WAL_REC_PEGIN => {
                    if rec.len() < 1 + 33 + 33 + 4 {
                        return Err("truncated WAL pegin record".to_string());
                    }
                    let commitment: [u8; 33] = rec[1..34].try_into().unwrap();
                    let note_pk: [u8; 33] = rec[34..67].try_into().unwrap();
                    let ev_len = u32::from_be_bytes(rec[67..71].try_into().unwrap()) as usize;
                    if rec.len() != 71 + ev_len {
                        return Err("WAL pegin length mismatch".to_string());
                    }
                    state.apply_pegin_inner(commitment, note_pk, rec[71..].to_vec(), false)?;
                }
                WAL_REC_TRANSFER_M2 => {
                    state.apply_transfer_m2_inner(&rec[1..], false)?;
                }
                WAL_REC_SWAP_LOCK => {
                    state.apply_swap_lock_inner(&rec[1..], false)?;
                }
                WAL_REC_SWAP_CLAIM => {
                    if rec.len() != 1 + 32 + 33 + 32 {
                        return Err("WAL swap claim length mismatch".to_string());
                    }
                    let swap_id: [u8; 32] = rec[1..33].try_into().unwrap();
                    let r_point: [u8; 33] = rec[33..66].try_into().unwrap();
                    let s_bytes: [u8; 32] = rec[66..98].try_into().unwrap();
                    let s = Scalar::from_be_bytes_exact(&s_bytes)
                        .ok_or_else(|| "WAL swap claim scalar >= N".to_string())?;
                    state.apply_swap_claim_inner(&swap_id, SchnorrProof { r_point, s }, false)?;
                }
                WAL_REC_SWAP_REFUND => {
                    if rec.len() != 1 + 32 {
                        return Err("WAL swap refund length mismatch".to_string());
                    }
                    let swap_id: [u8; 32] = rec[1..33].try_into().unwrap();
                    state.apply_swap_refund_inner(&swap_id, false)?;
                }
                WAL_REC_EPOCH => {
                    let (batch, cp) = decode_wal_epoch_record(&rec, state.pool_id)?;
                    let expected_epoch = state
                        .epoch
                        .checked_add(1)
                        .ok_or_else(|| "WAL epoch counter overflow".to_string())?;
                    if cp.epoch != expected_epoch {
                        return Err(format!(
                            "non-contiguous WAL epoch record: expected {}, got {}",
                            expected_epoch, cp.epoch
                        ));
                    }
                    for tx_bytes in &batch {
                        state.apply_transfer_m2_inner(tx_bytes, false)?;
                    }
                    let expected_root = state.state_root();
                    if cp.state_root != expected_root {
                        return Err(format!(
                            "WAL epoch {} state_root mismatch: expected {}, got {}",
                            cp.epoch,
                            hex::encode(&expected_root),
                            hex::encode(&cp.state_root)
                        ));
                    }
                    state.epoch = cp.epoch;
                    state.latest_checkpoint = Some(cp);
                }
                WAL_REC_REGISTER_LINEAGE => {
                    // B-3: replay RE-VERIFIES the stored DLEQ
                    // proof; the old short layout (no note_pk, no
                    // proof) fails closed instead of restoring an
                    // unproved token as bound.
                    if rec.len() != 1 + 33 + 33 + 32 + LinkTokenBindingProof::LEN {
                        return Err(
                            "WAL register-lineage length mismatch (pre-B-3 records \
                             without a binding proof are refused)"
                                .to_string(),
                        );
                    }
                    let commitment: [u8; 33] = rec[1..34].try_into().unwrap();
                    let note_pk: [u8; 33] = rec[34..67].try_into().unwrap();
                    let link_token: [u8; 32] = rec[67..99].try_into().unwrap();
                    let proof = LinkTokenBindingProof::from_bytes(&rec[99..230])?;
                    verify_link_token_binding(&commitment, &note_pk, &link_token, &proof)?;
                    // Gemini B-1: replay enforces the same binding
                    // as `register_bound_note` — the note must
                    // already be in the pool (its peg-in frame
                    // precedes this one) under exactly `note_pk`.
                    // A lineage frame for an unknown or mismatched
                    // note fails closed, never restores unbound.
                    let mut found = false;
                    for note in state
                        .notes
                        .iter()
                        .filter(|n| n.commitment == commitment)
                    {
                        found = true;
                        if note.note_pk != note_pk {
                            return Err(
                                "WAL register-lineage note_pk does not match the \
                                 pool note's key: replay refused"
                                    .to_string(),
                            );
                        }
                    }
                    if !found {
                        return Err(
                            "WAL register-lineage for a note commitment not in \
                             the pool: replay refused"
                                .to_string(),
                        );
                    }
                    state
                        .spent_registry
                        .register_lineage(&commitment, link_token)?;
                }
                WAL_REC_PEGIN_BOUND => {
                    // B-4 atomic bound peg-in: proof + lineage +
                    // note land together, or the frame is absent.
                    if rec.len() < 1 + 33 + 33 + 32 + LinkTokenBindingProof::LEN + 4 {
                        return Err("truncated WAL bound-pegin record".to_string());
                    }
                    let commitment: [u8; 33] = rec[1..34].try_into().unwrap();
                    let note_pk: [u8; 33] = rec[34..67].try_into().unwrap();
                    let link_token: [u8; 32] = rec[67..99].try_into().unwrap();
                    let proof = LinkTokenBindingProof::from_bytes(&rec[99..230])?;
                    let ev_len = u32::from_be_bytes(rec[230..234].try_into().unwrap()) as usize;
                    if rec.len() != 234 + ev_len {
                        return Err("WAL bound-pegin length mismatch".to_string());
                    }
                    verify_link_token_binding(&commitment, &note_pk, &link_token, &proof)?;
                    state
                        .spent_registry
                        .register_lineage(&commitment, link_token)?;
                    state.apply_pegin_inner(
                        commitment,
                        note_pk,
                        rec[234..].to_vec(),
                        false,
                    )?;
                }
                WAL_REC_L1_EXIT_SPENT => {
                    // B-2: the confirming block hash is part of
                    // the record; old short frames fail closed.
                    if rec.len() != 1 + 33 + 32 + 4 + 32 + 32 {
                        return Err(
                            "WAL L1-exit spent length mismatch (records without the \
                             confirming block hash and txid are refused)"
                                .to_string(),
                        );
                    }
                    let commitment: [u8; 33] = rec[1..34].try_into().unwrap();
                    let pair_nullifier: [u8; 32] = rec[34..66].try_into().unwrap();
                    let height = u32::from_be_bytes(rec[66..70].try_into().unwrap());
                    let block_hash: [u8; 32] = rec[70..102].try_into().unwrap();
                    let txid: [u8; 32] = rec[102..134].try_into().unwrap();
                    state.spent_registry.mark_l1_exit_spent_at(
                        &commitment,
                        pair_nullifier,
                        height,
                        block_hash,
                        txid,
                    )?;
                }
                WAL_REC_L1_EXIT_ROLLBACK => {
                    if rec.len() != 1 + 33 + 32 + 4 + 32 + 32 {
                        return Err(
                            "WAL L1-exit rollback length mismatch (records without the \
                             confirming block hash and txid are refused)"
                                .to_string(),
                        );
                    }
                    let commitment: [u8; 33] = rec[1..34].try_into().unwrap();
                    let pair_nullifier: [u8; 32] = rec[34..66].try_into().unwrap();
                    let height = u32::from_be_bytes(rec[66..70].try_into().unwrap());
                    let block_hash: [u8; 32] = rec[70..102].try_into().unwrap();
                    let txid: [u8; 32] = rec[102..134].try_into().unwrap();
                    state.spent_registry.rollback_l1_exit_spent_at(
                        &commitment,
                        &pair_nullifier,
                        &block_hash,
                        height,
                        &txid,
                    )?;
                }
                tag => return Err(format!("unknown WAL record tag 0x{tag:02x}")),
            }
        }
        Ok((state, torn_bytes))
    }
}

/// Privacy-hardening policy governing shuffled epoch batching on [`ShieldedPoolServer`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EpochFlushPolicy {
    /// Minimum number of queued transfers required before an epoch flush proceeds
    /// (unless `{"force":true}` is explicitly passed by the admin). `0` disables the floor.
    pub min_batch_size: usize,
    /// If `> 0`, automatically flush the epoch every `flush_interval_secs` seconds whenever
    /// at least `min_batch_size.max(1)` transfers are queued. `0` disables auto-flushing.
    pub flush_interval_secs: u64,
    /// When `true`, `POST /v2/transfer` (immediate unbatched transfers) is rejected with HTTP 403
    /// so every transfer must enter the shuffled epoch anonymity set via `POST /v2/epoch/submit`.
    pub batch_only: bool,
}

/// Running multi-threaded zero-dependency Rust HTTP/1.1 Shielded Pool Server.
pub struct ShieldedPoolServer {
    pub bind_addr: String,
    pub state: Arc<Mutex<ShieldedPoolState>>,
    stop: Arc<AtomicBool>,
    workers: Arc<WorkerTracker>,
    handle: Option<thread::JoinHandle<()>>,
}

impl ShieldedPoolServer {
    pub fn start(
        bind_addr: &str,
        state: ShieldedPoolState,
        admin_token: [u8; 32],
        coordinator: Option<QuorumCoordinator>,
    ) -> Result<Self, String> {
        Self::start_with_policy(
            bind_addr,
            state,
            admin_token,
            coordinator,
            EpochFlushPolicy::default(),
        )
    }

    pub fn start_with_policy(
        bind_addr: &str,
        state: ShieldedPoolState,
        admin_token: [u8; 32],
        coordinator: Option<QuorumCoordinator>,
        policy: EpochFlushPolicy,
    ) -> Result<Self, String> {
        Self::start_with_policies(
            bind_addr,
            state,
            admin_token,
            coordinator,
            policy,
            PoolTimingPolicy::default(),
        )
    }

    pub fn start_with_policies(
        bind_addr: &str,
        state: ShieldedPoolState,
        admin_token: [u8; 32],
        coordinator: Option<QuorumCoordinator>,
        policy: EpochFlushPolicy,
        timing: PoolTimingPolicy,
    ) -> Result<Self, String> {
        let listener =
            TcpListener::bind(bind_addr).map_err(|e| format!("bind {bind_addr}: {e}"))?;
        let actual_addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr: {e}"))?
            .to_string();
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking: {e}"))?;

        let shared_state = Arc::new(Mutex::new(state));
        let bg_state = shared_state.clone();
        let admin_secret = Arc::new(SecretBytes::new(admin_token));
        let coord = Arc::new(coordinator);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let conn_cap = ConcurrencyCap::with_per_peer(
            DEFAULT_MAX_CONCURRENT_HTTP_CONNS,
            DEFAULT_MAX_CONNS_PER_PEER,
        );
        let intake_cap = ConcurrencyCap::new(DEFAULT_MAX_HTTP_INTAKE_CONNS);
        let workers = Arc::new(WorkerTracker::new());
        let workers_bg = workers.clone();

        let handle = thread::spawn(move || {
            let server_origin = Instant::now();
            let flush_interval = Duration::from_secs(policy.flush_interval_secs);
            let mut next_auto_flush = server_origin + flush_interval;
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, peer_addr)) => {
                        let _ = stream.set_nonblocking(false);
                        if let Some(intake_permit) = intake_cap.try_acquire() {
                            let st_c = bg_state.clone();
                            let sec_c = admin_secret.clone();
                            let coord_c = coord.clone();
                            let cap_c = conn_cap.clone();
                            let stop_w = stop_bg.clone();
                            let peer_ip = Some(peer_addr.ip());
                            let _ = workers_bg.spawn(move || {
                                let _intake = intake_permit;
                                handle_pool_http(
                                    &mut stream,
                                    peer_ip,
                                    &st_c,
                                    &sec_c,
                                    coord_c.as_ref().as_ref(),
                                    policy,
                                    timing,
                                    server_origin,
                                    &cap_c,
                                    &stop_w,
                                );
                            });
                        } else {
                            drain_and_shed_overload(
                                &mut stream,
                                "",
                                timing.admin_pad_ms,
                                &stop_bg,
                            );
                        }
                    }
                    Err(ref e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::Interrupted =>
                    {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
                if policy.flush_interval_secs > 0 {
                    let now = Instant::now();
                    if now >= next_auto_flush {
                        // Advance on a fixed monotonic tick grid even when pending < min_batch_size
                        // so epoch flushes only occur on scheduled ticks, never triggered on demand
                        // by the arrival instant of the min_batch_size-th transaction.
                        let min_needed = policy.min_batch_size.max(1);
                        if let Ok(mut st) = bg_state.lock() {
                            if st.pending_epoch_txs.len() >= min_needed {
                                if let Err(e) = st.flush_epoch(coord.as_ref().as_ref()) {
                                    eprintln!("warn: auto-flush epoch failed: {e}");
                                }
                            }
                        } else {
                            eprintln!("error: pool state lock poisoned; skipping auto-flush");
                        }
                        let after = Instant::now();
                        next_auto_flush = next_grid_tick(server_origin, flush_interval, after);
                    }
                }
            }
        });

        Ok(Self {
            bind_addr: actual_addr,
            state: shared_state,
            stop,
            workers,
            handle: Some(handle),
        })
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        self.workers.join_all();
    }
}

impl Drop for ShieldedPoolServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn write_json(stream: &mut TcpStream, status: &str, body: &str) {
    write_http_json_graceful(stream, status, "", body);
}

fn write_pool_503(stream: &mut TcpStream) {
    write_http_json_graceful(
        stream,
        "503 Service Unavailable",
        "Retry-After: 1\r\n",
        r#"{"error":"server busy"}"#,
    );
}

const POISONED_STATE_JSON: &str = r#"{"error":"internal state lock poisoned"}"#;

fn check_bearer(headers: &str, expected: &SecretBytes<32>) -> bool {
    let presented = headers.lines().find_map(|line| {
        if line.to_ascii_lowercase().starts_with("authorization:") {
            let val = line.split_once(':')?.1.trim();
            val.strip_prefix("Bearer ").map(|t| t.trim().to_string())
        } else {
            None
        }
    });
    match presented.and_then(|h| hex::decode(&h).ok()) {
        Some(b) => ct_eq_bytes(&b, expected.as_bytes()),
        None => false,
    }
}

fn handle_pool_http(
    stream: &mut TcpStream,
    peer_ip: Option<std::net::IpAddr>,
    state: &Arc<Mutex<ShieldedPoolState>>,
    admin_secret: &SecretBytes<32>,
    coordinator: Option<&QuorumCoordinator>,
    policy: EpochFlushPolicy,
    timing: PoolTimingPolicy,
    server_origin: Instant,
    conn_cap: &ConcurrencyCap,
    stop: &AtomicBool,
) {
    let (headers, body) = match read_http_request_with_deadline(
        stream,
        DEFAULT_HTTP_HEADER_READ_TIMEOUT,
        DEFAULT_HTTP_BODY_READ_TIMEOUT,
        2 * 1024 * 1024,
    ) {
        HttpReadOutcome::Ok { headers, body } => (headers, body),
        HttpReadOutcome::Timeout => {
            write_json(stream, "408 Request Timeout", r#"{"error":"request read timeout"}"#);
            return;
        }
        HttpReadOutcome::PayloadTooLarge => {
            write_json(stream, "413 Payload Too Large", r#"{"error":"body too large"}"#);
            return;
        }
        HttpReadOutcome::MalformedOrEof => {
            write_json(stream, "400 Bad Request", r#"{"error":"malformed http"}"#);
            return;
        }
    };
    let started_at = Instant::now();
    let req_line = headers.lines().next().unwrap_or("");
    let transfer_pacer = ResponsePacer::new(server_origin, timing.transfer_pad_ms, timing.tick_ms);
    let admin_pacer = ResponsePacer::new(server_origin, timing.admin_pad_ms, timing.tick_ms);

    if req_line.starts_with("GET /v2/status ") {
        let Ok(st) = state.lock() else {
            write_json(stream, "500 Internal Server Error", POISONED_STATE_JSON);
            return;
        };
        let assets: Vec<String> = st.allowed_assets.iter().map(|a| a.to_string()).collect();
        let resp = format!(
            r#"{{"pool_id":"{}","epoch":{},"note_count":{},"nullifier_count":{},"decoy_ring_size":{},"pending_epoch_txs":{},"min_batch_size":{},"flush_interval_secs":{},"batch_only":{},"response_pad_ms":{},"admin_pad_ms":{},"response_tick_ms":{},"allowed_assets":[{}],"state_root":"{}"}}"#,
            hex::encode(&st.pool_id),
            st.epoch,
            st.notes.len(),
            st.nullifiers().len(),
            st.decoy_ring_size,
            st.pending_epoch_txs.len(),
            policy.min_batch_size,
            policy.flush_interval_secs,
            policy.batch_only,
            timing.transfer_pad_ms,
            timing.admin_pad_ms,
            timing.tick_ms,
            assets.join(","),
            hex::encode(&st.state_root())
        );
        write_json(stream, "200 OK", &resp);
        return;
    }

    if req_line.starts_with("GET /v2/notes ") || req_line.starts_with("GET /v2/notes?") {
        let target = req_line.split_whitespace().nth(1).unwrap_or("");
        let since: usize = if let Some(query) = target.strip_prefix("/v2/notes?") {
            match query.strip_prefix("since=").and_then(|v| {
                if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
                    v.parse::<usize>().ok()
                } else {
                    None
                }
            }) {
                Some(n) => n,
                None => {
                    write_json(
                        stream,
                        "400 Bad Request",
                        r#"{"error":"invalid query parameter; expected ?since=<uint>"}"#,
                    );
                    return;
                }
            }
        } else if target == "/v2/notes" {
            0
        } else {
            write_json(stream, "404 Not Found", r#"{"error":"not found"}"#);
            return;
        };

        let Ok(st) = state.lock() else {
            write_json(stream, "500 Internal Server Error", POISONED_STATE_JSON);
            return;
        };
        let total = st.notes.len();
        let start = since.min(total);
        let mut items = Vec::with_capacity(total - start);
        for (offset, n) in st.notes[start..].iter().enumerate() {
            let global_idx = start + offset;
            items.push(format!(
                r#"{{"index":{},"commitment":"{}","note_pk":"{}","envelope_hex":"{}"}}"#,
                global_idx,
                hex::encode(&n.commitment),
                hex::encode(&n.note_pk),
                hex::encode(&n.envelope_bytes)
            ));
        }
        let nfs: Vec<String> = st
            .nullifiers()
            .iter()
            .map(|nf| format!(r#""{}""#, hex::encode(nf)))
            .collect();
        let resp = format!(
            r#"{{"notes":[{}],"nullifiers":[{}],"total_notes":{},"next_since":{}}}"#,
            items.join(","),
            nfs.join(","),
            total,
            total
        );
        write_json(stream, "200 OK", &resp);
        return;
    }

    if req_line.starts_with("GET /v2/checkpoint ") {
        let Ok(st) = state.lock() else {
            write_json(stream, "500 Internal Server Error", POISONED_STATE_JSON);
            return;
        };
        if let Some(ref cp) = st.latest_checkpoint {
            let opret = encode_checkpoint_opreturn(&cp.pool_id, cp.epoch, &cp.state_root);
            let mut att = Vec::new();
            for (k, v) in &cp.attestations {
                att.push(format!(r#""{}":"{}""#, k, hex::encode(v)));
            }
            let resp = format!(
                r#"{{"pool_id":"{}","epoch":{},"state_root":"{}","opreturn_hex":"{}","attestations":{{{}}}}}"#,
                hex::encode(&cp.pool_id),
                cp.epoch,
                hex::encode(&cp.state_root),
                hex::encode(&opret),
                att.join(",")
            );
            write_json(stream, "200 OK", &resp);
        } else {
            write_json(stream, "404 Not Found", r#"{"error":"no checkpoint yet"}"#);
        }
        return;
    }

    if req_line.starts_with("POST /v2/pegin ") {
        let Some(_permit) = conn_cap.try_acquire_for_peer(peer_ip) else {
            admin_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
            write_pool_503(stream);
            return;
        };
        let (status, resp) = process_pegin(&headers, &body, state, admin_secret);
        admin_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
        write_json(stream, status, &resp);
        return;
    }

    if req_line.starts_with("POST /v2/transfer ") {
        let Some(_permit) = conn_cap.try_acquire_for_peer(peer_ip) else {
            transfer_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
            write_pool_503(stream);
            return;
        };
        let (status, resp) = process_transfer(&body, state, policy);
        transfer_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
        write_json(stream, status, &resp);
        return;
    }

    if req_line.starts_with("POST /v2/epoch/submit ") {
        let Some(_permit) = conn_cap.try_acquire_for_peer(peer_ip) else {
            transfer_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
            write_pool_503(stream);
            return;
        };
        let (status, resp) = process_epoch_submit(&body, state);
        transfer_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
        write_json(stream, status, &resp);
        return;
    }

    if req_line.starts_with("POST /v2/epoch/flush ") {
        let Some(_permit) = conn_cap.try_acquire_for_peer(peer_ip) else {
            admin_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
            write_pool_503(stream);
            return;
        };
        let (status, resp) = process_epoch_flush(&headers, &body, state, admin_secret, coordinator, policy);
        admin_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
        write_json(stream, status, &resp);
        return;
    }

    if req_line.starts_with("POST /v2/swap/lock ") {
        let (status, resp) = process_swap_lock(&body, state);
        transfer_pacer.wait_from(started_at);
        write_json(stream, status, &resp);
        return;
    }

    if req_line.starts_with("POST /v2/swap/claim ") {
        let (status, resp) = process_swap_claim(&body, state);
        transfer_pacer.wait_from(started_at);
        write_json(stream, status, &resp);
        return;
    }

    if req_line.starts_with("POST /v2/swap/refund ") {
        let (status, resp) = process_swap_refund(&body, state);
        transfer_pacer.wait_from(started_at);
        write_json(stream, status, &resp);
        return;
    }

    if req_line.starts_with("GET /v2/swap/") {
        let target = req_line.split_whitespace().nth(1).unwrap_or("");
        let id_hex = target.strip_prefix("/v2/swap/").unwrap_or("");
        let (status, resp) = process_swap_get(id_hex, state);
        write_json(stream, status, &resp);
        return;
    }

    write_json(stream, "404 Not Found", r#"{"error":"not found"}"#);
}

fn json_escape_err(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn process_swap_lock(
    body: &str,
    state: &Arc<Mutex<ShieldedPoolState>>,
) -> (&'static str, String) {
    let Some(lock_hex) = extract_json_str(body, "lock_hex") else {
        return ("400 Bad Request", r#"{"error":"missing lock_hex"}"#.to_string());
    };
    let Ok(lock_bytes) = hex::decode(&lock_hex) else {
        return ("400 Bad Request", r#"{"error":"invalid lock_hex"}"#.to_string());
    };
    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
    match st.lock_adaptor_swap(&lock_bytes) {
        Ok(swap_id) => {
            let resp = format!(
                r#"{{"ok":true,"swap_id":"{}","epoch":{},"state_root":"{}"}}"#,
                hex::encode(&swap_id),
                st.epoch,
                hex::encode(&st.state_root())
            );
            ("200 OK", resp)
        }
        Err(e) => (
            "400 Bad Request",
            format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
        ),
    }
}

fn process_swap_claim(
    body: &str,
    state: &Arc<Mutex<ShieldedPoolState>>,
) -> (&'static str, String) {
    let (Some(id_hex), Some(r_hex), Some(s_hex)) = (
        extract_json_str(body, "swap_id"),
        extract_json_str(body, "r_point"),
        extract_json_str(body, "s"),
    ) else {
        return (
            "400 Bad Request",
            r#"{"error":"missing swap_id, r_point, or s"}"#.to_string(),
        );
    };
    let (Ok(id_v), Ok(r_v), Ok(s_v)) = (
        hex::decode(&id_hex),
        hex::decode(&r_hex),
        hex::decode(&s_hex),
    ) else {
        return ("400 Bad Request", r#"{"error":"invalid hex"}"#.to_string());
    };
    if id_v.len() != 32 || r_v.len() != 33 || s_v.len() != 32 {
        return (
            "400 Bad Request",
            r#"{"error":"invalid field lengths"}"#.to_string(),
        );
    }
    let swap_id: [u8; 32] = id_v.try_into().unwrap();
    let r_point: [u8; 33] = r_v.try_into().unwrap();
    let s_arr: [u8; 32] = s_v.try_into().unwrap();
    let Some(s) = Scalar::from_be_bytes_exact(&s_arr) else {
        return ("400 Bad Request", r#"{"error":"s >= secp256k1 order N"}"#.to_string());
    };
    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
    match st.claim_adaptor_swap(&swap_id, SchnorrProof { r_point, s }) {
        Ok(digest) => {
            let resp = format!(
                r#"{{"ok":true,"swap_id":"{}","claim_tx_digest":"{}","note_count":{},"state_root":"{}"}}"#,
                hex::encode(&swap_id),
                hex::encode(&digest),
                st.notes.len(),
                hex::encode(&st.state_root())
            );
            ("200 OK", resp)
        }
        Err(e) => (
            "400 Bad Request",
            format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
        ),
    }
}

fn process_swap_refund(
    body: &str,
    state: &Arc<Mutex<ShieldedPoolState>>,
) -> (&'static str, String) {
    let Some(id_hex) = extract_json_str(body, "swap_id") else {
        return ("400 Bad Request", r#"{"error":"missing swap_id"}"#.to_string());
    };
    let Ok(id_v) = hex::decode(&id_hex) else {
        return ("400 Bad Request", r#"{"error":"invalid swap_id hex"}"#.to_string());
    };
    if id_v.len() != 32 {
        return ("400 Bad Request", r#"{"error":"swap_id must be 32 bytes"}"#.to_string());
    }
    let swap_id: [u8; 32] = id_v.try_into().unwrap();
    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
    match st.refund_adaptor_swap(&swap_id) {
        Ok(digest) => {
            let resp = format!(
                r#"{{"ok":true,"swap_id":"{}","refund_tx_digest":"{}","note_count":{},"state_root":"{}"}}"#,
                hex::encode(&swap_id),
                hex::encode(&digest),
                st.notes.len(),
                hex::encode(&st.state_root())
            );
            ("200 OK", resp)
        }
        Err(e) => (
            "400 Bad Request",
            format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
        ),
    }
}

fn process_swap_get(
    id_hex: &str,
    state: &Arc<Mutex<ShieldedPoolState>>,
) -> (&'static str, String) {
    let Ok(id_v) = hex::decode(id_hex) else {
        return ("400 Bad Request", r#"{"error":"invalid swap_id hex"}"#.to_string());
    };
    if id_v.len() != 32 {
        return ("400 Bad Request", r#"{"error":"swap_id must be 32 bytes"}"#.to_string());
    }
    let swap_id: [u8; 32] = id_v.try_into().unwrap();
    let st = state.lock().unwrap_or_else(|e| e.into_inner());
    let Some(rec) = st.swaps.get(&swap_id) else {
        return ("404 Not Found", r#"{"error":"unknown swap_id"}"#.to_string());
    };
    let lock_hex = hex::encode(&rec.lock.serialize());
    let base = format!(
        r#""swap_id":"{}","current_epoch":{},"refund_epoch":{},"t_secp":"{}","r_nonce":"{}","r_total":"{}","s_hat":"{}","claim_digest":"{}","claim_balance_pt":"{}","lock_hex":"{}""#,
        hex::encode(&swap_id),
        st.epoch,
        rec.lock.refund_epoch,
        hex::encode(&rec.lock.t_secp),
        hex::encode(&rec.lock.presig.r_nonce),
        hex::encode(&rec.lock.presig.r_total),
        hex::encode(&rec.lock.presig.s_hat.to_be_bytes()),
        hex::encode(&rec.claim_digest),
        hex::encode(&rec.claim_balance_pt.to_bytes()),
        lock_hex
    );
    let resp = match &rec.status {
        ShieldedSwapStatus::Locked => format!(r#"{{{base},"status":"locked"}}"#),
        ShieldedSwapStatus::Claimed {
            completed_sig,
            claim_tx_digest,
        } => format!(
            r#"{{{base},"status":"claimed","completed_r_point":"{}","completed_s":"{}","claim_tx_digest":"{}"}}"#,
            hex::encode(&completed_sig.r_point),
            hex::encode(&completed_sig.s.to_be_bytes()),
            hex::encode(claim_tx_digest)
        ),
        ShieldedSwapStatus::Refunded { refund_tx_digest } => format!(
            r#"{{{base},"status":"refunded","refund_tx_digest":"{}"}}"#,
            hex::encode(refund_tx_digest)
        ),
    };
    ("200 OK", resp)
}

fn process_pegin(
    headers: &str,
    body: &str,
    state: &Arc<Mutex<ShieldedPoolState>>,
    admin_secret: &SecretBytes<32>,
) -> (&'static str, String) {
    if !check_bearer(headers, admin_secret) {
        return ("401 Unauthorized", r#"{"error":"unauthorized"}"#.to_string());
    }
    let (Some(c_hex), Some(p_hex), Some(ev_hex)) = (
        extract_json_str(body, "commitment"),
        extract_json_str(body, "note_pk"),
        extract_json_str(body, "envelope_hex"),
    ) else {
        return ("400 Bad Request", r#"{"error":"missing pegin fields"}"#.to_string());
    };
    let (Ok(c_v), Ok(p_v), Ok(ev_v)) =
        (hex::decode(&c_hex), hex::decode(&p_hex), hex::decode(&ev_hex))
    else {
        return ("400 Bad Request", r#"{"error":"invalid hex"}"#.to_string());
    };
    if c_v.len() != 33 || p_v.len() != 33 {
        return ("400 Bad Request", r#"{"error":"points must be 33 bytes"}"#.to_string());
    }
    // Vault-bound peg-ins carry the holder-computed key-image link
    // token: when present (and exactly 32 bytes), the peg-in
    // registers the lineage with the canonical spent registry in
    // the same request (#650 D1) instead of leaving registration
    // to a separate manual step no production caller made.
    // #761 B-6: a present-but-non-string link_token (null,
    // number, array, ...) must fail closed, never silently
    // downgrade to an unbound peg-in.
    if extract_json_str(body, "link_token").is_none() && json_key_present(body, "link_token") {
        return (
            "400 Bad Request",
            r#"{"error":"link_token must be a 32 bytes hex string"}"#.to_string(),
        );
    }
    if extract_json_str(body, "link_token_proof").is_none()
        && json_key_present(body, "link_token_proof")
    {
        return (
            "400 Bad Request",
            r#"{"error":"link_token_proof must be a 131 bytes hex string"}"#.to_string(),
        );
    }
    let link_token = match extract_json_str(body, "link_token") {
        None => None,
        Some(t_hex) => match hex::decode(&t_hex) {
            Ok(t_v) if t_v.len() == 32 => {
                Some(<[u8; 32]>::try_from(t_v.as_slice()).unwrap())
            }
            _ => {
                return (
                    "400 Bad Request",
                    r#"{"error":"link_token must be 32 bytes hex"}"#.to_string(),
                )
            }
        },
    };
    // B-3: a bound peg-in must also carry the 131-byte DLEQ
    // binding proof (`link_token_proof`, hex); a bare token is
    // refused, never silently downgraded to an unbound peg-in.
    let link_proof = match (link_token, extract_json_str(body, "link_token_proof")) {
        (None, Some(_)) => {
            return (
                "400 Bad Request",
                r#"{"error":"link_token_proof without link_token"}"#.to_string(),
            )
        }
        (None, None) => None,
        (Some(_), Some(p_hex)) => match hex::decode(&p_hex)
            .ok()
            .and_then(|v| LinkTokenBindingProof::from_bytes(&v).ok())
        {
            Some(proof) => Some(proof),
            None => {
                return (
                    "400 Bad Request",
                    r#"{"error":"link_token_proof must be 131 bytes hex"}"#.to_string(),
                )
            }
        },
        (Some(_), None) => {
            return (
                "400 Bad Request",
                r#"{"error":"link_token_proof required with link_token"}"#.to_string(),
            )
        }
    };
    let Ok(mut st) = state.lock() else {
        return ("500 Internal Server Error", POISONED_STATE_JSON.to_string());
    };
    let pegin = match (link_token, link_proof) {
        (Some(token), Some(proof)) => st.peg_in_with_link_token(
            c_v.try_into().unwrap(),
            p_v.try_into().unwrap(),
            ev_v,
            token,
            &proof,
        ),
        _ => st.peg_in(c_v.try_into().unwrap(), p_v.try_into().unwrap(), ev_v),
    };
    match pegin {
        Ok(idx) => {
            let resp = format!(
                r#"{{"ok":true,"note_index":{},"state_root":"{}"}}"#,
                idx,
                hex::encode(&st.state_root())
            );
            ("200 OK", resp)
        }
        Err(e) => ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#)),
    }
}

fn process_transfer(
    body: &str,
    state: &Arc<Mutex<ShieldedPoolState>>,
    policy: EpochFlushPolicy,
) -> (&'static str, String) {
    if policy.batch_only {
        return (
            "403 Forbidden",
            r#"{"error":"immediate transfers disabled in batch_only mode; use /v2/epoch/submit"}"#
                .to_string(),
        );
    }
    let Some(tx_hex) = extract_json_str(body, "tx_hex") else {
        return ("400 Bad Request", r#"{"error":"missing tx_hex"}"#.to_string());
    };
    let Ok(tx_bytes) = hex::decode(&tx_hex) else {
        return ("400 Bad Request", r#"{"error":"invalid tx_hex"}"#.to_string());
    };
    // Deserialize and verify Triptych/Bulletproofs/Surjection proofs OUTSIDE `state.lock()`
    // so the shared pool mutex is held for microseconds rather than ~80ms, preventing
    // concurrent `/v2/status` or `/v2/notes` probes from observing proof-verification lock contention.
    let tx = match ShieldedTransferM2::deserialize(&tx_bytes) {
        Ok(t) => t,
        Err(e) => return ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#)),
    };
    let (pool_id, allowed_assets, ring_pts) = {
        let Ok(st) = state.lock() else {
            return ("500 Internal Server Error", POISONED_STATE_JSON.to_string());
        };
        for (i, inp) in tx.inputs.iter().enumerate() {
            if inp.ring_indices.len() != st.decoy_ring_size {
                return (
                    "400 Bad Request",
                    format!(
                        r#"{{"error":"input {} decoy ring size {} != pool decoy_ring_size {}"}}"#,
                        i,
                        inp.ring_indices.len(),
                        st.decoy_ring_size
                    ),
                );
            }
            if st
                .spent_registry
                .is_key_image_spent_or_reserved(&inp.nullifier)
            {
                return (
                    "400 Bad Request",
                    format!(r#"{{"error":"input {} nullifier already spent or queued (double-spend rejected)"}}"#, i),
                );
            }
        }
        match st.ring_points() {
            Ok(pts) => (st.pool_id, st.allowed_assets.clone(), pts),
            Err(e) => return ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#)),
        }
    };
    if let Err(e) = verify_transfer_m2(&ring_pts, &pool_id, &allowed_assets, &tx) {
        return ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#));
    }
    let digest = match tx.digest(&ring_pts) {
        Ok(d) => d,
        Err(e) => return ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#)),
    };

    // Re-acquire lock briefly to atomically re-check nullifiers (TOCTOU guard) and commit WAL/state.
    let Ok(mut st) = state.lock() else {
        return ("500 Internal Server Error", POISONED_STATE_JSON.to_string());
    };
    for (i, inp) in tx.inputs.iter().enumerate() {
        if st
            .spent_registry
            .is_key_image_spent_or_reserved(&inp.nullifier)
        {
            return (
                "400 Bad Request",
                format!(r#"{{"error":"input {} nullifier already spent or queued (double-spend rejected)"}}"#, i),
            );
        }
    }
    // Gemini B-1: the HTTP path duplicates `apply_transfer_m2_inner`
    // inline, so it needs the same output-freshness gate BEFORE
    // its WAL append and state commit.
    let out_commitments: Vec<[u8; 33]> = tx.outputs.iter().map(|o| o.commitment).collect();
    if let Err(e) = st.check_output_commitments_fresh(&out_commitments) {
        return ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#));
    }
    if let Some(ref path) = st.wal_path {
        let mut rec = Vec::with_capacity(1 + tx_bytes.len());
        rec.push(WAL_REC_TRANSFER_M2);
        rec.extend_from_slice(&tx_bytes);
        if let Err(e) = append_wal_record(path, &rec) {
            return ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#));
        }
    }
    for inp in &tx.inputs {
        st.spent_registry.mark_pool_spent(&inp.nullifier);
    }
    for out in &tx.outputs {
        st.note_tree
            .append(hash_note_leaf(&out.commitment, &out.note_pk));
        st.notes.push(PoolNoteRecord {
            commitment: out.commitment,
            note_pk: out.note_pk,
            envelope_bytes: out.envelope_bytes.clone(),
        });
    }
    let resp = format!(
        r#"{{"ok":true,"tx_digest":"{}","note_count":{},"state_root":"{}"}}"#,
        hex::encode(&digest),
        st.notes.len(),
        hex::encode(&st.state_root())
    );
    ("200 OK", resp)
}

fn process_epoch_submit(
    body: &str,
    state: &Arc<Mutex<ShieldedPoolState>>,
) -> (&'static str, String) {
    let Some(tx_hex) = extract_json_str(body, "tx_hex") else {
        return ("400 Bad Request", r#"{"error":"missing tx_hex"}"#.to_string());
    };
    let Ok(tx_bytes) = hex::decode(&tx_hex) else {
        return ("400 Bad Request", r#"{"error":"invalid tx_hex"}"#.to_string());
    };
    // Verify heavy M2 proofs OUTSIDE `state.lock()`, then re-check nullifiers atomically on commit.
    let tx = match ShieldedTransferM2::deserialize(&tx_bytes) {
        Ok(t) => t,
        Err(e) => return ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#)),
    };
    let (pool_id, allowed_assets, ring_pts) = {
        let Ok(st) = state.lock() else {
            return ("500 Internal Server Error", POISONED_STATE_JSON.to_string());
        };
        for (i, inp) in tx.inputs.iter().enumerate() {
            if inp.ring_indices.len() != st.decoy_ring_size {
                return (
                    "400 Bad Request",
                    format!(
                        r#"{{"error":"input {} decoy ring size {} != pool decoy_ring_size {}"}}"#,
                        i,
                        inp.ring_indices.len(),
                        st.decoy_ring_size
                    ),
                );
            }
            if st
                .spent_registry
                .is_key_image_spent_or_reserved(&inp.nullifier)
            {
                return (
                    "400 Bad Request",
                    format!(r#"{{"error":"input {} nullifier already spent or queued"}}"#, i),
                );
            }
        }
        match st.ring_points() {
            Ok(pts) => (st.pool_id, st.allowed_assets.clone(), pts),
            Err(e) => return ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#)),
        }
    };
    if let Err(e) = verify_transfer_m2(&ring_pts, &pool_id, &allowed_assets, &tx) {
        return ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#));
    }
    let digest = match tx.digest(&ring_pts) {
        Ok(d) => d,
        Err(e) => return ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#)),
    };

    let Ok(mut st) = state.lock() else {
        return ("500 Internal Server Error", POISONED_STATE_JSON.to_string());
    };
    for (i, inp) in tx.inputs.iter().enumerate() {
        if st
            .spent_registry
            .is_key_image_spent_or_reserved(&inp.nullifier)
        {
            return (
                "400 Bad Request",
                format!(r#"{{"error":"input {} nullifier already spent or queued"}}"#, i),
            );
        }
    }
    for inp in &tx.inputs {
        st.spent_registry.reserve_key_image(&inp.nullifier);
    }
    st.pending_epoch_txs.push(tx_bytes);
    let resp = format!(
        r#"{{"ok":true,"queued":true,"tx_digest":"{}","pending_count":{}}}"#,
        hex::encode(&digest),
        st.pending_epoch_txs.len()
    );
    ("200 OK", resp)
}

fn process_epoch_flush(
    headers: &str,
    body: &str,
    state: &Arc<Mutex<ShieldedPoolState>>,
    admin_secret: &SecretBytes<32>,
    coordinator: Option<&QuorumCoordinator>,
    policy: EpochFlushPolicy,
) -> (&'static str, String) {
    if !check_bearer(headers, admin_secret) {
        return ("401 Unauthorized", r#"{"error":"unauthorized"}"#.to_string());
    }
    let force = extract_json_bool(body, "force").unwrap_or(false);
    let Ok(mut st) = state.lock() else {
        return ("500 Internal Server Error", POISONED_STATE_JSON.to_string());
    };
    if !force && policy.min_batch_size > 0 && st.pending_epoch_txs.len() < policy.min_batch_size {
        let resp = format!(
            r#"{{"error":"pending batch ({}) below min_batch_size ({})"}}"#,
            st.pending_epoch_txs.len(),
            policy.min_batch_size
        );
        return ("409 Conflict", resp);
    }
    match st.flush_epoch(coordinator) {
        Ok((cp, opret)) => {
            let resp = format!(
                r#"{{"ok":true,"epoch":{},"state_root":"{}","opreturn_hex":"{}","attestation_count":{}}}"#,
                cp.epoch,
                hex::encode(&cp.state_root),
                hex::encode(&opret),
                cp.attestations.len()
            );
            ("200 OK", resp)
        }
        Err(e) => ("503 Service Unavailable", format!(r#"{{"error":"{e}"}}"#)),
    }
}

/// Gemini B-3: minimal STRICT top-level JSON object tokenizer.
///
/// The old substring search (`json.find("\"key\"")`) matched key
/// names appearing inside string VALUES and then misread later
/// fields — a decoy `"link_token"` string value could hide the
/// real bound-peg-in fields and silently downgrade the request
/// to an unbound peg-in. This tokenizer walks the top-level
/// object properly: it respects string boundaries and escapes,
/// skips nested arrays/objects as opaque values, and reports
/// every top-level key. Duplicate keys are preserved as
/// separate entries so callers can fail closed on them
/// (`extract_json_str` returns `None` unless the key occurs
/// exactly once, as a string).
#[derive(Clone, Debug, PartialEq, Eq)]
enum JsonTopValue {
    Str(String),
    Bool(bool),
    Other,
}

fn parse_json_string_at(chars: &[char], start: usize) -> Option<(String, usize)> {
    if chars.get(start) != Some(&'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = start + 1;
    while i < chars.len() {
        match chars[i] {
            '"' => return Some((out, i + 1)),
            '\\' => {
                i += 1;
                match *chars.get(i)? {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'b' => out.push('\u{0008}'),
                    'f' => out.push('\u{000C}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let hex: String = chars.get(i + 1..i + 5)?.iter().collect();
                        let cp = u32::from_str_radix(&hex, 16).ok()?;
                        out.push(char::from_u32(cp)?);
                        i += 4;
                    }
                    _ => return None,
                }
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    None
}

fn skip_json_value_at(chars: &[char], start: usize) -> Option<usize> {
    match *chars.get(start)? {
        '"' => parse_json_string_at(chars, start).map(|(_, next)| next),
        '{' | '[' => {
            let mut depth = 0usize;
            let mut i = start;
            while i < chars.len() {
                match chars[i] {
                    '"' => {
                        i = parse_json_string_at(chars, i)?.1;
                        continue;
                    }
                    '{' | '[' => depth += 1,
                    '}' | ']' => {
                        depth = depth.checked_sub(1)?;
                        if depth == 0 {
                            return Some(i + 1);
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            None
        }
        _ => {
            let mut i = start;
            while i < chars.len() && !matches!(chars[i], ',' | '}' | ']') {
                i += 1;
            }
            Some(i)
        }
    }
}

/// Parse the top-level object into `(key, value)` pairs in order.
/// Returns `None` for anything that is not a well-formed flat
/// scan of a JSON object (nested values are `Other`).
fn parse_json_top_object(json: &str) -> Option<Vec<(String, JsonTopValue)>> {
    let chars: Vec<char> = json.chars().collect();
    let mut i = 0usize;
    let skip_ws = |chars: &[char], mut i: usize| {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        i
    };
    i = skip_ws(&chars, i);
    if chars.get(i) != Some(&'{') {
        return None;
    }
    i += 1;
    let mut out: Vec<(String, JsonTopValue)> = Vec::new();
    loop {
        i = skip_ws(&chars, i);
        match chars.get(i) {
            Some('}') => return Some(out),
            Some('"') => {}
            _ => return None,
        }
        let (key, next) = parse_json_string_at(&chars, i)?;
        i = skip_ws(&chars, next);
        if chars.get(i) != Some(&':') {
            return None;
        }
        i = skip_ws(&chars, i + 1);
        let value = match chars.get(i) {
            Some('"') => {
                let (s, next) = parse_json_string_at(&chars, i)?;
                i = next;
                JsonTopValue::Str(s)
            }
            Some(_) => {
                let next = skip_json_value_at(&chars, i)?;
                let raw: String = chars[i..next].iter().collect();
                let raw = raw.trim();
                i = next;
                match raw {
                    "true" => JsonTopValue::Bool(true),
                    "false" => JsonTopValue::Bool(false),
                    _ => JsonTopValue::Other,
                }
            }
            None => return None,
        };
        out.push((key, value));
        i = skip_ws(&chars, i);
        match chars.get(i) {
            Some(',') => i += 1,
            Some('}') => return Some(out),
            _ => return None,
        }
    }
}

fn json_key_present(json: &str, key: &str) -> bool {
    // Fail closed on unparseable bodies that merely MENTION the
    // key: presence-without-a-string-value must refuse, never
    // downgrade (see `process_pegin`).
    match parse_json_top_object(json) {
        Some(pairs) => pairs.iter().any(|(k, _)| k == key),
        None => json.contains(&format!(r#""{key}""#)),
    }
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let pairs = parse_json_top_object(json)?;
    let mut found: Option<String> = None;
    for (k, v) in &pairs {
        if k == key {
            match v {
                // Exactly one string occurrence wins; a duplicate
                // key (of any type) fails closed to `None`.
                JsonTopValue::Str(s) if found.is_none() => found = Some(s.clone()),
                _ => return None,
            }
        }
    }
    found
}

fn extract_json_bool(json: &str, key: &str) -> Option<bool> {
    let pairs = parse_json_top_object(json)?;
    let mut found: Option<bool> = None;
    for (k, v) in &pairs {
        if k == key {
            match v {
                JsonTopValue::Bool(b) if found.is_none() => found = Some(*b),
                _ => return None,
            }
        }
    }
    found
}

#[cfg(test)]
mod gemini_b3_http_tests {
    use super::*;
    use crate::secp256k1::pedersen_commit_asset;

    fn bound_fields() -> ([u8; 33], [u8; 33], [u8; 32], LinkTokenBindingProof) {
        let sk = Scalar::from_u64(0xB3B3_0001);
        let c = pedersen_commit_asset(100, Scalar::from_u64(0xB3B3_0002), 3).to_bytes();
        let (token, proof) = link_token_binding_for_sk(sk, &c);
        (c, mul_g_ct(sk).to_bytes(), token, proof)
    }

    fn run_pegin(body: String) -> ((&'static str, String), Arc<Mutex<ShieldedPoolState>>, [u8; 33]) {
        let (c, _, _, _) = bound_fields();
        let secret = SecretBytes::new([0x42u8; 32]);
        let headers = format!("Authorization: Bearer {}", hex::encode(secret.as_bytes()));
        let state = Arc::new(Mutex::new(
            ShieldedPoolState::new([0x30; 32], vec![3], 4, None).unwrap(),
        ));
        let resp = process_pegin(&headers, &body, &state, &secret);
        (resp, state, c)
    }

    fn base_json(extra: &str) -> String {
        let (c, pk, _, _) = bound_fields();
        format!(
            r#"{{"commitment":"{}","note_pk":"{}","envelope_hex":"aa"{}}}"#,
            hex::encode(&c),
            hex::encode(&pk),
            extra
        )
    }

    /// Gemini B-3 PoC 1: decoy string VALUES named like the
    /// bound fields must not hide the real fields. The old
    /// substring parser downgraded this to an UNBOUND peg-in.
    #[test]
    fn pegin_decoy_string_values_do_not_downgrade_bound_pegin() {
        let (c, pk, token, proof) = bound_fields();
        let body = format!(
            r#"{{"a":"link_token","b":1,"c":"link_token_proof","d":2,"commitment":"{}","note_pk":"{}","envelope_hex":"aa","link_token":"{}","link_token_proof":"{}"}}"#,
            hex::encode(&c), hex::encode(&pk), hex::encode(&token), hex::encode(&proof.to_bytes())
        );
        let _ = body.clone();
        let ((status, _), state, cc) = run_pegin(body);
        assert_eq!(status, "200 OK");
        let st = state.lock().unwrap();
        assert_eq!(st.notes.len(), 1);
        assert!(
            st.spent_registry.lineage(&cc).is_some(),
            "ATTACK SUCCEEDED: bound peg-in silently downgraded to unbound"
        );
    }

    /// Gemini B-3 PoC 2 + fail-closed matrix: non-string token,
    /// token without proof, orphan proof, duplicate keys.
    #[test]
    fn pegin_link_token_fail_closed_matrix() {
        let (_, _, token, proof) = bound_fields();
        // Decoy value first, real key present but null.
        let (c, pk, _, _) = bound_fields();
        let body = format!(
            r#"{{"x":"link_token","commitment":"{}","note_pk":"{}","envelope_hex":"aa","link_token":null}}"#,
            hex::encode(&c), hex::encode(&pk)
        );
        let ((status, _), state, _) = run_pegin(body);
        assert_eq!(status, "400 Bad Request");
        assert_eq!(state.lock().unwrap().notes.len(), 0);
        // Token without proof.
        let ((status, _), state, _) = run_pegin(base_json(&format!(
            r#","link_token":"{}""#,
            hex::encode(&token)
        )));
        assert_eq!(status, "400 Bad Request");
        assert_eq!(state.lock().unwrap().notes.len(), 0);
        // Orphan proof without token.
        let ((status, _), state, _) = run_pegin(base_json(&format!(
            r#","link_token_proof":"{}""#,
            hex::encode(&proof.to_bytes())
        )));
        assert_eq!(status, "400 Bad Request");
        assert_eq!(state.lock().unwrap().notes.len(), 0);
        // Duplicate link_token keys.
        let ((status, _), state, _) = run_pegin(base_json(&format!(
            r#","link_token":"{}","link_token":"{}","link_token_proof":"{}""#,
            hex::encode(&token), hex::encode(&token), hex::encode(&proof.to_bytes())
        )));
        assert_eq!(status, "400 Bad Request");
        assert_eq!(state.lock().unwrap().notes.len(), 0);
        // Honest unbound peg-in still works and stays unbound.
        let ((status, _), state, cc) = run_pegin(base_json(""));
        assert_eq!(status, "200 OK");
        let st = state.lock().unwrap();
        assert_eq!(st.notes.len(), 1);
        assert!(st.spent_registry.lineage(&cc).is_none());
    }

    #[test]
    fn json_tokenizer_respects_strings_and_nesting() {
        assert_eq!(
            extract_json_str(r#"{"a":{"link_token":"nested"},"link_token":"top"}"#, "link_token"),
            Some("top".to_string())
        );
        assert_eq!(
            extract_json_str(r#"{"a":"x\"link_token\":\"y","link_token":"real"}"#, "link_token"),
            Some("real".to_string())
        );
        assert!(!json_key_present(r#"{"a":"link_token"}"#, "link_token"));
        assert!(json_key_present(r#"{"link_token":null}"#, "link_token"));
        assert_eq!(extract_json_bool(r#"{"force":true}"#, "force"), Some(true));
        assert_eq!(extract_json_bool(r#"{"a":"force","force":false}"#, "force"), Some(false));
    }
}
