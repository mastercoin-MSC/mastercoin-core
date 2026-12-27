//! Frozen core types and canonical encodings (LEDGER-CORE-SPEC §3, §5, §6).
//!
//! Slice A v2 amendments (Gemini 2250, [743-F2..F5]): signing bytes bind
//! `LedgerNetwork` and use distinct tags for Exit vs PegOut; deposits and
//! L1 exits carry L1 finality evidence; uncooperative L1 force-exits enter
//! through `Transition::ImportL1Exit` + `L1ExitVerifier`, never through a
//! holder `"MCL1"` signature.

use crate::commitment::Sha256;
use crate::error::LedgerError;
use crate::wal::WalRecord;

/// Compressed secp256k1 public key of the 1-key holder vault.
pub type AccountId = [u8; 33];
/// Omni property id.
pub type AssetId = u32;
/// Smallest units; checked arithmetic only.
pub type Amount = u64;
/// Per-account sequence number (one sequence per signer, across all assets).
pub type Nonce = u64;
/// Strictly increasing settlement epoch, starting at 0.
pub type EpochId = u64;
/// L1 txid (32 bytes, internal byte order) || vout (u32 LE).
pub type DepositId = [u8; 36];
/// L1 exit txid (32 bytes, internal byte order) || vout (u32 LE).
pub type ExitId = [u8; 36];
/// Compact signature over the canonical message.
pub type Signature = [u8; 64];
/// Hash of the exit output script.
pub type L1Destination = [u8; 32];

pub const MESSAGE_DOMAIN: &[u8; 4] = b"MCL1";
pub const MESSAGE_TAG_TRANSFER: u8 = 0x01;
pub const MESSAGE_TAG_EXIT: u8 = 0x02;
/// Distinct from `MESSAGE_TAG_EXIT` ([743-F4]): an Exit signature must never
/// verify as a PegOut, or vice versa.
pub const MESSAGE_TAG_PEGOUT: u8 = 0x03;
/// Shield (private peg-in) authorization (STARK-PRIVATE-TRANSFER-SPEC
/// §1.3): binding the output commitments under this tag prevents
/// cross-tag replay of `0x01..0x03` signatures and mempool
/// commitment-replacement front-running.
pub const MESSAGE_TAG_SHIELD: u8 = 0x04;

/// BabyBear prime `p = 2^31 - 2^27 + 1` (spec §1.1). Every public
/// `[u8; 32]` digest is 8 big-endian `u32` words, each strictly `< p`.
pub const BABY_BEAR_P: u32 = 0x7800_0001;
/// Depth of the note-commitment Merkle tree (`2^20` leaves, spec §1.2).
pub const NOTE_TREE_DEPTH: usize = 20;
/// Total leaf capacity of the note-commitment Merkle tree (`1_048_576`).
pub const NOTE_TREE_CAPACITY: u64 = 1u64 << NOTE_TREE_DEPTH;
/// Entry cap for `Shield` and `Transfer` transitions (`349_524` leaves, even).
///
/// Reserving the remaining two-thirds of the tree (`699_052` leaves =
/// `349_526` 2-leaf `Unshield` transitions) guarantees that even if every
/// single leaf ever inserted were a distinct live note, every holder still
/// has room to exit with change. Beyond `NOTE_TREE_CAPACITY`, `Unshield`
/// enters terminal drain mode (skipping leaf insertion) so exiting can
/// never be locked out under any sequence of operations.
pub const NOTE_TREE_ENTRY_CAP: u64 = (NOTE_TREE_CAPACITY / 3) & !1;
/// Historical Merkle roots a proof may reference (spec §2.1).
pub const MAX_HISTORICAL_MERKLE_ROOTS: usize = 128;
/// Intake cap for one STARK proof blob: 256 KiB (spec §2.3; raised
/// from 128 KiB per Antony approval t794s2755, 9:15 AM ET 22 Dec 2026).
pub const MAX_STARK_PROOF_BYTES: usize = 262_144;
/// Intake cap for the encrypted memo blob (spec §3.1).
pub const MAX_ENCRYPTED_MEMO_BYTES: usize = 512;
/// STARK self-batching caps (STARK-BATCHING-DESIGN §3.1, slice 2A-1):
/// at most 100 transfers and 8 snapshot roots in one batch. Checked
/// before any allocation driven by the batch contents.
pub const MAX_BATCH_TRANSFERS: usize = 100;
pub const MAX_BATCH_ROOTS: usize = 8;
/// Intake cap for one batch STARK proof blob (slice 2A-1 keeps the
/// v1 ceiling; spec §3.1 `MAX_STARK_BATCH_PROOF_BYTES`).
pub const MAX_STARK_BATCH_PROOF_BYTES: usize = 262_144;
/// Reserved consensus feature id for STARK self-batching (`MCPT`
/// v2). Reservation only: `src/omnicore/rules.{h,cpp}` declare no
/// such feature or activation gate until slice 2A-3 ships v2
/// consensus dispatch, so an on-chain activation of this id takes
/// the default unsupported-feature alert path instead of silently
/// reporting supported.
pub const FEATURE_PRIVATE_BATCH: u16 = 27;
/// The empty note leaf; never a valid output commitment (spec §1.2).
pub const EMPTY_LEAF: [u8; 32] = [0u8; 32];

/// Strict canonicality check for a public digest (spec §1.1): reject
/// any big-endian word `>= BABY_BEAR_P` instead of reducing mod `p`, so
/// `nf` and `nf + p` can never alias inside the spent set.
pub fn validate_canonical_digest(digest: &[u8; 32]) -> Result<(), LedgerError> {
    for i in 0..8 {
        let w = u32::from_be_bytes([
            digest[i * 4],
            digest[i * 4 + 1],
            digest[i * 4 + 2],
            digest[i * 4 + 3],
        ]);
        if w >= BABY_BEAR_P {
            return Err(LedgerError::NonCanonicalFieldEncoding);
        }
    }
    Ok(())
}

/// L1 finality floor (spec §4/§6): deposits and L1 exits with fewer
/// confirmations are not final and never move in-layer balances.
pub const MIN_L1_CONFIRMATIONS: u32 = 6;

/// Chain identity bound into every signed message ([743-F4]). Distinct
/// from `mastercoin-wire`'s `Network` because this crate is zero-dependency
/// and because Signet must not fold into Testnet for replay binding.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum LedgerNetwork {
    #[default]
    Mainnet = 0x00,
    Testnet = 0x01,
    Signet = 0x02,
    Regtest = 0x03,
}

impl LedgerNetwork {
    pub fn tag_byte(self) -> u8 {
        self as u8
    }

    /// STARK `chain_id` bound into every SAFE sponge header and public
    /// input (STARK-PRIVATE-TRANSFER-SPEC §1.2): `"MSC\0"` + tag byte.
    pub fn chain_id(self) -> u32 {
        0x4D53_4300 | u32::from(self.tag_byte())
    }

    pub fn from_tag_byte(tag: u8) -> Option<Self> {
        match tag {
            0x00 => Some(LedgerNetwork::Mainnet),
            0x01 => Some(LedgerNetwork::Testnet),
            0x02 => Some(LedgerNetwork::Signet),
            0x03 => Some(LedgerNetwork::Regtest),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transfer {
    pub from: AccountId,
    pub to: AccountId,
    pub asset: AssetId,
    pub amount: Amount,
    pub nonce: Nonce,
}

impl Transfer {
    /// Canonical bytes the signature covers (spec §3):
    /// `"MCL1" || network(u8) || 0x01 || from || to || asset(BE) ||
    /// amount(BE) || nonce(BE)`. Implemented in the skeleton because the
    /// encoding is frozen, not security logic. Callers sign for the
    /// `LedgerState`'s network; a signature made for another network
    /// verifies as `BadSignature` there.
    pub fn signing_bytes(&self, network: LedgerNetwork) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 1 + 1 + 33 + 33 + 4 + 8 + 8);
        out.extend_from_slice(MESSAGE_DOMAIN);
        out.push(network.tag_byte());
        out.push(MESSAGE_TAG_TRANSFER);
        out.extend_from_slice(&self.from);
        out.extend_from_slice(&self.to);
        out.extend_from_slice(&self.asset.to_be_bytes());
        out.extend_from_slice(&self.amount.to_be_bytes());
        out.extend_from_slice(&self.nonce.to_be_bytes());
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedTransfer {
    pub transfer: Transfer,
    pub signature: Signature,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitRequest {
    pub from: AccountId,
    pub asset: AssetId,
    pub amount: Amount,
    pub nonce: Nonce,
    pub l1_destination: L1Destination,
}

impl ExitRequest {
    fn signing_bytes_with_tag(&self, network: LedgerNetwork, tag: u8) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 1 + 1 + 33 + 4 + 8 + 8 + 32);
        out.extend_from_slice(MESSAGE_DOMAIN);
        out.push(network.tag_byte());
        out.push(tag);
        out.extend_from_slice(&self.from);
        out.extend_from_slice(&self.asset.to_be_bytes());
        out.extend_from_slice(&self.amount.to_be_bytes());
        out.extend_from_slice(&self.nonce.to_be_bytes());
        out.extend_from_slice(&self.l1_destination);
        out
    }

    /// Signing bytes for `Transition::Exit` (tag `0x02`).
    pub fn signing_bytes(&self, network: LedgerNetwork) -> Vec<u8> {
        self.signing_bytes_with_tag(network, MESSAGE_TAG_EXIT)
    }

    /// Signing bytes for `Transition::PegOut` (tag `0x03`, [743-F4]).
    pub fn pegout_signing_bytes(&self, network: LedgerNetwork) -> Vec<u8> {
        self.signing_bytes_with_tag(network, MESSAGE_TAG_PEGOUT)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedExit {
    pub exit: ExitRequest,
    pub signature: Signature,
}

/// Evidence for an L1 deposit, verified through `DepositVerifier` (spec §5).
/// `l1_height`/`l1_confirmations` carry the finality evidence ([743-F5]):
/// credit is admissible only at `>= MIN_L1_CONFIRMATIONS`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositProof {
    pub deposit_id: DepositId,
    pub account: AccountId,
    pub asset: AssetId,
    pub amount: Amount,
    pub l1_height: u64,
    pub l1_confirmations: u32,
}

/// Evidence that a holder's pre-committed #416 unilateral exit confirmed
/// on Bitcoin L1 ([743-F2]). Carries no `"MCL1"` holder signature and no
/// nonce: the L1 transaction's BIP-143/BIP-341 witness is what
/// `L1ExitVerifier` attests, independently of any in-layer signing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L1ExitProof {
    pub exit_id: ExitId,
    pub account: AccountId,
    pub asset: AssetId,
    pub amount: Amount,
    pub l1_destination: L1Destination,
    pub l1_height: u64,
    pub l1_confirmations: u32,
}

/// The holder's unilateral force-exit pre-commitment (spec §6), registered
/// at peg-in and stored in the single `LedgerState`. Rotate-free.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitPrecommitment {
    pub account: AccountId,
    pub asset: AssetId,
    pub l1_destination: L1Destination,
    pub exit_template_hash: [u8; 32],
}

// --- STARK private transfer (STARK-PRIVATE-TRANSFER-SPEC §3.1) ---

/// How a private transfer moves value across the shielded turnstile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PrivateDeltaMode {
    /// Pure private transfer: `delta_amount == 0`, no account binding.
    Transfer = 0x00,
    /// `+delta_amount` from a transparent account (signed, nonce-bound).
    Shield = 0x01,
    /// `-delta_amount` to the account bound in the STARK public inputs.
    Unshield = 0x02,
}

impl PrivateDeltaMode {
    pub fn tag_byte(self) -> u8 {
        self as u8
    }

    pub fn from_tag_byte(tag: u8) -> Option<Self> {
        match tag {
            0x00 => Some(PrivateDeltaMode::Transfer),
            0x01 => Some(PrivateDeltaMode::Shield),
            0x02 => Some(PrivateDeltaMode::Unshield),
            _ => None,
        }
    }
}

/// Holder authorization for `Shield` (spec §1.3). The signature covers
/// `shield_signing_bytes`, which binds the output commitments, so a
/// relay cannot swap in its own notes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShieldAuth {
    pub from: AccountId,
    pub nonce: Nonce,
    pub signature: Signature,
}

/// Canonical shield signing bytes:
/// `"MCL1" || network(u8) || 0x04 || from(33) || asset(u32 BE) ||
/// delta_amount(u64 BE) || nonce(u64 BE) || cm_out_0(32) || cm_out_1(32)`.
pub fn shield_signing_bytes(
    network: LedgerNetwork,
    from: &AccountId,
    asset: AssetId,
    delta_amount: Amount,
    nonce: Nonce,
    new_commitments: &[[u8; 32]; 2],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 1 + 1 + 33 + 4 + 8 + 8 + 32 + 32);
    out.extend_from_slice(MESSAGE_DOMAIN);
    out.push(network.tag_byte());
    out.push(MESSAGE_TAG_SHIELD);
    out.extend_from_slice(from);
    out.extend_from_slice(&asset.to_be_bytes());
    out.extend_from_slice(&delta_amount.to_be_bytes());
    out.extend_from_slice(&nonce.to_be_bytes());
    out.extend_from_slice(&new_commitments[0]);
    out.extend_from_slice(&new_commitments[1]);
    out
}

/// The public statement a STARK proof attests (spec §2.1/§3.1). All
/// digests are canonical `[u8; 32]` (see `validate_canonical_digest`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateTransferStatement {
    pub asset: AssetId,
    pub mode: PrivateDeltaMode,
    pub delta_amount: Amount,
    /// `from` for `Shield`, `unshield_to` for `Unshield`, `None` for
    /// `Transfer`. Bound inside the STARK public inputs, so a relay
    /// cannot substitute the destination of an unshield.
    pub bound_account: Option<AccountId>,
    pub merkle_root: [u8; 32],
    pub nullifiers: [[u8; 32]; 2],
    pub new_commitments: [[u8; 32]; 2],
}

/// One unified 2-in/2-out private transfer (spec §2). The proof is
/// verified live and never stored in WAL, state commitment, or L1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateTransfer {
    pub statement: PrivateTransferStatement,
    pub shield_auth: Option<ShieldAuth>,
    pub stark_proof: Vec<u8>,
    /// At most `MAX_ENCRYPTED_MEMO_BYTES`; carried by the DA layer.
    pub encrypted_memos: Vec<u8>,
}

// --- STARK self-batching (STARK-BATCHING-DESIGN §3, slice 2A-1) ---

/// One entry of a self-batch: a 2-in/2-out private transition whose
/// Merkle root is `roots[root_idx]` in the enclosing batch's snapshot
/// root table. The entry otherwise mirrors
/// `PrivateTransferStatement` field-for-field, so `statement()` is a
/// lossless projection once the root is chosen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateBatchEntry {
    pub asset: AssetId,
    pub mode: PrivateDeltaMode,
    pub delta_amount: Amount,
    /// `from` for `Shield`, `unshield_to` for `Unshield`, `None` for
    /// `Transfer` (same binding rule as the v1 statement).
    pub bound_account: Option<AccountId>,
    /// Index into `PrivateTransferBatch::roots`; must be
    /// `< roots.len()`.
    pub root_idx: u8,
    pub nullifiers: [[u8; 32]; 2],
    pub new_commitments: [[u8; 32]; 2],
    /// Present iff `mode == Shield`.
    pub shield_auth: Option<ShieldAuth>,
    /// At most `MAX_ENCRYPTED_MEMO_BYTES`; carried by the DA layer.
    pub encrypted_memos: Vec<u8>,
}

impl PrivateBatchEntry {
    /// The v1-shaped statement this entry attests under `roots`, or
    /// `None` when `root_idx` is out of range.
    pub fn statement(&self, roots: &[[u8; 32]]) -> Option<PrivateTransferStatement> {
        let merkle_root = *roots.get(usize::from(self.root_idx))?;
        Some(PrivateTransferStatement {
            asset: self.asset,
            mode: self.mode,
            delta_amount: self.delta_amount,
            bound_account: self.bound_account,
            merkle_root,
            nullifiers: self.nullifiers,
            new_commitments: self.new_commitments,
        })
    }
}

/// One atomic self-batch of `1..=MAX_BATCH_TRANSFERS` private
/// transitions proved by a single STARK proof. Every root in `roots`
/// must already be valid before the batch (snapshot-root rule:
/// intra-batch chained spends are refused because the intermediate
/// root they would need is not yet valid), and a successful apply
/// pushes exactly one new post-batch root. The proof is verified
/// live and never stored in the WAL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateTransferBatch {
    /// `1..=MAX_BATCH_ROOTS` pairwise-distinct canonical roots, all
    /// valid before the batch starts.
    pub roots: Vec<[u8; 32]>,
    /// Entries in strict wire order `0..N-1`; output commitments are
    /// inserted in that order.
    pub entries: Vec<PrivateBatchEntry>,
    pub stark_proof: Vec<u8>,
}

impl PrivateTransferBatch {
    /// Per-entry statements in wire order, or `None` when any
    /// `root_idx` is out of range.
    pub fn statements(&self) -> Option<Vec<PrivateTransferStatement>> {
        self.entries.iter().map(|e| e.statement(&self.roots)).collect()
    }
}

/// Domain separator for per-entry Shield funding ids in a batch
/// (STARK-BATCHING-DESIGN §3.2). A batch carrier has one
/// `vin[0].prevout`, so reusing it verbatim as the v1 `DepositId`
/// would collide across Shield entries.
pub const BATCH_FUND_DOMAIN: &[u8] = b"MCPT-BATCH-FUND-v2";

/// Separate funding id per Shield entry in a batch (spec §3.2,
/// frozen vector V2):
/// `SHA256("MCPT-BATCH-FUND-v2" || txid || vout_le || (i as u32 BE))
/// || (i as u32 LE)` (36 bytes, the `DepositId` shape).
pub fn batch_funding_id(txid: &[u8; 32], vout: u32, entry_idx: u32) -> DepositId {
    let mut h = Sha256::new();
    h.update(BATCH_FUND_DOMAIN);
    h.update(txid);
    h.update(&vout.to_le_bytes());
    h.update(&entry_idx.to_be_bytes());
    let digest = h.finalize();
    let mut out = [0u8; 36];
    out[..32].copy_from_slice(&digest);
    out[32..].copy_from_slice(&entry_idx.to_le_bytes());
    out
}

/// The applied variant, carried in `TransitionReceipt` (spec §4, [743-F5]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransitionKind {
    PegInCredit,
    Transfer,
    Exit,
    PegOut,
    ImportL1Exit,
    EpochAnchor,
    UnwindEpoch,
    PrivateTransfer,
    /// One atomic STARK self-batch (`apply_private_batch`, slice 2A-1).
    PrivateBatch,
}

/// The frozen operation set (spec §4). Adding a variant is a spec amendment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Transition {
    PegInCredit {
        proof: DepositProof,
        exit_precommitment: Option<ExitPrecommitment>,
    },
    Transfer(SignedTransfer),
    Exit(SignedExit),
    PegOut(SignedExit),
    /// Burn a balance already released by an observed, final L1 force-exit.
    /// Verifier-attested only; requires and advances no holder nonce.
    ImportL1Exit {
        proof: L1ExitProof,
    },
    EpochAnchor {
        epoch: EpochId,
        state_commitment: [u8; 32],
        payload_commitment: [u8; 32],
        anchor_txid: [u8; 32],
    },
    UnwindEpoch {
        epoch: EpochId,
    },
    /// STARK private transfer (STARK-PRIVATE-TRANSFER-SPEC §3). Reachable
    /// only through `apply_transition_with_private`; the plain
    /// `apply_transition` passes `RejectPrivateProofs` and refuses it.
    PrivateTransfer(PrivateTransfer),
}

impl Transition {
    pub fn kind(&self) -> TransitionKind {
        match self {
            Transition::PegInCredit { .. } => TransitionKind::PegInCredit,
            Transition::Transfer(_) => TransitionKind::Transfer,
            Transition::Exit(_) => TransitionKind::Exit,
            Transition::PegOut(_) => TransitionKind::PegOut,
            Transition::ImportL1Exit { .. } => TransitionKind::ImportL1Exit,
            Transition::EpochAnchor { .. } => TransitionKind::EpochAnchor,
            Transition::UnwindEpoch { .. } => TransitionKind::UnwindEpoch,
            Transition::PrivateTransfer(_) => TransitionKind::PrivateTransfer,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionReceipt {
    pub epoch: EpochId,
    pub kind: TransitionKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadStatus {
    Available,
    /// Payloads observed withheld; escalation engages above this crate.
    /// Never gates an individual claim (spec I8).
    WithheldEscalated,
    UnknownEpoch,
}

/// External evidence enters only through these traits (spec §5).
pub trait SignatureVerifier {
    fn verify(&self, account: &AccountId, message: &[u8], signature: &Signature) -> bool;
}

pub trait DepositVerifier {
    /// `Ok` only for a confirmed, final L1 deposit binding exactly
    /// `(deposit_id, account, asset, amount)` at the claimed height.
    fn verify_deposit(&self, proof: &DepositProof) -> Result<(), LedgerError>;
}

pub trait L1ExitVerifier {
    /// `Ok` only for a confirmed, final L1 force-exit binding exactly
    /// `(exit_id, account, asset, amount, l1_destination)` ([743-F2]).
    fn verify_l1_exit(&self, proof: &L1ExitProof) -> Result<(), LedgerError>;
}

/// STARK evidence enters only through this trait
/// (STARK-PRIVATE-TRANSFER-SPEC §3.1), keeping this crate
/// zero-dependency: the Poseidon2/FRI implementation lives in
/// `mastercoin-stark`, and the ledger only ever sees `[u8; 32]` digests
/// and opaque proof bytes.
pub trait PrivateProofVerifier {
    /// Root of the empty depth-`NOTE_TREE_DEPTH` tree for `network`.
    fn empty_merkle_root(&self, network: LedgerNetwork) -> [u8; 32];
    /// `H_merkle(level, left, right)` (`level` is the height above the
    /// leaves, `0..NOTE_TREE_DEPTH`). Inputs are canonical digests.
    fn hash_merkle_node(
        &self,
        network: LedgerNetwork,
        level: u8,
        left: &[u8; 32],
        right: &[u8; 32],
    ) -> Result<[u8; 32], LedgerError>;
    /// `Ok` only for a valid STARK proof of exactly `statement` on
    /// `network` (network tag and `chain_id` are public inputs, spec
    /// §2.1, so a proof made for another network must refuse here).
    fn verify_private_transfer(
        &self,
        network: LedgerNetwork,
        statement: &PrivateTransferStatement,
        stark_proof: &[u8],
    ) -> Result<(), LedgerError>;
    /// Canonical zero-value note commitment bound to `nullifier` for
    /// terminal full-tree `Unshield` drain mode (`amount == 0`,
    /// `pk_hash == EMPTY_LEAF`, `salt == nullifier`). Consensus requires
    /// `new_commitments[i] == terminal_drain_zero_commitment(network, asset, &nullifiers[i])`
    /// whenever `note_count > NOTE_TREE_CAPACITY - 2`, mathematically
    /// guaranteeing that both outputs carry zero value so change can
    /// never be silently burned when the tree stops inserting leaves.
    ///
    /// Fails closed by default so verifiers that do not implement note
    /// commitment hashing cannot admit terminal drains.
    fn terminal_drain_zero_commitment(
        &self,
        _network: LedgerNetwork,
        _asset: AssetId,
        _nullifier: &[u8; 32],
    ) -> Result<[u8; 32], LedgerError> {
        Err(LedgerError::InvalidPrivateStatement)
    }
}

/// Batch STARK evidence (slice 2A-1): one proof attesting every
/// statement of a `PrivateTransferBatch` against its snapshot root
/// table. A supertrait of `PrivateProofVerifier` because batch
/// apply also needs the note-tree hash and empty root. The
/// `BatchTransferAir` implementation is slice 2A-2; this slice
/// freezes only the ledger-side contract.
pub trait PrivateBatchVerifier: PrivateProofVerifier {
    /// `Ok` only for a valid batch STARK proof of exactly
    /// `statements` (in wire order) under the snapshot `roots` on
    /// `network`.
    fn verify_private_batch(
        &self,
        network: LedgerNetwork,
        roots: &[[u8; 32]],
        statements: &[PrivateTransferStatement],
        stark_proof: &[u8],
    ) -> Result<(), LedgerError>;
}

/// Fail-closed default used by `LedgerState::apply_transition`: every
/// private transfer is refused with `InvalidStarkProof`. This is also
/// the parked behaviour while activation sits at
/// `NEVER_ACTIVATED_BLOCK`.
pub struct RejectPrivateProofs;

impl PrivateProofVerifier for RejectPrivateProofs {
    fn empty_merkle_root(&self, _network: LedgerNetwork) -> [u8; 32] {
        EMPTY_LEAF
    }

    fn hash_merkle_node(
        &self,
        _network: LedgerNetwork,
        _level: u8,
        _left: &[u8; 32],
        _right: &[u8; 32],
    ) -> Result<[u8; 32], LedgerError> {
        Err(LedgerError::InvalidStarkProof)
    }

    fn verify_private_transfer(
        &self,
        _network: LedgerNetwork,
        _statement: &PrivateTransferStatement,
        _stark_proof: &[u8],
    ) -> Result<(), LedgerError> {
        Err(LedgerError::InvalidStarkProof)
    }
}

impl PrivateBatchVerifier for RejectPrivateProofs {
    fn verify_private_batch(
        &self,
        _network: LedgerNetwork,
        _roots: &[[u8; 32]],
        _statements: &[PrivateTransferStatement],
        _stark_proof: &[u8],
    ) -> Result<(), LedgerError> {
        Err(LedgerError::InvalidStarkProof)
    }
}

pub trait PayloadAvailability {
    fn payload_available(&self, epoch: EpochId, payload_commitment: &[u8; 32]) -> bool;
}

pub trait WalSink {
    fn append(&mut self, record: &WalRecord) -> Result<(), LedgerError>;
}
