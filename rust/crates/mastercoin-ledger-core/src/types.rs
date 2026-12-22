//! Frozen core types and canonical encodings (LEDGER-CORE-SPEC §3, §5, §6).
//!
//! Slice A v2 amendments (Gemini 2250, [743-F2..F5]): signing bytes bind
//! `LedgerNetwork` and use distinct tags for Exit vs PegOut; deposits and
//! L1 exits carry L1 finality evidence; uncooperative L1 force-exits enter
//! through `Transition::ImportL1Exit` + `L1ExitVerifier`, never through a
//! holder `"MCL1"` signature.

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

pub trait PayloadAvailability {
    fn payload_available(&self, epoch: EpochId, payload_commitment: &[u8; 32]) -> bool;
}

pub trait WalSink {
    fn append(&mut self, record: &WalRecord) -> Result<(), LedgerError>;
}
