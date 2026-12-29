//! Core bridge-agnostic types, errors, key-separation checks, and trust disclosures
//! for `mastercoin-bitvm-watcher` (BITVM-WATCHER-DESIGN.md §§1, 6, 7).
//!
//! Standing trust-language rule: a BitVM bridge is **trust-minimized under a
//! 1-of-n honesty assumption** — never "trustless." Every disclosure type in
//! this module surfaces the exact trust boundary explicitly.

use mastercoin_wire::Network;
use std::fmt;

/// Unique 32-byte identifier for an observed bridge operator claim (typically Bitcoin txid).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct ClaimId(pub [u8; 32]);

/// SHA-256 content-addressed digest of an assert/challenge data bundle.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct BundleHash(pub [u8; 32]);

/// Identifier for a specific pre-signed bridge vault graph instance.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct BridgeInstanceId(pub [u8; 32]);

/// Identifier for a bridge operator (32-byte x-only pubkey or operator ID).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct OperatorId(pub [u8; 32]);

/// Explicit error type for watcher, bundle store, ledger, and mBTC bridge checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatcherError {
    InvalidInput(String),
    KeySeparationViolation(&'static str),
    DuplicateClaim(ClaimId),
    UnknownClaim(ClaimId),
    BundleTooLarge {
        size: usize,
        max: usize,
    },
    BundleHashMismatch {
        expected: [u8; 32],
        actual: [u8; 32],
    },
    BundleNotFound(BundleHash),
    RetentionLockActive {
        hash: BundleHash,
        retain_until_ts: u64,
    },
    BudgetExceeded {
        step: &'static str,
        elapsed_secs: u64,
        budget_secs: u64,
    },
    InsufficientRelayPaths {
        have: usize,
        required: usize,
    },
    AllRelayPathsFailed(String),
    InsufficientFloat {
        available_sats: u64,
        needed_sats: u64,
    },
    ArithmeticOverflow(&'static str),
    DisproofRecheckFailed(String),
    HumanConfirmationRequired(ClaimId),
    SignatureError(String),
    ChainTampered {
        seq: u64,
    },
    GracefulExitViolation(String),
    MbtcEligibilityFailed(Vec<String>),
    DuplicateReplay(String),
    SolvencyViolation {
        vault_sats: u64,
        supply_sats: u64,
    },
}

impl fmt::Display for WatcherError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for WatcherError {}

/// Provenance of a pinned assert/challenge data bundle (§3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleProvenance {
    /// Obtained from at least one channel independent of the claiming operator.
    IndependentSource,
    /// Obtained solely from the claiming operator (usable, but publicly marked).
    ClaimantOnly,
}

/// Escalation stage for withheld assert/challenge data (§3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DataEscalationStage {
    Healthy = 0,
    RetryAndWiden = 1,
    PublicDataUnavailable = 2,
    MaintainerBridgeStalenessAlert = 3,
}

/// Lifecycle state of an observed bridge claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimState {
    Observed,
    DataPinned {
        bundle_hash: BundleHash,
        provenance: BundleProvenance,
    },
    DataUnavailable {
        stage: DataEscalationStage,
        missing_detail: String,
    },
    VerifiedClean {
        basis_hash: [u8; 32],
    },
    FraudDetectedPendingRecheck {
        reason: String,
        disproof_hash: [u8; 32],
    },
    DisproofReadyAwaitingHumanConfirm {
        reason: String,
        disproof_hash: [u8; 32],
        window_closed: bool,
    },
    /// Claim is fraudulent for a reason that is not a false Groth16 chunk
    /// (missing/replayed burn, root mismatch, and similar). Not broadcastable.
    ClaimFraudNoChunkDisproof {
        reason: String,
        window_closed: bool,
    },
    DisputeBroadcast {
        disproof_txid: [u8; 32],
        fee_sats: u64,
        bumps: u32,
    },
    DisputeResolved {
        won: bool,
        slash_recovered_sats: u64,
    },
    WindowExpiredUnchallenged,
}

/// Final verification verdict for a claim (§1.1, §3.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimVerdict {
    Clean {
        basis_hash: [u8; 32],
    },
    Fraudulent {
        reason: String,
        first_false_chunk: u32,
    },
    /// Unverifiable is an explicit public verdict — never silently treated as Clean.
    Unverifiable {
        reason: String,
    },
}

/// Independent peg-out burn record observed on Mastercoin/Bitcoin L1 (§1.1 step 3).
///
/// `instance_id` binds the burn to one pre-signed bridge vault graph. A burn
/// recorded for another instance cannot clean-verify a claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PegOutRecord {
    pub burn_txid: [u8; 32],
    pub instance_id: BridgeInstanceId,
    pub property_id: u32,
    pub amount_sats: u64,
    pub btc_destination: String,
    pub l1_height: u64,
    pub confirmations: u64,
}

/// Machine-readable trust disclosure required on every public status output (§2.1, §7.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustDisclosure {
    /// Trust-minimized 1-of-N BitVM2 bridge with explicit disclosure of any deployed council path.
    BitVm2 {
        bridge_name: String,
        setup_signer_count: u16,
        challenge_window_secs: u64,
        /// If present, explicitly warns that this spend path is outside watcher verification.
        security_council_note: Option<String>,
    },
    /// Trust-minimized 1-of-N BitVM3 garbled-circuit bridge.
    BitVm3 {
        bridge_name: String,
        setup_signer_count: u16,
        challenge_window_secs: u64,
        security_council_note: Option<String>,
    },
    /// Custodial BIP-67 m-of-n multisig federation (transitional short-term model).
    FederationMultisig {
        bridge_name: String,
        threshold_m: u16,
        total_n: u16,
        custody_warning: String,
    },
}

impl TrustDisclosure {
    pub fn summary_line(&self) -> String {
        match self {
            TrustDisclosure::BitVm2 {
                bridge_name,
                setup_signer_count,
                challenge_window_secs,
                security_council_note,
            } => {
                let council = security_council_note
                    .as_deref()
                    .unwrap_or("no security council override declared");
                format!(
                    "BitVM2({bridge_name}): trust-minimized 1-of-N ({setup_signer_count} setup signers, {}h window); council={council}",
                    challenge_window_secs / 3600
                )
            }
            TrustDisclosure::BitVm3 {
                bridge_name,
                setup_signer_count,
                challenge_window_secs,
                security_council_note,
            } => {
                let council = security_council_note
                    .as_deref()
                    .unwrap_or("no security council override declared");
                format!(
                    "BitVM3({bridge_name}): trust-minimized 1-of-N ({setup_signer_count} setup signers, {}h window); council={council}",
                    challenge_window_secs / 3600
                )
            }
            TrustDisclosure::FederationMultisig {
                bridge_name,
                threshold_m,
                total_n,
                custody_warning,
            } => {
                format!(
                    "Federation({bridge_name}): CUSTODIAL {threshold_m}-of-{total_n} multisig ({custody_warning})"
                )
            }
        }
    }
}

/// Strictly separated three-class key architecture (§6).
///
/// Compromise of one key class must never compromise the others:
/// 1. `dispute_pubkey`: hot key spending ONLY fee-float outputs (no bond/peg assets).
/// 2. `attestation_pubkey`: signs claim-ledger hash chain & public status (moves no value).
/// 3. `issuer_of_record_pubkey`: bridge-side property issuer key (NEVER held by watcher).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyDomainConfig {
    pub network: Network,
    pub dispute_pubkey: [u8; 32],
    pub attestation_pubkey: [u8; 32],
    pub issuer_of_record_pubkey: [u8; 32],
}

impl KeyDomainConfig {
    pub fn validate(&self) -> Result<(), WatcherError> {
        let zero = [0u8; 32];
        if self.dispute_pubkey == zero {
            return Err(WatcherError::KeySeparationViolation(
                "dispute_pubkey must be non-zero",
            ));
        }
        if self.attestation_pubkey == zero {
            return Err(WatcherError::KeySeparationViolation(
                "attestation_pubkey must be non-zero",
            ));
        }
        if self.issuer_of_record_pubkey == zero {
            return Err(WatcherError::KeySeparationViolation(
                "issuer_of_record_pubkey must be non-zero",
            ));
        }
        if self.dispute_pubkey == self.attestation_pubkey {
            return Err(WatcherError::KeySeparationViolation(
                "dispute_pubkey must be distinct from attestation_pubkey (§6)",
            ));
        }
        if self.dispute_pubkey == self.issuer_of_record_pubkey {
            return Err(WatcherError::KeySeparationViolation(
                "dispute_pubkey must be distinct from issuer_of_record_pubkey (§6)",
            ));
        }
        if self.attestation_pubkey == self.issuer_of_record_pubkey {
            return Err(WatcherError::KeySeparationViolation(
                "attestation_pubkey must be distinct from issuer_of_record_pubkey (§6)",
            ));
        }
        Ok(())
    }
}
