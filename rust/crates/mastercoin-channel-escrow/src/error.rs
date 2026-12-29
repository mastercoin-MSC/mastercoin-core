//! Fail-closed error types for the arbiter registry and channel escrow.

use std::fmt;

/// Errors returned by registry, escrow, PSBT, and coordinator operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelEscrowError {
    InvalidPubkey(String),
    InvalidSignature(String),
    InvalidAttestation(String),
    ArbiterRevoked,
    SuretyExpired {
        now_unix: u64,
        valid_until_unix: u64,
    },
    SuretyNotYetValid {
        now_unix: u64,
        valid_from_unix: u64,
    },
    UnderBonded {
        escrow_value: u64,
        bond_ceiling: u64,
    },
    AggregateExposureExceeded {
        requested: u64,
        reserved: u64,
        bond_ceiling: u64,
    },
    TimeoutNotInFuture {
        now_unix: u64,
        timeout_unix: u64,
    },
    UntrustedInsurer,
    DuplicateEscrowId,
    OlderAttestationRejected,
    RoleCollision(&'static str),
    InvalidAmount,
    InvalidStateTransition {
        from: &'static str,
        event: &'static str,
    },
    UnauthorizedArbiterRuling,
    UnauthorizedParty,
    DoubleSettlementReplay,
    ReplayNonce,
    OmniMainnetTaprootRefused,
    InvalidCommand(String),
    InvalidPsbt(String),
    Policy(String),
}

impl fmt::Display for ChannelEscrowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChannelEscrowError::InvalidPubkey(msg) => write!(f, "invalid pubkey: {msg}"),
            ChannelEscrowError::InvalidSignature(msg) => write!(f, "invalid signature: {msg}"),
            ChannelEscrowError::InvalidAttestation(msg) => {
                write!(f, "invalid surety attestation: {msg}")
            }
            ChannelEscrowError::ArbiterRevoked => write!(f, "arbiter is revoked"),
            ChannelEscrowError::SuretyExpired {
                now_unix,
                valid_until_unix,
            } => write!(
                f,
                "surety expired: now {now_unix} is not before valid_until {valid_until_unix}"
            ),
            ChannelEscrowError::SuretyNotYetValid {
                now_unix,
                valid_from_unix,
            } => write!(
                f,
                "surety not yet valid: now {now_unix} is before valid_from {valid_from_unix}"
            ),
            ChannelEscrowError::UnderBonded {
                escrow_value,
                bond_ceiling,
            } => write!(
                f,
                "under-bonded arbiter: escrow value {escrow_value} exceeds bond ceiling {bond_ceiling}"
            ),
            ChannelEscrowError::AggregateExposureExceeded {
                requested,
                reserved,
                bond_ceiling,
            } => write!(
                f,
                "aggregate surety exposure exceeded: reserved {reserved} + requested {requested} > ceiling {bond_ceiling}"
            ),
            ChannelEscrowError::TimeoutNotInFuture {
                now_unix,
                timeout_unix,
            } => write!(
                f,
                "timeout_unix {timeout_unix} must be strictly after now {now_unix}"
            ),
            ChannelEscrowError::UntrustedInsurer => {
                write!(f, "insurer pubkey is not in the registry trusted set")
            }
            ChannelEscrowError::DuplicateEscrowId => {
                write!(f, "escrow_id is already registered")
            }
            ChannelEscrowError::OlderAttestationRejected => {
                write!(f, "cannot replace a live profile with an older attestation")
            }
            ChannelEscrowError::RoleCollision(role) => {
                write!(f, "role key collision: {role}")
            }
            ChannelEscrowError::InvalidAmount => write!(f, "escrow amount must be > 0"),
            ChannelEscrowError::InvalidStateTransition { from, event } => {
                write!(f, "invalid transition: cannot {event} from {from}")
            }
            ChannelEscrowError::UnauthorizedArbiterRuling => {
                write!(f, "arbiter ruling requires an open dispute")
            }
            ChannelEscrowError::UnauthorizedParty => write!(f, "party is not authorized"),
            ChannelEscrowError::DoubleSettlementReplay => {
                write!(f, "double-settlement replay rejected")
            }
            ChannelEscrowError::ReplayNonce => write!(f, "settlement nonce already used"),
            ChannelEscrowError::OmniMainnetTaprootRefused => write!(
                f,
                "Omni mainnet Class C refuses P2TR escrow funding; use P2SH 2-of-3 until WITNESS_V1"
            ),
            ChannelEscrowError::InvalidCommand(msg) => write!(f, "invalid command: {msg}"),
            ChannelEscrowError::InvalidPsbt(msg) => write!(f, "invalid PSBT: {msg}"),
            ChannelEscrowError::Policy(msg) => write!(f, "policy check failed: {msg}"),
        }
    }
}

impl std::error::Error for ChannelEscrowError {}

pub type Result<T> = std::result::Result<T, ChannelEscrowError>;
