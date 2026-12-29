//! Fail-closed error types for the rail router. Library code never panics.

use core::fmt;

/// Router failure. Every public fallible API returns this type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouterError {
    InvalidSeed,
    InvalidAddress { rail: String, reason: String },
    CustodialWrappedAsset { symbol: String },
    InvalidAsset { reason: String },
    DerivationFailed { reason: String },
    PolicyRejected { reason: String },
    QuoteExpired,
    QuoteNotYetValid,
    UnderCollateralized { required: u128, provided: u128 },
    FeeTooHigh { max_bps: u32, provided: u32 },
    ReplayDetected { kind: String },
    Overflow,
    InvalidAmount { reason: String },
    InvalidStateTransition { from: String, to: String },
    ProofMismatch,
    DuplicateFill,
    SettlementModeNotAllowed,
    EmptyQuoteBook,
    OutputMismatch { expected: u128, provided: u128 },
    CanonicalEncoding { reason: String },
    BoundsViolation { reason: String },
    UnknownQuote,
    UnknownIntent,
}

impl fmt::Display for RouterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSeed => write!(f, "master seed must be 32 or 64 bytes"),
            Self::InvalidAddress { rail, reason } => {
                write!(f, "invalid {rail} address: {reason}")
            }
            Self::CustodialWrappedAsset { symbol } => {
                write!(f, "custodial wrapped asset rejected: {symbol}")
            }
            Self::InvalidAsset { reason } => write!(f, "invalid asset: {reason}"),
            Self::DerivationFailed { reason } => write!(f, "key derivation failed: {reason}"),
            Self::PolicyRejected { reason } => write!(f, "policy rejected: {reason}"),
            Self::QuoteExpired => write!(f, "quote expired"),
            Self::QuoteNotYetValid => write!(f, "quote is not yet valid"),
            Self::UnderCollateralized { required, provided } => {
                write!(
                    f,
                    "solver bond {provided} is below required coverage {required}"
                )
            }
            Self::FeeTooHigh { max_bps, provided } => {
                write!(f, "fee {provided} bps exceeds max {max_bps} bps")
            }
            Self::ReplayDetected { kind } => write!(f, "replay detected: {kind}"),
            Self::Overflow => write!(f, "integer overflow in accounting"),
            Self::InvalidAmount { reason } => write!(f, "invalid amount: {reason}"),
            Self::InvalidStateTransition { from, to } => {
                write!(f, "illegal settlement transition {from} -> {to}")
            }
            Self::ProofMismatch => write!(f, "delivery proof or preimage hash mismatch"),
            Self::DuplicateFill => write!(f, "intent already filled or closed"),
            Self::SettlementModeNotAllowed => write!(f, "settlement mode not allowed by policy"),
            Self::EmptyQuoteBook => write!(f, "no acceptable quote in book"),
            Self::OutputMismatch { expected, provided } => {
                write!(
                    f,
                    "exact-output mismatch: expected {expected}, got {provided}"
                )
            }
            Self::CanonicalEncoding { reason } => write!(f, "canonical encoding error: {reason}"),
            Self::BoundsViolation { reason } => write!(f, "bounds violation: {reason}"),
            Self::UnknownQuote => write!(f, "unknown quote id"),
            Self::UnknownIntent => write!(f, "unknown settlement intent"),
        }
    }
}

impl std::error::Error for RouterError {}
