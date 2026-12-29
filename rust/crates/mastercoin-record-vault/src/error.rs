//! Fail-closed error taxonomy for Record Vault v1.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordVaultError {
    InvalidInput(String),
    InvalidSignature(String),
    Crypto(String),
    LegalHoldActive { hold_id: String },
    Expired { now_unix: u64, expires_at_unix: u64 },
    Revoked(String),
    OutOfScope(String),
    Replay(String),
    QuotaExceeded { quota: u32, redemption_index: u32 },
}

impl fmt::Display for RecordVaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(m) => write!(f, "deny/invalid_input: {m}"),
            Self::InvalidSignature(m) => write!(f, "deny/invalid_signature: {m}"),
            Self::Crypto(m) => write!(f, "deny/crypto: {m}"),
            Self::LegalHoldActive { hold_id } => {
                write!(
                    f,
                    "deny/legal_hold_active: operation blocked by hold '{hold_id}'"
                )
            }
            Self::Expired {
                now_unix,
                expires_at_unix,
            } => write!(
                f,
                "deny/expired: now_unix ({now_unix}) > expires_at_unix ({expires_at_unix})"
            ),
            Self::Revoked(m) => write!(f, "deny/revoked: {m}"),
            Self::OutOfScope(m) => write!(f, "deny/out_of_scope: {m}"),
            Self::Replay(m) => write!(f, "deny/replay: {m}"),
            Self::QuotaExceeded {
                quota,
                redemption_index,
            } => write!(
                f,
                "deny/quota_exceeded: redemption_index {redemption_index} >= quota {quota}"
            ),
        }
    }
}

impl std::error::Error for RecordVaultError {}

pub type Result<T> = std::result::Result<T, RecordVaultError>;
