use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    InvalidHex(String),
    InvalidBase58(String),
    InvalidChecksum,
    InvalidAddress(String),
    InvalidPayload(String),
    PayloadTooLarge { size: usize, max: usize },
    InvalidTransaction(String),
    InvalidScript(String),
    UnexpectedEof,
    UnsupportedNetwork(String),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::InvalidHex(s) => write!(f, "invalid hex: {}", s),
            WireError::InvalidBase58(s) => write!(f, "invalid base58: {}", s),
            WireError::InvalidChecksum => write!(f, "invalid base58check checksum"),
            WireError::InvalidAddress(s) => write!(f, "invalid address: {}", s),
            WireError::InvalidPayload(s) => write!(f, "invalid omni payload: {}", s),
            WireError::PayloadTooLarge { size, max } => {
                write!(f, "payload size {} exceeds relay limit {}", size, max)
            }
            WireError::InvalidTransaction(s) => write!(f, "invalid transaction: {}", s),
            WireError::InvalidScript(s) => write!(f, "invalid script: {}", s),
            WireError::UnexpectedEof => write!(f, "unexpected end of input"),
            WireError::UnsupportedNetwork(s) => write!(f, "unsupported network: {}", s),
        }
    }
}

impl std::error::Error for WireError {}
