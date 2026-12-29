//! Fail-closed error type for the BitVM dispute slice.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BitvmError {
    InvalidInput(String),
    Script(String),
    Network(String),
    Sighash(String),
    Crypto(String),
}

impl fmt::Display for BitvmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(s)
            | Self::Script(s)
            | Self::Network(s)
            | Self::Sighash(s)
            | Self::Crypto(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for BitvmError {}

impl From<mastercoin_wire::WireError> for BitvmError {
    fn from(e: mastercoin_wire::WireError) -> Self {
        Self::InvalidInput(e.to_string())
    }
}
