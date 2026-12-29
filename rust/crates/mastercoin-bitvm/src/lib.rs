//! BitVM-style MSC dispute slice for regtest and signet.
//!
//! Script enforces a SHA-256 hash-chain step, CSV timeouts, and role signatures.
//! Lamport one-time signatures bind off-chain state publications. This crate
//! does not verify a SNARK or STARK.
//!
//! Mainnet refusal is exact: `RoleKeys::from_seeds` and `require_test_network`
//! refuse `Network::Mainnet`. Transaction builders do not take a network and
//! will build the same bytes for any keys a caller supplies.

#![forbid(unsafe_code)]

pub mod error;
pub mod hashchain;
pub mod interp;
pub mod lamport;
pub mod machine;
pub mod network;
pub mod opcodes;
pub mod script;
pub mod setup;
pub mod txgraph;
pub mod verify;

pub use error::BitvmError;
pub use hashchain::{
    chain_input, commitments, evaluate_chain, first_false_step, step, MscClaim, CHAIN_LEN,
    MSC_PROPERTY_ID, STATE_COUNT,
};
pub use lamport::{find_equivocation, LamportPublic, LamportSecret, LamportSignature};
pub use machine::{DisputeEvent, DisputeMachine, DisputeState, Settlement};
pub use network::{require_local_rpc, require_test_network};
pub use setup::SetupAuth;
pub use txgraph::{
    build_assert_tx, build_disprove_tx, build_operator_bypass_tx, build_payout_tx, build_recover_tx,
    RoleKeys, VaultGraph, FEE_SATS, T_CHALLENGE, T_RECOVER, VAULT_VALUE_SATS,
};
pub use verify::verify_p2wsh_spend;
