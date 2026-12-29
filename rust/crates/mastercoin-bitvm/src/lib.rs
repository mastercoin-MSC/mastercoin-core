//! BitVM-style MSC dispute slice for regtest and signet.
//!
//! Setup pre-signs the graph from Lamport public hashes and the committed
//! ADD operands before a claim exists. Assert publishes the one-time openings
//! of the claimed sum. Payout is optimistic. Disprove reopens those bits in
//! Script and checks one ADD step against the setup operands.
//!
//! Mainnet refusal is exact: `RoleKeys::from_seeds` and `require_test_network`
//! refuse `Network::Mainnet`. Transaction builders do not take a network.

#![forbid(unsafe_code)]

pub mod addclaim;
pub mod error;
pub mod interp;
pub mod lamport;
pub mod machine;
pub mod network;
pub mod opcodes;
pub mod script;
pub mod setup;
pub mod txgraph;
pub mod verify;

pub use addclaim::{AddClaim, BoundOperands, CLAIM_BITS, MSC_PROPERTY_ID};
pub use error::BitvmError;
pub use lamport::{find_equivocation, LamportPublic, LamportSecret, LamportSignature};
pub use machine::{DisputeEvent, DisputeMachine, DisputeState, Settlement};
pub use network::{require_local_rpc, require_test_network};
pub use script::script_op_count;
pub use setup::{SetupCommittee, MAX_SETUP_COMMITTEE, SETUP_N};
pub use txgraph::{
    build_assert_tx, build_disprove_tx, build_operator_bypass_tx, build_payout_tx,
    build_recover_tx, open_claim, RoleKeys, VaultGraph, FEE_SATS, T_CHALLENGE, T_RECOVER,
    VAULT_VALUE_SATS,
};
pub use verify::verify_p2wsh_spend;
