//! Mastercoin Record Vault v1 (`mastercoin-record-vault/v1`).
//!
//! Non-consensus L2 modules:
//! - P2P encrypted record/title bundle transfer with a fail-closed legal-hold fence
//! - Permissioned AI agent read capability tokens
//! - Non-security brand loyalty / perks passes
//!
//! Zero external `crates.io` dependencies. Zero L1 consensus changes.
//! Property ID 1 is MSC.

pub mod agent;
pub mod api;
pub mod bundle;
pub mod crypto;
pub mod error;
pub mod json;
pub mod loyalty;

pub use agent::{
    grant_agent_read, revoke_agent_read, verify_agent_claim, AgentCapability, AgentRevocation,
};
pub use api::dispatch_json;
pub use bundle::{
    burn_record_bundle, create_record_bundle, delete_record_bundle, open_record_bundle,
    place_legal_hold, transfer_record_bundle, verify_record_bundle_transfer, LegalHoldAttestation,
    LegalHoldRelease, RecordBundle, RecordField, TransferProof, VaultRecord,
};
pub use crypto::DCAN_PROFILE;
pub use error::RecordVaultError;
pub use loyalty::{
    issue_loyalty_pass, prepare_perk_redemption, redeem_perk, verify_loyalty_pass, LoyaltyPass,
    PerkLedger, PerkRedemption,
};

#[cfg(test)]
mod tests;
