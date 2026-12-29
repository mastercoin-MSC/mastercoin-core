//! Certified & insured arbiter registry and non-custodial chat-channel
//! 2-of-3 Taproot/PSBT escrow.
//!
//! Lane 2, non-consensus. The coordinator never holds private keys or custody
//! of funds. See `doc/mastercoin/ARBITER-SURETY-CHANNEL-ESCROW-SPEC.md`.

#![forbid(unsafe_code)]

pub mod action;
pub mod arbiter;
pub mod bot;
pub mod codec;
pub mod error;
pub mod escrow;
pub mod psbt;
pub mod taproot;

pub use action::{
    SignedAction, ACTION_DISPUTE, ACTION_FUND, ACTION_MILESTONE, ACTION_REFUND, ACTION_RELEASE,
    ACTION_RULE,
};
pub use arbiter::{
    issue_profile, verify_arbiter_eligible, ArbiterRegistry, ArbiterRevocation,
    ArbiterSuretyProfile, BondClaim, BondClaimReason, EquivocationEvidence, SuretyAttestation,
    ARBITER_PROFILE_DOMAIN, ARBITER_REVOCATION_DOMAIN, BOND_CLAIM_DOMAIN, MAX_ARBITER_FEE_BPS,
    SURETY_ATTESTATION_DOMAIN,
};
pub use bot::{
    parse_command, ChannelCommand, ChannelCoordinator, ChannelTransport, CoordinatorPayload,
    MockTransport, MAX_COMMAND_BYTES,
};
pub use error::{ChannelEscrowError, Result};
pub use escrow::{
    reject_ineligible_profile, ChannelEscrow, ChannelEscrowState, ChannelEscrowTerms,
    RulingOutcome, DEFAULT_SETTLEMENT_FEE_SATS, MAX_MILESTONES, MAX_PAYOUT_SCRIPT_LEN,
};
pub use psbt::{build_unsigned_escrow_psbt, psbt_is_unsigned_and_secret_free, UnsignedEscrowPsbt};
pub use taproot::{TapLeafKind, TaprootEscrowLock, TAPROOT_NUMS_INTERNAL_XONLY};
