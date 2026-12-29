//! `mastercoin-rail-router` — Trustless multi-rail wallet identity and any-to-any
//! Exact-Output RFQ intent router.
//!
//! One Mastercoin master seed derives shielded `msc1...` receive material **and**
//! native external-rail receive material (Bitcoin, Lightning, Monero, Ethereum,
//! Aleo, Solana). Users hold native assets on native rails. Conversion is an
//! atomic or bonded-solver settlement, never a custodial wrapped IOU.
//!
//! This crate is Lane 2 (non-consensus): it does not change Omni Core parsing,
//! validation, or state.

#![forbid(unsafe_code)]

pub mod addr;
pub mod consolidate;
pub mod error;
pub mod hash;
pub mod identity;
pub mod policy;
pub mod rail;
pub mod rfq;
pub mod settlement;

pub use consolidate::{
    plan_consolidation, quote_target_fee, ConsolidationLeg, ConsolidationLimits, ConsolidationPlan,
    ConsolidationQuote, ConsolidationTarget, DestinationBinding, Holding, HoldingAccess, LegAction,
    LegEvidence, LegExecState, Network, PartialResult, PlanExecution, PlanRequest, SkipReason,
    MAX_HOLDINGS, MAX_QUOTES, MAX_WALLET_ID_LEN, MSC_PROPERTY_ID,
};
pub use error::RouterError;
pub use identity::{
    descriptor_receive_address, MultiRailKeyDeriver, ProfileRailEntry, RailKeyMaterial,
    ReferenceKeyDeriver, UniversalPaymentProfile,
};
pub use policy::{
    InboundEvent, OutboundRequest, PolicyEngine, PolicyRule, ReceivePolicy, RoutingDecision,
    SettlementMode,
};
pub use rail::{
    fee_amount, is_custodial_wrapped_symbol, required_bond, AssetId, Rail, RailAddress,
    MAX_ADDRESS_LEN, MAX_SYMBOL_LEN,
};
pub use rfq::{select_best_quote, QuoteBook, QuoteRequest, SolverQuote};
pub use settlement::{
    IntentDirection, SettlementBook, SettlementIntent, SettlementOpen, SettlementState,
};
