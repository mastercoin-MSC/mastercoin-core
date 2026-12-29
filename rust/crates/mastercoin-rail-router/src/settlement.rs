//! Full-duplex settlement state machine.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::RouterError;
use crate::hash::{ct_eq_32, sha256};
use crate::policy::SettlementMode;
use crate::rail::{required_bond, AssetId, RailAddress};
use crate::rfq::SolverQuote;

/// Settlement lifecycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettlementState {
    Quoted,
    InputLocked,
    OutputDelivered,
    Finalized,
    Expired,
    Refunded,
    Defaulted,
    SolverSlashed,
}

impl SettlementState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Quoted => "Quoted",
            Self::InputLocked => "InputLocked",
            Self::OutputDelivered => "OutputDelivered",
            Self::Finalized => "Finalized",
            Self::Expired => "Expired",
            Self::Refunded => "Refunded",
            Self::Defaulted => "Defaulted",
            Self::SolverSlashed => "SolverSlashed",
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Finalized | Self::Refunded)
    }
}

/// Direction of the user's intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntentDirection {
    Inbound,
    Outbound,
}

/// Parameters used to open a settlement intent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettlementOpen {
    pub direction: IntentDirection,
    pub quote: SolverQuote,
    pub request: crate::rfq::QuoteRequest,
    pub source_asset: AssetId,
    pub target_asset: AssetId,
    pub destination: RailAddress,
    pub preimage: Vec<u8>,
    pub delivery_timeout_secs: u64,
    pub trustless_only: bool,
    pub now_unix: u64,
}

/// One any-to-any settlement intent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettlementIntent {
    pub intent_id: [u8; 32],
    pub direction: IntentDirection,
    pub quote: SolverQuote,
    pub source_asset: AssetId,
    pub target_asset: AssetId,
    pub destination: RailAddress,
    pub expected_proof_hash: [u8; 32],
    pub state: SettlementState,
    pub input_locked_at: Option<u64>,
    pub delivery_timeout_secs: u64,
    pub slashed_amount: u128,
}

impl SettlementIntent {
    /// Open an intent from an accepted quote. Bond coverage is re-checked.
    pub fn open(params: SettlementOpen) -> Result<Self, RouterError> {
        params
            .quote
            .validate_against(&params.request, params.now_unix)?;
        if params.source_asset != params.request.source_asset
            || params.target_asset != params.request.target_asset
            || params.destination != params.request.destination
        {
            return Err(RouterError::PolicyRejected {
                reason: "settlement assets and destination must match the quote request"
                    .to_string(),
            });
        }
        if params.trustless_only != params.request.trustless_only {
            return Err(RouterError::PolicyRejected {
                reason: "settlement trustless_only must match the quote request".to_string(),
            });
        }
        params.source_asset.validate(params.trustless_only)?;
        params.target_asset.validate(params.trustless_only)?;
        params.destination.validate(params.trustless_only)?;
        if params.destination.rail != params.target_asset.rail {
            return Err(RouterError::PolicyRejected {
                reason: "settlement destination rail mismatch".to_string(),
            });
        }
        if params.quote.output_amount == 0 || params.quote.input_amount == 0 {
            return Err(RouterError::InvalidAmount {
                reason: "settlement amounts must be > 0".to_string(),
            });
        }
        if params.quote.settlement_mode == SettlementMode::BondedSolverRfq {
            let need = required_bond(params.quote.output_amount)?;
            if params.quote.solver_bond_amount < need {
                return Err(RouterError::UnderCollateralized {
                    required: need,
                    provided: params.quote.solver_bond_amount,
                });
            }
        }
        if params.delivery_timeout_secs == 0 {
            return Err(RouterError::BoundsViolation {
                reason: "delivery_timeout_secs must be > 0".to_string(),
            });
        }
        if params.preimage.is_empty() {
            return Err(RouterError::ProofMismatch);
        }
        if params.quote.expires_at <= params.quote.created_at {
            return Err(RouterError::BoundsViolation {
                reason: "quote expires_at must be after created_at".to_string(),
            });
        }
        if params.now_unix < params.quote.created_at {
            return Err(RouterError::QuoteNotYetValid);
        }
        if params.now_unix >= params.quote.expires_at {
            return Err(RouterError::QuoteExpired);
        }
        if params.quote.solver_id.is_empty() || params.quote.solver_id.len() > 128 {
            return Err(RouterError::PolicyRejected {
                reason: "solver_id length out of range".to_string(),
            });
        }
        if params.quote.fee_bps > 10_000 {
            return Err(RouterError::FeeTooHigh {
                max_bps: 10_000,
                provided: params.quote.fee_bps,
            });
        }
        if params.quote.quote_id != params.quote.compute_quote_id() {
            return Err(RouterError::PolicyRejected {
                reason: "quote_id does not match canonical quote terms".to_string(),
            });
        }
        if params.destination.rail != params.target_asset.rail {
            return Err(RouterError::PolicyRejected {
                reason: "settlement destination rail mismatch".to_string(),
            });
        }
        let _ = crate::rail::fee_amount(params.quote.input_amount, params.quote.fee_bps)?;
        let expected_proof_hash = sha256(&params.preimage);
        let intent_id = compute_intent_id(&params.quote, &params.destination, params.direction);
        Ok(Self {
            intent_id,
            direction: params.direction,
            quote: params.quote,
            source_asset: params.source_asset,
            target_asset: params.target_asset,
            destination: params.destination,
            expected_proof_hash,
            state: SettlementState::Quoted,
            input_locked_at: None,
            delivery_timeout_secs: params.delivery_timeout_secs,
            slashed_amount: 0,
        })
    }

    fn transition(&mut self, to: SettlementState) -> Result<(), RouterError> {
        if self.state.is_terminal() {
            return Err(RouterError::DuplicateFill);
        }
        let ok = matches!(
            (self.state, to),
            (SettlementState::Quoted, SettlementState::InputLocked)
                | (SettlementState::Quoted, SettlementState::Expired)
                | (
                    SettlementState::InputLocked,
                    SettlementState::OutputDelivered
                )
                | (SettlementState::InputLocked, SettlementState::Defaulted)
                | (SettlementState::OutputDelivered, SettlementState::Finalized)
                | (SettlementState::Expired, SettlementState::Refunded)
                | (SettlementState::Defaulted, SettlementState::SolverSlashed)
                | (SettlementState::Defaulted, SettlementState::Refunded)
                | (SettlementState::SolverSlashed, SettlementState::Refunded)
        );
        if !ok {
            return Err(RouterError::InvalidStateTransition {
                from: self.state.as_str().to_string(),
                to: to.as_str().to_string(),
            });
        }
        self.state = to;
        Ok(())
    }

    /// `Quoted -> InputLocked`. Quote must be valid at `now_unix`.
    pub fn lock_input(&mut self, now_unix: u64) -> Result<(), RouterError> {
        if now_unix < self.quote.created_at {
            return Err(RouterError::QuoteNotYetValid);
        }
        if now_unix >= self.quote.expires_at {
            return Err(RouterError::QuoteExpired);
        }
        self.transition(SettlementState::InputLocked)?;
        self.input_locked_at = Some(now_unix);
        Ok(())
    }

    /// `Quoted -> Expired` when the quote dies before input lock.
    pub fn expire_quote(&mut self, now_unix: u64) -> Result<(), RouterError> {
        if now_unix < self.quote.expires_at {
            return Err(RouterError::PolicyRejected {
                reason: "quote has not yet expired".to_string(),
            });
        }
        self.transition(SettlementState::Expired)
    }

    /// `InputLocked -> OutputDelivered` after hash-lock verification.
    pub fn deliver_output(&mut self, preimage: &[u8], now_unix: u64) -> Result<(), RouterError> {
        if let Some(locked_at) = self.input_locked_at {
            let deadline = locked_at
                .checked_add(self.delivery_timeout_secs)
                .ok_or(RouterError::Overflow)?;
            if now_unix >= deadline {
                return Err(RouterError::QuoteExpired);
            }
        }
        let got = sha256(preimage);
        if !ct_eq_32(&got, &self.expected_proof_hash) {
            return Err(RouterError::ProofMismatch);
        }
        self.transition(SettlementState::OutputDelivered)
    }

    /// `OutputDelivered -> Finalized`.
    pub fn finalize(&mut self) -> Result<(), RouterError> {
        self.transition(SettlementState::Finalized)
    }

    /// Reject a caller-built `Finalized` intent that did not come from this
    /// state machine. `preimage` must open the stored delivery hash.
    pub fn verify_finalized_path(&self, preimage: &[u8]) -> Result<(), RouterError> {
        if self.state != SettlementState::Finalized {
            return Err(RouterError::PolicyRejected {
                reason: "settlement is not finalized".to_string(),
            });
        }
        if preimage.is_empty()
            || self.intent_id == [0u8; 32]
            || self.quote.quote_id == [0u8; 32]
            || self.expected_proof_hash == [0u8; 32]
        {
            return Err(RouterError::ProofMismatch);
        }
        if self.input_locked_at.is_none() {
            return Err(RouterError::PolicyRejected {
                reason: "finalized settlement is missing the input lock".to_string(),
            });
        }
        if self.quote.quote_id != self.quote.compute_quote_id() {
            return Err(RouterError::PolicyRejected {
                reason: "quote_id does not match canonical quote terms".to_string(),
            });
        }
        let intent_id = compute_intent_id(&self.quote, &self.destination, self.direction);
        if !ct_eq_32(&intent_id, &self.intent_id) {
            return Err(RouterError::ProofMismatch);
        }
        let proof = sha256(preimage);
        if !ct_eq_32(&proof, &self.expected_proof_hash) {
            return Err(RouterError::ProofMismatch);
        }
        Ok(())
    }

    /// Refund the user's input after expiry or a post-lock timeout.
    /// Bonded RFQ defaults must slash before refund.
    pub fn refund(&mut self) -> Result<(), RouterError> {
        if self.state == SettlementState::Defaulted
            && self.quote.settlement_mode == SettlementMode::BondedSolverRfq
        {
            return Err(RouterError::PolicyRejected {
                reason: "bonded RFQ default must slash the solver bond before refund".to_string(),
            });
        }
        self.transition(SettlementState::Refunded)
    }

    /// `InputLocked -> Defaulted` after the delivery timeout.
    pub fn mark_default(&mut self, now_unix: u64) -> Result<(), RouterError> {
        let locked_at = self
            .input_locked_at
            .ok_or(RouterError::InvalidStateTransition {
                from: self.state.as_str().to_string(),
                to: SettlementState::Defaulted.as_str().to_string(),
            })?;
        let deadline = locked_at
            .checked_add(self.delivery_timeout_secs)
            .ok_or(RouterError::Overflow)?;
        if now_unix < deadline {
            return Err(RouterError::PolicyRejected {
                reason: "delivery timeout has not elapsed".to_string(),
            });
        }
        self.transition(SettlementState::Defaulted)
    }

    /// `Defaulted -> SolverSlashed`. Bond is accounted once. Bonded RFQ only.
    pub fn slash_solver(&mut self) -> Result<u128, RouterError> {
        if self.quote.settlement_mode != SettlementMode::BondedSolverRfq {
            return Err(RouterError::PolicyRejected {
                reason: "atomic modes refund the locked input; they do not slash a solver bond"
                    .to_string(),
            });
        }
        self.transition(SettlementState::SolverSlashed)?;
        self.slashed_amount = self.quote.solver_bond_amount;
        Ok(self.slashed_amount)
    }
}

fn compute_intent_id(
    quote: &SolverQuote,
    destination: &RailAddress,
    direction: IntentDirection,
) -> [u8; 32] {
    let mut pre = Vec::new();
    pre.extend_from_slice(b"Mastercoin:RailRouter:intent:v1");
    pre.extend_from_slice(&quote.quote_id);
    pre.push(destination.rail.tag());
    pre.extend_from_slice(&destination.rail.custom_id().to_be_bytes());
    pre.extend_from_slice(&(destination.value.len() as u32).to_be_bytes());
    pre.extend_from_slice(destination.value.as_bytes());
    pre.push(match direction {
        IntentDirection::Inbound => 1,
        IntentDirection::Outbound => 2,
    });
    sha256(&pre)
}

/// In-memory intent registry with replay / double-fill protection.
#[derive(Clone, Debug, Default)]
pub struct SettlementBook {
    intents: BTreeMap<[u8; 32], SettlementIntent>,
    spent_intents: BTreeSet<[u8; 32]>,
    used_quote_ids: BTreeSet<[u8; 32]>,
    used_nonces: BTreeSet<[u8; 32]>,
}

impl SettlementBook {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, intent: SettlementIntent) -> Result<[u8; 32], RouterError> {
        if self.intents.contains_key(&intent.intent_id)
            || self.spent_intents.contains(&intent.intent_id)
        {
            return Err(RouterError::ReplayDetected {
                kind: "intent_id".to_string(),
            });
        }
        if self.used_quote_ids.contains(&intent.quote.quote_id) {
            return Err(RouterError::ReplayDetected {
                kind: "quote_id".to_string(),
            });
        }
        if self.used_nonces.contains(&intent.quote.nonce) {
            return Err(RouterError::ReplayDetected {
                kind: "nonce".to_string(),
            });
        }
        let id = intent.intent_id;
        self.used_quote_ids.insert(intent.quote.quote_id);
        self.used_nonces.insert(intent.quote.nonce);
        self.intents.insert(id, intent);
        Ok(id)
    }

    pub fn get_mut(&mut self, id: &[u8; 32]) -> Result<&mut SettlementIntent, RouterError> {
        self.intents.get_mut(id).ok_or(RouterError::UnknownIntent)
    }

    pub fn get(&self, id: &[u8; 32]) -> Result<&SettlementIntent, RouterError> {
        self.intents.get(id).ok_or(RouterError::UnknownIntent)
    }

    /// Close a terminal intent so the id cannot be reused.
    pub fn close_if_terminal(&mut self, id: &[u8; 32]) -> Result<(), RouterError> {
        let state = self.get(id)?.state;
        if !state.is_terminal() {
            return Err(RouterError::InvalidStateTransition {
                from: state.as_str().to_string(),
                to: "closed".to_string(),
            });
        }
        if !self.spent_intents.insert(*id) {
            return Err(RouterError::ReplayDetected {
                kind: "intent close".to_string(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rail::Rail;
    use crate::rfq::SolverQuote;

    fn dest_xmr() -> RailAddress {
        RailAddress::parse(
            Rail::Monero,
            crate::addr::encode_monero_address(0x2a, &[0x11; 32], &[0x22; 32]),
            true,
        )
        .unwrap()
    }

    fn request(
        source: AssetId,
        target: AssetId,
        dest: RailAddress,
        mode: SettlementMode,
        trustless_only: bool,
    ) -> crate::rfq::QuoteRequest {
        let mut req = crate::rfq::QuoteRequest {
            request_id: [0u8; 32],
            source_asset: source,
            target_asset: target,
            output_amount: 100,
            destination: dest,
            max_fee_bps: 50,
            max_quote_ttl_secs: 120,
            allowed_modes: vec![mode],
            created_at: 10,
            trustless_only,
        };
        req.request_id = req.compute_request_id();
        req
    }

    fn quote(req: &crate::rfq::QuoteRequest, mode: SettlementMode, bond: u128) -> SolverQuote {
        let mut q = SolverQuote {
            quote_id: [0u8; 32],
            request_id: req.request_id,
            solver_id: "solver-a".to_string(),
            input_amount: 200,
            output_amount: 100,
            fee_bps: 10,
            created_at: 10,
            expires_at: 100,
            settlement_mode: mode,
            solver_bond_amount: bond,
            nonce: [9u8; 32],
        };
        q.quote_id = q.compute_quote_id();
        q
    }

    fn btc_dest() -> RailAddress {
        RailAddress::parse(
            Rail::BitcoinL1,
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            true,
        )
        .unwrap()
    }

    fn open_xmr_btc(
        mode: SettlementMode,
        bond: u128,
        preimage: &[u8],
        timeout: u64,
    ) -> SettlementIntent {
        let source = AssetId::new(Rail::Monero, "XMR", true).unwrap();
        let target = AssetId::new(Rail::BitcoinL1, "BTC", true).unwrap();
        let dest = btc_dest();
        let req = request(source.clone(), target.clone(), dest.clone(), mode, true);
        let q = quote(&req, mode, bond);
        SettlementIntent::open(SettlementOpen {
            direction: IntentDirection::Outbound,
            quote: q,
            request: req,
            source_asset: source,
            target_asset: target,
            destination: dest,
            preimage: preimage.to_vec(),
            delivery_timeout_secs: timeout,
            trustless_only: true,
            now_unix: 20,
        })
        .unwrap()
    }

    #[test]
    fn happy_path_and_illegal_skip() {
        let mut intent = open_xmr_btc(SettlementMode::DirectAtomic, 0, b"preimage-1", 30);
        assert!(intent.finalize().is_err());
        intent.lock_input(20).unwrap();
        assert!(intent.deliver_output(b"wrong", 21).is_err());
        intent.deliver_output(b"preimage-1", 21).unwrap();
        intent.finalize().unwrap();
        assert!(intent.finalize().is_err());
    }

    #[test]
    fn bonded_default_slash_once() {
        let need = required_bond(100).unwrap();
        let source = AssetId::new(Rail::Aleo, "USDCx", false).unwrap();
        let target = AssetId::new(Rail::Monero, "XMR", true).unwrap();
        let dest = dest_xmr();
        let req = request(
            source.clone(),
            target.clone(),
            dest.clone(),
            SettlementMode::BondedSolverRfq,
            false,
        );
        let q = quote(&req, SettlementMode::BondedSolverRfq, need);
        let mut intent = SettlementIntent::open(SettlementOpen {
            direction: IntentDirection::Inbound,
            quote: q,
            request: req,
            source_asset: source,
            target_asset: target,
            destination: dest,
            preimage: b"preimage-2".to_vec(),
            delivery_timeout_secs: 10,
            trustless_only: false,
            now_unix: 20,
        })
        .unwrap();
        intent.lock_input(20).unwrap();
        assert!(intent.mark_default(25).is_err());
        intent.mark_default(30).unwrap();
        assert!(intent.refund().is_err());
        assert_eq!(intent.slash_solver().unwrap(), need);
        assert!(intent.slash_solver().is_err());
        intent.refund().unwrap();
        assert_eq!(intent.state, SettlementState::Refunded);
    }

    #[test]
    fn atomic_timeout_refunds_locked_input() {
        let mut intent = open_xmr_btc(SettlementMode::DirectAtomic, 0, b"preimage-atomic", 10);
        assert!(intent.lock_input(9).is_err());
        intent.lock_input(20).unwrap();
        intent.mark_default(30).unwrap();
        assert!(intent.slash_solver().is_err());
        intent.refund().unwrap();
        assert_eq!(intent.state, SettlementState::Refunded);
    }

    #[test]
    fn open_rejects_expired_tampered_terms_and_rail_mismatch() {
        let source = AssetId::new(Rail::Monero, "XMR", true).unwrap();
        let target = AssetId::new(Rail::BitcoinL1, "BTC", true).unwrap();
        let dest = btc_dest();
        let req = request(
            source.clone(),
            target.clone(),
            dest.clone(),
            SettlementMode::DirectAtomic,
            true,
        );
        let q = quote(&req, SettlementMode::DirectAtomic, 0);
        let base = SettlementOpen {
            direction: IntentDirection::Outbound,
            quote: q.clone(),
            request: req,
            source_asset: source,
            target_asset: target,
            destination: dest.clone(),
            preimage: b"preimage-open".to_vec(),
            delivery_timeout_secs: 10,
            trustless_only: true,
            now_unix: 20,
        };
        SettlementIntent::open(base.clone()).unwrap();

        let mut expired = base.clone();
        expired.now_unix = 100;
        assert!(SettlementIntent::open(expired).is_err());

        let mut tampered = base.clone();
        tampered.quote.input_amount = 201;
        assert!(SettlementIntent::open(tampered).is_err());

        let mut bad_rail = base;
        bad_rail.destination = dest_xmr();
        assert!(SettlementIntent::open(bad_rail).is_err());
    }
}
