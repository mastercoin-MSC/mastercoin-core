//! Non-custodial channel escrow state machine with strict transition guards.

use std::collections::HashSet;

use mastercoin_wire::address::Network;
use mastercoin_wire::tx::{OutPoint, TxOut};

use crate::action::{
    SignedAction, ACTION_DISPUTE, ACTION_FUND, ACTION_MILESTONE, ACTION_REFUND, ACTION_RELEASE,
    ACTION_RULE,
};
use crate::arbiter::{verify_arbiter_eligible, ArbiterRegistry, ArbiterSuretyProfile};
use crate::codec::{same_key_identity, sha256_domain};
use crate::error::{ChannelEscrowError, Result};
use crate::psbt::{build_unsigned_escrow_psbt, UnsignedEscrowPsbt};
use crate::taproot::distinct_role_keys;
use crate::taproot::{TapLeafKind, TaprootEscrowLock};

pub const ESCROW_TERMS_DOMAIN: &[u8] = b"mastercoin-channel-escrow-terms-v1\0";
pub const MAX_MILESTONES: usize = 1;
pub const MAX_INT_8_BYTES: u64 = i64::MAX as u64;
pub const DEFAULT_SETTLEMENT_FEE_SATS: u64 = 500;
pub const MAX_PAYOUT_SCRIPT_LEN: usize = 10_000;

/// Channel escrow lifecycle. Terminal states reject every further settlement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelEscrowState {
    Proposed,
    Funded,
    MilestonePending,
    Released,
    Disputed,
    ArbiterResolved,
    Refunded,
}

impl ChannelEscrowState {
    pub fn as_str(self) -> &'static str {
        match self {
            ChannelEscrowState::Proposed => "Proposed",
            ChannelEscrowState::Funded => "Funded",
            ChannelEscrowState::MilestonePending => "MilestonePending",
            ChannelEscrowState::Released => "Released",
            ChannelEscrowState::Disputed => "Disputed",
            ChannelEscrowState::ArbiterResolved => "ArbiterResolved",
            ChannelEscrowState::Refunded => "Refunded",
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            ChannelEscrowState::Released
                | ChannelEscrowState::ArbiterResolved
                | ChannelEscrowState::Refunded
        )
    }
}

/// Arbiter dispute outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RulingOutcome {
    ReleaseToSeller,
    RefundToBuyer,
}

impl RulingOutcome {
    pub fn as_byte(self) -> u8 {
        match self {
            RulingOutcome::ReleaseToSeller => 1,
            RulingOutcome::RefundToBuyer => 2,
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "release" | "seller" => Ok(RulingOutcome::ReleaseToSeller),
            "refund" | "buyer" => Ok(RulingOutcome::RefundToBuyer),
            other => Err(ChannelEscrowError::InvalidCommand(format!(
                "unknown ruling outcome '{other}'"
            ))),
        }
    }
}

/// Settlement builds a BTC-only PSBT, so token locks are refused on every
/// network until Omni token settlement is implemented.
fn refuse_token_lock(property_id: u32) -> Result<()> {
    if property_id != 0 {
        return Err(ChannelEscrowError::Policy(
            "token locks (property_id != 0) are not supported until Omni token settlement is implemented; settlement currently builds a BTC-only PSBT"
                .into(),
        ));
    }
    Ok(())
}

/// Immutable trade terms. Contains public keys and payout scripts only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelEscrowTerms {
    pub network: Network,
    pub property_id: u32,
    pub amount_atomic: u64,
    pub buyer_pubkey: [u8; 33],
    pub seller_pubkey: [u8; 33],
    pub arbiter_pubkey: [u8; 33],
    pub buyer_payout_spk: Vec<u8>,
    pub seller_payout_spk: Vec<u8>,
    pub timeout_unix: u64,
    pub fee_sats: u64,
    pub milestone_amounts: Vec<u64>,
}

impl ChannelEscrowTerms {
    pub fn escrow_id(&self) -> [u8; 32] {
        let mut payload = Vec::new();
        payload.push(match self.network {
            Network::Mainnet => 0,
            Network::Testnet => 1,
            Network::Regtest => 2,
        });
        payload.extend_from_slice(&self.property_id.to_be_bytes());
        payload.extend_from_slice(&self.amount_atomic.to_be_bytes());
        payload.extend_from_slice(&self.buyer_pubkey);
        payload.extend_from_slice(&self.seller_pubkey);
        payload.extend_from_slice(&self.arbiter_pubkey);
        payload.extend_from_slice(&(self.buyer_payout_spk.len() as u16).to_be_bytes());
        payload.extend_from_slice(&self.buyer_payout_spk);
        payload.extend_from_slice(&(self.seller_payout_spk.len() as u16).to_be_bytes());
        payload.extend_from_slice(&self.seller_payout_spk);
        // Callers must validate script lengths before hashing; see `validate`.
        payload.extend_from_slice(&self.timeout_unix.to_be_bytes());
        payload.extend_from_slice(&self.fee_sats.to_be_bytes());
        payload.push(self.milestone_amounts.len() as u8);
        for amt in &self.milestone_amounts {
            payload.extend_from_slice(&amt.to_be_bytes());
        }
        sha256_domain(ESCROW_TERMS_DOMAIN, &payload)
    }

    pub fn validate(&self) -> Result<TaprootEscrowLock> {
        refuse_token_lock(self.property_id)?;
        if self.amount_atomic == 0 || self.amount_atomic > MAX_INT_8_BYTES {
            return Err(ChannelEscrowError::InvalidAmount);
        }
        if self.milestone_amounts.len() != 1 || self.milestone_amounts[0] != self.amount_atomic {
            return Err(ChannelEscrowError::Policy(
                "this crate supports a single milestone equal to the escrow amount".into(),
            ));
        }
        if self.buyer_payout_spk.is_empty() || self.seller_payout_spk.is_empty() {
            return Err(ChannelEscrowError::Policy(
                "buyer and seller payout scripts must be non-empty".into(),
            ));
        }
        if self.buyer_payout_spk.len() > MAX_PAYOUT_SCRIPT_LEN
            || self.seller_payout_spk.len() > MAX_PAYOUT_SCRIPT_LEN
        {
            return Err(ChannelEscrowError::Policy(
                "payout script exceeds MAX_PAYOUT_SCRIPT_LEN".into(),
            ));
        }
        if self.fee_sats == 0 {
            return Err(ChannelEscrowError::Policy("fee_sats must be > 0".into()));
        }
        TaprootEscrowLock::build(self.buyer_pubkey, self.seller_pubkey, self.arbiter_pubkey)
    }
}

/// Coordinator/API propose intent fields.
pub struct ProposeIntent<'a> {
    pub escrow_id: [u8; 32],
    pub amount: u64,
    pub buyer_pubkey: &'a [u8; 33],
    pub seller_pubkey: &'a [u8; 33],
    pub arbiter_pubkey: &'a [u8; 33],
}

/// Live escrow instance. Holds no private keys.
#[derive(Debug, Clone)]
pub struct ChannelEscrow {
    pub terms: ChannelEscrowTerms,
    pub lock: TaprootEscrowLock,
    pub state: ChannelEscrowState,
    pub funding: Option<OutPoint>,
    pub funding_value_sats: u64,
    pub dispute_id: Option<[u8; 32]>,
    used_nonces: HashSet<[u8; 32]>,
}

impl ChannelEscrow {
    pub fn propose(
        terms: ChannelEscrowTerms,
        registry: &mut ArbiterRegistry,
        now_unix: u64,
    ) -> Result<Self> {
        let lock = terms.validate()?;
        Self::check_propose_intent(
            registry,
            now_unix,
            ProposeIntent {
                escrow_id: terms.escrow_id(),
                amount: terms.amount_atomic,
                buyer_pubkey: &terms.buyer_pubkey,
                seller_pubkey: &terms.seller_pubkey,
                arbiter_pubkey: &terms.arbiter_pubkey,
            },
            None,
        )?;
        if terms.timeout_unix <= now_unix {
            return Err(ChannelEscrowError::TimeoutNotInFuture {
                now_unix,
                timeout_unix: terms.timeout_unix,
            });
        }
        if terms.buyer_payout_spk == lock.script_pubkey
            || terms.seller_payout_spk == lock.script_pubkey
        {
            return Err(ChannelEscrowError::Policy(
                "payout script must not be the escrow lock".into(),
            ));
        }
        registry.register_escrow_id(terms.escrow_id())?;
        Ok(Self {
            terms,
            lock,
            state: ChannelEscrowState::Proposed,
            funding: None,
            funding_value_sats: 0,
            dispute_id: None,
            used_nonces: HashSet::new(),
        })
    }

    fn reject_if_terminal(&self) -> Result<()> {
        if self.state.is_terminal() {
            return Err(ChannelEscrowError::DoubleSettlementReplay);
        }
        Ok(())
    }

    fn consume_nonce(&mut self, nonce: [u8; 32]) -> Result<()> {
        if !self.used_nonces.insert(nonce) {
            return Err(ChannelEscrowError::ReplayNonce);
        }
        Ok(())
    }

    fn require_signer(&self, signed: &SignedAction, expected: &[u8; 33], action: u8) -> Result<()> {
        signed.verify()?;
        if signed.escrow_id != self.terms.escrow_id() {
            return Err(ChannelEscrowError::Policy(
                "signed action escrow_id mismatch".into(),
            ));
        }
        if signed.action != action {
            return Err(ChannelEscrowError::Policy(
                "signed action code mismatch".into(),
            ));
        }
        if !same_key_identity(&signed.signer_pubkey, expected)? {
            return Err(ChannelEscrowError::UnauthorizedParty);
        }
        Ok(())
    }

    pub fn ensure_nonce_available(&self, nonce: &[u8; 32]) -> Result<()> {
        if nonce == &[0u8; 32] {
            return Err(ChannelEscrowError::Policy(
                "action nonce must be non-zero".into(),
            ));
        }
        if self.used_nonces.contains(nonce) {
            return Err(ChannelEscrowError::ReplayNonce);
        }
        Ok(())
    }

    pub fn check_propose_intent(
        registry: &ArbiterRegistry,
        now_unix: u64,
        intent: ProposeIntent<'_>,
        existing: Option<&ChannelEscrow>,
    ) -> Result<()> {
        let escrow_id = intent.escrow_id;
        let amount = intent.amount;
        let buyer_pubkey = intent.buyer_pubkey;
        let seller_pubkey = intent.seller_pubkey;
        let arbiter_pubkey = intent.arbiter_pubkey;
        if existing.is_some() {
            return Err(ChannelEscrowError::DuplicateEscrowId);
        }
        if registry.has_escrow_id(&escrow_id) {
            return Err(ChannelEscrowError::DuplicateEscrowId);
        }
        if amount == 0 || amount > MAX_INT_8_BYTES {
            return Err(ChannelEscrowError::InvalidAmount);
        }
        distinct_role_keys(buyer_pubkey, seller_pubkey, arbiter_pubkey)?;
        registry.verify_registered_eligible(arbiter_pubkey, amount, now_unix)?;
        Ok(())
    }

    pub fn check_fund_intent(&self, registry: &ArbiterRegistry, now_unix: u64) -> Result<()> {
        self.reject_if_terminal()?;
        if self.state != ChannelEscrowState::Proposed {
            return Err(ChannelEscrowError::InvalidStateTransition {
                from: self.state.as_str(),
                event: "fund",
            });
        }
        self.ensure_funding_script_allowed()?;
        registry.check_remaining_capacity(
            &self.terms.arbiter_pubkey,
            self.terms.amount_atomic,
            now_unix,
        )?;
        Ok(())
    }

    pub fn check_milestone_intent(&self, milestone_id: u32) -> Result<()> {
        self.reject_if_terminal()?;
        if self.state != ChannelEscrowState::Funded {
            return Err(ChannelEscrowError::InvalidStateTransition {
                from: self.state.as_str(),
                event: "milestone",
            });
        }
        if milestone_id != 0 {
            return Err(ChannelEscrowError::Policy(
                "only milestone index 0 exists in this crate".into(),
            ));
        }
        Ok(())
    }

    pub fn check_release_intent(&self, nonce: &[u8; 32]) -> Result<()> {
        self.reject_if_terminal()?;
        if self.state != ChannelEscrowState::MilestonePending {
            return Err(ChannelEscrowError::InvalidStateTransition {
                from: self.state.as_str(),
                event: "release",
            });
        }
        self.ensure_nonce_available(nonce)
    }

    pub fn check_dispute_intent(&self, party_pubkey: &[u8; 33]) -> Result<()> {
        self.reject_if_terminal()?;
        if self.state != ChannelEscrowState::Funded
            && self.state != ChannelEscrowState::MilestonePending
        {
            return Err(ChannelEscrowError::InvalidStateTransition {
                from: self.state.as_str(),
                event: "dispute",
            });
        }
        if !same_key_identity(party_pubkey, &self.terms.buyer_pubkey)?
            && !same_key_identity(party_pubkey, &self.terms.seller_pubkey)?
        {
            return Err(ChannelEscrowError::UnauthorizedParty);
        }
        Ok(())
    }

    pub fn check_rule_intent(
        &self,
        registry: &ArbiterRegistry,
        now_unix: u64,
        nonce: &[u8; 32],
    ) -> Result<()> {
        if self.state != ChannelEscrowState::Disputed {
            if self.state.is_terminal() {
                return Err(ChannelEscrowError::DoubleSettlementReplay);
            }
            return Err(ChannelEscrowError::UnauthorizedArbiterRuling);
        }
        self.recheck_arbiter(registry, now_unix)?;
        self.ensure_nonce_available(nonce)
    }

    pub fn check_refund_intent(&self, nonce: &[u8; 32]) -> Result<()> {
        self.reject_if_terminal()?;
        if !matches!(
            self.state,
            ChannelEscrowState::Proposed
                | ChannelEscrowState::Funded
                | ChannelEscrowState::MilestonePending
                | ChannelEscrowState::Disputed
        ) {
            return Err(ChannelEscrowError::InvalidStateTransition {
                from: self.state.as_str(),
                event: "refund",
            });
        }
        self.ensure_nonce_available(nonce)
    }

    fn require_matching_cosigners(
        &self,
        a: &SignedAction,
        b: &SignedAction,
        action: u8,
    ) -> Result<()> {
        if a.nonce != b.nonce {
            return Err(ChannelEscrowError::Policy(
                "co-signers must share a nonce".into(),
            ));
        }
        if a.payload_hash != b.payload_hash {
            return Err(ChannelEscrowError::Policy(
                "co-signers must sign the same payload_hash".into(),
            ));
        }
        if a.action != action || b.action != action {
            return Err(ChannelEscrowError::Policy(
                "co-signer action code mismatch".into(),
            ));
        }
        Ok(())
    }

    fn recheck_arbiter(&self, registry: &ArbiterRegistry, now_unix: u64) -> Result<()> {
        registry.verify_registered_eligible(
            &self.terms.arbiter_pubkey,
            self.terms.amount_atomic,
            now_unix,
        )
    }

    fn settle(&mut self, registry: &mut ArbiterRegistry, next: ChannelEscrowState) {
        registry.release_exposure(&self.terms.arbiter_pubkey, &self.terms.escrow_id());
        self.state = next;
    }

    /// Token locks are refused on every network until Omni token
    /// settlement is implemented; settlement is BTC-only today. This also
    /// covers the former mainnet-only P2TR token refusal.
    pub fn ensure_funding_script_allowed(&self) -> Result<()> {
        refuse_token_lock(self.terms.property_id)
    }

    pub fn mark_funded(
        &mut self,
        registry: &mut ArbiterRegistry,
        now_unix: u64,
        funding: OutPoint,
        funding_value_sats: u64,
        buyer_auth: &SignedAction,
    ) -> Result<()> {
        self.check_fund_intent(registry, now_unix)?;
        self.require_signer(buyer_auth, &self.terms.buyer_pubkey, ACTION_FUND)?;
        if funding_value_sats <= self.terms.fee_sats {
            return Err(ChannelEscrowError::InvalidPsbt(
                "funding_value_sats must exceed fee_sats".into(),
            ));
        }
        if self.terms.property_id == 0 && funding_value_sats < self.terms.amount_atomic {
            return Err(ChannelEscrowError::InvalidPsbt(
                "BTC escrow funding_value_sats must cover amount_atomic".into(),
            ));
        }
        registry.reserve_exposure(
            &self.terms.arbiter_pubkey,
            self.terms.escrow_id(),
            self.terms.amount_atomic,
            now_unix,
        )?;
        self.consume_nonce(buyer_auth.nonce)?;
        self.funding = Some(funding);
        self.funding_value_sats = funding_value_sats;
        self.state = ChannelEscrowState::Funded;
        Ok(())
    }

    pub fn mark_milestone_pending(
        &mut self,
        seller_auth: &SignedAction,
        milestone_index: usize,
    ) -> Result<()> {
        self.check_milestone_intent(milestone_index as u32)?;
        self.require_signer(seller_auth, &self.terms.seller_pubkey, ACTION_MILESTONE)?;
        self.consume_nonce(seller_auth.nonce)?;
        self.state = ChannelEscrowState::MilestonePending;
        Ok(())
    }

    pub fn release(
        &mut self,
        registry: &mut ArbiterRegistry,
        buyer_auth: &SignedAction,
        seller_auth: &SignedAction,
    ) -> Result<()> {
        self.check_release_intent(&buyer_auth.nonce)?;
        self.require_signer(buyer_auth, &self.terms.buyer_pubkey, ACTION_RELEASE)?;
        self.require_signer(seller_auth, &self.terms.seller_pubkey, ACTION_RELEASE)?;
        self.require_matching_cosigners(buyer_auth, seller_auth, ACTION_RELEASE)?;
        self.consume_nonce(buyer_auth.nonce)?;
        self.settle(registry, ChannelEscrowState::Released);
        Ok(())
    }

    pub fn open_dispute(&mut self, party_auth: &SignedAction, dispute_id: [u8; 32]) -> Result<()> {
        self.check_dispute_intent(&party_auth.signer_pubkey)?;
        if dispute_id == [0u8; 32] {
            return Err(ChannelEscrowError::Policy(
                "dispute_id must be non-zero".into(),
            ));
        }
        party_auth.verify()?;
        if party_auth.escrow_id != self.terms.escrow_id() || party_auth.action != ACTION_DISPUTE {
            return Err(ChannelEscrowError::Policy(
                "dispute authorization mismatch".into(),
            ));
        }
        self.consume_nonce(party_auth.nonce)?;
        self.dispute_id = Some(dispute_id);
        self.state = ChannelEscrowState::Disputed;
        Ok(())
    }

    pub fn arbiter_rule(
        &mut self,
        registry: &mut ArbiterRegistry,
        now_unix: u64,
        arbiter_auth: &SignedAction,
        outcome: RulingOutcome,
    ) -> Result<()> {
        self.check_rule_intent(registry, now_unix, &arbiter_auth.nonce)?;
        self.require_signer(arbiter_auth, &self.terms.arbiter_pubkey, ACTION_RULE)?;
        let expected_payload = sha256_domain(b"ruling-outcome\0", &[outcome.as_byte()]);
        if arbiter_auth.payload_hash != expected_payload {
            return Err(ChannelEscrowError::Policy(
                "ruling payload_hash does not match outcome".into(),
            ));
        }
        self.consume_nonce(arbiter_auth.nonce)?;
        match outcome {
            RulingOutcome::ReleaseToSeller => {
                self.settle(registry, ChannelEscrowState::ArbiterResolved)
            }
            RulingOutcome::RefundToBuyer => self.settle(registry, ChannelEscrowState::Refunded),
        }
        Ok(())
    }

    pub fn refund(
        &mut self,
        registry: &mut ArbiterRegistry,
        buyer_auth: Option<&SignedAction>,
        seller_auth: Option<&SignedAction>,
    ) -> Result<()> {
        let nonce = buyer_auth
            .map(|a| a.nonce)
            .or_else(|| seller_auth.map(|a| a.nonce))
            .unwrap_or([0u8; 32]);
        self.check_refund_intent(&nonce)?;
        match self.state {
            ChannelEscrowState::Proposed => {
                let buyer = buyer_auth.ok_or(ChannelEscrowError::UnauthorizedParty)?;
                self.require_signer(buyer, &self.terms.buyer_pubkey, ACTION_REFUND)?;
                self.consume_nonce(buyer.nonce)?;
            }
            ChannelEscrowState::Funded
            | ChannelEscrowState::MilestonePending
            | ChannelEscrowState::Disputed => {
                let buyer = buyer_auth.ok_or(ChannelEscrowError::UnauthorizedParty)?;
                let seller = seller_auth.ok_or(ChannelEscrowError::UnauthorizedParty)?;
                self.require_signer(buyer, &self.terms.buyer_pubkey, ACTION_REFUND)?;
                self.require_signer(seller, &self.terms.seller_pubkey, ACTION_REFUND)?;
                self.require_matching_cosigners(buyer, seller, ACTION_REFUND)?;
                self.consume_nonce(buyer.nonce)?;
            }
            other => {
                return Err(ChannelEscrowError::InvalidStateTransition {
                    from: other.as_str(),
                    event: "refund",
                });
            }
        }
        self.settle(registry, ChannelEscrowState::Refunded);
        Ok(())
    }

    fn payout_value(&self) -> Result<u64> {
        self.funding_value_sats
            .checked_sub(self.terms.fee_sats)
            .filter(|v| *v > 0)
            .ok_or_else(|| ChannelEscrowError::InvalidPsbt("funding cannot cover fee_sats".into()))
    }

    pub fn unsigned_settlement_psbt(
        &self,
        recipient_script: Vec<u8>,
        recipient_value_sats: u64,
        leaf: TapLeafKind,
    ) -> Result<UnsignedEscrowPsbt> {
        refuse_token_lock(self.terms.property_id)?;
        let expected_recipient = match (self.state, leaf) {
            (ChannelEscrowState::MilestonePending, TapLeafKind::HappyPath)
                if recipient_script == self.terms.seller_payout_spk =>
            {
                &self.terms.seller_payout_spk
            }
            (
                ChannelEscrowState::Funded
                | ChannelEscrowState::MilestonePending
                | ChannelEscrowState::Disputed,
                TapLeafKind::HappyPath,
            ) if recipient_script == self.terms.buyer_payout_spk => &self.terms.buyer_payout_spk,
            (ChannelEscrowState::Disputed, TapLeafKind::SellerArbiter) => {
                &self.terms.seller_payout_spk
            }
            (ChannelEscrowState::Disputed, TapLeafKind::BuyerArbiter) => {
                &self.terms.buyer_payout_spk
            }
            _ => {
                return Err(ChannelEscrowError::InvalidPsbt(format!(
                    "leaf {:?} is not allowed in state {}",
                    leaf,
                    self.state.as_str()
                )));
            }
        };
        if recipient_script != *expected_recipient {
            return Err(ChannelEscrowError::InvalidPsbt(
                "recipient script does not match the settlement path".into(),
            ));
        }
        if recipient_script == self.lock.script_pubkey {
            return Err(ChannelEscrowError::InvalidPsbt(
                "settlement must not pay the escrow lock".into(),
            ));
        }
        let expected_value = self.payout_value()?;
        if recipient_value_sats != expected_value {
            return Err(ChannelEscrowError::InvalidPsbt(
                "recipient_value_sats must equal funding minus fee_sats".into(),
            ));
        }
        let funding = self
            .funding
            .clone()
            .ok_or_else(|| ChannelEscrowError::InvalidPsbt("escrow is not funded".into()))?;
        build_unsigned_escrow_psbt(
            &self.lock,
            funding,
            self.funding_value_sats,
            vec![TxOut {
                value: recipient_value_sats,
                script_pubkey: recipient_script,
            }],
            leaf,
            0,
        )
    }

    pub fn release_psbt(&self) -> Result<UnsignedEscrowPsbt> {
        self.unsigned_settlement_psbt(
            self.terms.seller_payout_spk.clone(),
            self.payout_value()?,
            TapLeafKind::HappyPath,
        )
    }

    pub fn refund_psbt(&self) -> Result<UnsignedEscrowPsbt> {
        self.unsigned_settlement_psbt(
            self.terms.buyer_payout_spk.clone(),
            self.payout_value()?,
            TapLeafKind::HappyPath,
        )
    }

    pub fn ruling_psbt(&self, outcome: RulingOutcome) -> Result<UnsignedEscrowPsbt> {
        match outcome {
            RulingOutcome::ReleaseToSeller => self.unsigned_settlement_psbt(
                self.terms.seller_payout_spk.clone(),
                self.payout_value()?,
                TapLeafKind::SellerArbiter,
            ),
            RulingOutcome::RefundToBuyer => self.unsigned_settlement_psbt(
                self.terms.buyer_payout_spk.clone(),
                self.payout_value()?,
                TapLeafKind::BuyerArbiter,
            ),
        }
    }
}

/// Direct eligibility helper used by adversarial tests.
pub fn reject_ineligible_profile(
    profile: &ArbiterSuretyProfile,
    escrow_value: u64,
    now_unix: u64,
) -> Result<()> {
    verify_arbiter_eligible(profile, escrow_value, now_unix)
}
