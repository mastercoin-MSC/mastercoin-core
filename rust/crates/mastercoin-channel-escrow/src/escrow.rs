//! Non-custodial channel escrow state machine with strict transition guards.

use std::collections::HashSet;

use mastercoin_tx::crypto::{validate_compressed_pubkey, verify_ecdsa_der, SecretKey};
use mastercoin_wire::address::Network;
use mastercoin_wire::tx::{OutPoint, TxOut};

use crate::arbiter::{verify_arbiter_eligible, ArbiterRegistry, ArbiterSuretyProfile};
use crate::codec::sha256_domain;
use crate::error::{ChannelEscrowError, Result};
use crate::psbt::{build_unsigned_escrow_psbt, UnsignedEscrowPsbt};
use crate::taproot::{TapLeafKind, TaprootEscrowLock};

pub const ESCROW_TERMS_DOMAIN: &[u8] = b"mastercoin-channel-escrow-terms-v1\0";
pub const ESCROW_ACTION_DOMAIN: &[u8] = b"mastercoin-channel-escrow-action-v1\0";
pub const MAX_MILESTONES: usize = 16;
pub const MAX_INT_8_BYTES: u64 = i64::MAX as u64;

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

/// Immutable trade terms. Contains public keys only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelEscrowTerms {
    pub network: Network,
    pub property_id: u32,
    pub amount_atomic: u64,
    pub buyer_pubkey: [u8; 33],
    pub seller_pubkey: [u8; 33],
    pub arbiter_pubkey: [u8; 33],
    pub timeout_unix: u64,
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
        payload.extend_from_slice(&self.timeout_unix.to_be_bytes());
        payload.push(self.milestone_amounts.len() as u8);
        for amt in &self.milestone_amounts {
            payload.extend_from_slice(&amt.to_be_bytes());
        }
        sha256_domain(ESCROW_TERMS_DOMAIN, &payload)
    }

    pub fn validate(&self) -> Result<TaprootEscrowLock> {
        if self.amount_atomic == 0 || self.amount_atomic > MAX_INT_8_BYTES {
            return Err(ChannelEscrowError::InvalidAmount);
        }
        if self.milestone_amounts.is_empty() || self.milestone_amounts.len() > MAX_MILESTONES {
            return Err(ChannelEscrowError::Policy(format!(
                "milestone count must be 1..={MAX_MILESTONES}"
            )));
        }
        let mut sum = 0u64;
        for amt in &self.milestone_amounts {
            if *amt == 0 {
                return Err(ChannelEscrowError::InvalidAmount);
            }
            sum = sum
                .checked_add(*amt)
                .ok_or(ChannelEscrowError::InvalidAmount)?;
        }
        if sum != self.amount_atomic {
            return Err(ChannelEscrowError::Policy(
                "milestone amounts must sum exactly to escrow amount".into(),
            ));
        }
        TaprootEscrowLock::build(self.buyer_pubkey, self.seller_pubkey, self.arbiter_pubkey)
    }
}

/// Domain-separated party authorization. The coordinator stores signatures, never keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedAction {
    pub escrow_id: [u8; 32],
    pub action: u8,
    pub nonce: [u8; 32],
    pub payload_hash: [u8; 32],
    pub signer_pubkey: [u8; 33],
    pub signature: Vec<u8>,
}

pub const ACTION_RELEASE: u8 = 1;
pub const ACTION_REFUND: u8 = 2;
pub const ACTION_DISPUTE: u8 = 3;
pub const ACTION_RULE: u8 = 4;
pub const ACTION_MILESTONE: u8 = 5;
pub const ACTION_FUND: u8 = 6;

impl SignedAction {
    pub fn digest(&self) -> [u8; 32] {
        let mut payload = Vec::with_capacity(128);
        payload.extend_from_slice(&self.escrow_id);
        payload.push(self.action);
        payload.extend_from_slice(&self.nonce);
        payload.extend_from_slice(&self.payload_hash);
        payload.extend_from_slice(&self.signer_pubkey);
        sha256_domain(ESCROW_ACTION_DOMAIN, &payload)
    }

    pub fn sign(
        escrow_id: [u8; 32],
        action: u8,
        nonce: [u8; 32],
        payload_hash: [u8; 32],
        signer: &SecretKey,
    ) -> Self {
        let mut signed = Self {
            escrow_id,
            action,
            nonce,
            payload_hash,
            signer_pubkey: signer.compressed_pubkey(),
            signature: Vec::new(),
        };
        signed.signature = signer.sign_ecdsa_der(&signed.digest());
        signed
    }

    pub fn verify(&self) -> Result<()> {
        validate_compressed_pubkey(&self.signer_pubkey)
            .map_err(ChannelEscrowError::InvalidPubkey)?;
        if self.nonce == [0u8; 32] {
            return Err(ChannelEscrowError::Policy(
                "action nonce must be non-zero".into(),
            ));
        }
        let ok = verify_ecdsa_der(&self.signer_pubkey, &self.digest(), &self.signature)
            .map_err(ChannelEscrowError::InvalidSignature)?;
        if !ok {
            return Err(ChannelEscrowError::InvalidSignature(
                "action signature verification failed".into(),
            ));
        }
        Ok(())
    }
}

/// Live escrow instance. Holds no private keys.
#[derive(Debug, Clone)]
pub struct ChannelEscrow {
    pub terms: ChannelEscrowTerms,
    pub lock: TaprootEscrowLock,
    pub state: ChannelEscrowState,
    pub funding: Option<OutPoint>,
    pub funding_value_sats: u64,
    pub active_milestone: usize,
    pub dispute_id: Option<[u8; 32]>,
    used_nonces: HashSet<[u8; 32]>,
}

impl ChannelEscrow {
    pub fn propose(
        terms: ChannelEscrowTerms,
        registry: &ArbiterRegistry,
        now_unix: u64,
    ) -> Result<Self> {
        let lock = terms.validate()?;
        registry.verify_registered_eligible(
            &terms.arbiter_pubkey,
            terms.amount_atomic,
            now_unix,
        )?;
        Ok(Self {
            terms,
            lock,
            state: ChannelEscrowState::Proposed,
            funding: None,
            funding_value_sats: 0,
            active_milestone: 0,
            dispute_id: None,
            used_nonces: HashSet::new(),
        })
    }

    fn reject_if_terminal(&self, event: &'static str) -> Result<()> {
        if self.state.is_terminal() {
            return Err(ChannelEscrowError::DoubleSettlementReplay);
        }
        let _ = event;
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
        if &signed.signer_pubkey != expected {
            return Err(ChannelEscrowError::UnauthorizedParty);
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

    /// Omni mainnet Class C cannot credit native P2TR recipients.
    pub fn ensure_funding_script_allowed(&self) -> Result<()> {
        if self.terms.network == Network::Mainnet && self.terms.property_id > 0 {
            return Err(ChannelEscrowError::OmniMainnetTaprootRefused);
        }
        Ok(())
    }

    pub fn mark_funded(
        &mut self,
        registry: &ArbiterRegistry,
        now_unix: u64,
        funding: OutPoint,
        funding_value_sats: u64,
        buyer_auth: &SignedAction,
    ) -> Result<()> {
        self.reject_if_terminal("fund")?;
        if self.state != ChannelEscrowState::Proposed {
            return Err(ChannelEscrowError::InvalidStateTransition {
                from: self.state.as_str(),
                event: "fund",
            });
        }
        self.ensure_funding_script_allowed()?;
        self.recheck_arbiter(registry, now_unix)?;
        self.require_signer(buyer_auth, &self.terms.buyer_pubkey, ACTION_FUND)?;
        if funding_value_sats == 0 {
            return Err(ChannelEscrowError::InvalidPsbt(
                "funding_value_sats must be > 0".into(),
            ));
        }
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
        self.reject_if_terminal("milestone")?;
        if self.state != ChannelEscrowState::Funded {
            return Err(ChannelEscrowError::InvalidStateTransition {
                from: self.state.as_str(),
                event: "milestone",
            });
        }
        if milestone_index != self.active_milestone {
            return Err(ChannelEscrowError::Policy(
                "milestone_index is not the active milestone".into(),
            ));
        }
        self.require_signer(seller_auth, &self.terms.seller_pubkey, ACTION_MILESTONE)?;
        self.consume_nonce(seller_auth.nonce)?;
        self.state = ChannelEscrowState::MilestonePending;
        Ok(())
    }

    pub fn release(&mut self, buyer_auth: &SignedAction, seller_auth: &SignedAction) -> Result<()> {
        self.reject_if_terminal("release")?;
        if self.state != ChannelEscrowState::MilestonePending {
            return Err(ChannelEscrowError::InvalidStateTransition {
                from: self.state.as_str(),
                event: "release",
            });
        }
        self.require_signer(buyer_auth, &self.terms.buyer_pubkey, ACTION_RELEASE)?;
        self.require_signer(seller_auth, &self.terms.seller_pubkey, ACTION_RELEASE)?;
        if buyer_auth.nonce != seller_auth.nonce {
            return Err(ChannelEscrowError::Policy(
                "release authorizations must share a nonce".into(),
            ));
        }
        self.consume_nonce(buyer_auth.nonce)?;
        self.state = ChannelEscrowState::Released;
        Ok(())
    }

    pub fn open_dispute(&mut self, party_auth: &SignedAction, dispute_id: [u8; 32]) -> Result<()> {
        self.reject_if_terminal("dispute")?;
        if self.state != ChannelEscrowState::Funded
            && self.state != ChannelEscrowState::MilestonePending
        {
            return Err(ChannelEscrowError::InvalidStateTransition {
                from: self.state.as_str(),
                event: "dispute",
            });
        }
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
        if party_auth.signer_pubkey != self.terms.buyer_pubkey
            && party_auth.signer_pubkey != self.terms.seller_pubkey
        {
            return Err(ChannelEscrowError::UnauthorizedParty);
        }
        self.consume_nonce(party_auth.nonce)?;
        self.dispute_id = Some(dispute_id);
        self.state = ChannelEscrowState::Disputed;
        Ok(())
    }

    pub fn arbiter_rule(
        &mut self,
        registry: &ArbiterRegistry,
        now_unix: u64,
        arbiter_auth: &SignedAction,
        outcome: RulingOutcome,
    ) -> Result<()> {
        if self.state != ChannelEscrowState::Disputed {
            if self.state.is_terminal() {
                return Err(ChannelEscrowError::DoubleSettlementReplay);
            }
            return Err(ChannelEscrowError::UnauthorizedArbiterRuling);
        }
        self.recheck_arbiter(registry, now_unix)?;
        self.require_signer(arbiter_auth, &self.terms.arbiter_pubkey, ACTION_RULE)?;
        let expected_payload = sha256_domain(b"ruling-outcome\0", &[outcome.as_byte()]);
        if arbiter_auth.payload_hash != expected_payload {
            return Err(ChannelEscrowError::Policy(
                "ruling payload_hash does not match outcome".into(),
            ));
        }
        self.consume_nonce(arbiter_auth.nonce)?;
        match outcome {
            RulingOutcome::ReleaseToSeller => self.state = ChannelEscrowState::ArbiterResolved,
            RulingOutcome::RefundToBuyer => self.state = ChannelEscrowState::Refunded,
        }
        Ok(())
    }

    pub fn refund(
        &mut self,
        now_unix: u64,
        buyer_auth: Option<&SignedAction>,
        seller_auth: Option<&SignedAction>,
    ) -> Result<()> {
        self.reject_if_terminal("refund")?;
        match self.state {
            ChannelEscrowState::Proposed => {
                if let Some(auth) = buyer_auth {
                    self.require_signer(auth, &self.terms.buyer_pubkey, ACTION_REFUND)?;
                    self.consume_nonce(auth.nonce)?;
                } else {
                    return Err(ChannelEscrowError::UnauthorizedParty);
                }
            }
            ChannelEscrowState::Funded => {
                let timeout = now_unix >= self.terms.timeout_unix;
                if timeout {
                    if let Some(auth) = buyer_auth {
                        self.require_signer(auth, &self.terms.buyer_pubkey, ACTION_REFUND)?;
                        self.consume_nonce(auth.nonce)?;
                    } else {
                        return Err(ChannelEscrowError::UnauthorizedParty);
                    }
                } else {
                    let buyer = buyer_auth.ok_or(ChannelEscrowError::UnauthorizedParty)?;
                    let seller = seller_auth.ok_or(ChannelEscrowError::UnauthorizedParty)?;
                    self.require_signer(buyer, &self.terms.buyer_pubkey, ACTION_REFUND)?;
                    self.require_signer(seller, &self.terms.seller_pubkey, ACTION_REFUND)?;
                    if buyer.nonce != seller.nonce {
                        return Err(ChannelEscrowError::Policy(
                            "refund authorizations must share a nonce".into(),
                        ));
                    }
                    self.consume_nonce(buyer.nonce)?;
                }
            }
            ChannelEscrowState::Disputed => {
                let buyer = buyer_auth.ok_or(ChannelEscrowError::UnauthorizedParty)?;
                self.require_signer(buyer, &self.terms.buyer_pubkey, ACTION_REFUND)?;
                self.consume_nonce(buyer.nonce)?;
            }
            other => {
                return Err(ChannelEscrowError::InvalidStateTransition {
                    from: other.as_str(),
                    event: "refund",
                });
            }
        }
        self.state = ChannelEscrowState::Refunded;
        Ok(())
    }

    pub fn unsigned_settlement_psbt(
        &self,
        recipient_script: Vec<u8>,
        recipient_value_sats: u64,
        leaf: TapLeafKind,
    ) -> Result<UnsignedEscrowPsbt> {
        let funding = self
            .funding
            .clone()
            .ok_or_else(|| ChannelEscrowError::InvalidPsbt("escrow is not funded".into()))?;
        if recipient_value_sats == 0 || recipient_value_sats > self.funding_value_sats {
            return Err(ChannelEscrowError::InvalidPsbt(
                "recipient_value_sats out of range".into(),
            ));
        }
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
}

/// Direct eligibility helper used by adversarial tests.
pub fn reject_ineligible_profile(
    profile: &ArbiterSuretyProfile,
    escrow_value: u64,
    now_unix: u64,
) -> Result<()> {
    verify_arbiter_eligible(profile, escrow_value, now_unix)
}
