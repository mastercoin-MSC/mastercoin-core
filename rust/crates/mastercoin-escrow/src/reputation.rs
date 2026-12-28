//! Light portable conventions for agent discovery and counterparty-signed trade receipts
//! (`COMMERCE-PRIMITIVES.md` §1.7 & issue #70).
//!
//! Deliberately **non-consensus**:
//! - Reputation scoring belongs in marketplaces, NOT in consensus.
//! - On-chain history alone undercounts good agents because happy-path 2-of-3 settlements
//!   are indistinguishable from ordinary multisig spends. Counterparty-signed `TradeReceipt`s
//!   let an agent prove happy-path volume off-chain without leaking trade details to L1.
//! - Bonds are strictly **reputational signals** (no protocol slashing exists in current Omni;
//!   `COMMERCE-PRIMITIVES.md` §1.5).

use mastercoin_tx::crypto::{validate_compressed_pubkey, verify_ecdsa_der, SecretKey};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::payload::OmniPayload;

const AGENT_CARD_DOMAIN: &[u8] = b"mastercoin-agent-card-v1\0";
const TRADE_RECEIPT_DOMAIN: &[u8] = b"mastercoin-escrow-receipt-v1\0";
const DIRECT_TRADE_RECEIPT_DOMAIN: &[u8] = b"mastercoin-direct-receipt-v1\0";
const ANYDATA_AGENT_MAGIC: &[u8; 4] = b"MSA1";
const MAX_INT_8_BYTES: u64 = i64::MAX as u64;

/// Signed portable identity and terms advertisement for an escrow agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentCard {
    pub version: u8,
    pub pubkey: [u8; 33],
    /// Advertised fee in basis points (100 = 1.00%).
    pub fee_bps: u16,
    /// Optional address holding a publicly visible reputational bond (NOT protocol-slashable).
    pub bond_address: Option<String>,
    /// Optional URI to human-readable arbitration terms.
    pub terms_uri: String,
    /// DER-encoded ECDSA signature by `pubkey` over the canonical card digest.
    pub signature: Vec<u8>,
}

impl AgentCard {
    /// Honest disclaimer mandated by `COMMERCE-PRIMITIVES.md` §1.5.
    pub const BOND_DISCLAIMER: &'static str =
        "Bond is a public reputational signal only; current Omni consensus does not slash bonds.";

    fn validate_field_lengths(&self) -> Result<(), String> {
        if let Some(ref bond) = self.bond_address {
            if bond.len() > u16::MAX as usize {
                return Err("bond_address exceeds u16::MAX bytes".to_string());
            }
        }
        if self.terms_uri.len() > u16::MAX as usize {
            return Err("terms_uri exceeds u16::MAX bytes".to_string());
        }
        Ok(())
    }

    /// Canonical signing digest for this card's fields (excluding `signature`).
    /// Uses an explicit presence byte (`0x00` vs `0x01 || u16_len || bytes`) for `bond_address`
    /// so `None` and `Some("")` never collide.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(AGENT_CARD_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.pubkey);
        buf.extend_from_slice(&self.fee_bps.to_be_bytes());
        match &self.bond_address {
            None => buf.push(0x00),
            Some(bond) => {
                let len = bond.len().min(u16::MAX as usize);
                buf.push(0x01);
                buf.extend_from_slice(&(len as u16).to_be_bytes());
                buf.extend_from_slice(&bond.as_bytes()[..len]);
            }
        }
        let uri_len = self.terms_uri.len().min(u16::MAX as usize);
        buf.extend_from_slice(&(uri_len as u16).to_be_bytes());
        buf.extend_from_slice(&self.terms_uri.as_bytes()[..uri_len]);
        sha256(&buf)
    }

    /// Create and sign a new `AgentCard` (version 1).
    pub fn create_signed(
        sk: &SecretKey,
        fee_bps: u16,
        bond_address: Option<String>,
        terms_uri: String,
    ) -> Result<Self, String> {
        if fee_bps > 10_000 {
            return Err(format!("fee_bps {} exceeds 10000 (100%)", fee_bps));
        }
        let mut card = AgentCard {
            version: 1,
            pubkey: sk.compressed_pubkey(),
            fee_bps,
            bond_address,
            terms_uri,
            signature: Vec::new(),
        };
        card.validate_field_lengths()?;
        let digest = card.signing_digest();
        card.signature = sk.sign_ecdsa_der(&digest);
        if !card.verify()? {
            return Err("internal self-verify failed for AgentCard".to_string());
        }
        Ok(card)
    }

    /// Verify the card's ECDSA signature against `self.pubkey`.
    pub fn verify(&self) -> Result<bool, String> {
        if self.version != 1 {
            return Err(format!("unsupported AgentCard version {}", self.version));
        }
        if self.fee_bps > 10_000 {
            return Err(format!("fee_bps {} exceeds 10000", self.fee_bps));
        }
        validate_compressed_pubkey(&self.pubkey)?;
        self.validate_field_lengths()?;
        let digest = self.signing_digest();
        verify_ecdsa_der(&self.pubkey, &digest, &self.signature)
    }

    /// Encode a compact announcement suitable for an Omni Type 200 `AnyData` OP_RETURN payload
    /// (`"MSA1"` + version(1) + pubkey(33) + fee_bps(2) + truncated/full terms_uri <= 32 bytes).
    /// Total <= 72 bytes, fitting comfortably inside the 80-byte standard `OP_RETURN` relay cap
    /// (`"omni"` + 4-byte Type 200 header = 8 bytes overhead).
    pub fn to_anydata_payload(&self) -> Result<OmniPayload, String> {
        validate_compressed_pubkey(&self.pubkey)?;
        if self.fee_bps > 10_000 {
            return Err(format!("fee_bps {} exceeds 10000", self.fee_bps));
        }
        if self.terms_uri.len() > 32 {
            return Err(format!(
                "terms_uri length {} exceeds 32-byte compact AnyData limit (use JSON for longer URIs)",
                self.terms_uri.len()
            ));
        }
        let mut data = Vec::with_capacity(40 + self.terms_uri.len());
        data.extend_from_slice(ANYDATA_AGENT_MAGIC);
        data.push(self.version);
        data.extend_from_slice(&self.pubkey);
        data.extend_from_slice(&self.fee_bps.to_be_bytes());
        data.extend_from_slice(self.terms_uri.as_bytes());
        Ok(OmniPayload::AnyData { data })
    }

    /// Decode a compact Type 200 `AnyData` agent announcement (unsigned on-chain pointer).
    pub fn from_anydata_payload(payload: &OmniPayload) -> Result<AgentCard, String> {
        let data = match payload {
            OmniPayload::AnyData { data } => data,
            _ => return Err("expected OmniPayload::AnyData".to_string()),
        };
        if data.len() < 40 || &data[0..4] != ANYDATA_AGENT_MAGIC {
            return Err("AnyData payload is not an MSA1 agent announcement".to_string());
        }
        let version = data[4];
        if version != 1 {
            return Err(format!("unsupported MSA1 version {}", version));
        }
        let mut pubkey = [0u8; 33];
        pubkey.copy_from_slice(&data[5..38]);
        validate_compressed_pubkey(&pubkey)?;
        let fee_bps = u16::from_be_bytes([data[38], data[39]]);
        if fee_bps > 10_000 {
            return Err(format!("fee_bps {} exceeds 10000", fee_bps));
        }
        let terms_uri = String::from_utf8(data[40..].to_vec())
            .map_err(|_| "terms_uri is not valid UTF-8".to_string())?;
        Ok(AgentCard {
            version,
            pubkey,
            fee_bps,
            bond_address: None,
            terms_uri,
            signature: Vec::new(),
        })
    }

    /// Render the `AgentCard` as canonical JSON for marketplace directories and wallets.
    pub fn to_json(&self) -> String {
        let bond = match &self.bond_address {
            Some(b) => format!("\"{}\"", escape_json(b)),
            None => "null".to_string(),
        };
        format!(
            "{{\"version\":{},\"pubkey\":\"{}\",\"fee_bps\":{},\"bond_address\":{},\"bond_is_reputational_only\":true,\"terms_uri\":\"{}\",\"signature\":\"{}\"}}",
            self.version,
            hex::encode(&self.pubkey),
            self.fee_bps,
            bond,
            escape_json(&self.terms_uri),
            hex::encode(&self.signature)
        )
    }
}

/// Settlement outcome recorded in a portable counterparty-signed `TradeReceipt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ReceiptOutcome {
    /// Buyer + seller settled without invoking the agent.
    HappyPath = 0,
    /// Agent resolved dispute in favor of the buyer.
    DisputeBuyer = 1,
    /// Agent resolved dispute in favor of the seller.
    DisputeSeller = 2,
    /// Agent resolved dispute with a split.
    DisputeSplit = 3,
    /// Pre-signed `nLockTime` timeout refund was broadcast.
    TimeoutRefund = 4,
}

/// Off-chain counterparty-signed trade receipt proving an agent's participation (including
/// invisible happy-path trades) to marketplaces without polluting L1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TradeReceipt {
    pub version: u8,
    pub funding_txid: [u8; 32],
    pub settlement_txid: [u8; 32],
    pub property_id: u32,
    pub amount: u64,
    pub buyer_pubkey: [u8; 33],
    pub seller_pubkey: [u8; 33],
    pub agent_pubkey: [u8; 33],
    pub outcome: ReceiptOutcome,
    pub buyer_sig: Option<Vec<u8>>,
    pub seller_sig: Option<Vec<u8>>,
    pub agent_sig: Option<Vec<u8>>,
}

impl TradeReceipt {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        funding_txid: [u8; 32],
        settlement_txid: [u8; 32],
        property_id: u32,
        amount: u64,
        buyer_pubkey: [u8; 33],
        seller_pubkey: [u8; 33],
        agent_pubkey: [u8; 33],
        outcome: ReceiptOutcome,
    ) -> Self {
        Self {
            version: 1,
            funding_txid,
            settlement_txid,
            property_id,
            amount,
            buyer_pubkey,
            seller_pubkey,
            agent_pubkey,
            outcome,
            buyer_sig: None,
            seller_sig: None,
            agent_sig: None,
        }
    }

    /// Validate structural invariants: on-curve distinct participant pubkeys and valid Omni amount.
    pub fn validate(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!("unsupported TradeReceipt version {}", self.version));
        }
        if self.property_id == 0 {
            return Err("TradeReceipt property_id must be non-zero".to_string());
        }
        if self.amount == 0 || self.amount > MAX_INT_8_BYTES {
            return Err("TradeReceipt amount must be in 1..=MAX_INT_8_BYTES".to_string());
        }
        if self.funding_txid == self.settlement_txid {
            return Err("TradeReceipt funding_txid and settlement_txid must be distinct".to_string());
        }
        validate_compressed_pubkey(&self.buyer_pubkey)?;
        validate_compressed_pubkey(&self.seller_pubkey)?;
        validate_compressed_pubkey(&self.agent_pubkey)?;
        if self.buyer_pubkey == self.seller_pubkey
            || self.buyer_pubkey == self.agent_pubkey
            || self.seller_pubkey == self.agent_pubkey
        {
            return Err(
                "TradeReceipt buyer, seller, and agent public keys must all be distinct"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Canonical domain-separated digest signed by buyer, seller, and/or agent.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(210);
        buf.extend_from_slice(TRADE_RECEIPT_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.funding_txid);
        buf.extend_from_slice(&self.settlement_txid);
        buf.extend_from_slice(&self.property_id.to_be_bytes());
        buf.extend_from_slice(&self.amount.to_be_bytes());
        buf.extend_from_slice(&self.buyer_pubkey);
        buf.extend_from_slice(&self.seller_pubkey);
        buf.extend_from_slice(&self.agent_pubkey);
        buf.push(self.outcome as u8);
        sha256(&buf)
    }

    pub fn sign_as_buyer(&mut self, buyer_sk: &SecretKey) -> Result<(), String> {
        self.validate()?;
        if buyer_sk.compressed_pubkey() != self.buyer_pubkey {
            return Err("secret key does not match buyer_pubkey".to_string());
        }
        let sig = buyer_sk.sign_ecdsa_der(&self.signing_digest());
        self.buyer_sig = Some(sig);
        Ok(())
    }

    pub fn sign_as_seller(&mut self, seller_sk: &SecretKey) -> Result<(), String> {
        self.validate()?;
        if seller_sk.compressed_pubkey() != self.seller_pubkey {
            return Err("secret key does not match seller_pubkey".to_string());
        }
        let sig = seller_sk.sign_ecdsa_der(&self.signing_digest());
        self.seller_sig = Some(sig);
        Ok(())
    }

    pub fn sign_as_agent(&mut self, agent_sk: &SecretKey) -> Result<(), String> {
        self.validate()?;
        if agent_sk.compressed_pubkey() != self.agent_pubkey {
            return Err("secret key does not match agent_pubkey".to_string());
        }
        let sig = agent_sk.sign_ecdsa_der(&self.signing_digest());
        self.agent_sig = Some(sig);
        Ok(())
    }

    /// Verify structural invariants and all present signatures, returning `(buyer_ok, seller_ok, agent_ok)`.
    /// Returns `Err` if participant pubkeys are invalid/duplicated or any *present* signature is invalid.
    pub fn verify_signatures(&self) -> Result<(bool, bool, bool), String> {
        self.validate()?;
        let digest = self.signing_digest();

        let buyer_ok = match &self.buyer_sig {
            Some(sig) => {
                if !verify_ecdsa_der(&self.buyer_pubkey, &digest, sig)? {
                    return Err("invalid buyer signature on TradeReceipt".to_string());
                }
                true
            }
            None => false,
        };
        let seller_ok = match &self.seller_sig {
            Some(sig) => {
                if !verify_ecdsa_der(&self.seller_pubkey, &digest, sig)? {
                    return Err("invalid seller signature on TradeReceipt".to_string());
                }
                true
            }
            None => false,
        };
        let agent_ok = match &self.agent_sig {
            Some(sig) => {
                if !verify_ecdsa_der(&self.agent_pubkey, &digest, sig)? {
                    return Err("invalid agent signature on TradeReceipt".to_string());
                }
                true
            }
            None => false,
        };

        Ok((buyer_ok, seller_ok, agent_ok))
    }

    /// True when all three trade participants have distinct valid pubkeys and at least two
    /// distinct participants have validly signed the receipt.
    pub fn is_quorum_attested(&self) -> Result<bool, String> {
        let (b, s, a) = self.verify_signatures()?;
        let count = (b as u8) + (s as u8) + (a as u8);
        Ok(count >= 2)
    }
}

/// Settlement mode for an escrow-optional [`DirectTradeReceipt`] (`COMMERCE-PRIMITIVES.md` §1.7.1).
///
/// Commerce on Mastercoin never requires an escrow agent:
/// - Established vendors can settle directly with buyers (`DirectPayment`, 1 tx, 0% escrow fee).
/// - Cold-start vendors can bootstrap portable standing via free/micro samples delivered to
///   established buyers (`FreeSample`, zero token transfer, bound to an off-chain reference hash).
/// - Escrow agents compete as optional buyer-protection / underwriting services
///   (`OptionalInsuredEscrow`) rather than mandatory gatekeepers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TradeSettlementMode {
    /// Direct 2-party settlement with no escrow agent (1 tx, 0% escrow fee).
    DirectPayment = 1,
    /// Cold-start free/micro sample delivered to an established buyer (no escrow agent,
    /// zero token amount, bound to a 32-byte off-chain sample reference commitment).
    FreeSample = 2,
    /// Optional buyer-protection / underwritten escrow with an independent third-party agent.
    OptionalInsuredEscrow = 3,
}

impl TradeSettlementMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            TradeSettlementMode::DirectPayment => "direct_payment",
            TradeSettlementMode::FreeSample => "free_sample",
            TradeSettlementMode::OptionalInsuredEscrow => "optional_insured_escrow",
        }
    }
}

/// Off-chain counterparty-signed commerce receipt supporting escrow-optional direct payments,
/// cold-start free samples, and optional insured escrows (`COMMERCE-PRIMITIVES.md` §1.7.1).
///
/// Distinct from [`TradeReceipt`] (v1, which always requires an escrow agent and distinct
/// funding/settlement txids) and domain-separated via `mastercoin-direct-receipt-v1\0` so
/// signatures can never replay across receipt types or settlement modes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectTradeReceipt {
    pub version: u8,
    pub mode: TradeSettlementMode,
    /// Settled L1 payment `txid` (`Some(non-zero)` for `DirectPayment` and
    /// `OptionalInsuredEscrow`; `None` for `FreeSample`).
    pub payment_txid: Option<[u8; 32]>,
    /// 32-byte off-chain commitment (e.g. SHA-256 of listing/sample delivery manifest)
    /// required for `FreeSample` (`Some(non-zero)`) and forbidden (`None`) for funded modes.
    pub sample_reference: Option<[u8; 32]>,
    /// Omni property ID (`> 0` for funded modes; `0` for `FreeSample`).
    pub property_id: u32,
    /// Settled amount in base units (`1..=MAX_INT_8_BYTES` for funded modes; `0` for `FreeSample`).
    pub amount: u64,
    /// Optional buyer-protection coverage cap in base units (`0` for non-escrow modes;
    /// `<= MAX_INT_8_BYTES` for `OptionalInsuredEscrow`). Contractual/reputational signal only.
    pub insurance_cap_willets: u64,
    pub buyer_pubkey: [u8; 33],
    pub seller_pubkey: [u8; 33],
    /// Independent escrow/insurance agent pubkey (`Some` only for `OptionalInsuredEscrow`).
    pub agent_pubkey: Option<[u8; 33]>,
    pub outcome: ReceiptOutcome,
    pub buyer_sig: Option<Vec<u8>>,
    pub seller_sig: Option<Vec<u8>>,
    pub agent_sig: Option<Vec<u8>>,
}

impl DirectTradeReceipt {
    /// Anti-Sybil disclosure required by `COMMERCE-PRIMITIVES.md` §1.7.1.
    pub const SYBIL_DISCLOSURE: &'static str = "Direct and free-sample receipts prove bilateral participation only; directories must weight them by the buyer's independent Web-of-Trust standing (seed distance/max-flow, key age, MSC-owner badge, or prior independent history) and never rank by raw receipt count.";

    /// Create a direct 2-party payment receipt (no escrow agent, 0% escrow fee).
    pub fn new_direct_payment(
        payment_txid: [u8; 32],
        property_id: u32,
        amount: u64,
        buyer_pubkey: [u8; 33],
        seller_pubkey: [u8; 33],
    ) -> Self {
        Self {
            version: 1,
            mode: TradeSettlementMode::DirectPayment,
            payment_txid: Some(payment_txid),
            sample_reference: None,
            property_id,
            amount,
            insurance_cap_willets: 0,
            buyer_pubkey,
            seller_pubkey,
            agent_pubkey: None,
            outcome: ReceiptOutcome::HappyPath,
            buyer_sig: None,
            seller_sig: None,
            agent_sig: None,
        }
    }

    /// Create a cold-start free-sample receipt (no escrow agent, zero token transfer, bound to
    /// an off-chain 32-byte `sample_reference` commitment).
    pub fn new_free_sample(
        sample_reference: [u8; 32],
        buyer_pubkey: [u8; 33],
        seller_pubkey: [u8; 33],
    ) -> Self {
        Self {
            version: 1,
            mode: TradeSettlementMode::FreeSample,
            payment_txid: None,
            sample_reference: Some(sample_reference),
            property_id: 0,
            amount: 0,
            insurance_cap_willets: 0,
            buyer_pubkey,
            seller_pubkey,
            agent_pubkey: None,
            outcome: ReceiptOutcome::HappyPath,
            buyer_sig: None,
            seller_sig: None,
            agent_sig: None,
        }
    }

    /// Create an optional insured-escrow receipt where an independent agent provides
    /// opt-in buyer-protection coverage up to `insurance_cap_willets`.
    #[allow(clippy::too_many_arguments)]
    pub fn new_optional_insured_escrow(
        payment_txid: [u8; 32],
        property_id: u32,
        amount: u64,
        insurance_cap_willets: u64,
        buyer_pubkey: [u8; 33],
        seller_pubkey: [u8; 33],
        agent_pubkey: [u8; 33],
        outcome: ReceiptOutcome,
    ) -> Self {
        Self {
            version: 1,
            mode: TradeSettlementMode::OptionalInsuredEscrow,
            payment_txid: Some(payment_txid),
            sample_reference: None,
            property_id,
            amount,
            insurance_cap_willets,
            buyer_pubkey,
            seller_pubkey,
            agent_pubkey: Some(agent_pubkey),
            outcome,
            buyer_sig: None,
            seller_sig: None,
            agent_sig: None,
        }
    }

    /// Fail-closed structural validation for all three settlement modes.
    pub fn validate(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!(
                "unsupported DirectTradeReceipt version {}",
                self.version
            ));
        }
        validate_compressed_pubkey(&self.buyer_pubkey)?;
        validate_compressed_pubkey(&self.seller_pubkey)?;
        if self.buyer_pubkey == self.seller_pubkey {
            return Err(
                "DirectTradeReceipt buyer and seller public keys must be distinct".to_string(),
            );
        }

        match self.mode {
            TradeSettlementMode::DirectPayment => {
                if self.agent_pubkey.is_some() || self.agent_sig.is_some() {
                    return Err(
                        "DirectPayment receipt must not carry agent_pubkey or agent_sig"
                            .to_string(),
                    );
                }
                match self.payment_txid {
                    Some(txid) if txid != [0u8; 32] => {}
                    _ => {
                        return Err(
                            "DirectPayment receipt requires a non-zero payment_txid".to_string()
                        );
                    }
                }
                if self.sample_reference.is_some() {
                    return Err(
                        "DirectPayment receipt must not set sample_reference".to_string(),
                    );
                }
                if self.property_id == 0 {
                    return Err("DirectPayment receipt property_id must be non-zero".to_string());
                }
                if self.amount == 0 || self.amount > MAX_INT_8_BYTES {
                    return Err(
                        "DirectPayment receipt amount must be in 1..=MAX_INT_8_BYTES".to_string(),
                    );
                }
                if self.insurance_cap_willets != 0 {
                    return Err(
                        "DirectPayment receipt must have insurance_cap_willets == 0".to_string(),
                    );
                }
                if self.outcome != ReceiptOutcome::HappyPath {
                    return Err(
                        "DirectPayment receipt outcome must be ReceiptOutcome::HappyPath"
                            .to_string(),
                    );
                }
            }
            TradeSettlementMode::FreeSample => {
                if self.agent_pubkey.is_some() || self.agent_sig.is_some() {
                    return Err(
                        "FreeSample receipt must not carry agent_pubkey or agent_sig".to_string(),
                    );
                }
                if self.payment_txid.is_some() {
                    return Err("FreeSample receipt must not set payment_txid".to_string());
                }
                match self.sample_reference {
                    Some(r) if r != [0u8; 32] => {}
                    _ => {
                        return Err(
                            "FreeSample receipt requires a non-zero sample_reference".to_string()
                        );
                    }
                }
                if self.property_id != 0 {
                    return Err("FreeSample receipt property_id must be 0".to_string());
                }
                if self.amount != 0 {
                    return Err("FreeSample receipt amount must be 0".to_string());
                }
                if self.insurance_cap_willets != 0 {
                    return Err(
                        "FreeSample receipt must have insurance_cap_willets == 0".to_string(),
                    );
                }
                if self.outcome != ReceiptOutcome::HappyPath {
                    return Err(
                        "FreeSample receipt outcome must be ReceiptOutcome::HappyPath".to_string(),
                    );
                }
            }
            TradeSettlementMode::OptionalInsuredEscrow => {
                let agent_pk = self.agent_pubkey.ok_or_else(|| {
                    "OptionalInsuredEscrow receipt requires agent_pubkey".to_string()
                })?;
                validate_compressed_pubkey(&agent_pk)?;
                if agent_pk == self.buyer_pubkey || agent_pk == self.seller_pubkey {
                    return Err(
                        "OptionalInsuredEscrow agent_pubkey must be distinct from buyer and seller"
                            .to_string(),
                    );
                }
                match self.payment_txid {
                    Some(txid) if txid != [0u8; 32] => {}
                    _ => {
                        return Err(
                            "OptionalInsuredEscrow receipt requires a non-zero payment_txid"
                                .to_string(),
                        );
                    }
                }
                if self.sample_reference.is_some() {
                    return Err(
                        "OptionalInsuredEscrow receipt must not set sample_reference".to_string(),
                    );
                }
                if self.property_id == 0 {
                    return Err(
                        "OptionalInsuredEscrow receipt property_id must be non-zero".to_string(),
                    );
                }
                if self.amount == 0 || self.amount > MAX_INT_8_BYTES {
                    return Err(
                        "OptionalInsuredEscrow receipt amount must be in 1..=MAX_INT_8_BYTES"
                            .to_string(),
                    );
                }
                if self.insurance_cap_willets > MAX_INT_8_BYTES {
                    return Err(
                        "OptionalInsuredEscrow insurance_cap_willets exceeds MAX_INT_8_BYTES"
                            .to_string(),
                    );
                }
            }
        }

        Ok(())
    }

    /// Canonical domain-separated digest with explicit presence tags (`0x00` vs `0x01`) for
    /// all optional fields so distinct modes and field combinations never collide.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(240);
        buf.extend_from_slice(DIRECT_TRADE_RECEIPT_DOMAIN);
        buf.push(self.version);
        buf.push(self.mode as u8);
        match &self.payment_txid {
            None => buf.push(0x00),
            Some(txid) => {
                buf.push(0x01);
                buf.extend_from_slice(txid);
            }
        }
        match &self.sample_reference {
            None => buf.push(0x00),
            Some(reference) => {
                buf.push(0x01);
                buf.extend_from_slice(reference);
            }
        }
        buf.extend_from_slice(&self.property_id.to_be_bytes());
        buf.extend_from_slice(&self.amount.to_be_bytes());
        buf.extend_from_slice(&self.insurance_cap_willets.to_be_bytes());
        buf.extend_from_slice(&self.buyer_pubkey);
        buf.extend_from_slice(&self.seller_pubkey);
        match &self.agent_pubkey {
            None => buf.push(0x00),
            Some(agent_pk) => {
                buf.push(0x01);
                buf.extend_from_slice(agent_pk);
            }
        }
        buf.push(self.outcome as u8);
        sha256(&buf)
    }

    pub fn sign_as_buyer(&mut self, buyer_sk: &SecretKey) -> Result<(), String> {
        self.validate()?;
        if buyer_sk.compressed_pubkey() != self.buyer_pubkey {
            return Err("secret key does not match buyer_pubkey".to_string());
        }
        let sig = buyer_sk.sign_ecdsa_der(&self.signing_digest());
        self.buyer_sig = Some(sig);
        Ok(())
    }

    pub fn sign_as_seller(&mut self, seller_sk: &SecretKey) -> Result<(), String> {
        self.validate()?;
        if seller_sk.compressed_pubkey() != self.seller_pubkey {
            return Err("secret key does not match seller_pubkey".to_string());
        }
        let sig = seller_sk.sign_ecdsa_der(&self.signing_digest());
        self.seller_sig = Some(sig);
        Ok(())
    }

    pub fn sign_as_agent(&mut self, agent_sk: &SecretKey) -> Result<(), String> {
        if self.mode != TradeSettlementMode::OptionalInsuredEscrow {
            return Err(format!(
                "cannot sign_as_agent on {} receipt",
                self.mode.as_str()
            ));
        }
        self.validate()?;
        let agent_pk = self
            .agent_pubkey
            .ok_or_else(|| "OptionalInsuredEscrow receipt missing agent_pubkey".to_string())?;
        if agent_sk.compressed_pubkey() != agent_pk {
            return Err("secret key does not match agent_pubkey".to_string());
        }
        let sig = agent_sk.sign_ecdsa_der(&self.signing_digest());
        self.agent_sig = Some(sig);
        Ok(())
    }

    /// Verify structural invariants and all present signatures, returning
    /// `(buyer_ok, seller_ok, agent_ok)`.
    /// Returns `Err` if invariants fail or any *present* signature is invalid.
    pub fn verify_signatures(&self) -> Result<(bool, bool, bool), String> {
        self.validate()?;
        let digest = self.signing_digest();

        let buyer_ok = match &self.buyer_sig {
            Some(sig) => {
                if !verify_ecdsa_der(&self.buyer_pubkey, &digest, sig)? {
                    return Err("invalid buyer signature on DirectTradeReceipt".to_string());
                }
                true
            }
            None => false,
        };
        let seller_ok = match &self.seller_sig {
            Some(sig) => {
                if !verify_ecdsa_der(&self.seller_pubkey, &digest, sig)? {
                    return Err("invalid seller signature on DirectTradeReceipt".to_string());
                }
                true
            }
            None => false,
        };
        let agent_ok = match (&self.agent_pubkey, &self.agent_sig) {
            (Some(agent_pk), Some(sig)) => {
                if !verify_ecdsa_der(agent_pk, &digest, sig)? {
                    return Err("invalid agent signature on DirectTradeReceipt".to_string());
                }
                true
            }
            (_, None) => false,
            (None, Some(_)) => {
                return Err(
                    "DirectTradeReceipt has agent_sig without agent_pubkey".to_string(),
                );
            }
        };

        Ok((buyer_ok, seller_ok, agent_ok))
    }

    /// True when the receipt meets the attestation quorum for its settlement mode:
    /// - `DirectPayment` / `FreeSample`: both buyer AND seller validly countersigned.
    /// - `OptionalInsuredEscrow`: at least 2 of the 3 distinct participants validly signed.
    pub fn is_quorum_attested(&self) -> Result<bool, String> {
        let (b, s, a) = self.verify_signatures()?;
        match self.mode {
            TradeSettlementMode::DirectPayment | TradeSettlementMode::FreeSample => Ok(b && s),
            TradeSettlementMode::OptionalInsuredEscrow => {
                let count = (b as u8) + (s as u8) + (a as u8);
                Ok(count >= 2)
            }
        }
    }

    /// Compute the buyer-weighted reputation credit contributed by this receipt under the
    /// anti-Sybil rule (`COMMERCE-PRIMITIVES.md` §1.7.1):
    /// - Fails closed (`Err`) on any structural violation or forged signature.
    /// - Returns `Ok(0)` unless the buyer *themselves* validly signed (`buyer_ok`):
    ///   attributing a buyer's WoT weight without the buyer's signature would let a
    ///   Sybil vendor plus a sockpuppet agent copy any established buyer's pubkey and
    ///   claim their full standing (seller+agent quorum alone is NOT sufficient).
    /// - Returns `Ok(0)` unless at least one counterparty (`seller_ok || agent_ok`)
    ///   also validly signed, so a lone buyer signature earns nothing.
    /// - Returns `Ok(0)` on any non-HappyPath outcome (`DisputeBuyer`, `DisputeSeller`,
    ///   `DisputeSplit`, `TimeoutRefund`): disputed or refunded trades earn no positive
    ///   vendor reputation credit.
    /// - Returns `Ok(buyer_wot_weight)` only for a HappyPath receipt countersigned by
    ///   the buyer and at least one counterparty; a buyer with zero independent WoT
    ///   standing (`buyer_wot_weight == 0`) therefore still yields `Ok(0)`.
    pub fn effective_buyer_weight(&self, buyer_wot_weight: u64) -> Result<u64, String> {
        let (buyer_ok, seller_ok, agent_ok) = self.verify_signatures()?;
        if !buyer_ok {
            return Ok(0);
        }
        if !(seller_ok || agent_ok) {
            return Ok(0);
        }
        if self.outcome != ReceiptOutcome::HappyPath {
            return Ok(0);
        }
        Ok(buyer_wot_weight)
    }

    /// Render the receipt as canonical JSON for wallets and off-chain marketplace directories.
    pub fn to_json(&self) -> String {
        let payment_txid = match &self.payment_txid {
            Some(txid) => format!("\"{}\"", hex::encode(txid)),
            None => "null".to_string(),
        };
        let sample_reference = match &self.sample_reference {
            Some(r) => format!("\"{}\"", hex::encode(r)),
            None => "null".to_string(),
        };
        let agent_pubkey = match &self.agent_pubkey {
            Some(pk) => format!("\"{}\"", hex::encode(pk)),
            None => "null".to_string(),
        };
        let buyer_sig = match &self.buyer_sig {
            Some(s) => format!("\"{}\"", hex::encode(s)),
            None => "null".to_string(),
        };
        let seller_sig = match &self.seller_sig {
            Some(s) => format!("\"{}\"", hex::encode(s)),
            None => "null".to_string(),
        };
        let agent_sig = match &self.agent_sig {
            Some(s) => format!("\"{}\"", hex::encode(s)),
            None => "null".to_string(),
        };
        let outcome = match self.outcome {
            ReceiptOutcome::HappyPath => "happy_path",
            ReceiptOutcome::DisputeBuyer => "dispute_buyer",
            ReceiptOutcome::DisputeSeller => "dispute_seller",
            ReceiptOutcome::DisputeSplit => "dispute_split",
            ReceiptOutcome::TimeoutRefund => "timeout_refund",
        };
        format!(
            "{{\"version\":{},\"mode\":\"{}\",\"escrow_required\":false,\"payment_txid\":{},\"sample_reference\":{},\"property_id\":{},\"amount\":{},\"insurance_cap_willets\":{},\"buyer_pubkey\":\"{}\",\"seller_pubkey\":\"{}\",\"agent_pubkey\":{},\"outcome\":\"{}\",\"buyer_sig\":{},\"seller_sig\":{},\"agent_sig\":{},\"sybil_disclosure\":\"{}\"}}",
            self.version,
            self.mode.as_str(),
            payment_txid,
            sample_reference,
            self.property_id,
            self.amount,
            self.insurance_cap_willets,
            hex::encode(&self.buyer_pubkey),
            hex::encode(&self.seller_pubkey),
            agent_pubkey,
            outcome,
            buyer_sig,
            seller_sig,
            agent_sig,
            escape_json(Self::SYBIL_DISCLOSURE),
        )
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Default recommended trade-size cap as a fraction of an operator's unencumbered MSC (`#1`)
/// bond (`2500 bps` = 25% of bonded MSC; `REVIVAL-ROADMAP.md`, "Why: the value proposition").
pub const DEFAULT_BOND_CAPACITY_BPS: u16 = 2_500;

/// Mandatory honesty disclosure (`COMMERCE-PRIMITIVES.md` §1.5): operator bonds are
/// publicly verifiable reputational skin-in-the-game, not consensus-slashed collateral.
pub const OPERATOR_BOND_DISCLOSURE: &str =
    "Opt-in reputational MSC (#1) bond verified against live L1 state; Omni consensus does not slash operator bonds. Unbonded (0 MSC) operators may still operate freely.";

/// Live on-chain MSC (`#1`) operator bond verification snapshot for an escrow arbitrator,
/// gasless sponsor relay, or shielded pool operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorBondStatus {
    pub address: String,
    pub available_willets: u64,
    pub reserved_willets: u64,
    pub frozen_willets: u64,
    pub bonded: bool,
    pub tier: &'static str,
    pub capacity_bps: u16,
    pub recommended_max_trade_willets: u64,
}

impl OperatorBondStatus {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"ok\":true,\"address\":\"{}\",\"property_id\":1,\"bond_msc\":\"{}\",\"reserved_msc\":\"{}\",\"frozen_msc\":\"{}\",\"bonded\":{},\"tier\":\"{}\",\"capacity_bps\":{},\"recommended_max_trade_msc\":\"{}\",\"disclosure\":\"{}\"}}",
            escape_json(&self.address),
            format_divisible_willets(self.available_willets),
            format_divisible_willets(self.reserved_willets),
            format_divisible_willets(self.frozen_willets),
            self.bonded,
            self.tier,
            self.capacity_bps,
            format_divisible_willets(self.recommended_max_trade_willets),
            escape_json(OPERATOR_BOND_DISCLOSURE),
        )
    }
}

/// Parse an Omni divisible decimal string (e.g. `"12.50000000"`, `"0"`, `"5.25"`) into exact
/// integer willets (`1e-8`) without floating-point rounding.
pub fn parse_divisible_willets(s: &str) -> Result<u64, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("empty divisible amount".to_string());
    }
    let (whole_s, frac_s) = match trimmed.split_once('.') {
        Some((w, f)) => (w, f),
        None => (trimmed, ""),
    };
    if whole_s.is_empty()
        || !whole_s.bytes().all(|b| b.is_ascii_digit())
        || !frac_s.bytes().all(|b| b.is_ascii_digit())
        || frac_s.len() > 8
    {
        return Err(format!("invalid divisible amount '{}'", trimmed));
    }
    let whole = whole_s
        .parse::<u64>()
        .map_err(|_| format!("divisible whole part overflow '{}'", trimmed))?;
    let mut frac: u64 = 0;
    for b in frac_s.bytes() {
        frac = frac * 10 + (b - b'0') as u64;
    }
    for _ in frac_s.len()..8 {
        frac *= 10;
    }
    let total = whole
        .checked_mul(100_000_000)
        .and_then(|v| v.checked_add(frac))
        .filter(|&v| v <= MAX_INT_8_BYTES)
        .ok_or_else(|| format!("divisible amount '{}' exceeds MAX_INT_8_BYTES", trimmed))?;
    Ok(total)
}

/// Format exact integer willets into an 8-decimal Omni divisible string.
pub fn format_divisible_willets(willets: u64) -> String {
    format!("{}.{:08}", willets / 100_000_000, willets % 100_000_000)
}

/// Evaluate an operator's opt-in MSC (`#1`) bond status from live L1 balance fields.
/// Only unencumbered `available_willets` count toward the active bond; `reserved` and
/// `frozen` amounts are reported separately and excluded from capacity.
pub fn evaluate_operator_bond(
    address: impl Into<String>,
    available_willets: u64,
    reserved_willets: u64,
    frozen_willets: u64,
    capacity_bps: u16,
) -> OperatorBondStatus {
    let clamped_bps = capacity_bps.min(10_000);
    let bonded = available_willets > 0;
    let tier = if bonded { "bonded" } else { "unbonded" };
    let recommended_max_trade_willets =
        (((available_willets as u128) * (clamped_bps as u128)) / 10_000u128) as u64;
    OperatorBondStatus {
        address: address.into(),
        available_willets,
        reserved_willets,
        frozen_willets,
        bonded,
        tier,
        capacity_bps: clamped_bps,
        recommended_max_trade_willets,
    }
}

#[cfg(test)]
mod bond_tests {
    use super::*;

    #[test]
    fn test_operator_bond_evaluation_unbonded_and_bonded() {
        assert_eq!(parse_divisible_willets("0").unwrap(), 0);
        assert_eq!(parse_divisible_willets("12.50000000").unwrap(), 1_250_000_000);
        assert_eq!(parse_divisible_willets("0.00000001").unwrap(), 1);
        assert!(parse_divisible_willets("-1.0").is_err());
        assert!(parse_divisible_willets("1.000000001").is_err());

        // 0 MSC available (even with reserved MSC) is unbonded — opt-in, zero gate
        let unbonded = evaluate_operator_bond("bcrt1p0", 0, 500_000_000, 0, DEFAULT_BOND_CAPACITY_BPS);
        assert!(!unbonded.bonded);
        assert_eq!(unbonded.tier, "unbonded");
        assert_eq!(unbonded.recommended_max_trade_willets, 0);

        // 40.00000000 MSC bonded at 2500 bps -> 10.00000000 MSC recommended max trade
        let bonded = evaluate_operator_bond(
            "bc1qoperator",
            4_000_000_000,
            100_000_000,
            0,
            DEFAULT_BOND_CAPACITY_BPS,
        );
        assert!(bonded.bonded);
        assert_eq!(bonded.tier, "bonded");
        assert_eq!(bonded.recommended_max_trade_willets, 1_000_000_000);
        let j = bonded.to_json();
        assert!(j.contains("\"bond_msc\":\"40.00000000\""), "{}", j);
        assert!(j.contains("\"recommended_max_trade_msc\":\"10.00000000\""), "{}", j);
        assert!(j.contains("\"tier\":\"bonded\""), "{}", j);
    }
}

#[cfg(test)]
mod direct_receipt_tests {
    use super::*;
    use mastercoin_wire::address::Network;

    fn test_key(seed: u8) -> SecretKey {
        let mut bytes = [0u8; 32];
        bytes[31] = seed;
        SecretKey::from_bytes(bytes, Network::Regtest).expect("valid test key")
    }

    #[test]
    fn test_direct_payment_happy_path_and_single_sided_not_quorum() {
        let buyer = test_key(11);
        let seller = test_key(12);
        let agent = test_key(13);
        let txid = [0x42u8; 32];

        let mut receipt = DirectTradeReceipt::new_direct_payment(
            txid,
            31,
            5_000_000_000,
            buyer.compressed_pubkey(),
            seller.compressed_pubkey(),
        );
        assert_eq!(receipt.validate(), Ok(()));
        assert_eq!(receipt.verify_signatures(), Ok((false, false, false)));
        assert_eq!(receipt.is_quorum_attested(), Ok(false));
        assert_eq!(receipt.effective_buyer_weight(500), Ok(0));

        // DirectPayment rejects agent signing
        assert!(receipt.sign_as_agent(&agent).is_err());

        // Single-sided signature is NOT enough for a direct payment receipt
        receipt.sign_as_buyer(&buyer).unwrap();
        assert_eq!(receipt.verify_signatures(), Ok((true, false, false)));
        assert_eq!(receipt.is_quorum_attested(), Ok(false));
        assert_eq!(receipt.effective_buyer_weight(500), Ok(0));

        // Countersigned by seller -> quorum attested
        receipt.sign_as_seller(&seller).unwrap();
        assert_eq!(receipt.verify_signatures(), Ok((true, true, false)));
        assert_eq!(receipt.is_quorum_attested(), Ok(true));
        // Anti-Sybil: sockpuppet buyer with 0 WoT weight yields 0 credit
        assert_eq!(receipt.effective_buyer_weight(0), Ok(0));
        // Established buyer with positive WoT standing yields positive weighted credit
        assert_eq!(receipt.effective_buyer_weight(750), Ok(750));

        let json = receipt.to_json();
        assert!(json.contains("\"mode\":\"direct_payment\""), "{}", json);
        assert!(json.contains("\"escrow_required\":false"), "{}", json);
        assert!(json.contains("\"agent_pubkey\":null"), "{}", json);
        assert!(json.contains("\"sample_reference\":null"), "{}", json);
        assert!(json.contains("\"sybil_disclosure\":"), "{}", json);
    }

    #[test]
    fn test_direct_payment_adversarial_rejections() {
        let buyer = test_key(21);
        let seller = test_key(22);
        let agent = test_key(23);

        // Zero txid
        let mut r = DirectTradeReceipt::new_direct_payment(
            [0u8; 32],
            31,
            100,
            buyer.compressed_pubkey(),
            seller.compressed_pubkey(),
        );
        assert!(r.validate().is_err());
        assert!(r.sign_as_buyer(&buyer).is_err());

        // Zero amount & > MAX_INT_8_BYTES
        r.payment_txid = Some([0x11u8; 32]);
        r.amount = 0;
        assert!(r.validate().is_err());
        r.amount = MAX_INT_8_BYTES + 1;
        assert!(r.validate().is_err());
        r.amount = 100;

        // Zero property_id
        r.property_id = 0;
        assert!(r.validate().is_err());
        r.property_id = 31;

        // Self-signing Sybil (buyer == seller)
        let self_r = DirectTradeReceipt::new_direct_payment(
            [0x11u8; 32],
            31,
            100,
            buyer.compressed_pubkey(),
            buyer.compressed_pubkey(),
        );
        assert!(self_r.validate().is_err());

        // Stray agent_pubkey or stray agent_sig
        let mut stray = r.clone();
        stray.agent_pubkey = Some(agent.compressed_pubkey());
        assert!(stray.validate().is_err());
        stray.agent_pubkey = None;
        stray.agent_sig = Some(vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]);
        assert!(stray.validate().is_err());

        // Dispute outcome invalid for DirectPayment
        let mut bad_outcome = r.clone();
        bad_outcome.outcome = ReceiptOutcome::DisputeBuyer;
        assert!(bad_outcome.validate().is_err());

        // Non-zero insurance_cap_willets invalid for DirectPayment
        let mut bad_cap = r.clone();
        bad_cap.insurance_cap_willets = 1;
        assert!(bad_cap.validate().is_err());

        // Sample reference forbidden on DirectPayment
        let mut bad_ref = r.clone();
        bad_ref.sample_reference = Some([0x22u8; 32]);
        assert!(bad_ref.validate().is_err());

        // Tampered amount after signing invalidates signature
        r.sign_as_buyer(&buyer).unwrap();
        r.sign_as_seller(&seller).unwrap();
        assert_eq!(r.is_quorum_attested(), Ok(true));
        r.amount = 101;
        assert!(r.verify_signatures().is_err());
        assert!(r.effective_buyer_weight(1000).is_err());
    }

    #[test]
    fn test_free_sample_happy_path_and_adversarial_rejections() {
        let buyer = test_key(31);
        let seller = test_key(32);
        let agent = test_key(33);
        let sample_ref = sha256(b"free-sample-listing-42-manifest");

        let mut sample = DirectTradeReceipt::new_free_sample(
            sample_ref,
            buyer.compressed_pubkey(),
            seller.compressed_pubkey(),
        );
        assert_eq!(sample.validate(), Ok(()));
        assert!(sample.sign_as_agent(&agent).is_err());

        sample.sign_as_buyer(&buyer).unwrap();
        assert_eq!(sample.is_quorum_attested(), Ok(false));
        sample.sign_as_seller(&seller).unwrap();
        assert_eq!(sample.is_quorum_attested(), Ok(true));
        assert_eq!(sample.effective_buyer_weight(0), Ok(0));
        assert_eq!(sample.effective_buyer_weight(250), Ok(250));

        let json = sample.to_json();
        assert!(json.contains("\"mode\":\"free_sample\""), "{}", json);
        assert!(json.contains("\"payment_txid\":null"), "{}", json);
        assert!(json.contains("\"property_id\":0"), "{}", json);
        assert!(json.contains("\"amount\":0"), "{}", json);

        // Adversarial checks
        let mut bad = sample.clone();
        bad.sample_reference = Some([0u8; 32]);
        assert!(bad.validate().is_err());

        let mut bad_amt = sample.clone();
        bad_amt.amount = 1;
        assert!(bad_amt.validate().is_err());

        let mut bad_prop = sample.clone();
        bad_prop.property_id = 1;
        assert!(bad_prop.validate().is_err());

        let mut bad_tx = sample.clone();
        bad_tx.payment_txid = Some([0x99u8; 32]);
        assert!(bad_tx.validate().is_err());

        let mut bad_agent = sample.clone();
        bad_agent.agent_pubkey = Some(agent.compressed_pubkey());
        assert!(bad_agent.validate().is_err());

        let self_sample = DirectTradeReceipt::new_free_sample(
            sample_ref,
            seller.compressed_pubkey(),
            seller.compressed_pubkey(),
        );
        assert!(self_sample.validate().is_err());
    }

    #[test]
    fn test_optional_insured_escrow_quorum_and_bounds() {
        let buyer = test_key(41);
        let seller = test_key(42);
        let agent = test_key(43);
        let txid = [0x77u8; 32];

        let mut insured = DirectTradeReceipt::new_optional_insured_escrow(
            txid,
            31,
            10_000_000_000,
            10_000_000_000,
            buyer.compressed_pubkey(),
            seller.compressed_pubkey(),
            agent.compressed_pubkey(),
            ReceiptOutcome::DisputeBuyer,
        );
        assert_eq!(insured.validate(), Ok(()));

        // 2-of-3 quorum attested by buyer + agent (even if seller refuses to sign dispute)
        insured.sign_as_buyer(&buyer).unwrap();
        assert_eq!(insured.is_quorum_attested(), Ok(false));
        insured.sign_as_agent(&agent).unwrap();
        assert_eq!(insured.verify_signatures(), Ok((true, false, true)));
        assert_eq!(insured.is_quorum_attested(), Ok(true));
        // DisputeBuyer outcome earns NO positive buyer-weighted credit, even with a
        // buyer+agent quorum (non-HappyPath credit inversion fix).
        assert_eq!(insured.effective_buyer_weight(900), Ok(0));

        let json = insured.to_json();
        assert!(json.contains("\"mode\":\"optional_insured_escrow\""), "{}", json);
        assert!(json.contains("\"insurance_cap_willets\":10000000000"), "{}", json);
        assert!(json.contains("\"outcome\":\"dispute_buyer\""), "{}", json);

        // Missing agent_pubkey fails
        let mut no_agent = insured.clone();
        no_agent.agent_pubkey = None;
        assert!(no_agent.validate().is_err());

        // Agent colliding with buyer or seller fails
        let mut dup_agent = insured.clone();
        dup_agent.agent_pubkey = Some(buyer.compressed_pubkey());
        assert!(dup_agent.validate().is_err());
        dup_agent.agent_pubkey = Some(seller.compressed_pubkey());
        assert!(dup_agent.validate().is_err());

        // Insurance cap above MAX_INT_8_BYTES fails
        let mut bad_cap = insured.clone();
        bad_cap.insurance_cap_willets = MAX_INT_8_BYTES + 1;
        assert!(bad_cap.validate().is_err());

        // Forged seller signature (signed with wrong key) fails verification
        let mut forged = insured.clone();
        forged.seller_sig = Some(agent.sign_ecdsa_der(&forged.signing_digest()));
        assert!(forged.verify_signatures().is_err());
    }

    #[test]
    fn test_effective_buyer_weight_requires_buyer_sig_and_happy_path() {
        let buyer = test_key(61);
        let seller = test_key(62);
        let agent = test_key(63);
        let txid = [0x88u8; 32];

        let insured_with = |outcome: ReceiptOutcome| {
            DirectTradeReceipt::new_optional_insured_escrow(
                txid,
                31,
                10_000_000_000,
                10_000_000_000,
                buyer.compressed_pubkey(),
                seller.compressed_pubkey(),
                agent.compressed_pubkey(),
                outcome,
            )
        };

        // SPOOF CASE: seller + agent sign, buyer never signs (buyer_sig = None).
        // The receipt IS quorum-attested (2-of-3), but the named buyer's WoT weight
        // must NOT be attributable without the buyer's own signature.
        let mut spoof = insured_with(ReceiptOutcome::HappyPath);
        spoof.sign_as_seller(&seller).unwrap();
        spoof.sign_as_agent(&agent).unwrap();
        assert_eq!(spoof.verify_signatures(), Ok((false, true, true)));
        assert_eq!(spoof.is_quorum_attested(), Ok(true));
        assert_eq!(spoof.effective_buyer_weight(900), Ok(0));

        // Buyer alone (no counterparty countersignature) earns nothing.
        let mut buyer_only = insured_with(ReceiptOutcome::HappyPath);
        buyer_only.sign_as_buyer(&buyer).unwrap();
        assert_eq!(buyer_only.effective_buyer_weight(900), Ok(0));

        // Non-HappyPath outcomes earn no positive credit even with buyer + agent.
        for outcome in [
            ReceiptOutcome::DisputeBuyer,
            ReceiptOutcome::TimeoutRefund,
            ReceiptOutcome::DisputeSplit,
            ReceiptOutcome::DisputeSeller,
        ] {
            let mut r = insured_with(outcome);
            r.sign_as_buyer(&buyer).unwrap();
            r.sign_as_agent(&agent).unwrap();
            assert_eq!(r.is_quorum_attested(), Ok(true));
            assert_eq!(r.effective_buyer_weight(900), Ok(0), "outcome {:?}", outcome);
        }

        // Positive control: HappyPath + buyer + one counterparty earns full weight.
        let mut happy = insured_with(ReceiptOutcome::HappyPath);
        happy.sign_as_buyer(&buyer).unwrap();
        happy.sign_as_agent(&agent).unwrap();
        assert_eq!(happy.effective_buyer_weight(900), Ok(900));
        let mut happy2 = insured_with(ReceiptOutcome::HappyPath);
        happy2.sign_as_buyer(&buyer).unwrap();
        happy2.sign_as_seller(&seller).unwrap();
        assert_eq!(happy2.effective_buyer_weight(900), Ok(900));
    }

    #[test]
    fn test_cross_domain_and_cross_mode_non_replay() {
        let buyer = test_key(51);
        let seller = test_key(52);
        let agent = test_key(53);
        let txid = [0x55u8; 32];

        let v1_escrow = TradeReceipt::new(
            [0x54u8; 32],
            txid,
            31,
            1_000,
            buyer.compressed_pubkey(),
            seller.compressed_pubkey(),
            agent.compressed_pubkey(),
            ReceiptOutcome::HappyPath,
        );
        let direct = DirectTradeReceipt::new_direct_payment(
            txid,
            31,
            1_000,
            buyer.compressed_pubkey(),
            seller.compressed_pubkey(),
        );
        let sample = DirectTradeReceipt::new_free_sample(
            txid,
            buyer.compressed_pubkey(),
            seller.compressed_pubkey(),
        );
        let insured = DirectTradeReceipt::new_optional_insured_escrow(
            txid,
            31,
            1_000,
            0,
            buyer.compressed_pubkey(),
            seller.compressed_pubkey(),
            agent.compressed_pubkey(),
            ReceiptOutcome::HappyPath,
        );

        let d_v1 = v1_escrow.signing_digest();
        let d_direct = direct.signing_digest();
        let d_sample = sample.signing_digest();
        let d_insured = insured.signing_digest();

        assert_ne!(d_v1, d_direct);
        assert_ne!(d_v1, d_insured);
        assert_ne!(d_direct, d_sample);
        assert_ne!(d_direct, d_insured);
        assert_ne!(d_sample, d_insured);

        // Signature generated for DirectPayment cannot validate on OptionalInsuredEscrow
        let mut signed_direct = direct;
        signed_direct.sign_as_buyer(&buyer).unwrap();
        let mut replay_target = insured;
        replay_target.buyer_sig = signed_direct.buyer_sig.clone();
        assert!(replay_target.verify_signatures().is_err());
    }
}

