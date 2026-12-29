//! Exact-Output RFQ engine. Accounting is integer-only (`u128`).

use std::collections::BTreeSet;

use crate::error::RouterError;
use crate::hash::sha256;
use crate::policy::SettlementMode;
use crate::rail::{required_bond, AssetId, RailAddress};

/// User request: exact output the receiver must obtain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuoteRequest {
    pub request_id: [u8; 32],
    pub source_asset: AssetId,
    pub target_asset: AssetId,
    pub output_amount: u128,
    pub destination: RailAddress,
    pub max_fee_bps: u32,
    pub max_quote_ttl_secs: u64,
    pub allowed_modes: Vec<SettlementMode>,
    pub created_at: u64,
    pub trustless_only: bool,
}

impl QuoteRequest {
    pub fn validate(&self) -> Result<(), RouterError> {
        self.source_asset.validate(self.trustless_only)?;
        self.target_asset.validate(self.trustless_only)?;
        self.destination.validate(self.trustless_only)?;
        if self.destination.rail != self.target_asset.rail {
            return Err(RouterError::PolicyRejected {
                reason: "destination rail must match target asset rail".to_string(),
            });
        }
        if self.output_amount == 0 {
            return Err(RouterError::InvalidAmount {
                reason: "exact output_amount must be > 0".to_string(),
            });
        }
        if self.max_fee_bps > 10_000 {
            return Err(RouterError::FeeTooHigh {
                max_bps: 10_000,
                provided: self.max_fee_bps,
            });
        }
        if self.allowed_modes.is_empty() {
            return Err(RouterError::SettlementModeNotAllowed);
        }
        if self.request_id != self.compute_request_id() {
            return Err(RouterError::PolicyRejected {
                reason: "request_id does not match canonical request terms".to_string(),
            });
        }
        Ok(())
    }

    /// Canonical request id from fields (caller may also supply an explicit id).
    pub fn compute_request_id(&self) -> [u8; 32] {
        let mut pre = Vec::new();
        pre.extend_from_slice(b"Mastercoin:RailRouter:rfq-req:v1");
        push_lp(&mut pre, self.source_asset.symbol.as_bytes());
        pre.push(self.source_asset.rail.tag());
        pre.extend_from_slice(&self.source_asset.rail.custom_id().to_be_bytes());
        push_lp(&mut pre, self.target_asset.symbol.as_bytes());
        pre.push(self.target_asset.rail.tag());
        pre.extend_from_slice(&self.target_asset.rail.custom_id().to_be_bytes());
        pre.extend_from_slice(&self.output_amount.to_be_bytes());
        pre.push(self.destination.rail.tag());
        pre.extend_from_slice(&self.destination.rail.custom_id().to_be_bytes());
        push_lp(&mut pre, self.destination.value.as_bytes());
        pre.extend_from_slice(&self.created_at.to_be_bytes());
        pre.extend_from_slice(&self.max_fee_bps.to_be_bytes());
        pre.extend_from_slice(&self.max_quote_ttl_secs.to_be_bytes());
        pre.push(self.allowed_modes.len() as u8);
        for mode in &self.allowed_modes {
            pre.push(mode_tag(*mode));
        }
        pre.push(u8::from(self.trustless_only));
        sha256(&pre)
    }
}

fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Competing solver bid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolverQuote {
    pub quote_id: [u8; 32],
    pub request_id: [u8; 32],
    pub solver_id: String,
    pub input_amount: u128,
    pub output_amount: u128,
    pub fee_bps: u32,
    pub created_at: u64,
    pub expires_at: u64,
    pub settlement_mode: SettlementMode,
    pub solver_bond_amount: u128,
    pub nonce: [u8; 32],
}

impl SolverQuote {
    pub fn compute_quote_id(&self) -> [u8; 32] {
        let mut pre = Vec::new();
        pre.extend_from_slice(b"Mastercoin:RailRouter:rfq-quote:v1");
        pre.extend_from_slice(&self.request_id);
        pre.extend_from_slice(self.solver_id.as_bytes());
        pre.extend_from_slice(&self.input_amount.to_be_bytes());
        pre.extend_from_slice(&self.output_amount.to_be_bytes());
        pre.extend_from_slice(&self.fee_bps.to_be_bytes());
        pre.extend_from_slice(&self.created_at.to_be_bytes());
        pre.extend_from_slice(&self.expires_at.to_be_bytes());
        pre.push(mode_tag(self.settlement_mode));
        pre.extend_from_slice(&self.solver_bond_amount.to_be_bytes());
        pre.extend_from_slice(&self.nonce);
        sha256(&pre)
    }

    /// Validate a quote against a request and the current clock.
    pub fn validate_against(&self, req: &QuoteRequest, now_unix: u64) -> Result<(), RouterError> {
        req.validate()?;
        if self.quote_id != self.compute_quote_id() {
            return Err(RouterError::PolicyRejected {
                reason: "quote_id does not match canonical quote terms".to_string(),
            });
        }
        if self.solver_id.is_empty() || self.solver_id.len() > 128 {
            return Err(RouterError::PolicyRejected {
                reason: "solver_id length out of range".to_string(),
            });
        }
        if self.request_id != req.request_id {
            return Err(RouterError::PolicyRejected {
                reason: "quote request_id mismatch".to_string(),
            });
        }
        if self.output_amount != req.output_amount {
            return Err(RouterError::OutputMismatch {
                expected: req.output_amount,
                provided: self.output_amount,
            });
        }
        if self.input_amount == 0 {
            return Err(RouterError::InvalidAmount {
                reason: "input_amount must be > 0".to_string(),
            });
        }
        if self.fee_bps > req.max_fee_bps {
            return Err(RouterError::FeeTooHigh {
                max_bps: req.max_fee_bps,
                provided: self.fee_bps,
            });
        }
        if now_unix < self.created_at {
            return Err(RouterError::QuoteNotYetValid);
        }
        if now_unix >= self.expires_at {
            return Err(RouterError::QuoteExpired);
        }
        let ttl = self
            .expires_at
            .checked_sub(self.created_at)
            .ok_or(RouterError::Overflow)?;
        if ttl == 0 || ttl > req.max_quote_ttl_secs {
            return Err(RouterError::BoundsViolation {
                reason: "quote TTL exceeds policy max_quote_ttl_secs".to_string(),
            });
        }
        if !req.allowed_modes.contains(&self.settlement_mode) {
            return Err(RouterError::SettlementModeNotAllowed);
        }
        if self.settlement_mode == SettlementMode::BondedSolverRfq {
            let need = required_bond(req.output_amount)?;
            if self.solver_bond_amount < need {
                return Err(RouterError::UnderCollateralized {
                    required: need,
                    provided: self.solver_bond_amount,
                });
            }
        }
        // Overflow probe: fee math must succeed for this input.
        let _ = crate::rail::fee_amount(self.input_amount, self.fee_bps)?;
        Ok(())
    }
}

fn mode_tag(mode: SettlementMode) -> u8 {
    match mode {
        SettlementMode::DirectAtomic => 1,
        SettlementMode::TwoHopAtomic => 2,
        SettlementMode::BondedSolverRfq => 3,
    }
}

/// Quote book with replay protection.
#[derive(Clone, Debug, Default)]
pub struct QuoteBook {
    quotes: Vec<SolverQuote>,
    spent_quote_ids: BTreeSet<[u8; 32]>,
    spent_nonces: BTreeSet<[u8; 32]>,
}

impl QuoteBook {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a quote. Duplicate quote_id or nonce is a replay.
    pub fn insert(&mut self, quote: SolverQuote) -> Result<(), RouterError> {
        if quote.quote_id != quote.compute_quote_id() {
            return Err(RouterError::PolicyRejected {
                reason: "quote_id does not match canonical quote terms".to_string(),
            });
        }
        if self.spent_quote_ids.contains(&quote.quote_id)
            || self.quotes.iter().any(|q| q.quote_id == quote.quote_id)
        {
            return Err(RouterError::ReplayDetected {
                kind: "quote_id".to_string(),
            });
        }
        if self.spent_nonces.contains(&quote.nonce)
            || self.quotes.iter().any(|q| q.nonce == quote.nonce)
        {
            return Err(RouterError::ReplayDetected {
                kind: "nonce".to_string(),
            });
        }
        self.quotes.push(quote);
        Ok(())
    }

    pub fn quotes(&self) -> &[SolverQuote] {
        &self.quotes
    }

    /// Mark a quote as spent so it cannot be filled again.
    pub fn mark_spent(&mut self, quote_id: &[u8; 32], nonce: &[u8; 32]) -> Result<(), RouterError> {
        if self.spent_quote_ids.contains(quote_id) || self.spent_nonces.contains(nonce) {
            return Err(RouterError::ReplayDetected {
                kind: "spent quote".to_string(),
            });
        }
        self.spent_quote_ids.insert(*quote_id);
        self.spent_nonces.insert(*nonce);
        Ok(())
    }

    pub fn is_spent(&self, quote_id: &[u8; 32]) -> bool {
        self.spent_quote_ids.contains(quote_id)
    }
}

/// Select the best acceptable quote. Deterministic tie-break.
pub fn select_best_quote(
    book: &QuoteBook,
    req: &QuoteRequest,
    now_unix: u64,
) -> Result<SolverQuote, RouterError> {
    req.validate()?;
    let mut best: Option<SolverQuote> = None;
    for quote in book.quotes() {
        if book.is_spent(&quote.quote_id) {
            continue;
        }
        if quote.validate_against(req, now_unix).is_err() {
            continue;
        }
        best = Some(match best {
            None => quote.clone(),
            Some(cur) => better_quote(cur, quote.clone()),
        });
    }
    best.ok_or(RouterError::EmptyQuoteBook)
}

fn better_quote(a: SolverQuote, b: SolverQuote) -> SolverQuote {
    match a.input_amount.cmp(&b.input_amount) {
        core::cmp::Ordering::Less => a,
        core::cmp::Ordering::Greater => b,
        core::cmp::Ordering::Equal => match a.fee_bps.cmp(&b.fee_bps) {
            core::cmp::Ordering::Less => a,
            core::cmp::Ordering::Greater => b,
            core::cmp::Ordering::Equal => match a.expires_at.cmp(&b.expires_at) {
                core::cmp::Ordering::Less => a,
                core::cmp::Ordering::Greater => b,
                core::cmp::Ordering::Equal => match a.solver_id.cmp(&b.solver_id) {
                    core::cmp::Ordering::Less => a,
                    core::cmp::Ordering::Greater => b,
                    core::cmp::Ordering::Equal => {
                        if a.quote_id <= b.quote_id {
                            a
                        } else {
                            b
                        }
                    }
                },
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rail::Rail;

    fn dest() -> RailAddress {
        RailAddress::parse(
            Rail::Monero,
            crate::addr::encode_monero_address(0x2a, &[0x11; 32], &[0x22; 32]),
            true,
        )
        .unwrap()
    }

    fn request() -> QuoteRequest {
        let mut req = QuoteRequest {
            request_id: [0u8; 32],
            source_asset: AssetId::new(Rail::Aleo, "USDCx", false).unwrap(),
            target_asset: AssetId::new(Rail::Monero, "XMR", true).unwrap(),
            output_amount: 1_000,
            destination: dest(),
            max_fee_bps: 50,
            max_quote_ttl_secs: 60,
            allowed_modes: vec![
                SettlementMode::BondedSolverRfq,
                SettlementMode::TwoHopAtomic,
            ],
            created_at: 100,
            trustless_only: false,
        };
        req.request_id = req.compute_request_id();
        req
    }

    fn quote(
        req: &QuoteRequest,
        solver: &str,
        input: u128,
        nonce_byte: u8,
        bond: u128,
    ) -> SolverQuote {
        let mut q = SolverQuote {
            quote_id: [0u8; 32],
            request_id: req.request_id,
            solver_id: solver.to_string(),
            input_amount: input,
            output_amount: req.output_amount,
            fee_bps: 10,
            created_at: 100,
            expires_at: 150,
            settlement_mode: SettlementMode::BondedSolverRfq,
            solver_bond_amount: bond,
            nonce: [nonce_byte; 32],
        };
        q.quote_id = q.compute_quote_id();
        q
    }

    #[test]
    fn selects_lowest_input_and_rejects_underbond() {
        let req = request();
        let need = required_bond(req.output_amount).unwrap();
        let mut book = QuoteBook::new();
        book.insert(quote(&req, "b", 120, 2, need)).unwrap();
        book.insert(quote(&req, "a", 110, 1, need)).unwrap();
        let best = select_best_quote(&book, &req, 110).unwrap();
        assert_eq!(best.solver_id, "a");
        assert_eq!(best.input_amount, 110);

        let mut bad = QuoteBook::new();
        let under = quote(&req, "c", 100, 3, need - 1);
        bad.insert(under).unwrap();
        assert!(select_best_quote(&bad, &req, 110).is_err());
    }

    #[test]
    fn expired_and_replay_rejected() {
        let req = request();
        let need = required_bond(req.output_amount).unwrap();
        let q = quote(&req, "a", 110, 1, need);
        assert!(q.validate_against(&req, 150).is_err());

        let mut book = QuoteBook::new();
        book.insert(q.clone()).unwrap();
        assert!(book.insert(q.clone()).is_err());
        book.mark_spent(&q.quote_id, &q.nonce).unwrap();
        assert!(book.mark_spent(&q.quote_id, &q.nonce).is_err());
    }
}
