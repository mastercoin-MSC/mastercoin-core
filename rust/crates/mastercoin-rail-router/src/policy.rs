//! Per-rail receive policy and deterministic routing decisions.

use crate::error::RouterError;
use crate::rail::{AssetId, Rail};

/// Allowed settlement mechanisms for a conversion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettlementMode {
    DirectAtomic,
    TwoHopAtomic,
    BondedSolverRfq,
}

impl SettlementMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DirectAtomic => "direct-atomic",
            Self::TwoHopAtomic => "two-hop-atomic",
            Self::BondedSolverRfq => "bonded-solver-rfq",
        }
    }
}

/// Three-mode per-rail receive policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReceivePolicy {
    /// Incoming funds stay on the seed-derived native rail address.
    HoldNative,
    /// Incoming funds trigger Exact-Output settlement into the target asset.
    AutoConvert {
        target_rail: Rail,
        target_asset: AssetId,
    },
    /// Land native first; convert later on demand.
    OnDemand,
}

impl ReceivePolicy {
    pub fn validate(&self, trustless_only: bool) -> Result<(), RouterError> {
        match self {
            Self::HoldNative | Self::OnDemand => Ok(()),
            Self::AutoConvert {
                target_rail,
                target_asset,
            } => {
                if target_asset.rail != *target_rail {
                    return Err(RouterError::PolicyRejected {
                        reason: "AutoConvert target_asset.rail must match target_rail".to_string(),
                    });
                }
                target_asset.validate(trustless_only)
            }
        }
    }

    pub fn to_canonical_json(&self) -> String {
        match self {
            Self::HoldNative => "{\"mode\":\"hold-native\"}".to_string(),
            Self::OnDemand => "{\"mode\":\"on-demand\"}".to_string(),
            Self::AutoConvert {
                target_rail,
                target_asset,
            } => format!(
                "{{\"mode\":\"auto-convert\",\"target_asset\":\"{}\",\"target_rail\":\"{}\"}}",
                json_escape(&target_asset.symbol),
                target_rail.as_str()
            ),
        }
    }

    /// Canonical JSON including custom rail ids so `Custom(1)` and `Custom(2)` cannot collide.
    pub fn to_canonical_json_with_rail_id(&self) -> String {
        match self {
            Self::AutoConvert {
                target_rail: Rail::Custom(id),
                target_asset,
            } => format!(
                "{{\"mode\":\"auto-convert\",\"target_asset\":\"{}\",\"target_rail\":\"custom\",\"target_rail_id\":{}}}",
                json_escape(&target_asset.symbol),
                id
            ),
            other => other.to_canonical_json(),
        }
    }
}

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Bounds and allowed modes for one rail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyRule {
    pub rail: Rail,
    pub receive: ReceivePolicy,
    pub min_amount: u128,
    pub max_amount: u128,
    pub max_fee_bps: u32,
    pub max_quote_ttl_secs: u64,
    pub allowed_modes: Vec<SettlementMode>,
}

impl PolicyRule {
    pub fn validate(&self, trustless_only: bool) -> Result<(), RouterError> {
        if self.min_amount == 0 || self.max_amount < self.min_amount {
            return Err(RouterError::BoundsViolation {
                reason: "min/max amount bounds are invalid".to_string(),
            });
        }
        if self.max_fee_bps > 10_000 {
            return Err(RouterError::FeeTooHigh {
                max_bps: 10_000,
                provided: self.max_fee_bps,
            });
        }
        if self.max_quote_ttl_secs == 0 {
            return Err(RouterError::BoundsViolation {
                reason: "max_quote_ttl_secs must be > 0".to_string(),
            });
        }
        if self.allowed_modes.is_empty() {
            return Err(RouterError::BoundsViolation {
                reason: "at least one settlement mode is required".to_string(),
            });
        }
        self.receive.validate(trustless_only)
    }

    pub fn allows_mode(&self, mode: SettlementMode) -> bool {
        self.allowed_modes.contains(&mode)
    }
}

/// Inbound receipt observed by the wallet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InboundEvent {
    pub rail: Rail,
    pub asset: AssetId,
    pub amount: u128,
    pub now_unix: u64,
}

/// Outbound conversion request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundRequest {
    pub source_rail: Rail,
    pub source_asset: AssetId,
    pub source_amount: u128,
    pub target_rail: Rail,
    pub target_asset: AssetId,
    pub exact_output: u128,
    pub preferred_mode: Option<SettlementMode>,
    pub now_unix: u64,
}

/// Deterministic routing outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RoutingDecision {
    HoldNative {
        rail: Rail,
        asset: AssetId,
        amount: u128,
    },
    AutoConvert {
        source_rail: Rail,
        source_asset: AssetId,
        amount: u128,
        target_rail: Rail,
        target_asset: AssetId,
        max_fee_bps: u32,
        max_quote_ttl_secs: u64,
        allowed_modes: Vec<SettlementMode>,
    },
    OnDemandHold {
        rail: Rail,
        asset: AssetId,
        amount: u128,
    },
    RequestQuotes {
        source_rail: Rail,
        source_asset: AssetId,
        target_rail: Rail,
        target_asset: AssetId,
        exact_output: u128,
        max_fee_bps: u32,
        max_quote_ttl_secs: u64,
        allowed_modes: Vec<SettlementMode>,
    },
    Reject {
        reason: String,
    },
}

/// Evaluates inbound receipts and outbound conversion requests.
#[derive(Clone, Debug)]
pub struct PolicyEngine {
    pub trustless_only: bool,
    pub rules: Vec<PolicyRule>,
}

impl PolicyEngine {
    pub fn new(trustless_only: bool, rules: Vec<PolicyRule>) -> Result<Self, RouterError> {
        if rules.is_empty() {
            return Err(RouterError::BoundsViolation {
                reason: "policy engine requires at least one rule".to_string(),
            });
        }
        for rule in &rules {
            rule.validate(trustless_only)?;
        }
        Ok(Self {
            trustless_only,
            rules,
        })
    }

    fn rule_for(&self, rail: &Rail) -> Option<&PolicyRule> {
        self.rules.iter().find(|r| r.rail == *rail)
    }

    /// Decide how an inbound receipt is handled.
    pub fn evaluate_inbound(&self, event: &InboundEvent) -> RoutingDecision {
        if let Err(e) = event.asset.validate(self.trustless_only) {
            return RoutingDecision::Reject {
                reason: e.to_string(),
            };
        }
        if event.asset.rail != event.rail {
            return RoutingDecision::Reject {
                reason: "inbound asset rail mismatch".to_string(),
            };
        }
        let Some(rule) = self.rule_for(&event.rail) else {
            return RoutingDecision::Reject {
                reason: "no policy rule for inbound rail".to_string(),
            };
        };
        if event.amount < rule.min_amount || event.amount > rule.max_amount {
            return RoutingDecision::Reject {
                reason: "inbound amount outside policy bounds".to_string(),
            };
        }
        match &rule.receive {
            ReceivePolicy::HoldNative => RoutingDecision::HoldNative {
                rail: event.rail.clone(),
                asset: event.asset.clone(),
                amount: event.amount,
            },
            ReceivePolicy::OnDemand => RoutingDecision::OnDemandHold {
                rail: event.rail.clone(),
                asset: event.asset.clone(),
                amount: event.amount,
            },
            ReceivePolicy::AutoConvert {
                target_rail,
                target_asset,
            } => {
                if let Err(e) = target_asset.validate(self.trustless_only) {
                    return RoutingDecision::Reject {
                        reason: e.to_string(),
                    };
                }
                RoutingDecision::AutoConvert {
                    source_rail: event.rail.clone(),
                    source_asset: event.asset.clone(),
                    amount: event.amount,
                    target_rail: target_rail.clone(),
                    target_asset: target_asset.clone(),
                    max_fee_bps: rule.max_fee_bps,
                    max_quote_ttl_secs: rule.max_quote_ttl_secs,
                    allowed_modes: rule.allowed_modes.clone(),
                }
            }
        }
    }

    /// Decide how an outbound conversion is quoted.
    pub fn evaluate_outbound(&self, req: &OutboundRequest) -> RoutingDecision {
        if let Err(e) = req.source_asset.validate(self.trustless_only) {
            return RoutingDecision::Reject {
                reason: e.to_string(),
            };
        }
        if let Err(e) = req.target_asset.validate(self.trustless_only) {
            return RoutingDecision::Reject {
                reason: e.to_string(),
            };
        }
        if req.source_asset.rail != req.source_rail || req.target_asset.rail != req.target_rail {
            return RoutingDecision::Reject {
                reason: "outbound asset/rail mismatch".to_string(),
            };
        }
        if req.exact_output == 0 || req.source_amount == 0 {
            return RoutingDecision::Reject {
                reason: "outbound amounts must be > 0".to_string(),
            };
        }
        let Some(rule) = self.rule_for(&req.source_rail) else {
            return RoutingDecision::Reject {
                reason: "no policy rule for outbound source rail".to_string(),
            };
        };
        if req.source_amount < rule.min_amount || req.source_amount > rule.max_amount {
            return RoutingDecision::Reject {
                reason: "outbound amount outside policy bounds".to_string(),
            };
        }
        if matches!(rule.receive, ReceivePolicy::HoldNative) {
            return RoutingDecision::Reject {
                reason: "HoldNative forbids outbound conversion on this rail".to_string(),
            };
        }
        let mut modes = rule.allowed_modes.clone();
        if let Some(pref) = req.preferred_mode {
            if !rule.allows_mode(pref) {
                return RoutingDecision::Reject {
                    reason: "preferred settlement mode not allowed".to_string(),
                };
            }
            modes = vec![pref];
        }
        RoutingDecision::RequestQuotes {
            source_rail: req.source_rail.clone(),
            source_asset: req.source_asset.clone(),
            target_rail: req.target_rail.clone(),
            target_asset: req.target_asset.clone(),
            exact_output: req.exact_output,
            max_fee_bps: rule.max_fee_bps,
            max_quote_ttl_secs: rule.max_quote_ttl_secs,
            allowed_modes: modes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xmr_rule(policy: ReceivePolicy) -> PolicyRule {
        PolicyRule {
            rail: Rail::Monero,
            receive: policy,
            min_amount: 1,
            max_amount: 1_000_000_000_000,
            max_fee_bps: 50,
            max_quote_ttl_secs: 120,
            allowed_modes: vec![
                SettlementMode::DirectAtomic,
                SettlementMode::TwoHopAtomic,
                SettlementMode::BondedSolverRfq,
            ],
        }
    }

    #[test]
    fn inbound_three_modes() {
        let hold = PolicyEngine::new(true, vec![xmr_rule(ReceivePolicy::HoldNative)]).unwrap();
        let event = InboundEvent {
            rail: Rail::Monero,
            asset: AssetId::new(Rail::Monero, "XMR", true).unwrap(),
            amount: 100,
            now_unix: 1,
        };
        assert!(matches!(
            hold.evaluate_inbound(&event),
            RoutingDecision::HoldNative { .. }
        ));

        let auto = PolicyEngine::new(
            true,
            vec![xmr_rule(ReceivePolicy::AutoConvert {
                target_rail: Rail::MastercoinShielded,
                target_asset: AssetId::new(Rail::MastercoinShielded, "MSC", true).unwrap(),
            })],
        )
        .unwrap();
        assert!(matches!(
            auto.evaluate_inbound(&event),
            RoutingDecision::AutoConvert { .. }
        ));

        let od = PolicyEngine::new(true, vec![xmr_rule(ReceivePolicy::OnDemand)]).unwrap();
        assert!(matches!(
            od.evaluate_inbound(&event),
            RoutingDecision::OnDemandHold { .. }
        ));
    }

    #[test]
    fn hold_native_blocks_outbound() {
        let hold = PolicyEngine::new(true, vec![xmr_rule(ReceivePolicy::HoldNative)]).unwrap();
        let req = OutboundRequest {
            source_rail: Rail::Monero,
            source_asset: AssetId::new(Rail::Monero, "XMR", true).unwrap(),
            source_amount: 100,
            target_rail: Rail::BitcoinL1,
            target_asset: AssetId::new(Rail::BitcoinL1, "BTC", true).unwrap(),
            exact_output: 50,
            preferred_mode: Some(SettlementMode::DirectAtomic),
            now_unix: 1,
        };
        assert!(matches!(
            hold.evaluate_outbound(&req),
            RoutingDecision::Reject { .. }
        ));
    }
}
