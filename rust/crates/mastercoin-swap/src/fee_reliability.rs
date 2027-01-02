//! Deadline-aware stuck-transaction fee escalation (Bitcoin BIP-125 RBF &
//! EVM EIP-1559 replacement, `RT-M4`) and multi-RPC eclipse-resistance quorum
//! verification (`RpcQuorumGuard`).
//!
//! Pure `std`-only, zero external `crates.io` dependencies, fail-closed on
//! every arithmetic overflow, poisoned fee oracle, dust-floor violation,
//! late-claim race, Sybil endpoint duplication, and chain-split observation.

use std::collections::{HashMap, HashSet};

/// Hard safety ceiling preventing any fee policy from spending > 25% of swap principal.
pub const HARD_MAX_FEE_BPS_CEILING: u64 = 2_500;
/// Minimum acceptable EVM gas bump in bps (`11_250` = +12.5%, strictly above Geth/Nethermind 10% floor).
pub const HARD_MIN_EVM_BUMP_BPS: u64 = 11_250;
/// Standard Bitcoin economic dust floor (sats).
pub const DEFAULT_DUST_FLOOR_SATS: u64 = 546;

/// Policy governing Bitcoin BIP-125 RBF fee escalation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtcFeePolicy {
    pub min_relay_sat_vb: u64,
    pub min_bump_bps: u64,
    pub max_fee_sats: u64,
    pub max_fee_bps_of_principal: u64,
    pub dust_floor_sats: u64,
}

impl Default for BtcFeePolicy {
    fn default() -> Self {
        Self {
            min_relay_sat_vb: 1,
            min_bump_bps: 12_500, // +25%
            max_fee_sats: 100_000,
            max_fee_bps_of_principal: 500, // 5%
            dust_floor_sats: DEFAULT_DUST_FLOOR_SATS,
        }
    }
}

/// Request describing a stuck Bitcoin transaction awaiting RBF replacement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtcRbfRequest {
    pub principal_sats: u64,
    pub vbytes: u64,
    pub prev_fee_sats: u64,
    pub mempool_next_block_sat_vb: u64,
    pub blocks_until_csv_expiry: u32,
    pub is_emergency_deadline: bool,
}

/// Computed, policy-bounded Bitcoin RBF escalation decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtcRbfDecision {
    pub new_fee_sats: u64,
    pub effective_sat_vb: u64,
    pub urgency_multiplier_bps: u64,
    pub capped_by_policy: bool,
    pub net_output_sats: u64,
}

fn ceil_mul_bps_u64(val: u64, bps: u64) -> Result<u64, String> {
    let prod = (val as u128)
        .checked_mul(bps as u128)
        .ok_or_else(|| "u64 bps multiplication overflow".to_string())?;
    let rounded = prod
        .checked_add(9_999)
        .ok_or_else(|| "u64 bps rounding overflow".to_string())?
        / 10_000;
    u64::try_from(rounded).map_err(|_| "bps result overflows u64".to_string())
}

fn ceil_mul_bps_u128(val: u128, bps: u64) -> Result<u128, String> {
    let b = bps as u128;
    let q = val / 10_000;
    let r = val % 10_000;
    let hi = q
        .checked_mul(b)
        .ok_or_else(|| "u128 bps multiplication overflow".to_string())?;
    let rem_prod = r
        .checked_mul(b)
        .and_then(|v| v.checked_add(9_999))
        .ok_or_else(|| "u128 bps remainder overflow".to_string())?;
    hi.checked_add(rem_prod / 10_000)
        .ok_or_else(|| "u128 bps sum overflow".to_string())
}

/// Compute a safe, BIP-125 compliant Bitcoin RBF replacement fee bounded by policy and dust floor.
pub fn compute_btc_rbf_escalation(
    policy: &BtcFeePolicy,
    req: &BtcRbfRequest,
) -> Result<BtcRbfDecision, String> {
    if req.vbytes == 0 {
        return Err("vbytes must be > 0".to_string());
    }
    if policy.max_fee_bps_of_principal == 0
        || policy.max_fee_bps_of_principal > HARD_MAX_FEE_BPS_CEILING
    {
        return Err(format!(
            "max_fee_bps_of_principal {} outside 1..={HARD_MAX_FEE_BPS_CEILING}",
            policy.max_fee_bps_of_principal
        ));
    }
    if req.principal_sats <= policy.dust_floor_sats {
        return Err(format!(
            "principal_sats {} must exceed dust floor {}",
            req.principal_sats, policy.dust_floor_sats
        ));
    }

    let mut urgency_multiplier_bps: u64 = if req.blocks_until_csv_expiry <= 3 {
        30_000 // 3.0x
    } else if req.blocks_until_csv_expiry <= 6 {
        20_000 // 2.0x
    } else if req.blocks_until_csv_expiry <= 12 {
        15_000 // 1.5x
    } else {
        10_000 // 1.0x
    };
    if req.is_emergency_deadline && urgency_multiplier_bps < 20_000 {
        urgency_multiplier_bps = 20_000;
    }

    let relay_floor = policy.min_relay_sat_vb.max(1);
    let base_rate = req.mempool_next_block_sat_vb.max(relay_floor);
    let target_rate = ceil_mul_bps_u64(base_rate, urgency_multiplier_bps).unwrap_or(u64::MAX);
    let target_fee = req.vbytes.saturating_mul(target_rate);

    let bip125_min = req
        .prev_fee_sats
        .saturating_add(req.vbytes.saturating_mul(relay_floor));
    let prev_bump = ceil_mul_bps_u64(req.prev_fee_sats, policy.min_bump_bps.max(10_001))
        .unwrap_or(u64::MAX);
    let desired_fee = target_fee.max(bip125_min).max(prev_bump);

    let pct_cap = ((req.principal_sats as u128)
        .saturating_mul(policy.max_fee_bps_of_principal as u128)
        / 10_000) as u64;
    let dust_cap = req.principal_sats - policy.dust_floor_sats;
    let effective_max_fee = policy.max_fee_sats.min(pct_cap).min(dust_cap);

    if bip125_min > effective_max_fee {
        return Err(format!(
            "BIP-125 minimum replacement fee {bip125_min} sats exceeds safe fee ceiling {effective_max_fee} sats"
        ));
    }

    let (new_fee_sats, capped_by_policy) = if desired_fee > effective_max_fee {
        (effective_max_fee, true)
    } else {
        (desired_fee, false)
    };
    let effective_sat_vb = new_fee_sats.saturating_add(req.vbytes - 1) / req.vbytes;
    let net_output_sats = req.principal_sats - new_fee_sats;

    Ok(BtcRbfDecision {
        new_fee_sats,
        effective_sat_vb,
        urgency_multiplier_bps,
        capped_by_policy,
        net_output_sats,
    })
}

/// Policy governing EVM EIP-1559 stuck-transaction same-nonce replacements (`RT-M4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvmGasPolicy {
    pub min_bump_bps: u64,
    pub emergency_bump_bps: u64,
    pub emergency_window_secs: u64,
    pub min_claim_safety_secs: u64,
    pub max_gas_cost_wei: u128,
    pub min_stuck_wait_secs: u64,
}

impl Default for EvmGasPolicy {
    fn default() -> Self {
        Self {
            min_bump_bps: 12_500,       // +25%
            emergency_bump_bps: 15_000, // +50%
            emergency_window_secs: 3_600,
            min_claim_safety_secs: 1_800,
            max_gas_cost_wei: 50_000_000_000_000_000, // 0.05 ETH
            min_stuck_wait_secs: 120,
        }
    }
}

/// Pending EVM swap transaction eligible for same-nonce gas replacement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvmPendingTx {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee_per_gas_wei: u128,
    pub max_priority_fee_per_gas_wei: u128,
    pub submitted_unix: u64,
    pub swap_t1_unix: u64,
    pub is_claim: bool,
}

/// Replacement EVM EIP-1559 fee parameters keeping the exact pending `nonce`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvmReplacementTx {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee_per_gas_wei: u128,
    pub max_priority_fee_per_gas_wei: u128,
    pub max_total_gas_wei: u128,
    pub emergency_mode: bool,
}

/// Plan a safe same-nonce EIP-1559 replacement for a stuck EVM swap transaction.
pub fn plan_evm_stuck_tx_replacement(
    policy: &EvmGasPolicy,
    pending: &EvmPendingTx,
    base_fee_wei: u128,
    suggested_priority_wei: u128,
    now_unix: u64,
) -> Result<EvmReplacementTx, String> {
    if pending.gas_limit == 0 {
        return Err("gas_limit must be > 0".to_string());
    }
    if policy.min_bump_bps < HARD_MIN_EVM_BUMP_BPS {
        return Err(format!(
            "EVM min_bump_bps {} must be >= {HARD_MIN_EVM_BUMP_BPS} (+12.5%)",
            policy.min_bump_bps
        ));
    }
    if pending.max_fee_per_gas_wei < pending.max_priority_fee_per_gas_wei {
        return Err(
            "pending max_fee_per_gas_wei must be >= max_priority_fee_per_gas_wei".to_string(),
        );
    }

    if pending.is_claim && now_unix.saturating_add(policy.min_claim_safety_secs) >= pending.swap_t1_unix {
        return Err(format!(
            "refusing late EVM claim() replacement inside final {}s safety buffer before t1={}",
            policy.min_claim_safety_secs, pending.swap_t1_unix
        ));
    }

    let emergency_mode = (pending.swap_t1_unix > now_unix
        && pending.swap_t1_unix.saturating_sub(now_unix) <= policy.emergency_window_secs)
        || (!pending.is_claim && now_unix >= pending.swap_t1_unix);

    let waited = now_unix.saturating_sub(pending.submitted_unix);
    if !emergency_mode && waited < policy.min_stuck_wait_secs {
        return Err(format!(
            "pending tx waited {waited}s < min_stuck_wait_secs {}",
            policy.min_stuck_wait_secs
        ));
    }

    let bump_bps = if emergency_mode {
        policy.emergency_bump_bps.max(policy.min_bump_bps)
    } else {
        policy.min_bump_bps
    };

    let min_next_prio = pending
        .max_priority_fee_per_gas_wei
        .checked_add(1)
        .ok_or_else(|| "max_priority_fee_per_gas_wei overflow".to_string())?;
    let bumped_prio = ceil_mul_bps_u128(pending.max_priority_fee_per_gas_wei, bump_bps)?;
    let new_priority = bumped_prio.max(suggested_priority_wei).max(min_next_prio);

    let min_next_max = pending
        .max_fee_per_gas_wei
        .checked_add(1)
        .ok_or_else(|| "max_fee_per_gas_wei overflow".to_string())?;
    let bumped_max = ceil_mul_bps_u128(pending.max_fee_per_gas_wei, bump_bps)?;
    let base_floor = base_fee_wei
        .checked_mul(2)
        .and_then(|v| v.checked_add(new_priority))
        .ok_or_else(|| "base_fee floor overflow".to_string())?;
    let new_max_fee = bumped_max
        .max(base_floor)
        .max(new_priority)
        .max(min_next_max);

    let max_total_gas_wei = (pending.gas_limit as u128)
        .checked_mul(new_max_fee)
        .ok_or_else(|| "max total gas cost overflows u128".to_string())?;
    if max_total_gas_wei > policy.max_gas_cost_wei {
        return Err(format!(
            "replacement max total gas cost {max_total_gas_wei} wei exceeds cap {} wei",
            policy.max_gas_cost_wei
        ));
    }

    Ok(EvmReplacementTx {
        chain_id: pending.chain_id,
        nonce: pending.nonce,
        gas_limit: pending.gas_limit,
        max_fee_per_gas_wei: new_max_fee,
        max_priority_fee_per_gas_wei: new_priority,
        max_total_gas_wei,
        emergency_mode,
    })
}

/// Policy for multi-RPC eclipse-resistance and chain-split detection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcQuorumPolicy {
    pub expected_chain_id: u64,
    pub min_quorum: usize,
    pub max_height_skew: u64,
    pub max_stall_secs: u64,
    pub max_future_skew_secs: u64,
}

impl RpcQuorumPolicy {
    pub fn new(expected_chain_id: u64, min_quorum: usize, max_height_skew: u64) -> Self {
        Self {
            expected_chain_id,
            min_quorum,
            max_height_skew,
            max_stall_secs: 1_800,
            max_future_skew_secs: 300,
        }
    }
}

/// Finalized chain-tip snapshot reported by a single independent RPC endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcTipObservation {
    pub endpoint_id: String,
    pub chain_id: u64,
    pub finalized_height: u64,
    pub finalized_block_hash: [u8; 32],
    pub finalized_timestamp: u64,
}

/// Conservative quorum agreement returned by [`verify_rpc_quorum`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumTipConsensus {
    pub chain_id: u64,
    pub quorum_size: usize,
    pub conservative_finalized_height: u64,
    pub max_observed_height: u64,
    pub conservative_timestamp: u64,
    pub agreed_endpoints: Vec<String>,
}

/// Cross-check finalized chain tips across independent RPC endpoints (anti-eclipse).
pub fn verify_rpc_quorum(
    policy: &RpcQuorumPolicy,
    observations: &[RpcTipObservation],
    host_now_unix: u64,
) -> Result<QuorumTipConsensus, String> {
    if policy.min_quorum < 2 {
        return Err("min_quorum must be >= 2 for eclipse resistance".to_string());
    }
    if observations.len() < policy.min_quorum {
        return Err(format!(
            "insufficient RPC observations: got {}, require >= {}",
            observations.len(),
            policy.min_quorum
        ));
    }

    let mut seen_endpoints: HashSet<String> = HashSet::with_capacity(observations.len());
    let mut hash_by_height: HashMap<u64, [u8; 32]> = HashMap::with_capacity(observations.len());
    let mut min_height = u64::MAX;
    let mut max_height = 0u64;
    let mut max_ts = 0u64;
    let mut agreed_endpoints = Vec::with_capacity(observations.len());

    for obs in observations {
        let ep = obs.endpoint_id.trim();
        if ep.is_empty() {
            return Err("RPC endpoint_id must not be empty".to_string());
        }
        if !seen_endpoints.insert(ep.to_ascii_lowercase()) {
            return Err(format!(
                "duplicate RPC endpoint_id refused (Sybil quorum guard): {ep}"
            ));
        }
        if obs.chain_id != policy.expected_chain_id {
            return Err(format!(
                "RPC {ep} chain_id mismatch: got {}, expected {}",
                obs.chain_id, policy.expected_chain_id
            ));
        }
        if obs.finalized_block_hash == [0u8; 32] {
            return Err(format!("RPC {ep} reported zero finalized_block_hash"));
        }
        if obs.finalized_timestamp > host_now_unix.saturating_add(policy.max_future_skew_secs) {
            return Err(format!(
                "RPC {ep} timestamp {} leads host clock {host_now_unix} by > {}s",
                obs.finalized_timestamp, policy.max_future_skew_secs
            ));
        }
        if host_now_unix > obs.finalized_timestamp.saturating_add(policy.max_stall_secs) {
            return Err(format!(
                "RPC {ep} timestamp {} lags host clock {host_now_unix} by > {}s (stalled)",
                obs.finalized_timestamp, policy.max_stall_secs
            ));
        }
        if let Some(prev_hash) = hash_by_height.get(&obs.finalized_height) {
            if *prev_hash != obs.finalized_block_hash {
                return Err(format!(
                    "chain split detected at height {}: RPC {ep} reported conflicting block hash",
                    obs.finalized_height
                ));
            }
        } else {
            hash_by_height.insert(obs.finalized_height, obs.finalized_block_hash);
        }

        min_height = min_height.min(obs.finalized_height);
        max_height = max_height.max(obs.finalized_height);
        max_ts = max_ts.max(obs.finalized_timestamp);
        agreed_endpoints.push(ep.to_string());
    }

    if max_height.saturating_sub(min_height) > policy.max_height_skew {
        return Err(format!(
            "RPC height skew {} exceeds max_height_skew {} (possible eclipse attack)",
            max_height.saturating_sub(min_height),
            policy.max_height_skew
        ));
    }

    Ok(QuorumTipConsensus {
        chain_id: policy.expected_chain_id,
        quorum_size: observations.len(),
        conservative_finalized_height: min_height,
        max_observed_height: max_height,
        conservative_timestamp: max_ts,
        agreed_endpoints,
    })
}
