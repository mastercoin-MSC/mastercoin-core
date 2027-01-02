//! Integration & adversarial tests for `mastercoin_swap::fee_reliability` (`RT-M4`):
//! - Bitcoin BIP-125 RBF deadline-aware escalation, poisoned oracle cap, dust floor
//! - EVM EIP-1559 stuck-tx same-nonce replacement, late-claim cutoff, gas cap, overflow
//! - Multi-RPC eclipse-resistance quorum, Sybil dedup, chain-split & stall detection

use mastercoin_swap::fee_reliability::{
    compute_btc_rbf_escalation, plan_evm_stuck_tx_replacement, verify_rpc_quorum, BtcFeePolicy,
    BtcRbfRequest, EvmGasPolicy, EvmPendingTx, RpcQuorumPolicy, RpcTipObservation,
};

#[test]
fn btc_rbf_urgency_multipliers_bip125_and_caps() {
    let policy = BtcFeePolicy::default();

    // Normal window (>12 blocks): 1.0x mempool rate, respects +25% prev bump.
    let normal = compute_btc_rbf_escalation(
        &policy,
        &BtcRbfRequest {
            principal_sats: 1_000_000,
            vbytes: 150,
            prev_fee_sats: 1_500,
            mempool_next_block_sat_vb: 10,
            blocks_until_csv_expiry: 30,
            is_emergency_deadline: false,
        },
    )
    .expect("normal escalation");
    assert_eq!(normal.urgency_multiplier_bps, 10_000);
    assert_eq!(normal.new_fee_sats, 1_875); // 1500 * 1.25
    assert!(!normal.capped_by_policy);

    // 10 blocks left -> 1.5x, 5 blocks left -> 2.0x, 2 blocks left -> 3.0x.
    let u15 = compute_btc_rbf_escalation(
        &policy,
        &BtcRbfRequest {
            principal_sats: 1_000_000,
            vbytes: 150,
            prev_fee_sats: 1_000,
            mempool_next_block_sat_vb: 10,
            blocks_until_csv_expiry: 10,
            is_emergency_deadline: false,
        },
    )
    .unwrap();
    assert_eq!(u15.urgency_multiplier_bps, 15_000);
    assert_eq!(u15.new_fee_sats, 2_250);

    let u20 = compute_btc_rbf_escalation(
        &policy,
        &BtcRbfRequest {
            principal_sats: 1_000_000,
            vbytes: 150,
            prev_fee_sats: 1_000,
            mempool_next_block_sat_vb: 10,
            blocks_until_csv_expiry: 5,
            is_emergency_deadline: false,
        },
    )
    .unwrap();
    assert_eq!(u20.urgency_multiplier_bps, 20_000);
    assert_eq!(u20.new_fee_sats, 3_000);

    let u30 = compute_btc_rbf_escalation(
        &policy,
        &BtcRbfRequest {
            principal_sats: 1_000_000,
            vbytes: 150,
            prev_fee_sats: 1_000,
            mempool_next_block_sat_vb: 10,
            blocks_until_csv_expiry: 2,
            is_emergency_deadline: false,
        },
    )
    .unwrap();
    assert_eq!(u30.urgency_multiplier_bps, 30_000);
    assert_eq!(u30.new_fee_sats, 4_500);

    // Poisoned fee oracle (100,000 sat/vB) is capped at 5% of principal (50,000 sats).
    let capped = compute_btc_rbf_escalation(
        &policy,
        &BtcRbfRequest {
            principal_sats: 1_000_000,
            vbytes: 150,
            prev_fee_sats: 1_000,
            mempool_next_block_sat_vb: 100_000,
            blocks_until_csv_expiry: 1,
            is_emergency_deadline: true,
        },
    )
    .expect("capped cleanly");
    assert!(capped.capped_by_policy);
    assert_eq!(capped.new_fee_sats, 50_000);
    assert_eq!(capped.net_output_sats, 950_000);

    // Dust floor violation & BIP-125 exceeding cap fail closed.
    assert!(compute_btc_rbf_escalation(
        &policy,
        &BtcRbfRequest {
            principal_sats: 546,
            vbytes: 150,
            prev_fee_sats: 0,
            mempool_next_block_sat_vb: 1,
            blocks_until_csv_expiry: 10,
            is_emergency_deadline: false,
        }
    )
    .is_err());

    assert!(compute_btc_rbf_escalation(
        &policy,
        &BtcRbfRequest {
            principal_sats: 10_000, // 5% cap = 500 sats
            vbytes: 200,
            prev_fee_sats: 400, // bip125_min = 600 > 500
            mempool_next_block_sat_vb: 10,
            blocks_until_csv_expiry: 5,
            is_emergency_deadline: false,
        }
    )
    .is_err());

    // Misconfigured > 25% fee policy is hard-refused.
    let bad_policy = BtcFeePolicy {
        max_fee_bps_of_principal: 2_501,
        ..BtcFeePolicy::default()
    };
    assert!(compute_btc_rbf_escalation(
        &bad_policy,
        &BtcRbfRequest {
            principal_sats: 1_000_000,
            vbytes: 150,
            prev_fee_sats: 1_000,
            mempool_next_block_sat_vb: 10,
            blocks_until_csv_expiry: 20,
            is_emergency_deadline: false,
        }
    )
    .is_err());
}

#[test]
fn evm_stuck_tx_replacement_nonce_bumps_deadline_and_caps() {
    let policy = EvmGasPolicy::default();
    let base_now = 1_800_000_000u64;
    let pending_claim = EvmPendingTx {
        chain_id: 421614,
        nonce: 42,
        gas_limit: 120_000,
        max_fee_per_gas_wei: 10_000_000_000,      // 10 gwei
        max_priority_fee_per_gas_wei: 1_000_000_000, // 1 gwei
        submitted_unix: base_now - 300,
        swap_t1_unix: base_now + 10_000,
        is_claim: true,
    };

    // Normal replacement (+25%), identical nonce preserved.
    let rep = plan_evm_stuck_tx_replacement(
        &policy,
        &pending_claim,
        4_000_000_000,
        1_000_000_000,
        base_now,
    )
    .expect("normal replacement");
    assert_eq!(rep.nonce, 42);
    assert_eq!(rep.chain_id, 421614);
    assert!(!rep.emergency_mode);
    assert_eq!(rep.max_priority_fee_per_gas_wei, 1_250_000_000);
    assert_eq!(rep.max_fee_per_gas_wei, 12_500_000_000);

    // Emergency window (<= 3600s left, > 1800s safety buffer): +50% bump even if wait < 120s.
    let mut emerg_claim = pending_claim.clone();
    emerg_claim.submitted_unix = base_now - 30;
    emerg_claim.swap_t1_unix = base_now + 3_000;
    let rep_e = plan_evm_stuck_tx_replacement(
        &policy,
        &emerg_claim,
        4_000_000_000,
        1_000_000_000,
        base_now,
    )
    .expect("emergency claim replacement");
    assert!(rep_e.emergency_mode);
    assert_eq!(rep_e.max_priority_fee_per_gas_wei, 1_500_000_000);
    assert_eq!(rep_e.max_fee_per_gas_wei, 15_000_000_000);

    // Late claim inside final 1800s safety margin MUST be refused.
    let mut late_claim = pending_claim.clone();
    late_claim.swap_t1_unix = base_now + 1_800;
    assert!(plan_evm_stuck_tx_replacement(&policy, &late_claim, 4_000_000_000, 1_000_000_000, base_now)
        .unwrap_err()
        .contains("safety buffer"));

    // Post-t1 refund replacement IS allowed (never stranded).
    let mut post_t1_refund = pending_claim.clone();
    post_t1_refund.is_claim = false;
    post_t1_refund.swap_t1_unix = base_now - 60;
    let rep_ref = plan_evm_stuck_tx_replacement(
        &policy,
        &post_t1_refund,
        4_000_000_000,
        1_000_000_000,
        base_now,
    )
    .expect("post-t1 refund replacement");
    assert!(rep_ref.emergency_mode);
    assert_eq!(rep_ref.nonce, 42);

    // Premature replacement before min_stuck_wait_secs refused.
    let mut fresh = pending_claim.clone();
    fresh.submitted_unix = base_now - 10;
    assert!(
        plan_evm_stuck_tx_replacement(&policy, &fresh, 4_000_000_000, 1_000_000_000, base_now)
            .is_err()
    );

    // Gas-cost cap breach and u128 overflow refused.
    assert!(plan_evm_stuck_tx_replacement(
        &policy,
        &pending_claim,
        500_000_000_000, // 2x = 1000 gwei * 120k = 0.12 ETH > 0.05 ETH cap
        1_000_000_000,
        base_now,
    )
    .is_err());

    let mut overflow_tx = pending_claim.clone();
    overflow_tx.max_fee_per_gas_wei = u128::MAX;
    assert!(plan_evm_stuck_tx_replacement(&policy, &overflow_tx, 1, 1, base_now).is_err());
}

#[test]
fn rpc_quorum_guard_consensus_sybil_fork_skew_and_stall_checks() {
    let now = 1_800_000_000u64;
    let policy = RpcQuorumPolicy::new(421614, 2, 2);
    let obs_a = RpcTipObservation {
        endpoint_id: "rpc-alpha".to_string(),
        chain_id: 421614,
        finalized_height: 100,
        finalized_block_hash: [0xAA; 32],
        finalized_timestamp: now - 30,
    };
    let obs_b = RpcTipObservation {
        endpoint_id: "rpc-beta".to_string(),
        chain_id: 421614,
        finalized_height: 102,
        finalized_block_hash: [0xBB; 32],
        finalized_timestamp: now - 10,
    };
    let obs_c = RpcTipObservation {
        endpoint_id: "rpc-gamma".to_string(),
        chain_id: 421614,
        finalized_height: 100,
        finalized_block_hash: [0xAA; 32],
        finalized_timestamp: now - 25,
    };

    // 2-of-2 & 3-of-3 honest agreement returns conservative min height & max timestamp.
    let c2 = verify_rpc_quorum(&policy, &[obs_a.clone(), obs_b.clone()], now).expect("2-of-2");
    assert_eq!(c2.conservative_finalized_height, 100);
    assert_eq!(c2.max_observed_height, 102);
    assert_eq!(c2.conservative_timestamp, now - 10);
    assert_eq!(c2.quorum_size, 2);

    let c3 = verify_rpc_quorum(&policy, &[obs_a.clone(), obs_b.clone(), obs_c.clone()], now)
        .expect("3-of-3");
    assert_eq!(c3.quorum_size, 3);

    // min_quorum < 2 and single observation refused.
    assert!(verify_rpc_quorum(
        &RpcQuorumPolicy::new(421614, 1, 2),
        &[obs_a.clone()],
        now
    )
    .is_err());
    assert!(verify_rpc_quorum(&policy, &[obs_a.clone()], now).is_err());

    // Duplicate endpoint_id (case-insensitive) Sybil attempt refused.
    let mut dup = obs_a.clone();
    dup.endpoint_id = "RPC-ALPHA".to_string();
    assert!(verify_rpc_quorum(&policy, &[obs_a.clone(), dup], now)
        .unwrap_err()
        .contains("Sybil"));

    // Wrong chain_id and zero hash refused.
    let mut wrong_chain = obs_b.clone();
    wrong_chain.chain_id = 42161;
    assert!(verify_rpc_quorum(&policy, &[obs_a.clone(), wrong_chain], now).is_err());

    let mut zero_hash = obs_b.clone();
    zero_hash.finalized_block_hash = [0u8; 32];
    assert!(verify_rpc_quorum(&policy, &[obs_a.clone(), zero_hash], now).is_err());

    // Same height, conflicting block hash (active chain split / fake conf eclipse) refused.
    let mut fork = obs_c.clone();
    fork.finalized_block_hash = [0xCC; 32];
    assert!(verify_rpc_quorum(&policy, &[obs_a.clone(), fork], now)
        .unwrap_err()
        .contains("chain split"));

    // Excessive height skew refused.
    let mut far = obs_b.clone();
    far.finalized_height = 103; // skew 3 > max 2
    assert!(verify_rpc_quorum(&policy, &[obs_a.clone(), far], now)
        .unwrap_err()
        .contains("eclipse"));

    // Stalled and future-skewed timestamps refused.
    let mut stalled = obs_b.clone();
    stalled.finalized_timestamp = now - 1_801;
    assert!(verify_rpc_quorum(&policy, &[obs_a.clone(), stalled], now)
        .unwrap_err()
        .contains("stalled"));

    let mut future = obs_b.clone();
    future.finalized_timestamp = now + 301;
    assert!(verify_rpc_quorum(&policy, &[obs_a, future], now)
        .unwrap_err()
        .contains("leads host clock"));
}
