//! Gemini rehearsal blockers B2/B3/B6 — pure-function regression tests.
//! Mocked-RPC end-to-end coverage for B1/B4/B5 daemon paths is still
//! outstanding (see PR report); these tests pin the localized guards.

use mastercoin_swap::journal::SwapPhase;
use mastercoin_swap::monero_leg::MoneroIncomingTransfer;
use mastercoin_swap::omni_leg::{validate_timeout_ordering, validate_timeout_ordering_elapsed};

fn transfer(unlock_time: Option<u64>, locked: bool, dss: bool, in_pool: bool) -> MoneroIncomingTransfer {
    MoneroIncomingTransfer {
        txid: "aa".repeat(32),
        amount_piconero: 500_000_000_000,
        confirmations: 12,
        address: String::new(),
        unlock_time,
        locked,
        double_spend_seen: dss,
        in_pool,
    }
}

#[test]
fn b2_timelocked_or_flagged_xmr_lock_refused() {
    // Year-2100 unlock_time attack.
    assert!(!transfer(Some(4_102_444_800), true, false, false).acceptable_for_lock(10));
    // Missing unlock_time fails closed.
    assert!(!transfer(None, false, false, false).acceptable_for_lock(10));
    // Double-spend seen refused.
    assert!(!transfer(Some(0), false, true, false).acceptable_for_lock(10));
    // Still locked at the 10-conf window refused.
    assert!(!transfer(Some(0), true, false, false).acceptable_for_lock(10));
    // Pool (unconfirmed) transfer never counts as a confirmed lock.
    assert!(!transfer(Some(0), false, false, true).acceptable_for_lock(0));
    // Clean confirmed lock accepted.
    assert!(transfer(Some(0), false, false, false).acceptable_for_lock(10));
}

#[test]
fn b6_elapsed_btc_confs_shrink_csv_window() {
    // Legacy boundary still holds with zero elapsed confirmations.
    assert!(validate_timeout_ordering(20, 10).is_ok());
    // After btc_min_confs=6 elapse before XMR funding only 14 blocks
    // remain: the same (20, 10) configuration must now refuse.
    assert!(validate_timeout_ordering_elapsed(20, 6, 10).is_err());
    // Funding verified near CSV maturity leaves no safe lead time.
    assert!(validate_timeout_ordering_elapsed(144, 142, 10).is_err());
    // Generous Signet window with normal elapsed confs still passes.
    assert!(validate_timeout_ordering_elapsed(144, 6, 10).is_ok());
}

#[test]
fn b3_broadcast_phases_are_non_terminal_and_round_trip() {
    for phase in [
        SwapPhase::BtcRefundBroadcast,
        SwapPhase::XmrSweepBroadcast,
        SwapPhase::XmrRefundBroadcast,
    ] {
        assert!(!phase.is_terminal(), "{} must retain secrets", phase.as_str());
        assert_eq!(SwapPhase::parse(phase.as_str()).unwrap(), phase);
    }
    assert!(SwapPhase::BtcRefunded.is_terminal());
    assert!(SwapPhase::XmrSwept.is_terminal());
    assert!(SwapPhase::XmrRefunded.is_terminal());
}
