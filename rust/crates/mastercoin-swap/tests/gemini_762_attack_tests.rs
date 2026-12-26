//! PR #762 Gemini FAIL attack tests (B1/B2 predicates + journal guards).
use mastercoin_swap::daemon::{btc_funding_output_verified, xmr_lock_transfer_verified};
use mastercoin_swap::monero_leg::MoneroIncomingTransfer;

fn t(amount: u64, addr: &str, confs: u64) -> MoneroIncomingTransfer {
    MoneroIncomingTransfer { txid: "ab".repeat(32), amount_piconero: amount, confirmations: confs, address: addr.to_string(), unlock_time: Some(0), locked: false, double_spend_seen: false, in_pool: false }
}

#[test]
fn b1_one_piconero_and_wrong_address_attacks_refused() {
    let txid = "ab".repeat(32);
    // 1-piconero drain attempt against a 0.5 XMR swap.
    assert!(!xmr_lock_transfer_verified(&[t(1, "lockaddr", 20)], &txid, "lockaddr", 500_000_000_000, 10));
    // Full amount but to an unrelated address in the open wallet.
    assert!(!xmr_lock_transfer_verified(&[t(500_000_000_000, "otheraddr", 20)], &txid, "lockaddr", 500_000_000_000, 10));
    // Full amount/address but below the confirmation floor.
    assert!(!xmr_lock_transfer_verified(&[t(500_000_000_000, "lockaddr", 1)], &txid, "lockaddr", 500_000_000_000, 10));
    // Unknown txid.
    assert!(!xmr_lock_transfer_verified(&[t(500_000_000_000, "lockaddr", 20)], &"cd".repeat(32), "lockaddr", 500_000_000_000, 10));
    // Honest full lock passes; overpayment also passes.
    assert!(xmr_lock_transfer_verified(&[t(500_000_000_000, "lockaddr", 20)], &txid, "lockaddr", 500_000_000_000, 10));
    assert!(xmr_lock_transfer_verified(&[t(600_000_000_000, "lockaddr", 20)], &txid, "lockaddr", 500_000_000_000, 10));
}

#[test]
fn b1_timelocked_xmr_lock_refused_for_presig() {
    let txid = "ab".repeat(32);
    let mut locked = t(500_000_000_000, "lockaddr", 20);
    locked.locked = true;
    assert!(!xmr_lock_transfer_verified(&[locked], &txid, "lockaddr", 500_000_000_000, 10));
    let mut pool = t(500_000_000_000, "lockaddr", 20);
    pool.in_pool = true;
    assert!(!xmr_lock_transfer_verified(&[pool], &txid, "lockaddr", 500_000_000_000, 10));
}

#[test]
fn b2_dust_output_cannot_pin_funding_outpoint() {
    // 330-sat Taproot dust vs agreed 100_000 sats.
    assert!(!btc_funding_output_verified(330, "5120aa", "5120aa", 100_000));
    assert!(!btc_funding_output_verified(0, "5120aa", "5120aa", 100_000));
    // Full amount to the wrong script.
    assert!(!btc_funding_output_verified(100_000, "5120bb", "5120aa", 100_000));
    assert!(btc_funding_output_verified(100_000, "5120AA", "5120aa", 100_000));
    assert!(btc_funding_output_verified(100_001, "5120aa", "5120aa", 100_000));
}
