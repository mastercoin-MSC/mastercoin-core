//! SR-5 attack suite (Rule A): canonical deposit sync, single reserve
//! turnstile, crash-safe in-flight peg-outs, and #689 exit-address hardening.
//! Each test shows one concrete attack being refused. No sockets are bound.

use mastercoin_shielded::l1_bridge::{
    validate_exit_address_hardened, L1BridgeWatcher, OmniRpcClient, PendingPegout, ReserveCredit,
    BTC_ASSET_ID, OMNI_EXODUS_ADDRESS,
};
use mastercoin_wire::single_use::CanonicalDepositKey;

const MAINNET_PEG: &str = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
const MAINNET_DEST: &str = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2";
const TAPROOT_MAINNET: &str = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
const SEGWIT_TESTNET: &str = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
const SEGWIT_REGTEST: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";

fn watcher(peg: &str) -> L1BridgeWatcher {
    L1BridgeWatcher::new(
        OmniRpcClient::new("127.0.0.1:1"),
        "127.0.0.1:1",
        "00",
        peg,
        &[BTC_ASSET_ID, 1, 31],
        1,
    )
}

fn unique_state_path(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "mc-sr5-attack-{tag}-{}-{nanos}.json",
        std::process::id()
    ))
}

#[test]
fn attack_taproot_self_loop_and_exodus_pegouts_refused() {
    let mut w = watcher(MAINNET_PEG);
    // Taproot bc1p* on mainnet for a non-zero Omni asset: mainnet Omni
    // ignores witness outputs, so this peg-out would burn the exit.
    assert!(validate_exit_address_hardened(TAPROOT_MAINNET, 31, MAINNET_PEG).is_err());
    assert!(w
        .queue_pegout(PendingPegout {
            asset_id: 31,
            amount_atomic: 500,
            exit_address: TAPROOT_MAINNET.to_string(),
            release_after_epoch: 0,
        })
        .is_err());
    // peg_address self-loop.
    assert!(w
        .queue_pegout_at_epoch(BTC_ASSET_ID, 500, MAINNET_PEG, 0)
        .is_err());
    // Exodus destination.
    assert!(w
        .queue_pegout_at_epoch(BTC_ASSET_ID, 500, OMNI_EXODUS_ADDRESS, 0)
        .is_err());
    // Cross-network: testnet destination against a mainnet peg.
    assert!(w
        .queue_pegout_at_epoch(BTC_ASSET_ID, 500, SEGWIT_TESTNET, 0)
        .is_err());
    // Regtest bcrt1 for a non-zero asset.
    assert!(w.queue_pegout_at_epoch(31, 500, SEGWIT_REGTEST, 0).is_err());
    assert!(
        w.pending_pegouts.is_empty(),
        "refused peg-outs must never queue"
    );
    // The legitimate forms still queue: mainnet P2PKH, and bcrt1 asset 0
    // against a regtest peg.
    assert!(w.queue_pegout_at_epoch(31, 500, MAINNET_DEST, 0).is_ok());
    let mut reg = watcher(SEGWIT_REGTEST);
    assert!(reg
        .queue_pegout_at_epoch(
            BTC_ASSET_ID,
            500,
            "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4ncqjuxsq",
            0,
        )
        .is_ok());
}

#[test]
fn attack_same_deposit_twice_mints_exactly_one_reserve_credit() {
    let mut w = watcher(MAINNET_PEG);
    let key = CanonicalDepositKey::omni_tx_from_hex(&"ab".repeat(32)).unwrap();
    let credit = ReserveCredit {
        asset_id: 31,
        amount_atomic: 1_000,
        block_height: 100,
    };
    assert_eq!(
        w.record_minted_deposit(key, credit, &"ab".repeat(32)),
        Ok(true)
    );
    // Replay: same deposit presented twice (mutation check: deleting the
    // dedup guard makes this test fail on the balance assertion).
    assert_eq!(
        w.record_minted_deposit(key, credit, &"ab".repeat(32)),
        Ok(false)
    );
    assert_eq!(w.minted_deposits.len(), 1);
    assert_eq!(w.reserve.balance(31), 1_000, "exactly one ReserveCredit");
    // Reorg rollback above the deposit height debits the same credit back.
    w.rollback_to_height(Some(99));
    assert!(w.minted_deposits.is_empty());
    assert_eq!(w.reserve.balance(31), 0);
}

#[test]
fn attack_crash_between_broadcast_steps_never_double_releases() {
    let path = unique_state_path("crash");
    let exit = PendingPegout {
        asset_id: 31,
        amount_atomic: 700,
        exit_address: MAINNET_DEST.to_string(),
        release_after_epoch: 0,
    };
    {
        let mut w = watcher(MAINNET_PEG).with_state_file(path.clone()).unwrap();
        let key = CanonicalDepositKey::omni_tx_from_hex(&"cd".repeat(32)).unwrap();
        assert_eq!(
            w.record_minted_deposit(
                key,
                ReserveCredit {
                    asset_id: 31,
                    amount_atomic: 1_000,
                    block_height: 100
                },
                &"cd".repeat(32),
            ),
            Ok(true)
        );
        w.save_state().unwrap();
        // Reserve-before-broadcast: in-flight is persisted, reserve debited once.
        w.begin_pegout_broadcast(&exit).unwrap();
        assert_eq!(w.reserve.balance(31), 300);
        // Simulated crash: watcher dropped with the peg-out in-flight.
    }
    // Restart: in-flight state is restored and a second release is refused.
    let mut w2 = watcher(MAINNET_PEG).with_state_file(path.clone()).unwrap();
    assert_eq!(
        w2.inflight_pegouts.len(),
        1,
        "in-flight peg-out restored on load"
    );
    assert_eq!(
        w2.reserve.balance(31),
        300,
        "reserve debited exactly once across crash"
    );
    assert!(
        w2.begin_pegout_broadcast(&exit).is_err(),
        "second release of an in-flight peg-out must be refused"
    );
    assert_eq!(w2.reserve.balance(31), 300);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn attack_c6_direct_rpc_send_to_exodus_or_taproot_refused_before_rpc() {
    // Census C6: even a caller who bypasses the queue and calls the RPC
    // send directly cannot broadcast reserve funds to Exodus, a self-loop,
    // or a mainnet witness output for an Omni property. The endpoint is
    // unreachable, so an "invalid exit address" error proves the refusal
    // happens before any RPC is attempted.
    let rpc = OmniRpcClient::new("127.0.0.1:1");
    let exodus = rpc
        .omni_send(MAINNET_PEG, OMNI_EXODUS_ADDRESS, 31, 500)
        .unwrap_err();
    assert!(exodus.contains("Exodus"), "got: {exodus}");
    let taproot = rpc
        .omni_send(MAINNET_PEG, TAPROOT_MAINNET, 31, 500)
        .unwrap_err();
    assert!(taproot.contains("witness"), "got: {taproot}");
    let self_loop = rpc
        .omni_send(MAINNET_PEG, MAINNET_PEG, 31, 500)
        .unwrap_err();
    assert!(self_loop.contains("self-loop"), "got: {self_loop}");
    let btc_exodus = rpc
        .send_to_address_btc(OMNI_EXODUS_ADDRESS, 500)
        .unwrap_err();
    assert!(btc_exodus.contains("Exodus"), "got: {btc_exodus}");
}

#[test]
fn attack_c8_frozen_exit_is_requeued_and_persisted_not_lost() {
    // Census C8: freezing a victim's exit address must not destroy the
    // exit. The frozen peg-out stays queued (and persisted across a
    // restart) instead of being dequeued into a droppable caller vec.
    let path = unique_state_path("frozen");
    {
        let mut w = watcher(MAINNET_PEG).with_state_file(path.clone()).unwrap();
        w.queue_pegout_at_epoch(31, 500, MAINNET_DEST, 0).unwrap();
        w.frozen_exit_addresses.insert(MAINNET_DEST.to_string());
        let (sent, blocked) = w.flush_pegouts_for_epoch(0).unwrap();
        assert!(sent.is_empty(), "frozen exit must not broadcast");
        assert_eq!(blocked.len(), 1);
        assert_eq!(
            w.pending_pegouts.len(),
            1,
            "frozen exit must be requeued, not lost (C8)"
        );
        assert!(w.inflight_pegouts.is_empty());
    }
    // After a restart the frozen exit is still queued, ready to flush once
    // the freeze is lifted.
    let w2 = watcher(MAINNET_PEG).with_state_file(path.clone()).unwrap();
    assert_eq!(w2.pending_pegouts.len(), 1);
    assert_eq!(w2.pending_pegouts[0].exit_address, MAINNET_DEST);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn attack_stale_queued_pegout_refused_on_load_state() {
    let path = unique_state_path("stale");
    {
        // Queued while the bridge peg was testnet: valid at queue time.
        let mut w = watcher(SEGWIT_TESTNET)
            .with_state_file(path.clone())
            .unwrap();
        w.queue_pegout_at_epoch(
            BTC_ASSET_ID,
            500,
            "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nczm9t8f",
            0,
        )
        .unwrap();
        w.save_state().unwrap();
    }
    // Loaded under a mainnet peg, the persisted testnet peg-out now fails
    // hardened (cross-network) validation: the load is refused fail-closed.
    let mut w2 = watcher(MAINNET_PEG);
    assert!(
        w2.load_state_from_path(&path).is_err(),
        "queued peg-out failing hardened validation must refuse load_state"
    );
    assert!(w2.pending_pegouts.is_empty());
    let _ = std::fs::remove_file(&path);
}
