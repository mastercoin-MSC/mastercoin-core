//! PRIV-H4 [B-1] end-to-end regression: notes received in pool epoch 0
//! and discovered by a plain `sync_from_pool()` (no preceding spend-path
//! `/v2/status` fetch) must be stamped with the real epoch, blocked
//! while fresh, and spendable once mature — never permanently bricked.

use mastercoin_shielded::pool_server::{ShieldedPoolServer, ShieldedPoolState};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::wallet_daemon::{build_hybrid_pegin_note, http_request, ShieldedWallet};
use mastercoin_wire::hex;

#[test]
fn epoch_zero_notes_sync_stamp_mature_and_spend() {
    let pool_id = sha256(b"priv-h4-epoch0-pool");
    let admin_tok = sha256(b"priv-h4-epoch0-admin");
    let admin_hex = hex::encode(&admin_tok);
    let state = ShieldedPoolState::new(pool_id, vec![1, 31], 4, None).unwrap();
    let mut pool = ShieldedPoolServer::start("127.0.0.1:0", state, admin_tok, None).unwrap();
    assert_eq!(pool.state.lock().unwrap().epoch, 0, "pool starts at epoch 0");

    // Seed 4 peg-ins at epoch 0 (Alice x2, Bob x2) for the decoy ring.
    let mut alice = ShieldedWallet::from_seed(&sha256(b"priv-h4-alice"), pool.bind_addr.clone())
        .with_min_exit_epochs(2);
    let bob = ShieldedWallet::from_seed(&sha256(b"priv-h4-bob"), pool.bind_addr.clone());
    let alice_addr = alice.address();
    let bob_addr = bob.address();
    let initial: u64 = 100 * 100_000_000;
    for (idx, target) in [&alice_addr, &bob_addr, &alice_addr, &bob_addr]
        .iter()
        .enumerate()
    {
        let (c, pk, env) =
            build_hybrid_pegin_note(target, 1, initial, format!("h4-{idx}").as_bytes()).unwrap();
        pool.state.lock().unwrap().peg_in(c, pk, env).unwrap();
    }

    // Plain sync (POST /wallet/sync path): no spend call has fetched
    // /v2/status first, yet notes must carry Some(0), not unknown.
    assert_eq!(alice.sync_from_pool().unwrap(), 2);
    assert_eq!(alice.current_pool_epoch, Some(0));
    assert!(
        alice.owned_notes.iter().all(|n| n.received_epoch == Some(0)),
        "epoch-0 notes must be stamped Some(0), got {:?}",
        alice.owned_notes.iter().map(|n| n.received_epoch).collect::<Vec<_>>()
    );

    // Attack: immediate fresh-note exit (age 0 < 2) must be refused.
    let fresh_err = alice
        .send_private(&bob_addr, 1, 10 * 100_000_000, b"fresh-exit")
        .expect_err("fresh epoch-0 note exit must be blocked");
    assert!(
        fresh_err.contains("fresh-note exit guard"),
        "expected guard error, got: {fresh_err}"
    );

    // Advance two epochs; resync (which skips already-synced indices)
    // must not re-brick the notes: they are now mature (age 2).
    for expected in [1u32, 2] {
        let flush = http_request(
            &pool.bind_addr,
            "POST",
            "/v2/epoch/flush",
            Some(&admin_hex),
            Some(r#"{"force": true}"#),
        )
        .expect("flush epoch");
        assert!(flush.contains(&format!(r#""epoch":{expected}"#)), "got: {flush}");
    }
    assert_eq!(alice.sync_from_pool().unwrap(), 0, "no new notes on resync");
    assert_eq!(alice.current_pool_epoch, Some(2));

    let digest = alice
        .send_private(&bob_addr, 1, 10 * 100_000_000, b"mature-exit")
        .expect("matured epoch-0 note must be spendable");
    assert!(!digest.is_empty());

    pool.stop();
}
