//! W3b canonical attack tests for PR #712 findings F2–F5: each test runs
//! the attack from the finding against the live daemon and shows it
//! refused. Secrets are compared, never printed.

use std::io::{Read, Write};
use std::net::TcpStream;

use mastercoin_swap::daemon::{
    compute_swap_id, MakerConfig, MakerLiveBackend, MakerSwapServer, TakerSwapClient,
};
use mastercoin_swap::dleq::{
    ed_reduce_mod_l, generate_adaptor_secret, prove_cross_curve_dleq, DEFAULT_DLEQ_ROUNDS, U256,
};
use mastercoin_swap::journal::SwapJournal;
use mastercoin_swap::monero_leg::{monero_public_from_secret_le, MoneroNetwork};
use mastercoin_swap::omni_leg::{validate_omni_lock_form, validate_timeout_ordering};
use mastercoin_swap::secp340::{bip340_sign, bip340_verify, mul_g_ct, taproot_tweak_seckey, Scalar};
use mastercoin_swap::taproot_leg::{TaprootLockDescriptor, TaprootNetwork};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

fn master_view_sk() -> [u8; 32] {
    ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"w3b-master-view"))).to_le_bytes()
}

fn internal_sk() -> Scalar {
    Scalar::from_be_bytes_mod_n(&sha256(b"w3b-internal"))
}

fn config() -> MakerConfig {
    let master = master_view_sk();
    MakerConfig {
        internal_sk: internal_sk(),
        refund_xonly: mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"w3b-refund"))).x_only_bytes(),
        xmr_view_pk: monero_public_from_secret_le(&master),
        xmr_lock_view_sk_le: Some(master),
        btc_network: TaprootNetwork::Signet,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 500_000_000_000,
        csv_refund_blocks: 144,
        context: "mastercoin-swap:w3b-712:test".to_string(),
    }
}

fn post_raw(bind: &str, path: &str, body: &str) -> String {
    let mut s = TcpStream::connect(bind).expect("connect maker");
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).expect("write request");
    let mut raw = String::new();
    s.read_to_string(&mut raw).expect("read response");
    raw
}

#[test]
fn f2_attack_maker_solo_key_cannot_sweep_daemon_lock_at_block_zero() {
    let server = MakerSwapServer::start("127.0.0.1:0", config()).expect("start maker");
    let client = TakerSwapClient::new(server.bind_addr.clone());
    let sighash = sha256(b"w3b-f2-sighash");
    let (quote, proposal, settlement) = client
        .execute_full_negotiation(sighash)
        .expect("agg negotiation settles");
    assert!(settlement.cross_curve_secret_verified);

    // The daemon lock is NOT the maker's solo-internal descriptor.
    let solo_desc = TaprootLockDescriptor::derive(
        quote.btc_network,
        quote.maker_internal_xonly,
        quote.maker_refund_xonly,
        quote.csv_refund_blocks,
    )
    .unwrap();
    assert_ne!(proposal.btc_output_xonly, solo_desc.output_xonly);

    // Attack: maker key-path sweeps with its solo tweaked secret at +0.
    let (solo_tweaked, _) = taproot_tweak_seckey(internal_sk(), Some(&solo_desc.merkle_root)).unwrap();
    let solo_sig = bip340_sign(solo_tweaked, &sighash, &sha256(b"w3b-aux")).expect("sign");
    assert!(
        !bip340_verify(&proposal.btc_output_xonly, &sighash, &solo_sig),
        "maker solo key-path signature must not spend the daemon lock"
    );
}

#[test]
fn f2_attack_xmr_funding_refused_until_refund_presig_registered() {
    let server = MakerSwapServer::start("127.0.0.1:0", config()).expect("start maker");
    let client = TakerSwapClient::new(server.bind_addr.clone());
    let quote = client.fetch_quote().unwrap();
    let (secret, t_secp, t_ed) = generate_adaptor_secret();
    let (_, _, proof) =
        prove_cross_curve_dleq(&secret, quote.context.as_bytes(), DEFAULT_DLEQ_ROUNDS).unwrap();
    let sighash = sha256(b"w3b-f2-fund-sighash");
    let swap_id = compute_swap_id(&t_secp, &t_ed, &sighash);
    let proposal = client
        .propose_swap(&swap_id, &t_secp, &t_ed, &proof, &sighash)
        .unwrap();
    let id_hex = hex::encode(&swap_id);
    let xmr_txid = "cd".repeat(32);

    // Attack/order violation: fund XMR before the refund path is armed.
    let refused = post_raw(
        &server.bind_addr,
        "/swap/fund",
        &format!(r#"{{"swap_id":"{id_hex}","xmr_lock_txid":"{xmr_txid}"}}"#),
    );
    assert!(refused.starts_with("HTTP/1.1 409"), "got: {refused}");
    assert!(refused.contains("refund presig required"));

    let taker_refund_xonly =
        mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"w3b-taker-refund"))).x_only_bytes();
    client
        .submit_refund_presig(&swap_id, &taker_refund_xonly, &proposal.presig)
        .expect("register refund presig");

    let accepted = post_raw(
        &server.bind_addr,
        "/swap/fund",
        &format!(r#"{{"swap_id":"{id_hex}","xmr_lock_txid":"{xmr_txid}"}}"#),
    );
    assert!(accepted.starts_with("HTTP/1.1 200"), "got: {accepted}");
}

#[test]
fn f4_attack_free_proposes_never_yield_daemon_wide_view_secret() {
    let server = MakerSwapServer::start("127.0.0.1:0", config()).expect("start maker");
    let client = TakerSwapClient::new(server.bind_addr.clone());
    let (_q1, p1, _s1) = client.execute_full_negotiation(sha256(b"w3b-f4-1")).unwrap();
    let (_q2, p2, _s2) = client.execute_full_negotiation(sha256(b"w3b-f4-2")).unwrap();
    let master = master_view_sk();

    // Neither caller received the master secret, and the two per-swap
    // secrets/keys are distinct: one free propose sees nothing of the other.
    assert!(p1.xmr_lock_view_sk_le != master && p2.xmr_lock_view_sk_le != master);
    assert!(p1.xmr_lock_view_sk_le != p2.xmr_lock_view_sk_le);
    assert!(p1.xmr_lock_view_pk != p2.xmr_lock_view_pk);
    assert!(monero_public_from_secret_le(&p1.xmr_lock_view_sk_le) == p1.xmr_lock_view_pk);
    assert!(monero_public_from_secret_le(&p1.xmr_lock_view_sk_le) != p2.xmr_lock_view_pk);
}

#[test]
fn f5_attack_replayed_proposal_after_restart_cannot_rebind_used_share() {
    let dir = std::env::temp_dir().join(format!("w3b-712-f5-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let journal = SwapJournal::open(&dir).expect("journal");
    let live = || MakerLiveBackend {
        journal: Some(journal.clone()),
        btc_rpc: None,
        xmr_rpc: None,
        refund_sk: None,
        xmr_view_sk_le: Some(master_view_sk()),
        xmr_claim_dest_address: None,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_fee_sats: 500,
    };

    let (secret, t_secp, t_ed) = generate_adaptor_secret();
    let sighash = sha256(b"w3b-f5-sighash");
    let swap_id = compute_swap_id(&t_secp, &t_ed, &sighash);

    let mut server1 =
        MakerSwapServer::start_with_live("127.0.0.1:0", config(), live()).expect("start 1");
    let client1 = TakerSwapClient::new(server1.bind_addr.clone());
    let quote = client1.fetch_quote().unwrap();
    let (_, _, proof) =
        prove_cross_curve_dleq(&secret, quote.context.as_bytes(), DEFAULT_DLEQ_ROUNDS).unwrap();
    client1
        .propose_swap(&swap_id, &t_secp, &t_ed, &proof, &sighash)
        .expect("first proposal binds the share");
    server1.stop();

    // Restart with a fresh in-memory state over the same journal, then
    // replay the identical proposal: the persisted registry refuses it.
    let server2 =
        MakerSwapServer::start_with_live("127.0.0.1:0", config(), live()).expect("start 2");
    let client2 = TakerSwapClient::new(server2.bind_addr.clone());
    let replay = client2.propose_swap(&swap_id, &t_secp, &t_ed, &proof, &sighash);
    assert!(replay.is_err(), "replayed proposal after restart must be refused");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn f3_attack_mainnet_omni_p2tr_csv_and_misordered_timeouts_refused() {
    assert!(validate_omni_lock_form(TaprootNetwork::Mainnet).is_err());
    assert!(validate_omni_lock_form(TaprootNetwork::Signet).is_ok());
    // 1 BTC block (~10 min) expires before the ~40 min XMR refund window.
    assert!(validate_timeout_ordering(1, 10).is_err());
    assert!(validate_timeout_ordering(0, 10).is_err());
    assert!(validate_timeout_ordering(144, 10).is_ok());
    // Existing regtest harness shape (6 blocks vs 10 XMR confs) stays valid.
    assert!(validate_timeout_ordering(6, 10).is_ok());
}
