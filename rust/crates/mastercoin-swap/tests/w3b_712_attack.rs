//! W3b canonical attack tests for PR #712 findings F2–F5: each test runs
//! the attack from the finding against the live daemon and shows it
//! refused. Secrets are compared, never printed.

use std::io::{Read, Write};
use std::net::TcpStream;

use mastercoin_swap::daemon::{
    compute_swap_id, compute_swap_id_with_maker_nonce, maker_operator_token_hash,
    verify_maker_share_conveyance, MakerConfig, MakerLiveBackend, MakerSwapServer, TakerSwapClient,
};

const TEST_OPERATOR_TOKEN: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
use mastercoin_swap::dleq::{
    ed_reduce_mod_l, generate_adaptor_secret, prove_cross_curve_dleq, DEFAULT_DLEQ_ROUNDS, U256,
};
use mastercoin_swap::journal::SwapJournal;
use mastercoin_swap::monero_leg::{monero_public_from_secret_le, MoneroNetwork};
use mastercoin_swap::omni_leg::{
    btc_refund_race_probability, validate_omni_lock_form, validate_timeout_ordering,
};
use mastercoin_swap::secp340::{
    agg_internal_xonly, bip340_sign, bip340_verify, mul_g_ct, taproot_tweak_seckey,
    Bip340AdaptorPreSig, Scalar,
};
use mastercoin_swap::swap_leg::SwapLeg;
use mastercoin_swap::taproot_leg::{
    presign_refund_adaptor, BitcoinTaprootLeg, TaprootLockDescriptor, TaprootNetwork,
};
use mastercoin_wire::tx::OutPoint;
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
        operator_token_hash: maker_operator_token_hash(TEST_OPERATOR_TOKEN).ok(),
    }
}

fn post_raw(bind: &str, path: &str, body: &str) -> String {
    let mut s = TcpStream::connect(bind).expect("connect maker");
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {TEST_OPERATOR_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

/// 737 repair helpers: rebuild, taker-side, the exact dual-refund leg the
/// daemon re-derives server-side, so tests can mint a refund pre-signature
/// the daemon's 737-F3 verification must accept (and variants it must
/// refuse). The maker share point comes from the proposal's verified
/// DLEQ conveyance (742-F2), never from the maker's secret config;
/// `maker_share_point` below remains only as an independent oracle.
fn daemon_dual_leg(
    quote: &mastercoin_swap::daemon::MakerQuote,
    t_scalar: Scalar,
    taker_refund_xonly: [u8; 32],
    btc_txid: &str,
) -> BitcoinTaprootLeg {
    let agg_x = agg_internal_xonly(&quote.maker_internal_xonly, mul_g_ct(t_scalar)).unwrap();
    let desc = TaprootLockDescriptor::derive_dual_refund(
        quote.btc_network,
        agg_x,
        quote.maker_refund_xonly,
        taker_refund_xonly,
        quote.csv_refund_blocks,
    )
    .unwrap();
    let mut refund_dest = vec![0x51, 0x20];
    refund_dest.extend_from_slice(&quote.maker_refund_xonly);
    BitcoinTaprootLeg {
        descriptor: desc,
        funding_outpoint: OutPoint::from_display_hex(btc_txid, 0).unwrap(),
        funding_amount_sats: quote.btc_amount_sats,
        funding_confirmations: 1,
        min_confs: 1,
        claim_dest_script_pubkey: Vec::new(),
        refund_dest_script_pubkey: refund_dest,
        fee_sats: 500,
        adaptor_point: mul_g_ct(t_scalar),
        adaptor_presig: Bip340AdaptorPreSig {
            r_compressed: [0x02; 33],
            s_hat: [0u8; 32],
            negated_t: false,
        },
        maker_refund_sk: None,
        agg_internal_claim: true,
    }
}

fn maker_share_point(swap_id: &[u8; 32]) -> mastercoin_swap::secp340::AffinePoint {
    let share_le = config().xmr_spend_share_le_for_swap(swap_id);
    let mut share_be = share_le;
    share_be.reverse();
    mul_g_ct(Scalar::from_be_bytes_exact(&share_be).expect("share scalar"))
}

fn propose_with_refund_key(
    client: &TakerSwapClient,
    sighash: [u8; 32],
    taker_refund_xonly: &[u8; 32],
) -> ([u8; 32], Scalar, mastercoin_swap::daemon::MakerQuote, mastercoin_swap::daemon::SwapProposalResponse) {
    let quote = client.fetch_quote().unwrap();
    let (secret, t_secp, t_ed) = generate_adaptor_secret();
    let (_, _, proof) =
        prove_cross_curve_dleq(&secret, quote.context.as_bytes(), DEFAULT_DLEQ_ROUNDS).unwrap();
    let commitment = compute_swap_id(&t_secp, &t_ed, &sighash);
    let proposal = client
        .propose_swap(&commitment, &t_secp, &t_ed, &proof, &sighash, taker_refund_xonly)
        .unwrap();
    // 742-F3: callers act on the authoritative nonce-bound id, never
    // the submitted commitment.
    assert_eq!(
        proposal.swap_id,
        compute_swap_id_with_maker_nonce(&commitment, &proposal.maker_nonce)
    );
    let swap_id = proposal.swap_id;
    (swap_id, secret.to_secp_scalar(), quote, proposal)
}

#[test]
fn f2_attack_xmr_funding_refused_until_refund_presig_registered() {
    let server = MakerSwapServer::start("127.0.0.1:0", config()).expect("start maker");
    let client = TakerSwapClient::new(server.bind_addr.clone());
    let taker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"w3b-taker-refund"));
    let taker_refund_xonly = mul_g_ct(taker_refund_sk).x_only_bytes();
    let (swap_id, t_scalar, quote, proposal) = propose_with_refund_key(
        &client,
        sha256(b"w3b-f2-fund-sighash"),
        &taker_refund_xonly,
    );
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

    // 737-F3 ordering: register BTC funding, then a REAL refund presig
    // (the claim presig this test previously submitted is now refused —
    // see the dedicated F3 attack test).
    let btc_txid = "ab".repeat(32);
    let btc_funded = post_raw(
        &server.bind_addr,
        "/swap/fund",
        &format!(r#"{{"swap_id":"{id_hex}","btc_funding_txid":"{btc_txid}","btc_funding_vout":0}}"#),
    );
    assert!(btc_funded.starts_with("HTTP/1.1 200"), "got: {btc_funded}");
    let leg = daemon_dual_leg(&quote, t_scalar, taker_refund_xonly, &btc_txid);
    assert_eq!(proposal.btc_output_xonly, leg.descriptor.output_xonly);
    let refund_presig = presign_refund_adaptor(
        taker_refund_sk,
        verify_maker_share_conveyance(&proposal, quote.context.as_bytes())
            .expect("maker share DLEQ conveyance verifies"),
        &leg.refund_sighash().unwrap(),
        &sha256(b"w3b-f2-refund-presig-nonce"),
    )
    .unwrap();
    client
        .submit_refund_presig(&swap_id, &taker_refund_xonly, &refund_presig)
        .expect("register verified refund presig");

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
    let taker_refund_xonly =
        mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"w3b-f5-taker-refund"))).x_only_bytes();
    client1
        .propose_swap(&swap_id, &t_secp, &t_ed, &proof, &sighash, &taker_refund_xonly)
        .expect("first proposal binds the share");
    server1.stop();

    // Restart with a fresh in-memory state over the same journal, then
    // replay the identical proposal: the persisted registry refuses it.
    let server2 =
        MakerSwapServer::start_with_live("127.0.0.1:0", config(), live()).expect("start 2");
    let client2 = TakerSwapClient::new(server2.bind_addr.clone());
    let replay = client2.propose_swap(&swap_id, &t_secp, &t_ed, &proof, &sighash, &taker_refund_xonly);
    assert!(replay.is_err(), "replayed proposal after restart must be refused");
    let _ = std::fs::remove_dir_all(&dir);
}

fn config_with_master(master: [u8; 32]) -> MakerConfig {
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
        operator_token_hash: maker_operator_token_hash(TEST_OPERATOR_TOKEN).ok(),
    }
}

// Attack: a normal `maker-serve` restart draws a fresh random master
// view secret. Re-deriving a restored swap's per-swap view secret
// from that new master and persisting the result would overwrite
// the journal's one correct secret with a key that opens nothing,
// permanently bricking the XMR sweep. The restarted daemon must
// keep serving (and persisting) the secret bound to the swap's own
// lock view key.
#[test]
fn attack_restart_fresh_master_view_secret_cannot_clobber_journaled_per_swap_secret() {
    let dir = std::env::temp_dir().join(format!("w3b-view-clobber-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let journal = SwapJournal::open(&dir).expect("journal");
    let live_with = |master: [u8; 32]| MakerLiveBackend {
        journal: Some(journal.clone()),
        btc_rpc: None,
        xmr_rpc: None,
        refund_sk: None,
        xmr_view_sk_le: Some(master),
        xmr_claim_dest_address: None,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_fee_sats: 500,
    };

    // Daemon 1 proposes a swap under master-1; the journal must hold
    // the per-swap secret that opens the conveyed lock view key.
    let taker_refund_xonly =
        mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"w3b-clobber-taker-refund"))).x_only_bytes();
    let mut server1 = MakerSwapServer::start_with_live(
        "127.0.0.1:0",
        config_with_master(master_view_sk()),
        live_with(master_view_sk()),
    )
    .expect("start 1");
    let client1 = TakerSwapClient::new(server1.bind_addr.clone());
    let (swap_id, _t_scalar, _quote, proposal) = propose_with_refund_key(
        &client1,
        sha256(b"w3b-view-clobber-sighash"),
        &taker_refund_xonly,
    );
    let journaled_before = journal.load(&swap_id).expect("journaled proposal");
    let secret_before = journaled_before
        .secrets
        .xmr_view_sk_le
        .expect("per-swap view secret journaled at propose");
    assert!(
        monero_public_from_secret_le(&secret_before) == proposal.xmr_lock_view_pk,
        "journaled secret must open the conveyed lock view key"
    );
    server1.stop();

    // Daemon 2 restarts normally over the same journal with a fresh,
    // different master view secret (as `maker-serve` does), then a
    // routine persist-triggering call lands for the restored swap.
    let fresh_master =
        ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"w3b-fresh-restart-master"))).to_le_bytes();
    assert!(fresh_master != master_view_sk());
    let server2 = MakerSwapServer::start_with_live(
        "127.0.0.1:0",
        config_with_master(fresh_master),
        live_with(fresh_master),
    )
    .expect("start 2");
    let id_hex = hex::encode(&swap_id);
    let btc_txid = "ab".repeat(32);
    let funded = post_raw(
        &server2.bind_addr,
        "/swap/fund",
        &format!(r#"{{"swap_id":"{id_hex}","btc_funding_txid":"{btc_txid}","btc_funding_vout":0}}"#),
    );
    assert!(funded.starts_with("HTTP/1.1 200"), "got: {funded}");

    // The re-persist must not have replaced the swap's view secret.
    let journaled_after = journal.load(&swap_id).expect("journaled after restart");
    let secret_after = journaled_after
        .secrets
        .xmr_view_sk_le
        .expect("per-swap view secret must survive restart re-persist");
    assert!(
        secret_after == secret_before,
        "restart re-persist overwrote the per-swap view secret"
    );
    assert!(
        monero_public_from_secret_le(&secret_after) == journaled_after.xmr_lock_view_pk,
        "persisted secret must still open the swap's lock view key"
    );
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
    // 6 BTC blocks vs 10+10 XMR blocks has a 22.8% Poisson race and is
    // rightly refused by 742-F1 (pre-Poisson code only compared means).
    assert!(validate_timeout_ordering(6, 10).is_err());
    // Exact 1e-6 boundary at xmr_min_confs = 10: 19 blocks gives
    // 2.23e-6 > 1e-6 (refused), 20 blocks gives 7.17e-7 <= 1e-6.
    assert!(validate_timeout_ordering(19, 10).is_err());
    assert!(validate_timeout_ordering(20, 10).is_ok());
}

// QA B1 on PR #747: seeding the negative-binomial recurrence with
// `p.powi(k)`, `p = 1/6`, underflows f64 to 0.0 for k >= ~430, so the
// old computation returned ~0.0 and `validate_timeout_ordering`
// accepted configurations whose true race probability is far above
// the 1e-6 bound. Each attack case below passes the bare mean
// ordering (`10k > 2(xmr_min_confs + 10)`) yet must be refused by the
// Poisson margin. Expected probabilities are the exact
// negative-binomial sums, computed independently in log space.
// Mutation check: restoring the underflowing `p.powi(k)` seed makes
// the probability assertions here fail (it returns 0.0 on the exact
// branch for the 430..=2000 attack cases).
#[test]
fn f3_attack_large_csv_poisson_race_not_underflowed_to_zero() {
    let attacks: [(u32, u64, f64); 5] = [
        (430, 2000, 0.10630666174247497),
        (500, 2400, 0.23200722936479243),
        (1000, 4900, 0.30333940902241024),
        (2000, 9900, 0.35830192217083184),
        // BIP-68 maximum CSV (taproot_leg caps refund_blocks at
        // 0xffff), XMR window just below the 5k mean.
        (65535, 327600, 0.48189065430863504),
    ];
    for (csv, xmr_min_confs, expected) in attacks {
        let race = btc_refund_race_probability(csv, xmr_min_confs);
        assert!(
            (race - expected).abs() < 1e-3,
            "csv={csv} xmr_min_confs={xmr_min_confs}: race probability {race} != exact {expected}"
        );
        assert!(
            race > 1e-6,
            "csv={csv} xmr_min_confs={xmr_min_confs}: race probability {race} must exceed the 1e-6 bound"
        );
        let err = validate_timeout_ordering(csv, xmr_min_confs)
            .expect_err("large-CSV Poisson race must be refused");
        assert!(
            err.to_string().contains("Poisson safety margin"),
            "csv={csv} xmr_min_confs={xmr_min_confs}: got {err}"
        );
    }

    // The fix must not turn into a blanket refusal of large CSV
    // values: with a short XMR window the true probability is far
    // below 1e-6 at every size, so these stay accepted.
    assert!(validate_timeout_ordering(500, 10).is_ok());
    assert!(validate_timeout_ordering(65535, 10).is_ok());
    assert!(btc_refund_race_probability(65535, 10) <= 1e-6);

    // Small cases keep their exact pre-fix results.
    assert!((btc_refund_race_probability(6, 10) - 0.22804485764081428).abs() < 1e-12);
    assert!((btc_refund_race_probability(19, 10) - 2.230257487165887e-6).abs() < 1e-15);
    assert!((btc_refund_race_probability(20, 10) - 7.172797098547734e-7).abs() < 1e-15);
    assert!(validate_timeout_ordering(6, 10).is_err());
    assert!(validate_timeout_ordering(19, 10).is_err());
    assert!(validate_timeout_ordering(20, 10).is_ok());
    assert!(validate_timeout_ordering(144, 10).is_ok());

    // Bounds: degenerate and saturating inputs fail closed, never
    // panic and never report a NaN the guard could wave through.
    assert_eq!(btc_refund_race_probability(0, 10), 1.0);
    assert!(validate_timeout_ordering(0, 10).is_err());
    assert_eq!(btc_refund_race_probability(u32::MAX, u64::MAX), 1.0);
    assert!(validate_timeout_ordering(u32::MAX, u64::MAX).is_err());
    assert_eq!(btc_refund_race_probability(65535, u64::MAX), 1.0);
}

// ---------------------------------------------------------------------------
// 737 repair attack tests (dispatch of 2026-12-20). Each attack is run
// against the live daemon and shown refused.
// ---------------------------------------------------------------------------

#[test]
fn f3_attack_refund_presig_garbage_wrong_sighash_wrong_key_rejected_valid_accepted() {
    let server = MakerSwapServer::start("127.0.0.1:0", config()).expect("start maker");
    let client = TakerSwapClient::new(server.bind_addr.clone());
    let taker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"w3b-737-taker-refund"));
    let taker_refund_xonly = mul_g_ct(taker_refund_sk).x_only_bytes();
    let (swap_id, t_scalar, quote, proposal) =
        propose_with_refund_key(&client, sha256(b"w3b-737-f3-sighash"), &taker_refund_xonly);
    let id_hex = hex::encode(&swap_id);
    let share_pt = verify_maker_share_conveyance(&proposal, quote.context.as_bytes())
        .expect("maker share DLEQ conveyance verifies");
    let btc_txid = "ef".repeat(32);
    let leg = daemon_dual_leg(&quote, t_scalar, taker_refund_xonly, &btc_txid);
    assert_eq!(proposal.btc_output_xonly, leg.descriptor.output_xonly);
    let refund_sighash = leg.refund_sighash().unwrap();
    let valid_presig = presign_refund_adaptor(
        taker_refund_sk,
        share_pt,
        &refund_sighash,
        &sha256(b"w3b-737-valid-nonce"),
    )
    .unwrap();
    let submit = |xonly: &[u8; 32], pre: &Bip340AdaptorPreSig| -> String {
        post_raw(
            &server.bind_addr,
            "/swap/refund_presig",
            &format!(
                r#"{{"swap_id":"{id_hex}","taker_refund_xonly":"{}","refund_presig_r":"{}","refund_presig_s_hat":"{}","refund_presig_negated_t":{}}}"#,
                hex::encode(xonly),
                hex::encode(&pre.r_compressed),
                hex::encode(&pre.s_hat),
                pre.negated_t
            ),
        )
    };
    let xmr_fund = || -> String {
        post_raw(
            &server.bind_addr,
            "/swap/fund",
            &format!(r#"{{"swap_id":"{id_hex}","xmr_lock_txid":"{}"}}"#, "cd".repeat(32)),
        )
    };

    // (0) Ordering: even a VALID presig is refused before BTC funding is
    // registered — the daemon cannot recompute the sighash yet.
    let early = submit(&taker_refund_xonly, &valid_presig);
    assert!(early.starts_with("HTTP/1.1 409"), "got: {early}");
    assert!(early.contains("register BTC funding"), "got: {early}");

    let btc_funded = post_raw(
        &server.bind_addr,
        "/swap/fund",
        &format!(r#"{{"swap_id":"{id_hex}","btc_funding_txid":"{btc_txid}","btc_funding_vout":0}}"#),
    );
    assert!(btc_funded.starts_with("HTTP/1.1 200"), "got: {btc_funded}");

    // (1) Garbage signature (length-valid, cryptographically void).
    let garbage = Bip340AdaptorPreSig {
        r_compressed: mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"garbage-r"))).to_compressed_bytes(),
        s_hat: sha256(b"garbage-s"),
        negated_t: false,
    };
    let refused = submit(&taker_refund_xonly, &garbage);
    assert!(refused.starts_with("HTTP/1.1 400"), "got: {refused}");
    assert!(refused.contains("pre-verification"), "got: {refused}");

    // (2) Genuine taker signature over the WRONG sighash.
    let wrong_sighash_presig = presign_refund_adaptor(
        taker_refund_sk,
        share_pt,
        &sha256(b"not-the-refund-sighash"),
        &sha256(b"w3b-737-wrong-sighash-nonce"),
    )
    .unwrap();
    let refused = submit(&taker_refund_xonly, &wrong_sighash_presig);
    assert!(refused.starts_with("HTTP/1.1 400"), "got: {refused}");
    // The claim presig the old test passed off as a refund presig is a
    // wrong-sighash/wrong-key hybrid and is refused too.
    let refused = submit(&taker_refund_xonly, &proposal.presig);
    assert!(refused.starts_with("HTTP/1.1 400"), "got: {refused}");

    // (3) Signature from the WRONG key over the correct sighash.
    let attacker_sk = Scalar::from_be_bytes_mod_n(&sha256(b"w3b-737-attacker"));
    let wrong_key_presig = presign_refund_adaptor(
        attacker_sk,
        share_pt,
        &refund_sighash,
        &sha256(b"w3b-737-wrong-key-nonce"),
    )
    .unwrap();
    let refused = submit(&taker_refund_xonly, &wrong_key_presig);
    assert!(refused.starts_with("HTTP/1.1 400"), "got: {refused}");
    // (3b) Valid presig presented under a DIFFERENT refund key than the
    // one bound into the lock at propose: refused before verification.
    let refused = submit(&mul_g_ct(attacker_sk).x_only_bytes(), &valid_presig);
    assert!(refused.starts_with("HTTP/1.1 409"), "got: {refused}");

    // Nothing was stored by any refusal: XMR funding is still gated.
    let gated = xmr_fund();
    assert!(gated.starts_with("HTTP/1.1 409"), "got: {gated}");
    assert!(gated.contains("refund presig required"), "got: {gated}");

    // (4) The valid counterparty presig is accepted, arms XMR funding,
    // and identical re-registration is an idempotent no-op.
    let accepted = submit(&taker_refund_xonly, &valid_presig);
    assert!(accepted.starts_with("HTTP/1.1 200"), "got: {accepted}");
    let again = submit(&taker_refund_xonly, &valid_presig);
    assert!(again.starts_with("HTTP/1.1 200"), "got: {again}");
    let funded = xmr_fund();
    assert!(funded.starts_with("HTTP/1.1 200"), "got: {funded}");
}

#[test]
fn f2_repair_attack_maker_solo_refund_sweep_refused_after_taker_funds_xmr() {
    let server = MakerSwapServer::start("127.0.0.1:0", config()).expect("start maker");
    let client = TakerSwapClient::new(server.bind_addr.clone());
    let taker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"w3b-737-f2-taker-refund"));
    let taker_refund_xonly = mul_g_ct(taker_refund_sk).x_only_bytes();
    let (swap_id, t_scalar, quote, proposal) =
        propose_with_refund_key(&client, sha256(b"w3b-737-f2-sighash"), &taker_refund_xonly);
    let id_hex = hex::encode(&swap_id);
    let btc_txid = "ab".repeat(32);
    let btc_funded = post_raw(
        &server.bind_addr,
        "/swap/fund",
        &format!(r#"{{"swap_id":"{id_hex}","btc_funding_txid":"{btc_txid}","btc_funding_vout":0}}"#),
    );
    assert!(btc_funded.starts_with("HTTP/1.1 200"), "got: {btc_funded}");
    let mut leg = daemon_dual_leg(&quote, t_scalar, taker_refund_xonly, &btc_txid);
    assert_eq!(proposal.btc_output_xonly, leg.descriptor.output_xonly);
    let refund_presig = presign_refund_adaptor(
        taker_refund_sk,
        verify_maker_share_conveyance(&proposal, quote.context.as_bytes())
            .expect("maker share DLEQ conveyance verifies"),
        &leg.refund_sighash().unwrap(),
        &sha256(b"w3b-737-f2-presig-nonce"),
    )
    .unwrap();
    client
        .submit_refund_presig(&swap_id, &taker_refund_xonly, &refund_presig)
        .expect("register verified refund presig");
    // Taker funds XMR — the exact moment the old 1-key refund let the
    // maker walk away with both legs.
    let xmr_funded = post_raw(
        &server.bind_addr,
        "/swap/fund",
        &format!(r#"{{"swap_id":"{id_hex}","xmr_lock_txid":"{}"}}"#, "cd".repeat(32)),
    );
    assert!(xmr_funded.starts_with("HTTP/1.1 200"), "got: {xmr_funded}");

    // Attack: maker builds the old single-signature CSV refund with its
    // own refund secret alone. The dual-key leaf refuses it.
    let maker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"w3b-refund"));
    leg.maker_refund_sk = Some(maker_refund_sk);
    let solo = leg.build_refund();
    assert!(
        solo.is_err(),
        "maker solo refund must be refused on the dual-key daemon lock"
    );
    assert!(solo.unwrap_err().to_string().contains("not the single-key leaf"));
    // And the daemon lock is not the single-key descriptor at all: a
    // maker-only refund signature does not verify as a dual witness.
    let sighash = leg.refund_sighash().unwrap();
    let maker_only_sig = bip340_sign(maker_refund_sk, &sighash, &sha256(b"w3b-737-solo-aux")).unwrap();
    assert!(leg.build_refund_dual(&taker_refund_xonly, &maker_only_sig).is_err());
}

#[test]
fn f2_742_maker_share_dleq_conveyance_verified_and_tamper_refused() {
    let server = MakerSwapServer::start("127.0.0.1:0", config()).expect("start maker");
    let client = TakerSwapClient::new(server.bind_addr.clone());
    let taker_refund_xonly =
        mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"w3b-742-taker-refund"))).x_only_bytes();
    let (swap_id, _t_scalar, quote, proposal) =
        propose_with_refund_key(&client, sha256(b"w3b-742-f2-sighash"), &taker_refund_xonly);
    assert_eq!(swap_id, proposal.swap_id);

    // The conveyed point verifies under the quote context and matches
    // both the conveyed bytes and the independent per-swap derivation.
    let verified = verify_maker_share_conveyance(&proposal, quote.context.as_bytes())
        .expect("honest maker share conveyance verifies");
    assert_eq!(verified.to_compressed_bytes(), proposal.maker_share_secp);
    assert_eq!(
        verified.to_compressed_bytes(),
        maker_share_point(&proposal.swap_id).to_compressed_bytes()
    );

    // Tampered proof, tampered secp point, and wrong context all refuse.
    let mut bad_proof = proposal.clone();
    bad_proof.maker_share_dleq.r_ed[0][0] ^= 0x01;
    assert!(verify_maker_share_conveyance(&bad_proof, quote.context.as_bytes()).is_err());
    let mut bad_point = proposal.clone();
    bad_point.maker_share_secp[1] ^= 0x01;
    assert!(verify_maker_share_conveyance(&bad_point, quote.context.as_bytes()).is_err());
    assert!(verify_maker_share_conveyance(&proposal, b"wrong-context").is_err());
}
