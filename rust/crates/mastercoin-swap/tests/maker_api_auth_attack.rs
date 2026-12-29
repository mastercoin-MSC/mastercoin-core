//! Attack tests: maker API authentication, participant-only claim
//! destination, loopback bind policy, and on-chain BTC funding
//! verification in `POST /swap/fund`.
//!
//! Each test runs a concrete attack against the live daemon and shows
//! it refused. Secrets are compared, never printed.

use std::io::{Read, Write};
use std::net::TcpStream;

use mastercoin_swap::btc_rpc::BitcoinRpcClient;
use mastercoin_swap::daemon::{
    compute_swap_id, MakerConfig, MakerLiveBackend, MakerSwapServer, MakerSwapState,
    TakerSwapClient,
};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;
use mastercoin_swap::dleq::{
    ed_mul_g_ct, ed_point_to_bytes, ed_reduce_mod_l, generate_adaptor_secret,
    prove_cross_curve_dleq, DEFAULT_DLEQ_ROUNDS, U256,
};
use mastercoin_swap::monero_leg::MoneroNetwork;
use mastercoin_swap::secp340::{mul_g_ct, Scalar};
use mastercoin_swap::taproot_leg::TaprootNetwork;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

fn test_view_sk_le() -> [u8; 32] {
    ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"auth-attack-maker-view-sk"))).to_le_bytes()
}

fn test_maker_config() -> MakerConfig {
    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"auth-attack-maker-internal"));
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"auth-attack-maker-refund"));
    let xmr_view_pk = ed_point_to_bytes(ed_mul_g_ct(U256::from_be_bytes(&sha256(
        b"auth-attack-maker-view-sk",
    ))));
    MakerConfig {
        internal_sk,
        refund_xonly: mul_g_ct(refund_sk).x_only_bytes(),
        xmr_view_pk,
        xmr_lock_view_sk_le: Some(test_view_sk_le()),
        btc_network: TaprootNetwork::Signet,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 500_000_000_000,
        csv_refund_blocks: 144,
        context: "mastercoin-swap:auth-attack:test".to_string(),
    }
}

fn post_raw(bind: &str, path: &str, body: &str, bearer: Option<&str>) -> String {
    let mut s = TcpStream::connect(bind).expect("connect maker");
    let auth = match bearer {
        Some(t) => format!("Authorization: Bearer {t}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).expect("write request");
    let mut raw = String::new();
    s.read_to_string(&mut raw).expect("read response");
    raw
}

fn propose_one(
    client: &TakerSwapClient,
    sighash_tag: &[u8],
) -> mastercoin_swap::daemon::SwapProposalResponse {
    let quote = client.fetch_quote().expect("quote");
    let (secret, t_secp, t_ed) = generate_adaptor_secret();
    let (_, _, proof) =
        prove_cross_curve_dleq(&secret, quote.context.as_bytes(), DEFAULT_DLEQ_ROUNDS)
            .expect("prove dleq");
    let sighash = sha256(sighash_tag);
    let commitment = compute_swap_id(&t_secp, &t_ed, &sighash);
    let taker_refund_xonly =
        mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"auth-attack-taker-refund"))).x_only_bytes();
    client
        .propose_swap(&commitment, &t_secp, &t_ed, &proof, &sighash, &taker_refund_xonly)
        .expect("valid proposal")
}

/// Attack: bind the maker API to a non-loopback interface with no
/// credential at all. Must be refused at startup.
#[test]
fn attack_non_loopback_bind_without_token_refused() {
    let res = MakerSwapServer::start("0.0.0.0:0", test_maker_config());
    assert!(
        res.is_err(),
        "non-loopback bind without a bearer token must be refused"
    );
}

/// Attack: a foreign party who merely knows a `swap_id` calls
/// `POST /swap/claim_presig` to pin the BTC claim destination to its
/// own script. Without the swap participant credential the daemon
/// must refuse with 401 before any destination is considered.
#[test]
fn attack_foreign_claim_destination_without_participant_token_refused() {
    let mut maker = MakerSwapServer::start("127.0.0.1:0", test_maker_config()).expect("start maker");
    let client = TakerSwapClient::new(maker.bind_addr.clone());
    let proposal = propose_one(&client, b"auth-attack-claim-sighash");
    let id_hex = hex::encode(&proposal.swap_id);

    // Attacker script: a standard P2TR scriptPubKey the attacker controls.
    let mut attacker_spk = vec![0x51u8, 0x20];
    attacker_spk.extend_from_slice(&[0xABu8; 32]);
    let body = format!(
        r#"{{"swap_id":"{id_hex}","btc_claim_dest_spk":"{}","btc_fee_sats":500}}"#,
        hex::encode(&attacker_spk)
    );

    let refused = post_raw(&maker.bind_addr, "/swap/claim_presig", &body, None);
    assert!(
        refused.starts_with("HTTP/1.1 401"),
        "foreign claim_presig without participant token must be 401, got: {refused}"
    );

    let wrong = post_raw(
        &maker.bind_addr,
        "/swap/claim_presig",
        &body,
        Some(&"00".repeat(32)),
    );
    assert!(
        wrong.starts_with("HTTP/1.1 401"),
        "foreign claim_presig with wrong token must be 401, got: {wrong}"
    );

    // The actual participant passes the auth gate (and then hits the
    // ordinary funding-order checks, not 401).
    let own = post_raw(
        &maker.bind_addr,
        "/swap/claim_presig",
        &body,
        Some(proposal.participant_token.as_str()),
    );
    assert!(
        !own.starts_with("HTTP/1.1 401"),
        "participant claim_presig must pass auth, got: {own}"
    );
    maker.stop();
}

/// Attack: register a fabricated BTC funding txid via `POST /swap/fund`
/// on a maker with no chain backend and have the swap marked funded
/// (`btc_funding_broadcast`, journal phase `BtcFunded`). Registration
/// of an outpoint for the refund sighash is fine; marking funded
/// without an on-chain check is not.
#[test]
fn attack_fake_btc_funding_must_not_mark_funded_without_chain_check() {
    let mut maker = MakerSwapServer::start("127.0.0.1:0", test_maker_config()).expect("start maker");
    let client = TakerSwapClient::new(maker.bind_addr.clone());
    let proposal = propose_one(&client, b"auth-attack-fund-sighash");
    let id_hex = hex::encode(&proposal.swap_id);
    let fake_txid = "ef".repeat(32);

    let resp = post_raw(
        &maker.bind_addr,
        "/swap/fund",
        &format!(r#"{{"swap_id":"{id_hex}","btc_funding_txid":"{fake_txid}","btc_funding_vout":0}}"#),
        None,
    );
    assert!(
        !resp.contains(r#""phase":"btc_funded""#),
        "unverified BTC funding must not be reported as btc_funded, got: {resp}"
    );
    maker.stop();
}

/// Attack: unauthenticated mutating calls against a maker with an
/// operator bearer token configured. Every POST must be 401 without
/// the token, and must reach normal handling with it.
#[test]
fn attack_unauthenticated_mutating_calls_refused_with_operator_token() {
    let state = MakerSwapState::new(test_maker_config()).with_api_bearer_token("operator-secret");
    let mut maker = MakerSwapServer::start_from_state("127.0.0.1:0", state).expect("start maker");
    let unknown_id = "00".repeat(32);
    let fund_body = format!(
        r#"{{"swap_id":"{}","btc_funding_txid":"{}","btc_funding_vout":0}}"#,
        unknown_id,
        "ab".repeat(32)
    );
    for (path, body) in [
        ("/swap/fund", fund_body.as_str()),
        ("/swap/propose", "{}"),
        ("/swap/settle", "{}"),
        ("/swap/fund_btc", "{}"),
    ] {
        let no_auth = post_raw(&maker.bind_addr, path, body, None);
        assert!(
            no_auth.starts_with("HTTP/1.1 401"),
            "POST {path} without token must be 401, got: {no_auth}"
        );
        let wrong = post_raw(&maker.bind_addr, path, body, Some("wrong-token"));
        assert!(
            wrong.starts_with("HTTP/1.1 401"),
            "POST {path} with wrong token must be 401, got: {wrong}"
        );
        let ok = post_raw(&maker.bind_addr, path, body, Some("operator-secret"));
        assert!(
            !ok.starts_with("HTTP/1.1 401"),
            "POST {path} with operator token must pass auth, got: {ok}"
        );
    }
    maker.stop();
}

/// Attack: claim BTC funding on chain that (a) pays the wrong script,
/// (b) is unconfirmed, then (c) a correct confirmed funding output.
/// (a)/(b) must be refused without marking funded; (c) must succeed.
#[test]
fn attack_wrong_or_unconfirmed_btc_funding_refused_on_chain() {
    let expected_spk = Arc::new(Mutex::new(String::new()));
    let mock_spk = expected_spk.clone();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock btc rpc");
    let mock_addr = listener.local_addr().unwrap().to_string();
    thread::spawn(move || loop {
        let Ok((mut stream, _)) = listener.accept() else { break };
        let mut buf = vec![0u8; 8192];
        let n = stream.read(&mut buf).unwrap_or(0);
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        let good_txid = "a1".repeat(32);
        let wrong_txid = "b2".repeat(32);
        let unconf_txid = "c3".repeat(32);
        let spk = mock_spk.lock().unwrap().clone();
        let body = if req.contains(&good_txid) {
            format!(r#"{{"result":{{"confirmations":2,"value":0.00100000,"scriptPubKey":{{"hex":"{spk}"}}}} ,"error":null,"id":"x"}}"#)
        } else if req.contains(&wrong_txid) {
            format!(r#"{{"result":{{"confirmations":2,"value":0.00100000,"scriptPubKey":{{"hex":"{}"}}}} ,"error":null,"id":"x"}}"#, "51".to_string() + &"20" .to_string() + &"00".repeat(32))
        } else if req.contains(&unconf_txid) {
            format!(r#"{{"result":{{"confirmations":0,"value":0.00100000,"scriptPubKey":{{"hex":"{spk}"}}}} ,"error":null,"id":"x"}}"#)
        } else {
            r#"{"result":null,"error":null,"id":"x"}"#.to_string()
        };
        let http = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        let _ = stream.write_all(http.as_bytes());
    });

    let live = MakerLiveBackend {
        journal: None,
        btc_rpc: Some(BitcoinRpcClient::new(mock_addr)),
        xmr_rpc: None,
        refund_sk: None,
        xmr_view_sk_le: Some(test_view_sk_le()),
        xmr_claim_dest_address: None,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_fee_sats: 500,
    };
    let mut maker =
        MakerSwapServer::start_with_live("127.0.0.1:0", test_maker_config(), live).expect("start maker");
    let client = TakerSwapClient::new(maker.bind_addr.clone());
    let proposal = propose_one(&client, b"auth-attack-chain-sighash");
    *expected_spk.lock().unwrap() = format!("5120{}", hex::encode(&proposal.btc_output_xonly));
    let id_hex = hex::encode(&proposal.swap_id);
    let fund = |txid: &str| {
        post_raw(
            &maker.bind_addr,
            "/swap/fund",
            &format!(r#"{{"swap_id":"{id_hex}","btc_funding_txid":"{txid}","btc_funding_vout":0}}"#),
            Some(proposal.participant_token.as_str()),
        )
    };
    let wrong = fund(&"b2".repeat(32));
    assert!(wrong.starts_with("HTTP/1.1 400"), "wrong-script funding must be refused, got: {wrong}");
    let unconf = fund(&"c3".repeat(32));
    assert!(unconf.starts_with("HTTP/1.1 400"), "unconfirmed funding must be refused, got: {unconf}");
    let missing = fund(&"d4".repeat(32));
    assert!(missing.starts_with("HTTP/1.1 400"), "nonexistent funding must be refused, got: {missing}");
    let good = fund(&"a1".repeat(32));
    assert!(good.starts_with("HTTP/1.1 200"), "verified funding must succeed, got: {good}");
    assert!(good.contains(r#""phase":"btc_funded""#), "verified funding must mark funded, got: {good}");
    maker.stop();
}
