//! Authentication of the maker HTTP API: central authorization gate,
//! per-swap participant tokens, operator-only funding actions, and
//! startup refusal without valid operator authentication.
//!
//! Raw HTTP helpers write a complete request and read the full
//! response; mock-free refusal checks assert daemon memory and the
//! journal on disk are byte-identical after refused requests.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mastercoin_shielded::subaddress::ShieldedNetwork;
use mastercoin_shielded::wallet_daemon::ShieldedWallet;
use mastercoin_swap::daemon::{
    compute_swap_id, maker_operator_token_hash, maker_participant_token_hash, MakerConfig,
    MakerLiveBackend, MakerSwapServer, SwapAssetMode, SwapProposalResponse, TakerSwapClient,
};
use mastercoin_swap::dleq::{
    ed_reduce_mod_l, generate_adaptor_secret, prove_cross_curve_dleq, DEFAULT_DLEQ_ROUNDS, U256,
};
use mastercoin_swap::journal::SwapJournal;
use mastercoin_swap::monero_leg::{monero_public_from_secret_le, MoneroNetwork};
use mastercoin_swap::secp340::{mul_g_ct, Scalar};
use mastercoin_swap::taproot_leg::TaprootNetwork;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

const OPERATOR_TOKEN: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const WRONG_TOKEN: &str =
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

fn view_sk_le(tag: &[u8]) -> [u8; 32] {
    ed_reduce_mod_l(U256::from_be_bytes(&sha256(tag))).to_le_bytes()
}

fn config(context: &str) -> MakerConfig {
    let secret = view_sk_le(b"auth-test-view-sk");
    MakerConfig {
        internal_sk: Scalar::from_be_bytes_mod_n(&sha256(b"auth-test-internal")),
        refund_xonly: mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"auth-test-refund")))
            .x_only_bytes(),
        xmr_view_pk: monero_public_from_secret_le(&secret),
        xmr_lock_view_sk_le: Some(secret),
        btc_network: TaprootNetwork::Signet,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 500_000_000_000,
        csv_refund_blocks: 144,
        context: context.to_string(),
        operator_token_hash: maker_operator_token_hash(OPERATOR_TOKEN).ok(),
    }
}

fn raw_http(addr: &str, request: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect maker");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("set read timeout");
    stream.write_all(request).expect("write request");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read response");
    String::from_utf8_lossy(&raw).to_string()
}

fn status_code(resp: &str) -> u16 {
    resp.split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0)
}

fn post(addr: &str, path: &str, body: &str, auth_lines: &[String]) -> (u16, String) {
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for line in auth_lines {
        req.push_str(line);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    req.push_str(body);
    let resp = raw_http(addr, req.as_bytes());
    (status_code(&resp), resp)
}

fn get(addr: &str, path: &str, auth_lines: &[String]) -> (u16, String) {
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n");
    for line in auth_lines {
        req.push_str(line);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    let resp = raw_http(addr, req.as_bytes());
    (status_code(&resp), resp)
}

fn bearer(token: &str) -> Vec<String> {
    vec![format!("Authorization: Bearer {token}")]
}

fn propose(client: &TakerSwapClient, context: &[u8], sighash_tag: &[u8]) -> SwapProposalResponse {
    let (secret, t_secp, t_ed) = generate_adaptor_secret();
    let (_, _, proof) =
        prove_cross_curve_dleq(&secret, context, DEFAULT_DLEQ_ROUNDS).expect("prove dleq");
    let sighash = sha256(sighash_tag);
    let commitment = compute_swap_id(&t_secp, &t_ed, &sighash);
    let refund_xonly =
        mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"auth-test-taker-refund"))).x_only_bytes();
    client
        .propose_swap(&commitment, &t_secp, &t_ed, &proof, &sighash, &refund_xonly)
        .expect("valid proposal")
}

fn journal_snapshot(dir: &PathBuf) -> (usize, [u8; 32]) {
    let mut names: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("read journal dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    names.sort();
    let mut all = Vec::new();
    for p in &names {
        all.extend_from_slice(&std::fs::read(p).expect("read journal file"));
    }
    (names.len(), sha256(&all))
}

fn unique_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mc-maker-auth-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn startup_refuses_missing_or_invalid_operator_authentication() {
    // Malformed configured tokens never produce a usable hash.
    assert!(maker_operator_token_hash("abc").is_err(), "short token");
    assert!(maker_operator_token_hash(&"0".repeat(64)).is_err(), "zero token");
    assert!(
        maker_operator_token_hash(&"z".repeat(64)).is_err(),
        "non-hex token"
    );
    let mut non_ascii = "a".repeat(62);
    non_ascii.push_str("é");
    assert!(
        maker_operator_token_hash(&non_ascii).is_err(),
        "non-ASCII token"
    );
    assert!(maker_operator_token_hash(OPERATOR_TOKEN).is_ok());

    // Standard startup requires operator authentication, loopback or not.
    let mut unauth = config("mastercoin-swap:auth-startup:test");
    unauth.operator_token_hash = None;
    assert!(
        MakerSwapServer::start("127.0.0.1:0", unauth).is_err(),
        "loopback startup without operator token must be refused"
    );
    let mut unauth = config("mastercoin-swap:auth-startup:test");
    unauth.operator_token_hash = None;
    assert!(
        MakerSwapServer::start("0.0.0.0:0", unauth).is_err(),
        "non-loopback startup without operator token must be refused"
    );
    let mut zeroed = config("mastercoin-swap:auth-startup:test");
    zeroed.operator_token_hash = Some([0u8; 32]);
    assert!(
        MakerSwapServer::start("127.0.0.1:0", zeroed).is_err(),
        "all-zero operator token hash must be refused"
    );
}

#[test]
fn missing_wrong_malformed_and_cross_swap_tokens_are_refused_without_state_change() {
    let journal_dir = unique_temp_dir("maker");
    let live = MakerLiveBackend {
        journal: Some(SwapJournal::open(&journal_dir).expect("open journal")),
        btc_rpc: None,
        xmr_rpc: None,
        refund_sk: None,
        xmr_view_sk_le: None,
        xmr_claim_dest_address: None,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_fee_sats: 500,
    };
    let context = "mastercoin-swap:auth:test";
    let mut server = MakerSwapServer::start_with_live("127.0.0.1:0", config(context), live)
        .expect("start authenticated maker");
    let addr = server.bind_addr.clone();
    let client = TakerSwapClient::new(addr.clone());

    // Quote is public; a malformed Authorization header is still refused.
    assert_eq!(get(&addr, "/swap/quote", &[]).0, 200);
    assert_eq!(
        get(&addr, "/swap/quote", &["Authorization: Bearer nope".to_string()]).0,
        400
    );

    let prop_a = propose(&client, context.as_bytes(), b"auth-sighash-a");
    let prop_b = propose(&client, context.as_bytes(), b"auth-sighash-b");
    let (id_a, tok_a) = (hex::encode(&prop_a.swap_id), prop_a.participant_token.clone());
    let (id_b, tok_b) = (hex::encode(&prop_b.swap_id), prop_b.participant_token.clone());
    assert_ne!(tok_a, tok_b, "each swap gets its own participant token");

    // The journal stores only the token hash, never the token itself.
    let journal = SwapJournal::open(&journal_dir).expect("reopen journal");
    let rec_a = journal.load(&prop_a.swap_id).expect("load journaled swap");
    assert_eq!(
        rec_a.participant_token_hash,
        maker_participant_token_hash(&tok_a)
    );
    let (files_before, hash_before) = journal_snapshot(&journal_dir);
    assert_eq!(files_before, 2);
    let raw_journal = std::fs::read_to_string(journal.record_path(&prop_a.swap_id)).unwrap();
    assert!(
        !raw_journal.contains(&tok_a),
        "journal must never contain the plaintext participant token"
    );

    let swap_json = |id: &str| format!(r#"{{"swap_id":"{id}"}}"#);
    let participant_routes: Vec<(&str, String)> = vec![
        (
            "/swap/refund_presig",
            format!(
                r#"{{"swap_id":"{id_a}","taker_refund_xonly":"{}","refund_presig_r":"{}","refund_presig_s_hat":"{}","refund_presig_negated_t":false}}"#,
                "11".repeat(32),
                "02".repeat(33),
                "22".repeat(32)
            ),
        ),
        (
            "/swap/fund",
            format!(r#"{{"swap_id":"{id_a}","btc_funding_txid":"{}","btc_funding_vout":0}}"#, "aa".repeat(32)),
        ),
        (
            "/swap/claim_presig",
            format!(r#"{{"swap_id":"{id_a}","btc_claim_dest_spk":"5120{}","btc_fee_sats":500}}"#, "33".repeat(32)),
        ),
        (
            "/swap/settle",
            format!(r#"{{"swap_id":"{id_a}","bip340_sig":"{}"}}"#, "44".repeat(64)),
        ),
    ];
    let bad_credentials: Vec<(&str, Vec<String>)> = vec![
        ("missing", vec![]),
        ("wrong", bearer(WRONG_TOKEN)),
        ("cross-swap", bearer(&tok_b)),
        ("malformed", vec!["Authorization: Bearer not-hex".to_string()]),
        ("wrong-scheme", vec![format!("Authorization: Basic {tok_a}")]),
        (
            "duplicate-header",
            vec![
                format!("Authorization: Bearer {tok_a}"),
                format!("authorization: Bearer {tok_a}"),
            ],
        ),
    ];
    for (path, body) in &participant_routes {
        for (label, headers) in &bad_credentials {
            let expected = if matches!(*label, "malformed" | "wrong-scheme" | "duplicate-header") {
                400
            } else {
                401
            };
            assert_eq!(
                post(&addr, path, body, headers).0,
                expected,
                "{path} with {label} credentials must be refused"
            );
        }
    }

    // Non-ASCII Authorization value is refused without panicking.
    let mut raw_req = format!(
        "POST /swap/fund HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        "a".repeat(64),
        swap_json(&id_a).len()
    )
    .into_bytes();
    let pos = raw_req.windows(7).position(|w| w == b"Bearer ").unwrap() + 7;
    raw_req[pos] = 0x80;
    raw_req.extend_from_slice(swap_json(&id_a).as_bytes());
    assert_eq!(status_code(&raw_http(&addr, &raw_req)), 400);

    // Operator-only funding actions reject participant and missing tokens.
    for path in ["/swap/prepare_btc_funding", "/swap/fund_btc"] {
        for (label, headers) in [
            ("missing", vec![]),
            ("wrong", bearer(WRONG_TOKEN)),
            ("participant", bearer(&tok_a)),
        ] {
            assert_eq!(
                post(&addr, path, &swap_json(&id_a), &headers).0,
                401,
                "{path} with {label} credentials must be refused"
            );
        }
    }

    // Status is a per-swap read: missing/wrong/cross-swap tokens refused.
    let status_path = format!("/swap/status/{id_a}");
    assert_eq!(get(&addr, &status_path, &[]).0, 401);
    assert_eq!(get(&addr, &status_path, &bearer(WRONG_TOKEN)).0, 401);
    assert_eq!(get(&addr, &status_path, &bearer(&tok_b)).0, 401);

    // Ambiguous and duplicate swap identifiers fail before any handler.
    let dup_body = format!(r#"{{"swap_id":"{id_a}","swap_id":"{id_b}"}}"#);
    assert_eq!(
        post(&addr, "/swap/fund", &dup_body, &bearer(OPERATOR_TOKEN)).0,
        400,
        "duplicate swap_id fields must be refused"
    );

    // Unknown mutating routes fail closed, even for the operator.
    assert_eq!(post(&addr, "/swap/not-a-route", "{}", &bearer(OPERATOR_TOKEN)).0, 403);
    assert_eq!(post(&addr, "/swap/not-a-route", "{}", &[]).0, 403);

    // Every refusal above left memory and the journal untouched.
    {
        let st = server.state.lock().unwrap();
        assert_eq!(st.active_swap_count(), 2);
        assert!(!st.is_claimed(&prop_a.swap_id));
        assert!(!st.is_claimed(&prop_b.swap_id));
    }
    assert_eq!(
        journal_snapshot(&journal_dir),
        (files_before, hash_before),
        "refused requests must not change the journal"
    );

    // Positive: legitimate participant and operator calls still work.
    assert_eq!(get(&addr, &status_path, &bearer(&tok_a)).0, 200);
    assert_eq!(get(&addr, &status_path, &bearer(OPERATOR_TOKEN)).0, 200);
    let (code, resp) = post(
        &addr,
        "/swap/fund",
        &format!(
            r#"{{"swap_id":"{id_a}","btc_funding_txid":"{}","btc_funding_vout":1}}"#,
            "bb".repeat(32)
        ),
        &bearer(&tok_a),
    );
    assert_eq!(code, 200, "participant fund must succeed: {resp}");
    // Operator passes the funding gate and reaches the handler, which
    // reports 503 because no live BTC RPC is configured in this test.
    assert_eq!(
        post(&addr, "/swap/prepare_btc_funding", &swap_json(&id_a), &bearer(OPERATOR_TOKEN)).0,
        503
    );
    // The client remembers the participant token from the proposal.
    assert!(client.fetch_swap_status(&prop_a.swap_id).is_ok());

    server.stop();
    let _ = std::fs::remove_dir_all(&journal_dir);

    // Journaled participant token hashes are restored at startup.
    let journal_dir2 = unique_temp_dir("restore");
    let live2 = MakerLiveBackend {
        journal: Some(SwapJournal::open(&journal_dir2).expect("open journal 2")),
        btc_rpc: None,
        xmr_rpc: None,
        refund_sk: None,
        xmr_view_sk_le: None,
        xmr_claim_dest_address: None,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_fee_sats: 500,
    };
    let journal2 = SwapJournal::open(&journal_dir2).expect("reopen journal 2");
    journal2.save(&rec_a).expect("seed restored journal");
    let mut server2 =
        MakerSwapServer::start_with_live("127.0.0.1:0", config(context), live2)
            .expect("start restored maker");
    assert_eq!(
        server2
            .state
            .lock()
            .unwrap()
            .restored_participant_token_hash_count(),
        1
    );
    server2.stop();
    let _ = std::fs::remove_dir_all(&journal_dir2);
}

#[test]
fn shielded_routes_require_the_same_swap_participant_token() {
    let context = "mastercoin-swap:auth-shielded:test";
    // Test-network shielded wallets matching the signet maker config
    // (new mainnet swaps are refused until external audit).
    let maker_wallet =
        ShieldedWallet::from_seed(&sha256(b"auth-shielded-maker-wallet"), "127.0.0.1:9")
            .with_network(ShieldedNetwork::Signet);
    let taker_wallet =
        ShieldedWallet::from_seed(&sha256(b"auth-shielded-taker-wallet"), "127.0.0.1:9")
            .with_network(ShieldedNetwork::Signet);
    let taker_msc1 = taker_wallet
        .address()
        .encode_unified_for_network(ShieldedNetwork::Signet)
        .expect("encode taker msc1 address");

    let mut server = MakerSwapServer::start_with_mode(
        "127.0.0.1:0",
        config(context),
        SwapAssetMode::ShieldedPool {
            pool_addr: "127.0.0.1:9".to_string(),
            asset_id: 0,
            shielded_amount: 50_000,
            refund_epoch_delta: 3,
        },
        None,
        Some(Arc::new(Mutex::new(maker_wallet))),
    )
    .expect("start shielded maker");
    let addr = server.bind_addr.clone();
    let client = TakerSwapClient::new(addr.clone());

    let propose_shielded = |client: &TakerSwapClient| {
        let (secret, t_secp, t_ed) = generate_adaptor_secret();
        let (_, _, proof) =
            prove_cross_curve_dleq(&secret, context.as_bytes(), DEFAULT_DLEQ_ROUNDS)
                .expect("prove shielded dleq");
        client
            .propose_shielded_swap(&t_secp, &t_ed, &proof, &taker_msc1)
            .expect("valid shielded proposal")
    };
    let prop_a = propose_shielded(&client);
    let prop_b = propose_shielded(&client);
    let (id_a, tok_a) = (hex::encode(&prop_a.proposal_id), prop_a.participant_token.clone());
    let (id_b, tok_b) = (hex::encode(&prop_b.proposal_id), prop_b.participant_token.clone());

    let lock_body = format!(r#"{{"proposal_id":"{id_a}","xmr_restore_height":0}}"#);
    let settle_body = format!(r#"{{"proposal_id":"{id_a}"}}"#);
    for (path, body) in [
        ("/swap/lock_shielded", &lock_body),
        ("/swap/settle_shielded", &settle_body),
    ] {
        assert_eq!(post(&addr, path, body, &[]).0, 401, "{path} missing token");
        assert_eq!(
            post(&addr, path, body, &bearer(WRONG_TOKEN)).0,
            401,
            "{path} wrong token"
        );
        assert_eq!(
            post(&addr, path, body, &bearer(&tok_b)).0,
            401,
            "{path} cross-swap token"
        );
        assert_eq!(
            post(&addr, path, body, &["Authorization: Bearer [REDACTED]".to_string()]).0,
            400,
            "{path} malformed token"
        );
    }
    // Status by proposal id is participant-bound in shielded mode too.
    let status_path = format!("/swap/status/{id_a}");
    assert_eq!(get(&addr, &status_path, &bearer(&tok_b)).0, 401);
    assert_eq!(get(&addr, &status_path, &bearer(&tok_a)).0, 200);

    // Conflicting identifier aliases are refused before any handler.
    let conflict_body = format!(r#"{{"proposal_id":"{id_a}","swap_id":"{id_b}"}}"#);
    assert_eq!(
        post(&addr, "/swap/settle_shielded", &conflict_body, &bearer(OPERATOR_TOKEN)).0,
        400
    );

    // Refused shielded calls created and mutated no swaps beyond the
    // two proposals themselves.
    {
        let st = server.state.lock().unwrap();
        assert_eq!(st.active_swap_count(), 2);
        assert!(!st.is_claimed(&prop_a.proposal_id));
    }

    // Positive: the right participant token passes the gate and reaches
    // the handler, which reports 503 without a live Monero backend.
    assert_eq!(post(&addr, "/swap/lock_shielded", &lock_body, &bearer(&tok_a)).0, 503);
    assert_eq!(
        post(&addr, "/swap/lock_shielded", &lock_body, &bearer(OPERATOR_TOKEN)).0,
        503
    );

    server.stop();
}
