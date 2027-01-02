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
    compute_swap_id, maker_operator_token_hash, MakerConfig, MakerLiveBackend, MakerSwapServer,
    MakerSwapState, SwapAssetMode, TakerSwapClient,
};

const OPERATOR_TOKEN: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const WRONG_TOKEN: &str =
    "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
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
        operator_token_hash: maker_operator_token_hash(OPERATOR_TOKEN).ok(),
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
    let mut cfg = test_maker_config();
    cfg.operator_token_hash = None;
    let res = MakerSwapServer::start("0.0.0.0:0", cfg);
    assert!(
        res.is_err(),
        "non-loopback bind without an operator token must be refused"
    );
    let mut cfg_loopback = test_maker_config();
    cfg_loopback.operator_token_hash = None;
    let res_lb = MakerSwapServer::start("127.0.0.1:0", cfg_loopback);
    assert!(
        res_lb.is_err(),
        "loopback bind without an operator token must also be refused"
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
        Some(WRONG_TOKEN),
    );
    assert!(
        wrong.starts_with("HTTP/1.1 401"),
        "foreign claim_presig with wrong token must be 401, got: {wrong}"
    );
    let zero = post_raw(
        &maker.bind_addr,
        "/swap/claim_presig",
        &body,
        Some(&"00".repeat(32)),
    );
    assert!(
        zero.starts_with("HTTP/1.1 400"),
        "foreign claim_presig with all-zero malformed token must be 400, got: {zero}"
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
        Some(proposal.participant_token.as_str()),
    );
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "registering an outpoint for the refund sighash is allowed, got: {resp}"
    );
    assert!(
        resp.contains(r#""phase":"proposed""#),
        "unverified BTC funding must stay proposed, got: {resp}"
    );
    // And the claim gate stays closed for unverified funding.
    let mut dest_spk = vec![0x51u8, 0x20];
    dest_spk.extend_from_slice(&[0xCDu8; 32]);
    let claim = post_raw(
        &maker.bind_addr,
        "/swap/claim_presig",
        &format!(
            r#"{{"swap_id":"{id_hex}","btc_claim_dest_spk":"{}","btc_fee_sats":500}}"#,
            hex::encode(&dest_spk)
        ),
        Some(proposal.participant_token.as_str()),
    );
    assert!(
        claim.starts_with("HTTP/1.1 409"),
        "claim_presig must stay closed until funding is broadcast/verified, got: {claim}"
    );
    maker.stop();
}

/// Attack: unauthenticated mutating calls against a maker with an
/// operator bearer token configured. Every POST must be 401 without
/// the token, and must reach normal handling with it.
#[test]
fn attack_unauthenticated_mutating_calls_refused_with_operator_token() {
    let state = MakerSwapState::new(test_maker_config());
    let mut maker = MakerSwapServer::start_from_state("127.0.0.1:0", state).expect("start maker");
    let unknown_id = "00".repeat(32);
    let fund_body = format!(
        r#"{{"swap_id":"{}","btc_funding_txid":"{}","btc_funding_vout":0}}"#,
        unknown_id,
        "ab".repeat(32)
    );
    let settle_body = format!(r#"{{"swap_id":"{unknown_id}"}}"#);
    for (path, body) in [
        ("/swap/fund", fund_body.as_str()),
        ("/swap/settle", settle_body.as_str()),
        ("/swap/fund_btc", "{}"),
        ("/swap/prepare_btc_funding", "{}"),
    ] {
        let no_auth = post_raw(&maker.bind_addr, path, body, None);
        assert!(
            no_auth.starts_with("HTTP/1.1 401"),
            "POST {path} without token must be 401, got: {no_auth}"
        );
        let wrong = post_raw(&maker.bind_addr, path, body, Some(WRONG_TOKEN));
        assert!(
            wrong.starts_with("HTTP/1.1 401"),
            "POST {path} with wrong token must be 401, got: {wrong}"
        );
        let ok = post_raw(&maker.bind_addr, path, body, Some(OPERATOR_TOKEN));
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
        // Drain the full request (headers + Content-Length body)
        // before replying, then flush and half-close: dropping the
        // socket with unread data aborts the peer on Windows.
        let mut raw: Vec<u8> = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&raw);
                    if let Some(pos) = text.find("\r\n\r\n") {
                        let cl: usize = text[..pos]
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse().ok())
                            })
                            .unwrap_or(0);
                        if raw.len() >= pos + 4 + cl {
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }
        let req = String::from_utf8_lossy(&raw).to_string();
        let good_txid = "a1".repeat(32);
        let wrong_txid = "b2".repeat(32);
        let unconf_txid = "c3".repeat(32);
        let over_txid = "e5".repeat(32);
        let spk = mock_spk.lock().unwrap().clone();
        let body = if req.contains("getblockcount") {
            r#"{"result":500,"error":null,"id":"x"}"#.to_string()
        } else if req.contains(&good_txid) {
            format!(r#"{{"result":{{"confirmations":2,"value":0.00100000,"scriptPubKey":{{"hex":"{spk}"}}}} ,"error":null,"id":"x"}}"#)
        } else if req.contains(&wrong_txid) {
            format!(r#"{{"result":{{"confirmations":2,"value":0.00100000,"scriptPubKey":{{"hex":"{}"}}}} ,"error":null,"id":"x"}}"#, "51".to_string() + &"20" .to_string() + &"00".repeat(32))
        } else if req.contains(&unconf_txid) {
            format!(r#"{{"result":{{"confirmations":0,"value":0.00100000,"scriptPubKey":{{"hex":"{spk}"}}}} ,"error":null,"id":"x"}}"#)
        } else if req.contains(&over_txid) {
            format!(r#"{{"result":{{"confirmations":2,"value":0.00100001,"scriptPubKey":{{"hex":"{spk}"}}}} ,"error":null,"id":"x"}}"#)
        } else {
            r#"{"result":null,"error":null,"id":"x"}"#.to_string()
        };
        let http = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        let _ = stream.write_all(http.as_bytes());
        let _ = stream.flush();
        let _ = stream.shutdown(std::net::Shutdown::Write);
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
    // Assert the refusal reason, not just 400: a transport failure
    // must never vacuously satisfy these checks.
    let wrong = fund(&"b2".repeat(32));
    assert!(wrong.starts_with("HTTP/1.1 400") && wrong.contains("wrong script"), "wrong-script funding must be refused for its script, got: {wrong}");
    let unconf = fund(&"c3".repeat(32));
    assert!(unconf.starts_with("HTTP/1.1 400") && unconf.contains("unconfirmed"), "unconfirmed funding must be refused for confirmations, got: {unconf}");
    let missing = fund(&"d4".repeat(32));
    assert!(missing.starts_with("HTTP/1.1 400") && missing.contains("not found on chain"), "nonexistent funding must be refused as unknown, got: {missing}");
    let over = fund(&"e5".repeat(32));
    assert!(over.starts_with("HTTP/1.1 400") && over.contains("amount mismatch"), "overfunded-by-1-sat funding must be refused (BIP-341 amount), got: {over}");
    let good = fund(&"a1".repeat(32));
    assert!(good.starts_with("HTTP/1.1 200"), "verified funding must succeed, got: {good}");
    assert!(good.contains(r#""phase":"btc_funded""#), "verified funding must mark funded, got: {good}");
    maker.stop();
}

/// Attack (B-1): holder of swap A's participant token mutates victim
/// swap B by naming both ids (`swap_id`=victim, `proposal_id`=own),
/// and escalates A's token to create new swaps via `/swap/propose`.
/// Both must be 401; the victim's own token and the operator (for
/// propose) must still work.
#[test]
fn attack_cross_swap_participant_token_confusion_refused() {
    let state = MakerSwapState::new(test_maker_config());
    let mut maker = MakerSwapServer::start_from_state("127.0.0.1:0", state).expect("start maker");
    let client = TakerSwapClient::new(maker.bind_addr.clone()).with_operator_token(OPERATOR_TOKEN);
    let attacker = propose_one(&client, b"cross-swap-attacker-sighash");
    let victim = propose_one(&client, b"cross-swap-victim-sighash");
    let a_hex = hex::encode(&attacker.swap_id);
    let v_hex = hex::encode(&victim.swap_id);
    let txid = "ab".repeat(32);

    let confused = post_raw(
        &maker.bind_addr,
        "/swap/fund",
        &format!(r#"{{"swap_id":"{v_hex}","proposal_id":"{a_hex}","btc_funding_txid":"{txid}","btc_funding_vout":0}}"#),
        Some(attacker.participant_token.as_str()),
    );
    assert!(
        confused.starts_with("HTTP/1.1 401"),
        "cross-swap fund with attacker's token must be 401, got: {confused}"
    );
    // Same attack without the smuggled second id.
    let direct = post_raw(
        &maker.bind_addr,
        "/swap/fund",
        &format!(r#"{{"swap_id":"{v_hex}","btc_funding_txid":"{txid}","btc_funding_vout":0}}"#),
        Some(attacker.participant_token.as_str()),
    );
    assert!(
        direct.starts_with("HTTP/1.1 401"),
        "foreign fund with another swap's token must be 401, got: {direct}"
    );
    // Participant token must never authorize operator-only funding actions.
    let escalate = post_raw(
        &maker.bind_addr,
        "/swap/fund_btc",
        &format!(r#"{{"swap_id":"{a_hex}"}}"#),
        Some(attacker.participant_token.as_str()),
    );
    assert!(
        escalate.starts_with("HTTP/1.1 401"),
        "fund_btc with a participant token must be 401, got: {escalate}"
    );
    // Operator token alone must not pin a claim destination.
    let mut dest_spk = vec![0x51u8, 0x20];
    dest_spk.extend_from_slice(&[0xABu8; 32]);
    let op_claim = post_raw(
        &maker.bind_addr,
        "/swap/claim_presig",
        &format!(r#"{{"swap_id":"{v_hex}","btc_claim_dest_spk":"{}","btc_fee_sats":500}}"#, hex::encode(&dest_spk)),
        Some(OPERATOR_TOKEN),
    );
    assert!(
        op_claim.starts_with("HTTP/1.1 401"),
        "claim_presig with only the operator token must be 401, got: {op_claim}"
    );
    // Positive controls: victim's own token funds victim; operator
    // passes the operator-only auth gate (then fails missing RPC).
    let own = post_raw(
        &maker.bind_addr,
        "/swap/fund",
        &format!(r#"{{"swap_id":"{v_hex}","btc_funding_txid":"{txid}","btc_funding_vout":0}}"#),
        Some(victim.participant_token.as_str()),
    );
    assert!(own.starts_with("HTTP/1.1 200"), "victim's own fund must succeed, got: {own}");
    let op_fund_btc = post_raw(
        &maker.bind_addr,
        "/swap/fund_btc",
        &format!(r#"{{"swap_id":"{v_hex}"}}"#),
        Some(OPERATOR_TOKEN),
    );
    assert!(
        !op_fund_btc.starts_with("HTTP/1.1 401"),
        "fund_btc with operator token must pass auth, got: {op_fund_btc}"
    );
    maker.stop();
}

/// Attack (B-2): non-ASCII bytes straddling byte 7 of the
/// Authorization header must not panic the worker; under #1072 the
/// malformed header is cleanly rejected with 400 Bad Request and
/// later requests work.
#[test]
fn attack_nonascii_authorization_header_must_not_panic_daemon() {
    let mut maker = MakerSwapServer::start("127.0.0.1:0", test_maker_config()).expect("start maker");
    let mut req: Vec<u8> = Vec::new();
    req.extend_from_slice(b"GET /swap/quote HTTP/1.1\r\nHost: x\r\nAuthorization: aaaaaa");
    req.extend_from_slice(&[0xC3, 0xA9]); // 'é', straddles byte 7
    req.extend_from_slice(b"\r\nConnection: close\r\n\r\n");
    let mut s = TcpStream::connect(&maker.bind_addr).expect("connect maker");
    s.write_all(&req).expect("write raw request");
    let mut raw = String::new();
    s.read_to_string(&mut raw).expect("read response");
    assert!(
        raw.starts_with("HTTP/1.1 400"),
        "malformed non-ASCII Authorization must return 400 without panicking, got: {raw:?}"
    );
    let client = TakerSwapClient::new(maker.bind_addr.clone());
    client.fetch_quote().expect("daemon must still serve after garbage header");
    maker.stop();
}

/// Attack (B-5): the same BTC funding outpoint must not fund two
/// swaps. The second claim is 409; a different vout is distinct.
#[test]
fn attack_same_btc_outpoint_must_not_fund_two_swaps() {
    let mut maker = MakerSwapServer::start("127.0.0.1:0", test_maker_config()).expect("start maker");
    let client = TakerSwapClient::new(maker.bind_addr.clone());
    let first = propose_one(&client, b"outpoint-reuse-first-sighash");
    let second = propose_one(&client, b"outpoint-reuse-second-sighash");
    let txid = "cd".repeat(32);
    let fund = |p: &mastercoin_swap::daemon::SwapProposalResponse, vout: u32| {
        post_raw(
            &maker.bind_addr,
            "/swap/fund",
            &format!(r#"{{"swap_id":"{}","btc_funding_txid":"{txid}","btc_funding_vout":{vout}}}"#, hex::encode(&p.swap_id)),
            Some(p.participant_token.as_str()),
        )
    };
    let r1 = fund(&first, 0);
    assert!(r1.starts_with("HTTP/1.1 200"), "first outpoint claim must succeed, got: {r1}");
    let r2 = fund(&second, 0);
    assert!(
        r2.starts_with("HTTP/1.1 409") && r2.contains("already claimed by another swap"),
        "same (txid, vout) for a second swap must be 409, got: {r2}"
    );
    let r3 = fund(&second, 1);
    assert!(r3.starts_with("HTTP/1.1 200"), "a different vout is a distinct outpoint, got: {r3}");
    maker.stop();
}

/// Attack (B-4): with no BTC backend, register a fake funding
/// outpoint, then register a valid refund presig over it. The
/// journal phase must stay Proposed (funding was never verified or
/// broadcast), not BtcFunded.
#[test]
fn attack_refund_presig_must_not_promote_unverified_funding_in_journal() {
    use mastercoin_swap::daemon::verify_maker_share_conveyance;
    use mastercoin_swap::journal::{SwapJournal, SwapPhase};
    use mastercoin_swap::secp340::agg_internal_xonly;
    use mastercoin_swap::taproot_leg::{
        presign_refund_adaptor, BitcoinTaprootLeg, TaprootLockDescriptor,
    };
    use mastercoin_wire::tx::OutPoint;

    let journal_dir = std::env::temp_dir().join(format!(
        "mc-auth-attack-journal-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let live = MakerLiveBackend {
        journal: Some(SwapJournal::open(&journal_dir).expect("open journal")),
        btc_rpc: None,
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
    let quote = client.fetch_quote().expect("quote");
    let (secret, t_secp, t_ed) = generate_adaptor_secret();
    let (_, _, proof) =
        prove_cross_curve_dleq(&secret, quote.context.as_bytes(), DEFAULT_DLEQ_ROUNDS)
            .expect("prove dleq");
    let sighash = sha256(b"refund-journal-phase-sighash");
    let commitment = compute_swap_id(&t_secp, &t_ed, &sighash);
    let taker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"auth-attack-taker-refund"));
    let taker_refund_xonly = mul_g_ct(taker_refund_sk).x_only_bytes();
    let proposal = client
        .propose_swap(&commitment, &t_secp, &t_ed, &proof, &sighash, &taker_refund_xonly)
        .expect("valid proposal");

    let fake_txid = "f0".repeat(32);
    let fund_resp = post_raw(
        &maker.bind_addr,
        "/swap/fund",
        &format!(r#"{{"swap_id":"{}","btc_funding_txid":"{fake_txid}","btc_funding_vout":0}}"#, hex::encode(&proposal.swap_id)),
        Some(proposal.participant_token.as_str()),
    );
    assert!(fund_resp.contains(r#""phase":"proposed""#), "unverified funding stays proposed, got: {fund_resp}");

    let t_pt = mul_g_ct(secret.to_secp_scalar());
    let agg_x = agg_internal_xonly(&quote.maker_internal_xonly, t_pt).expect("agg xonly");
    let desc = TaprootLockDescriptor::derive_dual_refund(
        quote.btc_network,
        agg_x,
        quote.maker_refund_xonly,
        taker_refund_xonly,
        quote.csv_refund_blocks,
    )
    .expect("derive descriptor");
    let mut maker_refund_spk = vec![0x51u8, 0x20];
    maker_refund_spk.extend_from_slice(&quote.maker_refund_xonly);
    let leg = BitcoinTaprootLeg {
        descriptor: desc,
        funding_outpoint: OutPoint::from_display_hex(&fake_txid, 0).expect("outpoint"),
        funding_amount_sats: quote.btc_amount_sats,
        funding_confirmations: 0,
        min_confs: 1,
        claim_dest_script_pubkey: maker_refund_spk.clone(),
        refund_dest_script_pubkey: maker_refund_spk,
        fee_sats: 500,
        adaptor_point: t_pt,
        adaptor_presig: proposal.presig.clone(),
        maker_refund_sk: None,
        agg_internal_claim: true,
    };
    let refund_sighash = leg.refund_sighash().expect("refund sighash");
    let maker_share =
        verify_maker_share_conveyance(&proposal, quote.context.as_bytes()).expect("maker share");
    let refund_presig = presign_refund_adaptor(
        taker_refund_sk,
        maker_share,
        &refund_sighash,
        &sha256(b"refund-journal-phase-nonce"),
    )
    .expect("presign refund");
    client
        .submit_refund_presig(&proposal.swap_id, &taker_refund_xonly, &refund_presig)
        .expect("valid refund presig must register");

    let journal = SwapJournal::open(&journal_dir).expect("reopen journal");
    let rec = journal.load(&proposal.swap_id).expect("journal record exists");
    assert_eq!(
        rec.phase,
        SwapPhase::Proposed,
        "refund_presig must not promote unverified funding to BtcFunded"
    );

    // Attack (B-3 follow-on): skip fund_btc entirely (zero BTC was
    // ever broadcast) and register an XMR lock txid. Registration is
    // allowed, but the journal must still not promote the swap to
    // XmrFunded while its BTC funding is unverified/unbroadcast.
    let xmr_txid = "a9".repeat(32);
    let xmr_resp = post_raw(
        &maker.bind_addr,
        "/swap/fund",
        &format!(
            r#"{{"swap_id":"{}","xmr_lock_txid":"{xmr_txid}"}}"#,
            hex::encode(&proposal.swap_id)
        ),
        Some(proposal.participant_token.as_str()),
    );
    assert!(
        xmr_resp.starts_with("HTTP/1.1 200"),
        "registering an xmr_lock_txid is allowed, got: {xmr_resp}"
    );
    assert!(
        xmr_resp.contains(r#""phase":"proposed""#),
        "unbroadcast BTC funding must not become xmr_funded, got: {xmr_resp}"
    );
    let rec = journal.load(&proposal.swap_id).expect("journal record exists");
    assert_eq!(
        rec.phase,
        SwapPhase::Proposed,
        "fund with xmr_lock_txid must not promote unverified BTC funding to XmrFunded"
    );
    assert_eq!(
        rec.xmr_lock_txid.as_deref(),
        Some(xmr_txid.as_str()),
        "the xmr_lock_txid registration itself is still recorded"
    );
    maker.stop();
    let _ = std::fs::remove_dir_all(&journal_dir);
}

/// Attack (B-1): an operator configures a bearer token that cannot
/// ever be presented — a trailing newline from reading a secret file,
/// a space, a quote, non-ASCII bytes, or an empty string. The daemon
/// must fail closed at startup on loopback too (the standard bind
/// behind Tor / a reverse proxy); it must never start with all API
/// authentication silently disabled.
#[test]
fn attack_invalid_operator_token_must_not_silently_disable_auth() {
    for bad in ["operator-secret\n", "operator-secret\r\n", "bad token", "bad\"token", "tökén", "", &"0".repeat(64)] {
        let res = MakerSwapServer::start_with_mode_and_token(
            "127.0.0.1:0",
            test_maker_config(),
            SwapAssetMode::L1Btc,
            None,
            None,
            Some(bad.to_string()),
        );
        assert!(
            res.is_err(),
            "invalid operator token {bad:?} on loopback must refuse startup, not disable auth"
        );
    }
    // Missing or all-zero operator token hashes must refuse startup
    // on loopback and non-loopback alike.
    for bind in ["127.0.0.1:0", "0.0.0.0:0"] {
        let mut cfg = test_maker_config();
        cfg.operator_token_hash = None;
        assert!(
            MakerSwapServer::start_from_state(bind, MakerSwapState::new(cfg)).is_err(),
            "missing operator token must refuse startup on {bind}"
        );
        let mut cfg = test_maker_config();
        cfg.operator_token_hash = Some([0u8; 32]);
        assert!(
            MakerSwapServer::start_from_state(bind, MakerSwapState::new(cfg)).is_err(),
            "all-zero operator token must refuse startup on {bind}"
        );
    }
    // Positive control: a valid 64-hex token starts and actually gates POSTs.
    let mut maker = MakerSwapServer::start_with_mode_and_token(
        "127.0.0.1:0",
        test_maker_config(),
        SwapAssetMode::L1Btc,
        None,
        None,
        Some(OPERATOR_TOKEN.to_string()),
    )
    .expect("valid operator token must start");
    let body = format!(
        r#"{{"swap_id":"{}","btc_funding_txid":"{}","btc_funding_vout":0}}"#,
        "00".repeat(32),
        "ab".repeat(32)
    );
    let no_auth = post_raw(&maker.bind_addr, "/swap/fund", &body, None);
    assert!(
        no_auth.starts_with("HTTP/1.1 401"),
        "unauthenticated fund must be 401 with a valid token configured, got: {no_auth}"
    );
    let ok = post_raw(&maker.bind_addr, "/swap/fund", &body, Some(OPERATOR_TOKEN));
    assert!(
        !ok.starts_with("HTTP/1.1 401"),
        "fund with the operator token must pass auth, got: {ok}"
    );
    maker.stop();
}

/// Attack (B-2): swap 1 claims BTC funding outpoint U, the daemon
/// restarts (in-memory records are gone), and swap 2 tries to claim
/// the same outpoint U. The journaled claim must survive the restart
/// and the second claim must be 409; a different vout stays distinct.
#[test]
fn attack_btc_outpoint_reuse_after_restart_must_be_refused() {
    use mastercoin_swap::journal::{SwapJournal, SwapPhase};

    let journal_dir = std::env::temp_dir().join(format!(
        "mc-auth-attack-restart-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let live = |dir: &std::path::Path| MakerLiveBackend {
        journal: Some(SwapJournal::open(dir).expect("open journal")),
        btc_rpc: None,
        xmr_rpc: None,
        refund_sk: None,
        xmr_view_sk_le: Some(test_view_sk_le()),
        xmr_claim_dest_address: None,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_fee_sats: 500,
    };
    let txid = "cd".repeat(32);

    // First daemon lifetime: swap 1 claims (txid, 0).
    let first_id = {
        let mut maker = MakerSwapServer::start_with_live(
            "127.0.0.1:0",
            test_maker_config(),
            live(&journal_dir),
        )
        .expect("start first maker");
        let client = TakerSwapClient::new(maker.bind_addr.clone());
        let first = propose_one(&client, b"outpoint-restart-first-sighash");
        let r1 = post_raw(
            &maker.bind_addr,
            "/swap/fund",
            &format!(
                r#"{{"swap_id":"{}","btc_funding_txid":"{txid}","btc_funding_vout":0}}"#,
                hex::encode(&first.swap_id)
            ),
            Some(first.participant_token.as_str()),
        );
        assert!(r1.starts_with("HTTP/1.1 200"), "first outpoint claim must succeed, got: {r1}");
        maker.stop();
        first.swap_id
    };

    // Restart: same journal directory, empty in-memory records.
    let mut maker = MakerSwapServer::start_with_live(
        "127.0.0.1:0",
        test_maker_config(),
        live(&journal_dir),
    )
    .expect("start restarted maker");
    let client = TakerSwapClient::new(maker.bind_addr.clone());
    let second = propose_one(&client, b"outpoint-restart-second-sighash");
    assert_ne!(second.swap_id, first_id);
    let fund_second = |vout: u32| {
        post_raw(
            &maker.bind_addr,
            "/swap/fund",
            &format!(
                r#"{{"swap_id":"{}","btc_funding_txid":"{txid}","btc_funding_vout":{vout}}}"#,
                hex::encode(&second.swap_id)
            ),
            Some(second.participant_token.as_str()),
        )
    };
    let reuse = fund_second(0);
    assert!(
        reuse.starts_with("HTTP/1.1 409") && reuse.contains("already claimed by another swap"),
        "reusing swap 1's journaled outpoint after restart must be 409, got: {reuse}"
    );
    // The refused claim must not be journaled for swap 2 either.
    let journal = SwapJournal::open(&journal_dir).expect("reopen journal");
    let second_rec = journal.load(&second.swap_id).expect("second journal record");
    assert_eq!(second_rec.phase, SwapPhase::Proposed);
    assert_ne!(
        second_rec.btc_funding_vout,
        Some(0),
        "refused outpoint reuse must not pin vout 0 on swap 2"
    );
    let distinct = fund_second(1);
    assert!(
        distinct.starts_with("HTTP/1.1 200"),
        "a different vout is a distinct outpoint after restart too, got: {distinct}"
    );
    maker.stop();
    let _ = std::fs::remove_dir_all(&journal_dir);
}
