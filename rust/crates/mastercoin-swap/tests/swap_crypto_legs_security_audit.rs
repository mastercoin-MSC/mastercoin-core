//! Adversarial security-audit regression tests for `mastercoin-swap`
//! crypto/leg modules and the journal/RPC boundaries.
//!
//! Every test in this file encodes an attack that succeeded against the
//! pre-fix code (the test failed) and must fail closed after the fix.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use mastercoin_swap::adapter::evm::{EvmAdapter, EvmLockParams};
use mastercoin_swap::btc_rpc::BitcoinRpcClient;
use mastercoin_swap::dleq::{ed_reduce_mod_l, ED_L, U256};
use mastercoin_swap::journal::{
    SwapJournal, SwapJournalRecord, SwapJournalSecrets, SwapPhase, SwapRole,
    JOURNAL_SCHEMA_VERSION,
};
use mastercoin_swap::monero_leg::MoneroNetwork;
use mastercoin_swap::pay_intent::classify_destination;
use mastercoin_swap::secp340::{
    agg_internal_xonly, bip340_adaptor_extract, bip340_adaptor_presign,
    bip340_adaptor_presign_agg_internal, mul_g_ct, point_add, AffinePoint,
    Bip340AdaptorPreSig, Scalar,
};
use mastercoin_swap::shielded_leg::ShieldedPoolLeg;
use mastercoin_swap::swap_leg::ClaimArtifact;
use mastercoin_swap::taproot_leg::{TaprootLockDescriptor, TaprootNetwork};
use mastercoin_wire::hex;

// ---------------------------------------------------------------------------
// secp340: adaptor extraction must never return the zero scalar
// ---------------------------------------------------------------------------

#[test]
fn adaptor_extract_rejects_zero_secret() {
    let sk = Scalar::from_u64(0x1234_5678_9abc_def0);
    let t = Scalar::from_u64(777);
    let t_pt = mul_g_ct(t);
    let msg = [0xAAu8; 32];
    let seed = [0xBBu8; 32];
    let pre = bip340_adaptor_presign(sk, t_pt, &msg, &seed).unwrap();

    // Forged "completed" signature whose s equals s_hat extracts t = 0.
    // Accepting it would hand callers a zero adaptor secret that matches
    // no adaptor point (and `mul_g_ct(0)` is infinity).
    let mut forged = [0u8; 64];
    forged[32..64].copy_from_slice(&pre.s_hat);
    let extracted = bip340_adaptor_extract(&pre, &forged);
    assert!(
        extracted.is_err(),
        "adaptor extraction of a zero secret must be rejected, got {extracted:?}"
    );
}

// ---------------------------------------------------------------------------
// secp340: aggregated internal key must not collapse to the maker solo key
// ---------------------------------------------------------------------------

#[test]
fn agg_internal_key_rejects_maker_solo_collapse() {
    let maker_sk = Scalar::from_u64(0xA11CE);
    let maker_x = mul_g_ct(maker_sk).x_only_bytes();
    let p_even = AffinePoint::lift_x(&maker_x).unwrap();
    // Attacker (taker) proposes T = -2*P_maker, so P_agg = P + T = -P has
    // the SAME x-only key as the maker alone. The tweaked output key then
    // becomes a maker-solo key path: the maker can spend the BTC without
    // ever revealing t, stranding the counterparty leg.
    let t_evil = point_add(p_even, p_even).neg();
    assert!(t_evil.is_on_curve() && !t_evil.infinity);

    assert!(
        agg_internal_xonly(&maker_x, t_evil).is_none(),
        "aggregate internal key collapsing to the maker solo key must be refused"
    );
    let msg = [0x42u8; 32];
    let seed = [0x24u8; 32];
    assert!(
        bip340_adaptor_presign_agg_internal(maker_sk, t_evil, None, &msg, &seed).is_err(),
        "agg presign over a maker-solo aggregate key must be refused"
    );
}

#[test]
fn agg_internal_key_rejects_taker_solo_collapse() {
    // Symmetric rogue-key collapse: a malicious taker or maker constructs a
    // pair where `lift_x(maker_x) + T = -T` (same x-only key as `T`), which
    // would give the taker unilateral key-path spend control using `t` alone
    // without the maker's pre-signature.
    // Find one even-y `T` and one odd-y `T` such that `P_maker = -2*T` has
    // even y (so `lift_x(P_maker.x) == -2*T` and `P_maker + T == -T`).
    let mut tested_even_t = false;
    let mut tested_odd_t = false;
    for seed in 1u64..100 {
        let t_base = mul_g_ct(Scalar::from_u64(0xB0B_5EED + seed));
        for t_cand in [t_base, t_base.neg()] {
            let p_maker_evil = point_add(t_cand, t_cand).neg();
            if p_maker_evil.to_compressed_bytes()[0] == 0x02 {
                let maker_x_evil = p_maker_evil.x_only_bytes();
                assert_eq!(
                    point_add(AffinePoint::lift_x(&maker_x_evil).unwrap(), t_cand).x_only_bytes(),
                    t_cand.x_only_bytes()
                );
                assert!(
                    agg_internal_xonly(&maker_x_evil, t_cand).is_none(),
                    "aggregate internal key collapsing to taker solo key T must be refused"
                );
                if t_cand.to_compressed_bytes()[0] == 0x02 {
                    tested_even_t = true;
                } else {
                    tested_odd_t = true;
                }
            }
        }
        if tested_even_t && tested_odd_t {
            break;
        }
    }
    assert!(tested_even_t && tested_odd_t, "must cover both even-y and odd-y T");
}

#[test]
fn btc_rpc_rejects_method_quote_injection() {
    let client = BitcoinRpcClient::new("127.0.0.1:18443");
    let err = client
        .call_raw("getblockcount\",\"params\":[],\"extra\":\"", "[]")
        .unwrap_err();
    assert!(
        format!("{err}").contains("invalid characters"),
        "RPC method with quotes/JSON injection must be rejected: {err}"
    );
}

// ---------------------------------------------------------------------------
// secp340 / swap_leg: Debug output must never print secret scalars
// ---------------------------------------------------------------------------

#[test]
fn secret_scalars_are_redacted_in_debug_output() {
    let secret = Scalar::from_u64(0x1122_3344_5566_7788);
    let dbg = format!("{:?}", secret);
    assert!(
        !dbg.contains("1234605616436508552"),
        "Scalar Debug leaked the secret value: {dbg}"
    );
    assert!(dbg.contains("redacted"), "Scalar Debug must be redacted: {dbg}");

    let pre = Bip340AdaptorPreSig {
        r_compressed: [0x11; 33],
        s_hat: [0xCD; 32],
        negated_t: false,
    };
    let dbg = format!("{:?}", pre);
    assert!(
        !dbg.contains("205"),
        "Bip340AdaptorPreSig Debug leaked s_hat bytes: {dbg}"
    );
}

#[test]
fn claim_artifact_debug_redacts_revealed_secret() {
    let claim = ClaimArtifact {
        txid_or_hex: "abcd".to_string(),
        revealed_secret: Some([0xAB; 32]),
    };
    let dbg = format!("{:?}", claim);
    assert!(
        !dbg.contains("171"),
        "ClaimArtifact Debug leaked the revealed preimage: {dbg}"
    );
}

// ---------------------------------------------------------------------------
// taproot_leg: refund keys must be valid x-only keys; dual refund needs
// two distinct keys
// ---------------------------------------------------------------------------

#[test]
fn taproot_descriptor_rejects_invalid_and_duplicate_refund_keys() {
    let internal_x = mul_g_ct(Scalar::from_u64(7)).x_only_bytes();
    let maker_x = mul_g_ct(Scalar::from_u64(9)).x_only_bytes();

    // x >= p is not a curve x-coordinate: a refund leaf carrying it can
    // never be spent, locking funds to the key path alone.
    assert!(
        TaprootLockDescriptor::derive(TaprootNetwork::Regtest, internal_x, [0xFF; 32], 144)
            .is_err(),
        "invalid maker refund x-only key must be rejected"
    );
    assert!(
        TaprootLockDescriptor::derive_dual_refund(
            TaprootNetwork::Regtest,
            internal_x,
            maker_x,
            [0xFF; 32],
            144
        )
        .is_err(),
        "invalid taker refund x-only key must be rejected"
    );
    // One key satisfying both CHECKSIGVERIFY and CHECKSIG collapses the
    // dual-key refund to single-party control.
    assert!(
        TaprootLockDescriptor::derive_dual_refund(
            TaprootNetwork::Regtest,
            internal_x,
            maker_x,
            maker_x,
            144
        )
        .is_err(),
        "dual refund with maker == taker key must be rejected"
    );
}

// ---------------------------------------------------------------------------
// omni P2SH legs: off-curve and duplicate HTLC pubkeys must be rejected
// ---------------------------------------------------------------------------

#[test]
fn omni_p2sh_legs_reject_off_curve_and_duplicate_pubkeys() {
    let hash = [7u8; 32];
    let valid = mul_g_ct(Scalar::from_u64(3)).to_compressed_bytes();
    let mut off_curve = [0xFFu8; 33];
    off_curve[0] = 0x02; // compressed prefix, but x >= p: not a curve point

    assert!(
        mastercoin_swap::omni_p2sh_leg::build_htlc_redeem_script(&hash, &off_curve, &valid, 900_000)
            .is_err(),
        "omni_p2sh_leg must reject an off-curve taker pubkey"
    );
    assert!(
        mastercoin_swap::omni_p2sh_leg::build_htlc_redeem_script(&hash, &valid, &off_curve, 900_000)
            .is_err(),
        "omni_p2sh_leg must reject an off-curve maker pubkey"
    );
    assert!(
        mastercoin_swap::omni_p2sh_leg::build_htlc_redeem_script(&hash, &valid, &valid, 900_000)
            .is_err(),
        "omni_p2sh_leg must reject duplicate taker/maker pubkeys"
    );
    assert!(
        mastercoin_swap::omni_p2sh_spend::build_htlc_redeem_script(&valid, &valid, &hash, 900_000)
            .is_err(),
        "omni_p2sh_spend must reject duplicate taker/maker pubkeys"
    );
}

// ---------------------------------------------------------------------------
// dleq regression pin: modular reduction is complete even for 2^256-1
// ---------------------------------------------------------------------------

#[test]
fn ed_reduce_mod_l_is_complete_for_max_input() {
    let reduced = ed_reduce_mod_l(U256([u64::MAX; 4]));
    assert!(reduced < ED_L, "ed_reduce_mod_l(2^256-1) must be < L");
}

// ---------------------------------------------------------------------------
// Mock HTTP helpers. The mock always reads the full request (headers plus
// Content-Length body) before responding and closing, so a Windows loopback
// close never surfaces as `os error 10053` on the client.
// ---------------------------------------------------------------------------

fn read_full_http_request(stream: &mut std::net::TcpStream) -> Vec<u8> {
    let mut req = Vec::new();
    let mut buf = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = req
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|p| p + 4)
        {
            break pos;
        }
        let n = stream.read(&mut buf).expect("mock read headers");
        assert!(n > 0, "mock: client closed before headers complete");
        req.extend_from_slice(&buf[..n]);
    };
    let head = String::from_utf8_lossy(&req[..header_end]).to_string();
    let content_len = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    let mut body_have = req.len() - header_end;
    while body_have < content_len {
        let n = stream.read(&mut buf).expect("mock read body");
        assert!(n > 0, "mock: client closed before body complete");
        body_have += n;
        req.extend_from_slice(&buf[..n]);
    }
    req
}

fn spawn_http_server(response_body: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
    let addr = listener.local_addr().unwrap().to_string();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("mock accept");
        let _ = read_full_http_request(&mut stream);
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            response_body.len()
        );
        stream.write_all(head.as_bytes()).expect("mock write head");
        stream.write_all(&response_body).expect("mock write body");
        stream.flush().expect("mock flush");
    });
    addr
}

// ---------------------------------------------------------------------------
// btc_rpc: credentials redacted in Debug; bounded response; header safety
// ---------------------------------------------------------------------------

#[test]
fn btc_rpc_debug_redacts_credentials() {
    let client = BitcoinRpcClient::new("127.0.0.1:18443")
        .with_basic_auth("rpcuser", "hunter2-super-secret")
        .with_isolation_token("swap-secret-token");
    let dbg = format!("{:?}", client);
    assert!(
        !dbg.contains("hunter2-super-secret"),
        "BitcoinRpcClient Debug leaked the RPC password: {dbg}"
    );
    assert!(
        !dbg.contains("swap-secret-token"),
        "BitcoinRpcClient Debug leaked the isolation token: {dbg}"
    );
}

#[test]
fn btc_rpc_rejects_oversized_response() {
    // One byte over the cap must fail closed instead of buffering an
    // unbounded bitcoind response into memory.
    let body = vec![b'A'; 32 * 1024 * 1024 + 1];
    let endpoint = spawn_http_server(body);
    let client = BitcoinRpcClient::new(endpoint);
    let err = client
        .call_raw("getblockcount", "[]")
        .expect_err("oversized RPC response must be rejected");
    assert!(
        format!("{err}").contains("exceeded"),
        "unexpected oversized-response error: {err}"
    );
}

#[test]
fn btc_rpc_rejects_crlf_in_endpoint_and_method() {
    let client = BitcoinRpcClient::new("127.0.0.1:9\r\nX-Injected: yes");
    let err = client
        .call_raw("getblockcount", "[]")
        .expect_err("CRLF endpoint must be refused before connecting");
    assert!(
        format!("{err}").contains("CRLF"),
        "unexpected CRLF error: {err}"
    );
    let client2 = BitcoinRpcClient::new("127.0.0.1:9");
    let err2 = client2
        .call_raw("getblockcount\r\nX-Injected: yes", "[]")
        .expect_err("CRLF method must be refused");
    assert!(
        format!("{err2}").contains("CRLF"),
        "unexpected CRLF method error: {err2}"
    );
}

// ---------------------------------------------------------------------------
// journal: schema version truncation, record identity, size bound
// ---------------------------------------------------------------------------

fn sample_journal_record(swap_id: [u8; 32]) -> SwapJournalRecord {
    SwapJournalRecord {
        version: JOURNAL_SCHEMA_VERSION,
        role: SwapRole::Taker,
        swap_id,
        phase: SwapPhase::BtcFunded,
        btc_network: TaprootNetwork::Regtest,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 50_000_000_000,
        csv_refund_blocks: 6,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_internal_xonly: [0x11; 32],
        btc_refund_xonly: [0x22; 32],
        btc_p2tr_address: "bcrt1pqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq5z0q4k".to_string(),
        btc_output_xonly: [0x33; 32],
        xmr_lock_spend_pk: [0x44; 32],
        xmr_lock_view_pk: [0x55; 32],
        xmr_lock_address: "5".repeat(95),
        t_secp: [0x02; 33],
        t_ed: [0x66; 32],
        claim_sighash: [0x77; 32],
        presig: None,
        live_claim_presig_issued: false,
        btc_claim_fee_sats: None,
        btc_funding_txid: None,
        btc_funding_vout: None,
        btc_funding_sats: None,
        btc_funding_height: None,
        btc_fee_sats: 500,
        btc_claim_dest_spk: None,
        btc_refund_dest_spk: None,
        btc_claim_txid: None,
        btc_refund_txid: None,
        xmr_lock_txid: None,
        xmr_restore_height: None,
        xmr_claim_dest_address: None,
        xmr_sweep_txid: None,
        taker_refund_xonly: None,
        refund_presig: None,
        maker_share_secp: None,
        maker_xmr_spend_pk: None,
        agg_internal_claim: false,
        xmr_refund_sweep_txid: None,
        xmr_refund_dest_address: None,
        omni_property: None,
        shielded_swap: None,
        participant_token_hash: None,
        secrets: SwapJournalSecrets::default(),
    }
}

fn temp_journal_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "mastercoin-swap-audit-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn journal_rejects_truncated_schema_version() {
    let rec = sample_journal_record([0x42; 32]);
    // 2^32 + 1 truncates to 1 under an unchecked `as u32` cast, silently
    // accepting a journal written by an incompatible future schema.
    let json = rec
        .to_json()
        .replace("\"version\": 1,", "\"version\": 4294967297,");
    assert!(
        SwapJournalRecord::from_json(&json).is_err(),
        "journal schema version 2^32+1 must not truncate to version 1"
    );
}

#[test]
fn journal_load_rejects_record_with_mismatched_swap_id() {
    let dir = temp_journal_dir("idmismatch");
    let journal = SwapJournal::open(&dir).expect("open journal");
    let rec_a = sample_journal_record([0xA1; 32]);
    let rec_b = sample_journal_record([0xB2; 32]);
    journal.save(&rec_a).expect("save A");
    // Plant B's record at A's path: load(A) must not return B's record
    // (a later save would then overwrite B's own journal file).
    std::fs::write(journal.record_path(&rec_a.swap_id), rec_b.to_json()).expect("plant B at A");
    assert!(
        journal.load(&rec_a.swap_id).is_err(),
        "load must reject a record whose inner swap_id differs from the requested id"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn journal_load_rejects_oversized_file() {
    let dir = temp_journal_dir("oversized");
    let journal = SwapJournal::open(&dir).expect("open journal");
    let rec = sample_journal_record([0xC3; 32]);
    std::fs::write(journal.record_path(&rec.swap_id), vec![b'x'; 4 * 1024 * 1024 + 1])
        .expect("write oversized journal");
    let err = journal
        .load(&rec.swap_id)
        .expect_err("oversized journal file must be rejected before parsing");
    assert!(
        format!("{err}").contains("exceeds"),
        "unexpected oversized-journal error: {err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// pay_intent: zero EVM address and scheme-spoofed altcoin destinations
// ---------------------------------------------------------------------------

#[test]
fn pay_intent_rejects_zero_evm_address_and_scheme_spoofs() {
    assert!(
        classify_destination("0x0000000000000000000000000000000000000000").is_err(),
        "the EVM zero address must not be a payment destination"
    );
    assert!(
        classify_destination("ethereum:0x0000000000000000000000000000000000000000@1").is_err(),
        "the EVM zero address must not be a payment destination via EIP-681"
    );
    // A scheme label must not rescue a malformed address: these are not
    // 34-char D.../X... Base58Check addresses.
    assert!(
        classify_destination("dogecoin:1111111111").is_err(),
        "dogecoin: scheme must not accept a short non-D address"
    );
    assert!(
        classify_destination("dash:1111111111").is_err(),
        "dash: scheme must not accept a short non-X address"
    );
    // A well-formed Dogecoin address still classifies.
    let doge = format!("dogecoin:D{}", "1".repeat(33));
    assert!(classify_destination(&doge).is_ok(), "valid DOGE must pass");
}

// ---------------------------------------------------------------------------
// adapter/evm: zero escrow and identical claim/refund commitments
// ---------------------------------------------------------------------------

#[test]
fn evm_adapter_rejects_zero_escrow_and_equal_commitments() {
    assert!(
        EvmAdapter::new(42161, "http://localhost".into(), [0u8; 20]).is_err(),
        "zero escrow address must be rejected"
    );
    let adapter = EvmAdapter::new(42161, "http://localhost".into(), [0xEE; 20]).unwrap();
    let mut params = EvmLockParams {
        chain_id: 42161,
        escrow: [0xEE; 20],
        asset: [0xAA; 20],
        amount_atomic: 1_000_000,
        monero_network: MoneroNetwork::Mainnet,
        xmr_amount_piconero: 150_000_000_000,
        depositor: [0x11; 20],
        recipient: [0x22; 20],
        claim_commitment: [0x33; 20],
        refund_commitment: [0x33; 20],
        t0: 1_000,
        t1: 2_000,
        quote_nonce: [7u8; 32],
    };
    assert!(
        adapter.validate_params(&params).is_err(),
        "identical claim/refund commitments must be rejected"
    );
    params.refund_commitment = [0x44; 20];
    assert!(adapter.validate_params(&params).is_ok(), "distinct commitments must pass");
}

// ---------------------------------------------------------------------------
// shielded_leg: pool epochs must not truncate u64 -> u32
// ---------------------------------------------------------------------------

#[test]
fn shielded_snapshot_rejects_epoch_overflow() {
    let g_hex = hex::encode(&mul_g_ct(Scalar::ONE).to_compressed_bytes());
    let one32 = {
        let mut b = [0u8; 32];
        b[31] = 1;
        hex::encode(&b)
    };
    let body = format!(
        r#"{{"status":"locked","current_epoch":4294967296,"refund_epoch":4294967297,"t_secp":"{g_hex}","r_nonce":"{g_hex}","r_total":"{g_hex}","s_hat":"{one32}","claim_digest":"{one32}","claim_balance_pt":"{g_hex}","lock_hex":"00"}}"#
    );
    let addr = spawn_http_server(body.into_bytes());
    let leg = ShieldedPoolLeg {
        pool_addr: addr,
        expected_pool_id: [1u8; 32],
        socks5_proxy: None,
        swap_id: [2u8; 32],
        asset_id: 1,
        expected_amount: 1_000,
        t_secp: [0x02; 33],
        expected_t_ed: None,
        taker_msc1_address: String::new(),
        taker_wallet: None,
        maker_wallet: None,
    };
    let err = leg
        .fetch_pool_swap_snapshot()
        .expect_err("epoch values above u32::MAX must be rejected, not truncated");
    assert!(
        format!("{err}").contains("epoch"),
        "unexpected epoch-overflow error: {err}"
    );
}
