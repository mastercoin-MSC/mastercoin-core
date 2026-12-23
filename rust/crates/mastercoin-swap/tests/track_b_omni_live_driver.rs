//! Track B — L1Omni live-driver adversarial tests (mocked `omnicored`
//! JSON-RPC over a local TCP listener; no real node, no real funds).
//!
//! Covers the funding (`omni_send`), claim-broadcast, CSV-refund, race,
//! journal-replay, and mainnet-refusal behaviour of
//! `drive_omni_lock_funding` / `drive_omni_claim_and_sweep` /
//! `drive_omni_csv_refund`. The final ignored test is the live
//! Mastercoin Signet <-> Monero Stagenet rehearsal harness.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mastercoin_swap::btc_rpc::BitcoinRpcClient;
use mastercoin_swap::dleq::generate_adaptor_secret;
use mastercoin_swap::journal::{
    OmniJournalMeta, SwapJournal, SwapJournalRecord, SwapJournalSecrets, SwapPhase, SwapRole,
    JOURNAL_SCHEMA_VERSION,
};
use mastercoin_swap::live::{
    drive_omni_claim_and_sweep, drive_omni_csv_refund, drive_omni_lock_funding,
    format_omni_amount_str, resume_swap_from_journal,
};
use mastercoin_swap::monero_leg::{MoneroNetwork, MoneroWalletRpcClient};
use mastercoin_swap::omni_leg::{OmniPropertyLeg, OMNI_REFERENCE_DUST_SATS};
use mastercoin_swap::secp340::{
    bip340_adaptor_presign, mul_g_ct, taproot_tweak_seckey, AffinePoint, Bip340AdaptorPreSig,
    Scalar,
};
use mastercoin_swap::swap_leg::SwapError;
use mastercoin_swap::taproot_leg::{presign_refund_adaptor, TaprootLockDescriptor, TaprootNetwork};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE};

const PROPERTY_ID: u32 = 31;
const PROPERTY_AMOUNT: u64 = 25_000_000_000; // 250.00000000 divisible
const FUNDING_SATS: u64 = OMNI_REFERENCE_DUST_SATS + 1_200; // 1746
const FEE_SATS: u64 = 400;
const FROM_ADDR: &str = "mock-funding-wallet-address";

fn dummy_presig() -> Bip340AdaptorPreSig {
    Bip340AdaptorPreSig {
        r_compressed: [0x02; 33],
        s_hat: [0u8; 32],
        negated_t: false,
    }
}

struct MockHttpServer {
    addr: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockHttpServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&str) -> String + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock rpc");
        let addr = listener.local_addr().unwrap().to_string();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let handler = Arc::new(handler);
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = vec![0u8; 65536];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        let body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                        let resp_body = handler(body);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            resp_body.len(),
                            resp_body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct MockOmniState {
    spk_hex: String,
    funding_txid: String,
    funding_raw_hex: String,
    omni_txid: String,
    broadcast_txid: String,
    omni_send_ok: bool,
    omni_balance: String,
    omni_balance_after_send: String,
    utxo_present: bool,
    utxo_confs: u64,
    spent: bool,
    claim_confs: u64,
    omni_confs: Option<u64>,
    omni_pending: bool,
    omni_mined: bool,
    omni_polls_since_send: usize,
    broadcast_hexes: Vec<String>,
    omni_send_calls: usize,
    sendtoaddress_calls: usize,
    total_requests: usize,
    last_omni_send_body: String,
}

fn mock_handler(state: Arc<Mutex<MockOmniState>>) -> impl Fn(&str) -> String {
    move |body: &str| {
        let mut st = state.lock().unwrap();
        st.total_requests += 1;
        if body.contains(r#""method":"omni_getbalance""#) {
            // Real omnicored credits the balance only once omni_send
            // mines: the first poll after broadcast still reads 0.
            if st.omni_pending && !st.omni_mined {
                st.omni_polls_since_send += 1;
                if st.omni_polls_since_send >= 2 {
                    st.omni_mined = true;
                    st.omni_balance = st.omni_balance_after_send.clone();
                }
            }
            format!(
                r#"{{"result":{{"balance":"{}","reserved":"0.00000000"}},"error":null}}"#,
                st.omni_balance
            )
        } else if body.contains(r#""method":"omni_gettransaction""#) {
            // Resolve the omni_send txid itself, like omnicored: the BTC
            // funding txid is not an Omni tx and errors to None.
            if body.contains(st.omni_txid.as_str()) && (st.omni_pending || st.omni_mined) {
                let confs = if st.omni_mined { st.omni_confs.unwrap_or(st.utxo_confs) } else { 0 };
                format!(
                    r#"{{"result":{{"valid":true,"propertyid":31,"amount":"{}","confirmations":{}}},"error":null}}"#,
                    st.omni_balance_after_send, confs
                )
            } else {
                r#"{"result":null,"error":{"code":-1,"message":"not an omni tx"}}"#.to_string()
            }
        } else if body.contains(r#""method":"omni_send""#) {
            st.omni_send_calls += 1;
            st.last_omni_send_body = body.to_string();
            if st.omni_send_ok {
                st.omni_pending = true;
                st.omni_polls_since_send = 0;
                format!(r#"{{"result":"{}","error":null}}"#, st.omni_txid)
            } else {
                r#"{"result":null,"error":{"code":-6,"message":"Not enough funds"}}"#.to_string()
            }
        } else if body.contains(r#""method":"sendtoaddress""#) {
            st.sendtoaddress_calls += 1;
            st.utxo_present = true;
            st.spent = false;
            format!(r#"{{"result":"{}","error":null}}"#, st.funding_txid)
        } else if body.contains(r#""method":"gettxout""#) {
            if st.spent || !st.utxo_present {
                r#"{"result":null,"error":null}"#.to_string()
            } else {
                format!(
                    r#"{{"result":{{"confirmations":{},"value":0.00001746,"scriptPubKey":{{"hex":"{}"}}}},"error":null}}"#,
                    st.utxo_confs, st.spk_hex
                )
            }
        } else if body.contains(r#""method":"sendrawtransaction""#) {
            if let Some(p) = body.find(r#""params":[""#) {
                let after = &body[p + 11..];
                if let Some(end) = after.find('"') {
                    st.broadcast_hexes.push(after[..end].to_string());
                }
            }
            st.spent = true;
            format!(r#"{{"result":"{}","error":null}}"#, st.broadcast_txid)
        } else if body.contains(r#""method":"getrawtransaction""#) {
            if body.contains(",true]") {
                format!(
                    r#"{{"result":{{"confirmations":{}}},"error":null}}"#,
                    st.claim_confs
                )
            } else if body.contains(st.funding_txid.as_str()) {
                format!(r#"{{"result":"{}","error":null}}"#, st.funding_raw_hex)
            } else if let Some(raw) = st.broadcast_hexes.last() {
                let raw = raw.clone();
                format!(r#"{{"result":"{raw}","error":null}}"#)
            } else {
                format!(r#"{{"result":"{}","error":null}}"#, st.funding_raw_hex)
            }
        } else {
            r#"{"result":100,"error":null}"#.to_string()
        }
    }
}

struct Keys {
    internal_sk: Scalar,
    refund_sk: Scalar,
    taker_refund_sk: Scalar,
    desc: TaprootLockDescriptor,
    secret_be: [u8; 32],
    t_secp: [u8; 33],
    t_ed: [u8; 32],
    t_pt: AffinePoint,
}

fn make_keys(label: &str, network: TaprootNetwork, csv_blocks: u32) -> Keys {
    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(format!("{label}-internal").as_bytes()));
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(format!("{label}-refund").as_bytes()));
    let taker_refund_sk =
        Scalar::from_be_bytes_mod_n(&sha256(format!("{label}-taker-refund").as_bytes()));
    let desc = TaprootLockDescriptor::derive_dual_refund(
        network,
        mul_g_ct(internal_sk).x_only_bytes(),
        mul_g_ct(refund_sk).x_only_bytes(),
        mul_g_ct(taker_refund_sk).x_only_bytes(),
        csv_blocks,
    )
    .expect("derive dual-refund descriptor");
    let (secret, t_secp, t_ed) = generate_adaptor_secret();
    Keys {
        internal_sk,
        refund_sk,
        taker_refund_sk,
        desc,
        secret_be: secret.to_secp_scalar().to_be_bytes(),
        t_secp,
        t_ed,
        t_pt: mul_g_ct(secret.to_secp_scalar()),
    }
}

fn funding_raw_hex(desc: &TaprootLockDescriptor) -> String {
    let tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: OutPoint {
                txid: [0x42u8; 32],
                vout: 1,
            },
            script_sig: Vec::new(),
            sequence: DEFAULT_SEQUENCE,
            witness: Vec::new(),
        }],
        outputs: vec![TxOut {
            value: FUNDING_SATS,
            script_pubkey: desc.script_pubkey.to_vec(),
        }],
        lock_time: 0,
    };
    hex::encode(&tx.serialize())
}

fn mock_state(keys: &Keys) -> Arc<Mutex<MockOmniState>> {
    Arc::new(Mutex::new(MockOmniState {
        spk_hex: hex::encode(&keys.desc.script_pubkey),
        funding_txid: "a".repeat(64),
        funding_raw_hex: funding_raw_hex(&keys.desc),
        omni_txid: "e".repeat(64),
        broadcast_txid: "c".repeat(64),
        omni_send_ok: true,
        omni_balance: "0.00000000".to_string(),
        omni_balance_after_send: "250.00000000".to_string(),
        utxo_present: false,
        utxo_confs: 3,
        spent: false,
        claim_confs: 6,
        omni_confs: None,
        omni_pending: false,
        omni_mined: false,
        omni_polls_since_send: 0,
        broadcast_hexes: Vec::new(),
        omni_send_calls: 0,
        sendtoaddress_calls: 0,
        total_requests: 0,
        last_omni_send_body: String::new(),
    }))
}

fn open_journal(label: &str) -> (SwapJournal, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "mc-track-b-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let journal = SwapJournal::open(&dir).expect("open journal");
    (journal, dir)
}

fn base_record(keys: &Keys, swap_id: [u8; 32], network: TaprootNetwork) -> SwapJournalRecord {
    SwapJournalRecord {
        version: JOURNAL_SCHEMA_VERSION,
        role: SwapRole::Maker,
        swap_id,
        phase: SwapPhase::Proposed,
        btc_network: network,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: FUNDING_SATS,
        xmr_amount_piconero: 5_000_000_000,
        csv_refund_blocks: keys.desc.refund_blocks,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_internal_xonly: mul_g_ct(keys.internal_sk).x_only_bytes(),
        btc_refund_xonly: mul_g_ct(keys.refund_sk).x_only_bytes(),
        btc_p2tr_address: keys.desc.address.clone(),
        btc_output_xonly: keys.desc.output_xonly,
        xmr_lock_spend_pk: sha256(b"track-b-xmr-spend-pk"),
        xmr_lock_view_pk: sha256(b"track-b-xmr-view-pk"),
        xmr_lock_address: "5mockstagenetlockaddress".to_string(),
        t_secp: keys.t_secp,
        t_ed: keys.t_ed,
        claim_sighash: [0u8; 32],
        presig: Some(dummy_presig()),
        btc_funding_txid: None,
        btc_funding_vout: None,
        btc_funding_sats: None,
        btc_funding_height: None,
        btc_fee_sats: FEE_SATS,
        btc_claim_dest_spk: Some(vec![0x51, 0x20, 0x99, 0x88]),
        btc_refund_dest_spk: Some(vec![0x51, 0x20, 0x77, 0x66]),
        btc_claim_txid: None,
        btc_refund_txid: None,
        btc_refund_tx_hex: None,
            btc_claim_tx_hex: None,
            btc_refund_block_hash: None,
            omni_funding_txid: None,
        xmr_lock_txid: None,
        xmr_restore_height: None,
        xmr_claim_dest_address: None,
        xmr_sweep_txid: None,
        taker_refund_xonly: Some(mul_g_ct(keys.taker_refund_sk).x_only_bytes()),
        refund_presig: None,
        maker_share_secp: None,
        maker_xmr_spend_pk: None,
        agg_internal_claim: false,
        xmr_refund_sweep_txid: None,
        xmr_refund_dest_address: None,
        omni_property: Some(OmniJournalMeta {
            property_id: PROPERTY_ID,
            property_amount: PROPERTY_AMOUNT,
        }),
        shielded_swap: None,
        secrets: SwapJournalSecrets {
            adaptor_secret_be: None,
            btc_internal_sk_be: None,
            btc_refund_sk_be: Some(keys.refund_sk.to_be_bytes()),
            xmr_view_sk_le: None,
            xmr_spend_share_le: None,
            extracted_maker_share_be: None,
        },
    }
}

fn omni_leg_template(keys: &Keys, funding_txid: &str) -> OmniPropertyLeg {
    OmniPropertyLeg {
        property_id: PROPERTY_ID,
        property_amount: PROPERTY_AMOUNT,
        descriptor: keys.desc.clone(),
        funding_outpoint: OutPoint::from_display_hex(funding_txid, 0).unwrap(),
        funding_btc_sats: FUNDING_SATS,
        funding_confirmations: 3,
        min_confs: 1,
        claim_dest_script_pubkey: vec![0x51, 0x20, 0x99, 0x88],
        refund_dest_script_pubkey: vec![0x51, 0x20, 0x77, 0x66],
        fee_sats: FEE_SATS,
        adaptor_point: keys.t_pt,
        adaptor_presig: dummy_presig(),
        maker_refund_sk: Some(keys.refund_sk),
        agg_internal_claim: false,
    }
}

/// Give the record a real funding outpoint plus claim sighash + presig
/// over the real Omni claim template, as the post-funding negotiation
/// would. Also journals the taker adaptor secret (secret-holder side).
fn arm_claim(rec: &mut SwapJournalRecord, keys: &Keys, funding_txid: &str) {
    let leg = omni_leg_template(keys, funding_txid);
    let sighash = leg.claim_sighash().expect("omni claim sighash");
    let (tweaked_sk, _) =
        taproot_tweak_seckey(keys.internal_sk, Some(&keys.desc.merkle_root)).unwrap();
    let presig = bip340_adaptor_presign(tweaked_sk, keys.t_pt, &sighash, &sha256(b"tb-presig"))
        .expect("presign claim");
    rec.claim_sighash = sighash;
    rec.presig = Some(presig);
    rec.btc_funding_txid = Some(funding_txid.to_string());
    rec.btc_funding_vout = Some(0);
    rec.btc_funding_sats = Some(FUNDING_SATS);
    rec.phase = SwapPhase::BtcFunded;
    rec.secrets.adaptor_secret_be = Some(keys.secret_be);
}

/// Arm the dual-key CSV refund: taker refund presig over the Omni refund
/// sighash under the maker share point (mirrors the stage-E live test).
fn arm_refund(rec: &mut SwapJournalRecord, keys: &Keys, funding_txid: &str) {
    let share_scalar = Scalar::from_be_bytes_mod_n(&sha256(b"track-b-maker-share"));
    let leg = omni_leg_template(keys, funding_txid);
    rec.refund_presig = Some(
        presign_refund_adaptor(
            keys.taker_refund_sk,
            mul_g_ct(share_scalar),
            &leg.refund_sighash().expect("omni refund sighash"),
            &sha256(b"tb-refund-presig"),
        )
        .expect("presign refund adaptor"),
    );
    rec.maker_share_secp = Some(mul_g_ct(share_scalar).to_compressed_bytes());
    let mut share_le = share_scalar.to_be_bytes();
    share_le.reverse();
    rec.secrets.xmr_spend_share_le = Some(share_le);
    rec.btc_funding_txid = Some(funding_txid.to_string());
    rec.btc_funding_vout = Some(0);
    rec.btc_funding_sats = Some(FUNDING_SATS);
    rec.phase = SwapPhase::BtcFunded;
}

#[test]
fn test_format_omni_amount_str() {
    assert_eq!(format_omni_amount_str(25_000_000_000, true), "250.00000000");
    assert_eq!(format_omni_amount_str(1, true), "0.00000001");
    assert_eq!(format_omni_amount_str(100_000_000, true), "1.00000000");
    assert_eq!(format_omni_amount_str(7, false), "7");
    assert_eq!(format_omni_amount_str(0, true), "0.00000000");
}

#[test]
fn test_fund_omni_lock_happy_path_sends_btc_then_omni_send() {
    let keys = make_keys("fund-happy", TaprootNetwork::Regtest, 144);
    let state = mock_state(&keys);
    let server = MockHttpServer::start(mock_handler(state.clone()));
    let btc_rpc = BitcoinRpcClient::new(server.addr.clone());
    let (journal, dir) = open_journal("fund-happy");
    let swap_id = sha256(b"track-b-fund-happy");
    journal
        .save(&base_record(&keys, swap_id, TaprootNetwork::Regtest))
        .unwrap();

    let (leg, confs) = drive_omni_lock_funding(
        &journal,
        &swap_id,
        &btc_rpc,
        FROM_ADDR,
        true,
        Duration::from_millis(10),
        Duration::from_secs(5),
    )
    .expect("omni lock funding");
    assert_eq!(confs, 3);
    assert_eq!(leg.property_id, PROPERTY_ID);
    assert_eq!(leg.funding_outpoint.display_txid(), "a".repeat(64));

    let st = state.lock().unwrap();
    assert_eq!(st.sendtoaddress_calls, 1);
    assert_eq!(st.omni_send_calls, 1);
    // omni_send must target the lock address, from the funding wallet,
    // with the journaled property and exact decimal amount.
    assert!(st.last_omni_send_body.contains(FROM_ADDR), "{}", st.last_omni_send_body);
    assert!(
        st.last_omni_send_body.contains(&keys.desc.address),
        "{}",
        st.last_omni_send_body
    );
    assert!(st.last_omni_send_body.contains("250.00000000"));
    drop(st);

    let rec = journal.load(&swap_id).unwrap();
    assert_eq!(rec.phase, SwapPhase::BtcFunded);
    assert_eq!(rec.btc_funding_txid.as_deref(), Some("a".repeat(64).as_str()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_fund_omni_send_failure_leaves_swap_unfunded_and_stops() {
    let keys = make_keys("fund-fail", TaprootNetwork::Regtest, 144);
    let state = mock_state(&keys);
    state.lock().unwrap().omni_send_ok = false;
    let server = MockHttpServer::start(mock_handler(state.clone()));
    let btc_rpc = BitcoinRpcClient::new(server.addr.clone());
    let (journal, dir) = open_journal("fund-fail");
    let swap_id = sha256(b"track-b-fund-fail");
    journal
        .save(&base_record(&keys, swap_id, TaprootNetwork::Regtest))
        .unwrap();

    let err = drive_omni_lock_funding(
        &journal,
        &swap_id,
        &btc_rpc,
        FROM_ADDR,
        true,
        Duration::from_millis(10),
        Duration::from_secs(2),
    )
    .expect_err("omni_send failure must abort funding");
    assert!(matches!(err, SwapError::Rpc(_)), "{err}");

    // BTC funding was journaled (recoverable), but the swap never
    // proceeded: no claim/refund broadcast, phase not advanced past
    // BTC-only funding, and polling never accepted a token lock.
    let st = state.lock().unwrap();
    assert_eq!(st.omni_send_calls, 1);
    assert!(st.broadcast_hexes.is_empty());
    drop(st);
    let rec = journal.load(&swap_id).unwrap();
    assert_eq!(rec.phase, SwapPhase::BtcFunded);
    assert!(rec.btc_funding_txid.is_some());
    assert!(rec.btc_claim_txid.is_none() && rec.btc_refund_txid.is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_fund_underfunded_omni_balance_refused_by_polling() {
    let keys = make_keys("fund-under", TaprootNetwork::Regtest, 144);
    let state = mock_state(&keys);
    // omni_send "succeeds" but only half the amount lands.
    state.lock().unwrap().omni_balance_after_send = "125.00000000".to_string();
    let server = MockHttpServer::start(mock_handler(state.clone()));
    let btc_rpc = BitcoinRpcClient::new(server.addr.clone());
    let (journal, dir) = open_journal("fund-under");
    let swap_id = sha256(b"track-b-fund-under");
    journal
        .save(&base_record(&keys, swap_id, TaprootNetwork::Regtest))
        .unwrap();

    let err = drive_omni_lock_funding(
        &journal,
        &swap_id,
        &btc_rpc,
        FROM_ADDR,
        true,
        Duration::from_millis(20),
        Duration::from_millis(400),
    )
    .expect_err("underfunded Omni lock must be refused");
    assert!(format!("{err}").contains("failed to reach"), "{err}");
    assert!(state.lock().unwrap().broadcast_hexes.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_fund_wrong_property_balance_never_satisfies_polling() {
    // A spend of the wrong property to the lock address leaves the
    // balance of the journaled property at zero; polling must refuse
    // even though omni_send returned a txid.
    let keys = make_keys("fund-wrongprop", TaprootNetwork::Regtest, 144);
    let state = mock_state(&keys);
    state.lock().unwrap().omni_balance_after_send = "0.00000000".to_string();
    let server = MockHttpServer::start(mock_handler(state.clone()));
    let btc_rpc = BitcoinRpcClient::new(server.addr.clone());
    let (journal, dir) = open_journal("fund-wrongprop");
    let swap_id = sha256(b"track-b-fund-wrongprop");
    journal
        .save(&base_record(&keys, swap_id, TaprootNetwork::Regtest))
        .unwrap();

    let err = drive_omni_lock_funding(
        &journal,
        &swap_id,
        &btc_rpc,
        FROM_ADDR,
        true,
        Duration::from_millis(20),
        Duration::from_millis(400),
    )
    .expect_err("wrong-property funding must be refused");
    assert!(format!("{err}").contains("failed to reach"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_fund_journal_replay_never_double_funds() {
    let keys = make_keys("fund-replay", TaprootNetwork::Regtest, 144);
    let state = mock_state(&keys);
    let server = MockHttpServer::start(mock_handler(state.clone()));
    let btc_rpc = BitcoinRpcClient::new(server.addr.clone());
    let (journal, dir) = open_journal("fund-replay");
    let swap_id = sha256(b"track-b-fund-replay");
    journal
        .save(&base_record(&keys, swap_id, TaprootNetwork::Regtest))
        .unwrap();

    // First run: omni_send fails after BTC funding (crash-equivalent).
    state.lock().unwrap().omni_send_ok = false;
    assert!(drive_omni_lock_funding(
        &journal,
        &swap_id,
        &btc_rpc,
        FROM_ADDR,
        true,
        Duration::from_millis(10),
        Duration::from_secs(2),
    )
    .is_err());

    // Second run: omni_send now works. BTC funding must NOT repeat.
    state.lock().unwrap().omni_send_ok = true;
    let (_leg, confs) = drive_omni_lock_funding(
        &journal,
        &swap_id,
        &btc_rpc,
        FROM_ADDR,
        true,
        Duration::from_millis(10),
        Duration::from_secs(5),
    )
    .expect("replay funding");
    assert_eq!(confs, 3);
    {
        let st = state.lock().unwrap();
        assert_eq!(st.sendtoaddress_calls, 1, "BTC funding must not repeat on replay");
        assert_eq!(st.omni_send_calls, 2, "one failed + one successful omni_send");
    }

    // Third run: balance already covers the amount, so omni_send must
    // not be called at all even though the driver runs again.
    let (_leg, confs) = drive_omni_lock_funding(
        &journal,
        &swap_id,
        &btc_rpc,
        FROM_ADDR,
        true,
        Duration::from_millis(10),
        Duration::from_secs(5),
    )
    .expect("idempotent replay funding");
    assert_eq!(confs, 3);
    let st = state.lock().unwrap();
    assert_eq!(st.sendtoaddress_calls, 1);
    assert_eq!(st.omni_send_calls, 2, "funded balance must skip omni_send");
    drop(st);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_claim_broadcast_extracts_secret_and_journals() {
    let keys = make_keys("claim-ok", TaprootNetwork::Regtest, 144);
    let state = mock_state(&keys);
    state.lock().unwrap().utxo_present = true;
    let server = MockHttpServer::start(mock_handler(state.clone()));
    let btc_rpc = BitcoinRpcClient::new(server.addr.clone());
    let (journal, dir) = open_journal("claim-ok");
    let swap_id = sha256(b"track-b-claim-ok");
    let funding_txid = "a".repeat(64);
    let mut rec = base_record(&keys, swap_id, TaprootNetwork::Regtest);
    arm_claim(&mut rec, &keys, &funding_txid);
    journal.save(&rec).unwrap();

    let updated = drive_omni_claim_and_sweep(
        &journal,
        &swap_id,
        &btc_rpc,
        None,
        Duration::from_millis(10),
        Duration::from_secs(5),
    )
    .expect("omni claim drive");
    assert_eq!(updated.phase, SwapPhase::BtcClaimed);
    assert_eq!(updated.btc_claim_txid.as_deref(), Some("c".repeat(64).as_str()));
    assert_eq!(updated.secrets.adaptor_secret_be, Some(keys.secret_be));
    assert_eq!(state.lock().unwrap().broadcast_hexes.len(), 1);

    // Re-run after the claim is journaled: no second broadcast.
    let again = drive_omni_claim_and_sweep(
        &journal,
        &swap_id,
        &btc_rpc,
        None,
        Duration::from_millis(10),
        Duration::from_secs(5),
    )
    .expect("omni claim replay");
    assert_eq!(again.phase, SwapPhase::BtcClaimed);
    assert_eq!(
        state.lock().unwrap().broadcast_hexes.len(),
        1,
        "journaled claim must never re-broadcast"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_claim_refused_on_invalid_adaptor_secret_without_broadcast() {
    let keys = make_keys("claim-badsec", TaprootNetwork::Regtest, 144);
    let state = mock_state(&keys);
    state.lock().unwrap().utxo_present = true;
    let server = MockHttpServer::start(mock_handler(state.clone()));
    let btc_rpc = BitcoinRpcClient::new(server.addr.clone());
    let (journal, dir) = open_journal("claim-badsec");
    let swap_id = sha256(b"track-b-claim-badsec");
    let funding_txid = "a".repeat(64);
    let mut rec = base_record(&keys, swap_id, TaprootNetwork::Regtest);
    arm_claim(&mut rec, &keys, &funding_txid);
    // A valid scalar that does NOT open the adaptor point T.
    rec.secrets.adaptor_secret_be =
        Some(Scalar::from_be_bytes_mod_n(&sha256(b"wrong-secret")).to_be_bytes());
    journal.save(&rec).unwrap();

    let err = drive_omni_claim_and_sweep(
        &journal,
        &swap_id,
        &btc_rpc,
        None,
        Duration::from_millis(10),
        Duration::from_secs(2),
    )
    .expect_err("invalid adaptor secret must refuse the claim");
    assert!(format!("{err}").contains("adaptor secret"), "{err}");
    assert!(
        state.lock().unwrap().broadcast_hexes.is_empty(),
        "invalid adaptor completion must never reach sendrawtransaction"
    );
    assert!(journal.load(&swap_id).unwrap().btc_claim_txid.is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_claim_refused_without_secret_before_any_rpc() {
    let keys = make_keys("claim-nosec", TaprootNetwork::Regtest, 144);
    let state = mock_state(&keys);
    state.lock().unwrap().utxo_present = true;
    let server = MockHttpServer::start(mock_handler(state.clone()));
    let btc_rpc = BitcoinRpcClient::new(server.addr.clone());
    let (journal, dir) = open_journal("claim-nosec");
    let swap_id = sha256(b"track-b-claim-nosec");
    let funding_txid = "a".repeat(64);
    let mut rec = base_record(&keys, swap_id, TaprootNetwork::Regtest);
    arm_claim(&mut rec, &keys, &funding_txid);
    rec.secrets.adaptor_secret_be = None; // maker side: cannot claim
    journal.save(&rec).unwrap();

    let err = drive_omni_claim_and_sweep(
        &journal,
        &swap_id,
        &btc_rpc,
        None,
        Duration::from_millis(10),
        Duration::from_secs(2),
    )
    .expect_err("claim without the adaptor secret must refuse");
    assert!(matches!(err, SwapError::InvalidState(_)), "{err}");
    assert_eq!(
        state.lock().unwrap().total_requests,
        0,
        "secret-less claim must refuse before any RPC"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_claim_refused_when_lock_already_spent() {
    let keys = make_keys("claim-spent", TaprootNetwork::Regtest, 144);
    let state = mock_state(&keys);
    state.lock().unwrap().spent = true; // refund (or someone) already spent it
    let server = MockHttpServer::start(mock_handler(state.clone()));
    let btc_rpc = BitcoinRpcClient::new(server.addr.clone());
    let (journal, dir) = open_journal("claim-spent");
    let swap_id = sha256(b"track-b-claim-spent");
    let funding_txid = "a".repeat(64);
    let mut rec = base_record(&keys, swap_id, TaprootNetwork::Regtest);
    arm_claim(&mut rec, &keys, &funding_txid);
    journal.save(&rec).unwrap();

    let err = drive_omni_claim_and_sweep(
        &journal,
        &swap_id,
        &btc_rpc,
        None,
        Duration::from_millis(10),
        Duration::from_secs(2),
    )
    .expect_err("claim on a spent lock must refuse");
    assert!(format!("{err}").contains("already spent"), "{err}");
    assert!(state.lock().unwrap().broadcast_hexes.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_refund_refused_before_csv_maturity() {
    let keys = make_keys("refund-early", TaprootNetwork::Regtest, 6);
    let state = mock_state(&keys);
    {
        let mut st = state.lock().unwrap();
        st.utxo_present = true;
        st.utxo_confs = 1; // CSV needs 6
    }
    let server = MockHttpServer::start(mock_handler(state.clone()));
    let btc_rpc = BitcoinRpcClient::new(server.addr.clone());
    let (journal, dir) = open_journal("refund-early");
    let swap_id = sha256(b"track-b-refund-early");
    let funding_txid = "a".repeat(64);
    let mut rec = base_record(&keys, swap_id, TaprootNetwork::Regtest);
    arm_refund(&mut rec, &keys, &funding_txid);
    journal.save(&rec).unwrap();

    let err = drive_omni_csv_refund(
        &journal,
        &swap_id,
        &btc_rpc,
        Duration::from_millis(20),
        Duration::from_millis(300),
    )
    .expect_err("premature CSV refund must refuse");
    assert!(
        matches!(err, SwapError::InsufficientConfirmations { have: 1, need: 6 }),
        "{err}"
    );
    assert!(state.lock().unwrap().broadcast_hexes.is_empty());
    assert_eq!(journal.load(&swap_id).unwrap().phase, SwapPhase::BtcFunded);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_refund_broadcasts_after_csv_maturity_and_journals() {
    let keys = make_keys("refund-ok", TaprootNetwork::Regtest, 6);
    let state = mock_state(&keys);
    {
        let mut st = state.lock().unwrap();
        st.utxo_present = true;
        st.utxo_confs = 6;
    }
    let server = MockHttpServer::start(mock_handler(state.clone()));
    let btc_rpc = BitcoinRpcClient::new(server.addr.clone());
    let (journal, dir) = open_journal("refund-ok");
    let swap_id = sha256(b"track-b-refund-ok");
    let funding_txid = "a".repeat(64);
    let mut rec = base_record(&keys, swap_id, TaprootNetwork::Regtest);
    arm_refund(&mut rec, &keys, &funding_txid);
    journal.save(&rec).unwrap();

    let updated = drive_omni_csv_refund(
        &journal,
        &swap_id,
        &btc_rpc,
        Duration::from_millis(10),
        Duration::from_secs(5),
    )
    .expect("mature omni CSV refund");
    assert_eq!(updated.phase, SwapPhase::BtcRefundBroadcast);
    assert!(updated.btc_refund_txid.is_some());
    assert_eq!(state.lock().unwrap().broadcast_hexes.len(), 1);
    // Terminal: replaying either driver is a no-op (exactly one spend).
    let again = drive_omni_csv_refund(
        &journal,
        &swap_id,
        &btc_rpc,
        Duration::from_millis(10),
        Duration::from_secs(2),
    )
    .expect("broadcast refund settles at the confirmation floor");
    assert_eq!(again.phase, SwapPhase::BtcRefunded);
    assert_eq!(state.lock().unwrap().broadcast_hexes.len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_claim_vs_refund_race_resolves_to_exactly_one_spend() {
    // Claim wins: after a journaled claim broadcast, the refund driver
    // refuses and no second spend is ever broadcast.
    let keys = make_keys("race", TaprootNetwork::Regtest, 6);
    let state = mock_state(&keys);
    {
        let mut st = state.lock().unwrap();
        st.utxo_present = true;
        st.utxo_confs = 6;
    }
    let server = MockHttpServer::start(mock_handler(state.clone()));
    let btc_rpc = BitcoinRpcClient::new(server.addr.clone());
    let (journal, dir) = open_journal("race");
    let swap_id = sha256(b"track-b-race");
    let funding_txid = "a".repeat(64);
    let mut rec = base_record(&keys, swap_id, TaprootNetwork::Regtest);
    arm_claim(&mut rec, &keys, &funding_txid);
    arm_refund(&mut rec, &keys, &funding_txid);
    rec.secrets.adaptor_secret_be = Some(keys.secret_be);
    journal.save(&rec).unwrap();

    let claimed = drive_omni_claim_and_sweep(
        &journal,
        &swap_id,
        &btc_rpc,
        None,
        Duration::from_millis(10),
        Duration::from_secs(5),
    )
    .expect("claim wins the race");
    assert_eq!(claimed.phase, SwapPhase::BtcClaimed);

    let err = drive_omni_csv_refund(
        &journal,
        &swap_id,
        &btc_rpc,
        Duration::from_millis(10),
        Duration::from_secs(2),
    )
    .expect_err("refund after a journaled claim must refuse");
    assert!(format!("{err}").contains("exactly one spend"), "{err}");
    assert_eq!(
        state.lock().unwrap().broadcast_hexes.len(),
        1,
        "race must resolve to exactly one on-chain spend"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_mainnet_omni_lock_form_refused_before_any_rpc() {
    let keys = make_keys("mainnet", TaprootNetwork::Mainnet, 144);
    let state = mock_state(&keys);
    state.lock().unwrap().utxo_present = true;
    let server = MockHttpServer::start(mock_handler(state.clone()));
    let btc_rpc = BitcoinRpcClient::new(server.addr.clone());
    let (journal, dir) = open_journal("mainnet");

    // Funding path.
    let fund_id = sha256(b"track-b-mainnet-fund");
    journal
        .save(&base_record(&keys, fund_id, TaprootNetwork::Mainnet))
        .unwrap();
    let err = drive_omni_lock_funding(
        &journal,
        &fund_id,
        &btc_rpc,
        FROM_ADDR,
        true,
        Duration::from_millis(10),
        Duration::from_secs(2),
    )
    .expect_err("mainnet Omni funding must refuse (712-F3)");
    assert!(format!("{err}").contains("mainnet"), "{err}");

    // Claim path.
    let claim_id = sha256(b"track-b-mainnet-claim");
    let funding_txid = "a".repeat(64);
    let mut rec = base_record(&keys, claim_id, TaprootNetwork::Mainnet);
    rec.btc_funding_txid = Some(funding_txid);
    rec.btc_funding_vout = Some(0);
    rec.btc_funding_sats = Some(FUNDING_SATS);
    rec.secrets.adaptor_secret_be = Some(keys.secret_be);
    journal.save(&rec).unwrap();
    let err = drive_omni_claim_and_sweep(
        &journal,
        &claim_id,
        &btc_rpc,
        None,
        Duration::from_millis(10),
        Duration::from_secs(2),
    )
    .expect_err("mainnet Omni claim must refuse (712-F3)");
    assert!(format!("{err}").contains("mainnet"), "{err}");

    assert_eq!(
        state.lock().unwrap().total_requests,
        0,
        "mainnet refusal must happen before any RPC"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_drivers_refuse_non_omni_journal_records() {
    let keys = make_keys("non-omni", TaprootNetwork::Regtest, 144);
    let state = mock_state(&keys);
    let server = MockHttpServer::start(mock_handler(state.clone()));
    let btc_rpc = BitcoinRpcClient::new(server.addr.clone());
    let (journal, dir) = open_journal("non-omni");
    let swap_id = sha256(b"track-b-non-omni");
    let mut rec = base_record(&keys, swap_id, TaprootNetwork::Regtest);
    rec.omni_property = None; // an L1Btc record
    journal.save(&rec).unwrap();

    assert!(matches!(
        drive_omni_lock_funding(
            &journal,
            &swap_id,
            &btc_rpc,
            FROM_ADDR,
            true,
            Duration::from_millis(10),
            Duration::from_secs(2),
        ),
        Err(SwapError::InvalidState(_))
    ));
    assert!(matches!(
        drive_omni_claim_and_sweep(
            &journal,
            &swap_id,
            &btc_rpc,
            None,
            Duration::from_millis(10),
            Duration::from_secs(2),
        ),
        Err(SwapError::InvalidState(_))
    ));
    assert_eq!(state.lock().unwrap().total_requests, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn b3_replay_while_omni_send_unconfirmed_never_sends_twice() {
    let keys = make_keys("b3-nodouble", TaprootNetwork::Regtest, 144);
    let state = mock_state(&keys);
    let server = MockHttpServer::start(mock_handler(state.clone()));
    let btc_rpc = BitcoinRpcClient::new(server.addr.clone());
    let (journal, dir) = open_journal("b3-nodouble");
    let swap_id = sha256(b"tb-b3-nodouble");
    journal.save(&base_record(&keys, swap_id, TaprootNetwork::Regtest)).unwrap();
    drive_omni_lock_funding(&journal, &swap_id, &btc_rpc, FROM_ADDR, true, Duration::from_millis(10), Duration::from_secs(5)).expect("first fund");
    assert_eq!(journal.load(&swap_id).unwrap().omni_funding_txid.as_deref(), Some("e".repeat(64).as_str()), "omni_send txid journaled at broadcast");
    // Crash-replay in the unconfirmed window: balance reads 0 again.
    { let mut st = state.lock().unwrap(); st.omni_balance = "0.00000000".into(); st.omni_mined = false; st.omni_pending = true; st.omni_polls_since_send = 0; }
    drive_omni_lock_funding(&journal, &swap_id, &btc_rpc, FROM_ADDR, true, Duration::from_millis(10), Duration::from_secs(5)).expect("replay fund");
    assert_eq!(state.lock().unwrap().omni_send_calls, 1, "journaled omni txid must bar any second send");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn b3_funding_refused_after_claim_and_b4_low_omni_confs_refused() {
    let keys = make_keys("b34", TaprootNetwork::Regtest, 144);
    let state = mock_state(&keys);
    let server = MockHttpServer::start(mock_handler(state.clone()));
    let btc_rpc = BitcoinRpcClient::new(server.addr.clone());
    let (journal, dir) = open_journal("b34");
    // B3: BtcClaimed record (balance back to 0) must never re-fund.
    let id1 = sha256(b"tb-b3-claimed");
    let mut rec = base_record(&keys, id1, TaprootNetwork::Regtest);
    rec.phase = SwapPhase::BtcClaimed;
    rec.btc_claim_txid = Some("c".repeat(64));
    journal.save(&rec).unwrap();
    assert!(matches!(drive_omni_lock_funding(&journal, &id1, &btc_rpc, FROM_ADDR, true, Duration::from_millis(10), Duration::from_secs(1)), Err(SwapError::InvalidState(_))));
    assert_eq!(state.lock().unwrap().omni_send_calls, 0);
    // B4: BTC UTXO at 6 confs, omni_send tx itself at only 1 conf.
    let id2 = sha256(b"tb-b4-lowconf");
    let mut rec2 = base_record(&keys, id2, TaprootNetwork::Regtest);
    rec2.btc_min_confs = 3;
    journal.save(&rec2).unwrap();
    { let mut st = state.lock().unwrap(); st.utxo_confs = 6; st.omni_confs = Some(1); }
    let err = drive_omni_lock_funding(&journal, &id2, &btc_rpc, FROM_ADDR, true, Duration::from_millis(20), Duration::from_millis(400)).expect_err("1-conf omni tx must not pass on BTC age");
    assert!(format!("{err}").contains("failed to reach"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn b6_claim_refused_when_refund_exists_or_no_claim_dest() {
    let keys = make_keys("b6-claim", TaprootNetwork::Regtest, 144);
    let state = mock_state(&keys);
    state.lock().unwrap().utxo_present = true;
    let server = MockHttpServer::start(mock_handler(state.clone()));
    let btc_rpc = BitcoinRpcClient::new(server.addr.clone());
    let (journal, dir) = open_journal("b6-claim");
    let funding_txid = "a".repeat(64);
    let id1 = sha256(b"tb-b6-refund");
    let mut rec = base_record(&keys, id1, TaprootNetwork::Regtest);
    arm_claim(&mut rec, &keys, &funding_txid);
    rec.btc_refund_txid = Some("d".repeat(64));
    journal.save(&rec).unwrap();
    let err = drive_omni_claim_and_sweep(&journal, &id1, &btc_rpc, None, Duration::from_millis(10), Duration::from_secs(1)).expect_err("claim after refund must refuse");
    assert!(format!("{err}").contains("exactly one spend"), "{err}");
    let id2 = sha256(b"tb-b6-nodest");
    let mut rec2 = base_record(&keys, id2, TaprootNetwork::Regtest);
    arm_claim(&mut rec2, &keys, &funding_txid);
    rec2.btc_claim_dest_spk = None;
    journal.save(&rec2).unwrap();
    let err = drive_omni_claim_and_sweep(&journal, &id2, &btc_rpc, None, Duration::from_millis(10), Duration::from_secs(1)).expect_err("claim without dest must refuse");
    assert!(format!("{err}").contains("btc_claim_dest_spk"), "{err}");
    assert!(state.lock().unwrap().broadcast_hexes.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn b5_sweep_rpc_outage_never_downgrades_and_refund_resolves_via_block_hash() {
    let keys = make_keys("b5", TaprootNetwork::Regtest, 144);
    let (journal, dir) = open_journal("b5");
    // Monero mock: wallet opens/refreshes, transfer lookup is an outage.
    let xmr_server = MockHttpServer::start(|body: &str| {
        if body.contains("get_transfer_by_txid") {
            r#"{"jsonrpc":"2.0","id":"0","error":{"code":-1,"message":"wallet daemon unavailable"}}"#.to_string()
        } else { r#"{"jsonrpc":"2.0","id":"0","result":{}}"#.to_string() }
    });
    let xmr_rpc = MoneroWalletRpcClient::new(xmr_server.addr.clone());
    let bhash = "f".repeat(64);
    let bhash_c = bhash.clone();
    let btc_server = MockHttpServer::start(move |body: &str| {
        if body.contains(r#""method":"getrawtransaction""#) && body.contains(bhash_c.as_str()) {
            r#"{"result":{"confirmations":6},"error":null}"#.to_string()
        } else if body.contains(r#""method":"getrawtransaction""#) {
            r#"{"result":null,"error":{"code":-5,"message":"No such mempool or blockchain transaction. Use gettransaction"}}"#.to_string()
        } else { r#"{"result":100,"error":null}"#.to_string() }
    });
    let btc_rpc = BitcoinRpcClient::new(btc_server.addr.clone());
    // Sweep outage: Err, state untouched (no downgrade/re-sweep).
    let id1 = sha256(b"tb-b5-sweep");
    let mut rec = base_record(&keys, id1, TaprootNetwork::Regtest);
    rec.phase = SwapPhase::XmrSweepBroadcast;
    rec.xmr_sweep_txid = Some("9".repeat(64));
    journal.save(&rec).unwrap();
    assert!(resume_swap_from_journal(&journal, &id1, &btc_rpc, Some(&xmr_rpc), false, Duration::from_millis(10), Duration::from_secs(1)).is_err(), "RPC outage must fail closed");
    let after = journal.load(&id1).unwrap();
    assert_eq!(after.phase, SwapPhase::XmrSweepBroadcast);
    assert_eq!(after.xmr_sweep_txid.as_deref(), Some("9".repeat(64).as_str()));
    // -txindex=0 refund: resolves only through the journaled block hash.
    let id2 = sha256(b"tb-b5-refund");
    let mut rec2 = base_record(&keys, id2, TaprootNetwork::Regtest);
    rec2.phase = SwapPhase::BtcRefundBroadcast;
    rec2.btc_refund_txid = Some("d".repeat(64));
    rec2.btc_refund_block_hash = Some(bhash);
    rec2.btc_funding_txid = Some("a".repeat(64));
    rec2.btc_funding_vout = Some(0);
    journal.save(&rec2).unwrap();
    let done = resume_swap_from_journal(&journal, &id2, &btc_rpc, None, false, Duration::from_millis(10), Duration::from_secs(2)).expect("refund resolves via block hash");
    assert_eq!(done.phase, SwapPhase::BtcRefunded);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Live Track B rehearsal: L1 Mastercoin (Omni/MSC) on Signet <->
/// Monero Stagenet, driven end to end through the journal drivers.
/// Ignored by default (offline CI). Run with real local nodes:
///
/// ```sh
/// MASTERCOIN_LIVE_OMNI_FROM=<signet address holding the property> \
/// cargo test --release -p mastercoin-swap --test track_b_omni_live_driver \
///   test_track_b_live_omni_signet_xmr_stagenet_rehearsal -- --ignored --nocapture
/// ```
///
/// Env vars: `MASTERCOIN_LIVE_BTC_RPC` (default `127.0.0.1:38332`
/// signet; use `127.0.0.1:18443` + `MASTERCOIN_LIVE_BTC_NETWORK=regtest`
/// for a local regtest smoke run with auto-mining),
/// `MASTERCOIN_LIVE_BTC_AUTH` (default `swapuser:swappass`),
/// `MASTERCOIN_LIVE_XMR_RPC` (default `127.0.0.1:38084`),
/// `MASTERCOIN_LIVE_OMNI_FROM` (required), `MASTERCOIN_LIVE_OMNI_PROPERTY_ID`
/// (default 1 = MSC), `MASTERCOIN_LIVE_OMNI_AMOUNT` (atomic, default
/// 100000000), `MASTERCOIN_LIVE_OMNI_DIVISIBLE` (default 1),
/// `MASTERCOIN_LIVE_CSV_BLOCKS` (default 144),
/// `MASTERCOIN_LIVE_TIMEOUT_SECS` (default 7200), and
/// `MASTERCOIN_LIVE_OMNI_REFUND=1` to also rehearse the CSV refund on a
/// second funded swap (needs a second property balance at the funding
/// address and `MASTERCOIN_LIVE_CSV_BLOCKS` short enough to wait out).
#[test]
#[ignore]
fn test_track_b_live_omni_signet_xmr_stagenet_rehearsal() {
    use mastercoin_swap::dleq::{ed_reduce_mod_l, U256};
    use mastercoin_swap::live::fund_monero_lock;
    use mastercoin_swap::monero_leg::{
        combine_monero_spend_keys, encode_monero_standard_address,
        monero_public_from_secret_le, MoneroWalletRpcClient,
    };

    let env_or = |k: &str, d: &str| std::env::var(k).unwrap_or_else(|_| d.to_string());
    let network = match env_or("MASTERCOIN_LIVE_BTC_NETWORK", "signet").as_str() {
        "regtest" => TaprootNetwork::Regtest,
        "testnet" => TaprootNetwork::Testnet,
        _ => TaprootNetwork::Signet,
    };
    let btc_ep = env_or(
        "MASTERCOIN_LIVE_BTC_RPC",
        if network == TaprootNetwork::Regtest {
            "127.0.0.1:18443"
        } else {
            "127.0.0.1:38332"
        },
    );
    let btc_auth = env_or("MASTERCOIN_LIVE_BTC_AUTH", "swapuser:swappass");
    let xmr_ep = env_or("MASTERCOIN_LIVE_XMR_RPC", "127.0.0.1:38084");
    let omni_from = std::env::var("MASTERCOIN_LIVE_OMNI_FROM")
        .expect("set MASTERCOIN_LIVE_OMNI_FROM to a signet address holding the property");
    let property_id: u32 = env_or("MASTERCOIN_LIVE_OMNI_PROPERTY_ID", "1")
        .parse()
        .expect("property id");
    let property_amount: u64 = env_or("MASTERCOIN_LIVE_OMNI_AMOUNT", "100000000")
        .parse()
        .expect("property amount");
    let divisible = env_or("MASTERCOIN_LIVE_OMNI_DIVISIBLE", "1") != "0";
    let csv_blocks: u32 = env_or("MASTERCOIN_LIVE_CSV_BLOCKS", "144")
        .parse()
        .expect("csv blocks");
    let timeout = Duration::from_secs(
        env_or("MASTERCOIN_LIVE_TIMEOUT_SECS", "7200")
            .parse()
            .expect("timeout secs"),
    );
    let poll = Duration::from_secs(20);

    let mut btc_rpc = BitcoinRpcClient::new(btc_ep);
    if let Some((u, p)) = btc_auth.split_once(':') {
        btc_rpc = btc_rpc.with_basic_auth(u, p);
    }
    let xmr_rpc = MoneroWalletRpcClient::new(xmr_ep);

    let miner_addr = btc_rpc.get_new_address("miner", "bech32m").expect("miner addr");
    let claim_dest_spk = btc_rpc
        .get_address_script_pubkey(
            &btc_rpc.get_new_address("claim_dest", "bech32m").expect("claim addr"),
        )
        .expect("claim spk");
    let refund_dest_spk = btc_rpc
        .get_address_script_pubkey(
            &btc_rpc
                .get_new_address("refund_dest", "bech32m")
                .expect("refund addr"),
        )
        .expect("refund spk");

    // Regtest smoke runs need blocks on demand; signet mines itself.
    let stop_miner = Arc::new(AtomicBool::new(false));
    let miner_thread = if network == TaprootNetwork::Regtest {
        let rpc = btc_rpc.clone();
        let stop = stop_miner.clone();
        let addr = miner_addr.clone();
        Some(thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let _ = rpc.generate_to_address(1, &addr);
                thread::sleep(Duration::from_secs(2));
            }
        }))
    } else {
        None
    };

    let (journal, dir) = open_journal("live-rehearsal");

    // Happy path: fund -> (fund XMR) -> claim -> extract -> sweep.
    let keys = make_keys("live-rehearsal", network, csv_blocks);
    let swap_id = sha256(b"track-b-live-omni-rehearsal");
    let taker_share_le =
        ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"tb-live-taker-share"))).to_le_bytes();
    let combined_sk_le = combine_monero_spend_keys(Some(&taker_share_le), &keys.secret_be)
        .expect("combine xmr spend");
    let lock_spend_pk = monero_public_from_secret_le(&combined_sk_le);
    let view_sk_le =
        ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"tb-live-view"))).to_le_bytes();
    let lock_view_pk = monero_public_from_secret_le(&view_sk_le);
    let xmr_lock_addr =
        encode_monero_standard_address(MoneroNetwork::Stagenet, &lock_spend_pk, &lock_view_pk);

    let mut rec = base_record(&keys, swap_id, network);
    rec.omni_property = Some(OmniJournalMeta {
        property_id,
        property_amount,
    });
    rec.btc_claim_dest_spk = Some(claim_dest_spk.clone());
    rec.btc_refund_dest_spk = Some(refund_dest_spk.clone());
    rec.xmr_lock_spend_pk = lock_spend_pk;
    rec.xmr_lock_view_pk = lock_view_pk;
    rec.xmr_lock_address = xmr_lock_addr.clone();
    rec.xmr_claim_dest_address = xmr_rpc.get_address().ok();
    rec.secrets.xmr_view_sk_le = Some(view_sk_le);
    rec.secrets.xmr_spend_share_le = Some(taker_share_le);
    journal.save(&rec).expect("save rehearsal journal");

    let (leg, confs) = drive_omni_lock_funding(
        &journal, &swap_id, &btc_rpc, &omni_from, divisible, poll, timeout,
    )
    .expect("fund live omni lock");
    println!(
        "[LIVE-TB] Omni lock funded: addr={} property={} amount={} confs={}",
        leg.descriptor.address, property_id, property_amount, confs
    );

    // Bind the real claim sighash/presig now that the funding outpoint
    // exists, and journal the taker secret (secret-holder side).
    let sighash = leg.claim_sighash().expect("live claim sighash");
    let (tweaked_sk, _) =
        taproot_tweak_seckey(keys.internal_sk, Some(&keys.desc.merkle_root)).unwrap();
    let mut rec = journal.load(&swap_id).unwrap();
    rec.claim_sighash = sighash;
    rec.presig = Some(
        bip340_adaptor_presign(tweaked_sk, keys.t_pt, &sighash, &sha256(b"tb-live-presig"))
            .expect("live presign"),
    );
    rec.secrets.adaptor_secret_be = Some(keys.secret_be);
    journal.save(&rec).unwrap();

    // Fund the XMR stagenet lock when the wallet can afford it.
    let xmr_amount = 5_000_000_000u64;
    let xmr_unlocked = xmr_rpc.get_balance().map(|(_, u)| u).unwrap_or(0);
    let xmr_funded = if xmr_unlocked >= xmr_amount + 2_000_000_000 {
        let info = fund_monero_lock(&xmr_rpc, &xmr_lock_addr, xmr_amount)
            .expect("fund live xmr lock");
        println!("[LIVE-TB] XMR lock funded: txid={}", info.txid);
        let mut rec = journal.load(&swap_id).unwrap();
        rec.xmr_lock_txid = Some(info.txid);
        rec.xmr_restore_height = Some(info.restore_height);
        rec.phase = SwapPhase::XmrFunded;
        journal.save(&rec).unwrap();
        true
    } else {
        println!("[LIVE-TB] XMR wallet underfunded ({xmr_unlocked}); claim-only rehearsal");
        false
    };

    let done = drive_omni_claim_and_sweep(
        &journal,
        &swap_id,
        &btc_rpc,
        if xmr_funded { Some(&xmr_rpc) } else { None },
        poll,
        timeout,
    )
    .expect("drive live omni claim");
    println!(
        "[LIVE-TB] claim done: phase={} claim_txid={:?} sweep_txid={:?}",
        done.phase.as_str(),
        done.btc_claim_txid,
        done.xmr_sweep_txid
    );
    if xmr_funded {
        assert_eq!(done.phase, SwapPhase::XmrSweepBroadcast);
    } else {
        assert_eq!(done.phase, SwapPhase::BtcClaimed);
    }

    // Optional refund rehearsal on a second funded swap.
    if std::env::var("MASTERCOIN_LIVE_OMNI_REFUND").as_deref() == Ok("1") {
        let keys2 = make_keys("live-rehearsal-refund", network, csv_blocks);
        let swap2 = sha256(b"track-b-live-omni-rehearsal-refund");
        let mut rec2 = base_record(&keys2, swap2, network);
        rec2.omni_property = Some(OmniJournalMeta {
            property_id,
            property_amount,
        });
        rec2.btc_claim_dest_spk = Some(claim_dest_spk.clone());
        rec2.btc_refund_dest_spk = Some(refund_dest_spk.clone());
        journal.save(&rec2).unwrap();
        let (leg2, _confs) = drive_omni_lock_funding(
            &journal, &swap2, &btc_rpc, &omni_from, divisible, poll, timeout,
        )
        .expect("fund live omni refund lock");
        // Arm the dual refund over the REAL refund sighash.
        let share = Scalar::from_be_bytes_mod_n(&sha256(b"tb-live-share"));
        let mut rec2 = journal.load(&swap2).unwrap();
        rec2.refund_presig = Some(
            presign_refund_adaptor(
                keys2.taker_refund_sk,
                mul_g_ct(share),
                &leg2.refund_sighash().expect("live refund sighash"),
                &sha256(b"tb-live-refund-presig"),
            )
            .expect("live refund presign"),
        );
        rec2.maker_share_secp = Some(mul_g_ct(share).to_compressed_bytes());
        let mut share_le = share.to_be_bytes();
        share_le.reverse();
        rec2.secrets.xmr_spend_share_le = Some(share_le);
        journal.save(&rec2).unwrap();

        let refunded =
            drive_omni_csv_refund(&journal, &swap2, &btc_rpc, poll, timeout)
                .expect("drive live omni refund");
        println!(
            "[LIVE-TB] refund done: phase={} refund_txid={:?}",
            refunded.phase.as_str(),
            refunded.btc_refund_txid
        );
        assert_eq!(refunded.phase, SwapPhase::BtcRefundBroadcast);
    }

    stop_miner.store(true, Ordering::Relaxed);
    if let Some(t) = miner_thread {
        let _ = t.join();
    }
    let _ = std::fs::remove_dir_all(&dir);
}






