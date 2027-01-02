//! Integration & adversarial tests for `EvmSwapJournal` and `EvmWatchtower`.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mastercoin_swap::adapter::evm::{commitment_from_secp_point, EvmAdapter, EvmJournalState, EvmLockHandle, EvmLockParams};
use mastercoin_swap::adapter::evm_rpc::{abi_selector, compute_evm_swap_id, EvmSwapTuple};
use mastercoin_swap::evm_journal::{
    EvmSwapJournal, EvmSwapJournalRecord, EvmSwapPhase, EvmSwapRail, EvmSwapRole, EvmSwapSecrets,
    EVM_JOURNAL_SCHEMA_VERSION,
};
use mastercoin_swap::evm_watchtower::{EvmWatchtower, EvmWatchtowerAction, EvmWatchtowerConfig};
use mastercoin_swap::monero_leg::MoneroNetwork;
use mastercoin_swap::secp340::{mul_g_ct, Scalar};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

fn unique_temp_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{n}-{ts}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn scalar_from_seed(seed: &[u8]) -> Scalar {
    let s = Scalar::from_be_bytes_mod_n(&sha256(seed));
    assert!(!s.is_zero());
    s
}

fn make_record(
    tag: &[u8],
    role: EvmSwapRole,
    chain_id: u64,
    escrow: [u8; 20],
    t0: u64,
    t1: u64,
    nonce: u64,
) -> (EvmSwapJournalRecord, [u8; 32], [u8; 32]) {
    let mut s_a_seed = b"s_a:".to_vec();
    s_a_seed.extend_from_slice(tag);
    let mut s_b_seed = b"s_b:".to_vec();
    s_b_seed.extend_from_slice(tag);
    let s_a = scalar_from_seed(&s_a_seed);
    let s_b = scalar_from_seed(&s_b_seed);
    let s_a_be = s_a.to_be_bytes();
    let s_b_be = s_b.to_be_bytes();

    let dep_sk = scalar_from_seed(b"evm-depositor-key");
    let rec_sk = scalar_from_seed(b"evm-recipient-key");
    let depositor = commitment_from_secp_point(mul_g_ct(dep_sk)).unwrap();
    let recipient = commitment_from_secp_point(mul_g_ct(rec_sk)).unwrap();
    let claim_commitment = commitment_from_secp_point(mul_g_ct(s_b)).unwrap();
    let refund_commitment = commitment_from_secp_point(mul_g_ct(s_a)).unwrap();

    let params = EvmLockParams {
        chain_id,
        escrow,
        asset: [0u8; 20],
        amount_atomic: 25_000_000,
        monero_network: MoneroNetwork::Stagenet,
        xmr_amount_piconero: 150_000_000_000,
        depositor,
        recipient,
        claim_commitment,
        refund_commitment,
        t0,
        t1,
        quote_nonce: sha256(tag),
    };
    let tuple = EvmSwapTuple {
        depositor,
        recipient,
        asset: params.asset,
        amount: params.amount_atomic,
        claim_commitment,
        refund_commitment,
        t0,
        t1,
        nonce,
    };
    let swap_id = compute_evm_swap_id(chain_id, &escrow, &tuple);
    let handle = EvmLockHandle {
        swap_id,
        nonce,
        lock_tx_hash: format!("0x{}", hex::encode(&sha256(tag))),
        lock_block: 100,
    };
    let local_secret = match role {
        EvmSwapRole::EvmDepositor => s_a_be,
        EvmSwapRole::CounterpartyLocker => s_b_be,
    };
    let rec = EvmSwapJournalRecord {
        version: EVM_JOURNAL_SCHEMA_VERSION,
        swap_id,
        role,
        rail: EvmSwapRail::XmrToEvm,
        phase: EvmSwapPhase::CounterpartyLocked,
        evm: EvmJournalState {
            params,
            handle: Some(handle),
        },
        counterparty_lock_txid: Some(hex::encode(&sha256(b"xmr-lock"))),
        counterparty_lock_vout: None,
        counterparty_csv_blocks: None,
        counterparty_lock_height: None,
        xmr_lock_address: Some("5".repeat(95)),
        xmr_lock_spend_pk: Some([0x11; 32]),
        xmr_lock_view_pk: Some([0x22; 32]),
        xmr_restore_height: Some(500_000),
        evm_claim_tx_hash: None,
        evm_refund_tx_hash: None,
        counterparty_claim_txid: None,
        counterparty_refund_txid: None,
        payout_override_address: None,
        sweep_dest_address: None,
        secrets: EvmSwapSecrets {
            local_secret_be: Some(local_secret),
            extracted_peer_secret_be: None,
            xmr_view_sk_le: Some([0x33; 32]),
            btc_refund_sk_be: None,
        },
    };
    (rec, s_a_be, s_b_be)
}

#[derive(Clone, Default)]
struct MockEvmState {
    block_number: u64,
    block_timestamp: u64,
    chain_id: u64,
    stage_by_swap: std::collections::HashMap<[u8; 32], u8>,
    secret_by_swap: std::collections::HashMap<[u8; 32], [u8; 32]>,
    sent_raw_txs: Vec<String>,
    fail_swap_id: Option<[u8; 32]>,
}

struct MockEvmServer {
    addr: String,
    stop: Arc<AtomicBool>,
    state: Arc<Mutex<MockEvmState>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl MockEvmServer {
    fn start(init: MockEvmState) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock evm");
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let state = Arc::new(Mutex::new(init));
        let state_bg = state.clone();

        let swaps_sel = hex::encode(&abi_selector("swaps(bytes32)"));
        let secret_sel = hex::encode(&abi_selector("revealedSecret(bytes32)"));

        let thread = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 4096];
                        let body_start = loop {
                            match stream.read(&mut tmp) {
                                Ok(0) => break None,
                                Ok(n) => {
                                    buf.extend_from_slice(&tmp[..n]);
                                    if let Some(pos) =
                                        buf.windows(4).position(|w| w == b"\r\n\r\n")
                                    {
                                        break Some(pos + 4);
                                    }
                                }
                                Err(_) => break None,
                            }
                        };
                        let Some(bstart) = body_start else { continue };
                        let headers = String::from_utf8_lossy(&buf[..bstart]);
                        let clen = headers
                            .lines()
                            .find_map(|l| {
                                let lower = l.to_ascii_lowercase();
                                lower
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        while buf.len() < bstart + clen {
                            match stream.read(&mut tmp) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                            }
                        }
                        let body = String::from_utf8_lossy(&buf[bstart..]);
                        let resp_body = {
                            let mut st = state_bg.lock().unwrap();
                            if body.contains(r#""method":"eth_chainId""#) {
                                format!(
                                    r#"{{"jsonrpc":"2.0","id":1,"result":"0x{:x}"}}"#,
                                    st.chain_id
                                )
                            } else if body.contains(r#""method":"eth_getBlockByNumber""#) {
                                format!(
                                    r#"{{"jsonrpc":"2.0","id":1,"result":{{"number":"0x{:x}","timestamp":"0x{:x}"}}}}"#,
                                    st.block_number, st.block_timestamp
                                )
                            } else if body.contains(r#""method":"eth_getCode""#) {
                                r#"{"jsonrpc":"2.0","id":1,"result":"0x6080604052"}"#.to_string()
                            } else if body.contains(r#""method":"eth_getTransactionCount""#) {
                                r#"{"jsonrpc":"2.0","id":1,"result":"0x1"}"#.to_string()
                            } else if body.contains(r#""method":"eth_gasPrice""#) {
                                r#"{"jsonrpc":"2.0","id":1,"result":"0x5f5e100"}"#.to_string()
                            } else if body.contains(r#""method":"eth_sendRawTransaction""#) {
                                st.sent_raw_txs.push(body.to_string());
                                let txid = format!("0x{}", hex::encode(&sha256(format!("tx-{}", st.sent_raw_txs.len()).as_bytes())));
                                format!(r#"{{"jsonrpc":"2.0","id":1,"result":"{txid}"}}"#)
                            } else if body.contains(r#""method":"eth_call""#) {
                                if let Some(pos) = body.find(&swaps_sel) {
                                    let id_hex = &body[pos + 8..pos + 72];
                                    let id_arr: [u8; 32] =
                                        hex::decode(id_hex).unwrap().try_into().unwrap();
                                    if st.fail_swap_id == Some(id_arr) {
                                        r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"simulated rpc outage"}}"#.to_string()
                                    } else {
                                        let stage = st.stage_by_swap.get(&id_arr).copied().unwrap_or(0);
                                        format!(
                                            r#"{{"jsonrpc":"2.0","id":1,"result":"0x{:064x}"}}"#,
                                            stage
                                        )
                                    }
                                } else if let Some(pos) = body.find(&secret_sel) {
                                    let id_hex = &body[pos + 8..pos + 72];
                                    let id_arr: [u8; 32] =
                                        hex::decode(id_hex).unwrap().try_into().unwrap();
                                    let sec = st
                                        .secret_by_swap
                                        .get(&id_arr)
                                        .copied()
                                        .unwrap_or([0u8; 32]);
                                    format!(
                                        r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#,
                                        hex::encode(&sec)
                                    )
                                } else {
                                    r#"{"jsonrpc":"2.0","id":1,"result":"0x"}"#.to_string()
                                }
                            } else {
                                r#"{"jsonrpc":"2.0","id":1,"result":"0x0"}"#.to_string()
                            }
                        };
                        let http = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = stream.write_all(http.as_bytes());
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            state,
            thread: Some(thread),
        }
    }
}

impl Drop for MockEvmServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[test]
fn evm_journal_atomic_save_load_perms_and_secret_redaction() {
    let dir = unique_temp_dir("mc-evm-j-roundtrip");
    let journal = EvmSwapJournal::open(&dir).expect("open journal");
    let (rec, s_a, _) = make_record(
        b"roundtrip",
        EvmSwapRole::EvmDepositor,
        421614,
        [0x55; 20],
        1_800_000_000,
        1_800_003_600,
        7,
    );
    let dbg = format!("{:?}", rec.secrets);
    assert!(!dbg.contains(&hex::encode(&s_a)), "Debug must redact secrets");
    assert!(dbg.contains("[redacted]"));

    let path = journal.save(&rec).expect("save");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "journal file must be mode 0600");
        let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "journal dir must be mode 0700");
    }

    let loaded = journal.load(&rec.swap_id).expect("load");
    assert_eq!(loaded.swap_id, rec.swap_id);
    assert_eq!(loaded.evm.params, rec.evm.params);
    assert_eq!(loaded.evm.handle, rec.evm.handle);
    assert_eq!(loaded.secrets.local_secret_be, Some(s_a));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn evm_journal_rejects_tampered_swap_id_amount_commitment_and_bad_secret() {
    let dir = unique_temp_dir("mc-evm-j-tamper");
    let journal = EvmSwapJournal::open(&dir).expect("open");
    let (rec, _, s_b) = make_record(
        b"tamper",
        EvmSwapRole::EvmDepositor,
        421614,
        [0x55; 20],
        1_800_000_000,
        1_800_003_600,
        1,
    );
    let path = journal.save(&rec).expect("save valid");

    // Wrong filename swap_id
    let wrong_id = [0xee; 32];
    std::fs::copy(&path, journal.record_path(&wrong_id)).unwrap();
    assert!(journal.load(&wrong_id).is_err(), "mismatched filename swap_id must fail");
    let _ = std::fs::remove_file(journal.record_path(&wrong_id));

    // Tampered amount_atomic on disk
    let raw = std::fs::read_to_string(&path).unwrap();
    let tampered = raw.replace(r#""amount_atomic":"25000000""#, r#""amount_atomic":"25000001""#);
    std::fs::write(&path, tampered).unwrap();
    assert!(journal.load(&rec.swap_id).is_err(), "tampered amount must break recomputed swap_id");

    // Wrong local secret (s_b stored in EvmDepositor's local_secret_be instead of s_a)
    let mut bad_sec = rec.clone();
    bad_sec.secrets.local_secret_be = Some(s_b);
    assert!(bad_sec.validate_integrity().is_err(), "mismatched local_secret_be must fail");

    // Duplicate claim/refund commitment
    let mut dup_commit = rec.clone();
    dup_commit.evm.params.refund_commitment = dup_commit.evm.params.claim_commitment;
    assert!(dup_commit.validate_integrity().is_err());

    // Self-swap depositor == recipient
    let mut self_swap = rec;
    self_swap.evm.params.recipient = self_swap.evm.params.depositor;
    assert!(self_swap.validate_integrity().is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn evm_journal_rejects_commitment_reuse_and_phase_regression() {
    let dir = unique_temp_dir("mc-evm-j-reuse-phase");
    let journal = EvmSwapJournal::open(&dir).expect("open");
    let (mut rec1, _, _) = make_record(
        b"swap1",
        EvmSwapRole::EvmDepositor,
        421614,
        [0x55; 20],
        1_800_000_000,
        1_800_003_600,
        1,
    );
    journal.save(&rec1).expect("save rec1");

    // Advance phase forward ok, backward rejected
    rec1.phase = EvmSwapPhase::EvmClaimBroadcast;
    journal.save(&rec1).expect("advance phase");
    rec1.phase = EvmSwapPhase::EvmLocked;
    assert!(journal.save(&rec1).is_err(), "phase regression must be rejected");

    // Distinct swap reusing rec1's claim_commitment must fail closed
    let (mut rec2, _, _) = make_record(
        b"swap2",
        EvmSwapRole::EvmDepositor,
        421614,
        [0x55; 20],
        1_800_000_000,
        1_800_003_600,
        2,
    );
    rec2.evm.params.claim_commitment = rec1.evm.params.claim_commitment;
    let h2 = rec2.evm.handle.as_mut().unwrap();
    let tuple2 = EvmSwapTuple {
        depositor: rec2.evm.params.depositor,
        recipient: rec2.evm.params.recipient,
        asset: rec2.evm.params.asset,
        amount: rec2.evm.params.amount_atomic,
        claim_commitment: rec2.evm.params.claim_commitment,
        refund_commitment: rec2.evm.params.refund_commitment,
        t0: rec2.evm.params.t0,
        t1: rec2.evm.params.t1,
        nonce: h2.nonce,
    };
    let new_id = compute_evm_swap_id(rec2.evm.params.chain_id, &rec2.evm.params.escrow, &tuple2);
    h2.swap_id = new_id;
    rec2.swap_id = new_id;
    assert!(journal.save(&rec2).is_err(), "commitment reuse across swaps must be rejected");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn evm_journal_scrub_enforces_terminal_phase_and_confirmation_floor() {
    let (mut rec, _, _) = make_record(
        b"scrub",
        EvmSwapRole::EvmDepositor,
        421614,
        [0x55; 20],
        1_800_000_000,
        1_800_003_600,
        1,
    );
    assert!(rec.scrub_secrets_after_confirmed_terminal(100, 12).is_err());
    rec.phase = EvmSwapPhase::Completed;
    assert!(rec.scrub_secrets_after_confirmed_terminal(11, 12).is_err());
    assert!(rec.scrub_secrets_after_confirmed_terminal(12, 0).is_err());
    rec.scrub_secrets_after_confirmed_terminal(12, 12).expect("scrub at floor");
    assert!(rec.secrets.is_empty());
}

#[test]
fn evm_watchtower_auto_claims_and_refuses_too_short_window() {
    let dir = unique_temp_dir("mc-evm-wt-claim");
    let journal = EvmSwapJournal::open(&dir).expect("open");
    let escrow = [0x55; 20];
    let t0 = 1_800_000_000u64;
    let t1 = 1_800_003_600u64;
    let (rec, _, _) = make_record(b"wt-claim", EvmSwapRole::CounterpartyLocker, 421614, escrow, t0, t1, 1);
    journal.save(&rec).unwrap();

    let mut st = MockEvmState {
        block_number: 200,
        block_timestamp: t1 - 100, // Only 100s left (< 300s safety margin!)
        chain_id: 421614,
        ..Default::default()
    };
    st.stage_by_swap.insert(rec.swap_id, 2); // Ready
    let mock = MockEvmServer::start(st);
    let rec_sk = scalar_from_seed(b"evm-recipient-key");
    let adapter = EvmAdapter::new(421614, format!("http://{}", mock.addr), escrow)
        .unwrap()
        .with_signer_sk(rec_sk);
    let wt = EvmWatchtower::new(EvmWatchtowerConfig::default());

    // Too close to t1 -> must NOT reveal s_b!
    let rep_short = wt.poll_once_at_time(&journal, &adapter, t1 - 100).unwrap();
    assert!(matches!(
        rep_short.actions[0].1,
        EvmWatchtowerAction::WarningClaimWindowTooShort { .. }
    ));
    assert_eq!(mock.state.lock().unwrap().sent_raw_txs.len(), 0);

    // Safe remaining window -> auto-claims and persists EvmClaimBroadcast
    mock.state.lock().unwrap().block_timestamp = t0 + 60;
    let rep_ok = wt.poll_once_at_time(&journal, &adapter, t0 + 60).unwrap();
    assert!(matches!(
        rep_ok.actions[0].1,
        EvmWatchtowerAction::AutoClaimEvm { .. }
    ));
    assert_eq!(rep_ok.claims_broadcast, 1);
    assert_eq!(mock.state.lock().unwrap().sent_raw_txs.len(), 1);
    let saved = journal.load(&rec.swap_id).unwrap();
    assert_eq!(saved.phase, EvmSwapPhase::EvmClaimBroadcast);
    assert!(saved.evm_claim_tx_hash.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn evm_watchtower_records_verified_peer_claim_and_refund_secrets() {
    let dir = unique_temp_dir("mc-evm-wt-secrets");
    let journal = EvmSwapJournal::open(&dir).expect("open");
    let escrow = [0x55; 20];
    let t0 = 1_800_000_000u64;
    let t1 = 1_800_003_600u64;

    let (dep_rec, _, dep_s_b) =
        make_record(b"wt-sec-claim", EvmSwapRole::EvmDepositor, 421614, escrow, t0, t1, 1);
    let (lock_rec, lock_s_a, _) =
        make_record(b"wt-sec-refund", EvmSwapRole::CounterpartyLocker, 421614, escrow, t0, t1, 2);
    journal.save(&dep_rec).unwrap();
    journal.save(&lock_rec).unwrap();

    let mut st = MockEvmState {
        block_number: 250,
        block_timestamp: t0 + 100,
        chain_id: 421614,
        ..Default::default()
    };
    st.stage_by_swap.insert(dep_rec.swap_id, 3); // Claimed
    st.secret_by_swap.insert(dep_rec.swap_id, dep_s_b);
    st.stage_by_swap.insert(lock_rec.swap_id, 4); // Refunded
    st.secret_by_swap.insert(lock_rec.swap_id, lock_s_a);
    let mock = MockEvmServer::start(st);
    let adapter = EvmAdapter::new(421614, format!("http://{}", mock.addr), escrow).unwrap();
    let wt = EvmWatchtower::new(EvmWatchtowerConfig::default());

    let rep = wt.poll_once_at_time(&journal, &adapter, t0 + 100).unwrap();
    assert_eq!(rep.secrets_recorded, 2);
    let d_after = journal.load(&dep_rec.swap_id).unwrap();
    assert_eq!(d_after.phase, EvmSwapPhase::EvmClaimed);
    assert_eq!(d_after.secrets.extracted_peer_secret_be, Some(dep_s_b));
    let l_after = journal.load(&lock_rec.swap_id).unwrap();
    assert_eq!(l_after.phase, EvmSwapPhase::EvmRefunded);
    assert_eq!(l_after.secrets.extracted_peer_secret_be, Some(lock_s_a));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn evm_watchtower_post_expiry_and_early_abort_refunds() {
    let dir = unique_temp_dir("mc-evm-wt-refund");
    let journal = EvmSwapJournal::open(&dir).expect("open");
    let escrow = [0x55; 20];
    let t0 = 1_800_000_000u64;
    let t1 = 1_800_003_600u64;
    let (rec, _, _) = make_record(b"wt-ref", EvmSwapRole::EvmDepositor, 421614, escrow, t0, t1, 1);
    journal.save(&rec).unwrap();

    let mut st = MockEvmState {
        block_number: 300,
        block_timestamp: t0 - 600,
        chain_id: 421614,
        ..Default::default()
    };
    st.stage_by_swap.insert(rec.swap_id, 1); // Pending
    let mock = MockEvmServer::start(st);
    let dep_sk = scalar_from_seed(b"evm-depositor-key");
    let adapter = EvmAdapter::new(421614, format!("http://{}", mock.addr), escrow)
        .unwrap()
        .with_signer_sk(dep_sk);

    // Without force_early_abort, waits before t0.
    let wt_normal = EvmWatchtower::new(EvmWatchtowerConfig::default());
    let rep_wait = wt_normal.poll_once_at_time(&journal, &adapter, t0 - 600).unwrap();
    assert!(matches!(rep_wait.actions[0].1, EvmWatchtowerAction::NoActionWaiting { .. }));

    // With force_early_abort and >= 300s before t0 -> broadcasts early abort refund.
    let wt_abort = EvmWatchtower::new(EvmWatchtowerConfig {
        force_early_abort: true,
        ..Default::default()
    });
    let rep_abort = wt_abort.poll_once_at_time(&journal, &adapter, t0 - 600).unwrap();
    assert!(matches!(
        rep_abort.actions[0].1,
        EvmWatchtowerAction::AutoRefundEvm { early_abort: true, .. }
    ));

    // Post-expiry refund on a second swap.
    let dir2 = unique_temp_dir("mc-evm-wt-refund-exp");
    let j2 = EvmSwapJournal::open(&dir2).expect("open2");
    let (rec2, _, _) = make_record(b"wt-ref2", EvmSwapRole::EvmDepositor, 421614, escrow, t0, t1, 2);
    j2.save(&rec2).unwrap();
    {
        let mut s = mock.state.lock().unwrap();
        s.stage_by_swap.insert(rec2.swap_id, 2); // Ready
        s.block_timestamp = t1 + 10;
    }
    let rep_exp = wt_normal.poll_once_at_time(&j2, &adapter, t1 + 10).unwrap();
    assert!(matches!(
        rep_exp.actions[0].1,
        EvmWatchtowerAction::AutoRefundEvm { early_abort: false, .. }
    ));
    assert_eq!(j2.load(&rec2.swap_id).unwrap().phase, EvmSwapPhase::EvmRefundBroadcast);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dir2);
}

#[test]
fn evm_watchtower_fails_closed_on_stalled_or_future_clock_and_isolates_errors() {
    let dir = unique_temp_dir("mc-evm-wt-fault");
    let journal = EvmSwapJournal::open(&dir).expect("open");
    let escrow = [0x55; 20];
    let t0 = 1_800_000_000u64;
    let t1 = 1_800_003_600u64;

    let (bad_rec, _, _) = make_record(b"wt-bad", EvmSwapRole::CounterpartyLocker, 421614, escrow, t0, t1, 1);
    let (good_rec, _, _) = make_record(b"wt-good", EvmSwapRole::CounterpartyLocker, 421614, escrow, t0, t1, 2);
    let (other_chain_rec, _, _) = make_record(b"wt-other", EvmSwapRole::CounterpartyLocker, 11155111, escrow, t0, t1, 3);
    journal.save(&bad_rec).unwrap();
    journal.save(&good_rec).unwrap();
    journal.save(&other_chain_rec).unwrap();

    let mut st = MockEvmState {
        block_number: 200,
        block_timestamp: t0 - 5_000, // Stalled!
        chain_id: 421614,
        fail_swap_id: Some(bad_rec.swap_id),
        ..Default::default()
    };
    st.stage_by_swap.insert(good_rec.swap_id, 2); // Ready
    let mock = MockEvmServer::start(st);
    let rec_sk = scalar_from_seed(b"evm-recipient-key");
    let adapter = EvmAdapter::new(421614, format!("http://{}", mock.addr), escrow)
        .unwrap()
        .with_signer_sk(rec_sk);
    let wt = EvmWatchtower::new(EvmWatchtowerConfig::default());

    // Stalled clock -> all matching swaps fail closed (0 broadcasts).
    let rep_stalled = wt.poll_once_at_time(&journal, &adapter, t0 + 10).unwrap();
    assert_eq!(rep_stalled.claims_broadcast, 0);
    assert_eq!(rep_stalled.errors, 2);

    // Future-skewed clock -> fail closed.
    mock.state.lock().unwrap().block_timestamp = t0 + 10 + 400;
    let rep_future = wt.poll_once_at_time(&journal, &adapter, t0 + 10).unwrap();
    assert_eq!(rep_future.claims_broadcast, 0);
    assert_eq!(rep_future.errors, 2);

    // Healthy clock: bad_rec errors isolated, other_chain_rec skipped, good_rec auto-claimed!
    mock.state.lock().unwrap().block_timestamp = t0 + 10;
    let rep = wt.poll_once_at_time(&journal, &adapter, t0 + 10).unwrap();
    assert_eq!(rep.claims_broadcast, 1);
    assert_eq!(rep.errors, 1);
    assert!(rep
        .actions
        .iter()
        .any(|(id, a)| *id == other_chain_rec.swap_id && *a == EvmWatchtowerAction::SkipChainMismatch));
    assert!(rep
        .actions
        .iter()
        .any(|(id, a)| *id == bad_rec.swap_id && matches!(a, EvmWatchtowerAction::ErrorIsolated { .. })));
    assert!(rep
        .actions
        .iter()
        .any(|(id, a)| *id == good_rec.swap_id && matches!(a, EvmWatchtowerAction::AutoClaimEvm { .. })));
    let _ = std::fs::remove_dir_all(&dir);
}
