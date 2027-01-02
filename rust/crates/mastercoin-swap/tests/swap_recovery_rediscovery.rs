//! Regression tests for swap crash-recovery rediscovery.
//!
//! NOTE: these tests use a faithful in-process Bitcoin JSON-RPC double
//! (a real HTTP/1.1 JSON-RPC server speaking `gettxout`,
//! `getrawtransaction`, `getrawmempool`, `getblock*` and
//! `sendrawtransaction` against an explicit tx/UTXO model), NOT a real
//! regtest `bitcoind`. No regtest node is available in the CI sandbox
//! for this suite, so chain behaviour is modelled, not mined.
//!
//! Bugs covered:
//! 1. A recorded refund/claim that is still 0-conf made recovery wait on
//!    that txid forever instead of rediscovering the transaction that
//!    actually spent the funding outpoint.
//! 2. An evicted taker claim was never rebroadcast; recovery polled the
//!    missing txid until timeout even though the funding UTXO was
//!    still unspent and the claim could be rebuilt deterministically.
//! 3. `POST /swap/refund_presig` journaled `BtcFunded` as soon as a
//!    staged (signed but UNBROADCAST) funding txid existed.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mastercoin_swap::btc_rpc::BitcoinRpcClient;
use mastercoin_swap::dleq::generate_adaptor_secret;
use mastercoin_swap::journal::{
    OmniJournalMeta, SwapJournal, SwapJournalRecord, SwapJournalSecrets, SwapPhase, SwapRole,
    JOURNAL_SCHEMA_VERSION,
};
use mastercoin_swap::live::resume_swap_from_journal;
use mastercoin_swap::monero_leg::{
    combine_monero_spend_keys_from_shares_be, monero_public_from_secret_le, MoneroNetwork,
};
use mastercoin_swap::omni_leg::OmniPropertyLeg;
use mastercoin_swap::secp340::{bip340_adaptor_presign, mul_g_ct, taproot_tweak_seckey, Scalar};
use mastercoin_swap::swap_leg::SwapLeg;
use mastercoin_swap::taproot_leg::{
    complete_refund_adaptor, presign_refund_adaptor, BitcoinTaprootLeg, TaprootLockDescriptor,
    TaprootNetwork,
};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::{hex, OutPoint, Transaction, TxIn, TxOut};

fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("mc-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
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
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        // Read the full request: headers first, then
                        // exactly Content-Length body bytes. A single
                        // read() can truncate the JSON body, and
                        // dropping the socket without a write shutdown
                        // aborts the client on Windows (os error 10053).
                        let mut buf: Vec<u8> = Vec::new();
                        let mut chunk = [0u8; 8192];
                        let body_start = loop {
                            if let Some(pos) = buf
                                .windows(4)
                                .position(|w| w == b"\r\n\r\n")
                                .map(|p| p + 4)
                            {
                                break pos;
                            }
                            match stream.read(&mut chunk) {
                                Ok(0) | Err(_) => break buf.len(),
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                        };
                        let headers = String::from_utf8_lossy(&buf[..body_start]).to_string();
                        let content_len = headers
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        while buf.len() < body_start + content_len {
                            match stream.read(&mut chunk) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                        }
                        let body_end = if content_len > 0 {
                            (body_start + content_len).min(buf.len())
                        } else {
                            buf.len()
                        };
                        let body =
                            String::from_utf8_lossy(&buf[body_start..body_end]).to_string();
                        let resp_body = handler(&body);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            resp_body.len(),
                            resp_body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                        let _ = stream.shutdown(std::net::Shutdown::Write);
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

fn json_str_arg(body: &str, idx: usize) -> Option<String> {
    let p = body.find(r#""params":["#)?;
    let slice = &body[p + 10..];
    let mut cur = 0usize;
    let mut i = 0usize;
    let bytes = slice.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != b'"' {
                end += 1;
            }
            if cur == idx {
                return Some(slice[start..end].to_string());
            }
            cur += 1;
            i = end + 1;
        } else {
            i += 1;
        }
    }
    None
}

/// Faithful-enough `bitcoind` RPC double: explicit tx table keyed by
/// real computed txids, a mempool list, one tip block, and a funding
/// UTXO that `sendrawtransaction` spends. A txid absent from the table
/// behaves like an evicted/unknown tx on a `-txindex=0` node (RPC -5).
#[derive(Default)]
struct MockNode {
    /// txid -> (raw_hex, confirmations)
    txs: HashMap<String, (String, u64)>,
    mempool: Vec<String>,
    block_txids: Vec<String>,
    block_hash: String,
    height: u64,
    utxo_present: bool,
    utxo_spk_hex: String,
    sendraw_count: usize,
    sendraw_confs: u64,
    /// Scan-cost probes: a recovery path that rescans the mempool or
    /// blocks when a 1-RPC `gettxout` precheck (or a >= 1-conf
    /// recorded spend) already settles the question must fail tests.
    gettxout_calls: usize,
    mempool_calls: usize,
    getblock_calls: usize,
    /// Faithful `-txindex=0`: confirmed txs need the block hash.
    txindex_disabled: bool,
    /// Faithful `gettxout include_mempool=true`: a mempool spend of
    /// the funding UTXO makes it report null (blockchain.cpp).
    utxo_mempool_spent: bool,
    mempoolentry_calls: usize,
    raw_fetch_calls: usize,
    raw_fetch_txids: Vec<String>,
    /// Optional multi-block map: height -> (block_hash, txids).
    /// When empty, `getblockhash`/`getblock` serve `(block_hash, block_txids)`.
    blocks: HashMap<u64, (String, Vec<String>)>,
}

fn spawn_mock_node(node: MockNode) -> (MockHttpServer, Arc<Mutex<MockNode>>) {
    let state = Arc::new(Mutex::new(node));
    let bg = state.clone();
    let server = MockHttpServer::start(move |body| {
        let mut st = bg.lock().unwrap();
        if body.contains(r#""method":"getmempoolentry""#) {
            st.mempoolentry_calls += 1;
            let txid = json_str_arg(body, 0).unwrap_or_default();
            if st.mempool.contains(&txid) {
                return r#"{"result":{"vsize":150,"weight":600,"time":1,"height":500,"descendantcount":1},"error":null,"id":"m"}"#
                    .to_string();
            }
            return r#"{"result":null,"error":{"code":-5,"message":"Transaction not in mempool"},"id":"m"}"#
                .to_string();
        }
        if body.contains(r#""method":"gettxout""#) {
            st.gettxout_calls += 1;
            let include_mempool = body.contains(",true]");
            let present = st.utxo_present
                && !(st.utxo_mempool_spent && include_mempool);
            if present {
                return format!(
                    r#"{{"result":{{"confirmations":6,"value":0.00100000,"scriptPubKey":{{"hex":"{}"}}}},"error":null,"id":"m"}}"#,
                    st.utxo_spk_hex
                );
            }
            return r#"{"result":null,"error":null,"id":"m"}"#.to_string();
        }
        if body.contains(r#""method":"getrawtransaction""#) {
            let txid = json_str_arg(body, 0).unwrap_or_default();
            if body.contains(",false") {
                st.raw_fetch_calls += 1;
                st.raw_fetch_txids.push(txid.clone());
            }
            if let Some((raw_hex, confs)) = st.txs.get(&txid).cloned() {
                // `-txindex=0` (rawtransaction.cpp): a confirmed tx
                // is only served with its confirming block hash.
                if st.txindex_disabled && confs >= 1 {
                    let bhash = json_str_arg(body, 1);
                    let valid_bhash = bhash.as_deref() == Some(st.block_hash.as_str())
                        || st
                            .blocks
                            .values()
                            .any(|(bh, ids)| bhash.as_deref() == Some(bh.as_str()) && ids.contains(&txid));
                    if !valid_bhash {
                        return r#"{"result":null,"error":{"code":-5,"message":"No such mempool or blockchain transaction. Use -txindex or provide a block hash to enable blockchain transaction queries"},"id":"m"}"#
                            .to_string();
                    }
                }
                if body.contains(",true") {
                    return format!(
                        r#"{{"result":{{"txid":"{txid}","confirmations":{confs}}},"error":null,"id":"m"}}"#
                    );
                }
                return format!(r#"{{"result":"{raw_hex}","error":null,"id":"m"}}"#);
            }
            return r#"{"result":null,"error":{"code":-5,"message":"No such mempool or blockchain transaction"},"id":"m"}"#
                .to_string();
        }
        if body.contains(r#""method":"getrawmempool""#) {
            st.mempool_calls += 1;
            let ids: Vec<String> = st.mempool.iter().map(|id| format!(r#""{id}""#)).collect();
            return format!(r#"{{"result":[{}],"error":null,"id":"m"}}"#, ids.join(","));
        }
        if body.contains(r#""method":"getblockcount""#) {
            return format!(r#"{{"result":{},"error":null,"id":"m"}}"#, st.height);
        }
        if body.contains(r#""method":"getblockhash""#) {
            let h = body
                .find(r#""params":["#)
                .map(|p| &body[p + 10..])
                .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next())
                .and_then(|d| d.parse::<u64>().ok());
            if let Some(bh) = h.and_then(|height| st.blocks.get(&height).map(|(bh, _)| bh)) {
                return format!(r#"{{"result":"{bh}","error":null,"id":"m"}}"#);
            }
            return format!(r#"{{"result":"{}","error":null,"id":"m"}}"#, st.block_hash);
        }
        if body.contains(r#""method":"getblock""#) {
            st.getblock_calls += 1;
            let req_bhash = json_str_arg(body, 0).unwrap_or_default();
            let txids: &[String] = st
                .blocks
                .values()
                .find(|(bh, _)| *bh == req_bhash)
                .map(|(_, ids)| ids.as_slice())
                .unwrap_or(&st.block_txids);
            if body.contains(",2]") {
                let txs_json: Vec<String> = txids
                    .iter()
                    .map(|txid| {
                        if let Some((raw_hex, _)) = st.txs.get(txid) {
                            if let Ok(raw) = hex::decode(raw_hex) {
                                if let Ok(tx) = Transaction::deserialize(&raw) {
                                    let vin: Vec<String> = tx
                                        .inputs
                                        .iter()
                                        .map(|inp| {
                                            format!(
                                                r#"{{"txid":"{}","vout":{}}}"#,
                                                inp.previous_output.display_txid(),
                                                inp.previous_output.vout
                                            )
                                        })
                                        .collect();
                                    return format!(
                                        r#"{{"txid":"{txid}","vin":[{}]}}"#,
                                        vin.join(",")
                                    );
                                }
                            }
                        }
                        format!(
                            r#"{{"txid":"{txid}","vin":[{{"txid":"{}","vout":0}}]}}"#,
                            "00".repeat(32)
                        )
                    })
                    .collect();
                return format!(
                    r#"{{"result":{{"tx":[{}]}},"error":null,"id":"m"}}"#,
                    txs_json.join(",")
                );
            }
            let ids: Vec<String> = txids.iter().map(|id| format!(r#""{id}""#)).collect();
            return format!(
                r#"{{"result":{{"tx":[{}]}},"error":null,"id":"m"}}"#,
                ids.join(",")
            );
        }
        if body.contains(r#""method":"sendrawtransaction""#) {
            let raw_hex = json_str_arg(body, 0).expect("raw tx hex");
            let raw = hex::decode(&raw_hex).expect("valid raw tx hex");
            let tx = Transaction::deserialize(&raw).expect("valid serialized tx");
            let txid = tx.txid_hex();
            let confs = st.sendraw_confs;
            st.txs.insert(txid.clone(), (raw_hex, confs));
            st.utxo_present = false;
            st.sendraw_count += 1;
            return format!(r#"{{"result":"{txid}","error":null,"id":"m"}}"#);
        }
        r#"{"result":null,"error":{"code":-32601,"message":"unknown"},"id":"m"}"#.to_string()
    });
    (server, state)
}

struct Fixture {
    journal: SwapJournal,
    journal_dir: std::path::PathBuf,
    swap_id: [u8; 32],
    record: SwapJournalRecord,
    t_be: [u8; 32],
    claim_txid: String,
    claim_hex: String,
    refund_a_txid: String,
    refund_a_hex: String,
    refund_b_txid: String,
    refund_b_hex: String,
    /// Real dual-key CSV refund (valid witnesses) for taker
    /// maker-share extraction tests.
    real_refund_txid: String,
    real_refund_hex: String,
    /// Omni (`L1Omni`) claim artifacts: presig/sighash/tx over the
    /// Class C claim template, NOT the plain BTC template.
    omni_presig: mastercoin_swap::secp340::Bip340AdaptorPreSig,
    omni_claim_sighash: [u8; 32],
    omni_claim_txid: String,
    omni_property_id: u32,
    omni_property_amount: u64,
    spk_hex: String,
    block_hash: String,
}

fn refund_tx_hex_and_txid(
    desc: &TaprootLockDescriptor,
    funding: &OutPoint,
    dest_spk: &[u8],
    value: u64,
) -> (String, String) {
    let tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: funding.clone(),
            script_sig: Vec::new(),
            sequence: 2,
            witness: vec![
                vec![0x11u8; 64],
                vec![0x22u8; 64],
                desc.refund_script.clone(),
                desc.control_block.to_vec(),
            ],
        }],
        outputs: vec![TxOut {
            value,
            script_pubkey: dest_spk.to_vec(),
        }],
        lock_time: 0,
    };
    (tx.txid_hex(), hex::encode(&tx.serialize()))
}

fn build_fixture(tag: &str, role: SwapRole, phase: SwapPhase) -> Fixture {
    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"redisc-internal"));
    let maker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"redisc-maker-refund"));
    let taker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"redisc-taker-refund"));
    // The maker share must be canonical on BOTH curves (it is a
    // secp256k1 adaptor share and half of the Ed25519 XMR spend
    // key), so keep it well below Ed25519 L (~2^252).
    let mut maker_share_bytes = sha256(b"redisc-maker-share");
    maker_share_bytes[0] = 0;
    maker_share_bytes[1] &= 0x0f;
    let maker_share_sk = Scalar::from_be_bytes_mod_n(&maker_share_bytes);
    let (secret, t_secp, t_ed) = generate_adaptor_secret();
    let t_scalar = secret.to_secp_scalar();
    let t_be = t_scalar.to_be_bytes();
    let t_pt = mul_g_ct(t_scalar);

    let desc = TaprootLockDescriptor::derive_dual_refund(
        TaprootNetwork::Regtest,
        mul_g_ct(internal_sk).x_only_bytes(),
        mul_g_ct(maker_refund_sk).x_only_bytes(),
        mul_g_ct(taker_refund_sk).x_only_bytes(),
        2,
    )
    .expect("descriptor");

    let funding_outpoint = OutPoint {
        txid: sha256(b"redisc-funding"),
        vout: 0,
    };
    let dest_spk: Vec<u8> = vec![0x51, 0x20].into_iter().chain([0xDDu8; 32]).collect();
    let mut leg = BitcoinTaprootLeg {
        descriptor: desc.clone(),
        funding_outpoint: funding_outpoint.clone(),
        funding_amount_sats: 100_000,
        funding_confirmations: 6,
        claim_dest_script_pubkey: dest_spk.clone(),
        refund_dest_script_pubkey: dest_spk.clone(),
        fee_sats: 500,
        min_confs: 1,
        adaptor_point: t_pt,
        adaptor_presig: mastercoin_swap::secp340::Bip340AdaptorPreSig {
            r_compressed: [0x02u8; 33],
            s_hat: [0u8; 32],
            negated_t: false,
        },
        maker_refund_sk: Some(maker_refund_sk),
        agg_internal_claim: false,
    };
    let claim_sighash = leg.claim_sighash().unwrap();
    let (tweaked_sk, _) = taproot_tweak_seckey(internal_sk, Some(&desc.merkle_root)).unwrap();
    let presig =
        bip340_adaptor_presign(tweaked_sk, t_pt, &claim_sighash, &sha256(b"redisc-nonce"))
            .unwrap();
    leg.adaptor_presig = presig.clone();

    let maker_share_pt = mul_g_ct(maker_share_sk);
    let refund_presig = presign_refund_adaptor(
        taker_refund_sk,
        maker_share_pt,
        &leg.refund_sighash().unwrap(),
        &sha256(b"redisc-refund-nonce"),
    )
    .unwrap();

    let claim_art = leg.claim_with_secret(&t_be).expect("claim artifact");
    let claim_hex = claim_art.txid_or_hex.clone();
    let claim_tx =
        Transaction::deserialize(&hex::decode(&claim_hex).unwrap()).expect("claim tx");
    let claim_txid = claim_tx.txid_hex();

    let (refund_a_txid, refund_a_hex) =
        refund_tx_hex_and_txid(&desc, &funding_outpoint, &dest_spk, 99_500);
    let (refund_b_txid, refund_b_hex) =
        refund_tx_hex_and_txid(&desc, &funding_outpoint, &dest_spk, 99_400);

    // Real dual-key refund: completing the refund presig with the
    // maker share yields a witness the taker can extract that share
    // back from.
    let taker_completed =
        complete_refund_adaptor(&refund_presig, maker_share_sk, maker_share_pt).unwrap();
    let real_refund_art = leg
        .build_refund_dual(
            &mul_g_ct(taker_refund_sk).x_only_bytes(),
            &taker_completed,
        )
        .expect("real dual refund");
    let real_refund_hex = real_refund_art.txid_or_hex.clone();
    let real_refund_txid =
        Transaction::deserialize(&hex::decode(&real_refund_hex).unwrap())
            .unwrap()
            .txid_hex();

    // Omni claim artifacts over the Class C template.
    let omni_property_id = 1u32;
    let omni_property_amount = 50_000_000u64;
    let mut omni_leg = OmniPropertyLeg {
        property_id: omni_property_id,
        property_amount: omni_property_amount,
        descriptor: desc.clone(),
        funding_outpoint: funding_outpoint.clone(),
        funding_btc_sats: 100_000,
        funding_confirmations: 6,
        min_confs: 1,
        claim_dest_script_pubkey: dest_spk.clone(),
        refund_dest_script_pubkey: dest_spk.clone(),
        fee_sats: 500,
        adaptor_point: t_pt,
        adaptor_presig: presig.clone(),
        maker_refund_sk: Some(maker_refund_sk),
        agg_internal_claim: false,
    };
    let omni_claim_sighash = omni_leg.claim_sighash().expect("omni claim sighash");
    assert_ne!(
        omni_claim_sighash, claim_sighash,
        "fixture must exercise the distinct Omni claim template"
    );
    let omni_presig = bip340_adaptor_presign(
        tweaked_sk,
        t_pt,
        &omni_claim_sighash,
        &sha256(b"redisc-omni-nonce"),
    )
    .unwrap();
    omni_leg.adaptor_presig = omni_presig.clone();
    let omni_claim_art = omni_leg.claim_with_secret(&t_be).expect("omni claim artifact");
    let omni_claim_txid =
        Transaction::deserialize(&hex::decode(&omni_claim_art.txid_or_hex).unwrap())
            .unwrap()
            .txid_hex();

    // The 2-of-2 XMR lock spend pubkey the taker refund path
    // re-derives from (t, maker share).
    let maker_share_be = maker_share_sk.to_be_bytes();
    let combined_sk_le = combine_monero_spend_keys_from_shares_be(&t_be, &maker_share_be)
        .expect("combined XMR spend key");
    let xmr_lock_spend_pk = monero_public_from_secret_le(&combined_sk_le);

    let journal_dir = unique_temp_dir(tag);
    let journal = SwapJournal::open(&journal_dir).unwrap();
    let swap_id = sha256(format!("redisc-{tag}").as_bytes());
    let mut share_le = maker_share_sk.to_be_bytes();
    share_le.reverse();
    // Taker records carry `t` from inception and no maker spend share;
    // maker records carry the share and learn `t` only from the claim.
    let (adaptor_secret_be, xmr_spend_share_le) = match role {
        SwapRole::Taker => (Some(t_be), None),
        SwapRole::Maker => (None, Some(share_le)),
    };
    let record = SwapJournalRecord {
        participant_token_hash: None,
        version: JOURNAL_SCHEMA_VERSION,
        swap_id,
        role,
        phase,
        btc_network: TaprootNetwork::Regtest,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        btc_fee_sats: 500,
        btc_min_confs: 1,
        csv_refund_blocks: 2,
        xmr_amount_piconero: 1_000_000_000,
        xmr_min_confs: 1,
        btc_internal_xonly: mul_g_ct(internal_sk).x_only_bytes(),
        btc_refund_xonly: mul_g_ct(maker_refund_sk).x_only_bytes(),
        taker_refund_xonly: Some(mul_g_ct(taker_refund_sk).x_only_bytes()),
        btc_p2tr_address: desc.address.clone(),
        btc_output_xonly: desc.output_xonly,
        t_secp,
        t_ed,
        claim_sighash,
        presig: Some(presig),
        refund_presig: Some(refund_presig),
        maker_share_secp: Some(maker_share_pt.to_compressed_bytes()),
        maker_xmr_spend_pk: None,
        agg_internal_claim: false,
        btc_funding_txid: Some(funding_outpoint.display_txid()),
        btc_funding_vout: Some(0),
        btc_funding_sats: Some(100_000),
        btc_funding_height: Some(500),
        btc_claim_txid: None,
        btc_refund_txid: None,
        btc_claim_block_hash: None,
        btc_refund_block_hash: None,
        btc_claim_dest_spk: Some(dest_spk.clone()),
        btc_refund_dest_spk: Some(dest_spk),
        xmr_lock_address: "55".repeat(47),
        xmr_lock_spend_pk,
        xmr_lock_view_pk: [0x11u8; 32],
        xmr_lock_txid: Some("22".repeat(32)),
        xmr_restore_height: Some(1),
        xmr_claim_dest_address: None,
        xmr_refund_dest_address: None,
        xmr_sweep_txid: None,
        xmr_refund_sweep_txid: None,
        omni_property: None,
        shielded_swap: None,
        secrets: SwapJournalSecrets {
            adaptor_secret_be,
            xmr_view_sk_le: Some([0x22u8; 32]),
            xmr_spend_share_le,
            btc_internal_sk_be: Some(internal_sk.to_be_bytes()),
            btc_refund_sk_be: Some(maker_refund_sk.to_be_bytes()),
        },
    };

    Fixture {
        journal,
        journal_dir,
        swap_id,
        record,
        t_be,
        claim_txid,
        claim_hex,
        refund_a_txid,
        refund_a_hex,
        refund_b_txid,
        refund_b_hex,
        real_refund_txid,
        real_refund_hex,
        omni_presig,
        omni_claim_sighash,
        omni_claim_txid,
        omni_property_id,
        omni_property_amount,
        spk_hex: hex::encode(&desc.script_pubkey),
        block_hash: "ab".repeat(32),
    }
}

fn save_and_resume(
    fx: &Fixture,
    rpc_url: &str,
    timeout: Duration,
) -> Result<SwapJournalRecord, mastercoin_swap::swap_leg::SwapError> {
    save_and_resume_with(fx, rpc_url, false, timeout)
}

fn save_and_resume_with(
    fx: &Fixture,
    rpc_url: &str,
    force_refund: bool,
    timeout: Duration,
) -> Result<SwapJournalRecord, mastercoin_swap::swap_leg::SwapError> {
    fx.journal.save(&fx.record).unwrap();
    let btc_rpc = BitcoinRpcClient::new(rpc_url.to_string());
    resume_swap_from_journal(
        &fx.journal,
        &fx.swap_id,
        &btc_rpc,
        None,
        force_refund,
        Duration::from_millis(5),
        timeout,
    )
}

fn cleanup(fx: &Fixture) {
    let _ = std::fs::remove_dir_all(&fx.journal_dir);
}

fn node_for(fx: &Fixture) -> MockNode {
    MockNode {
        block_hash: fx.block_hash.clone(),
        height: 500,
        utxo_spk_hex: fx.spk_hex.clone(),
        ..Default::default()
    }
}

/// Bug 1a: phase `BtcRefundBroadcast` with a recorded refund stuck at
/// 0-conf must rediscover the refund that actually confirmed (a
/// different txid spending the same funding outpoint, e.g. after the
/// first broadcast was replaced), settle on THAT txid, and only then
/// scrub secrets.
#[test]
fn maker_recorded_refund_0conf_rediscovers_confirmed_refund() {
    let mut fx = build_fixture(
        "refund-redisc",
        SwapRole::Maker,
        SwapPhase::BtcRefundBroadcast,
    );
    fx.record.btc_refund_txid = Some(fx.refund_a_txid.clone());
    let mut node = node_for(&fx);
    node.txs
        .insert(fx.refund_a_txid.clone(), (fx.refund_a_hex.clone(), 0));
    node.txs
        .insert(fx.refund_b_txid.clone(), (fx.refund_b_hex.clone(), 6));
    node.block_txids = vec![fx.refund_b_txid.clone()];
    // Funding UTXO spent (by refund B); refund A is no longer in the
    // mempool but a wallet/txindex lookup still reports it at 0 confs.
    node.utxo_present = false;
    let (server, _state) = spawn_mock_node(node);

    let after = save_and_resume(&fx, &server.addr, Duration::from_secs(5))
        .expect("resume must rediscover the confirmed refund spend");
    assert_eq!(after.phase, SwapPhase::BtcRefunded);
    assert_eq!(
        after.btc_refund_txid.as_deref(),
        Some(fx.refund_b_txid.as_str()),
        "recovery must adopt the rediscovered spending txid, not the stale 0-conf one"
    );
    assert!(after.secrets.is_empty(), "floor reached: secrets scrubbed");
    cleanup(&fx);
}

/// Bug 1a (adversarial): the rediscovered spend is the counterparty's
/// confirmed key-path CLAIM racing our 0-conf refund. Recovery must
/// NOT settle as `BtcRefunded` (that would scrub the maker's sweep
/// secrets and lose the XMR); it must treat the spend as a claim and
/// extract the adaptor secret.
#[test]
fn maker_recorded_refund_0conf_rediscovers_counterparty_claim_not_refund() {
    let mut fx = build_fixture(
        "refund-vs-claim",
        SwapRole::Maker,
        SwapPhase::BtcRefundBroadcast,
    );
    fx.record.btc_refund_txid = Some(fx.refund_a_txid.clone());
    let mut node = node_for(&fx);
    node.txs
        .insert(fx.refund_a_txid.clone(), (fx.refund_a_hex.clone(), 0));
    node.txs
        .insert(fx.claim_txid.clone(), (fx.claim_hex.clone(), 6));
    node.block_txids = vec![fx.claim_txid.clone()];
    node.utxo_present = false;
    let (server, _state) = spawn_mock_node(node);

    let after = save_and_resume(&fx, &server.addr, Duration::from_secs(5))
        .expect("resume must rediscover the claim spend");
    assert_ne!(after.phase, SwapPhase::BtcRefunded);
    assert_eq!(after.phase, SwapPhase::BtcClaimed);
    assert_eq!(
        after.btc_claim_txid.as_deref(),
        Some(fx.claim_txid.as_str())
    );
    assert_eq!(
        after.secrets.adaptor_secret_be,
        Some(fx.t_be),
        "adaptor secret must be extracted from the rediscovered claim"
    );
    cleanup(&fx);
}

/// Bug 1b: maker recovery with a recorded claim txid that is still
/// 0-conf must rediscover the actual confirmed claim spend instead
/// of polling the stale txid until timeout.
#[test]
fn maker_recorded_claim_0conf_rediscovers_confirmed_claim() {
    let mut fx = build_fixture("claim-redisc", SwapRole::Maker, SwapPhase::XmrFunded);
    // Stale recorded "claim": visible at 0 confs, never confirms.
    fx.record.btc_claim_txid = Some(fx.refund_a_txid.clone());
    let mut node = node_for(&fx);
    node.txs
        .insert(fx.refund_a_txid.clone(), (fx.refund_a_hex.clone(), 0));
    node.txs
        .insert(fx.claim_txid.clone(), (fx.claim_hex.clone(), 6));
    node.block_txids = vec![fx.claim_txid.clone()];
    node.utxo_present = false;
    let (server, _state) = spawn_mock_node(node);

    let after = save_and_resume(&fx, &server.addr, Duration::from_millis(1500))
        .expect("resume must rediscover the confirmed claim, not time out on the stale one");
    assert_eq!(after.phase, SwapPhase::BtcClaimed);
    assert_eq!(
        after.btc_claim_txid.as_deref(),
        Some(fx.claim_txid.as_str())
    );
    assert_eq!(after.secrets.adaptor_secret_be, Some(fx.t_be));
    cleanup(&fx);
}

/// Bug 2: the taker's own claim was broadcast before a crash and then
/// evicted from the mempool (unknown to the node, funding UTXO still
/// unspent). Recovery must rebroadcast the deterministically rebuilt
/// claim instead of polling the missing txid until timeout.
#[test]
fn taker_evicted_claim_is_rebroadcast() {
    let mut fx = build_fixture("taker-rebroadcast", SwapRole::Taker, SwapPhase::BtcClaimed);
    fx.record.btc_claim_txid = Some(fx.claim_txid.clone());
    let mut node = node_for(&fx);
    // Claim absent from `txs`: getrawtransaction errors like an evicted
    // tx on a `-txindex=0` node. Funding UTXO is still unspent.
    node.utxo_present = true;
    node.sendraw_confs = 6;
    let (server, state) = spawn_mock_node(node);

    let after = save_and_resume(&fx, &server.addr, Duration::from_millis(1500))
        .expect("resume must rebroadcast the evicted taker claim");
    assert_eq!(
        state.lock().unwrap().sendraw_count,
        1,
        "exactly one claim rebroadcast expected"
    );
    assert_eq!(after.phase, SwapPhase::BtcClaimed);
    assert_eq!(
        after.btc_claim_txid.as_deref(),
        Some(fx.claim_txid.as_str()),
        "deterministic rebuild must reproduce the original claim txid"
    );
    cleanup(&fx);
}

/// Bug 2 guard: with no journaled claim presig the rebuilt leg would
/// carry a dummy presig, so recovery must refuse to broadcast
/// anything (fail closed) rather than send a bogus claim.
#[test]
fn taker_evicted_claim_without_presig_is_not_rebroadcast() {
    let mut fx = build_fixture("taker-no-presig", SwapRole::Taker, SwapPhase::BtcClaimed);
    fx.record.btc_claim_txid = Some(fx.claim_txid.clone());
    fx.record.presig = None;
    let mut node = node_for(&fx);
    node.utxo_present = true;
    node.sendraw_confs = 6;
    let (server, state) = spawn_mock_node(node);

    let res = save_and_resume(&fx, &server.addr, Duration::from_millis(300));
    // Exact-error assertion (mutation check): without the journaled
    // presig the rebroadcast gate must skip the broadcast and the
    // confirmation loop must time out. If the `presig.is_some()` gate
    // were deleted, the dummy-presig rebuild would instead fail with
    // SwapError::Crypto before any broadcast — which this catches.
    assert!(
        matches!(
            res,
            Err(mastercoin_swap::swap_leg::SwapError::InsufficientConfirmations { .. })
        ),
        "missing presig must fail closed by timing out, got {res:?}"
    );
    let st = state.lock().unwrap();
    assert_eq!(
        st.sendraw_count, 0,
        "no transaction may be broadcast without a journaled presig"
    );
    assert!(
        st.gettxout_calls > 0,
        "recovery must have consulted gettxout before deciding not to rebroadcast"
    );
    drop(st);
    cleanup(&fx);
}

/// Minimal BTC RPC double for the daemon's staged-funding flow:
/// supports `create_and_sign_funding_tx` (create/fund/sign) plus
/// `sendrawtransaction` of the prepared tx. Mirrors the double in
/// `live_btc_xmr_swap_e2e.rs`, trimmed to this flow.
fn spawn_daemon_btc_mock(
    btc_amount_sats: u64,
) -> (MockHttpServer, Arc<Mutex<(usize, usize, HashMap<String, String>)>>) {
    use mastercoin_wire::address::Address;
    // state: (prepare_count, send_count, prepared txid -> raw_hex)
    let state = Arc::new(Mutex::new((0usize, 0usize, HashMap::<String, String>::new())));
    let bg = state.clone();
    let server = MockHttpServer::start(move |body| {
        let mut st = bg.lock().unwrap();
        if body.contains(r#""method":"getblockcount""#) {
            return r#"{"result":850000,"error":null,"id":"m"}"#.to_string();
        }
        if body.contains(r#""method":"createrawtransaction""#) {
            let addr_str = json_str_arg(body, 0).expect("createrawtransaction addr");
            let spk = Address::parse(&addr_str).expect("valid lock addr").script_pubkey();
            st.0 += 1;
            let mut prev_txid = sha256(format!("daemon-prep-{}-{addr_str}", st.0).as_bytes());
            prev_txid[0] ^= st.0 as u8;
            let unsigned_tx = Transaction {
                version: 2,
                inputs: vec![TxIn {
                    previous_output: OutPoint { txid: prev_txid, vout: 0 },
                    script_sig: Vec::new(),
                    sequence: 0xffff_fffe,
                    witness: Vec::new(),
                }],
                outputs: vec![TxOut { value: btc_amount_sats, script_pubkey: spk }],
                lock_time: 0,
            };
            let raw_hex = hex::encode(&unsigned_tx.serialize_legacy());
            return format!(r#"{{"result":"{raw_hex}","error":null,"id":"m"}}"#);
        }
        if body.contains(r#""method":"fundrawtransaction""#) {
            let unsigned_hex = json_str_arg(body, 0).expect("fundrawtransaction hex");
            return format!(
                r#"{{"result":{{"hex":"{unsigned_hex}","fee":0.00000500,"changepos":-1}},"error":null,"id":"m"}}"#
            );
        }
        if body.contains(r#""method":"signrawtransactionwithwallet""#) {
            let funded_hex = json_str_arg(body, 0).expect("signraw hex");
            let raw_bytes = hex::decode(&funded_hex).expect("valid funded hex");
            let mut tx = Transaction::deserialize(&raw_bytes).expect("valid tx");
            for inp in &mut tx.inputs {
                inp.witness = vec![vec![0x30u8; 64]];
            }
            let signed_hex = hex::encode(&tx.serialize());
            st.2.insert(tx.txid_hex(), signed_hex.clone());
            return format!(
                r#"{{"result":{{"hex":"{signed_hex}","complete":true}},"error":null,"id":"m"}}"#
            );
        }
        if body.contains(r#""method":"sendrawtransaction""#) {
            let raw_hex = json_str_arg(body, 0).expect("raw tx hex");
            let raw = hex::decode(&raw_hex).expect("valid raw tx hex");
            let tx = Transaction::deserialize(&raw).expect("valid serialized tx");
            let txid = tx.txid_hex();
            if st.2.remove(&txid).is_some() {
                st.1 += 1;
            }
            return format!(r#"{{"result":"{txid}","error":null,"id":"m"}}"#);
        }
        r#"{"result":null,"error":null,"id":"m"}"#.to_string()
    });
    (server, state)
}

/// Bug 3: after `prepare_btc_funding` the maker record carries the
/// staged funding txid, but nothing has been broadcast.
/// `POST /swap/refund_presig` in that state must NOT journal
/// `BtcFunded`; the phase may only become `BtcFunded` once
/// `POST /swap/fund_btc` actually broadcasts.
#[test]
fn refund_presig_before_broadcast_does_not_journal_btc_funded() {
    use mastercoin_swap::daemon::{
        compute_swap_id, maker_operator_token_hash, verify_maker_share_conveyance, MakerConfig,
        MakerLiveBackend,
        MakerSwapServer, TakerSwapClient,
    };
    use mastercoin_swap::dleq::{
        ed_mul_g_ct, ed_point_to_bytes, ed_reduce_mod_l, prove_cross_curve_dleq,
        DEFAULT_DLEQ_ROUNDS, U256,
    };
    use mastercoin_swap::secp340::agg_internal_xonly;
    use mastercoin_wire::address::{Address, AddressKind, Network};

    let btc_amount_sats = 100_000u64;
    let (btc_mock, btc_state) = spawn_daemon_btc_mock(btc_amount_sats);
    let maker_journal_dir = unique_temp_dir("redisc-daemon-maker");
    let maker_journal = SwapJournal::open(&maker_journal_dir).unwrap();

    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"redisc-daemon-internal"));
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"redisc-daemon-refund"));
    let view_sk_scalar = ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"redisc-daemon-view")));
    // Dummy operator credential used only by this in-process test daemon.
    let operator_token = mastercoin_wire::hex::encode(&sha256(b"redisc-daemon-test-operator"));
    let cfg = MakerConfig {
        operator_token_hash: Some(maker_operator_token_hash(&operator_token).unwrap()),
        internal_sk,
        refund_xonly: mul_g_ct(refund_sk).x_only_bytes(),
        xmr_view_pk: ed_point_to_bytes(ed_mul_g_ct(view_sk_scalar)),
        xmr_lock_view_sk_le: Some(view_sk_scalar.to_le_bytes()),
        btc_network: TaprootNetwork::Regtest,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats,
        xmr_amount_piconero: 500_000_000_000,
        csv_refund_blocks: 144,
        context: "mastercoin-swap:redisc-daemon:v1".to_string(),
    };
    let live_backend = MakerLiveBackend {
        journal: Some(maker_journal),
        btc_rpc: Some(BitcoinRpcClient::new(btc_mock.addr.clone())),
        xmr_rpc: None,
        refund_sk: Some(refund_sk),
        xmr_view_sk_le: Some(view_sk_scalar.to_le_bytes()),
        xmr_claim_dest_address: None,
        btc_min_confs: 6,
        xmr_min_confs: 10,
        btc_fee_sats: 500,
    };
    let server = MakerSwapServer::start_with_live("127.0.0.1:0", cfg, live_backend).unwrap();
    let client =
        TakerSwapClient::new(server.bind_addr.clone()).with_operator_token(operator_token);

    let quote = client.fetch_quote().unwrap();
    let (secret, t_secp, t_ed) = generate_adaptor_secret();
    let (_p_secp, _p_ed, proof) =
        prove_cross_curve_dleq(&secret, quote.context.as_bytes(), DEFAULT_DLEQ_ROUNDS).unwrap();
    let placeholder_sighash = sha256(b"redisc-daemon-placeholder-sighash");
    let commitment = compute_swap_id(&t_secp, &t_ed, &placeholder_sighash);
    let taker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"redisc-daemon-taker-refund"));
    let taker_refund_xonly = mul_g_ct(taker_refund_sk).x_only_bytes();
    let proposal = client
        .propose_swap(
            &commitment,
            &t_secp,
            &t_ed,
            &proof,
            &placeholder_sighash,
            &taker_refund_xonly,
        )
        .unwrap();

    // Stage the funding tx WITHOUT broadcasting (send_count stays 0).
    let staged = client.prepare_btc_funding(&proposal.swap_id).unwrap();
    assert_eq!(btc_state.lock().unwrap().1, 0, "prepare must not broadcast");

    // Register the refund presig over the staged (txid, vout).
    let t_pt = mul_g_ct(secret.to_secp_scalar());
    let agg_x = agg_internal_xonly(&quote.maker_internal_xonly, t_pt).unwrap();
    let desc = TaprootLockDescriptor::derive_dual_refund(
        quote.btc_network,
        agg_x,
        quote.maker_refund_xonly,
        taker_refund_xonly,
        quote.csv_refund_blocks,
    )
    .unwrap();
    let maker_refund_spk = Address {
        network: Network::Regtest,
        kind: AddressKind::P2tr(quote.maker_refund_xonly),
    }
    .script_pubkey();
    let leg = BitcoinTaprootLeg {
        descriptor: desc,
        funding_outpoint: OutPoint::from_display_hex(&staged.txid, staged.vout).unwrap(),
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
    let verified_maker_share =
        verify_maker_share_conveyance(&proposal, quote.context.as_bytes()).unwrap();
    let refund_presig = presign_refund_adaptor(
        taker_refund_sk,
        verified_maker_share,
        &leg.refund_sighash().unwrap(),
        &sha256(b"redisc-daemon-refund-nonce"),
    )
    .unwrap();
    client
        .submit_refund_presig(&proposal.swap_id, &taker_refund_xonly, &refund_presig)
        .unwrap();

    // Nothing has been broadcast yet: the journaled phase must still
    // be `Proposed`, not `BtcFunded`.
    assert_eq!(btc_state.lock().unwrap().1, 0, "still nothing broadcast");
    let journal_now = SwapJournal::open(&maker_journal_dir).unwrap();
    let rec = journal_now.load(&proposal.swap_id).unwrap();
    assert_eq!(
        rec.phase,
        SwapPhase::Proposed,
        "refund_presig with only a staged funding tx must not journal BtcFunded"
    );

    // After the real broadcast the phase legitimately becomes BtcFunded.
    let funded = client.request_btc_funding(&proposal.swap_id).unwrap();
    assert_eq!(funded.txid, staged.txid);
    assert_eq!(btc_state.lock().unwrap().1, 1);
    let rec = journal_now.load(&proposal.swap_id).unwrap();
    assert_eq!(rec.phase, SwapPhase::BtcFunded);

    let _ = std::fs::remove_dir_all(&maker_journal_dir);
}

/// Attack (claim/refund race): the taker's recorded claim stays at
/// 0-conf while the maker's dual-key CSV refund confirms and reveals
/// the maker share. Taker recovery must rediscover the confirmed
/// refund spend instead of polling the dead claim txid until
/// timeout on every tick (which locked the taker's XMR forever).
#[test]
fn taker_recorded_claim_0conf_rediscovers_confirmed_maker_refund() {
    let mut fx = build_fixture("taker-claim-vs-refund", SwapRole::Taker, SwapPhase::BtcClaimed);
    fx.record.btc_claim_txid = Some(fx.claim_txid.clone());
    let mut node = node_for(&fx);
    // Claim visible only at 0 confs (e.g. conflicted/stale on a
    // -txindex=1 node); the real refund confirmed at 6.
    node.txs
        .insert(fx.claim_txid.clone(), (fx.claim_hex.clone(), 0));
    node.txs
        .insert(fx.real_refund_txid.clone(), (fx.real_refund_hex.clone(), 6));
    node.block_txids = vec![fx.real_refund_txid.clone()];
    node.utxo_present = false;
    let (server, state) = spawn_mock_node(node);

    let after = save_and_resume(&fx, &server.addr, Duration::from_millis(1500))
        .expect("taker recovery must rediscover the confirmed maker refund");
    assert_eq!(
        after.btc_refund_txid.as_deref(),
        Some(fx.real_refund_txid.as_str()),
        "taker must adopt the rediscovered refund spend"
    );
    assert_eq!(
        state.lock().unwrap().sendraw_count,
        0,
        "a spent UTXO must never trigger a claim rebroadcast"
    );
    cleanup(&fx);
}

/// Reorg: the taker's claim was mined, then reorged out and dropped
/// from the mempool. A `-txindex=1` node still reports it at
/// `Ok(0)` confirmations, but `gettxout` (include_mempool) proves
/// the funding UTXO unspent again — recovery must rebroadcast.
#[test]
fn taker_reorged_claim_reported_0conf_is_rebroadcast() {
    let mut fx = build_fixture("taker-reorg-0conf", SwapRole::Taker, SwapPhase::BtcClaimed);
    fx.record.btc_claim_txid = Some(fx.claim_txid.clone());
    let mut node = node_for(&fx);
    node.txs
        .insert(fx.claim_txid.clone(), (fx.claim_hex.clone(), 0));
    node.utxo_present = true;
    node.sendraw_confs = 6;
    let (server, state) = spawn_mock_node(node);

    let after = save_and_resume(&fx, &server.addr, Duration::from_millis(1500))
        .expect("Ok(0) reorged-out claim with unspent UTXO must be rebroadcast");
    assert_eq!(state.lock().unwrap().sendraw_count, 1);
    assert_eq!(after.phase, SwapPhase::BtcClaimed);
    assert_eq!(
        after.btc_claim_txid.as_deref(),
        Some(fx.claim_txid.as_str())
    );
    cleanup(&fx);
}

/// `L1Omni`: the evicted taker claim presig commits to the Omni
/// Class C claim template. Rebroadcast must rebuild the Omni leg;
/// completing the presig against the plain BTC template fails
/// BIP-340 verification and would strand every evicted Omni claim.
#[test]
fn taker_evicted_omni_claim_is_rebroadcast_via_omni_leg() {
    let mut fx = build_fixture("taker-omni-rebroadcast", SwapRole::Taker, SwapPhase::BtcClaimed);
    fx.record.omni_property = Some(OmniJournalMeta {
        property_id: fx.omni_property_id,
        property_amount: fx.omni_property_amount,
    });
    fx.record.presig = Some(fx.omni_presig.clone());
    fx.record.claim_sighash = fx.omni_claim_sighash;
    fx.record.btc_claim_txid = Some(fx.omni_claim_txid.clone());
    let mut node = node_for(&fx);
    // Omni claim absent (evicted); funding UTXO still unspent.
    node.utxo_present = true;
    node.sendraw_confs = 6;
    let (server, state) = spawn_mock_node(node);

    let after = save_and_resume(&fx, &server.addr, Duration::from_millis(1500))
        .expect("evicted Omni taker claim must rebroadcast via the Omni leg");
    assert_eq!(state.lock().unwrap().sendraw_count, 1);
    assert_eq!(after.phase, SwapPhase::BtcClaimed);
    assert_eq!(
        after.btc_claim_txid.as_deref(),
        Some(fx.omni_claim_txid.as_str()),
        "deterministic Omni rebuild must reproduce the original claim txid"
    );
    cleanup(&fx);
}

/// Guard: an empty journaled claim destination must fail closed —
/// no broadcast — instead of building a claim to nowhere.
#[test]
fn taker_evicted_claim_with_empty_dest_is_not_rebroadcast() {
    let mut fx = build_fixture("taker-empty-dest", SwapRole::Taker, SwapPhase::BtcClaimed);
    fx.record.btc_claim_txid = Some(fx.claim_txid.clone());
    fx.record.btc_claim_dest_spk = Some(Vec::new());
    let mut node = node_for(&fx);
    node.utxo_present = true;
    node.sendraw_confs = 6;
    let (server, state) = spawn_mock_node(node);

    let res = save_and_resume(&fx, &server.addr, Duration::from_millis(300));
    assert!(
        matches!(
            res,
            Err(mastercoin_swap::swap_leg::SwapError::InsufficientConfirmations { .. })
        ),
        "empty claim dest must fail closed by timing out, got {res:?}"
    );
    assert_eq!(state.lock().unwrap().sendraw_count, 0);
    cleanup(&fx);
}

/// Crash window: presig + adaptor secret journaled, but the crash
/// hit before `btc_claim_txid` was persisted. The daemon saves the
/// verified presig while the phase is still `XmrFunded`
/// (`daemon.rs` sets `BtcClaimed` only on the same save that
/// persists the claim txid), so the fixture must start from
/// `XmrFunded`. With the UTXO provably unspent, recovery must
/// broadcast the deterministic claim instead of erroring forever.
#[test]
fn taker_crash_before_claim_txid_persisted_broadcasts_claim() {
    let mut fx = build_fixture("taker-crash-window", SwapRole::Taker, SwapPhase::XmrFunded);
    fx.record.btc_claim_txid = None;
    let mut node = node_for(&fx);
    node.utxo_present = true;
    node.sendraw_confs = 6;
    let (server, state) = spawn_mock_node(node);

    let after = save_and_resume(&fx, &server.addr, Duration::from_millis(1500))
        .expect("journaled presig+secret must allow claim broadcast after crash");
    assert_eq!(state.lock().unwrap().sendraw_count, 1);
    assert_eq!(after.phase, SwapPhase::BtcClaimed);
    assert_eq!(
        after.btc_claim_txid.as_deref(),
        Some(fx.claim_txid.as_str())
    );
    cleanup(&fx);
}

/// Reorg on the Maker side: the recorded CSV refund is reported at
/// `Ok(0)` (-txindex=1) with the UTXO unspent again. With
/// `force_refund` (the watchtower call) recovery must fall through
/// and rebroadcast the refund, not return early and wait forever.
#[test]
fn maker_reorged_refund_force_refund_is_rebroadcast() {
    let mut fx = build_fixture(
        "maker-reorg-refund",
        SwapRole::Maker,
        SwapPhase::BtcRefundBroadcast,
    );
    fx.record.btc_refund_txid = Some(fx.refund_a_txid.clone());
    let mut node = node_for(&fx);
    node.txs
        .insert(fx.refund_a_txid.clone(), (fx.refund_a_hex.clone(), 0));
    node.utxo_present = true;
    node.sendraw_confs = 6;
    let (server, state) = spawn_mock_node(node);

    let after = save_and_resume_with(&fx, &server.addr, true, Duration::from_secs(5))
        .expect("force_refund must rebroadcast a reorged-out refund");
    assert!(
        state.lock().unwrap().sendraw_count >= 1,
        "the CSV refund must be rebroadcast"
    );
    assert_eq!(after.phase, SwapPhase::BtcRefunded);
    assert!(after.secrets.is_empty(), "floor reached: secrets scrubbed");
    cleanup(&fx);
}

/// Watchtower liveness: a recorded refund at 1..5 confirmations is
/// in the active chain, so no different spend can exist there.
/// Recovery must keep waiting WITHOUT rescanning the mempool or
/// blocks on every tick (which starved co-hosted swaps).
#[test]
fn maker_refund_below_floor_above_zero_conf_does_not_rescan() {
    let mut fx = build_fixture(
        "refund-no-rescan",
        SwapRole::Maker,
        SwapPhase::BtcRefundBroadcast,
    );
    fx.record.btc_refund_txid = Some(fx.refund_a_txid.clone());
    let mut node = node_for(&fx);
    node.txs
        .insert(fx.refund_a_txid.clone(), (fx.refund_a_hex.clone(), 3));
    // A tempting confirmed alternative spend exists in the block;
    // it must not even be looked for while refund A has >= 1 conf.
    node.txs
        .insert(fx.refund_b_txid.clone(), (fx.refund_b_hex.clone(), 6));
    node.block_txids = vec![fx.refund_b_txid.clone()];
    node.utxo_present = false;
    let (server, state) = spawn_mock_node(node);

    let after = save_and_resume(&fx, &server.addr, Duration::from_secs(5))
        .expect("below-floor refund keeps waiting");
    assert_eq!(after.phase, SwapPhase::BtcRefundBroadcast);
    assert_eq!(
        after.btc_refund_txid.as_deref(),
        Some(fx.refund_a_txid.as_str())
    );
    let st = state.lock().unwrap();
    assert_eq!(st.mempool_calls, 0, "no mempool scan for a >= 1-conf refund");
    assert_eq!(st.getblock_calls, 0, "no block scan for a >= 1-conf refund");
    drop(st);
    cleanup(&fx);
}

/// Watchtower liveness: a Maker recorded claim still at 0-conf
/// with the funding UTXO unspent (normal mempool wait) must not
/// trigger a mempool/block scan; the 1-RPC `gettxout` precheck
/// already proves no different spend exists.
#[test]
fn maker_claim_0conf_unspent_utxo_does_not_rescan() {
    let mut fx = build_fixture("claim-no-rescan", SwapRole::Maker, SwapPhase::XmrFunded);
    fx.record.btc_claim_txid = Some(fx.claim_txid.clone());
    let mut node = node_for(&fx);
    node.txs
        .insert(fx.claim_txid.clone(), (fx.claim_hex.clone(), 0));
    node.utxo_present = true;
    let (server, state) = spawn_mock_node(node);

    let res = save_and_resume(&fx, &server.addr, Duration::from_millis(300));
    assert!(
        matches!(
            res,
            Err(mastercoin_swap::swap_leg::SwapError::InsufficientConfirmations { .. })
        ),
        "0-conf claim must keep waiting, got {res:?}"
    );
    let st = state.lock().unwrap();
    assert_eq!(st.mempool_calls, 0, "no mempool scan while UTXO unspent");
    assert_eq!(st.getblock_calls, 0, "no block scan while UTXO unspent");
    assert!(st.gettxout_calls > 0, "the gettxout precheck must run");
    drop(st);
    cleanup(&fx);
}

/// Attack/recovery: the recorded 0-conf refund was evicted and
/// never mined, so `getrawtransaction` returns RPC -5 (`Err`) on
/// BOTH `-txindex=0` and `-txindex=1`, while a replacement refund
/// confirmed. With `force_refund=false` recovery must rediscover
/// and settle on the replacement refund, not feed its CSV witness
/// into claim secret extraction (`InvalidProof`).
#[test]
fn maker_evicted_refund_replaced_by_confirmed_refund_settles_without_force() {
    let mut fx = build_fixture(
        "refund-evicted-err",
        SwapRole::Maker,
        SwapPhase::BtcRefundBroadcast,
    );
    fx.record.btc_refund_txid = Some(fx.refund_a_txid.clone());
    let mut node = node_for(&fx);
    // refund_a absent: never mined, unknown to any node.
    node.txs
        .insert(fx.refund_b_txid.clone(), (fx.refund_b_hex.clone(), 6));
    node.block_txids = vec![fx.refund_b_txid.clone()];
    node.utxo_present = false;
    let (server, _state) = spawn_mock_node(node);

    let after = save_and_resume(&fx, &server.addr, Duration::from_secs(5))
        .expect("evicted recorded refund (Err) must rediscover the confirmed refund");
    assert_eq!(after.phase, SwapPhase::BtcRefunded);
    assert_eq!(
        after.btc_refund_txid.as_deref(),
        Some(fx.refund_b_txid.as_str())
    );
    assert!(after.secrets.is_empty(), "floor reached: secrets scrubbed");
    cleanup(&fx);
}

/// Attack/recovery (`-txindex=0`): the maker's own recorded refund
/// confirmed, so lookup without a block hash returns RPC -5.
/// With `force_refund=false` recovery must rediscover the SAME
/// txid together with its block hash and settle as a refund.
#[test]
fn maker_confirmed_recorded_refund_on_txindex0_settles_without_force() {
    let mut fx = build_fixture(
        "refund-txindex0-err",
        SwapRole::Maker,
        SwapPhase::BtcRefundBroadcast,
    );
    fx.record.btc_refund_txid = Some(fx.refund_b_txid.clone());
    let mut node = node_for(&fx);
    node.txindex_disabled = true;
    node.txs
        .insert(fx.refund_b_txid.clone(), (fx.refund_b_hex.clone(), 6));
    node.block_txids = vec![fx.refund_b_txid.clone()];
    node.utxo_present = false;
    let (server, _state) = spawn_mock_node(node);

    let after = save_and_resume(&fx, &server.addr, Duration::from_secs(5))
        .expect("confirmed recorded refund on -txindex=0 must settle via block hash");
    assert_eq!(after.phase, SwapPhase::BtcRefunded);
    assert_eq!(
        after.btc_refund_block_hash.as_deref(),
        Some(fx.block_hash.as_str()),
        "the rediscovered confirming block hash must be journaled"
    );
    assert_eq!(
        after.btc_refund_txid.as_deref(),
        Some(fx.refund_b_txid.as_str())
    );
    assert!(after.secrets.is_empty(), "floor reached: secrets scrubbed");
    cleanup(&fx);
}

/// Crash before `BtcRefundBroadcast` was journaled: maker record
/// is still `XmrFunded` with no claim/refund txid, but its CSV
/// refund already confirmed. General maker discovery must
/// classify the spend as a refund and settle, not feed the CSV
/// witness into claim extraction.
#[test]
fn maker_general_discovery_of_confirmed_refund_settles_as_refund() {
    let mut fx = build_fixture("maker-general-refund", SwapRole::Maker, SwapPhase::XmrFunded);
    fx.record.btc_claim_txid = None;
    fx.record.btc_refund_txid = None;
    let mut node = node_for(&fx);
    node.txs
        .insert(fx.refund_b_txid.clone(), (fx.refund_b_hex.clone(), 6));
    node.block_txids = vec![fx.refund_b_txid.clone()];
    node.utxo_present = false;
    let (server, _state) = spawn_mock_node(node);

    let after = save_and_resume(&fx, &server.addr, Duration::from_secs(5))
        .expect("discovered confirmed refund must settle as BtcRefunded");
    assert_eq!(after.phase, SwapPhase::BtcRefunded);
    assert_eq!(
        after.btc_refund_txid.as_deref(),
        Some(fx.refund_b_txid.as_str())
    );
    assert!(after.secrets.is_empty(), "floor reached: secrets scrubbed");
    cleanup(&fx);
}

/// Attack: a confirmed spend of the funding outpoint whose
/// witness is neither a key-path claim nor this swap's bound
/// dual-key refund must fail closed in maker general discovery:
/// no settlement and no secret scrubbing.
#[test]
fn maker_general_discovery_of_unknown_spend_fails_closed() {
    let mut fx = build_fixture("maker-general-other", SwapRole::Maker, SwapPhase::XmrFunded);
    fx.record.btc_claim_txid = None;
    fx.record.btc_refund_txid = None;
    // Malformed 2-element witness spend of the funding outpoint.
    let funding = OutPoint::from_display_hex(
        fx.record.btc_funding_txid.as_ref().unwrap(),
        fx.record.btc_funding_vout.unwrap(),
    )
    .unwrap();
    let evil_tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: funding,
            script_sig: Vec::new(),
            sequence: 2,
            witness: vec![vec![0xEEu8; 64], vec![0xEEu8; 64]],
        }],
        outputs: vec![TxOut {
            value: 99_000,
            script_pubkey: vec![0x51, 0x20]
                .into_iter()
                .chain([0xEEu8; 32])
                .collect(),
        }],
        lock_time: 0,
    };
    let evil_txid = evil_tx.txid_hex();
    let evil_hex = hex::encode(&evil_tx.serialize());
    let mut node = node_for(&fx);
    node.txs.insert(evil_txid.clone(), (evil_hex, 6));
    node.block_txids = vec![evil_txid];
    node.utxo_present = false;
    let (server, _state) = spawn_mock_node(node);

    let res = save_and_resume(&fx, &server.addr, Duration::from_millis(500));
    assert!(res.is_err(), "unknown spend must fail closed, got {res:?}");
    let saved = fx.journal.load(&fx.swap_id).unwrap();
    assert_ne!(saved.phase, SwapPhase::BtcRefunded);
    assert_ne!(saved.phase, SwapPhase::BtcClaimed);
    assert!(
        !saved.secrets.is_empty(),
        "secrets must be retained on an unknown spend"
    );
    cleanup(&fx);
}

/// Bounded recovery: a normal 0-conf claim sitting in the mempool
/// makes `gettxout include_mempool=true` report the funding UTXO
/// spent. Maker recovery must NOT run a full-mempool/block scan
/// on every tick while simply waiting for confirmations.
#[test]
fn maker_claim_0conf_in_mempool_does_not_scan() {
    let mut fx = build_fixture("claim-mempool-noscan", SwapRole::Maker, SwapPhase::XmrFunded);
    fx.record.btc_claim_txid = Some(fx.claim_txid.clone());
    let mut node = node_for(&fx);
    node.txs
        .insert(fx.claim_txid.clone(), (fx.claim_hex.clone(), 0));
    node.mempool = vec![fx.claim_txid.clone()];
    node.utxo_present = true;
    node.utxo_mempool_spent = true;
    let (server, state) = spawn_mock_node(node);

    let res = save_and_resume(&fx, &server.addr, Duration::from_millis(300));
    assert!(
        matches!(
            res,
            Err(mastercoin_swap::swap_leg::SwapError::InsufficientConfirmations { .. })
        ),
        "0-conf mempool claim must keep waiting, got {res:?}"
    );
    let st = state.lock().unwrap();
    assert_eq!(st.mempool_calls, 0, "no full-mempool scan for a live mempool claim");
    assert_eq!(st.getblock_calls, 0, "no block scan for a live mempool claim");
    drop(st);
    cleanup(&fx);
}

/// Bounded recovery (taker): the taker's own 0-conf claim in the
/// mempool must not trigger a full-mempool scan on every poll
/// iteration of the confirmation loop.
#[test]
fn taker_claim_0conf_in_mempool_does_not_scan() {
    let mut fx = build_fixture("taker-mempool-noscan", SwapRole::Taker, SwapPhase::BtcClaimed);
    fx.record.btc_claim_txid = Some(fx.claim_txid.clone());
    let mut node = node_for(&fx);
    node.txs
        .insert(fx.claim_txid.clone(), (fx.claim_hex.clone(), 0));
    node.mempool = vec![fx.claim_txid.clone()];
    node.utxo_present = true;
    node.utxo_mempool_spent = true;
    let (server, state) = spawn_mock_node(node);

    let res = save_and_resume(&fx, &server.addr, Duration::from_millis(300));
    assert!(
        matches!(
            res,
            Err(mastercoin_swap::swap_leg::SwapError::InsufficientConfirmations { .. })
        ),
        "0-conf mempool claim must keep waiting, got {res:?}"
    );
    let st = state.lock().unwrap();
    assert_eq!(st.mempool_calls, 0, "no full-mempool scan on taker poll");
    assert_eq!(st.getblock_calls, 0, "no block scan on taker poll");
    drop(st);
    cleanup(&fx);
}

/// Bounded recovery (watchtower race): `BtcRefundBroadcast`
/// rediscovers a confirmed counterparty claim, then the
/// `force_refund` section must not repeat the whole scan in the
/// same call; and a confirmed (chain) spend must skip the
/// mempool entirely.
#[test]
fn watchtower_refund_race_claim_scan_runs_once_without_mempool() {
    let mut fx = build_fixture(
        "wt-race-once",
        SwapRole::Maker,
        SwapPhase::BtcRefundBroadcast,
    );
    fx.record.btc_refund_txid = Some(fx.refund_a_txid.clone());
    let mut node = node_for(&fx);
    node.txs
        .insert(fx.refund_a_txid.clone(), (fx.refund_a_hex.clone(), 0));
    node.txs
        .insert(fx.claim_txid.clone(), (fx.claim_hex.clone(), 6));
    node.block_txids = vec![fx.claim_txid.clone()];
    node.utxo_present = false;
    let (server, state) = spawn_mock_node(node);

    let after = save_and_resume_with(&fx, &server.addr, true, Duration::from_secs(5))
        .expect("confirmed claim must win the refund race");
    assert_eq!(after.phase, SwapPhase::BtcClaimed);
    assert_eq!(after.secrets.adaptor_secret_be, Some(fx.t_be));
    let st = state.lock().unwrap();
    assert_eq!(
        st.mempool_calls, 0,
        "a confirmed spend must skip the full-mempool scan"
    );
    assert_eq!(
        st.getblock_calls, 1,
        "the rediscovered claim must not be scanned for twice in one call"
    );
    drop(st);
    cleanup(&fx);
}

/// Bounded recovery (`-txindex=0`, 1..=5 confs): with the
/// confirming block hash journaled, a shallow claim is a 1-RPC
/// lookup per tick — no mempool scan, no block scan — while the
/// maker keeps waiting for the sweep floor.
#[test]
fn maker_claim_shallow_on_txindex0_with_journaled_bhash_does_not_scan() {
    let mut fx = build_fixture("claim-txindex0-bhash", SwapRole::Maker, SwapPhase::XmrFunded);
    fx.record.btc_claim_txid = Some(fx.claim_txid.clone());
    fx.record.btc_claim_block_hash = Some(fx.block_hash.clone());
    let mut node = node_for(&fx);
    node.txindex_disabled = true;
    node.txs
        .insert(fx.claim_txid.clone(), (fx.claim_hex.clone(), 3));
    node.block_txids = vec![fx.claim_txid.clone()];
    node.utxo_present = false;
    let (server, state) = spawn_mock_node(node);

    let res = save_and_resume(&fx, &server.addr, Duration::from_millis(300));
    assert!(
        matches!(
            res,
            Err(mastercoin_swap::swap_leg::SwapError::InsufficientConfirmations { .. })
        ),
        "3-conf claim is below the 6-conf sweep floor, got {res:?}"
    );
    let st = state.lock().unwrap();
    assert_eq!(st.mempool_calls, 0, "no mempool scan with a journaled block hash");
    assert_eq!(st.getblock_calls, 0, "no block scan with a journaled block hash");
    drop(st);
    cleanup(&fx);
}

fn make_filler_tx(tag: u32) -> (String, String) {
    let tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: OutPoint {
                txid: sha256(&tag.to_le_bytes()),
                vout: 0,
            },
            script_sig: Vec::new(),
            sequence: 0xffff_fffe,
            witness: vec![vec![0x01; 64]],
        }],
        outputs: vec![TxOut {
            value: 1_000,
            script_pubkey: vec![0x51, 0x20]
                .into_iter()
                .chain([0x42u8; 32])
                .collect(),
        }],
        lock_time: 0,
    };
    (tx.txid_hex(), hex::encode(&tx.serialize()))
}

/// Regression (B-1): a confirmed spend sitting behind >600 transactions
/// in a realistic block (and behind a separate full 650-tx tip block)
/// must be rediscovered via `getblock <hash> 2` with zero per-tx
/// `getrawtransaction <txid> false` fetches, including on `-txindex=0`.
#[test]
fn confirmed_spend_past_512_txs_in_block_is_rediscovered() {
    let mut fx = build_fixture(
        "taker-big-block-refund",
        SwapRole::Taker,
        SwapPhase::BtcClaimed,
    );
    fx.record.btc_claim_txid = Some(fx.claim_txid.clone());
    fx.record.btc_funding_height = Some(498);

    let mut node = node_for(&fx);
    node.height = 500;
    node.txindex_disabled = true;
    // Claim evicted/0-conf; maker's dual-key CSV refund confirmed in block 499 behind 650 txs.
    node.txs
        .insert(fx.claim_txid.clone(), (fx.claim_hex.clone(), 0));
    let spend_block_hash = "11".repeat(32);
    let tip_block_hash = "22".repeat(32);
    node.txs
        .insert(fx.real_refund_txid.clone(), (fx.real_refund_hex.clone(), 6));
    let mut tip_txids = Vec::with_capacity(650);
    for i in 0..650u32 {
        let (tid, raw) = make_filler_tx(i);
        node.txs.insert(tid.clone(), (raw, 1));
        tip_txids.push(tid);
    }
    let mut spend_block_txids = Vec::with_capacity(651);
    for i in 10_000..10_650u32 {
        let (tid, raw) = make_filler_tx(i);
        node.txs.insert(tid.clone(), (raw, 2));
        spend_block_txids.push(tid);
    }
    spend_block_txids.push(fx.real_refund_txid.clone());
    node.blocks.insert(500, (tip_block_hash, tip_txids));
    node.blocks
        .insert(499, (spend_block_hash.clone(), spend_block_txids));
    node.utxo_present = false;
    let (server, state) = spawn_mock_node(node);

    let after = save_and_resume(&fx, &server.addr, Duration::from_millis(1500))
        .expect("confirmed refund past 512 txs must be rediscovered via getblock v2");
    assert_eq!(
        after.btc_refund_txid.as_deref(),
        Some(fx.real_refund_txid.as_str())
    );
    assert_eq!(
        after.btc_refund_block_hash.as_deref(),
        Some(spend_block_hash.as_str())
    );
    let st = state.lock().unwrap();
    assert_eq!(st.getblock_calls, 2, "1 getblock v2 RPC per block scanned");
    assert!(
        st.raw_fetch_txids
            .iter()
            .all(|t| t == &fx.real_refund_txid),
        "block scan must not fall back to per-tx getrawtransaction fetches on filler txs, got {:?}",
        st.raw_fetch_txids
    );
    assert_eq!(
        st.raw_fetch_calls, 2,
        "only classify + extract fetches of the discovered refund txid should occur"
    );
    assert_eq!(st.mempool_calls, 0, "confirmed spend skips getrawmempool");
    drop(st);
    cleanup(&fx);
}

/// Regression (B-1): when `include_mempool = true` and the mempool has
/// more unrelated transactions than `MAX_SPEND_SCAN_TX_FETCHES` (512),
/// exhausting the mempool budget must NOT starve confirmed block discovery
/// via `getblock <hash> 2`.
#[test]
fn full_mempool_does_not_starve_confirmed_block_discovery() {
    let fx = build_fixture(
        "mempool-no-starve",
        SwapRole::Maker,
        SwapPhase::XmrFunded,
    );
    let funding_txid = fx.record.btc_funding_txid.clone().unwrap();
    let funding_vout = fx.record.btc_funding_vout.unwrap();

    let mut node = node_for(&fx);
    node.height = 500;
    node.utxo_present = false;
    for i in 20_000..20_600u32 {
        let (tid, raw) = make_filler_tx(i);
        node.txs.insert(tid.clone(), (raw, 0));
        node.mempool.push(tid);
    }
    let mut block_txids = Vec::with_capacity(621);
    for i in 30_000..30_620u32 {
        let (tid, raw) = make_filler_tx(i);
        node.txs.insert(tid.clone(), (raw, 6));
        block_txids.push(tid);
    }
    node.txs
        .insert(fx.claim_txid.clone(), (fx.claim_hex.clone(), 6));
    block_txids.push(fx.claim_txid.clone());
    node.block_txids = block_txids;
    let (server, state) = spawn_mock_node(node);

    let client = BitcoinRpcClient::new(server.addr.clone());
    let found = client
        .find_spending_txid_with_block(&funding_txid, funding_vout, 500)
        .expect("scan must succeed");
    assert_eq!(
        found,
        Some((fx.claim_txid.clone(), Some(fx.block_hash.clone()))),
        "full mempool must not starve confirmed block discovery"
    );
    let st = state.lock().unwrap();
    assert_eq!(st.mempool_calls, 1);
    assert_eq!(
        st.raw_fetch_calls,
        mastercoin_swap::btc_rpc::MAX_SPEND_SCAN_TX_FETCHES,
        "mempool scan must stay capped at MAX_SPEND_SCAN_TX_FETCHES"
    );
    assert_eq!(st.getblock_calls, 1, "block scan must still run once");
    drop(st);
    cleanup(&fx);
}

/// Regression (B-2): when a taker claim was previously observed at 1..=5
/// confs (persisting `btc_claim_block_hash`), then reorged out and
/// evicted so `confs = 0` and `gettxout` proves the funding UTXO unspent
/// again, recovery MUST rebroadcast the claim and clear
/// `btc_claim_block_hash` (not stall forever querying the orphaned block).
#[test]
fn taker_reorged_claim_with_persisted_block_hash_is_rebroadcast() {
    let mut fx = build_fixture(
        "taker-reorg-persisted-bhash",
        SwapRole::Taker,
        SwapPhase::BtcClaimed,
    );
    let orphaned_hash = "de".repeat(32);
    fx.record.btc_claim_txid = Some(fx.claim_txid.clone());
    fx.record.btc_claim_block_hash = Some(orphaned_hash);
    let mut node = node_for(&fx);
    node.txs
        .insert(fx.claim_txid.clone(), (fx.claim_hex.clone(), 0));
    node.utxo_present = true;
    node.sendraw_confs = 6;
    let (server, state) = spawn_mock_node(node);

    let after = save_and_resume(&fx, &server.addr, Duration::from_millis(1500))
        .expect("reorged claim with persisted orphaned block hash must rebroadcast");
    assert_eq!(state.lock().unwrap().sendraw_count, 1);
    assert_eq!(after.phase, SwapPhase::BtcClaimed);
    assert_eq!(
        after.btc_claim_txid.as_deref(),
        Some(fx.claim_txid.as_str())
    );
    assert_eq!(
        after.btc_claim_block_hash, None,
        "rebroadcast must clear orphaned btc_claim_block_hash"
    );
    let saved = fx.journal.load(&fx.swap_id).unwrap();
    assert_eq!(
        saved.btc_claim_block_hash, None,
        "cleared btc_claim_block_hash must be persisted to the journal"
    );
    cleanup(&fx);
}

/// Negative guard (B-2): when `btc_claim_block_hash` is persisted and
/// the claim is still in the active chain (e.g. 3 confs, below floor),
/// recovery must NOT rebroadcast and must retain `btc_claim_block_hash`.
#[test]
fn taker_confirmed_claim_below_floor_with_block_hash_is_not_rebroadcast() {
    let mut fx = build_fixture(
        "taker-shallow-persisted-bhash",
        SwapRole::Taker,
        SwapPhase::BtcClaimed,
    );
    fx.record.btc_claim_txid = Some(fx.claim_txid.clone());
    fx.record.btc_claim_block_hash = Some(fx.block_hash.clone());
    let mut node = node_for(&fx);
    node.txindex_disabled = true;
    node.txs
        .insert(fx.claim_txid.clone(), (fx.claim_hex.clone(), 3));
    node.utxo_present = true;
    let (server, state) = spawn_mock_node(node);

    let res = save_and_resume(&fx, &server.addr, Duration::from_millis(300));
    assert!(matches!(
        res,
        Err(mastercoin_swap::swap_leg::SwapError::InsufficientConfirmations { .. })
    ));
    assert_eq!(state.lock().unwrap().sendraw_count, 0);
    let saved = fx.journal.load(&fx.swap_id).unwrap();
    assert_eq!(
        saved.btc_claim_block_hash.as_deref(),
        Some(fx.block_hash.as_str())
    );
    cleanup(&fx);
}






