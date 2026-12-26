//! E2E & adversarial test suite for `UtxoAdapter` (BTC, LTC, DOGE)
//! implementing `CounterpartySettlementAdapter` (#779).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mastercoin_swap::adapter::utxo::{
    decode_utxo_address_to_script_pubkey, encode_base58check_address, encode_bech32_segwit_v0,
    UtxoAdapter, UtxoChain, UtxoHtlcDescriptor, UtxoLockParams, UTXO_ADAPTER_ID,
};
use mastercoin_swap::adapter::{
    CounterpartyCurve, CounterpartyJournalEnvelope, CounterpartySettlementAdapter,
    CounterpartySettlementStatus,
};
use mastercoin_swap::monero_leg::MoneroNetwork;
use mastercoin_tx::crypto::{secp_point_from_scalar, verify_ecdsa_der};
use mastercoin_tx::sighash::{bip143_p2wsh_sighash, SIGHASH_ALL};
use mastercoin_wire::hash::{sha256, sha256d};
use mastercoin_wire::hex;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE};

struct MockUtxoEntry {
    value_sats: u64,
    script_pubkey_hex: String,
    created_height: u64,
}

struct MockUtxoState {
    chain: UtxoChain,
    height: u64,
    utxos: HashMap<(String, u32), MockUtxoEntry>,
    raw_txs: HashMap<String, String>,
    blocks: HashMap<u64, Vec<String>>,
    mempool: Vec<String>,
    tx_counter: u64,
}

impl MockUtxoState {
    fn new(chain: UtxoChain, start_height: u64) -> Self {
        Self {
            chain,
            height: start_height,
            utxos: HashMap::new(),
            raw_txs: HashMap::new(),
            blocks: HashMap::new(),
            mempool: Vec::new(),
            tx_counter: 1,
        }
    }

    fn mine_blocks(&mut self, count: u64) {
        for _ in 0..count {
            self.height += 1;
            let txs = std::mem::take(&mut self.mempool);
            self.blocks.insert(self.height, txs);
        }
    }
}

struct MockUtxoRpcServer {
    endpoint: String,
    state: Arc<Mutex<MockUtxoState>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockUtxoRpcServer {
    fn start(chain: UtxoChain, start_height: u64) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock utxo rpc");
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let state = Arc::new(Mutex::new(MockUtxoState::new(chain, start_height)));
        let stop = Arc::new(AtomicBool::new(false));
        let st_bg = Arc::clone(&state);
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = vec![0u8; 65536];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        if n == 0 {
                            continue;
                        }
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        let body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                        let resp_json = handle_mock_rpc(&st_bg, body);
                        let http = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            resp_json.len(),
                            resp_json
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
            endpoint: format!("127.0.0.1:{}", addr.port()),
            state,
            stop,
            handle: Some(handle),
        }
    }

    fn mine(&self, blocks: u64) {
        self.state.lock().unwrap().mine_blocks(blocks);
    }

    fn raw_tx(&self, txid: &str) -> Option<Transaction> {
        let st = self.state.lock().unwrap();
        let raw_hex = st.raw_txs.get(txid)?;
        let raw = hex::decode(raw_hex).ok()?;
        Transaction::deserialize(&raw).ok()
    }
}

impl Drop for MockUtxoRpcServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn extract_str_arg(body: &str, idx: usize) -> Option<String> {
    let p_idx = body.find(r#""params""#)?;
    let rest = &body[p_idx..];
    let lb = rest.find('[')?;
    let rb = rest.rfind(']')?;
    let inner = &rest[lb + 1..rb];
    let parts: Vec<&str> = inner.split(',').map(|s| s.trim()).collect();
    let tok = *parts.get(idx)?;
    if tok.starts_with('"') && tok.ends_with('"') && tok.len() >= 2 {
        Some(tok[1..tok.len() - 1].to_string())
    } else {
        Some(tok.to_string())
    }
}

fn btc_str_to_sats(s: &str) -> u64 {
    let clean = s.trim_matches('"');
    let (whole, frac) = match clean.split_once('.') {
        Some((w, f)) => (w, f),
        None => (clean, ""),
    };
    let w: u64 = whole.parse().unwrap_or(0);
    let mut f_padded = frac.to_string();
    while f_padded.len() < 8 {
        f_padded.push('0');
    }
    let f: u64 = f_padded[..8].parse().unwrap_or(0);
    w * 100_000_000 + f
}

fn txid_display(tx: &Transaction) -> String {
    let mut h = sha256d(&tx.serialize_legacy());
    h.reverse();
    hex::encode(&h)
}

fn handle_mock_rpc(state: &Arc<Mutex<MockUtxoState>>, body: &str) -> String {
    let mut st = state.lock().unwrap();
    if body.contains(r#""method":"getblockcount""#) {
        return format!(r#"{{"result":{},"error":null,"id":"mastercoin-swap"}}"#, st.height);
    }
    if body.contains(r#""method":"sendtoaddress""#) {
        let addr = extract_str_arg(body, 0).unwrap();
        let amt_str = extract_str_arg(body, 1).unwrap();
        let sats = btc_str_to_sats(&amt_str);
        let spk = decode_utxo_address_to_script_pubkey(st.chain, &addr).unwrap();
        st.tx_counter += 1;
        let fake_prev = sha256(&st.tx_counter.to_le_bytes());
        let tx = Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint {
                    txid: fake_prev,
                    vout: 0,
                },
                script_sig: vec![0x00],
                sequence: DEFAULT_SEQUENCE,
                witness: Vec::new(),
            }],
            outputs: vec![TxOut {
                value: sats,
                script_pubkey: spk.clone(),
            }],
            lock_time: 0,
        };
        let raw = tx.serialize_legacy();
        let txid = txid_display(&tx);
        let spk_hex = hex::encode(&spk);
        st.raw_txs.insert(txid.clone(), hex::encode(&raw));
        let h = st.height;
        st.utxos.insert(
            (txid.clone(), 0),
            MockUtxoEntry {
                value_sats: sats,
                script_pubkey_hex: spk_hex,
                created_height: h,
            },
        );
        st.mempool.push(txid.clone());
        return format!(r#"{{"result":"{}","error":null,"id":"mastercoin-swap"}}"#, txid);
    }
    if body.contains(r#""method":"gettxout""#) {
        let txid = extract_str_arg(body, 0).unwrap();
        let vout: u32 = extract_str_arg(body, 1).unwrap().parse().unwrap();
        if let Some(u) = st.utxos.get(&(txid, vout)) {
            let confs = if st.height > u.created_height {
                st.height - u.created_height
            } else {
                0
            };
            let btc_val = format!("{}.{:08}", u.value_sats / 100_000_000, u.value_sats % 100_000_000);
            return format!(
                r#"{{"result":{{"confirmations":{},"value":{},"scriptPubKey":{{"hex":"{}"}}}},"error":null,"id":"mastercoin-swap"}}"#,
                confs, btc_val, u.script_pubkey_hex
            );
        }
        return r#"{"result":null,"error":null,"id":"mastercoin-swap"}"#.to_string();
    }
    if body.contains(r#""method":"sendrawtransaction""#) {
        let raw_hex = extract_str_arg(body, 0).unwrap();
        let raw = hex::decode(&raw_hex).unwrap();
        let tx = Transaction::deserialize(&raw).unwrap();
        let txid = txid_display(&tx);
        for inp in &tx.inputs {
            let mut prev = inp.previous_output.txid;
            prev.reverse();
            let prev_txid = hex::encode(&prev);
            st.utxos.remove(&(prev_txid, inp.previous_output.vout));
        }
        st.raw_txs.insert(txid.clone(), raw_hex);
        st.mempool.push(txid.clone());
        return format!(r#"{{"result":"{}","error":null,"id":"mastercoin-swap"}}"#, txid);
    }
    if body.contains(r#""method":"getrawtransaction""#) {
        let txid = extract_str_arg(body, 0).unwrap();
        if let Some(raw_hex) = st.raw_txs.get(&txid) {
            return format!(r#"{{"result":"{}","error":null,"id":"mastercoin-swap"}}"#, raw_hex);
        }
        return r#"{"result":null,"error":{"code":-5,"message":"not found"},"id":"mastercoin-swap"}"#
            .to_string();
    }
    if body.contains(r#""method":"getrawmempool""#) {
        let items: Vec<String> = st.mempool.iter().map(|s| format!(r#""{s}""#)).collect();
        return format!(
            r#"{{"result":[{}],"error":null,"id":"mastercoin-swap"}}"#,
            items.join(",")
        );
    }
    if body.contains(r#""method":"getblockhash""#) {
        let h: u64 = extract_str_arg(body, 0).unwrap().parse().unwrap();
        return format!(r#"{{"result":"blk{:061}","error":null,"id":"mastercoin-swap"}}"#, h);
    }
    if body.contains(r#""method":"getblock""#) {
        let bhash = extract_str_arg(body, 0).unwrap();
        let h: u64 = bhash
            .strip_prefix("blk")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let items: Vec<String> = st
            .blocks
            .get(&h)
            .cloned()
            .unwrap_or_default()
            .iter()
            .map(|s| format!(r#""{s}""#))
            .collect();
        return format!(
            r#"{{"result":{{"tx":[{}]}},"error":null,"id":"mastercoin-swap"}}"#,
            items.join(",")
        );
    }
    r#"{"result":null,"error":{"code":-32601,"message":"unknown method"},"id":"mastercoin-swap"}"#
        .to_string()
}

fn make_params(
    chain: UtxoChain,
    xmr_net: MoneroNetwork,
    s_a: [u8; 32],
    s_b: [u8; 32],
    t0: u32,
    t1: u32,
) -> UtxoLockParams {
    let claim_dest = match chain.bech32_hrp() {
        Some(hrp) => encode_bech32_segwit_v0(hrp, &[0x11u8; 20]).unwrap(),
        None => encode_base58check_address(chain.p2pkh_version(), &[0x11u8; 20]),
    };
    let refund_dest = match chain.bech32_hrp() {
        Some(hrp) => encode_bech32_segwit_v0(hrp, &[0x22u8; 20]).unwrap(),
        None => encode_base58check_address(chain.p2pkh_version(), &[0x22u8; 20]),
    };
    let amount = if chain.uses_segwit_p2wsh() {
        1_000_000
    } else {
        500_000_000 // 5 DOGE
    };
    let fee = if chain.uses_segwit_p2wsh() {
        1_000
    } else {
        1_000_000 // 0.01 DOGE
    };
    UtxoLockParams {
        chain,
        amount_atomic: amount,
        fee_atomic: fee,
        monero_network: xmr_net,
        xmr_amount_piconero: 500_000_000_000,
        claim_pk_secp: secp_point_from_scalar(&s_b).unwrap(),
        refund_pk_secp: secp_point_from_scalar(&s_a).unwrap(),
        claim_hash: sha256(&s_b),
        refund_hash: sha256(&s_a),
        t0_height: t0,
        t1_height: t1,
        claim_dest_address: claim_dest,
        refund_dest_address: refund_dest,
        quote_nonce: [0x99u8; 32],
    }
}

#[test]
fn litecoin_mainnet_p2wsh_full_claim_and_secret_extraction_e2e() {
    let s_a = [0x1au8; 32];
    let s_b = [0x2bu8; 32];
    let server = MockUtxoRpcServer::start(UtxoChain::LitecoinMainnet, 2_800_000);
    let adapter = UtxoAdapter::new(UtxoChain::LitecoinMainnet, &server.endpoint);
    assert_eq!(adapter.adapter_id(), UTXO_ADAPTER_ID);
    assert_eq!(adapter.curve_mode(), CounterpartyCurve::Secp256k1CrossCurveDleq);

    let params = make_params(
        UtxoChain::LitecoinMainnet,
        MoneroNetwork::Mainnet,
        s_a,
        s_b,
        2_800_030,
        2_800_120,
    );

    let (handle, env) = adapter.fund_counterparty_lock(&params).expect("fund LTC lock");
    assert!(
        handle.htlc_address.starts_with("ltc1q"),
        "expected ltc1q P2WSH address, got {}",
        handle.htlc_address
    );
    assert_eq!(handle.htlc_script_pubkey.len(), 34);

    // Journal roundtrip restores exact params & handle
    let (r_params, r_handle) = adapter.rebuild_from_journal(&env).expect("rebuild journal");
    assert_eq!(r_params, params);
    assert_eq!(r_handle, handle);

    // Fails closed with 0 confirmations (< 6 required on LTC mainnet)
    let err = adapter
        .verify_lock_finalized(
            &params,
            &handle,
            Some(&params.refund_pk_secp),
            &[0u8; 32],
            Some(&params.claim_pk_secp),
            &[0u8; 32],
        )
        .expect_err("0 confs must fail");
    assert!(format!("{err:?}").contains("InsufficientConfirmations"));

    // Mine 6 blocks -> verify_lock_finalized succeeds and mints capability token
    server.mine(6);
    let verified = adapter
        .verify_lock_finalized(
            &params,
            &handle,
            Some(&params.refund_pk_secp),
            &[0u8; 32],
            Some(&params.claim_pk_secp),
            &[0u8; 32],
        )
        .expect("6 confs LTC verify");
    assert_eq!(verified.adapter_id, UTXO_ADAPTER_ID);
    assert_eq!(verified.chain_domain_id, "utxo:litecoin-mainnet");
    assert_eq!(verified.asset_id, "LTC");
    assert_eq!(verified.amount_atomic, params.amount_atomic as u128);

    // Inspect before claim -> LockedPending
    match adapter.inspect_settlement(&params, &handle).unwrap() {
        CounterpartySettlementStatus::LockedPending { confirmations } => assert_eq!(confirmations, 6),
        other => panic!("expected LockedPending, got {other:?}"),
    }

    // Bob claims with s_b; verify real BIP-143 ECDSA signature in witness
    let claim_txid = adapter
        .claim_with_secret_s_b(&params, &handle, &s_b, None)
        .expect("claim LTC");
    let claim_tx = server.raw_tx(&claim_txid).expect("claim tx stored");
    assert_eq!(claim_tx.inputs[0].witness.len(), 4);
    assert!(claim_tx.inputs[0].script_sig.is_empty());

    let desc = UtxoHtlcDescriptor::derive(&params).unwrap();
    let sighash = bip143_p2wsh_sighash(&claim_tx, 0, &desc.script, params.amount_atomic).unwrap();
    let sig_full = &claim_tx.inputs[0].witness[0];
    assert_eq!(*sig_full.last().unwrap(), SIGHASH_ALL as u8);
    assert!(
        verify_ecdsa_der(&params.claim_pk_secp, &sighash, &sig_full[..sig_full.len() - 1])
            .unwrap()
    );

    // Mine claim tx into a block & verify inspect_settlement extracts exact s_b
    server.mine(1);
    match adapter.inspect_settlement(&params, &handle).unwrap() {
        CounterpartySettlementStatus::Claimed {
            claim_tx_id,
            revealed_s_b_be,
        } => {
            assert_eq!(claim_tx_id, claim_txid);
            assert_eq!(revealed_s_b_be, s_b);
        }
        other => panic!("expected Claimed, got {other:?}"),
    }
}

#[test]
fn dogecoin_mainnet_legacy_p2sh_cltv_refund_and_secret_extraction_e2e() {
    let s_a = [0x3cu8; 32];
    let s_b = [0x4du8; 32];
    let server = MockUtxoRpcServer::start(UtxoChain::DogecoinMainnet, 5_500_000);
    let adapter = UtxoAdapter::new(UtxoChain::DogecoinMainnet, &server.endpoint);

    let params = make_params(
        UtxoChain::DogecoinMainnet,
        MoneroNetwork::Mainnet,
        s_a,
        s_b,
        5_500_060,
        5_500_200,
    );

    let (handle, _env) = adapter.fund_counterparty_lock(&params).expect("fund DOGE lock");
    assert!(
        handle.htlc_address.starts_with('9') || handle.htlc_address.starts_with('A'),
        "expected Dogecoin mainnet P2SH 9/A address, got {}",
        handle.htlc_address
    );
    assert_eq!(handle.htlc_script_pubkey.len(), 23);

    // Mine 12 blocks (DOGE default min confs)
    server.mine(12);
    let verified = adapter
        .verify_lock_finalized(
            &params,
            &handle,
            Some(&params.refund_pk_secp),
            &[0u8; 32],
            Some(&params.claim_pk_secp),
            &[0u8; 32],
        )
        .expect("12 confs DOGE verify");
    assert_eq!(verified.asset_id, "DOGE");

    // Premature refund BEFORE t1_height MUST fail closed
    let early = adapter
        .refund_with_secret_s_a(&params, &handle, &s_a, None)
        .expect_err("premature CLTV refund must be rejected");
    assert!(format!("{early:?}").contains("not yet reached"));

    // Advance chain to t1_height (5_500_200) -> refund succeeds with non-SegWit P2SH scriptSig
    server.mine(188);
    assert_eq!(server.state.lock().unwrap().height, 5_500_200);

    let refund_txid = adapter
        .refund_with_secret_s_a(&params, &handle, &s_a, None)
        .expect("matured DOGE refund");
    let refund_tx = server.raw_tx(&refund_txid).expect("refund tx stored");
    assert_eq!(refund_tx.lock_time, params.t1_height);
    assert_eq!(refund_tx.inputs[0].sequence, 0xffff_fffe);
    assert!(
        refund_tx.inputs[0].witness.is_empty(),
        "Dogecoin legacy P2SH tx must have empty witness"
    );

    // Verify legacy P2SH ECDSA signature directly against refund_pk_secp
    let desc = UtxoHtlcDescriptor::derive(&params).unwrap();
    let mut tx_copy = refund_tx.clone();
    tx_copy.inputs[0].script_sig = desc.script.clone();
    let mut pre = tx_copy.serialize_legacy();
    pre.extend_from_slice(&SIGHASH_ALL.to_le_bytes());
    let sighash = sha256d(&pre);
    // First push in scriptSig is the DER || 0x01 signature
    let sig_len = refund_tx.inputs[0].script_sig[0] as usize;
    let sig_full = &refund_tx.inputs[0].script_sig[1..1 + sig_len];
    assert_eq!(*sig_full.last().unwrap(), SIGHASH_ALL as u8);
    assert!(
        verify_ecdsa_der(&params.refund_pk_secp, &sighash, &sig_full[..sig_full.len() - 1])
            .unwrap()
    );

    // inspect_settlement extracts exact s_a from legacy P2SH scriptSig
    match adapter.inspect_settlement(&params, &handle).unwrap() {
        CounterpartySettlementStatus::Refunded {
            refund_tx_id,
            revealed_s_a_be,
        } => {
            assert_eq!(refund_tx_id, refund_txid);
            assert_eq!(revealed_s_a_be, s_a);
        }
        other => panic!("expected Refunded, got {other:?}"),
    }
}

#[test]
fn bitcoin_regtest_payout_override_and_adversarial_guards() {
    let s_a = [0x5eu8; 32];
    let s_b = [0x6fu8; 32];
    let server = MockUtxoRpcServer::start(UtxoChain::BitcoinRegtest, 100);
    let adapter = UtxoAdapter::new(UtxoChain::BitcoinRegtest, &server.endpoint);
    let params = make_params(
        UtxoChain::BitcoinRegtest,
        MoneroNetwork::Stagenet,
        s_a,
        s_b,
        110,
        120,
    );

    // 1. Cross-network Mainnet/Stagenet pairing MUST fail closed
    let mut bad_net = params.clone();
    bad_net.monero_network = MoneroNetwork::Mainnet;
    assert!(adapter.validate_params(&bad_net).is_err());

    let mainnet_adapter = UtxoAdapter::new(UtxoChain::BitcoinMainnet, &server.endpoint);
    let mut bad_main = make_params(
        UtxoChain::BitcoinMainnet,
        MoneroNetwork::Stagenet,
        s_a,
        s_b,
        800_010,
        800_050,
    );
    assert!(mainnet_adapter.validate_params(&bad_main).is_err());
    bad_main.monero_network = MoneroNetwork::Mainnet;
    assert!(mainnet_adapter.validate_params(&bad_main).is_ok());

    // 2. Duplicate pubkey & equal hashlock MUST fail closed
    let mut dup_pk = params.clone();
    dup_pk.claim_pk_secp = dup_pk.refund_pk_secp;
    assert!(adapter.validate_params(&dup_pk).is_err());

    let mut dup_hash = params.clone();
    dup_hash.claim_hash = dup_hash.refund_hash;
    assert!(adapter.validate_params(&dup_hash).is_err());

    // 3. Self re-lock to HTLC address MUST fail closed
    let desc = UtxoHtlcDescriptor::derive(&params).unwrap();
    let mut self_relock = params.clone();
    self_relock.claim_dest_address = desc.address.clone();
    assert!(adapter.validate_params(&self_relock).is_err());

    // 4. DLEQ domain context binds every field uniquely
    let ctx_a = adapter.dleq_domain_context(&params, b"alice");
    let ctx_b = adapter.dleq_domain_context(&params, b"bob");
    assert_ne!(ctx_a, ctx_b);
    let mut p_amt = params.clone();
    p_amt.xmr_amount_piconero += 1;
    assert_ne!(ctx_a, adapter.dleq_domain_context(&p_amt, b"alice"));
    let mut p_nonce = params.clone();
    p_nonce.quote_nonce[0] ^= 0xff;
    assert_ne!(ctx_a, adapter.dleq_domain_context(&p_nonce, b"alice"));

    // 5. Fund + claim with payout_override to a distinct bcrt1q address
    let (handle, env) = adapter.fund_counterparty_lock(&params).unwrap();
    assert!(handle.htlc_address.starts_with("bcrt1q"));
    server.mine(1);

    // Wrong secret MUST fail closed before broadcast
    let wrong_s = [0x77u8; 32];
    assert!(adapter.claim_with_secret_s_b(&params, &handle, &wrong_s, None).is_err());

    // Wrong-chain payout_override (ltc1q on BitcoinRegtest) MUST fail closed
    let ltc_addr = encode_bech32_segwit_v0("ltc", &[0x55u8; 20]).unwrap();
    assert!(adapter
        .claim_with_secret_s_b(&params, &handle, &s_b, Some(&ltc_addr))
        .is_err());

    // Valid bcrt1q payout_override routes output to override scriptPubKey
    let override_addr = encode_bech32_segwit_v0("bcrt", &[0x88u8; 20]).unwrap();
    let expected_override_spk =
        decode_utxo_address_to_script_pubkey(UtxoChain::BitcoinRegtest, &override_addr).unwrap();
    let claim_txid = adapter
        .claim_with_secret_s_b(&params, &handle, &s_b, Some(&override_addr))
        .unwrap();
    let claim_tx = server.raw_tx(&claim_txid).unwrap();
    assert_eq!(claim_tx.outputs[0].script_pubkey, expected_override_spk);

    // 6. Tampered / trailing-byte / wrong-adapter journal envelopes fail closed
    let CounterpartyJournalEnvelope::Opaque {
        adapter_id,
        mut payload,
    } = env
    else {
        panic!("expected opaque envelope");
    };
    let mut trailing = payload.clone();
    trailing.push(0x00);
    assert!(adapter
        .rebuild_from_journal(&CounterpartyJournalEnvelope::Opaque {
            adapter_id: adapter_id.clone(),
            payload: trailing,
        })
        .is_err());
    payload[0] ^= 0xff;
    assert!(adapter
        .rebuild_from_journal(&CounterpartyJournalEnvelope::Opaque {
            adapter_id,
            payload,
        })
        .is_err());
    assert!(adapter
        .rebuild_from_journal(&CounterpartyJournalEnvelope::Opaque {
            adapter_id: "solana-anchor-v1".into(),
            payload: vec![0u8; 256],
        })
        .is_err());
}

#[test]
fn inspect_settlement_rejects_insufficient_lead_time_and_tampered_secret() {
    let s_a = [0x11u8; 32];
    let s_b = [0x22u8; 32];
    let server = MockUtxoRpcServer::start(UtxoChain::BitcoinRegtest, 100);
    let adapter = UtxoAdapter::new(UtxoChain::BitcoinRegtest, &server.endpoint);
    let params = make_params(
        UtxoChain::BitcoinRegtest,
        MoneroNetwork::Stagenet,
        s_a,
        s_b,
        103, // lead time is 2 blocks -> height 102 fails (102 + 2 > 103)
        110,
    );

    let (handle, _) = adapter.fund_counterparty_lock(&params).unwrap();
    server.mine(2); // height = 102
    let err = adapter
        .verify_lock_finalized(
            &params,
            &handle,
            Some(&params.refund_pk_secp),
            &[0u8; 32],
            Some(&params.claim_pk_secp),
            &[0u8; 32],
        )
        .expect_err("insufficient lead time before t0 must fail closed");
    assert!(format!("{err:?}").contains("lead time"));

    // Craft a forged spending tx with a garbage 32-byte witness item -> inspect_settlement must fail closed
    let desc = UtxoHtlcDescriptor::derive(&params).unwrap();
    let outpoint = OutPoint::from_display_hex(&handle.lock_txid, handle.lock_vout).unwrap();
    let forged_tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: outpoint,
            script_sig: Vec::new(),
            sequence: DEFAULT_SEQUENCE,
            witness: vec![
                vec![0x30, 0x06, 0x01],
                vec![0xaa; 32], // forged secret != s_b
                vec![0x01],
                desc.script,
            ],
        }],
        outputs: vec![TxOut {
            value: params.amount_atomic - params.fee_atomic,
            script_pubkey: decode_utxo_address_to_script_pubkey(
                UtxoChain::BitcoinRegtest,
                &params.claim_dest_address,
            )
            .unwrap(),
        }],
        lock_time: 0,
    };
    let forged_hex = hex::encode(&forged_tx.serialize());
    let forged_txid = txid_display(&forged_tx);
    {
        let mut st = server.state.lock().unwrap();
        st.utxos.remove(&(handle.lock_txid.clone(), handle.lock_vout));
        st.raw_txs.insert(forged_txid.clone(), forged_hex);
        st.mempool.push(forged_txid);
    }
    let inspect_err = adapter
        .inspect_settlement(&params, &handle)
        .expect_err("forged secret in witness must fail closed");
    assert!(format!("{inspect_err:?}").contains("hashlock"));
}
