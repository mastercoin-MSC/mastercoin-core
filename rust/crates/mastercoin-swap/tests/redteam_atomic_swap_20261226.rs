//! Adversarial Red-Team Regression Repros for Mastercoin Atomic Swaps (2026-12-26).
//!
//! Each test in this suite asserts the **hardened / safe** invariant and currently
//! **FAILS** against unpatched `main`, serving as an executable exploit proof and
//! TDD regression target for Muse Code's remediation PRs.
//!
//! See `doc/mastercoin/audits/20261226-ATOMIC-SWAP-REDTEAM.md` for full analysis
//! and patch specifications.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use mastercoin_swap::adapter::evm::{
    commitment_from_secp_point, EvmAdapter, EvmLockHandle, EvmLockParams,
};
use mastercoin_swap::adapter::evm_rpc::{compute_evm_swap_id, EvmSwapStage, EvmSwapTuple};
use mastercoin_swap::adapter::solana::{
    compute_solana_swap_id, derive_solana_escrow_pda, SolanaAdapter, SolanaCluster,
    SolanaEscrowAccount, SolanaEscrowStage, SolanaLockHandle, SolanaLockParams,
};
use mastercoin_swap::adapter::CounterpartySettlementAdapter;
use mastercoin_swap::btc_rpc::{connect_tcp_or_socks5_isolated, BitcoinRpcClient};
use mastercoin_swap::clearinghouse::{AssetRef, ClearinghouseOrderbook, RailKind, SignedMakerQuote};
use mastercoin_swap::dleq::{ed_mul_g_ct, ed_point_to_bytes, generate_adaptor_secret, U256};
use mastercoin_swap::journal::{
    SwapJournal, SwapJournalRecord, SwapJournalSecrets, SwapPhase, SwapRole,
    JOURNAL_SCHEMA_VERSION,
};
use mastercoin_swap::live::resume_swap_from_journal;
use mastercoin_swap::monero_leg::{
    combine_monero_spend_keys_from_shares_be, encode_monero_standard_address,
    monero_public_from_secret_le, MoneroIncomingTransfer, MoneroNetwork,
};
use mastercoin_swap::safety_receipt::{
    verify_btc_msc_preflight, verify_btc_usdt_arb_preflight, BtcMscFundingOrder,
    BtcMscPreflightInput, BtcUsdtArbPreflightInput, ObservedEvmEscrowState,
    CANONICAL_ARBITRUM_ONE_USDT,
};
use mastercoin_swap::secp340::{bip340_sign, mul_g_ct, Scalar};
use mastercoin_swap::taproot_leg::{
    build_csv_refund_tapscript_dual, complete_refund_adaptor, presign_refund_adaptor,
    taproot_sighash_default, TaprootLockDescriptor, TaprootNetwork,
};
use mastercoin_wire::address::{Address, AddressKind, Network as WireNetwork};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut};

fn start_mock_http_server<F>(handler: F) -> String
where
    F: Fn(&str, &str) -> (u16, String) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock http");
    let addr = listener.local_addr().unwrap().to_string();
    let handler = Arc::new(handler);
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let h = handler.clone();
            thread::spawn(move || {
                let mut s = stream;
                let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if header_end.is_none() {
                                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    header_end = Some(pos);
                                    let hdrs = String::from_utf8_lossy(&buf[..pos]);
                                    content_len = hdrs
                                        .lines()
                                        .find_map(|l| {
                                            l.to_ascii_lowercase()
                                                .strip_prefix("content-length:")
                                                .and_then(|v| v.trim().parse::<usize>().ok())
                                        })
                                        .unwrap_or(0);
                                }
                            }
                            if let Some(pos) = header_end {
                                if buf.len() >= pos + 4 + content_len {
                                    break;
                                }
                            }
                        }
                    }
                }
                let Some(pos) = header_end else { return };
                let hdrs = String::from_utf8_lossy(&buf[..pos]).to_string();
                let body = String::from_utf8_lossy(
                    &buf[pos + 4..(pos + 4 + content_len).min(buf.len())],
                )
                .to_string();
                let (code, resp_body) = h(&hdrs, &body);
                let resp = format!(
                    "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            });
        }
    });
    addr
}

// ===========================================================================
// RT-C1: Dual-key Taproot CSV refund signed by Maker with 65-byte SIGHASH_ALL
//        (consensus-valid & mainnet-standard!) permanently breaks Taker's
//        `resume_swap_from_journal` XMR refund extraction (`live.rs:987-995`).
// ===========================================================================
#[test]
fn repro_rt_c1_taproot_dual_refund_65byte_sighash_all_breaks_taker_xmr_refund() {
    let maker_internal_sk = Scalar::from_u64(0x1111_2222);
    let maker_refund_sk = Scalar::from_u64(0x3333_4444);
    let taker_refund_sk = Scalar::from_u64(0x5555_6666);

    let (taker_t, t_secp_bytes, t_ed_bytes) = generate_adaptor_secret();
    let (maker_share, maker_share_secp_bytes, maker_share_ed_bytes) = generate_adaptor_secret();

    let maker_refund_x = mul_g_ct(maker_refund_sk).x_only_bytes();
    let taker_refund_x = mul_g_ct(taker_refund_sk).x_only_bytes();
    let internal_x = mul_g_ct(maker_internal_sk).x_only_bytes();

    let desc = TaprootLockDescriptor::derive_dual_refund(
        TaprootNetwork::Regtest,
        internal_x,
        maker_refund_x,
        taker_refund_x,
        6,
    )
    .expect("derive dual refund descriptor");

    let funding_txid = "aa".repeat(32);
    let funding_outpoint = OutPoint::from_display_hex(&funding_txid, 0).unwrap();
    let refund_dest_spk = vec![0x51, 0x20, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77,
                               0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77,
                               0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77,
                               0x77, 0x77, 0x77, 0x77];

    let refund_tx_template = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: funding_outpoint.clone(),
            script_sig: Vec::new(),
            sequence: 6,
            witness: Vec::new(),
        }],
        outputs: vec![TxOut {
            value: 100_000 - 500,
            script_pubkey: refund_dest_spk.clone(),
        }],
        lock_time: 0,
    };
    let prev = TxOut {
        value: 100_000,
        script_pubkey: desc.script_pubkey.to_vec(),
    };
    let refund_sighash =
        taproot_sighash_default(&refund_tx_template, 0, &[prev], Some(&desc.merkle_root)).unwrap();

    // Taker pre-signs refund adaptor under Maker's Monero spend-share point.
    let maker_share_pt = mul_g_ct(maker_share.to_secp_scalar());
    let refund_presig =
        presign_refund_adaptor(taker_refund_sk, maker_share_pt, &refund_sighash, &[0x42; 32])
            .expect("presign refund adaptor");
    let taker_completed_sig =
        complete_refund_adaptor(&refund_presig, maker_share.to_secp_scalar(), maker_share_pt)
            .expect("complete refund adaptor");

    // Malicious Maker signs witness[1] with BIP-341 explicit SIGHASH_ALL (0x01 -> 65 bytes),
    // which is 100% consensus-valid AND standard-relayed on Bitcoin mainnet!
    let maker_sig_64 = bip340_sign(maker_refund_sk, &refund_sighash, &[0x99; 32]).unwrap();
    let mut maker_sig_65 = maker_sig_64.to_vec();
    maker_sig_65.push(0x01); // explicit SIGHASH_ALL

    let mut malicious_refund_tx = refund_tx_template.clone();
    malicious_refund_tx.inputs[0].witness = vec![
        taker_completed_sig.to_vec(), // 64-byte SIGHASH_DEFAULT (reveals s_maker!)
        maker_sig_65,                 // 65-byte SIGHASH_ALL (consensus-valid!)
        build_csv_refund_tapscript_dual(6, &maker_refund_x, &taker_refund_x),
        desc.control_block.to_vec(),
    ];
    let refund_tx_hex = hex::encode(&malicious_refund_tx.serialize());
    let refund_txid = "bb".repeat(32);

    // Mock bitcoind reporting the confirmed dual-key refund tx.
    let refund_tx_hex_c = refund_tx_hex.clone();
    let refund_txid_c = refund_txid.clone();
    let rpc_addr = start_mock_http_server(move |_hdr, body| {
        if body.contains("\"getrawtransaction\"") {
            if body.contains("true") {
                return (
                    200,
                    format!(
                        r#"{{"result":{{"txid":"{refund_txid_c}","confirmations":6,"hex":"{refund_tx_hex_c}"}},"error":null}}"#
                    ),
                );
            }
            return (200, format!(r#"{{"result":"{refund_tx_hex_c}","error":null}}"#));
        }
        (200, r#"{"result":null,"error":null}"#.to_string())
    });

    // Combine taker_t + maker_share for expected 2-of-2 Monero lock spend pubkey.
    let combined_sk = combine_monero_spend_keys_from_shares_be(
        &taker_t.to_be_bytes(),
        &maker_share.to_be_bytes(),
    )
    .unwrap();
    let xmr_lock_spend_pk = monero_public_from_secret_le(&combined_sk);
    let view_sk_le = [0x22u8; 32];
    let xmr_lock_view_pk = monero_public_from_secret_le(&view_sk_le);
    let xmr_lock_address = encode_monero_standard_address(
        MoneroNetwork::Stagenet,
        &xmr_lock_spend_pk,
        &xmr_lock_view_pk,
    );

    let swap_id = sha256(b"rt-c1-65byte-maker-sig-repro");
    let dir = std::env::temp_dir().join(format!("rt-c1-journal-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let journal = SwapJournal::open(&dir).unwrap();

    let rec = SwapJournalRecord {
        version: JOURNAL_SCHEMA_VERSION,
        role: SwapRole::Taker,
        swap_id,
        phase: SwapPhase::XmrFunded,
        btc_network: TaprootNetwork::Regtest,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 50_000_000_000,
        csv_refund_blocks: 6,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_internal_xonly: internal_x,
        btc_refund_xonly: maker_refund_x,
        btc_p2tr_address: desc.address.clone(),
        btc_output_xonly: desc.output_xonly,
        xmr_lock_spend_pk,
        xmr_lock_view_pk,
        xmr_lock_address,
        t_secp: t_secp_bytes,
        t_ed: t_ed_bytes,
        claim_sighash: [0x11; 32],
        presig: None,
        btc_funding_txid: Some(funding_txid),
        btc_funding_vout: Some(0),
        btc_funding_sats: Some(100_000),
        btc_funding_height: Some(100),
        btc_fee_sats: 500,
        btc_claim_dest_spk: None,
        btc_refund_dest_spk: Some(refund_dest_spk),
        btc_claim_txid: None,
        btc_refund_txid: Some(refund_txid),
        xmr_lock_txid: Some("cc".repeat(32)),
        xmr_restore_height: Some(1000),
        xmr_claim_dest_address: None,
        xmr_sweep_txid: None,
        taker_refund_xonly: Some(taker_refund_x),
        refund_presig: Some(refund_presig),
        maker_share_secp: Some(maker_share_secp_bytes),
        maker_xmr_spend_pk: Some(maker_share_ed_bytes),
        agg_internal_claim: true,
        xmr_refund_sweep_txid: None,
        xmr_refund_dest_address: Some("5refundDest".to_string()),
        omni_property: None,
        shielded_swap: None,
        secrets: SwapJournalSecrets {
            adaptor_secret_be: Some(taker_t.to_be_bytes()),
            btc_internal_sk_be: None,
            btc_refund_sk_be: None,
            xmr_view_sk_le: Some(view_sk_le),
            xmr_spend_share_le: None,
        },
    };
    journal.save(&rec).unwrap();

    let btc_rpc = BitcoinRpcClient::new(rpc_addr);
    let res = resume_swap_from_journal(
        &journal,
        &swap_id,
        &btc_rpc,
        None,
        false,
        Duration::from_millis(10),
        Duration::from_secs(2),
    );
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        res.is_ok(),
        "RT-C1 EXPLOIT REPRO: Taker resume_swap_from_journal MUST accept consensus-valid 65-byte SIGHASH_ALL maker_sig in dual-key CSV refund witness to recover s_maker and XMR, got: {:?}",
        res.err()
    );
}

// ===========================================================================
// RT-C2: EvmAdapter::verify_lock_finalized skips escrow bytecode pin AND
//        accepts a 5-minute (t1 = t0 + 300) claim window on Arbitrum Mainnet!
//        (`adapter/evm.rs:694-698, 767-833`).
// ===========================================================================
#[test]
fn repro_rt_c2_evm_verify_lock_finalized_skips_bytecode_pin_and_mainnet_t1_window() {
    let sa_sk = Scalar::from_u64(0x101);
    let sb_sk = Scalar::from_u64(0x202);
    let sa_pt = mul_g_ct(sa_sk);
    let sb_pt = mul_g_ct(sb_sk);
    let sa_secp = sa_pt.to_compressed_bytes();
    let sb_secp = sb_pt.to_compressed_bytes();
    let sa_ed = ed_point_to_bytes(ed_mul_g_ct(U256::from_u64(0x101)));
    let sb_ed = ed_point_to_bytes(ed_mul_g_ct(U256::from_u64(0x202)));

    let escrow = [0xEE; 20];
    let params = EvmLockParams {
        chain_id: 42161, // Arbitrum One Mainnet
        escrow,
        asset: CANONICAL_ARBITRUM_ONE_USDT,
        amount_atomic: 1_000_000_000,
        monero_network: MoneroNetwork::Mainnet,
        xmr_amount_piconero: 500_000_000_000,
        depositor: [0x11; 20],
        recipient: [0x22; 20],
        claim_commitment: commitment_from_secp_point(sb_pt).unwrap(),
        refund_commitment: commitment_from_secp_point(sa_pt).unwrap(),
        t0: 1_750_005_000,
        // ATTACK: 5-minute claim window on Arbitrum Mainnet (24h L1 force-inclusion)!
        t1: 1_750_005_300,
        quote_nonce: [0xAB; 32],
    };
    let tuple = EvmSwapTuple {
        depositor: params.depositor,
        recipient: params.recipient,
        asset: params.asset,
        amount: params.amount_atomic,
        claim_commitment: params.claim_commitment,
        refund_commitment: params.refund_commitment,
        t0: params.t0,
        t1: params.t1,
        nonce: 0,
    };
    let swap_id = compute_evm_swap_id(42161, &escrow, &tuple);
    let handle = EvmLockHandle {
        swap_id,
        nonce: 0,
        lock_tx_hash: format!("0x{}", "aa".repeat(32)),
        lock_block: 100,
    };

    // Mock EVM RPC returning EMPTY bytecode ("0x") for eth_getCode, yet Stage::Ready for swaps().
    let rpc_addr = start_mock_http_server(move |_hdr, body| {
        if body.contains("\"eth_chainId\"") {
            return (200, r#"{"jsonrpc":"2.0","id":1,"result":"0xa4b1"}"#.to_string());
        }
        if body.contains("\"eth_getCode\"") {
            return (200, r#"{"jsonrpc":"2.0","id":1,"result":"0x"}"#.to_string());
        }
        if body.contains("\"eth_getBlockByNumber\"") {
            return (
                200,
                format!(
                    r#"{{"jsonrpc":"2.0","id":1,"result":{{"number":"0x64","timestamp":"0x{:x}"}}}}"#,
                    1_750_000_000u64
                ),
            );
        }
        if body.contains("\"eth_call\"") {
            // Stage::Ready = 2
            return (
                200,
                format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}02"}}"#, "00".repeat(31)),
            );
        }
        (200, r#"{"jsonrpc":"2.0","id":1,"result":"0x0"}"#.to_string())
    });

    // Pin a real expected_escrow_code_hash — verify_lock_finalized STILL ignores it!
    let adapter = EvmAdapter::new(42161, format!("http://{rpc_addr}"), escrow)
        .unwrap()
        .with_expected_escrow_code_hash([0xDE; 32]);

    let res = adapter.verify_lock_finalized(
        &params,
        &handle,
        Some(&sa_secp),
        &sa_ed,
        Some(&sb_secp),
        &sb_ed,
    );
    assert!(
        res.is_err(),
        "RT-C2 EXPLOIT REPRO: EvmAdapter::verify_lock_finalized MUST reject unverified/empty escrow bytecode and 5-minute mainnet claim window, but returned Ok({:?})",
        res.ok()
    );
}

// ===========================================================================
// RT-C3: EvmAdapter::claim_with_secret_s_b broadcasts plaintext `s_b` on-chain
//        even when swap is `Pending` before `t0` (guaranteed revert -> secret leak!)
//        (`adapter/evm.rs:857-889`).
// ===========================================================================
#[test]
fn repro_rt_c3_evm_claim_broadcasts_plaintext_secret_before_t0_on_pending_swap() {
    let sa_sk = Scalar::from_u64(0x101);
    let sb_sk = Scalar::from_u64(0x202);
    let signer_sk = Scalar::from_u64(0x303);
    let escrow = [0xEE; 20];

    let params = EvmLockParams {
        chain_id: 42161,
        escrow,
        asset: CANONICAL_ARBITRUM_ONE_USDT,
        amount_atomic: 1_000_000,
        monero_network: MoneroNetwork::Mainnet,
        xmr_amount_piconero: 100_000_000_000,
        depositor: [0x11; 20],
        recipient: commitment_from_secp_point(mul_g_ct(signer_sk)).unwrap(),
        claim_commitment: commitment_from_secp_point(mul_g_ct(sb_sk)).unwrap(),
        refund_commitment: commitment_from_secp_point(mul_g_ct(sa_sk)).unwrap(),
        t0: 1_900_000_000, // FAR in the future!
        t1: 1_900_100_000,
        quote_nonce: [0xCD; 32],
    };
    let handle = EvmLockHandle {
        swap_id: [0x55; 32],
        nonce: 0,
        lock_tx_hash: format!("0x{}", "11".repeat(32)),
        lock_block: 100,
    };

    let broadcast_count = Arc::new(AtomicUsize::new(0));
    let bc = broadcast_count.clone();
    let rpc_addr = start_mock_http_server(move |_hdr, body| {
        if body.contains("\"eth_chainId\"") {
            return (200, r#"{"jsonrpc":"2.0","id":1,"result":"0xa4b1"}"#.to_string());
        }
        if body.contains("\"eth_getTransactionCount\"") {
            return (200, r#"{"jsonrpc":"2.0","id":1,"result":"0x1"}"#.to_string());
        }
        if body.contains("\"eth_gasPrice\"") {
            return (200, r#"{"jsonrpc":"2.0","id":1,"result":"0x5f5e100"}"#.to_string());
        }
        if body.contains("\"eth_getBlockByNumber\"") {
            // Current timestamp is well BEFORE t0!
            return (
                200,
                r#"{"jsonrpc":"2.0","id":1,"result":{"number":"0x64","timestamp":"0x68500000"}}"#
                    .to_string(),
            );
        }
        if body.contains("\"eth_call\"") {
            // Stage::Pending = 1 (claim MUST revert on-chain!)
            return (
                200,
                format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}01"}}"#, "00".repeat(31)),
            );
        }
        if body.contains("\"eth_sendRawTransaction\"") {
            bc.fetch_add(1, Ordering::SeqCst);
            return (
                200,
                format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#, "ff".repeat(32)),
            );
        }
        (200, r#"{"jsonrpc":"2.0","id":1,"result":"0x0"}"#.to_string())
    });

    let adapter = EvmAdapter::new(42161, format!("http://{rpc_addr}"), escrow)
        .unwrap()
        .with_signer_sk(signer_sk);

    let res = adapter.claim_with_secret_s_b(&params, &handle, &sb_sk.to_be_bytes(), None);
    assert!(
        res.is_err() && broadcast_count.load(Ordering::SeqCst) == 0,
        "RT-C3 EXPLOIT REPRO: claim_with_secret_s_b leaked plaintext secret s_b via eth_sendRawTransaction (broadcasts={}) while swap is Pending before t0!",
        broadcast_count.load(Ordering::SeqCst)
    );
}

// ===========================================================================
// RT-C4: SolanaAdapter::verify_lock_finalized ignores account `owner` and
//        `lamports` and accepts an attacker/System-Program-owned 0-lamport
//        account with forged 257-byte data (`adapter/solana.rs:369, 514-580`).
// ===========================================================================
#[test]
fn repro_rt_c4_solana_verify_lock_accepts_attacker_owned_zero_lamport_account() {
    let program_id = [0xAA; 32];
    let claim_pk = ed_point_to_bytes(ed_mul_g_ct(U256::from_u64(11)));
    let refund_pk = ed_point_to_bytes(ed_mul_g_ct(U256::from_u64(22)));

    let params = SolanaLockParams {
        cluster: SolanaCluster::MainnetBeta,
        program_id,
        mint: [0u8; 32], // Native SOL
        amount_atomic: 10_000_000_000, // 10 SOL
        monero_network: MoneroNetwork::Mainnet,
        xmr_amount_piconero: 1_000_000_000_000,
        depositor: [0x11; 32],
        recipient: [0x22; 32],
        claim_pk_ed: claim_pk,
        refund_pk_ed: refund_pk,
        t0: 1_750_005_000,
        t1: 1_750_005_300, // Also a 5-min mainnet window!
        quote_nonce: [0x33; 32],
    };
    let swap_id = compute_solana_swap_id(&params);
    let escrow_pda = derive_solana_escrow_pda(&program_id, &swap_id);
    let handle = SolanaLockHandle {
        swap_id,
        escrow_pda,
        lock_signature: "fake_sig".to_string(),
        lock_slot: 100,
    };

    let forged_acc = SolanaEscrowAccount {
        stage: SolanaEscrowStage::Ready,
        swap_id,
        depositor: params.depositor,
        recipient: params.recipient,
        mint: params.mint,
        amount_atomic: params.amount_atomic,
        claim_pk_ed: claim_pk,
        refund_pk_ed: refund_pk,
        t0: params.t0,
        t1: params.t1,
        revealed_secret: [0u8; 32],
    };
    let forged_b64 = simple_base64(&forged_acc.encode());

    // Mock Solana RPC returning owner = System Program ("1111...1111") and lamports = 0!
    let rpc_addr = start_mock_http_server(move |_hdr, body| {
        if body.contains("\"getSlot\"") {
            return (200, r#"{"jsonrpc":"2.0","id":1,"result":150}"#.to_string());
        }
        if body.contains("\"getBlockTime\"") {
            return (200, r#"{"jsonrpc":"2.0","id":1,"result":1750000000}"#.to_string());
        }
        if body.contains("\"getAccountInfo\"") {
            return (
                200,
                format!(
                    r#"{{"jsonrpc":"2.0","id":1,"result":{{"context":{{"slot":150}},"value":{{"data":["{forged_b64}","base64"],"executable":false,"lamports":0,"owner":"11111111111111111111111111111111","rentEpoch":0}}}}}}"#
                ),
            );
        }
        (200, r#"{"jsonrpc":"2.0","id":1,"result":null}"#.to_string())
    });

    let adapter = SolanaAdapter::new(
        SolanaCluster::MainnetBeta,
        format!("http://{rpc_addr}"),
        program_id,
    );
    let res = adapter.verify_lock_finalized(&params, &handle, None, &refund_pk, None, &claim_pk);
    assert!(
        res.is_err(),
        "RT-C4 EXPLOIT REPRO: SolanaAdapter::verify_lock_finalized MUST reject System-Program-owned 0-lamport forged account, but returned Ok({:?})",
        res.ok()
    );
}

// ===========================================================================
// RT-C5: Pre-flight `safety_receipt.rs` stamps SAFE_TO_SIGN on BOTH:
//   (a) BTC <-> Arbitrum USDT locks using vulnerable `P + T` key path (banned
//       by `btc_evm_swap.rs` for mempool RBF double-spend theft), and
//   (b) BTC <-> Omni swaps where `omni_preimage_hash` is completely uncoupled
//       from `adaptor_point_t` (`safety_receipt.rs:404, 1027`).
// ===========================================================================
#[test]
fn repro_rt_c5_safety_receipt_stamps_safe_to_sign_on_rbf_stealable_and_uncoupled_locks() {
    let maker_int = mul_g_ct(Scalar::from_u64(0x1111)).x_only_bytes();
    let maker_ref = mul_g_ct(Scalar::from_u64(0x2222)).x_only_bytes();
    let t_pt = mul_g_ct(Scalar::from_u64(0x3333));
    let r_pt = mul_g_ct(Scalar::from_u64(0x4444));
    let btc_refund_addr = Address {
        network: WireNetwork::Mainnet,
        kind: AddressKind::P2pkh([0x12; 20]),
    }
    .encode();

    // (a) BTC <-> Arbitrum USDT with P_locker + T (no independent Alice MuSig2 pubkey!)
    let arb_receipt = verify_btc_usdt_arb_preflight(&BtcUsdtArbPreflightInput {
        btc_network: TaprootNetwork::Mainnet,
        evm_chain_id: 42161,
        escrow: [0xEE; 20],
        evm_asset: CANONICAL_ARBITRUM_ONE_USDT,
        allow_custom_erc20: false,
        btc_amount_sats: 100_000,
        btc_fee_sats: 1_000,
        evm_amount_atomic: 100_000_000,
        planned_erc20_approve_amount: 100_000_000,
        csv_btc_blocks: 72,
        evm_depositor: [0x11; 20],
        evm_recipient: [0x22; 20],
        btc_locker_internal_xonly: maker_int,
        btc_locker_refund_xonly: maker_ref,
        btc_refund_dest_address: btc_refund_addr.clone(),
        adaptor_point_t: t_pt,
        evm_refund_point_r: r_pt,
        now_unix: 1_750_000_000,
        t0_unix: 1_750_002_700,
        t1_unix: 1_750_200_000,
        escrow_nonce: 0,
        expected_escrow_code_hash: Some([0xDE; 32]),
        observed_evm_state: Some(ObservedEvmEscrowState {
            chain_id: 42161,
            finalized_block_number: 100,
            finalized_block_timestamp: 1_750_000_000,
            stage: EvmSwapStage::Ready,
            escrow_runtime_code_hash: [0xDE; 32],
            escrow_code_non_empty: true,
        }),
    });
    assert!(
        arb_receipt.verdict_safe_to_sign,
        "sanity: arb_receipt should pass all current checks on P+T lock; failed={:?}",
        arb_receipt.failed_checks()
    );

    // (b) BTC <-> Omni with UNCOUPLED omni_preimage_hash = sha256(garbage != t)
    let omni_taker_pk = mul_g_ct(Scalar::from_u64(0x5555)).to_compressed_bytes();
    let omni_maker_pk = mul_g_ct(Scalar::from_u64(0x6666)).to_compressed_bytes();
    let omni_claim_addr = Address {
        network: WireNetwork::Mainnet,
        kind: AddressKind::P2pkh([0x34; 20]),
    }
    .encode();
    let omni_refund_addr = Address {
        network: WireNetwork::Mainnet,
        kind: AddressKind::P2pkh([0x56; 20]),
    }
    .encode();
    let msc_receipt = verify_btc_msc_preflight(&BtcMscPreflightInput {
        btc_network: TaprootNetwork::Mainnet,
        omni_network: WireNetwork::Mainnet,
        funding_order: BtcMscFundingOrder::BtcLocksFirst,
        current_btc_height: 850_000,
        btc_amount_sats: 100_000,
        btc_fee_sats: 1_000,
        btc_csv_blocks: 72,
        btc_maker_internal_xonly: maker_int,
        btc_maker_refund_xonly: maker_ref,
        adaptor_point_t: t_pt,
        btc_refund_dest_address: btc_refund_addr,
        expected_btc_p2tr_address: None,
        omni_property_id: 1,
        omni_property_amount: 100_000_000,
        omni_funding_btc_sats: 10_000,
        omni_fee_sats: 1_000,
        omni_taker_pubkey: omni_taker_pk,
        omni_maker_pubkey: omni_maker_pk,
        omni_preimage_hash: sha256(b"completely-unrelated-secret-not-t"),
        omni_refund_locktime: 850_040,
        omni_claim_dest_address: omni_claim_addr,
        omni_refund_dest_address: omni_refund_addr,
        expected_omni_p2sh_address: None,
    });

    assert!(
        !arb_receipt.verdict_safe_to_sign && !msc_receipt.verdict_safe_to_sign,
        "RT-C5 EXPLOIT REPRO: safety_receipt stamped SAFE_TO_SIGN on vulnerable P+T Arbitrum lock (arb={}) and uncoupled BTC/Omni hashlock (msc={})!",
        arb_receipt.verdict_safe_to_sign,
        msc_receipt.verdict_safe_to_sign
    );
}

// ===========================================================================
// RT-H1: MoneroIncomingTransfer::is_safe_lock accepts `locked: true` at < 10
//        confirmations AND empty `address: ""` (`monero_leg.rs:226-258`).
// ===========================================================================
#[test]
fn repro_rt_h1_monero_is_safe_lock_accepts_locked_1conf_and_empty_address() {
    let tx = MoneroIncomingTransfer {
        txid: "aa".repeat(32),
        amount_piconero: 1_000_000_000_000,
        confirmations: 1,
        address: String::new(), // Missing address field in RPC response!
        unlock_time: 0,
        locked: true,           // Still locked (e.g., coinbase 60-block maturity or unspendable)!
        double_spend_seen: false,
    };
    let accepted = tx.is_safe_lock("5expectedLockAddress", 1_000_000_000_000, 1);
    assert!(
        !accepted,
        "RT-H1 EXPLOIT REPRO: is_safe_lock MUST fail closed on locked=true or empty address (and enforce >= 10 confs floor), but returned true!"
    );
}

// ===========================================================================
// RT-H2: Clearinghouse accepts self-attested `reputation_score = u32::MAX` and
//        `valid_until_unix = u64::MAX` (enabling permanent quote/ticket DoS)
//        AND issues a single shared `(T_secp, T_ed)` across 2-hop "privacy"
//        routes (`clearinghouse.rs:280, 560, 674-738`).
// ===========================================================================
#[test]
fn repro_rt_h2_clearinghouse_accepts_unbounded_expiry_and_self_attested_reputation() {
    let mut book = ClearinghouseOrderbook::new();
    let sk = Scalar::from_u64(0x9999);
    let btc = AssetRef::new(RailKind::BitcoinTaproot, "mainnet", "BTC");
    let xmr = AssetRef::new(RailKind::Monero, "mainnet", "XMR");

    // Attacker self-signs u32::MAX reputation and u64::MAX expiry (never prunable!).
    let evil_quote = SignedMakerQuote::sign(
        sk,
        "evil.onion:9999",
        btc,
        xmr,
        1_000,
        1_000_000_000,
        1,
        1,
        u32::MAX, // Doc says 0..=10_000, never enforced!
        u64::MAX, // Never expires -> permanent MAX_BOOK_QUOTES / MAX_CLEARING_TICKETS DoS!
    )
    .expect("sign evil quote");

    let res = book.insert_quote(evil_quote, 1_750_000_000);
    assert!(
        res.is_err(),
        "RT-H2 EXPLOIT REPRO: ClearinghouseOrderbook MUST reject reputation_score > 10_000 and unbounded valid_until_unix = u64::MAX, but accepted it!"
    );
}

// ===========================================================================
// RT-H3: SwapJournalRecord::from_json uses naive substring `json.find` so a
//        string field containing an escaped key shadows real later fields
//        (`journal.rs:874-920`).
// ===========================================================================
#[test]
fn repro_rt_h3_journal_naive_json_extract_shadowed_by_earlier_string_field() {
    let swap_id = sha256(b"rt-h3-journal-shadowing");
    let rec = SwapJournalRecord {
        version: JOURNAL_SCHEMA_VERSION,
        role: SwapRole::Maker,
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
        // Earlier string field whose VALUE equals a later key name: `json.find("\"btc_funding_sats\"")`
        // hits this value, sees ',' instead of ':', and silently drops the real `btc_funding_sats`!
        btc_p2tr_address: "btc_funding_sats".to_string(),
        btc_output_xonly: [0x33; 32],
        xmr_lock_spend_pk: [0x44; 32],
        xmr_lock_view_pk: [0x55; 32],
        xmr_lock_address: "5555".to_string(),
        t_secp: [0x02; 33],
        t_ed: [0x66; 32],
        claim_sighash: [0x77; 32],
        presig: None,
        btc_funding_txid: Some("aa".repeat(32)),
        btc_funding_vout: Some(0),
        btc_funding_sats: Some(100_000),
        btc_funding_height: Some(150),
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
        agg_internal_claim: true,
        xmr_refund_sweep_txid: None,
        xmr_refund_dest_address: None,
        omni_property: None,
        shielded_swap: None,
        secrets: SwapJournalSecrets::default(),
    };

    let json = rec.to_json();
    let parsed = SwapJournalRecord::from_json(&json).expect("parse journal");
    assert_eq!(
        parsed.btc_funding_sats,
        Some(100_000),
        "RT-H3 EXPLOIT REPRO: naive json.find in journal.rs allowed string field content to shadow btc_funding_sats (got {:?})!",
        parsed.btc_funding_sats
    );
}

// ===========================================================================
// RT-H4: `connect_tcp_or_socks5_isolated` offers NO-AUTH (0x00) alongside
//        RFC 1929 (0x02) and silently drops Tor stream isolation if the proxy
//        selects 0x00 (`btc_rpc.rs:138-156`).
// ===========================================================================
#[test]
fn repro_rt_h4_socks5_isolation_silently_downgraded_when_proxy_picks_no_auth() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = listener.local_addr().unwrap().to_string();
    thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut greet = [0u8; 4];
            let _ = s.read(&mut greet);
            // Proxy ignores 0x02 and picks 0x00 (NO-AUTH), stripping stream isolation!
            let _ = s.write_all(&[0x05, 0x00]);
            let mut req = [0u8; 64];
            let _ = s.read(&mut req);
            // Reply CONNECT succeeded (0x00), IPv4 127.0.0.1:80
            let _ = s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80]);
        }
    });

    let res = connect_tcp_or_socks5_isolated(
        "127.0.0.1:80",
        Some(&proxy_addr),
        2_000,
        Some("swap-unique-isolation-token"),
    );
    assert!(
        res.is_err(),
        "RT-H4 EXPLOIT REPRO: connect_tcp_or_socks5_isolated MUST fail closed (only offer 0x02) when isolation_token is set, instead of silently accepting NO-AUTH (0x00) and pooling Tor circuits!"
    );
}

fn simple_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}
