//! Live BTC <-> XMR atomic swap against local bitcoind regtest and
//! monerod/monero-wallet-rpc fakechain. Ignored unless the runner sets
//! `MASTERCOIN_LIVE_SLICE=1`. No public network, no real funds.

use std::time::Duration;

use mastercoin_swap::btc_rpc::BitcoinRpcClient;
use mastercoin_swap::dleq::{
    generate_adaptor_secret, prove_cross_curve_dleq, verify_cross_curve_dleq, DEFAULT_DLEQ_ROUNDS,
};
use mastercoin_swap::journal::{
    SwapJournal, SwapJournalRecord, SwapJournalSecrets, SwapPhase, SwapRole, JOURNAL_SCHEMA_VERSION,
};
use mastercoin_swap::live::{
    broadcast_taproot_claim, extract_secret_from_confirmed_taproot_tx_in_block,
    fund_monero_lock_after_btc_lock, fund_taproot_lock, observe_confirmed_spend,
    resume_swap_from_journal, verify_btc_lock_confirmed,
};
use mastercoin_swap::monero_leg::{
    combine_monero_spend_keys, encode_monero_standard_address, monero_public_from_secret_le,
    MoneroNetwork, MoneroWalletRpcClient,
};
use mastercoin_swap::safety_receipt::verify_btc_xmr_preflight;
use mastercoin_swap::secp340::{
    bip340_adaptor_presign, mul_g_ct, taproot_tweak_seckey, Scalar,
};
use mastercoin_swap::taproot_leg::{
    presign_refund_adaptor, BitcoinTaprootLeg, TaprootLockDescriptor, TaprootNetwork,
};
use mastercoin_swap::swap_leg::SwapError;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::OutPoint;

const BTC_SATS: u64 = 100_000;
const XMR_PICONERO: u64 = 50_000_000_000; // 0.05 XMR
const CSV_BLOCKS: u32 = 6;
const BTC_MIN_CONFS: u64 = 6;
const XMR_MIN_CONFS: u64 = 10;

fn live_enabled() -> bool {
    std::env::var("MASTERCOIN_LIVE_SLICE").ok().as_deref() == Some("1")
}

fn btc_client() -> BitcoinRpcClient {
    let ep = std::env::var("MASTERCOIN_LIVE_BTC_RPC").unwrap_or_else(|_| "127.0.0.1:18443".into());
    let auth = std::env::var("MASTERCOIN_LIVE_BTC_AUTH").unwrap_or_else(|_| "swapuser:swappass".into());
    let mut rpc = BitcoinRpcClient::new(ep);
    if let Some((u, p)) = auth.split_once(':') {
        rpc = rpc.with_basic_auth(u, p);
    }
    rpc
}

fn xmr_client() -> MoneroWalletRpcClient {
    let ep = std::env::var("MASTERCOIN_LIVE_XMR_RPC").unwrap_or_else(|_| "127.0.0.1:18083".into());
    MoneroWalletRpcClient::new(ep)
}

fn mine_btc(rpc: &BitcoinRpcClient, miner: &str, n: u32) {
    rpc.generate_to_address(n, miner).expect("mine btc blocks");
}

fn xmr_daemon() -> String {
    std::env::var("MASTERCOIN_LIVE_XMR_DAEMON").unwrap_or_else(|_| "127.0.0.1:18081".into())
}

fn generate_xmr_blocks(wallet_addr: &str, blocks: u32) {
    let body = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":\"0\",\"method\":\"generateblocks\",\"params\":{{\"amount_of_blocks\":{blocks},\"wallet_address\":\"{wallet_addr}\",\"starting_nonce\":0}}}}"
    );
    let out = std::process::Command::new("curl")
        .args([
            "-sf",
            &format!("http://{}/json_rpc", xmr_daemon()),
            "-H",
            "Content-Type: application/json",
            "-d",
            &body,
        ])
        .output()
        .expect("generateblocks curl");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && text.contains("\"status\": \"OK\"") || text.contains("\"status\":\"OK\""),
        "fakechain generateblocks failed: {text}"
    );
}

fn mine_xmr_until(wallet: &MoneroWalletRpcClient, need_unlocked: u64) {
    let deadline = std::time::Instant::now() + Duration::from_secs(180);
    let addr = wallet.get_address().expect("xmr address");
    loop {
        wallet.refresh().expect("refresh miner wallet");
        let (_, unlocked) = wallet.get_balance().expect("miner balance");
        if unlocked >= need_unlocked {
            return;
        }
        if std::time::Instant::now() >= deadline {
            panic!(
                "monero wallet unlocked balance {unlocked} did not reach {need_unlocked}"
            );
        }
        generate_xmr_blocks(&addr, 20);
    }
}

fn reopen_miner(wallet: &MoneroWalletRpcClient) {
    wallet.open_wallet("miner", "").expect("reopen miner wallet");
    wallet.refresh().expect("refresh miner wallet");
}

fn open_lock_scan_wallet(
    wallet: &MoneroWalletRpcClient,
    keys: &SwapKeys,
    restore_height: u64,
    wallet_name: &str,
) {
    let combined = combine_monero_spend_keys(
        Some(&keys.maker_share_le),
        &keys.secret.to_secp_scalar().to_be_bytes(),
    )
    .expect("combine scan spend");
    match wallet.generate_from_keys(
        wallet_name,
        &keys.lock_addr,
        &hex::encode(&combined),
        &hex::encode(&keys.view_sk_le),
        "",
        restore_height,
    ) {
        Ok(()) => {}
        Err(_) => wallet
            .open_wallet(wallet_name, "")
            .expect("open existing lock scan wallet"),
    }
}

fn scan_lock_exact(
    wallet: &MoneroWalletRpcClient,
    keys: &SwapKeys,
    restore_height: u64,
    lock_txid: &str,
) -> (u64, u64) {
    let wallet_name = format!("lockscan-{}", &lock_txid[..16]);
    reopen_miner(wallet);
    let miner_addr = wallet.get_address().expect("miner address");
    open_lock_scan_wallet(wallet, keys, restore_height, &wallet_name);
    let deadline = std::time::Instant::now() + Duration::from_secs(180);
    loop {
        wallet.refresh().expect("refresh lock wallet");
        let transfers = wallet.get_incoming_transfers().expect("lock transfers");
        if let Some(t) = transfers.iter().find(|t| t.txid == lock_txid) {
            assert_eq!(
                t.amount_piconero, XMR_PICONERO,
                "live lock amount must equal the funded piconero amount"
            );
            assert_eq!(t.address, keys.lock_addr);
            if t.confirmations >= XMR_MIN_CONFS && !t.locked {
                let confs = t.confirmations;
                let amount = t.amount_piconero;
                reopen_miner(wallet);
                return (amount, confs);
            }
        }
        if std::time::Instant::now() >= deadline {
            reopen_miner(wallet);
            panic!("lock {lock_txid} was not observed at {XMR_MIN_CONFS} confirmations");
        }
        reopen_miner(wallet);
        generate_xmr_blocks(&miner_addr, 5);
        open_lock_scan_wallet(wallet, keys, restore_height, &wallet_name);
    }
}

fn confirm_miner_received(wallet: &MoneroWalletRpcClient, txid: &str) -> (u64, u64) {
    reopen_miner(wallet);
    let miner_addr = wallet.get_address().expect("miner address");
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    loop {
        generate_xmr_blocks(&miner_addr, 2);
        wallet.refresh().expect("refresh miner");
        let resp = wallet
            .call_raw(
                "get_transfer_by_txid",
                &format!(r#"{{"txid":"{txid}"}}"#),
            )
            .unwrap_or_default();
        if resp.contains("\"type\":\"in\"") || resp.contains("\"type\": \"in\"") {
            let amount = resp
                .split("\"amount\":")
                .nth(1)
                .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).find(|p| !p.is_empty()))
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let confs = resp
                .split("\"confirmations\":")
                .nth(1)
                .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).find(|p| !p.is_empty()))
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let fee = resp
                .split("\"fee\":")
                .nth(1)
                .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).find(|p| !p.is_empty()))
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            if confs >= 1 && amount > 0 && fee > 0 {
                return (amount, fee);
            }
        }
        if std::time::Instant::now() >= deadline {
            panic!("miner wallet never confirmed incoming sweep {txid}: {resp}");
        }
    }
}

fn assert_btc_lock_exact(btc: &BitcoinRpcClient, txid: &str, vout: u32, spk: &[u8], sats: u64) {
    let out = btc
        .get_tx_out(txid, vout)
        .expect("gettxout")
        .unwrap_or_else(|| panic!("funding output {txid}:{vout} missing on live bitcoind"));
    assert_eq!(out.value_sats, sats, "live funding amount");
    assert_eq!(
        out.script_pubkey_hex,
        hex::encode(spk),
        "live funding script"
    );
}

struct SwapKeys {
    internal_sk: Scalar,
    refund_sk: Scalar,
    taker_refund_sk: Scalar,
    secret: mastercoin_swap::dleq::AdaptorSecret,
    t_secp: [u8; 33],
    t_ed: [u8; 32],
    maker_share_le: [u8; 32],
    view_sk_le: [u8; 32],
    lock_spend_pk: [u8; 32],
    lock_view_pk: [u8; 32],
    lock_addr: String,
    desc: TaprootLockDescriptor,
}

fn fresh_keys(tag: &[u8]) -> SwapKeys {
    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(&[tag, b"-internal"].concat()));
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(&[tag, b"-refund"].concat()));
    let taker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(&[tag, b"-taker-refund"].concat()));
    let (secret, t_secp, t_ed) = generate_adaptor_secret();
    // Production maker shares are masked to 192 bits so the same integer is a
    // canonical adaptor secret on both curves (742-F2).
    let mut maker_share_be = sha256(&[tag, b"-maker-share"].concat());
    maker_share_be[..8].fill(0);
    if maker_share_be == [0u8; 32] {
        maker_share_be[31] = 1;
    }
    let mut maker_share_le = maker_share_be;
    maker_share_le.reverse();
    let view_sk_le = mastercoin_swap::dleq::ed_reduce_mod_l(
        mastercoin_swap::dleq::U256::from_be_bytes(&sha256(&[tag, b"-view"].concat())),
    )
    .to_le_bytes();
    let combined = combine_monero_spend_keys(Some(&maker_share_le), &secret.to_secp_scalar().to_be_bytes())
        .expect("combine lock spend");
    let lock_spend_pk = monero_public_from_secret_le(&combined);
    let lock_view_pk = monero_public_from_secret_le(&view_sk_le);
    let lock_addr =
        encode_monero_standard_address(MoneroNetwork::Mainnet, &lock_spend_pk, &lock_view_pk);
    let desc = TaprootLockDescriptor::derive_dual_refund(
        TaprootNetwork::Regtest,
        mul_g_ct(internal_sk).x_only_bytes(),
        mul_g_ct(refund_sk).x_only_bytes(),
        mul_g_ct(taker_refund_sk).x_only_bytes(),
        CSV_BLOCKS,
    )
    .expect("derive dual refund descriptor");
    SwapKeys {
        internal_sk,
        refund_sk,
        taker_refund_sk,
        secret,
        t_secp,
        t_ed,
        maker_share_le,
        view_sk_le,
        lock_spend_pk,
        lock_view_pk,
        lock_addr,
        desc,
    }
}

fn build_leg(
    keys: &SwapKeys,
    fund_txid: &str,
    vout: u32,
    sats: u64,
    claim_spk: Vec<u8>,
    refund_spk: Vec<u8>,
) -> BitcoinTaprootLeg {
    let mut leg = BitcoinTaprootLeg {
        descriptor: keys.desc.clone(),
        funding_outpoint: OutPoint::from_display_hex(fund_txid, vout).unwrap(),
        funding_amount_sats: sats,
        funding_confirmations: 1,
        min_confs: 1,
        claim_dest_script_pubkey: claim_spk,
        refund_dest_script_pubkey: refund_spk,
        fee_sats: 500,
        adaptor_point: mul_g_ct(keys.secret.to_secp_scalar()),
        adaptor_presig: mastercoin_swap::secp340::Bip340AdaptorPreSig {
            r_compressed: [0x02; 33],
            s_hat: [0u8; 32],
            negated_t: false,
        },
        maker_refund_sk: Some(keys.refund_sk),
        agg_internal_claim: false,
    };
    let sighash = leg.claim_sighash().expect("claim sighash");
    let (tweaked, _) =
        taproot_tweak_seckey(keys.internal_sk, Some(&keys.desc.merkle_root)).unwrap();
    let presig = bip340_adaptor_presign(
        tweaked,
        mul_g_ct(keys.secret.to_secp_scalar()),
        &sighash,
        &sha256(b"live-slice-presig"),
    )
    .expect("presign");
    leg.adaptor_presig = presig;
    leg
}

fn journal_record(
    keys: &SwapKeys,
    leg: &BitcoinTaprootLeg,
    role: SwapRole,
    phase: SwapPhase,
    fund_txid: &str,
    vout: u32,
    sats: u64,
    xmr_txid: Option<String>,
    restore_height: Option<u64>,
    claim_spk: Vec<u8>,
    refund_spk: Vec<u8>,
    xmr_claim_dest: Option<String>,
    xmr_refund_dest: Option<String>,
) -> SwapJournalRecord {
    let sighash = leg.claim_sighash().unwrap();
    let swap_id = mastercoin_swap::daemon::compute_swap_id(&keys.t_secp, &keys.t_ed, &sighash);
    let mut share_be = keys.maker_share_le;
    share_be.reverse();
    let share_scalar = Scalar::from_be_bytes_exact(&share_be).expect("maker share scalar");
    let refund_presig = presign_refund_adaptor(
        keys.taker_refund_sk,
        mul_g_ct(share_scalar),
        &leg.refund_sighash().expect("refund sighash"),
        &sha256(b"live-slice-refund-presig"),
    )
    .expect("refund presig");
    SwapJournalRecord {
        version: JOURNAL_SCHEMA_VERSION,
        role,
        swap_id,
        phase,
        btc_network: TaprootNetwork::Regtest,
        xmr_network: MoneroNetwork::Mainnet,
        btc_amount_sats: BTC_SATS,
        xmr_amount_piconero: XMR_PICONERO,
        csv_refund_blocks: CSV_BLOCKS,
        btc_min_confs: 1,
        xmr_min_confs: XMR_MIN_CONFS,
        btc_internal_xonly: mul_g_ct(keys.internal_sk).x_only_bytes(),
        btc_refund_xonly: mul_g_ct(keys.refund_sk).x_only_bytes(),
        btc_p2tr_address: keys.desc.address.clone(),
        btc_output_xonly: keys.desc.output_xonly,
        xmr_lock_spend_pk: keys.lock_spend_pk,
        xmr_lock_view_pk: keys.lock_view_pk,
        xmr_lock_address: keys.lock_addr.clone(),
        t_secp: keys.t_secp,
        t_ed: keys.t_ed,
        claim_sighash: sighash,
        presig: Some(leg.adaptor_presig.clone()),
        btc_funding_txid: Some(fund_txid.to_string()),
        btc_funding_vout: Some(vout),
        btc_funding_sats: Some(sats),
        btc_funding_height: None,
        btc_fee_sats: 500,
        btc_claim_dest_spk: Some(claim_spk),
        btc_refund_dest_spk: Some(refund_spk),
        btc_claim_txid: None,
        btc_refund_txid: None,
        xmr_lock_txid: xmr_txid,
        xmr_restore_height: restore_height,
        xmr_claim_dest_address: xmr_claim_dest,
        xmr_sweep_txid: None,
        taker_refund_xonly: Some(mul_g_ct(keys.taker_refund_sk).x_only_bytes()),
        refund_presig: Some(refund_presig),
        maker_share_secp: Some(mul_g_ct(share_scalar).to_compressed_bytes()),
        maker_xmr_spend_pk: Some(monero_public_from_secret_le(&keys.maker_share_le)),
        agg_internal_claim: false,
        xmr_refund_sweep_txid: None,
        xmr_refund_dest_address: xmr_refund_dest,
        omni_property: None,
        shielded_swap: None,
        secrets: SwapJournalSecrets {
            adaptor_secret_be: if role == SwapRole::Taker {
                Some(keys.secret.to_secp_scalar().to_be_bytes())
            } else {
                None
            },
            btc_internal_sk_be: Some(keys.internal_sk.to_be_bytes()),
            btc_refund_sk_be: Some(keys.refund_sk.to_be_bytes()),
            xmr_view_sk_le: Some(keys.view_sk_le),
            // Taker recovery treats a present spend-share secret as the maker
            // role. The taker learns that share from the refund witness.
            xmr_spend_share_le: if role == SwapRole::Taker {
                None
            } else {
                Some(keys.maker_share_le)
            },
        },
    }
}

#[test]
#[ignore]
fn live_btc_xmr_regtest_fakechain_happy_refund_and_adversarial() {
    if !live_enabled() {
        panic!("set MASTERCOIN_LIVE_SLICE=1 and start local bitcoind/monerod; this test does not fake any leg");
    }

    let btc = btc_client();
    let xmr = xmr_client();
    let _ = btc.call_raw("createwallet", r#"["live_slice_wallet"]"#);
    let _ = btc.call_raw("loadwallet", r#"["live_slice_wallet"]"#);
    let miner = btc
        .get_new_address("miner", "bech32m")
        .expect("btc miner address");
    if btc.get_block_count().unwrap_or(0) < 105 {
        let need = 105 - btc.get_block_count().unwrap_or(0);
        mine_btc(&btc, &miner, need as u32);
    }
    let claim_dest = btc.get_new_address("claim", "bech32m").unwrap();
    let claim_spk = btc.get_address_script_pubkey(&claim_dest).unwrap();
    let refund_dest = btc.get_new_address("refund", "bech32m").unwrap();
    let refund_spk = btc.get_address_script_pubkey(&refund_dest).unwrap();
    let xmr_dest = xmr.get_address().expect("xmr wallet address");

    mine_xmr_until(&xmr, XMR_PICONERO * 4);

    let journal_dir = std::env::temp_dir().join(format!(
        "mastercoin-live-slice-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&journal_dir);
    let journal = SwapJournal::open(&journal_dir).expect("journal");

    // ----- Adversarial: cross-network preflight and mismatched T/H -----
    let probe = fresh_keys(b"live-slice-probe");
    let receipt = verify_btc_xmr_preflight(
        TaprootNetwork::Mainnet,
        MoneroNetwork::Testnet,
        BTC_SATS,
        500,
        CSV_BLOCKS,
        &mul_g_ct(probe.internal_sk).x_only_bytes(),
        &mul_g_ct(probe.refund_sk).x_only_bytes(),
        mul_g_ct(probe.secret.to_secp_scalar()),
    );
    assert!(
        !receipt.verdict_safe_to_sign,
        "mainnet BTC <-> testnet XMR must fail network-parity preflight"
    );
    let (_other, other_t_secp, other_t_ed) = generate_adaptor_secret();
    let ctx = b"mastercoin-swap:live-slice";
    let (p_secp, p_ed, proof) =
        prove_cross_curve_dleq(&probe.secret, ctx, DEFAULT_DLEQ_ROUNDS).unwrap();
    assert_eq!(p_secp, probe.t_secp);
    assert_eq!(p_ed, probe.t_ed);
    assert!(verify_cross_curve_dleq(&probe.t_secp, &probe.t_ed, &proof, ctx));
    assert!(
        !verify_cross_curve_dleq(&other_t_secp, &other_t_ed, &proof, ctx),
        "DLEQ proof for T must not verify against a different H/T pair"
    );

    // ----- Happy path -----
    let keys = fresh_keys(b"live-slice-happy");
    let funded = fund_taproot_lock(&btc, &keys.desc, BTC_SATS).expect("fund happy P2TR");
    mine_btc(&btc, &miner, 1);

    assert_btc_lock_exact(&btc, &funded.txid, funded.vout, &keys.desc.script_pubkey, BTC_SATS);
    assert_eq!(funded.amount_sats, BTC_SATS);
    let live_confs = btc
        .get_tx_out(&funded.txid, funded.vout)
        .unwrap()
        .expect("funded output")
        .confirmations;
    assert_eq!(live_confs, 1, "live bitcoind must report exactly 1 confirmation");
    let too_few = verify_btc_lock_confirmed(
        &btc,
        &funded.txid,
        funded.vout,
        &keys.desc.script_pubkey,
        BTC_SATS,
        BTC_MIN_CONFS,
        Duration::from_millis(50),
        Duration::from_millis(200),
    );
    match too_few {
        Err(SwapError::InsufficientConfirmations { need, .. }) => {
            assert_eq!(need, BTC_MIN_CONFS);
        }
        other => panic!("1-conf BTC lock must fail the 6-conf floor, got {other:?}"),
    }

    mine_btc(&btc, &miner, 5);
    let verified_btc = verify_btc_lock_confirmed(
        &btc,
        &funded.txid,
        funded.vout,
        &keys.desc.script_pubkey,
        BTC_SATS,
        BTC_MIN_CONFS,
        Duration::from_millis(100),
        Duration::from_secs(10),
    )
    .expect("happy BTC lock confirmed");

    let under = fund_taproot_lock(&btc, &keys.desc, BTC_SATS / 2).expect("underfund second output");
    mine_btc(&btc, &miner, 1);
    assert_btc_lock_exact(
        &btc,
        &under.txid,
        under.vout,
        &keys.desc.script_pubkey,
        BTC_SATS / 2,
    );
    let under_err = verify_btc_lock_confirmed(
        &btc,
        &under.txid,
        under.vout,
        &keys.desc.script_pubkey,
        BTC_SATS,
        1,
        Duration::from_millis(50),
        Duration::from_secs(5),
    )
    .expect_err("underfunded lock must be refused");
    assert!(
        under_err.to_string().contains(&(BTC_SATS / 2).to_string())
            || under_err.to_string().contains(&BTC_SATS.to_string()),
        "underfund refusal must name the live amounts, got {under_err}"
    );

    let wrong_keys = fresh_keys(b"live-slice-wrong-lock");
    let live_out = btc
        .get_tx_out(&funded.txid, funded.vout)
        .unwrap()
        .expect("happy funding still unspent");
    assert_eq!(live_out.value_sats, BTC_SATS);
    assert_ne!(
        live_out.script_pubkey_hex,
        hex::encode(&wrong_keys.desc.script_pubkey)
    );
    let wrong_err = verify_btc_lock_confirmed(
        &btc,
        &funded.txid,
        funded.vout,
        &wrong_keys.desc.script_pubkey,
        BTC_SATS,
        1,
        Duration::from_millis(50),
        Duration::from_secs(5),
    )
    .expect_err("wrong lock script must be refused");
    assert!(
        wrong_err.to_string().contains("scriptPubKey"),
        "wrong-lock refusal must cite the live script mismatch, got {wrong_err}"
    );

    let xmr_fund = fund_monero_lock_after_btc_lock(
        &xmr,
        &keys.lock_addr,
        XMR_PICONERO,
        &verified_btc,
    )
    .expect("fund live XMR lock");
    println!(
        "[LIVE-SLICE] happy XMR lock tx={} restore={}",
        xmr_fund.txid, xmr_fund.restore_height
    );
    let (lock_amount, lock_confs) =
        scan_lock_exact(&xmr, &keys, xmr_fund.restore_height, &xmr_fund.txid);
    assert_eq!(lock_amount, XMR_PICONERO);
    assert!(lock_confs >= XMR_MIN_CONFS);
    println!("[LIVE-SLICE] happy XMR lock observed amount={lock_amount} confs={lock_confs}");

    let leg = build_leg(
        &keys,
        &funded.txid,
        funded.vout,
        funded.amount_sats,
        claim_spk.clone(),
        refund_spk.clone(),
    );
    let mut maker_rec = journal_record(
        &keys,
        &leg,
        SwapRole::Maker,
        SwapPhase::XmrFunded,
        &funded.txid,
        funded.vout,
        funded.amount_sats,
        Some(xmr_fund.txid.clone()),
        Some(xmr_fund.restore_height),
        claim_spk.clone(),
        refund_spk.clone(),
        Some(xmr_dest.clone()),
        None,
    );
    journal.save(&maker_rec).unwrap();

    let claim = broadcast_taproot_claim(
        &btc,
        &leg,
        &keys.secret.to_secp_scalar().to_be_bytes(),
    )
    .expect("broadcast happy claim");
    maker_rec.btc_claim_txid = Some(claim.txid.clone());
    maker_rec.phase = SwapPhase::BtcClaimed;
    journal.save(&maker_rec).unwrap();

    // Early secret scrub: 0-conf claim must not produce a confirmation proof.
    let early = observe_confirmed_spend(&btc, &claim.txid, None, BTC_MIN_CONFS)
        .expect("observe 0-conf claim");
    assert!(early.is_none(), "0-conf claim must not authorize secret scrub");
    let loaded = journal.load(&maker_rec.swap_id).unwrap();
    assert!(
        !loaded.secrets.is_empty(),
        "recovery secrets must remain after an unconfirmed claim"
    );

    mine_btc(&btc, &miner, 6);
    assert!(
        btc.get_tx_out(&funded.txid, funded.vout).unwrap().is_none(),
        "claimed funding output must be spent on live bitcoind"
    );
    let claim_confs = btc
        .get_raw_transaction_confirmations(&claim.txid)
        .expect("claim confirmations");
    assert!(claim_confs >= BTC_MIN_CONFS);
    let extracted = extract_secret_from_confirmed_taproot_tx_in_block(
        &btc,
        &claim.txid,
        None,
        &keys.desc.output_xonly,
        &leg.claim_sighash().unwrap(),
        &leg.adaptor_presig,
        &keys.t_secp,
        &keys.t_ed,
        BTC_MIN_CONFS,
        Duration::from_millis(100),
        Duration::from_secs(10),
    )
    .expect("extract adaptor secret from confirmed claim witness");
    assert_eq!(extracted.0, keys.secret.to_secp_scalar().to_be_bytes());
    println!(
        "[LIVE-SLICE] happy claim tx={} secret observed on chain",
        claim.txid
    );

    let mismatch = extract_secret_from_confirmed_taproot_tx_in_block(
        &btc,
        &claim.txid,
        None,
        &keys.desc.output_xonly,
        &leg.claim_sighash().unwrap(),
        &leg.adaptor_presig,
        &other_t_secp,
        &other_t_ed,
        BTC_MIN_CONFS,
        Duration::from_millis(50),
        Duration::from_secs(5),
    );
    assert!(
        mismatch.is_err(),
        "extracted secret must fail a mismatched T/H expectation"
    );

    let resumed = resume_swap_from_journal(
        &journal,
        &maker_rec.swap_id,
        &btc,
        Some(&xmr),
        false,
        Duration::from_millis(200),
        Duration::from_secs(180),
    )
    .expect("resume happy path and sweep XMR");
    assert_eq!(resumed.phase, SwapPhase::XmrSwept);
    let sweep_txid = resumed
        .xmr_sweep_txid
        .clone()
        .expect("happy path must record a live XMR sweep txid");
    assert!(!sweep_txid.is_empty());
    let (happy_received, happy_fee) = confirm_miner_received(&xmr, &sweep_txid);
    assert_eq!(
        happy_received + happy_fee,
        XMR_PICONERO,
        "happy sweep received amount plus the live fee must equal the locked amount"
    );
    println!("[LIVE-SLICE] happy XMR swept tx={sweep_txid} received={happy_received} fee={happy_fee}");

    let replay = verify_btc_lock_confirmed(
        &btc,
        &funded.txid,
        funded.vout,
        &keys.desc.script_pubkey,
        BTC_SATS,
        1,
        Duration::from_millis(50),
        Duration::from_secs(3),
    );
    let replay_err = replay.expect_err("spent/replayed BTC lock must be refused");
    assert!(
        btc.get_tx_out(&funded.txid, funded.vout).unwrap().is_none(),
        "replay check must observe the live spent outpoint"
    );
    let _ = replay_err;

    // ----- Refund path -----
    let rkeys = fresh_keys(b"live-slice-refund");
    let rfund = fund_taproot_lock(&btc, &rkeys.desc, BTC_SATS).expect("fund refund P2TR");
    mine_btc(&btc, &miner, 6);
    let rverified = verify_btc_lock_confirmed(
        &btc,
        &rfund.txid,
        rfund.vout,
        &rkeys.desc.script_pubkey,
        BTC_SATS,
        BTC_MIN_CONFS,
        Duration::from_millis(100),
        Duration::from_secs(10),
    )
    .expect("refund BTC lock confirmed");
    assert_btc_lock_exact(&btc, &rfund.txid, rfund.vout, &rkeys.desc.script_pubkey, BTC_SATS);
    let rxmr = fund_monero_lock_after_btc_lock(&xmr, &rkeys.lock_addr, XMR_PICONERO, &rverified)
        .expect("fund refund-path XMR lock");
    let (rlock_amount, rlock_confs) =
        scan_lock_exact(&xmr, &rkeys, rxmr.restore_height, &rxmr.txid);
    assert_eq!(rlock_amount, XMR_PICONERO);
    assert!(rlock_confs >= XMR_MIN_CONFS);
    println!(
        "[LIVE-SLICE] refund XMR lock tx={} amount={} confs={}",
        rxmr.txid, rlock_amount, rlock_confs
    );

    let rleg = build_leg(
        &rkeys,
        &rfund.txid,
        rfund.vout,
        rfund.amount_sats,
        claim_spk.clone(),
        refund_spk.clone(),
    );
    let mut maker_refund_rec = journal_record(
        &rkeys,
        &rleg,
        SwapRole::Maker,
        SwapPhase::XmrFunded,
        &rfund.txid,
        rfund.vout,
        rfund.amount_sats,
        Some(rxmr.txid.clone()),
        Some(rxmr.restore_height),
        claim_spk,
        refund_spk,
        Some(xmr_dest.clone()),
        Some(xmr_dest.clone()),
    );
    journal.save(&maker_refund_rec).unwrap();

    let refunded = resume_swap_from_journal(
        &journal,
        &maker_refund_rec.swap_id,
        &btc,
        Some(&xmr),
        true,
        Duration::from_millis(200),
        Duration::from_secs(30),
    )
    .expect("broadcast dual CSV refund");
    assert_eq!(refunded.phase, SwapPhase::BtcRefundBroadcast);
    assert!(
        !refunded.secrets.is_empty(),
        "0-conf refund must retain recovery secrets"
    );
    let refund_txid = refunded.btc_refund_txid.clone().expect("refund txid");
    mine_btc(&btc, &miner, 6);

    // Taker recovery learns the maker share from the confirmed refund witness.
    maker_refund_rec = journal.load(&maker_refund_rec.swap_id).unwrap();
    maker_refund_rec.role = SwapRole::Taker;
    maker_refund_rec.secrets.adaptor_secret_be = Some(rkeys.secret.to_secp_scalar().to_be_bytes());
    maker_refund_rec.secrets.xmr_spend_share_le = None;
    maker_refund_rec.xmr_refund_dest_address = Some(xmr_dest);
    maker_refund_rec.phase = SwapPhase::BtcRefundBroadcast;
    maker_refund_rec.btc_refund_txid = Some(refund_txid.clone());
    journal.save(&maker_refund_rec).unwrap();

    let settled = resume_swap_from_journal(
        &journal,
        &maker_refund_rec.swap_id,
        &btc,
        Some(&xmr),
        false,
        Duration::from_millis(200),
        Duration::from_secs(180),
    )
    .expect("settle refund and sweep XMR back");
    assert_eq!(settled.phase, SwapPhase::XmrRefunded);
    let refund_sweep = settled
        .xmr_refund_sweep_txid
        .clone()
        .expect("refund path must record a live XMR refund sweep txid");
    assert!(!refund_sweep.is_empty());
    let refund_confs = btc
        .get_raw_transaction_confirmations(&refund_txid)
        .expect("refund confirmations");
    assert!(refund_confs >= BTC_MIN_CONFS);
    assert!(
        btc.get_tx_out(&rfund.txid, rfund.vout).unwrap().is_none(),
        "refunded funding output must be spent on live bitcoind"
    );
    let (refund_received, refund_fee) = confirm_miner_received(&xmr, &refund_sweep);
    assert_eq!(
        refund_received + refund_fee,
        XMR_PICONERO,
        "refund sweep received amount plus the live fee must equal the locked amount"
    );
    println!(
        "[LIVE-SLICE] refund tx={refund_txid} confs={refund_confs} xmr_refund_sweep={refund_sweep} received={refund_received} fee={refund_fee}"
    );

    let _ = std::fs::remove_dir_all(&journal_dir);
    println!("[LIVE-SLICE] happy, refund, and adversarial cases PASS");
}
