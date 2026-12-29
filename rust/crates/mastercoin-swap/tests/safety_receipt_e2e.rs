//! End-to-end & adversarial tests for the Zero-Trust Pre-Flight Safety Receipt Verifier
//! (`safety_receipt.rs` + `mastercoin-preflight` CLI binary) across:
//! 1. BTC Taproot <-> Omni/MSC P2SH HTLC atomic swaps
//! 2. BTC Taproot <-> Arbitrum One USDT atomic swaps (offline & live mock Arbitrum JSON-RPC)
//! 3. #306 Segregated Shielded BTC Vault deposits (wallet_verify_vault + pre-broadcast ExitPackage)

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use mastercoin_shielded::force_exit::{Outpoint as VaultOutpoint, VaultDescriptor, VaultOuterForm};
use mastercoin_swap::adapter::evm::commitment_from_secp_point;
use mastercoin_swap::adapter::evm_rpc::{abi_selector, EvmSwapStage};
use mastercoin_swap::monero_leg::keccak256;
use mastercoin_swap::omni_p2sh_spend::EXODUS_ADDRESS;
use mastercoin_swap::safety_receipt::{
    compute_btc_msc_swap_id, fetch_live_evm_escrow_state, verify_btc_msc_preflight,
    verify_btc_usdt_arb_preflight, verify_btc_usdt_arb_preflight_at_time, verify_shielded_vault_preflight, BtcMscFundingOrder,
    BtcMscPreflightInput, BtcUsdtArbPreflightInput,
    ObservedEvmEscrowState, ShieldedVaultPreflightInput, CANONICAL_ARBITRUM_ONE_USDT,
};
use mastercoin_swap::secp340::{
    agg_internal_xonly, bip340_adaptor_presign_agg_internal, mul_g_ct, point_add, AffinePoint,
    Scalar,
};
use mastercoin_swap::taproot_leg::{TaprootLockDescriptor, TaprootNetwork};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::address::{Address, AddressKind, Network as WireNetwork};
use mastercoin_wire::hash::{hash160, sha256};
use mastercoin_wire::hex;

fn test_tx_sk(seed: &[u8]) -> SecretKey {
    let mut m = sha256(seed);
    for _ in 0..8 {
        if let Ok(sk) = SecretKey::from_bytes(m, WireNetwork::Mainnet) {
            return sk;
        }
        m = sha256(&m);
    }
    panic!("valid SecretKey");
}

fn seal_btc_msc_public_proofs(input: &mut BtcMscPreflightInput, maker_internal_sk: Scalar) {
    let sighash = sha256(b"pf-btc-msc-claim-sighash");
    let agg = agg_internal_xonly(&input.btc_maker_internal_xonly, input.adaptor_point_t)
        .expect("agg internal");
    let desc = TaprootLockDescriptor::derive(
        input.btc_network,
        agg,
        input.btc_maker_refund_xonly,
        input.btc_csv_blocks,
    )
    .expect("taproot desc");
    let presig = bip340_adaptor_presign_agg_internal(
        maker_internal_sk,
        input.adaptor_point_t,
        Some(&desc.merkle_root),
        &sighash,
        &sha256(b"pf-btc-msc-presig-nonce"),
    )
    .expect("adaptor presig");
    input.adaptor_presig = Some(presig);
    input.btc_claim_sighash = Some(sighash);
    input.swap_id = compute_btc_msc_swap_id(input);
}

fn valid_btc_msc_input() -> BtcMscPreflightInput {
    let maker_btc_internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"pf-btc-internal"));
    let maker_btc_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"pf-btc-refund"));
    let adaptor_sk = Scalar::from_be_bytes_mod_n(&sha256(b"pf-adaptor-t"));
    let omni_taker_sk = test_tx_sk(b"pf-omni-taker");
    let omni_maker_sk = test_tx_sk(b"pf-omni-maker");

    let btc_refund_addr = Address {
        network: WireNetwork::Mainnet,
        kind: AddressKind::P2tr(mul_g_ct(maker_btc_refund_sk).x_only_bytes()),
    }
    .encode();
    let omni_claim_addr = Address {
        network: WireNetwork::Mainnet,
        kind: AddressKind::P2pkh(hash160(&omni_taker_sk.compressed_pubkey())),
    }
    .encode();
    let omni_refund_addr = Address {
        network: WireNetwork::Mainnet,
        kind: AddressKind::P2pkh(hash160(&omni_maker_sk.compressed_pubkey())),
    }
    .encode();

    let adaptor_secret = adaptor_sk.to_be_bytes();
    let mut input = BtcMscPreflightInput {
        btc_network: TaprootNetwork::Mainnet,
        omni_network: WireNetwork::Mainnet,
        funding_order: BtcMscFundingOrder::OmniLocksFirst,
        current_btc_height: 890_000,
        btc_funding_confirmations: 0,
        btc_amount_sats: 200_000,
        btc_fee_sats: 1_500,
        btc_csv_blocks: 72,
        btc_maker_internal_xonly: mul_g_ct(maker_btc_internal_sk).x_only_bytes(),
        btc_maker_refund_xonly: mul_g_ct(maker_btc_refund_sk).x_only_bytes(),
        adaptor_point_t: mul_g_ct(adaptor_sk),
        swap_id: [0u8; 32],
        adaptor_presig: None,
        btc_claim_sighash: None,
        adaptor_point_ed: None,
        cross_curve_dleq: None,
        btc_refund_dest_address: btc_refund_addr,
        expected_btc_p2tr_address: None,
        omni_property_id: 1, // MSC
        omni_property_amount: 100_000_000,
        omni_funding_btc_sats: 10_000,
        omni_fee_sats: 1_500,
        omni_taker_pubkey: omni_taker_sk.compressed_pubkey(),
        omni_maker_pubkey: omni_maker_sk.compressed_pubkey(),
        omni_preimage_hash: sha256(&adaptor_secret),
        omni_refund_locktime: 890_000 + 96, // 96 blocks > 72 + 12 safety margin
        omni_claim_dest_address: omni_claim_addr,
        omni_refund_dest_address: omni_refund_addr,
        expected_omni_p2sh_address: None,
    };
    seal_btc_msc_public_proofs(&mut input, maker_btc_internal_sk);
    input
}

fn valid_btc_usdt_arb_input(code_hash: [u8; 32]) -> BtcUsdtArbPreflightInput {
    let now_unix = 1_800_000_000u64;
    let t0_unix = now_unix + 2_700;
    // 72 blocks (12h) + 26h Arbitrum force-inclusion margin = 38h
    let t1_unix = t0_unix + 72 * 600 + 93_600;
    let bob_internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"pf-arb-bob-internal"));
    let alice_btc_sk = Scalar::from_be_bytes_mod_n(&sha256(b"pf-arb-alice-btc"));
    let bob_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"pf-arb-bob-refund"));
    let t_pt = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"pf-arb-secret-t")));
    let r_pt = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"pf-arb-secret-r")));
    let btc_refund_addr = Address {
        network: WireNetwork::Mainnet,
        kind: AddressKind::P2tr(mul_g_ct(bob_refund_sk).x_only_bytes()),
    }
    .encode();

    BtcUsdtArbPreflightInput {
        btc_network: TaprootNetwork::Mainnet,
        evm_chain_id: 42161,
        escrow: [0xEE; 20],
        evm_asset: CANONICAL_ARBITRUM_ONE_USDT,
        allow_custom_erc20: false,
        btc_amount_sats: 150_000,
        btc_fee_sats: 1_200,
        evm_amount_atomic: 150_000_000, // 150 USDT (6 decimals)
        planned_erc20_approve_amount: 150_000_000,
        csv_btc_blocks: 72,
        evm_depositor: [0x11; 20],
        evm_recipient: [0x22; 20],
        btc_locker_pubkey: mul_g_ct(bob_internal_sk).to_compressed_bytes(),
        evm_depositor_btc_pubkey: mul_g_ct(alice_btc_sk).to_compressed_bytes(),
        btc_locker_refund_xonly: mul_g_ct(bob_refund_sk).x_only_bytes(),
        btc_refund_dest_address: btc_refund_addr,
        expected_btc_p2tr_address: None,
        adaptor_point_t: t_pt,
        evm_refund_point_r: r_pt,
        t0_unix,
        t1_unix,
        escrow_nonce: 7,
        expected_escrow_code_hash: Some(code_hash),
        observed_evm_state: Some(ObservedEvmEscrowState::clean_immutable(
            42161,
            290_000_001,
            now_unix + 60,
            EvmSwapStage::Ready,
            code_hash,
            true,
        )),
    }
}

fn valid_shielded_vault_input() -> ShieldedVaultPreflightInput {
    let holder_pk = test_tx_sk(b"pf-vault-holder").compressed_pubkey();
    let op1 = test_tx_sk(b"pf-vault-op1").compressed_pubkey();
    let op2 = test_tx_sk(b"pf-vault-op2").compressed_pubkey();
    let op3 = test_tx_sk(b"pf-vault-op3").compressed_pubkey();
    let exit_preimage = sha256(b"pf-vault-exit-preimage");
    let vault = VaultDescriptor::new(
        VaultOuterForm::P2wsh,
        1_000_000,
        holder_pk,
        [op1, op2, op3],
        890_000,
        sha256(&exit_preimage),
    )
    .expect("valid vault");
    let spk = vault.script_pubkey().expect("script_pubkey");
    let ws = vault.witness_script();
    let note_comm = test_tx_sk(b"pf-vault-note-comm").compressed_pubkey();

    ShieldedVaultPreflightInput {
        denomination_sats: 1_000_000,
        holder_pubkey: holder_pk,
        operator_pubkeys: [op1, op2, op3],
        funding_height: 890_000,
        vault_outpoint: VaultOutpoint {
            tx_hash: sha256(b"pf-vault-funding-tx"),
            vout: 0,
        },
        note_commitment: note_comm,
        exit_preimage,
        presented_script_pubkey: spk,
        revealed_witness_script: ws,
        exit_fee_rate_sat_per_vb: 25,
    }
}

#[test]
fn test_btc_msc_preflight_happy_and_adversarial_matrix() {
    // 1. Happy path
    let good = valid_btc_msc_input();
    let receipt = verify_btc_msc_preflight(&good);
    assert!(
        !receipt.verdict_safe_to_sign,
        "hybrid BTC-MSC T/H binding must fail closed:\n{}",
        receipt.render_human()
    );
    assert!(receipt
        .failed_checks()
        .iter()
        .any(|c| c.id == "cross_leg_th_correspondence"));
    assert!(receipt.render_json().contains(r#""verdict": "REFUSE_TO_SIGN""#));

    // 2. Cross-network mixing (Mainnet BTC + Testnet Omni) -> REFUSE
    let mut mixed = good.clone();
    mixed.omni_network = WireNetwork::Testnet;
    mixed.swap_id = mastercoin_swap::safety_receipt::compute_btc_msc_swap_id(&mixed);
    let r = verify_btc_msc_preflight(&mixed);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "network_parity"));

    // 3. Symmetric Taproot rogue-key collapse (T = -2 * P_maker) -> REFUSE
    let mut rogue = good.clone();
    let p_maker = AffinePoint::lift_x(&good.btc_maker_internal_xonly).unwrap();
    rogue.adaptor_point_t = point_add(p_maker, p_maker).neg();
    let r = verify_btc_msc_preflight(&rogue);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "rogue_key_collapse_guard"));

    // 3b. Single-party key-doubling rogue key (P_maker.x == T.x => 2*P != P) -> REFUSE
    let mut doubled = good.clone();
    doubled.adaptor_point_t = p_maker;
    let r = verify_btc_msc_preflight(&doubled);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "rogue_key_collapse_guard"));

    // 3c. Non-mainnet Bech32m mixing (Signet BTC with Regtest bcrt1p... refund address) -> REFUSE
    let mut signet_regtest = good.clone();
    signet_regtest.btc_network = TaprootNetwork::Signet;
    signet_regtest.omni_network = WireNetwork::Testnet;
    signet_regtest.btc_refund_dest_address = Address {
        network: WireNetwork::Regtest,
        kind: AddressKind::P2tr(good.btc_maker_refund_xonly),
    }
    .encode();
    let r = verify_btc_msc_preflight(&signet_regtest);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "omni_and_btc_destinations_safe"));

    // 4. Duplicate Omni keys (taker == maker) -> REFUSE
    let mut dup = good.clone();
    dup.omni_taker_pubkey = dup.omni_maker_pubkey;
    let r = verify_btc_msc_preflight(&dup);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "pubkeys_on_curve_and_distinct"));

    // 5. Exodus trap destination -> REFUSE
    let mut exodus = good.clone();
    exodus.omni_claim_dest_address = EXODUS_ADDRESS.to_string();
    let r = verify_btc_msc_preflight(&exodus);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "omni_and_btc_destinations_safe"));

    // 6. Mainnet SegWit/Taproot witness destination on Omni leg -> REFUSE
    let mut witness_omni = good.clone();
    witness_omni.omni_claim_dest_address = good.btc_refund_dest_address.clone(); // bc1p...
    let r = verify_btc_msc_preflight(&witness_omni);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "omni_and_btc_destinations_safe"));

    // 7. Unix timestamp instead of block height for Omni CLTV -> REFUSE
    let mut ts_cltv = good.clone();
    ts_cltv.omni_refund_locktime = 1_800_000_000;
    let r = verify_btc_msc_preflight(&ts_cltv);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "omni_p2sh_htlc_absolute_cltv"));

    // 8. BTC CSV must outlast the Omni claim window (t is revealed on Omni) -> REFUSE
    let mut inv_tl = good.clone();
    inv_tl.omni_refund_locktime = good.current_btc_height + 96; // csv 72 < 96 + 12
    let r = verify_btc_msc_preflight(&inv_tl);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "timelock_ordering_safety_margin"));

    // 9. Presented mismatched BTC P2TR lock address -> REFUSE
    let mut bad_addr = good.clone();
    bad_addr.expected_btc_p2tr_address = Some(good.btc_refund_dest_address.clone());
    let r = verify_btc_msc_preflight(&bad_addr);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "taproot_descriptor_and_csv"));
}

#[test]
fn test_btc_usdt_arbitrum_preflight_happy_and_adversarial_matrix() {
    let code = b"\x60\x80\x60\x40\x52MastercoinXmrEvmSwap:v1:audited";
    let code_hash = keccak256(code);
    let good = valid_btc_usdt_arb_input(code_hash);

    // 1. Happy path
    let receipt = verify_btc_usdt_arb_preflight_at_time(&good, 1_800_000_000);
    assert!(
        receipt.verdict_safe_to_sign,
        "valid BTC<->Arbitrum USDT swap must pass:\n{}",
        receipt.render_human()
    );
    assert!(receipt.external_risks.iter().any(|s| s.contains("Tether")));
    assert!(receipt.external_risks.iter().any(|s| s.contains("Arbitrum")));

    // 2. CRITICAL: Stage.Pending before t0 (early-abort theft) -> REFUSE
    let mut early_abort = good.clone();
    early_abort.observed_evm_state.as_mut().unwrap().stage = EvmSwapStage::Pending;
    early_abort.observed_evm_state.as_mut().unwrap().finalized_block_timestamp = good.t0_unix - 1;
    let r = verify_btc_usdt_arb_preflight_at_time(&early_abort, 1_800_000_000);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "early_abort_pending_closure"));

    // 2b. Stage.Pending AT or AFTER t0 is irrevocable -> SAFE
    let mut after_t0 = good.clone();
    after_t0.observed_evm_state.as_mut().unwrap().stage = EvmSwapStage::Pending;
    after_t0.observed_evm_state.as_mut().unwrap().finalized_block_timestamp = good.t0_unix;
    assert!(verify_btc_usdt_arb_preflight_at_time(&after_t0, good.t0_unix).verdict_safe_to_sign);

    // 3. Unlimited ERC-20 approve (u128::MAX) -> REFUSE
    let mut unlim = good.clone();
    unlim.planned_erc20_approve_amount = u128::MAX;
    let r = verify_btc_usdt_arb_preflight_at_time(&unlim, 1_800_000_000);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "amounts_and_exact_approve_cap"));

    // 4. Cross-network mixing (Mainnet BTC + Arbitrum Sepolia 421614) -> REFUSE
    let mut mixed = good.clone();
    mixed.evm_chain_id = 421614;
    let r = verify_btc_usdt_arb_preflight_at_time(&mixed, 1_800_000_000);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "network_parity"));

    // 5. Insufficient Arbitrum 24h L1 force-inclusion margin (26h window for 72-block BTC CSV) -> REFUSE
    let mut short_t1 = good.clone();
    short_t1.t1_unix = good.t0_unix + 93_600; // only 26h total instead of 38h
    let r = verify_btc_usdt_arb_preflight_at_time(&short_t1, 1_800_000_000);
    assert!(!r.verdict_safe_to_sign);
    assert!(r
        .failed_checks()
        .iter()
        .any(|c| c.id == "arbitrum_force_inclusion_timelock_margin"));

    // 6. Mismatched proxy/fake escrow bytecode hash -> REFUSE
    let mut proxy_code = good.clone();
    proxy_code.observed_evm_state.as_mut().unwrap().escrow_runtime_code_hash = [0x99; 32];
    let r = verify_btc_usdt_arb_preflight_at_time(&proxy_code, 1_800_000_000);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "immutable_escrow_bytecode_pin"));

    // 7. Empty escrow bytecode (EOA / undeployed) -> REFUSE
    let mut empty_code = good.clone();
    empty_code.observed_evm_state.as_mut().unwrap().escrow_code_non_empty = false;
    let r = verify_btc_usdt_arb_preflight_at_time(&empty_code, 1_800_000_000);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "immutable_escrow_bytecode_pin"));

    // 8. Unpinned unknown mainnet ERC-20 token -> REFUSE
    let mut fake_token = good.clone();
    fake_token.evm_asset = [0x42; 20];
    let r = verify_btc_usdt_arb_preflight_at_time(&fake_token, 1_800_000_000);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "canonical_asset_and_addresses"));

    // 9. P1: Missing observed on-chain EVM state -> REFUSE_TO_SIGN (never silent SAFE_TO_SIGN!)
    let mut no_obs = good.clone();
    no_obs.observed_evm_state = None;
    let r = verify_btc_usdt_arb_preflight_at_time(&no_obs, 1_800_000_000);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "observed_evm_escrow_required"));

    // 10. P1: Single-party key-doubling (P_locker.x == T.x) -> REFUSE
    let mut doubled = good.clone();
    let bob_x: [u8; 32] = good.btc_locker_pubkey[1..33].try_into().unwrap();
    doubled.adaptor_point_t = AffinePoint::lift_x(&bob_x).unwrap();
    let r = verify_btc_usdt_arb_preflight_at_time(&doubled, 1_800_000_000);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "commitments_and_rogue_key_guard"));
}

#[test]
fn test_shielded_vault_preflight_happy_and_adversarial_matrix() {
    // 1. Happy path
    let good = valid_shielded_vault_input();
    let receipt = verify_shielded_vault_preflight(&good);
    assert!(
        receipt.verdict_safe_to_sign,
        "valid #306 vault must pass:\n{}",
        receipt.render_human()
    );
    assert!(receipt.unilateral_exit_summary.contains("CPFP anchor"));

    // 2. Tampered witness script (e.g., operator-only backdoor) -> REFUSE
    let mut tampered = good.clone();
    tampered.revealed_witness_script[0] ^= 0x01;
    let r = verify_shielded_vault_preflight(&tampered);
    assert!(!r.verdict_safe_to_sign);
    assert!(r
        .failed_checks()
        .iter()
        .any(|c| c.id == "wallet_verify_vault_no_operator_only_path"));

    // 3. Degenerate quorum (holder == operator[0]) -> REFUSE
    let mut degen = good.clone();
    degen.operator_pubkeys[0] = degen.holder_pubkey;
    let r = verify_shielded_vault_preflight(&degen);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "canonical_vault_descriptor"));

    // 4. Non-canonical denomination -> REFUSE
    let mut bad_denom = good.clone();
    bad_denom.denomination_sats = 123_456;
    let r = verify_shielded_vault_preflight(&bad_denom);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "canonical_vault_descriptor"));

    // 5. Extreme exit fee rate draining vault payout to zero -> REFUSE
    let mut fee_drain = good.clone();
    fee_drain.exit_fee_rate_sat_per_vb = 10_000;
    let r = verify_shielded_vault_preflight(&fee_drain);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "unilateral_cltv_exit_tx_verified"));
}

#[test]
fn test_mastercoin_preflight_cli_live_rpc_and_exit_codes() {
    let code = b"\x60\x80\x60\x40\x52MastercoinXmrEvmSwap:v1:live-mock";
    let code_hash = keccak256(code);
    let now_unix = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let t0_unix = now_unix + 2_700;
    let t1_unix = t0_unix + 72 * 600 + 93_600;

    // Spawn minimal live mock Arbitrum JSON-RPC returning Stage.Ready + exact runtime bytecode
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock rpc");
    let addr = listener.local_addr().unwrap().to_string();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();
    let stage_byte = Arc::new(std::sync::atomic::AtomicU8::new(2)); // 2 = Ready
    let stage_bg = stage_byte.clone();
    let sel_swaps = hex::encode(&abi_selector("swaps(bytes32)"));
    let sel_decimals = hex::encode(&abi_selector("decimals()"));
    let sel_balance_of = hex::encode(&abi_selector("balanceOf(address)"));
    let code_hex = hex::encode(code);

    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut data = Vec::with_capacity(1024);
                    let mut buf = [0u8; 8192];
                    let deadline = std::time::Instant::now() + Duration::from_secs(2);
                    while std::time::Instant::now() < deadline {
                        match stream.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                data.extend_from_slice(&buf[..n]);
                                if let Some(hdr_end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                                    let hdrs = String::from_utf8_lossy(&data[..hdr_end]);
                                    let content_len = hdrs
                                        .lines()
                                        .find_map(|l| {
                                            let (k, v) = l.split_once(':')?;
                                            k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
                                        })
                                        .unwrap_or(0);
                                    if data.len() >= hdr_end + 4 + content_len {
                                        break;
                                    }
                                }
                            }
                            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::Interrupted => {
                                thread::sleep(Duration::from_millis(1));
                            }
                            Err(_) => break,
                        }
                    }
                    let req = String::from_utf8_lossy(&data).to_string();
                    let body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                    let resp_body = if body.contains(r#""method":"eth_chainId""#) {
                        r#"{"jsonrpc":"2.0","id":1,"result":"0xa4b1"}"#.to_string()
                    } else if body.contains(r#""method":"eth_getBlockByNumber""#) {
                        format!(
                            r#"{{"jsonrpc":"2.0","id":1,"result":{{"number":"0x11491200","timestamp":"0x{:x}"}}}}"#,
                            now_unix + 60
                        )
                    } else if body.contains(r#""method":"eth_getCode""#) {
                        format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{code_hex}"}}"#)
                    } else if body.contains(r#""method":"eth_call""#) && body.contains(&sel_swaps) {
                        let mut w = [0u8; 32];
                        w[31] = stage_bg.load(Ordering::Relaxed);
                        format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#, hex::encode(&w))
                    } else if body.contains(r#""method":"eth_call""#) && body.contains(&sel_decimals) {
                        let mut w = [0u8; 32];
                        w[31] = 6;
                        format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#, hex::encode(&w))
                    } else if body.contains(r#""method":"eth_call""#) && body.contains(&sel_balance_of) {
                        let mut w = [0u8; 32];
                        w[16..32].copy_from_slice(&150_000_000u128.to_be_bytes());
                        format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#, hex::encode(&w))
                    } else {
                        let w = [0u8; 32];
                        format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#, hex::encode(&w))
                    };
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

    let bob_internal_pk = mul_g_ct(Scalar::from_u64(0x1111)).to_compressed_bytes();
    let alice_btc_pk = mul_g_ct(Scalar::from_u64(0x1112)).to_compressed_bytes();
    let bob_refund_x = mul_g_ct(Scalar::from_u64(0x2222)).x_only_bytes();
    let btc_refund_addr = Address {
        network: WireNetwork::Mainnet,
        kind: AddressKind::P2tr(bob_refund_x),
    }
    .encode();
    let t_pt = mul_g_ct(Scalar::from_u64(0x3333));
    let r_pt = mul_g_ct(Scalar::from_u64(0x4444));
    let depositor = commitment_from_secp_point(mul_g_ct(Scalar::from_u64(0x5555))).unwrap();
    let recipient = commitment_from_secp_point(mul_g_ct(Scalar::from_u64(0x6666))).unwrap();

    // Verify fetch_live_evm_escrow_state directly
    let live_obs = fetch_live_evm_escrow_state(
        &format!("http://{addr}"),
        None,
        42161,
        &[0xEE; 20],
        &[0xAA; 32],
    )
    .expect("live mock fetch");
    assert_eq!(live_obs.stage, EvmSwapStage::Ready);
    assert_eq!(live_obs.escrow_runtime_code_hash, code_hash);

    let bin = env!("CARGO_BIN_EXE_mastercoin-preflight");

    // 1. CLI `btc-usdt-arb` against live mock RPC (Stage.Ready + pinned code hash) -> EXIT 0 (SAFE_TO_SIGN)
    let ok_out = Command::new(bin)
        .args([
            "btc-usdt-arb",
            "--btc-network",
            "mainnet",
            "--chain-id",
            "42161",
            "--asset",
            "usdt",
            "--escrow",
            "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            "--btc-sats",
            "150000",
            "--evm-amount",
            "150000000",
            "--approve-amount",
            "150000000",
            "--csv-blocks",
            "72",
            "--depositor",
            &format!("0x{}", hex::encode(&depositor)),
            "--recipient",
            &format!("0x{}", hex::encode(&recipient)),
            "--btc-locker-pubkey",
            &hex::encode(&bob_internal_pk),
            "--evm-depositor-btc-pubkey",
            &hex::encode(&alice_btc_pk),
            "--btc-refund-xonly",
            &hex::encode(&bob_refund_x),
            "--btc-refund-dest",
            &btc_refund_addr,
            "--adaptor-point",
            &hex::encode(&t_pt.to_compressed_bytes()),
            "--evm-refund-point",
            &hex::encode(&r_pt.to_compressed_bytes()),
            "--t0-unix",
            &t0_unix.to_string(),
            "--t1-unix",
            &t1_unix.to_string(),
            "--expected-code-hash",
            &hex::encode(&code_hash),
            "--evm-rpc",
            &format!("http://{addr}"),
            "--json",
        ])
        .output()
        .expect("run mastercoin-preflight btc-usdt-arb");
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "expected exit 0 SAFE_TO_SIGN, stdout={}, stderr={}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert!(String::from_utf8_lossy(&ok_out.stdout).contains(r#""verdict": "SAFE_TO_SIGN""#));

    // 2. Flip live mock escrow back to Stage.Pending (< t0!) -> CLI MUST EXIT 2 (REFUSE_TO_SIGN)!
    stage_byte.store(1, Ordering::Relaxed);
    let fail_out = Command::new(bin)
        .args([
            "btc-usdt-arb",
            "--btc-network",
            "mainnet",
            "--chain-id",
            "42161",
            "--asset",
            "usdt",
            "--escrow",
            "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            "--btc-sats",
            "150000",
            "--evm-amount",
            "150000000",
            "--approve-amount",
            "150000000",
            "--csv-blocks",
            "72",
            "--depositor",
            &format!("0x{}", hex::encode(&depositor)),
            "--recipient",
            &format!("0x{}", hex::encode(&recipient)),
            "--btc-locker-pubkey",
            &hex::encode(&bob_internal_pk),
            "--evm-depositor-btc-pubkey",
            &hex::encode(&alice_btc_pk),
            "--btc-refund-xonly",
            &hex::encode(&bob_refund_x),
            "--btc-refund-dest",
            &btc_refund_addr,
            "--adaptor-point",
            &hex::encode(&t_pt.to_compressed_bytes()),
            "--evm-refund-point",
            &hex::encode(&r_pt.to_compressed_bytes()),
            "--t0-unix",
            &t0_unix.to_string(),
            "--t1-unix",
            &t1_unix.to_string(),
            "--expected-code-hash",
            &hex::encode(&code_hash),
            "--evm-rpc",
            &format!("http://{addr}"),
            "--json",
        ])
        .output()
        .expect("run mastercoin-preflight btc-usdt-arb pending");
    assert_eq!(
        fail_out.status.code(),
        Some(2),
        "Stage.Pending before t0 MUST exit 2 REFUSE_TO_SIGN"
    );
    let fail_stdout = String::from_utf8_lossy(&fail_out.stdout);
    assert!(fail_stdout.contains(r#""verdict": "REFUSE_TO_SIGN""#));
    assert!(fail_stdout.contains("early_abort_pending_closure"));

    // 2b. P1: Offline CLI `--observed-stage ready` WITHOUT `--observed-code-hash` MUST fail closed (exit 1)!
    let taut_out = Command::new(bin)
        .args([
            "btc-usdt-arb",
            "--btc-network",
            "mainnet",
            "--chain-id",
            "42161",
            "--asset",
            "usdt",
            "--escrow",
            "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            "--btc-sats",
            "150000",
            "--evm-amount",
            "150000000",
            "--approve-amount",
            "150000000",
            "--csv-blocks",
            "72",
            "--depositor",
            &format!("0x{}", hex::encode(&depositor)),
            "--recipient",
            &format!("0x{}", hex::encode(&recipient)),
            "--btc-locker-pubkey",
            &hex::encode(&bob_internal_pk),
            "--evm-depositor-btc-pubkey",
            &hex::encode(&alice_btc_pk),
            "--btc-refund-xonly",
            &hex::encode(&bob_refund_x),
            "--btc-refund-dest",
            &btc_refund_addr,
            "--adaptor-point",
            &hex::encode(&t_pt.to_compressed_bytes()),
            "--evm-refund-point",
            &hex::encode(&r_pt.to_compressed_bytes()),
            "--t0-unix",
            &t0_unix.to_string(),
            "--t1-unix",
            &t1_unix.to_string(),
            "--expected-code-hash",
            &hex::encode(&code_hash),
            "--observed-stage",
            "ready",
            "--json",
        ])
        .output()
        .expect("run mastercoin-preflight tautology check");
    assert_eq!(
        taut_out.status.code(),
        Some(1),
        "omitting --observed-code-hash with --observed-stage must error, got stdout={}, stderr={}",
        String::from_utf8_lossy(&taut_out.stdout),
        String::from_utf8_lossy(&taut_out.stderr)
    );
    assert!(String::from_utf8_lossy(&taut_out.stderr).contains("--observed-code-hash"));

    // 2c. P1: Mainnet CLI with `--expected-code-hash` and NO `--evm-rpc` / `--observed-stage` MUST exit 2!
    let no_rpc_out = Command::new(bin)
        .args([
            "btc-usdt-arb",
            "--btc-network",
            "mainnet",
            "--chain-id",
            "42161",
            "--asset",
            "usdt",
            "--escrow",
            "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            "--btc-sats",
            "150000",
            "--evm-amount",
            "150000000",
            "--approve-amount",
            "150000000",
            "--csv-blocks",
            "72",
            "--depositor",
            &format!("0x{}", hex::encode(&depositor)),
            "--recipient",
            &format!("0x{}", hex::encode(&recipient)),
            "--btc-locker-pubkey",
            &hex::encode(&bob_internal_pk),
            "--evm-depositor-btc-pubkey",
            &hex::encode(&alice_btc_pk),
            "--btc-refund-xonly",
            &hex::encode(&bob_refund_x),
            "--btc-refund-dest",
            &btc_refund_addr,
            "--adaptor-point",
            &hex::encode(&t_pt.to_compressed_bytes()),
            "--evm-refund-point",
            &hex::encode(&r_pt.to_compressed_bytes()),
            "--t0-unix",
            &t0_unix.to_string(),
            "--t1-unix",
            &t1_unix.to_string(),
            "--expected-code-hash",
            &hex::encode(&code_hash),
            "--json",
        ])
        .output()
        .expect("run mastercoin-preflight without observed state");
    assert_eq!(no_rpc_out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&no_rpc_out.stdout).contains("observed_evm_escrow_required"));

    // 3. CLI `btc-msc` always refuses unproven T/H (EXIT 2)
    let msc = valid_btc_msc_input();
    let msc_ok = Command::new(bin)
        .args([
            "btc-msc",
            "--current-btc-height",
            &msc.current_btc_height.to_string(),
            "--btc-sats",
            &msc.btc_amount_sats.to_string(),
            "--btc-fee-sats",
            &msc.btc_fee_sats.to_string(),
            "--btc-csv-blocks",
            &msc.btc_csv_blocks.to_string(),
            "--btc-maker-internal-xonly",
            &hex::encode(&msc.btc_maker_internal_xonly),
            "--btc-maker-refund-xonly",
            &hex::encode(&msc.btc_maker_refund_xonly),
            "--adaptor-point",
            &hex::encode(&msc.adaptor_point_t.to_compressed_bytes()),
            "--swap-id",
            &hex::encode(&msc.swap_id),
            "--adaptor-presig-r",
            &hex::encode(&msc.adaptor_presig.as_ref().unwrap().r_compressed),
            "--adaptor-presig-s",
            &hex::encode(&msc.adaptor_presig.as_ref().unwrap().s_hat),
            "--adaptor-negated-t",
            if msc.adaptor_presig.as_ref().unwrap().negated_t {
                "1"
            } else {
                "0"
            },
            "--btc-claim-sighash",
            &hex::encode(&msc.btc_claim_sighash.unwrap()),
            "--btc-funding-confirmations",
            "0",
            "--btc-refund-dest",
            &msc.btc_refund_dest_address,
            "--omni-amount",
            &msc.omni_property_amount.to_string(),
            "--omni-carrier-sats",
            &msc.omni_funding_btc_sats.to_string(),
            "--omni-fee-sats",
            &msc.omni_fee_sats.to_string(),
            "--omni-taker-pubkey",
            &hex::encode(&msc.omni_taker_pubkey),
            "--omni-maker-pubkey",
            &hex::encode(&msc.omni_maker_pubkey),
            "--omni-preimage-hash",
            &hex::encode(&msc.omni_preimage_hash),
            "--omni-refund-locktime",
            &msc.omni_refund_locktime.to_string(),
            "--omni-claim-dest",
            &msc.omni_claim_dest_address,
            "--omni-refund-dest",
            &msc.omni_refund_dest_address,
        ])
        .output()
        .expect("run mastercoin-preflight btc-msc");
    assert_eq!(
        msc_ok.status.code(),
        Some(2),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&msc_ok.stdout),
        String::from_utf8_lossy(&msc_ok.stderr)
    );
    assert!(String::from_utf8_lossy(&msc_ok.stdout).contains("cross_leg_th_correspondence"));

    // 3b. CLI refuses raw adaptor secrets, missing confirmations, mismatched swap_id
    let secret_rejected = Command::new(bin)
        .args([
            "btc-msc",
            "--adaptor-htlc-witness",
            &"11".repeat(32),
        ])
        .output()
        .expect("raw secret flag");
    assert_eq!(secret_rejected.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&secret_rejected.stderr).contains("raw adaptor secret"));

    let missing_confs = Command::new(bin)
        .args([
            "btc-msc",
            "--current-btc-height",
            &msc.current_btc_height.to_string(),
            "--btc-sats",
            &msc.btc_amount_sats.to_string(),
            "--btc-csv-blocks",
            &msc.btc_csv_blocks.to_string(),
            "--btc-maker-internal-xonly",
            &hex::encode(&msc.btc_maker_internal_xonly),
            "--btc-maker-refund-xonly",
            &hex::encode(&msc.btc_maker_refund_xonly),
            "--adaptor-point",
            &hex::encode(&msc.adaptor_point_t.to_compressed_bytes()),
            "--swap-id",
            &hex::encode(&msc.swap_id),
            "--btc-refund-dest",
            &msc.btc_refund_dest_address,
            "--omni-amount",
            &msc.omni_property_amount.to_string(),
            "--omni-taker-pubkey",
            &hex::encode(&msc.omni_taker_pubkey),
            "--omni-maker-pubkey",
            &hex::encode(&msc.omni_maker_pubkey),
            "--omni-preimage-hash",
            &hex::encode(&msc.omni_preimage_hash),
            "--omni-refund-locktime",
            &msc.omni_refund_locktime.to_string(),
            "--omni-claim-dest",
            &msc.omni_claim_dest_address,
            "--omni-refund-dest",
            &msc.omni_refund_dest_address,
        ])
        .output()
        .expect("missing confirmations");
    assert_eq!(missing_confs.status.code(), Some(1));

    let mut bad_id = msc.clone();
    bad_id.swap_id = sha256(b"cli-wrong-swap-id");
    let mismatch = Command::new(bin)
        .args([
            "btc-msc",
            "--current-btc-height",
            &bad_id.current_btc_height.to_string(),
            "--btc-sats",
            &bad_id.btc_amount_sats.to_string(),
            "--btc-fee-sats",
            &bad_id.btc_fee_sats.to_string(),
            "--btc-csv-blocks",
            &bad_id.btc_csv_blocks.to_string(),
            "--btc-maker-internal-xonly",
            &hex::encode(&bad_id.btc_maker_internal_xonly),
            "--btc-maker-refund-xonly",
            &hex::encode(&bad_id.btc_maker_refund_xonly),
            "--adaptor-point",
            &hex::encode(&bad_id.adaptor_point_t.to_compressed_bytes()),
            "--swap-id",
            &hex::encode(&bad_id.swap_id),
            "--adaptor-presig-r",
            &hex::encode(&bad_id.adaptor_presig.as_ref().unwrap().r_compressed),
            "--adaptor-presig-s",
            &hex::encode(&bad_id.adaptor_presig.as_ref().unwrap().s_hat),
            "--adaptor-negated-t",
            if bad_id.adaptor_presig.as_ref().unwrap().negated_t {
                "1"
            } else {
                "0"
            },
            "--btc-claim-sighash",
            &hex::encode(&bad_id.btc_claim_sighash.unwrap()),
            "--btc-funding-confirmations",
            "0",
            "--btc-refund-dest",
            &bad_id.btc_refund_dest_address,
            "--omni-amount",
            &bad_id.omni_property_amount.to_string(),
            "--omni-carrier-sats",
            &bad_id.omni_funding_btc_sats.to_string(),
            "--omni-fee-sats",
            &bad_id.omni_fee_sats.to_string(),
            "--omni-taker-pubkey",
            &hex::encode(&bad_id.omni_taker_pubkey),
            "--omni-maker-pubkey",
            &hex::encode(&bad_id.omni_maker_pubkey),
            "--omni-preimage-hash",
            &hex::encode(&bad_id.omni_preimage_hash),
            "--omni-refund-locktime",
            &bad_id.omni_refund_locktime.to_string(),
            "--omni-claim-dest",
            &bad_id.omni_claim_dest_address,
            "--omni-refund-dest",
            &bad_id.omni_refund_dest_address,
        ])
        .output()
        .expect("mismatched swap_id");
    assert_eq!(mismatch.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&mismatch.stdout).contains("REFUSE"));

    // 4. CLI `shielded-vault` happy path (EXIT 0)
    let v = valid_shielded_vault_input();
    let v_ok = Command::new(bin)
        .args([
            "shielded-vault",
            "--denomination-sats",
            &v.denomination_sats.to_string(),
            "--holder-pubkey",
            &hex::encode(&v.holder_pubkey),
            "--op1-pubkey",
            &hex::encode(&v.operator_pubkeys[0]),
            "--op2-pubkey",
            &hex::encode(&v.operator_pubkeys[1]),
            "--op3-pubkey",
            &hex::encode(&v.operator_pubkeys[2]),
            "--funding-height",
            &v.funding_height.to_string(),
            "--vault-txid",
            &hex::encode(&v.vault_outpoint.tx_hash),
            "--note-commitment",
            &hex::encode(&v.note_commitment),
            "--exit-preimage",
            &hex::encode(&v.exit_preimage),
            "--script-pubkey",
            &hex::encode(&v.presented_script_pubkey),
            "--witness-script",
            &hex::encode(&v.revealed_witness_script),
            "--json",
        ])
        .output()
        .expect("run mastercoin-preflight shielded-vault");
    assert_eq!(v_ok.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&v_ok.stdout).contains(r#""verdict": "SAFE_TO_SIGN""#));

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[test]
fn test_preflight_cli_rejects_malformed_flags_without_echoing_secrets() {
    let bin = env!("CARGO_BIN_EXE_mastercoin-preflight");
    let secret = "aa".repeat(32);

    let cases: &[(&str, &[&str], &str)] = &[
        ("btc-msc", &["btc-msc", "--not-a-flag", "1"], "unknown flag"),
        (
            "btc-usdt-arb",
            &["btc-usdt-arb", "--btc-sats", "1", "--btc-sats", "2"],
            "duplicate flag",
        ),
        (
            "shielded-vault",
            &["shielded-vault", "--denomination-sats"],
            "missing value",
        ),
        (
            "btc-msc",
            &["btc-msc", "--btc-sats=1000"],
            "unsupported --flag=value",
        ),
    ];
    for (label, args, needle) in cases {
        let out = Command::new(bin).args(*args).output().expect(label);
        assert_ne!(out.status.code(), Some(0), "{label} must fail: {:?}", out);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(needle), "{label} stderr={stderr}");
    }

    for flag in [
        "--adaptor-htlc-witness",
        "--adaptor-secret",
        "--htlc-preimage",
        "--raw-secret",
    ] {
        let eq = format!("{flag}={secret}");
        let out = Command::new(bin)
            .args(["btc-msc", &eq])
            .output()
            .expect("secret equals form");
        assert_eq!(out.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("raw adaptor secret"), "{stderr}");
        assert!(!stderr.contains(&secret), "secret value leaked: {stderr}");
        assert!(!String::from_utf8_lossy(&out.stdout).contains(&secret));
    }

    let swallowed = Command::new(bin)
        .args([
            "btc-usdt-arb",
            "--expected-btc-p2tr",
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
            "--socks5",
            "--expected-btc-p2tr",
            "--json",
        ])
        .output()
        .expect("swallowed security pin");
    assert_eq!(swallowed.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&swallowed.stderr);
    assert!(stderr.contains("missing value for --socks5"), "{stderr}");
    assert!(!String::from_utf8_lossy(&swallowed.stdout).contains("SAFE_TO_SIGN"));

    let positional = "deadbeefcafebabe0123456789abcdefdeadbeefcafebabe0123456789abcdef";
    let echoed = Command::new(bin)
        .args(["btc-msc", positional])
        .output()
        .expect("positional secret");
    assert_eq!(echoed.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&echoed.stderr);
    assert!(stderr.contains("unexpected positional argument"), "{stderr}");
    assert!(!stderr.contains(positional), "positional value leaked: {stderr}");

    let b64 = "dGVzdHNlY3JldGtleWZvcnByZWZsaWdodGF1ZGl0MTI=";
    let b64_out = Command::new(bin)
        .args(["btc-msc", b64])
        .output()
        .expect("base64 positional");
    assert_eq!(b64_out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&b64_out.stderr);
    assert!(stderr.contains("unexpected positional argument"), "{stderr}");
    assert!(!stderr.contains("dGVzdHNlY3JldGtleWZvcnByZWZsaWdodGF1ZGl0MTI"), "{stderr}");

    let pre = Command::new(bin)
        .args([
            &format!("--adaptor-secret={secret}"),
            "btc-msc",
        ])
        .output()
        .expect("pre-subcommand secret");
    assert_eq!(pre.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&pre.stderr);
    assert!(stderr.contains("raw adaptor secret"), "{stderr}");
    assert!(!stderr.contains(&secret), "pre-subcommand secret leaked: {stderr}");
}

// Regression tests for PR #1049 Grok FAIL 1-3 (BTC-EVM receipt / preflight clock).
#[test]
fn test_btc_usdt_arb_preflight_rejects_fake_rpc_and_future_clocks() {
    let code_hash = keccak256(b"\x60\x80\x60\x40\x52MastercoinXmrEvmSwap:v1:clock");
    let good = valid_btc_usdt_arb_input(code_hash);
    let base_now = 1_800_000_000u64;
    let stalled_ts = base_now - 1_860;

    // RPC-copied clock: caller sets now_unix == stalled finalized ts so stall age is 0.
    let mut rpc_copied = good.clone();
    rpc_copied.observed_evm_state.as_mut().unwrap().finalized_block_timestamp = stalled_ts;
    rpc_copied.observed_evm_state.as_mut().unwrap().stage = EvmSwapStage::Ready;
    let r = verify_btc_usdt_arb_preflight_at_time(&rpc_copied, base_now);
    assert!(!r.verdict_safe_to_sign, "RPC-copied clock must not hide stall:\n{}", r.render_human());
    assert!(r.failed_checks().iter().any(|c| c.id == "l2_sequencer_freshness" || c.id == "local_clock_plausible"), "{}", r.render_human());

    // Zero clock.
    let mut zero = good.clone();
    zero.observed_evm_state.as_mut().unwrap().finalized_block_timestamp = stalled_ts;
    zero.observed_evm_state.as_mut().unwrap().stage = EvmSwapStage::Ready;
    let r = verify_btc_usdt_arb_preflight_at_time(&zero, 0);
    assert!(!r.verdict_safe_to_sign, "now_unix=0 must refuse:\n{}", r.render_human());
    assert!(r.failed_checks().iter().any(|c| c.id == "l2_sequencer_freshness" || c.id == "local_clock_plausible"), "{}", r.render_human());

    // Honest local now, stalled Ready head (lag 1860 > 1800).
    let mut stalled = good.clone();
    stalled.observed_evm_state.as_mut().unwrap().finalized_block_timestamp = stalled_ts;
    stalled.observed_evm_state.as_mut().unwrap().stage = EvmSwapStage::Ready;
    let r = verify_btc_usdt_arb_preflight_at_time(&stalled, base_now);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "l2_sequencer_freshness"), "{}", r.render_human());

    // Future RPC timestamp: Pending, finalized = now+10000, t0 = now+2700, t1 leaves 38h after finalized.
    let mut future = good.clone();
    future.t0_unix = base_now + 2_700;
    future.t1_unix = base_now + 10_000 + 72 * 600 + 93_600;
    future.observed_evm_state.as_mut().unwrap().stage = EvmSwapStage::Pending;
    future.observed_evm_state.as_mut().unwrap().finalized_block_timestamp = base_now + 10_000;
    let r = verify_btc_usdt_arb_preflight_at_time(&future, base_now);
    assert!(!r.verdict_safe_to_sign, "future RPC ts must refuse:\n{}", r.render_human());
    assert!(r.failed_checks().iter().any(|c| c.id == "l2_sequencer_freshness" || c.id == "early_abort_pending_closure"), "{}", r.render_human());

    // Pending within lead bound but local_now < t0: finalized == t0, local == t0-100.
    let mut pending_early = good.clone();
    pending_early.t0_unix = base_now + 2_700;
    pending_early.t1_unix = pending_early.t0_unix + 72 * 600 + 93_600;
    pending_early.observed_evm_state.as_mut().unwrap().stage = EvmSwapStage::Pending;
    pending_early.observed_evm_state.as_mut().unwrap().finalized_block_timestamp = pending_early.t0_unix;
    let pending_now = pending_early.t0_unix - 100; let r = verify_btc_usdt_arb_preflight_at_time(&pending_early, pending_now);
    assert!(!r.verdict_safe_to_sign, "Pending with local_now < t0 must refuse:\n{}", r.render_human());
    assert!(r.failed_checks().iter().any(|c| c.id == "early_abort_pending_closure"), "{}", r.render_human());

    // Production entry samples SystemTime: stalled/future heads vs real clock refuse, fresh Ready passes.
    let real_now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let mut prod = good.clone(); prod.t0_unix = real_now + 2_700; prod.t1_unix = prod.t0_unix + 72*600 + 93_600;
    prod.observed_evm_state.as_mut().unwrap().stage = EvmSwapStage::Ready;
    prod.observed_evm_state.as_mut().unwrap().finalized_block_timestamp = real_now - 1_860;
    let r = verify_btc_usdt_arb_preflight(&prod); assert!(!r.verdict_safe_to_sign, "{}", r.render_human());
    assert!(r.failed_checks().iter().any(|c| c.id == "l2_sequencer_freshness"));
    prod.observed_evm_state.as_mut().unwrap().finalized_block_timestamp = real_now;
    let r = verify_btc_usdt_arb_preflight(&prod); assert!(r.verdict_safe_to_sign, "{}", r.render_human());
}

fn btc_usdt_cli_args(now_flag: Option<String>, stage: &str, observed_ts: u64, t0: u64, t1: u64, code_hash: [u8; 32]) -> Vec<String> {
    let bob_internal_pk = mul_g_ct(Scalar::from_u64(0x1111)).to_compressed_bytes();
    let alice_btc_pk = mul_g_ct(Scalar::from_u64(0x1112)).to_compressed_bytes();
    let bob_refund_x = mul_g_ct(Scalar::from_u64(0x2222)).x_only_bytes();
    let btc_refund_addr = Address { network: WireNetwork::Mainnet, kind: AddressKind::P2tr(bob_refund_x) }.encode();
    let t_pt = mul_g_ct(Scalar::from_u64(0x3333));
    let r_pt = mul_g_ct(Scalar::from_u64(0x4444));
    let depositor = commitment_from_secp_point(mul_g_ct(Scalar::from_u64(0x5555))).unwrap();
    let recipient = commitment_from_secp_point(mul_g_ct(Scalar::from_u64(0x6666))).unwrap();
    let mut a: Vec<String> = vec![
        "btc-usdt-arb".into(), "--btc-network".into(), "mainnet".into(), "--chain-id".into(), "42161".into(),
        "--asset".into(), "usdt".into(), "--escrow".into(), "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".into(),
        "--btc-sats".into(), "150000".into(), "--evm-amount".into(), "150000000".into(),
        "--approve-amount".into(), "150000000".into(), "--csv-blocks".into(), "72".into(),
        "--depositor".into(), format!("0x{}", hex::encode(&depositor)),
        "--recipient".into(), format!("0x{}", hex::encode(&recipient)),
        "--btc-locker-pubkey".into(), hex::encode(&bob_internal_pk),
        "--evm-depositor-btc-pubkey".into(), hex::encode(&alice_btc_pk),
        "--btc-refund-xonly".into(), hex::encode(&bob_refund_x),
        "--btc-refund-dest".into(), btc_refund_addr,
        "--adaptor-point".into(), hex::encode(&t_pt.to_compressed_bytes()),
        "--evm-refund-point".into(), hex::encode(&r_pt.to_compressed_bytes()),
    ];
    if let Some(n) = now_flag { a.push("--now-unix".into()); a.push(n); }
    a.extend([
        "--t0-unix".into(), t0.to_string(), "--t1-unix".into(), t1.to_string(),
        "--expected-code-hash".into(), hex::encode(&code_hash),
        "--observed-stage".into(), stage.into(),
        "--observed-timestamp".into(), observed_ts.to_string(),
        "--observed-code-hash".into(), hex::encode(&code_hash),
        "--json".into(),
    ]);
    a
}

#[test]
fn test_preflight_cli_btc_usdt_arb_clock_bypasses_refused() {
    let bin = env!("CARGO_BIN_EXE_mastercoin-preflight");
    let code_hash = keccak256(b"\x60\x80\x60\x40\x52MastercoinXmrEvmSwap:v1:cli-clock");
    let base_now = 1_800_000_000u64;
    let stalled_ts = base_now - 1_860;
    let t0 = base_now + 2_700;
    let t1 = t0 + 72 * 600 + 93_600;
    // --now-unix 0 and --now-unix <RPC ts> must never exit 0 / SAFE_TO_SIGN.
    for now_flag in ["0".to_string(), stalled_ts.to_string()] {
        let out = Command::new(bin).args(btc_usdt_cli_args(Some(now_flag.clone()), "ready", stalled_ts, t0, t1, code_hash)).output().expect("run preflight cli");
        assert_ne!(out.status.code(), Some(0), "--now-unix {now_flag} must not SAFE, stdout={}, stderr={}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(!String::from_utf8_lossy(&out.stdout).contains(r#""verdict": "SAFE_TO_SIGN""#));
    }
    // Default CLI (no --now-unix) with future RPC Pending must exit 2.
    let real_now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let fut_ts = real_now + 10_000;
    let ft0 = real_now + 2_700;
    let ft1 = fut_ts + 72 * 600 + 93_600;
    let out = Command::new(bin).args(btc_usdt_cli_args(None, "pending", fut_ts, ft0, ft1, code_hash)).output().expect("run preflight cli future");
    assert_eq!(out.status.code(), Some(2), "future RPC Pending must exit 2, stdout={}, stderr={}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("REFUSE_TO_SIGN"), "{stdout}");
    assert!(stdout.contains("l2_sequencer_freshness") || stdout.contains("early_abort_pending_closure"), "{stdout}");
}
