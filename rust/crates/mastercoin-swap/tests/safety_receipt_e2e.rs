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
    fetch_live_evm_escrow_state, verify_btc_msc_preflight, verify_btc_usdt_arb_preflight,
    verify_shielded_vault_preflight, BtcMscFundingOrder, BtcMscPreflightInput,
    BtcUsdtArbPreflightInput, ObservedEvmEscrowState, SafetyReceipt,
    SettlementReceiptExport, SettlementReceiptInput, SettlementStatus,
    ShieldedVaultPreflightInput, CANONICAL_ARBITRUM_ONE_USDT, SAFETY_RECEIPT_SCHEMA_VERSION,
    SELECTIVE_DISCLOSURE_SCOPE,
};
use mastercoin_swap::secp340::{mul_g_ct, point_add, AffinePoint, Scalar};
use mastercoin_swap::taproot_leg::TaprootNetwork;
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

    BtcMscPreflightInput {
        btc_network: TaprootNetwork::Mainnet,
        omni_network: WireNetwork::Mainnet,
        funding_order: BtcMscFundingOrder::OmniLocksFirst,
        current_btc_height: 890_000,
        btc_amount_sats: 200_000,
        btc_fee_sats: 1_500,
        btc_csv_blocks: 72,
        btc_maker_internal_xonly: mul_g_ct(maker_btc_internal_sk).x_only_bytes(),
        btc_maker_refund_xonly: mul_g_ct(maker_btc_refund_sk).x_only_bytes(),
        adaptor_point_t: mul_g_ct(adaptor_sk),
        btc_refund_dest_address: btc_refund_addr,
        expected_btc_p2tr_address: None,
        omni_property_id: 1, // MSC
        omni_property_amount: 100_000_000,
        omni_funding_btc_sats: 10_000,
        omni_fee_sats: 1_500,
        omni_taker_pubkey: omni_taker_sk.compressed_pubkey(),
        omni_maker_pubkey: omni_maker_sk.compressed_pubkey(),
        omni_preimage_hash: sha256(b"pf-htlc-preimage"),
        omni_refund_locktime: 890_000 + 96, // 96 blocks > 72 + 12 safety margin
        omni_claim_dest_address: omni_claim_addr,
        omni_refund_dest_address: omni_refund_addr,
        expected_omni_p2sh_address: None,
    }
}

fn valid_btc_usdt_arb_input(code_hash: [u8; 32]) -> BtcUsdtArbPreflightInput {
    let now_unix = 1_800_000_000u64;
    let t0_unix = now_unix + 2_700;
    // 72 blocks (12h) + 26h Arbitrum force-inclusion margin = 38h
    let t1_unix = t0_unix + 72 * 600 + 93_600;
    let bob_internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"pf-arb-bob-internal"));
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
        btc_locker_internal_xonly: mul_g_ct(bob_internal_sk).x_only_bytes(),
        btc_locker_refund_xonly: mul_g_ct(bob_refund_sk).x_only_bytes(),
        btc_refund_dest_address: btc_refund_addr,
        adaptor_point_t: t_pt,
        evm_refund_point_r: r_pt,
        now_unix,
        t0_unix,
        t1_unix,
        escrow_nonce: 7,
        expected_escrow_code_hash: Some(code_hash),
        observed_evm_state: Some(ObservedEvmEscrowState {
            chain_id: 42161,
            finalized_block_number: 290_000_001,
            finalized_block_timestamp: now_unix + 60,
            stage: EvmSwapStage::Ready,
            escrow_runtime_code_hash: code_hash,
            escrow_code_non_empty: true,
        }),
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
        receipt.verdict_safe_to_sign,
        "valid BTC<->MSC swap must pass:\n{}",
        receipt.render_human()
    );
    assert!(receipt.render_human().contains("VERDICT: SAFE TO SIGN"));
    assert!(receipt.render_json().contains(r#""verdict": "SAFE_TO_SIGN""#));

    // 2. Cross-network mixing (Mainnet BTC + Testnet Omni) -> REFUSE
    let mut mixed = good.clone();
    mixed.omni_network = WireNetwork::Testnet;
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

    // 8. Inverted timelocks (OmniLocksFirst with omni_remaining <= btc_csv) -> REFUSE
    let mut inv_tl = good.clone();
    inv_tl.omni_refund_locktime = good.current_btc_height + 60; // < 72 + 12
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
    let receipt = verify_btc_usdt_arb_preflight(&good);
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
    let r = verify_btc_usdt_arb_preflight(&early_abort);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "early_abort_pending_closure"));

    // 2b. Stage.Pending AT or AFTER t0 is irrevocable -> SAFE
    let mut after_t0 = good.clone();
    after_t0.observed_evm_state.as_mut().unwrap().stage = EvmSwapStage::Pending;
    after_t0.observed_evm_state.as_mut().unwrap().finalized_block_timestamp = good.t0_unix;
    assert!(verify_btc_usdt_arb_preflight(&after_t0).verdict_safe_to_sign);

    // 3. Unlimited ERC-20 approve (u128::MAX) -> REFUSE
    let mut unlim = good.clone();
    unlim.planned_erc20_approve_amount = u128::MAX;
    let r = verify_btc_usdt_arb_preflight(&unlim);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "amounts_and_exact_approve_cap"));

    // 4. Cross-network mixing (Mainnet BTC + Arbitrum Sepolia 421614) -> REFUSE
    let mut mixed = good.clone();
    mixed.evm_chain_id = 421614;
    let r = verify_btc_usdt_arb_preflight(&mixed);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "network_parity"));

    // 5. Insufficient Arbitrum 24h L1 force-inclusion margin (26h window for 72-block BTC CSV) -> REFUSE
    let mut short_t1 = good.clone();
    short_t1.t1_unix = good.t0_unix + 93_600; // only 26h total instead of 38h
    let r = verify_btc_usdt_arb_preflight(&short_t1);
    assert!(!r.verdict_safe_to_sign);
    assert!(r
        .failed_checks()
        .iter()
        .any(|c| c.id == "arbitrum_force_inclusion_timelock_margin"));

    // 6. Mismatched proxy/fake escrow bytecode hash -> REFUSE
    let mut proxy_code = good.clone();
    proxy_code.observed_evm_state.as_mut().unwrap().escrow_runtime_code_hash = [0x99; 32];
    let r = verify_btc_usdt_arb_preflight(&proxy_code);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "immutable_escrow_bytecode_pin"));

    // 7. Empty escrow bytecode (EOA / undeployed) -> REFUSE
    let mut empty_code = good.clone();
    empty_code.observed_evm_state.as_mut().unwrap().escrow_code_non_empty = false;
    let r = verify_btc_usdt_arb_preflight(&empty_code);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "immutable_escrow_bytecode_pin"));

    // 8. Unpinned unknown mainnet ERC-20 token -> REFUSE
    let mut fake_token = good.clone();
    fake_token.evm_asset = [0x42; 20];
    let r = verify_btc_usdt_arb_preflight(&fake_token);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "canonical_asset_and_addresses"));

    // 9. P1: Missing observed on-chain EVM state -> REFUSE_TO_SIGN (never silent SAFE_TO_SIGN!)
    let mut no_obs = good.clone();
    no_obs.observed_evm_state = None;
    let r = verify_btc_usdt_arb_preflight(&no_obs);
    assert!(!r.verdict_safe_to_sign);
    assert!(r.failed_checks().iter().any(|c| c.id == "observed_evm_escrow_required"));

    // 10. P1: Single-party key-doubling (P_locker.x == T.x) -> REFUSE
    let mut doubled = good.clone();
    doubled.adaptor_point_t = AffinePoint::lift_x(&good.btc_locker_internal_xonly).unwrap();
    let r = verify_btc_usdt_arb_preflight(&doubled);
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
    let now_unix = 1_800_000_000u64;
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
    let code_hex = hex::encode(code);

    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut raw = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let mut expected_total: Option<usize> = None;
                    while let Ok(n) = stream.read(&mut tmp) {
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&tmp[..n]);
                        if expected_total.is_none() {
                            if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                let hdr = String::from_utf8_lossy(&raw[..hdr_end]);
                                let cl = hdr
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
                                expected_total = Some(hdr_end + 4 + cl);
                            }
                        }
                        if let Some(tot) = expected_total {
                            if raw.len() >= tot {
                                break;
                            }
                        }
                    }
                    let req = String::from_utf8_lossy(&raw).to_string();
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
                    } else {
                        r#"{"jsonrpc":"2.0","id":1,"result":"0x0"}"#.to_string()
                    };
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

    let bob_internal_x = mul_g_ct(Scalar::from_u64(0x1111)).x_only_bytes();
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
            "--btc-internal-xonly",
            &hex::encode(&bob_internal_x),
            "--btc-refund-xonly",
            &hex::encode(&bob_refund_x),
            "--btc-refund-dest",
            &btc_refund_addr,
            "--adaptor-point",
            &hex::encode(&t_pt.to_compressed_bytes()),
            "--evm-refund-point",
            &hex::encode(&r_pt.to_compressed_bytes()),
            "--now-unix",
            &now_unix.to_string(),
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
            "--btc-internal-xonly",
            &hex::encode(&bob_internal_x),
            "--btc-refund-xonly",
            &hex::encode(&bob_refund_x),
            "--btc-refund-dest",
            &btc_refund_addr,
            "--adaptor-point",
            &hex::encode(&t_pt.to_compressed_bytes()),
            "--evm-refund-point",
            &hex::encode(&r_pt.to_compressed_bytes()),
            "--now-unix",
            &now_unix.to_string(),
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
            "--btc-internal-xonly",
            &hex::encode(&bob_internal_x),
            "--btc-refund-xonly",
            &hex::encode(&bob_refund_x),
            "--btc-refund-dest",
            &btc_refund_addr,
            "--adaptor-point",
            &hex::encode(&t_pt.to_compressed_bytes()),
            "--evm-refund-point",
            &hex::encode(&r_pt.to_compressed_bytes()),
            "--now-unix",
            &now_unix.to_string(),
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
            "--btc-internal-xonly",
            &hex::encode(&bob_internal_x),
            "--btc-refund-xonly",
            &hex::encode(&bob_refund_x),
            "--btc-refund-dest",
            &btc_refund_addr,
            "--adaptor-point",
            &hex::encode(&t_pt.to_compressed_bytes()),
            "--evm-refund-point",
            &hex::encode(&r_pt.to_compressed_bytes()),
            "--now-unix",
            &now_unix.to_string(),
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

    // 3. CLI `btc-msc` happy path (EXIT 0) and Exodus trap (EXIT 2)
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
        .expect("run mastercoin-preflight btc-msc");
    assert_eq!(msc_ok.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&msc_ok.stdout).contains("VERDICT: SAFE TO SIGN"));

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
fn test_safety_receipt_schema_v1_json_roundtrip_and_bip340_signature() {
    let code_hash = keccak256(b"MastercoinXmrEvmSwap:v1:roundtrip");
    let msc_receipt = verify_btc_msc_preflight(&valid_btc_msc_input()).with_max_slippage_bps(25);
    let arb_receipt = verify_btc_usdt_arb_preflight(&valid_btc_usdt_arb_input(code_hash));
    let vault_receipt = verify_shielded_vault_preflight(&valid_shielded_vault_input());

    for (label, mut receipt) in [
        ("btc-msc", msc_receipt),
        ("btc-usdt-arb", arb_receipt),
        ("shielded-vault", vault_receipt),
    ] {
        assert_eq!(receipt.schema_version, SAFETY_RECEIPT_SCHEMA_VERSION, "{label}");
        assert!(receipt.verdict_safe_to_sign, "{label}");
        assert!(receipt.policy_assertions.safe_to_sign, "{label}");
        assert!(receipt.policy_assertions.all_checks_passed, "{label}");
        assert_eq!(receipt.policy_assertions.checks_failed, 0, "{label}");
        assert!(receipt.policy_assertions.failed_check_ids.is_empty(), "{label}");
        assert!(receipt.policy_assertions.unilateral_refund_verified, "{label}");
        assert!(receipt.policy_assertions.fee_and_lock_fields_complete, "{label}");
        assert_eq!(
            receipt.policy_assertions.canonical_payload_sha256,
            receipt.receipt_hash_sha256,
            "{label}"
        );

        // Unsigned round-trip
        let json = receipt.render_json();
        assert!(json.contains(r#""schema_version": "1.0""#), "{label}");
        assert!(json.contains(r#""quote_summary":"#), "{label}");
        assert!(json.contains(r#""policy_assertions":"#), "{label}");
        let parsed = SafetyReceipt::from_json(&json)
            .unwrap_or_else(|e| panic!("{label} unsigned round-trip failed: {e}\n{json}"));
        assert_eq!(parsed, receipt, "{label} unsigned round-trip mismatch");

        // BIP-340 Schnorr signed round-trip
        let sk = Scalar::from_be_bytes_mod_n(&sha256(b"preflight-receipt-signer-sk"));
        let aux = sha256(b"preflight-receipt-aux-rand");
        receipt.sign_bip340(sk, &aux).expect("bip340 sign");
        receipt.verify_bip340_signature().expect("bip340 verify");

        let signed_json = receipt.render_json();
        let parsed_signed = SafetyReceipt::from_json(&signed_json)
            .unwrap_or_else(|e| panic!("{label} signed round-trip failed: {e}\n{signed_json}"));
        assert_eq!(parsed_signed, receipt, "{label} signed round-trip mismatch");
        parsed_signed
            .verify_bip340_signature()
            .expect("parsed signature must verify");

        // Tampering with signed JSON MUST fail closed
        let tampered = signed_json.replace(
            &format!("\"estimated_miner_fee_sats\": {}", receipt.quote_summary.estimated_miner_fee_sats),
            "\"estimated_miner_fee_sats\": 9999999",
        );
        assert!(
            SafetyReceipt::from_json(&tampered).is_err(),
            "{label}: tampered fee in signed JSON must fail closed"
        );
    }
}

#[test]
fn test_fail_closed_rejection_of_missing_or_invalid_fee_and_lock_fields() {
    let good_receipt = verify_btc_msc_preflight(&valid_btc_msc_input());
    let good_json = good_receipt.render_json();

    // 1. Strip each required fee/lock field from JSON and assert fail-closed rejection
    for field_line in [
        format!("    \"estimated_miner_fee_sats\": {},\n", good_receipt.quote_summary.estimated_miner_fee_sats),
        format!("    \"worst_case_refund_fee_sats\": {},\n", good_receipt.quote_summary.worst_case_refund_fee_sats),
        format!("    \"refund_lock_height\": {},\n", good_receipt.quote_summary.refund_lock_height),
        format!("    \"refund_eta_utc\": \"{}\"\n", good_receipt.quote_summary.refund_eta_utc),
    ] {
        // Also remove trailing comma on preceding line when stripping last key (`refund_eta_utc`)
        let broken = if field_line.contains("refund_eta_utc") {
            good_json
                .replace(&field_line, "")
                .replace(
                    &format!("    \"refund_lock_height\": {},\n", good_receipt.quote_summary.refund_lock_height),
                    &format!("    \"refund_lock_height\": {}\n", good_receipt.quote_summary.refund_lock_height),
                )
        } else {
            good_json.replace(&field_line, "")
        };
        let err = SafetyReceipt::from_json(&broken)
            .expect_err(&format!("missing field must fail closed: {field_line}"));
        assert!(
            err.contains("missing required field"),
            "expected missing required field error, got: {err}"
        );
    }

    // 2. Unsupported schema_version -> fail closed
    let bad_ver = good_json.replace(r#""schema_version": "1.0""#, r#""schema_version": "2.0""#);
    assert!(SafetyReceipt::from_json(&bad_ver).is_err());

    // 3. Direct QuoteSummary validation rejects zero fees, inverted worst-case fee, zero lock height, bad UTC
    let base_qs = good_receipt.quote_summary.clone();
    assert!(base_qs.validate().is_ok());

    let mut zero_fee = base_qs.clone();
    zero_fee.estimated_miner_fee_sats = 0;
    assert!(zero_fee.validate().is_err());

    let mut bad_worst = base_qs.clone();
    bad_worst.worst_case_refund_fee_sats = bad_worst.estimated_miner_fee_sats - 1;
    assert!(bad_worst.validate().is_err());

    let mut zero_lock = base_qs.clone();
    zero_lock.refund_lock_height = 0;
    assert!(zero_lock.validate().is_err());

    let mut bad_eta = base_qs.clone();
    bad_eta.refund_eta_utc = "not-a-timestamp".into();
    assert!(bad_eta.validate().is_err());

    // 4. Preflight input with zero BTC fee or zero CSV lock blocks -> REFUSE_TO_SIGN + quote_summary_complete FAIL
    let mut zero_fee_input = valid_btc_msc_input();
    zero_fee_input.btc_fee_sats = 0;
    zero_fee_input.omni_fee_sats = 0;
    let r = verify_btc_msc_preflight(&zero_fee_input);
    assert!(!r.verdict_safe_to_sign);
    assert!(!r.policy_assertions.fee_and_lock_fields_complete);
    assert!(r.failed_checks().iter().any(|c| c.id == "quote_summary_complete"));
    assert!(SafetyReceipt::from_json(&r.render_json()).is_err());
}

#[test]
fn test_selective_disclosure_settlement_export_json_csv_and_cli() {
    let preflight = verify_btc_msc_preflight(&valid_btc_msc_input());
    let funding_txid = hex::encode(&sha256(b"export-funding-tx"));
    let settlement_txid = hex::encode(&sha256(b"export-claim-tx"));
    let lock_hash = hex::encode(&sha256(b"export-lock-hash"));
    let claim_hash = hex::encode(&sha256(b"export-claim-hash"));

    // 1. Unit round-trip & CSV formatting (including RFC-4180 comma escaping)
    let export = SettlementReceiptExport::new(SettlementReceiptInput {
        timestamp_utc: "2026-12-27T14:00:00Z".into(),
        flow: preflight.flow.clone(),
        status: SettlementStatus::Claimed,
        send_asset_id: "BTC".into(),
        send_amount: "200000".into(),
        receive_asset_id: "OMNI:PROPERTY:1,MSC".into(), // contains comma to test RFC-4180 quoting
        receive_amount: "100000000".into(),
        funding_txid: funding_txid.clone(),
        settlement_txid: Some(settlement_txid.clone()),
        lock_hash: lock_hash.clone(),
        claim_hash: Some(claim_hash.clone()),
        miner_fee_sats: preflight.quote_summary.estimated_miner_fee_sats,
        worst_case_refund_fee_sats: preflight.quote_summary.worst_case_refund_fee_sats,
        refund_lock_height: preflight.quote_summary.refund_lock_height,
        preflight_receipt_hash: Some(preflight.receipt_hash_sha256.clone()),
    })
    .expect("valid settlement export");

    assert_eq!(export.schema_version, SAFETY_RECEIPT_SCHEMA_VERSION);
    assert_eq!(export.disclosure_scope, SELECTIVE_DISCLOSURE_SCOPE);

    let json = export.render_json();
    let parsed = SettlementReceiptExport::from_json(&json).expect("settlement JSON round-trip");
    assert_eq!(parsed, export);

    // Tampered settlement JSON must fail closed
    let tampered = json.replace("\"status\": \"claimed\"", "\"status\": \"refunded\"");
    assert!(SettlementReceiptExport::from_json(&tampered).is_err());

    // CSV output: exact header + single row, comma field properly quoted, no extra wallet history
    let csv = export.render_csv();
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(lines.len(), 2, "selective disclosure CSV must contain exactly header + 1 row");
    assert_eq!(lines[0], SettlementReceiptExport::csv_header());
    assert!(lines[1].contains("\"OMNI:PROPERTY:1,MSC\""));
    assert!(lines[1].contains(&funding_txid));
    assert!(lines[1].contains(&settlement_txid));
    assert!(lines[1].contains(&export.record_hash_sha256));

    // 2. CLI `mastercoin-preflight export-receipt` linked to a preflight receipt JSON file
    let tmp_dir = std::env::temp_dir().join("mastercoin_preflight_export_test");
    let _ = std::fs::create_dir_all(&tmp_dir);
    let pf_path = tmp_dir.join("preflight.json");
    std::fs::write(&pf_path, preflight.render_json()).expect("write preflight.json");

    let bin = env!("CARGO_BIN_EXE_mastercoin-preflight");

    let json_cli = Command::new(bin)
        .args([
            "export-receipt",
            "--format",
            "json",
            "--preflight-receipt",
            pf_path.to_str().unwrap(),
            "--timestamp-utc",
            "2026-12-27T14:05:00Z",
            "--status",
            "claimed",
            "--funding-txid",
            &funding_txid,
            "--settlement-txid",
            &settlement_txid,
            "--lock-hash",
            &lock_hash,
            "--claim-hash",
            &claim_hash,
        ])
        .output()
        .expect("run export-receipt json");
    assert_eq!(
        json_cli.status.code(),
        Some(0),
        "export-receipt json failed: stderr={}",
        String::from_utf8_lossy(&json_cli.stderr)
    );
    let cli_parsed = SettlementReceiptExport::from_json(&String::from_utf8_lossy(&json_cli.stdout))
        .expect("parse CLI exported JSON");
    assert_eq!(
        cli_parsed.preflight_receipt_hash.as_deref(),
        Some(preflight.receipt_hash_sha256.as_str())
    );
    assert_eq!(cli_parsed.miner_fee_sats, preflight.quote_summary.estimated_miner_fee_sats);
    assert_eq!(cli_parsed.refund_lock_height, preflight.quote_summary.refund_lock_height);

    let csv_cli = Command::new(bin)
        .args([
            "export-receipt",
            "--format",
            "csv",
            "--preflight-receipt",
            pf_path.to_str().unwrap(),
            "--timestamp-unix",
            "1798380300",
            "--status",
            "claimed",
            "--funding-txid",
            &funding_txid,
            "--lock-hash",
            &lock_hash,
        ])
        .output()
        .expect("run export-receipt csv");
    assert_eq!(
        csv_cli.status.code(),
        Some(0),
        "export-receipt csv failed: stderr={}",
        String::from_utf8_lossy(&csv_cli.stderr)
    );
    let csv_stdout = String::from_utf8_lossy(&csv_cli.stdout);
    let csv_lines: Vec<&str> = csv_stdout.lines().collect();
    assert_eq!(csv_lines.len(), 2);
    assert_eq!(csv_lines[0], SettlementReceiptExport::csv_header());
    assert!(csv_lines[1].contains(&preflight.receipt_hash_sha256));

    // 3. CLI fail-closed rejection when fee or lock fields are missing/zero
    let bad_cli = Command::new(bin)
        .args([
            "export-receipt",
            "--format",
            "json",
            "--timestamp-utc",
            "2026-12-27T14:05:00Z",
            "--flow",
            "btc-msc-atomic-swap",
            "--status",
            "claimed",
            "--send-asset",
            "BTC",
            "--send-amount",
            "200000",
            "--receive-asset",
            "OMNI:PROPERTY:1",
            "--receive-amount",
            "100000000",
            "--funding-txid",
            &funding_txid,
            "--lock-hash",
            &lock_hash,
            "--miner-fee-sats",
            "0",
            "--worst-case-refund-fee-sats",
            "3000",
            "--refund-lock-height",
            "890096",
        ])
        .output()
        .expect("run export-receipt zero fee");
    assert_eq!(bad_cli.status.code(), Some(1), "zero miner_fee_sats must fail closed");
    assert!(String::from_utf8_lossy(&bad_cli.stderr).contains("miner_fee_sats"));

    let _ = std::fs::remove_dir_all(&tmp_dir);
}
