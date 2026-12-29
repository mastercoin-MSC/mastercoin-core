//! Wave 5A adversarial regression tests closing SWAP-C1, SWAP-C2, SWAP-H2, and SWAP-M3
//! on `mastercoin-swap` (`safety_receipt.rs` and `btc_evm_swap.rs`).

use mastercoin_swap::adapter::evm_rpc::EvmSwapStage;
use mastercoin_swap::btc_evm_swap::{
    btc_locker_verify_and_presign_claim, check_btc_evm_preflight_leg_binding,
    derive_btc_evm_lock_bundle, evm_depositor_partial_sign_claim, musig2_generate_nonce,
    musig2_key_agg, BtcEvmSwapTerms,
};
use mastercoin_swap::safety_receipt::{
    compute_btc_msc_swap_id, verify_btc_msc_preflight, verify_btc_usdt_arb_preflight_at_time,
    BtcMscFundingOrder, BtcMscPreflightInput,
    BtcUsdtArbPreflightInput, ObservedEvmEscrowState, CANONICAL_ARBITRUM_ONE_USDT,
};
use mastercoin_swap::secp340::{
    agg_internal_xonly, bip340_adaptor_presign_agg_internal, mul_g_ct, Bip340AdaptorPreSig, Scalar,
};
use mastercoin_swap::taproot_leg::{BitcoinTaprootLeg, TaprootLockDescriptor, TaprootNetwork};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::address::{Address, AddressKind, Network as WireNetwork};
use mastercoin_wire::hash::{hash160, sha256};
use mastercoin_wire::tx::OutPoint;

fn tx_sk(label: &[u8]) -> SecretKey {
    SecretKey::from_bytes(sha256(label), WireNetwork::Mainnet).expect("valid SecretKey")
}

#[test]
fn swap_c1_preflight_enforces_bip327_musig2_and_rejects_unweighted_p_plus_t_address() {
    let now = 1_800_000_000u64;
    let t0 = now + 2_700;
    let t1 = t0 + 72 * 600 + 93_600;
    let bob_sk = Scalar::from_be_bytes_mod_n(&sha256(b"w5a-bob-sk"));
    let alice_sk = Scalar::from_be_bytes_mod_n(&sha256(b"w5a-alice-sk"));
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"w5a-refund-sk"));
    let t_pt = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"w5a-t")));
    let r_pt = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"w5a-r")));
    let bob_pk = mul_g_ct(bob_sk).to_compressed_bytes();
    let alice_pk = mul_g_ct(alice_sk).to_compressed_bytes();
    let refund_x = mul_g_ct(refund_sk).x_only_bytes();
    let code_hash = sha256(b"w5a-immutable-escrow");
    let refund_addr = Address {
        network: WireNetwork::Mainnet,
        kind: AddressKind::P2tr(refund_x),
    }
    .encode();

    // Real BIP-327 MuSig2 Taproot address
    let key_agg = musig2_key_agg(bob_pk, alice_pk).expect("musig2_key_agg");
    let musig2_desc =
        TaprootLockDescriptor::derive(TaprootNetwork::Mainnet, key_agg.agg_internal_xonly, refund_x, 72)
            .expect("musig2 desc");

    // Vulnerable unweighted (P_bob + T) Taproot address that pre-Wave-5A preflight accepted!
    let bob_x: [u8; 32] = bob_pk[1..33].try_into().unwrap();
    let legacy_agg = agg_internal_xonly(&bob_x, t_pt).expect("legacy agg");
    let legacy_desc =
        TaprootLockDescriptor::derive(TaprootNetwork::Mainnet, legacy_agg, refund_x, 72)
            .expect("legacy desc");
    assert_ne!(musig2_desc.address, legacy_desc.address);

    let base = BtcUsdtArbPreflightInput {
        btc_network: TaprootNetwork::Mainnet,
        evm_chain_id: 42161,
        escrow: [0xEE; 20],
        evm_asset: CANONICAL_ARBITRUM_ONE_USDT,
        allow_custom_erc20: false,
        btc_amount_sats: 150_000,
        btc_fee_sats: 1_200,
        evm_amount_atomic: 150_000_000,
        planned_erc20_approve_amount: 150_000_000,
        csv_btc_blocks: 72,
        evm_depositor: [0x11; 20],
        evm_recipient: [0x22; 20],
        btc_locker_pubkey: bob_pk,
        evm_depositor_btc_pubkey: alice_pk,
        btc_locker_refund_xonly: refund_x,
        btc_refund_dest_address: refund_addr,
        expected_btc_p2tr_address: Some(musig2_desc.address.clone()),
        adaptor_point_t: t_pt,
        evm_refund_point_r: r_pt,
        t0_unix: t0,
        t1_unix: t1,
        escrow_nonce: 1,
        expected_escrow_code_hash: Some(code_hash),
        observed_evm_state: Some(ObservedEvmEscrowState::clean_immutable(
            42161,
            290_000_001,
            now + 60,
            EvmSwapStage::Ready,
            code_hash,
            true,
        )),
    };

    // 1. Honest BIP-327 MuSig2 address -> SAFE_TO_SIGN
    let ok = verify_btc_usdt_arb_preflight_at_time(&base, now);
    assert!(
        ok.verdict_safe_to_sign,
        "honest BIP-327 MuSig2 input must pass:\n{}",
        ok.render_human()
    );

    // 2. Presenting the legacy unweighted (P_bob + T) address -> REFUSE_TO_SIGN
    let mut bad_legacy = base.clone();
    bad_legacy.expected_btc_p2tr_address = Some(legacy_desc.address);
    let r = verify_btc_usdt_arb_preflight_at_time(&bad_legacy, now);
    assert!(!r.verdict_safe_to_sign);
    assert!(r
        .failed_checks()
        .iter()
        .any(|c| c.id == "btc_unilateral_csv_refund_verified"));

    // 3. Single-party key collapse (P_bob == P_alice) -> REFUSE_TO_SIGN
    let mut same_key = base;
    same_key.evm_depositor_btc_pubkey = bob_pk;
    let r = verify_btc_usdt_arb_preflight_at_time(&same_key, now);
    assert!(!r.verdict_safe_to_sign);
    assert!(r
        .failed_checks()
        .iter()
        .any(|c| c.id == "commitments_and_rogue_key_guard"));
}

#[test]
fn swap_c2_and_h2_btc_msc_preflight_requires_cross_leg_binding_and_subtracts_btc_confs() {
    let maker_int = Scalar::from_be_bytes_mod_n(&sha256(b"w5a-msc-int"));
    let maker_ref = Scalar::from_be_bytes_mod_n(&sha256(b"w5a-msc-ref"));
    let t_sk = Scalar::from_be_bytes_mod_n(&sha256(b"w5a-msc-secret-t"));
    let t_bytes = t_sk.to_be_bytes();
    let taker_sk = tx_sk(b"w5a-omni-taker");
    let maker_sk = tx_sk(b"w5a-omni-maker");
    let adaptor_point_t = mul_g_ct(t_sk);
    let maker_x = mul_g_ct(maker_int).x_only_bytes();
    let refund_x = mul_g_ct(maker_ref).x_only_bytes();
    let sighash = sha256(b"w5a-msc-claim-sighash");
    let agg = agg_internal_xonly(&maker_x, adaptor_point_t).expect("agg");
    let desc = TaprootLockDescriptor::derive(TaprootNetwork::Mainnet, agg, refund_x, 96).expect("desc");
    let presig = bip340_adaptor_presign_agg_internal(
        maker_int,
        adaptor_point_t,
        Some(&desc.merkle_root),
        &sighash,
        &sha256(b"w5a-msc-presig-nonce"),
    )
    .expect("presig");

    let mut base = BtcMscPreflightInput {
        btc_network: TaprootNetwork::Mainnet,
        omni_network: WireNetwork::Mainnet,
        funding_order: BtcMscFundingOrder::BtcLocksFirst,
        current_btc_height: 890_000,
        btc_funding_confirmations: 0,
        btc_amount_sats: 200_000,
        btc_fee_sats: 1_500,
        btc_csv_blocks: 96,
        btc_maker_internal_xonly: maker_x,
        btc_maker_refund_xonly: refund_x,
        adaptor_point_t,
        swap_id: [0u8; 32],
        adaptor_presig: Some(presig),
        btc_claim_sighash: Some(sighash),
        adaptor_point_ed: None,
        cross_curve_dleq: None,
        btc_refund_dest_address: Address {
            network: WireNetwork::Mainnet,
            kind: AddressKind::P2tr(refund_x),
        }
        .encode(),
        expected_btc_p2tr_address: None,
        omni_property_id: 1,
        omni_property_amount: 100_000_000,
        omni_funding_btc_sats: 10_000,
        omni_fee_sats: 1_500,
        omni_taker_pubkey: taker_sk.compressed_pubkey(),
        omni_maker_pubkey: maker_sk.compressed_pubkey(),
        omni_preimage_hash: sha256(&t_bytes),
        omni_refund_locktime: 890_000 + 72, // btc_csv_remaining (96) >= 72 + 12 = 84
        omni_claim_dest_address: Address {
            network: WireNetwork::Mainnet,
            kind: AddressKind::P2pkh(hash160(&taker_sk.compressed_pubkey())),
        }
        .encode(),
        omni_refund_dest_address: Address {
            network: WireNetwork::Mainnet,
            kind: AddressKind::P2pkh(hash160(&maker_sk.compressed_pubkey())),
        }
        .encode(),
        expected_omni_p2sh_address: None,
    };
    base.swap_id = compute_btc_msc_swap_id(&base);

    // 1. Hybrid BTC-MSC always fails closed: public T/H cannot prove sha256(t)==H
    let ok = verify_btc_msc_preflight(&base);
    assert!(
        !ok.verdict_safe_to_sign,
        "unproven T/H must refuse SAFE_TO_SIGN:\n{}",
        ok.render_human()
    );
    assert!(ok
        .failed_checks()
        .iter()
        .any(|c| c.id == "cross_leg_th_correspondence"));

    // 1b. Omni-first order also fails closed
    let mut omni_first = base.clone();
    omni_first.funding_order = BtcMscFundingOrder::OmniLocksFirst;
    omni_first.swap_id = compute_btc_msc_swap_id(&omni_first);
    let r = verify_btc_msc_preflight(&omni_first);
    assert!(!r.verdict_safe_to_sign);
    assert!(r
        .failed_checks()
        .iter()
        .any(|c| c.id == "cross_leg_th_correspondence"));

    // 1c. Attacker-chosen mismatched (T, H) with valid adaptor presig and swap_id -> REFUSE
    let mut forged = base.clone();
    forged.omni_preimage_hash = sha256(b"attacker-chosen-unrelated-preimage");
    forged.swap_id = compute_btc_msc_swap_id(&forged);
    let r = verify_btc_msc_preflight(&forged);
    assert!(!r.verdict_safe_to_sign);
    assert!(r
        .failed_checks()
        .iter()
        .any(|c| c.id == "cross_leg_th_correspondence"));

    // 2. SWAP-C2: Missing public adaptor pre-signature -> REFUSE_TO_SIGN
    let mut unbound = base.clone();
    unbound.adaptor_presig = None;
    let r = verify_btc_msc_preflight(&unbound);
    assert!(!r.verdict_safe_to_sign);
    assert!(r
        .failed_checks()
        .iter()
        .any(|c| c.id == "cross_leg_secret_binding"));

    // 3. SWAP-C2: H changed without updating swap_id / adaptor proof -> REFUSE_TO_SIGN
    let mut mismatched = base.clone();
    mismatched.omni_preimage_hash = sha256(b"attacker-different-preimage-x");
    let r = verify_btc_msc_preflight(&mismatched);
    assert!(!r.verdict_safe_to_sign);
    assert!(r
        .failed_checks()
        .iter()
        .any(|c| c.id == "cross_leg_secret_binding"));

    // 3b. Adaptor pre-signature bound to a different T -> REFUSE_TO_SIGN
    let mut wrong_t = base.clone();
    wrong_t.adaptor_point_t = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"w5a-other-t")));
    wrong_t.swap_id = compute_btc_msc_swap_id(&wrong_t);
    let r = verify_btc_msc_preflight(&wrong_t);
    assert!(!r.verdict_safe_to_sign);
    assert!(r
        .failed_checks()
        .iter()
        .any(|c| c.id == "cross_leg_secret_binding"));

    // 3c. swap_id from a different swap -> REFUSE_TO_SIGN
    let mut wrong_id = base.clone();
    wrong_id.swap_id = sha256(b"other-swap-id");
    let r = verify_btc_msc_preflight(&wrong_id);
    assert!(!r.verdict_safe_to_sign);
    assert!(r
        .failed_checks()
        .iter()
        .any(|c| c.id == "cross_leg_secret_binding"));

    // 3d. Unsafe refund key equal to T -> REFUSE_TO_SIGN
    let mut refund_is_t = base.clone();
    refund_is_t.btc_maker_refund_xonly = adaptor_point_t.x_only_bytes();
    refund_is_t.swap_id = compute_btc_msc_swap_id(&refund_is_t);
    let r = verify_btc_msc_preflight(&refund_is_t);
    assert!(!r.verdict_safe_to_sign);
    assert!(r
        .failed_checks()
        .iter()
        .any(|c| c.id == "pubkeys_on_curve_and_distinct"));

    // 4. SWAP-H2: BTC funding tx already has 20 confirmations, shrinking remaining CSV
    //    from 96 to 76 (< 72 + 12 = 84) -> REFUSE_TO_SIGN
    let mut stale_btc = base;
    stale_btc.btc_funding_confirmations = 20;
    let r = verify_btc_msc_preflight(&stale_btc);
    assert!(!r.verdict_safe_to_sign);
    assert!(r
        .failed_checks()
        .iter()
        .any(|c| c.id == "timelock_ordering_safety_margin"));
}

#[test]
fn swap_m3_musig2_partial_signers_reject_mismatched_adaptor_point_and_descriptor() {
    let now = 1_800_000_000u64;
    let t0 = now + 2_700;
    let t1 = t0 + 72 * 600 + 93_600;
    let bob_sk = Scalar::from_be_bytes_mod_n(&sha256(b"w5a-m3-bob"));
    let alice_sk = Scalar::from_be_bytes_mod_n(&sha256(b"w5a-m3-alice"));
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"w5a-m3-refund"));
    let t_pt = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"w5a-m3-t")));
    let wrong_t_pt = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"w5a-m3-wrong-t")));
    let r_pt = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"w5a-m3-r")));

    let terms = BtcEvmSwapTerms {
        btc_network: TaprootNetwork::Mainnet,
        evm_chain_id: 42161,
        escrow: [0xEE; 20],
        evm_asset: CANONICAL_ARBITRUM_ONE_USDT,
        btc_amount_sats: 150_000,
        evm_amount_atomic: 150_000_000,
        csv_btc_blocks: 72,
        evm_depositor: [0x11; 20],
        evm_recipient: [0x22; 20],
        btc_locker_internal_pubkey: mul_g_ct(bob_sk).to_compressed_bytes(),
        btc_taker_claim_pubkey: mul_g_ct(alice_sk).to_compressed_bytes(),
        btc_locker_refund_xonly: mul_g_ct(refund_sk).x_only_bytes(),
        t0_unix: t0,
        t1_unix: t1,
        quote_nonce: sha256(b"w5a-m3-nonce"),
    };
    let bundle = derive_btc_evm_lock_bundle(&terms, t_pt, r_pt, now).expect("bundle");
    let claim_spk = Address {
        network: WireNetwork::Mainnet,
        kind: AddressKind::P2tr(mul_g_ct(alice_sk).x_only_bytes()),
    }
    .script_pubkey();
    let refund_spk = Address {
        network: WireNetwork::Mainnet,
        kind: AddressKind::P2tr(mul_g_ct(refund_sk).x_only_bytes()),
    }
    .script_pubkey();
    let leg = BitcoinTaprootLeg {
        descriptor: bundle.taproot_descriptor.clone(),
        funding_outpoint: OutPoint {
            txid: sha256(b"w5a-m3-outpoint"),
            vout: 0,
        },
        funding_amount_sats: terms.btc_amount_sats,
        funding_confirmations: 6,
        min_confs: 6,
        claim_dest_script_pubkey: claim_spk,
        refund_dest_script_pubkey: refund_spk,
        fee_sats: 1_000,
        adaptor_point: t_pt,
        adaptor_presig: Bip340AdaptorPreSig {
            r_compressed: [0x02; 33],
            s_hat: [0u8; 32],
            negated_t: false,
        },
        maker_refund_sk: None,
        agg_internal_claim: false,
    };
    let msg = leg.claim_sighash().expect("sighash");
    let alice_nonce = musig2_generate_nonce(
        alice_sk,
        &bundle.taproot_descriptor.output_xonly,
        &msg,
        t_pt,
        &sha256(b"alice-n1"),
    )
    .expect("alice nonce");
    let bob_nonce = musig2_generate_nonce(
        bob_sk,
        &bundle.taproot_descriptor.output_xonly,
        &msg,
        t_pt,
        &sha256(b"bob-n1"),
    )
    .expect("bob nonce");

    // 1. Mismatched adaptor_point_t rejected by Alice's partial signer
    let err = evm_depositor_partial_sign_claim(
        alice_sk,
        &bundle,
        &leg,
        wrong_t_pt,
        alice_nonce,
        bob_nonce.public,
    )
    .expect_err("wrong adaptor_point_t must fail");
    assert!(err.to_string().contains("adaptor_point_t"));

    // 2. Mismatched leg.descriptor rejected by Bob's presigner
    let mut wrong_leg = leg.clone();
    wrong_leg.descriptor = TaprootLockDescriptor::derive(
        TaprootNetwork::Mainnet,
        bundle.musig2_key_agg.agg_internal_xonly,
        mul_g_ct(refund_sk).x_only_bytes(),
        144, // altered CSV!
    )
    .expect("wrong desc");
    let err = btc_locker_verify_and_presign_claim(
        bob_sk,
        &bundle,
        &wrong_leg,
        t_pt,
        bob_nonce,
        musig2_generate_nonce(
            alice_sk,
            &bundle.taproot_descriptor.output_xonly,
            &msg,
            t_pt,
            &sha256(b"alice-n2"),
        )
        .unwrap()
        .public,
        Scalar::ONE,
    )
    .expect_err("wrong leg.descriptor must fail");
    assert!(err.to_string().contains("leg.descriptor"));
}

#[test]
fn swap_c1_refund_key_and_bip327_encoding_fail_closed() {
    let bob_sk = Scalar::from_be_bytes_mod_n(&sha256(b"w5a-enc-bob"));
    let alice_sk = Scalar::from_be_bytes_mod_n(&sha256(b"w5a-enc-alice"));
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"w5a-enc-refund"));
    let t_pt = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"w5a-enc-t")));
    let r_pt = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"w5a-enc-r")));
    let bob_pk = mul_g_ct(bob_sk).to_compressed_bytes();
    let alice_pk = mul_g_ct(alice_sk).to_compressed_bytes();
    let alice_x = mul_g_ct(alice_sk).x_only_bytes();
    let refund_x = mul_g_ct(refund_sk).x_only_bytes();
    let code_hash = sha256(b"w5a-enc-escrow");
    let now = 1_800_000_000u64;
    let refund_addr = Address {
        network: WireNetwork::Mainnet,
        kind: AddressKind::P2tr(refund_x),
    }
    .encode();
    let key_agg = musig2_key_agg(bob_pk, alice_pk).expect("agg");
    let desc = TaprootLockDescriptor::derive(
        TaprootNetwork::Mainnet,
        key_agg.agg_internal_xonly,
        refund_x,
        72,
    )
    .expect("desc");

    let mut input = BtcUsdtArbPreflightInput {
        btc_network: TaprootNetwork::Mainnet,
        evm_chain_id: 42161,
        escrow: [0xEE; 20],
        evm_asset: CANONICAL_ARBITRUM_ONE_USDT,
        allow_custom_erc20: false,
        btc_amount_sats: 150_000,
        btc_fee_sats: 1_200,
        evm_amount_atomic: 150_000_000,
        planned_erc20_approve_amount: 150_000_000,
        csv_btc_blocks: 72,
        evm_depositor: [0x11; 20],
        evm_recipient: [0x22; 20],
        btc_locker_pubkey: bob_pk,
        evm_depositor_btc_pubkey: alice_pk,
        btc_locker_refund_xonly: refund_x,
        btc_refund_dest_address: refund_addr,
        expected_btc_p2tr_address: Some(desc.address.clone()),
        adaptor_point_t: t_pt,
        evm_refund_point_r: r_pt,
        t0_unix: now + 2_700,
        t1_unix: now + 2_700 + 72 * 600 + 93_600,
        escrow_nonce: 1,
        expected_escrow_code_hash: Some(code_hash),
        observed_evm_state: Some(ObservedEvmEscrowState::clean_immutable(
            42161,
            290_000_001,
            now + 60,
            EvmSwapStage::Ready,
            code_hash,
            true,
        )),
    };
    let ok = verify_btc_usdt_arb_preflight_at_time(&input, now);
    assert!(ok.verdict_safe_to_sign, "{}", ok.render_human());

    input.btc_locker_refund_xonly = alice_x;
    let r = verify_btc_usdt_arb_preflight_at_time(&input, now);
    assert!(!r.verdict_safe_to_sign);
    assert!(r
        .failed_checks()
        .iter()
        .any(|c| c.id == "commitments_and_rogue_key_guard"));
}

#[test]
fn derive_btc_evm_lock_bundle_rejects_refund_key_colliding_with_alice() {
    let now = 1_800_000_000u64;
    let bob_sk = Scalar::from_be_bytes_mod_n(&sha256(b"w5a-refund-bob"));
    let alice_sk = Scalar::from_be_bytes_mod_n(&sha256(b"w5a-refund-alice"));
    let t_pt = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"w5a-refund-t")));
    let r_pt = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"w5a-refund-r")));
    let terms = BtcEvmSwapTerms {
        btc_network: TaprootNetwork::Mainnet,
        evm_chain_id: 42161,
        escrow: [0xEE; 20],
        evm_asset: CANONICAL_ARBITRUM_ONE_USDT,
        btc_amount_sats: 150_000,
        evm_amount_atomic: 150_000_000,
        csv_btc_blocks: 72,
        evm_depositor: [0x11; 20],
        evm_recipient: [0x22; 20],
        btc_locker_internal_pubkey: mul_g_ct(bob_sk).to_compressed_bytes(),
        btc_taker_claim_pubkey: mul_g_ct(alice_sk).to_compressed_bytes(),
        btc_locker_refund_xonly: mul_g_ct(alice_sk).x_only_bytes(),
        t0_unix: now + 2_700,
        t1_unix: now + 2_700 + 72 * 600 + 93_600,
        quote_nonce: sha256(b"w5a-refund-nonce"),
    };
    let err = derive_btc_evm_lock_bundle(&terms, t_pt, r_pt, now)
        .expect_err("refund key equal to Alice must fail before lock");
    assert!(err.to_string().contains("btc_locker_refund_xonly"), "{err}");
}

#[test]
fn mandatory_preflight_binding_rejects_mismatched_swap_id_and_leg_adaptor() {
    let now = 1_800_000_000u64;
    let bob_sk = Scalar::from_be_bytes_mod_n(&sha256(b"w5a-bind-bob"));
    let alice_sk = Scalar::from_be_bytes_mod_n(&sha256(b"w5a-bind-alice"));
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"w5a-bind-refund"));
    let t_pt = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"w5a-bind-t")));
    let wrong_t = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"w5a-bind-wrong-t")));
    let r_pt = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"w5a-bind-r")));
    let terms = BtcEvmSwapTerms {
        btc_network: TaprootNetwork::Mainnet,
        evm_chain_id: 42161,
        escrow: [0xEE; 20],
        evm_asset: CANONICAL_ARBITRUM_ONE_USDT,
        btc_amount_sats: 150_000,
        evm_amount_atomic: 150_000_000,
        csv_btc_blocks: 72,
        evm_depositor: [0x11; 20],
        evm_recipient: [0x22; 20],
        btc_locker_internal_pubkey: mul_g_ct(bob_sk).to_compressed_bytes(),
        btc_taker_claim_pubkey: mul_g_ct(alice_sk).to_compressed_bytes(),
        btc_locker_refund_xonly: mul_g_ct(refund_sk).x_only_bytes(),
        t0_unix: now + 2_700,
        t1_unix: now + 2_700 + 72 * 600 + 93_600,
        quote_nonce: sha256(b"w5a-bind-nonce"),
    };
    let bundle = derive_btc_evm_lock_bundle(&terms, t_pt, r_pt, now).expect("bundle");
    let handle = mastercoin_swap::adapter::evm::EvmLockHandle {
        swap_id: [0xAB; 32],
        nonce: 1,
        lock_tx_hash: "0x00".into(),
        lock_block: 1,
    };
    let err = check_btc_evm_preflight_leg_binding(&bundle, t_pt, r_pt, &handle, None)
        .expect_err("forged swap_id");
    assert!(err.to_string().contains("swap_id"));

    let err = check_btc_evm_preflight_leg_binding(&bundle, wrong_t, r_pt, &handle, None)
        .expect_err("wrong T");
    assert!(err.to_string().contains("adaptor_point"));
}
