//! CP-10 adversarial guards stacked on PR #593 (Monero swap #481 F2/F3):
//! (a) cross-swap maker `s_maker` reuse, (b) XMR funding before shielded
//! lock-target verification, (c) single-sig refund witness on a dual-key
//! descriptor (`BitcoinTaprootLeg` + `OmniPropertyLeg`). Each test shows a
//! concrete attack refused. Secrets are compared, never printed.

use mastercoin_swap::daemon::{maker_operator_token_hash, MakerConfig, MakerSwapServer, TakerSwapClient, derive_2of2_monero_lock_spend_pk};

pub(crate) const TEST_OPERATOR_TOKEN: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
use mastercoin_swap::dleq::{ed_reduce_mod_l, U256};
use mastercoin_swap::live::{fund_monero_lock_after_shielded_verification, verify_shielded_xmr_funding_target};
use mastercoin_swap::monero_leg::{monero_public_from_secret_le, MoneroNetwork, MoneroWalletRpcClient, encode_monero_standard_address};
use mastercoin_swap::omni_leg::OmniPropertyLeg;
use mastercoin_swap::secp340::{bip340_adaptor_presign, mul_g_ct, taproot_tweak_seckey, Scalar};
use mastercoin_swap::swap_leg::SwapLeg;
use mastercoin_swap::taproot_leg::{BitcoinTaprootLeg, TaprootLockDescriptor, TaprootNetwork};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::tx::OutPoint;

fn view_sk_le(tag: &[u8]) -> [u8; 32] { ed_reduce_mod_l(U256::from_be_bytes(&sha256(tag))).to_le_bytes() }

fn config() -> (MakerConfig, [u8; 32]) {
    let secret = view_sk_le(b"cp10-view-sk");
    let cfg = MakerConfig {
        internal_sk: Scalar::from_be_bytes_mod_n(&sha256(b"cp10-internal")),
        refund_xonly: mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"cp10-refund"))).x_only_bytes(),
        xmr_view_pk: monero_public_from_secret_le(&secret),
        xmr_lock_view_sk_le: Some(secret),
        btc_network: TaprootNetwork::Signet,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 500_000_000_000,
        csv_refund_blocks: 144,
        context: "mastercoin-swap:cp10:test".to_string(),
        operator_token_hash: maker_operator_token_hash(TEST_OPERATOR_TOKEN).ok(),
    };
    let spend_pk = cfg.xmr_spend_pk();
    (cfg, spend_pk)
}

#[test]
fn cp10a_second_swap_never_reuses_first_swaps_maker_share() {
    let (cfg, static_pk) = config();
    // Clone the scalar before cfg moves into the server.
    let probe = MakerConfig { internal_sk: cfg.internal_sk, refund_xonly: cfg.refund_xonly, xmr_view_pk: cfg.xmr_view_pk, xmr_lock_view_sk_le: None, btc_network: cfg.btc_network, xmr_network: cfg.xmr_network, btc_amount_sats: 1, xmr_amount_piconero: 1, csv_refund_blocks: 144, context: String::new(), operator_token_hash: maker_operator_token_hash(TEST_OPERATOR_TOKEN).ok() };
    let server = MakerSwapServer::start("127.0.0.1:0", cfg).expect("start maker");
    let client = TakerSwapClient::new(server.bind_addr.clone());
    let (_q1, p1, s1) = client.execute_full_negotiation(sha256(b"cp10-sighash-1")).expect("swap 1");
    let (_q2, p2, s2) = client.execute_full_negotiation(sha256(b"cp10-sighash-2")).expect("swap 2");
    assert!(s1.cross_curve_secret_verified && s2.cross_curve_secret_verified);
    // Attack refused: neither swap used the static share, and the two
    // per-swap points (hence lock addresses) differ, so a share revealed
    // by swap 1's refund cannot reconstruct swap 2's lock key.
    assert!(p1.maker_xmr_spend_pk != static_pk);
    assert!(p2.maker_xmr_spend_pk != static_pk);
    assert!(p1.maker_xmr_spend_pk != p2.maker_xmr_spend_pk);
    assert!(p1.xmr_lock_address != p2.xmr_lock_address);
    let share1 = probe.xmr_spend_share_le_for_swap(&p1.swap_id);
    assert!(monero_public_from_secret_le(&share1) == p1.maker_xmr_spend_pk);
    assert!(monero_public_from_secret_le(&share1) != p2.maker_xmr_spend_pk);
    assert!(probe.xmr_spend_share_le_for_swap(&p1.swap_id) != probe.xmr_spend_share_le_for_swap(&p2.swap_id));
}

#[test]
fn cp10b_xmr_funding_refused_before_shielded_lock_verification() {
    let view_sk = view_sk_le(b"cp10b-view");
    let view_pk = monero_public_from_secret_le(&view_sk);
    let spend_pk = monero_public_from_secret_le(&view_sk_le(b"cp10b-spend"));
    let t_ed = monero_public_from_secret_le(&view_sk_le(b"cp10b-ted"));
    let lock_spend = derive_2of2_monero_lock_spend_pk(&spend_pk, &t_ed).unwrap();
    let lock_addr = encode_monero_standard_address(MoneroNetwork::Stagenet, &lock_spend, &view_pk);
    let pid = [7u8; 32];
    // (i) Maker hands out a different lock address than re-derived: refused.
    assert!(verify_shielded_xmr_funding_target(pid, &lock_addr, "4SomeOtherAddress", &view_sk, &view_pk, 100).is_err());
    // (ii) View secret does not open the quoted view key: refused.
    assert!(verify_shielded_xmr_funding_target(pid, &lock_addr, &lock_addr, &view_sk_le(b"wrong"), &view_pk, 100).is_err());
    // (iii) Zero amount: refused.
    assert!(verify_shielded_xmr_funding_target(pid, &lock_addr, &lock_addr, &view_sk, &view_pk, 0).is_err());
    // (iv) Valid bundle mints a token, but funding to any other address or
    // amount is refused before any wallet RPC (unreachable endpoint proves
    // no RPC was attempted: the error is the ordering refusal).
    let verified = verify_shielded_xmr_funding_target(pid, &lock_addr, &lock_addr, &view_sk, &view_pk, 100).unwrap();
    let rpc = MoneroWalletRpcClient::new("127.0.0.1:1");
    let err = fund_monero_lock_after_shielded_verification(&rpc, &verified, "4AttackerAddress", 100).unwrap_err();
    assert!(err.to_string().contains("XMR funding refused"));
    let err = fund_monero_lock_after_shielded_verification(&rpc, &verified, &lock_addr, 101).unwrap_err();
    assert!(err.to_string().contains("XMR funding refused"));
}

fn dual_leg_parts() -> (TaprootLockDescriptor, Scalar, Scalar) {
    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"cp10-dual-internal"));
    let maker_sk = Scalar::from_be_bytes_mod_n(&sha256(b"cp10-dual-maker"));
    let taker_sk = Scalar::from_be_bytes_mod_n(&sha256(b"cp10-dual-taker"));
    let desc = TaprootLockDescriptor::derive_dual_refund(TaprootNetwork::Signet, mul_g_ct(internal_sk).x_only_bytes(), mul_g_ct(maker_sk).x_only_bytes(), mul_g_ct(taker_sk).x_only_bytes(), 144).unwrap();
    (desc, internal_sk, maker_sk)
}

fn dummy_presig(internal_sk: Scalar, desc: &TaprootLockDescriptor) -> (mastercoin_swap::secp340::AffinePoint, mastercoin_swap::secp340::Bip340AdaptorPreSig) {
    let (tweaked, _) = taproot_tweak_seckey(internal_sk, Some(&desc.merkle_root)).unwrap();
    let pt = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"cp10-dual-secret")));
    (pt, bip340_adaptor_presign(tweaked, pt, &[0u8; 32], &sha256(b"cp10-dual-nonce")).unwrap())
}

fn p2pkh() -> Vec<u8> { let mut v = vec![0x76, 0xa9, 0x14]; v.extend_from_slice(&[0x11; 20]); v.extend_from_slice(&[0x88, 0xac]); v }

#[test]
fn cp10c_dual_refund_descriptor_rejects_single_sig_refund_witness() {
    let (desc, internal_sk, maker_sk) = dual_leg_parts();
    let (pt, presig) = dummy_presig(internal_sk, &desc);
    let outpoint = OutPoint::from_display_hex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 0).unwrap();
    let btc_leg = BitcoinTaprootLeg { descriptor: desc.clone(), funding_outpoint: outpoint.clone(), funding_amount_sats: 100_000, funding_confirmations: 1, min_confs: 1, claim_dest_script_pubkey: p2pkh(), refund_dest_script_pubkey: p2pkh(), fee_sats: 500, adaptor_point: pt, adaptor_presig: presig.clone(), maker_refund_sk: Some(maker_sk), agg_internal_claim: false };
    let err = btc_leg.build_refund().unwrap_err();
    assert!(err.to_string().contains("not the single-key leaf"));
    // The Omni leg built over the same dual descriptor must fail closed too
    // (it previously emitted an invalid 1-sig witness).
    let omni_leg = OmniPropertyLeg { property_id: 1, property_amount: 100, descriptor: desc, funding_outpoint: outpoint, funding_btc_sats: 100_000, funding_confirmations: 1, min_confs: 1, claim_dest_script_pubkey: p2pkh(), refund_dest_script_pubkey: p2pkh(), fee_sats: 500, adaptor_point: pt, adaptor_presig: presig, maker_refund_sk: Some(maker_sk), agg_internal_claim: false };
    let err = omni_leg.build_refund().unwrap_err();
    assert!(err.to_string().contains("not the single-key leaf"));
}
