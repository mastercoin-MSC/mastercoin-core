//! Issue #779 PR 4 — LegacyUtxoHtlcLeg (Dogecoin, Bitcoin Cash, Dash, Zcash-t) tests.

use mastercoin_swap::swap_leg::{SwapError, SwapLeg};
use mastercoin_swap::utxo_htlc_leg::{
    LegacyUtxoChain, LegacyUtxoHtlcDescriptor, LegacyUtxoHtlcLeg,
};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::{OutPoint, Transaction};

fn sample_pk(tag: &[u8]) -> [u8; 33] {
    let mut pk = [0u8; 33];
    pk[0] = 0x02;
    pk[1..33].copy_from_slice(&sha256(tag));
    pk
}

#[test]
fn test_legacy_utxo_htlc_addresses_across_doge_bch_dash_zec() {
    let preimage = sha256(b"multichain-htlc-preimage");
    let hashlock = sha256(&preimage);
    let claim_pk = sample_pk(b"claim-pk");
    let refund_pk = sample_pk(b"refund-pk");

    let doge = LegacyUtxoHtlcDescriptor::derive(
        LegacyUtxoChain::DogecoinMainnet,
        &hashlock,
        &claim_pk,
        &refund_pk,
        5_500_000,
    )
    .unwrap();
    assert!(doge.address.starts_with('9') || doge.address.starts_with('A'));

    let bch = LegacyUtxoHtlcDescriptor::derive(
        LegacyUtxoChain::BitcoinCashMainnet,
        &hashlock,
        &claim_pk,
        &refund_pk,
        880_000,
    )
    .unwrap();
    assert!(bch.address.starts_with('3'));
    assert_eq!(bch.chain.sighash_type(), 0x41);

    let dash = LegacyUtxoHtlcDescriptor::derive(
        LegacyUtxoChain::DashMainnet,
        &hashlock,
        &claim_pk,
        &refund_pk,
        2_200_000,
    )
    .unwrap();
    assert!(dash.address.starts_with('7'));

    let zec = LegacyUtxoHtlcDescriptor::derive(
        LegacyUtxoChain::ZcashTransparentMainnet,
        &hashlock,
        &claim_pk,
        &refund_pk,
        2_800_000,
    )
    .unwrap();
    assert!(zec.address.starts_with("t3"));
}

#[test]
fn test_legacy_utxo_htlc_claim_extract_and_cltv_refund() {
    let preimage = sha256(b"doge-htlc-secret-v1");
    let hashlock = sha256(&preimage);
    let claim_pk = sample_pk(b"doge-claim");
    let refund_pk = sample_pk(b"doge-refund");
    let cltv = 5_500_100u32;

    let desc = LegacyUtxoHtlcDescriptor::derive(
        LegacyUtxoChain::DogecoinMainnet,
        &hashlock,
        &claim_pk,
        &refund_pk,
        cltv,
    )
    .unwrap();

    let leg = LegacyUtxoHtlcLeg {
        descriptor: desc.clone(),
        funding_outpoint: OutPoint::from_display_hex(&"ab".repeat(32), 0).unwrap(),
        funding_amount_atomic: 100_000_000,
        funding_confirmations: 6,
        min_confs: 6,
        claim_dest_script_pubkey: desc.script_pubkey.to_vec(),
        refund_dest_script_pubkey: desc.script_pubkey.to_vec(),
        fee_atomic: 100_000,
        claim_sig_bytes: vec![0x30; 71],
        refund_sig_bytes: vec![0x30; 71],
    };

    assert_eq!(leg.leg_id(), "doge-p2sh-htlc");
    assert_eq!(leg.asset_symbol(), "DOGE");
    assert_eq!(leg.verify_lock(100_000_000).unwrap().confirmations, 6);
    assert!(matches!(leg.verify_lock(200_000_000), Err(SwapError::InvalidProof(_))));

    // Wrong preimage rejected
    let mut bad = preimage;
    bad[0] ^= 1;
    assert!(matches!(leg.claim_with_secret(&bad), Err(SwapError::InvalidProof(_))));

    // Valid claim -> serialize -> extract preimage back from scriptSig!
    let claim = leg.claim_with_secret(&preimage).expect("build doge claim");
    let extracted = leg.extract_secret_from_claim(&claim).expect("extract preimage");
    assert_eq!(extracted, preimage);

    // Refund sets BIP-65 lock_time and non-final sequence 0xfffffffe
    let refund = leg.build_refund().expect("build doge cltv refund");
    let raw = hex::decode(&refund.txid_or_hex).unwrap();
    let tx = Transaction::deserialize(&raw).unwrap();
    assert_eq!(tx.lock_time, cltv);
    assert_eq!(tx.inputs[0].sequence, 0xffff_fffe);
}
