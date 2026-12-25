//! Issue #779 PR 4 — LegacyUtxoHtlcLeg (Dogecoin, Bitcoin Cash, Dash, Zcash-t) tests.

use mastercoin_swap::swap_leg::{ClaimArtifact, SwapError, SwapLeg};
use mastercoin_swap::utxo_htlc_leg::{
    build_htlc_redeem_script, LegacyUtxoChain, LegacyUtxoHtlcDescriptor, LegacyUtxoHtlcLeg,
};
use mastercoin_wire::hash::{hash160, sha256};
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

    // ZEC derive must fail closed (B1): no real t3/t2 address may be handed
    // out for a leg this code cannot spend (no ZIP-244 sighash / v4-v5 tx).
    for chain in [
        LegacyUtxoChain::ZcashTransparentMainnet,
        LegacyUtxoChain::ZcashTransparentTestnet,
    ] {
        assert!(matches!(
            LegacyUtxoHtlcDescriptor::derive(chain, &hashlock, &claim_pk, &refund_pk, 2_800_000),
            Err(SwapError::InvalidState(_))
        ));
    }
}

fn sig_with(sighash_byte: u8) -> Vec<u8> {
    let mut sig = vec![0x30u8; 70];
    sig.push(sighash_byte);
    sig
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
        claim_sig_bytes: sig_with(0x01),
        refund_sig_bytes: sig_with(0x01),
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

fn make_leg(chain: LegacyUtxoChain, confirmations: u64, min_confs: u64) -> LegacyUtxoHtlcLeg {
    make_leg_with_sigs(
        chain,
        confirmations,
        min_confs,
        sig_with(chain.sighash_type()),
        sig_with(chain.sighash_type()),
    )
}

fn make_leg_with_sigs(
    chain: LegacyUtxoChain,
    confirmations: u64,
    min_confs: u64,
    claim_sig_bytes: Vec<u8>,
    refund_sig_bytes: Vec<u8>,
) -> LegacyUtxoHtlcLeg {
    let preimage = sha256(b"bch-forkid-vector");
    let hashlock = sha256(&preimage);
    let desc = LegacyUtxoHtlcDescriptor::derive(
        chain,
        &hashlock,
        &sample_pk(b"bch-claim"),
        &sample_pk(b"bch-refund"),
        880_000,
    )
    .unwrap();
    LegacyUtxoHtlcLeg {
        funding_outpoint: OutPoint::from_display_hex(&"ab".repeat(32), 1).unwrap(),
        funding_amount_atomic: 100_000_000,
        funding_confirmations: confirmations,
        min_confs,
        claim_dest_script_pubkey: desc.script_pubkey.to_vec(),
        refund_dest_script_pubkey: desc.script_pubkey.to_vec(),
        fee_atomic: 100_000,
        claim_sig_bytes,
        refund_sig_bytes,
        descriptor: desc,
    }
}

/// Build a leg by struct literal, bypassing `LegacyUtxoHtlcDescriptor::derive`.
/// ZEC `SwapLeg` methods must still fail closed on such a leg: the pub fields
/// let a caller construct one even though `derive` refuses Zcash.
fn make_leg_bypassing_derive(chain: LegacyUtxoChain) -> LegacyUtxoHtlcLeg {
    let preimage = sha256(b"bch-forkid-vector");
    let hashlock = sha256(&preimage);
    let claim_pk = sample_pk(b"bch-claim");
    let refund_pk = sample_pk(b"bch-refund");
    let redeem_script =
        build_htlc_redeem_script(&hashlock, &claim_pk, &refund_pk, 880_000).unwrap();
    let script_hash = hash160(&redeem_script);
    let mut script_pubkey = [0u8; 23];
    script_pubkey[0] = 0xa9;
    script_pubkey[1] = 0x14;
    script_pubkey[2..22].copy_from_slice(&script_hash);
    script_pubkey[22] = 0x87;
    let desc = LegacyUtxoHtlcDescriptor {
        chain,
        hashlock,
        claim_pubkey_33: claim_pk,
        refund_pubkey_33: refund_pk,
        locktime_cltv: 880_000,
        redeem_script,
        script_hash,
        script_pubkey,
        address: "manually-constructed-must-never-be-returned".to_string(),
    };
    LegacyUtxoHtlcLeg {
        funding_outpoint: OutPoint::from_display_hex(&"ab".repeat(32), 1).unwrap(),
        funding_amount_atomic: 100_000_000,
        funding_confirmations: 6,
        min_confs: 6,
        claim_dest_script_pubkey: desc.script_pubkey.to_vec(),
        refund_dest_script_pubkey: desc.script_pubkey.to_vec(),
        fee_atomic: 100_000,
        claim_sig_bytes: sig_with(chain.sighash_type()),
        refund_sig_bytes: sig_with(chain.sighash_type()),
        descriptor: desc,
    }
}

#[test]
fn test_bch_bip143_forkid_sighash_vector() {
    // Independent BIP-143 FORKID (0x41) vector for make_leg's exact parameters,
    // computed from the BIP-143 preimage spec (not from this implementation).
    let leg = make_leg(LegacyUtxoChain::BitcoinCashMainnet, 6, 6);
    let dest = leg.descriptor.script_pubkey.to_vec();
    let digest = leg.legacy_sighash(0, 0xffff_fffe, &dest).unwrap();
    assert_eq!(
        hex::encode(&digest),
        "503286b9e36ef800e123ee8eefce901fb6e4f9850460780fdc80b7576d0a6410"
    );
    // And it must differ from the legacy SHA256d digest shape BCH rejects.
    let doge = make_leg(LegacyUtxoChain::DogecoinMainnet, 6, 6);
    assert_ne!(doge.legacy_sighash(0, 0xffff_fffe, &dest).unwrap(), digest);
}

#[test]
fn test_zcash_sighash_fails_closed() {
    for chain in [
        LegacyUtxoChain::ZcashTransparentMainnet,
        LegacyUtxoChain::ZcashTransparentTestnet,
    ] {
        let leg = make_leg_bypassing_derive(chain);
        let dest = leg.descriptor.script_pubkey.to_vec();
        assert!(
            matches!(leg.legacy_sighash(0, 0xffff_fffe, &dest), Err(SwapError::InvalidState(_))),
            "ZEC sighash must fail closed until ZIP-244 is implemented"
        );
    }
}

#[test]
fn test_verify_lock_rejects_under_confirmed() {
    let leg = make_leg(LegacyUtxoChain::DogecoinMainnet, 2, 6);
    assert!(matches!(leg.verify_lock(100_000_000), Err(SwapError::InvalidProof(_))));
    let ok = make_leg(LegacyUtxoChain::DogecoinMainnet, 6, 6);
    assert!(ok.verify_lock(100_000_000).is_ok());
}

// B1 attack test: a ZEC leg constructed by struct literal (bypassing the
// gated `derive`) must still refuse every artifact-producing entry point,
// so `SwapSession::settle_atomic` can never reveal a secret against an
// inert, unbroadcastable ZEC claim and no ZEC can be locked to it.
#[test]
fn test_zcash_swapleg_entry_points_fail_closed_both_networks() {
    let preimage = sha256(b"bch-forkid-vector");
    for chain in [
        LegacyUtxoChain::ZcashTransparentMainnet,
        LegacyUtxoChain::ZcashTransparentTestnet,
    ] {
        let leg = make_leg_bypassing_derive(chain);
        assert!(
            matches!(leg.lock_address(), Err(SwapError::InvalidState(_))),
            "ZEC lock_address must fail closed"
        );
        assert!(
            matches!(leg.verify_lock(100_000_000), Err(SwapError::InvalidState(_))),
            "ZEC verify_lock must fail closed"
        );
        assert!(
            matches!(leg.claim_with_secret(&preimage), Err(SwapError::InvalidState(_))),
            "ZEC claim_with_secret must fail closed"
        );
        assert!(
            matches!(leg.build_refund(), Err(SwapError::InvalidState(_))),
            "ZEC build_refund must fail closed"
        );
        let dummy_claim = ClaimArtifact {
            txid_or_hex: "00".repeat(32),
            revealed_secret: None,
        };
        assert!(
            matches!(
                leg.extract_secret_from_claim(&dummy_claim),
                Err(SwapError::InvalidState(_))
            ),
            "ZEC extract_secret_from_claim must fail closed"
        );
    }
}

// B2 attack tests: empty or wrong-sighash signatures must never be embedded
// into a claim/refund scriptSig. BCH requires FORKID 0x41; DOGE/DASH 0x01.
#[test]
fn test_claim_and_refund_reject_empty_sig() {
    let preimage = sha256(b"bch-forkid-vector");
    for chain in [
        LegacyUtxoChain::BitcoinCashMainnet,
        LegacyUtxoChain::DogecoinMainnet,
        LegacyUtxoChain::DashMainnet,
    ] {
        let good = sig_with(chain.sighash_type());
        let empty_claim = make_leg_with_sigs(chain, 6, 6, Vec::new(), good.clone());
        assert!(
            matches!(
                empty_claim.claim_with_secret(&preimage),
                Err(SwapError::InvalidProof(_))
            ),
            "empty claim sig must be rejected"
        );
        let empty_refund = make_leg_with_sigs(chain, 6, 6, good, Vec::new());
        assert!(
            matches!(empty_refund.build_refund(), Err(SwapError::InvalidProof(_))),
            "empty refund sig must be rejected"
        );
    }
}

#[test]
fn test_claim_and_refund_reject_wrong_sighash_byte() {
    let preimage = sha256(b"bch-forkid-vector");
    // BCH: 0x01 (SIGHASH_ALL without FORKID) is consensus-invalid on BCH.
    let bch_bad = make_leg_with_sigs(
        LegacyUtxoChain::BitcoinCashMainnet,
        6,
        6,
        sig_with(0x01),
        sig_with(0x01),
    );
    assert!(matches!(
        bch_bad.claim_with_secret(&preimage),
        Err(SwapError::InvalidProof(_))
    ));
    assert!(matches!(bch_bad.build_refund(), Err(SwapError::InvalidProof(_))));

    // DOGE/DASH: 0x41 (FORKID) is not their sighash byte.
    for chain in [LegacyUtxoChain::DogecoinMainnet, LegacyUtxoChain::DashMainnet] {
        let bad = make_leg_with_sigs(chain, 6, 6, sig_with(0x41), sig_with(0x41));
        assert!(matches!(
            bad.claim_with_secret(&preimage),
            Err(SwapError::InvalidProof(_))
        ));
        assert!(matches!(bad.build_refund(), Err(SwapError::InvalidProof(_))));
    }
}

#[test]
fn test_claim_and_refund_accept_correct_sighash_byte() {
    let preimage = sha256(b"bch-forkid-vector");
    for chain in [
        LegacyUtxoChain::BitcoinCashMainnet,
        LegacyUtxoChain::BitcoinCashTestnet,
        LegacyUtxoChain::DogecoinMainnet,
        LegacyUtxoChain::DashMainnet,
    ] {
        let leg = make_leg(chain, 6, 6);
        let claim = leg.claim_with_secret(&preimage).expect("correct-sighash claim");
        assert_eq!(leg.extract_secret_from_claim(&claim).unwrap(), preimage);
        leg.build_refund().expect("correct-sighash refund");
        leg.lock_address().expect("non-ZEC lock address");
        leg.verify_lock(100_000_000).expect("non-ZEC verify_lock");
    }
}
