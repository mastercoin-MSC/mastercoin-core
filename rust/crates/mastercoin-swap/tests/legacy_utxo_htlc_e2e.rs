//! Issue #779 PR 4 — LegacyUtxoHtlcLeg (Dogecoin, Bitcoin Cash, Dash, Zcash-t) tests.
//!
//! Signatures in the happy-path fixtures are real RFC 6979 ECDSA signatures
//! over `claim_sighash()` / `refund_sighash()` by the HTLC keys; the attack
//! tests attempt forged, wrong-key, wrong-digest, high-S, off-curve,
//! bad-destination, dust and overflow inputs and require rejection.

use mastercoin_swap::swap_leg::{ClaimArtifact, SwapError, SwapLeg};
use mastercoin_swap::utxo_htlc_leg::{
    build_htlc_redeem_script, LegacyUtxoChain, LegacyUtxoHtlcDescriptor, LegacyUtxoHtlcLeg,
};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::address::Network;
use mastercoin_wire::base58;
use mastercoin_wire::hash::{hash160, sha256};
use mastercoin_wire::hex;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut};

fn sk_from_scalar(n: u8) -> SecretKey {
    let mut b = [0u8; 32];
    b[31] = n;
    SecretKey::from_bytes(b, Network::Mainnet).unwrap()
}
fn claim_sk() -> SecretKey {
    sk_from_scalar(3)
}
fn refund_sk() -> SecretKey {
    sk_from_scalar(4)
}
fn claim_pk() -> [u8; 33] {
    claim_sk().compressed_pubkey()
}
fn refund_pk() -> [u8; 33] {
    refund_sk().compressed_pubkey()
}

/// The old fixture generator: `0x02 || sha256(tag)`. For some tags the
/// result is not on the secp256k1 curve; used only by off-curve attacks.
fn sample_pk(tag: &[u8]) -> [u8; 33] {
    let mut pk = [0u8; 33];
    pk[0] = 0x02;
    pk[1..33].copy_from_slice(&sha256(tag));
    pk
}

fn p2pkh_script_pubkey(pk: &[u8; 33]) -> Vec<u8> {
    let mut s = vec![0x76, 0xa9, 0x14];
    s.extend_from_slice(&hash160(pk));
    s.extend_from_slice(&[0x88, 0xac]);
    s
}

fn sign(sk: &SecretKey, sighash: &[u8; 32], sighash_byte: u8) -> Vec<u8> {
    let mut sig = sk.sign_ecdsa_der(sighash);
    sig.push(sighash_byte);
    sig
}

fn push(out: &mut Vec<u8>, data: &[u8]) {
    if data.len() < 0x4c {
        out.push(data.len() as u8);
    } else {
        out.push(0x4c);
        out.push(data.len() as u8);
    }
    out.extend_from_slice(data);
}

#[test]
fn test_legacy_utxo_htlc_addresses_across_doge_bch_dash_zec() {
    let preimage = sha256(b"multichain-htlc-preimage");
    let hashlock = sha256(&preimage);
    let claim_pk = claim_pk();
    let refund_pk = refund_pk();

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

fn unsigned_leg(
    chain: LegacyUtxoChain,
    confirmations: u64,
    min_confs: u64,
    preimage: &[u8; 32],
    cltv: u32,
) -> LegacyUtxoHtlcLeg {
    let hashlock = sha256(preimage);
    let desc = LegacyUtxoHtlcDescriptor::derive(chain, &hashlock, &claim_pk(), &refund_pk(), cltv)
        .unwrap();
    LegacyUtxoHtlcLeg {
        claim_dest_script_pubkey: p2pkh_script_pubkey(&claim_pk()),
        refund_dest_script_pubkey: p2pkh_script_pubkey(&refund_pk()),
        funding_outpoint: OutPoint::from_display_hex(&"ab".repeat(32), 1).unwrap(),
        funding_amount_atomic: 100_000_000,
        funding_confirmations: confirmations,
        min_confs,
        fee_atomic: 100_000,
        claim_sig_bytes: Vec::new(),
        refund_sig_bytes: Vec::new(),
        descriptor: desc,
    }
}

fn signed_leg(mut leg: LegacyUtxoHtlcLeg) -> LegacyUtxoHtlcLeg {
    let byte = leg.descriptor.chain.sighash_type();
    leg.claim_sig_bytes = sign(&claim_sk(), &leg.claim_sighash().unwrap(), byte);
    leg.refund_sig_bytes = sign(&refund_sk(), &leg.refund_sighash().unwrap(), byte);
    leg
}

fn make_leg(chain: LegacyUtxoChain, confirmations: u64, min_confs: u64) -> LegacyUtxoHtlcLeg {
    let preimage = sha256(b"bch-forkid-vector");
    signed_leg(unsigned_leg(chain, confirmations, min_confs, &preimage, 880_000))
}

fn make_leg_with_sigs(
    chain: LegacyUtxoChain,
    confirmations: u64,
    min_confs: u64,
    claim_sig_bytes: Vec<u8>,
    refund_sig_bytes: Vec<u8>,
) -> LegacyUtxoHtlcLeg {
    let preimage = sha256(b"bch-forkid-vector");
    let mut leg = unsigned_leg(chain, confirmations, min_confs, &preimage, 880_000);
    leg.claim_sig_bytes = claim_sig_bytes;
    leg.refund_sig_bytes = refund_sig_bytes;
    leg
}

/// Build a leg by struct literal, bypassing `LegacyUtxoHtlcDescriptor::derive`.
/// ZEC `SwapLeg` methods must still fail closed on such a leg: the pub fields
/// let a caller construct one even though `derive` refuses Zcash.
fn make_leg_bypassing_derive(chain: LegacyUtxoChain) -> LegacyUtxoHtlcLeg {
    let preimage = sha256(b"bch-forkid-vector");
    let hashlock = sha256(&preimage);
    let claim_pk = claim_pk();
    let refund_pk = refund_pk();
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
        claim_dest_script_pubkey: p2pkh_script_pubkey(&claim_pk),
        refund_dest_script_pubkey: p2pkh_script_pubkey(&refund_pk),
        fee_atomic: 100_000,
        claim_sig_bytes: sig_with(chain.sighash_type()),
        refund_sig_bytes: sig_with(chain.sighash_type()),
        descriptor: desc,
    }
}

#[test]
fn test_legacy_utxo_htlc_claim_extract_and_cltv_refund() {
    let preimage = sha256(b"doge-htlc-secret-v1");
    let cltv = 5_500_100u32;
    let leg = signed_leg(unsigned_leg(
        LegacyUtxoChain::DogecoinMainnet,
        6,
        6,
        &preimage,
        cltv,
    ));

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
    assert_eq!(claim.revealed_secret, None);
    let extracted = leg.extract_secret_from_claim(&claim).expect("extract preimage");
    assert_eq!(extracted, preimage);

    // Refund sets BIP-65 lock_time and non-final sequence 0xfffffffe
    let refund = leg.build_refund().expect("build doge cltv refund");
    let raw = hex::decode(&refund.txid_or_hex).unwrap();
    let tx = Transaction::deserialize(&raw).unwrap();
    assert_eq!(tx.lock_time, cltv);
    assert_eq!(tx.inputs[0].sequence, 0xffff_fffe);
}

#[test]
fn test_bch_bip143_forkid_sighash_vector() {
    // Independent BIP-143 FORKID (0x41) vector for make_leg's exact parameters
    // (claim/refund keys = scalars 3/4, OP_SIZE-pinned redeem script, claim
    // destination = P2PKH(claim_pk)), recomputed from the BIP-143 preimage
    // spec in Python (hashlib + pure secp256k1), not from this implementation.
    let leg = make_leg(LegacyUtxoChain::BitcoinCashMainnet, 6, 6);
    let dest = leg.claim_dest_script_pubkey.clone();
    let digest = leg.legacy_sighash(0, 0xffff_fffe, &dest).unwrap();
    assert_eq!(
        hex::encode(&digest),
        "76b68f4d2bd281b41315b753ef2a79b8611fb5d8f6f749a2e11f61b63a2bde56"
    );
    assert_eq!(leg.claim_sighash().unwrap(), digest);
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
        let dest = leg.claim_dest_script_pubkey.clone();
        assert!(
            matches!(leg.legacy_sighash(0, 0xffff_fffe, &dest), Err(SwapError::InvalidState(_))),
            "ZEC sighash must fail closed until ZIP-244 is implemented"
        );
    }
}

#[test]
fn test_verify_lock_rejects_under_confirmed() {
    let leg = make_leg(LegacyUtxoChain::DogecoinMainnet, 2, 6);
    assert!(matches!(
        leg.verify_lock(100_000_000),
        Err(SwapError::InsufficientConfirmations { have: 2, need: 6 })
    ));
    let ok = make_leg(LegacyUtxoChain::DogecoinMainnet, 6, 6);
    assert!(ok.verify_lock(100_000_000).is_ok());
}

// B1 attack test: a ZEC leg constructed by struct literal (bypassing the
// gated `derive`) must still refuse every artifact-producing entry point.
#[test]
fn test_zcash_swapleg_entry_points_fail_closed_both_networks() {
    let preimage = sha256(b"bch-forkid-vector");
    for chain in [
        LegacyUtxoChain::ZcashTransparentMainnet,
        LegacyUtxoChain::ZcashTransparentTestnet,
    ] {
        let leg = make_leg_bypassing_derive(chain);
        assert!(matches!(leg.lock_address(), Err(SwapError::InvalidState(_))));
        assert!(matches!(leg.verify_lock(100_000_000), Err(SwapError::InvalidState(_))));
        assert!(matches!(leg.claim_with_secret(&preimage), Err(SwapError::InvalidState(_))));
        assert!(matches!(leg.build_refund(), Err(SwapError::InvalidState(_))));
        let dummy_claim = ClaimArtifact { txid_or_hex: "00".repeat(32), revealed_secret: None };
        assert!(matches!(
            leg.extract_secret_from_claim(&dummy_claim),
            Err(SwapError::InvalidState(_))
        ));
    }
}

#[test]
fn test_claim_and_refund_reject_empty_sig() {
    let preimage = sha256(b"bch-forkid-vector");
    for chain in [
        LegacyUtxoChain::BitcoinCashMainnet,
        LegacyUtxoChain::DogecoinMainnet,
        LegacyUtxoChain::DashMainnet,
    ] {
        let good = make_leg(chain, 6, 6);
        let empty_claim = make_leg_with_sigs(chain, 6, 6, Vec::new(), good.refund_sig_bytes.clone());
        assert!(matches!(empty_claim.claim_with_secret(&preimage), Err(SwapError::InvalidProof(_))));
        let empty_refund = make_leg_with_sigs(chain, 6, 6, good.claim_sig_bytes, Vec::new());
        assert!(matches!(empty_refund.build_refund(), Err(SwapError::InvalidProof(_))));
    }
}

#[test]
fn test_claim_and_refund_reject_wrong_sighash_byte() {
    let preimage = sha256(b"bch-forkid-vector");
    // Real ECDSA signatures, but with the wrong trailing sighash byte.
    let bch = make_leg(LegacyUtxoChain::BitcoinCashMainnet, 6, 6);
    let mut bad_claim = bch.claim_sig_bytes.clone();
    *bad_claim.last_mut().unwrap() = 0x01;
    let mut bad_refund = bch.refund_sig_bytes.clone();
    *bad_refund.last_mut().unwrap() = 0x01;
    let bch_bad = make_leg_with_sigs(LegacyUtxoChain::BitcoinCashMainnet, 6, 6, bad_claim, bad_refund);
    assert!(matches!(bch_bad.claim_with_secret(&preimage), Err(SwapError::InvalidProof(_))));
    assert!(matches!(bch_bad.build_refund(), Err(SwapError::InvalidProof(_))));

    for chain in [LegacyUtxoChain::DogecoinMainnet, LegacyUtxoChain::DashMainnet] {
        let good = make_leg(chain, 6, 6);
        let mut bc = good.claim_sig_bytes.clone();
        *bc.last_mut().unwrap() = 0x41;
        let mut br = good.refund_sig_bytes.clone();
        *br.last_mut().unwrap() = 0x41;
        let bad = make_leg_with_sigs(chain, 6, 6, bc, br);
        assert!(matches!(bad.claim_with_secret(&preimage), Err(SwapError::InvalidProof(_))));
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
        LegacyUtxoChain::DogecoinTestnet,
        LegacyUtxoChain::DashMainnet,
        LegacyUtxoChain::DashTestnet,
    ] {
        let leg = make_leg(chain, 6, 6);
        let claim = leg.claim_with_secret(&preimage).expect("valid signed claim");
        assert_eq!(leg.extract_secret_from_claim(&claim).unwrap(), preimage);
        leg.build_refund().expect("valid signed refund");
        leg.lock_address().expect("non-ZEC lock address");
        leg.verify_lock(100_000_000).expect("non-ZEC verify_lock");
    }
}

/// Flip a DER signature's `s` to `n - s` (high-S form) for BIP-62 attacks.
fn high_s_form(sig_with_byte: &[u8]) -> Vec<u8> {
    const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
        0x41, 0x41,
    ];
    let der = &sig_with_byte[..sig_with_byte.len() - 1];
    assert_eq!(der[0], 0x30);
    let rlen = der[3] as usize;
    let r = &der[4..4 + rlen];
    let soff = 4 + rlen;
    assert_eq!(der[soff], 0x02);
    let slen = der[soff + 1] as usize;
    let s = &der[soff + 2..soff + 2 + slen];
    let mut s32 = [0u8; 32];
    let s_trim = if s.len() > 32 { &s[s.len() - 32..] } else { s };
    s32[32 - s_trim.len()..].copy_from_slice(s_trim);
    // n - s (big-endian subtraction; s is in 1..n/2 so no underflow).
    let mut out_s = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = N[i] as i16 - s32[i] as i16 - borrow;
        if d < 0 {
            out_s[i] = (d + 256) as u8;
            borrow = 1;
        } else {
            out_s[i] = d as u8;
            borrow = 0;
        }
    }
    let enc = |v: &[u8]| -> Vec<u8> {
        let mut t = v.to_vec();
        while t.len() > 1 && t[0] == 0 && t[1] & 0x80 == 0 {
            t.remove(0);
        }
        if t[0] & 0x80 != 0 {
            t.insert(0, 0);
        }
        t
    };
    let re = enc(r);
    let se = enc(&out_s);
    let mut nd = vec![0x30, (2 + re.len() + 2 + se.len()) as u8, 0x02, re.len() as u8];
    nd.extend_from_slice(&re);
    nd.extend_from_slice(&[0x02, se.len() as u8]);
    nd.extend_from_slice(&se);
    nd.push(*sig_with_byte.last().unwrap());
    nd
}

// B-1 attack: forged / wrong-key / wrong-digest / high-S / wrong-sequence
// signatures must never be embedded in a claim or refund, and `verify_lock`
// must refuse a lock whose claim signature does not verify.
#[test]
fn test_forged_and_wrong_signatures_rejected_everywhere() {
    let preimage = sha256(b"bch-forkid-vector");
    for chain in [
        LegacyUtxoChain::BitcoinCashMainnet,
        LegacyUtxoChain::DogecoinMainnet,
        LegacyUtxoChain::DashMainnet,
    ] {
        let byte = chain.sighash_type();
        let good = make_leg(chain, 6, 6);
        let wrong_digest = sha256(b"not this leg's sighash");
        let attacks: Vec<Vec<u8>> = vec![
            vec![byte],                              // 1-byte sighash-only
            sig_with(byte),                          // forged [0x30;70]||byte
            sign(&refund_sk(), &good.claim_sighash().unwrap(), byte), // wrong key
            sign(&claim_sk(), &wrong_digest, byte),  // wrong digest
            high_s_form(&good.claim_sig_bytes),      // high-S
            // signed with final sequence 0xffffffff, claim uses 0xfffffffe
            sign(
                &claim_sk(),
                &good
                    .legacy_sighash(0, 0xffff_ffff, &good.claim_dest_script_pubkey.clone())
                    .unwrap(),
                byte,
            ),
        ];
        for atk in attacks {
            let leg = make_leg_with_sigs(chain, 6, 6, atk.clone(), good.refund_sig_bytes.clone());
            assert!(
                matches!(leg.claim_with_secret(&preimage), Err(SwapError::InvalidProof(_))),
                "attack claim sig must be rejected on {chain:?}"
            );
            assert!(
                matches!(leg.verify_lock(100_000_000), Err(SwapError::InvalidProof(_))),
                "verify_lock must pre-verify and reject attack claim sig on {chain:?}"
            );
            let rleg = make_leg_with_sigs(chain, 6, 6, good.claim_sig_bytes.clone(), atk);
            assert!(
                matches!(rleg.build_refund(), Err(SwapError::InvalidProof(_))),
                "attack refund sig must be rejected on {chain:?}"
            );
        }
    }
}

// B-3 attack: off-curve pubkeys (the old fixtures) and equal branch keys
// must be refused before any funds can be locked to them.
#[test]
fn test_off_curve_and_equal_pubkeys_rejected() {
    let hashlock = sha256(&sha256(b"x"));
    for (cpk, rpk) in [
        (claim_pk(), sample_pk(b"refund-pk")),   // off-curve refund
        (sample_pk(b"refund-pk"), refund_pk()),  // off-curve claim
        (claim_pk(), sample_pk(b"doge-refund")), // off-curve refund
    ] {
        assert!(matches!(
            LegacyUtxoHtlcDescriptor::derive(LegacyUtxoChain::DogecoinMainnet, &hashlock, &cpk, &rpk, 1000),
            Err(SwapError::Crypto(_))
        ));
        assert!(matches!(
            build_htlc_redeem_script(&hashlock, &cpk, &rpk, 1000),
            Err(SwapError::Crypto(_))
        ));
    }
    assert!(build_htlc_redeem_script(&hashlock, &claim_pk(), &claim_pk(), 1000).is_err());
    // CLTV must stay a block height: 0 and 500_000_000 (timestamp range) fail.
    assert!(build_htlc_redeem_script(&hashlock, &claim_pk(), &refund_pk(), 0).is_err());
    assert!(build_htlc_redeem_script(&hashlock, &claim_pk(), &refund_pk(), 500_000_000).is_err());
    assert!(build_htlc_redeem_script(&hashlock, &claim_pk(), &refund_pk(), 499_999_999).is_ok());
}

fn claim_tx_with_script_sig(leg: &LegacyUtxoHtlcLeg, script_sig: Vec<u8>) -> ClaimArtifact {
    let tx = Transaction {
        version: 1,
        inputs: vec![TxIn {
            previous_output: leg.funding_outpoint.clone(),
            script_sig,
            sequence: 0xffff_fffe,
            witness: Vec::new(),
        }],
        outputs: vec![TxOut {
            value: leg.funding_amount_atomic - leg.fee_atomic,
            script_pubkey: leg.claim_dest_script_pubkey.clone(),
        }],
        lock_time: 0,
    };
    ClaimArtifact { txid_or_hex: hex::encode(&tx.serialize()), revealed_secret: None }
}

// B-2: the redeem script pins a 32-byte preimage on-chain, and extraction is
// bound to this leg's outpoint + redeem script while tolerating standard
// multi-input, OP_1NEGATE-selector and OP_PUSHDATA4 claim encodings.
#[test]
fn test_op_size_pin_and_robust_extraction() {
    let preimage = sha256(b"bch-forkid-vector");
    let leg = make_leg(LegacyUtxoChain::DogecoinMainnet, 6, 6);
    // OP_IF OP_SIZE <0x20> OP_EQUALVERIFY prefix
    assert_eq!(&leg.descriptor.redeem_script[..5], &[0x63, 0x82, 0x01, 0x20, 0x88]);

    // Multi-input claim: HTLC input at index 1 still extracts.
    let claim = leg.claim_with_secret(&preimage).unwrap();
    let raw = hex::decode(&claim.txid_or_hex).unwrap();
    let mut tx = Transaction::deserialize(&raw).unwrap();
    let htlc_in = tx.inputs[0].clone();
    tx.inputs = vec![
        TxIn {
            previous_output: OutPoint::from_display_hex(&"cd".repeat(32), 0).unwrap(),
            script_sig: Vec::new(),
            sequence: 0xffff_fffe,
            witness: Vec::new(),
        },
        htlc_in,
    ];
    let multi = ClaimArtifact { txid_or_hex: hex::encode(&tx.serialize()), revealed_secret: None };
    assert_eq!(leg.extract_secret_from_claim(&multi).unwrap(), preimage);

    // OP_1NEGATE (0x4f) selector and OP_PUSHDATA4-encoded redeem push.
    let mut ss = Vec::new();
    push(&mut ss, &leg.claim_sig_bytes);
    push(&mut ss, &preimage);
    ss.push(0x4f); // OP_1NEGATE
    ss.push(0x4e); // OP_PUSHDATA4
    ss.extend_from_slice(&(leg.descriptor.redeem_script.len() as u32).to_le_bytes());
    ss.extend_from_slice(&leg.descriptor.redeem_script);
    assert_eq!(leg.extract_secret_from_claim(&claim_tx_with_script_sig(&leg, ss)).unwrap(), preimage);

    // Leading dummy push cannot shift the preimage (indexed from the end).
    let mut ss = Vec::new();
    push(&mut ss, &[0xaa]);
    push(&mut ss, &leg.claim_sig_bytes);
    push(&mut ss, &preimage);
    ss.push(0x51);
    push(&mut ss, &leg.descriptor.redeem_script);
    assert_eq!(leg.extract_secret_from_claim(&claim_tx_with_script_sig(&leg, ss)).unwrap(), preimage);

    // Wrong outpoint: a fabricated tx not spending this leg is refused.
    let mut tx2 = Transaction::deserialize(&hex::decode(&claim.txid_or_hex).unwrap()).unwrap();
    tx2.inputs[0].previous_output.vout = 99;
    let alien = ClaimArtifact { txid_or_hex: hex::encode(&tx2.serialize()), revealed_secret: None };
    assert!(matches!(leg.extract_secret_from_claim(&alien), Err(SwapError::InvalidProof(_))));

    // Wrong redeem script as final push is refused.
    let mut ss = Vec::new();
    push(&mut ss, &leg.claim_sig_bytes);
    push(&mut ss, &preimage);
    ss.push(0x51);
    push(&mut ss, &[0x51, 0x52]);
    assert!(matches!(
        leg.extract_secret_from_claim(&claim_tx_with_script_sig(&leg, ss)),
        Err(SwapError::InvalidProof(_))
    ));

    // 33-byte preimage push is refused (OP_SIZE makes it unclaimable on-chain;
    // extraction must not hand a non-32-byte secret to other legs either).
    let mut long = preimage.to_vec();
    long.push(0);
    let mut ss = Vec::new();
    push(&mut ss, &leg.claim_sig_bytes);
    push(&mut ss, &long);
    ss.push(0x51);
    push(&mut ss, &leg.descriptor.redeem_script);
    assert!(matches!(
        leg.extract_secret_from_claim(&claim_tx_with_script_sig(&leg, ss)),
        Err(SwapError::InvalidProof(_))
    ));

    // Falsy selector (refund branch) carries no preimage.
    let mut ss = Vec::new();
    push(&mut ss, &leg.claim_sig_bytes);
    push(&mut ss, &preimage);
    ss.push(0x00);
    push(&mut ss, &leg.descriptor.redeem_script);
    assert!(matches!(
        leg.extract_secret_from_claim(&claim_tx_with_script_sig(&leg, ss)),
        Err(SwapError::InvalidProof(_))
    ));
}

// B-4 attack: anyone-can-spend / burn / self-relock / non-standard
// destinations, dust outputs, and >i64::MAX funding are all refused.
#[test]
fn test_bad_destinations_dust_and_overflow_rejected() {
    let preimage = sha256(b"bch-forkid-vector");
    let good = make_leg(LegacyUtxoChain::DogecoinMainnet, 6, 6);
    let bad_spks: Vec<Vec<u8>> = vec![
        Vec::new(),                                  // anyone-can-spend
        vec![0x6a, 0x04, 1, 2, 3, 4],                // OP_RETURN burn
        good.descriptor.script_pubkey.to_vec(),      // self-HTLC re-lock
        vec![0x51],                                  // non-standard
        vec![0x00, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], // P2WPKH not allowed
    ];
    for spk in bad_spks {
        let mut leg = good.clone();
        leg.claim_dest_script_pubkey = spk.clone();
        assert!(matches!(leg.claim_with_secret(&preimage), Err(SwapError::InvalidProof(_))));
        assert!(matches!(leg.verify_lock(100_000_000), Err(SwapError::InvalidProof(_))));
        let mut rleg = good.clone();
        rleg.refund_dest_script_pubkey = spk;
        assert!(matches!(rleg.build_refund(), Err(SwapError::InvalidProof(_))));
    }

    // Dust: DOGE output of 999_999 (< 1_000_000) and BCH output of 545 (< 546).
    let mut dust = good.clone();
    dust.funding_amount_atomic = dust.fee_atomic + 999_999;
    assert!(matches!(dust.claim_with_secret(&preimage), Err(SwapError::InvalidProof(_))));
    assert!(matches!(dust.build_refund(), Err(SwapError::InvalidProof(_))));
    let mut bch_dust = make_leg(LegacyUtxoChain::BitcoinCashMainnet, 6, 6);
    bch_dust.funding_amount_atomic = bch_dust.fee_atomic + 545;
    assert!(matches!(bch_dust.claim_with_secret(&preimage), Err(SwapError::InvalidProof(_))));

    // Overflow: funding = 9223372036854775808 = i64::MAX + 1 (literal).
    let mut big = good.clone();
    big.funding_amount_atomic = 9_223_372_036_854_775_808u64;
    assert!(matches!(big.claim_with_secret(&preimage), Err(SwapError::InvalidProof(_))));
    assert!(matches!(big.build_refund(), Err(SwapError::InvalidProof(_))));
    let dest = big.claim_dest_script_pubkey.clone();
    assert!(matches!(big.legacy_sighash(0, 0xffff_fffe, &dest), Err(SwapError::InvalidProof(_))));

    // Tampered struct-literal descriptor (redeem script swapped) is refused
    // at every entry point even though pub fields allow constructing it.
    let mut tampered = good.clone();
    tampered.descriptor.redeem_script = vec![0x51];
    assert!(tampered.lock_address().is_err());
    assert!(matches!(tampered.claim_with_secret(&preimage), Err(SwapError::InvalidProof(_))));
    assert!(matches!(tampered.build_refund(), Err(SwapError::InvalidProof(_))));
}

// QA #802 F1.1: destination validation must be pinned *before signing*.
// The signed-leg mutations above still return Err if
// `validate_dest_script_pubkey` becomes a no-op, because the pre-signed
// signature then fails over the mutated template. The realistic attack is
// a signer asked to sign a template whose destination was bad from the
// start, so these assertions use UNSIGNED legs and require the sighash
// gateways themselves (`claim_sighash` / `refund_sighash` /
// `legacy_sighash`) to refuse -- there is no signature to fall back on.
// Deleting the destination check makes every sighash below succeed.
#[test]
fn test_bad_destinations_rejected_before_signing_at_sighash() {
    let preimage = sha256(b"bch-forkid-vector");
    for chain in [
        LegacyUtxoChain::DogecoinMainnet,
        LegacyUtxoChain::BitcoinCashMainnet,
        LegacyUtxoChain::DashMainnet,
    ] {
        let base = unsigned_leg(chain, 6, 6, &preimage, 880_000);
        // Positive controls: the gateways accept standard P2PKH and a
        // distinct (non-HTLC) P2SH destination before signing.
        assert!(base.claim_sighash().is_ok(), "P2PKH claim dest must sign on {chain:?}");
        assert!(base.refund_sighash().is_ok(), "P2PKH refund dest must sign on {chain:?}");
        let mut other_p2sh = vec![0xa9, 0x14];
        other_p2sh.extend_from_slice(&hash160(b"some other script"));
        other_p2sh.push(0x87);
        assert_ne!(other_p2sh, base.descriptor.script_pubkey.to_vec());
        assert!(base.legacy_sighash(0, 0xffff_fffe, &other_p2sh).is_ok());
        let mut p2sh_leg = base.clone();
        p2sh_leg.claim_dest_script_pubkey = other_p2sh.clone();
        p2sh_leg.refund_dest_script_pubkey = other_p2sh;
        assert!(p2sh_leg.claim_sighash().is_ok(), "P2SH claim dest must sign on {chain:?}");
        assert!(p2sh_leg.refund_sighash().is_ok(), "P2SH refund dest must sign on {chain:?}");

        let bad_spks: Vec<Vec<u8>> = vec![
            Vec::new(),                             // anyone-can-spend
            vec![0x6a, 0x04, 1, 2, 3, 4],           // OP_RETURN burn
            base.descriptor.script_pubkey.to_vec(), // self-HTLC re-lock
            vec![0x51],                             // non-standard
            vec![0x00, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], // P2WPKH
        ];
        for spk in bad_spks {
            assert!(
                matches!(base.legacy_sighash(0, 0xffff_fffe, &spk), Err(SwapError::InvalidProof(_))),
                "legacy_sighash must refuse bad dest {spk:?} before signing on {chain:?}"
            );
            let mut claim_leg = base.clone();
            claim_leg.claim_dest_script_pubkey = spk.clone();
            assert!(
                matches!(claim_leg.claim_sighash(), Err(SwapError::InvalidProof(_))),
                "claim_sighash must refuse bad claim dest before signing on {chain:?}"
            );
            let mut refund_leg = base.clone();
            refund_leg.refund_dest_script_pubkey = spk;
            assert!(
                matches!(refund_leg.refund_sighash(), Err(SwapError::InvalidProof(_))),
                "refund_sighash must refuse bad refund dest before signing on {chain:?}"
            );
        }

        // `verify_lock`'s refund-destination check in isolation: a fully
        // signed leg whose *refund* destination alone is made a burn
        // script. The claim signature still verifies (its template is
        // untouched), so only verify_lock's own refund validation can
        // reject this -- deleting it lets verify_lock succeed.
        let mut signed = make_leg(chain, 6, 6);
        signed.refund_dest_script_pubkey = vec![0x6a, 0x04, 1, 2, 3, 4];
        assert!(
            matches!(signed.verify_lock(100_000_000), Err(SwapError::InvalidProof(_))),
            "verify_lock must refuse a burn refund dest on {chain:?}"
        );
        let mut signed_claim = make_leg(chain, 6, 6);
        signed_claim.claim_dest_script_pubkey = Vec::new();
        assert!(matches!(
            signed_claim.verify_lock(100_000_000),
            Err(SwapError::InvalidProof(_))
        ));
    }
}

// QA #802 F1.2: the dust floor (and the other `validated_output_value`
// bounds) must be pinned at the sighash gateway, not through a signed
// leg whose mutated amount also invalidates its pre-signed signature.
// These legs are unsigned and carry a valid destination, so deleting
// the `out < dust` branch (or the fee/overflow guards) makes the
// sighashes below succeed and fails this test.
#[test]
fn test_dust_and_amount_bounds_rejected_before_signing() {
    let preimage = sha256(b"bch-forkid-vector");
    for chain in [
        LegacyUtxoChain::DogecoinMainnet,
        LegacyUtxoChain::BitcoinCashMainnet,
        LegacyUtxoChain::DashMainnet,
    ] {
        let dust = chain.dust_limit_atomic();
        let fee = 100_000u64;
        let mut leg = unsigned_leg(chain, 6, 6, &preimage, 880_000);
        assert_eq!(leg.fee_atomic, fee);
        let dest = leg.claim_dest_script_pubkey.clone();

        // One atomic unit below the chain dust floor.
        leg.funding_amount_atomic = fee + dust - 1;
        assert!(
            matches!(leg.claim_sighash(), Err(SwapError::InvalidProof(_))),
            "dust-1 claim output must not be signable on {chain:?}"
        );
        assert!(matches!(leg.refund_sighash(), Err(SwapError::InvalidProof(_))));
        assert!(matches!(
            leg.legacy_sighash(0, 0xffff_fffe, &dest),
            Err(SwapError::InvalidProof(_))
        ));
        // Exactly at the dust floor is signable (pins >=, not >).
        leg.funding_amount_atomic = fee + dust;
        assert!(leg.claim_sighash().is_ok(), "exact-dust output must sign on {chain:?}");
        assert!(leg.refund_sighash().is_ok());

        // Zero and negative (underflowing) outputs.
        leg.funding_amount_atomic = fee;
        assert!(matches!(leg.claim_sighash(), Err(SwapError::InvalidProof(_))));
        leg.funding_amount_atomic = fee - 1;
        assert!(matches!(leg.claim_sighash(), Err(SwapError::InvalidProof(_))));
        assert!(matches!(leg.refund_sighash(), Err(SwapError::InvalidProof(_))));

        // Funding = 9223372036854775808 = i64::MAX + 1 (literal) at both
        // signing gateways; exactly i64::MAX stays signable.
        leg.funding_amount_atomic = 9_223_372_036_854_775_808u64;
        assert!(matches!(leg.claim_sighash(), Err(SwapError::InvalidProof(_))));
        assert!(matches!(leg.refund_sighash(), Err(SwapError::InvalidProof(_))));
        leg.funding_amount_atomic = 9_223_372_036_854_775_807u64; // i64::MAX
        assert!(leg.claim_sighash().is_ok(), "i64::MAX funding must sign on {chain:?}");
    }
}

// QA #802 F1.3: `verify_lock`'s `min_confs >= 1` (0-conf refusal) and
// `expected_amount > 0` gates had no test. Both legs below are fully
// signed and otherwise valid, so deleting either gate makes the call
// succeed and fails this test.
#[test]
fn test_verify_lock_rejects_zero_min_confs_and_zero_expected_amount() {
    for chain in [
        LegacyUtxoChain::DogecoinMainnet,
        LegacyUtxoChain::BitcoinCashMainnet,
        LegacyUtxoChain::DashMainnet,
    ] {
        // 6 confirmations, min_confs = 0: without the 0-conf gate this
        // verifies fine (6 >= 0), so the gate alone rejects it.
        let zero_min = make_leg(chain, 6, 0);
        assert!(
            matches!(zero_min.verify_lock(100_000_000), Err(SwapError::InvalidProof(_))),
            "min_confs == 0 must be refused on {chain:?}"
        );
        // expected_amount == 0 on an otherwise valid lock.
        let good = make_leg(chain, 6, 6);
        assert!(
            matches!(good.verify_lock(0), Err(SwapError::InvalidProof(_))),
            "expected_amount == 0 must be refused on {chain:?}"
        );
        // Boundaries: exact expected amount passes, one unit more fails.
        assert!(good.verify_lock(100_000_000).is_ok());
        assert!(matches!(
            good.verify_lock(100_000_001),
            Err(SwapError::InvalidProof(_))
        ));
    }
    // min_confs boundary: 1 conf against min 1 passes; 0 against 1 is
    // the insufficient-confirmations path, not the 0-conf gate.
    assert!(make_leg(LegacyUtxoChain::DogecoinMainnet, 1, 1).verify_lock(100_000_000).is_ok());
    assert!(matches!(
        make_leg(LegacyUtxoChain::DogecoinMainnet, 0, 1).verify_lock(100_000_000),
        Err(SwapError::InsufficientConfirmations { have: 0, need: 1 })
    ));
}

// QA #802 F1.4: every `validate_descriptor` comparison must be pinned by
// a tamper that only that comparison can catch. `lock_address` and the
// sighash gateways run descriptor validation and nothing
// signature-related, so no ECDSA failure masks a removed comparison
// (the legs are unsigned). The script_hash tamper is *coherent* --
// script_pubkey and address are rebuilt from the fake hash -- so only
// the `hash160(redeem_script) == script_hash` comparison rejects it;
// likewise the redeem_script tamper leaves the stored hash equal to
// the hash of the re-derived script, so only the redeem-script
// comparison rejects it.
#[test]
fn test_validate_descriptor_single_field_tampers_rejected() {
    let preimage = sha256(b"bch-forkid-vector");
    for chain in [LegacyUtxoChain::DogecoinMainnet, LegacyUtxoChain::BitcoinCashMainnet] {
        let base = unsigned_leg(chain, 6, 6, &preimage, 880_000);
        // Positive control: the untampered descriptor validates.
        assert!(base.lock_address().is_ok());
        assert!(base.claim_sighash().is_ok());

        let mut tampers: Vec<(&str, LegacyUtxoHtlcLeg)> = Vec::new();

        let mut l = base.clone();
        l.descriptor.redeem_script = vec![0x51];
        tampers.push(("redeem_script", l));

        // Coherent script_hash: spk + address rebuilt from the fake hash.
        let mut l = base.clone();
        let fake_hash = [0x11u8; 20];
        l.descriptor.script_hash = fake_hash;
        let mut spk = [0u8; 23];
        spk[0] = 0xa9;
        spk[1] = 0x14;
        spk[2..22].copy_from_slice(&fake_hash);
        spk[22] = 0x87;
        l.descriptor.script_pubkey = spk;
        let mut payload = chain.p2sh_version_prefix().to_vec();
        payload.extend_from_slice(&fake_hash);
        l.descriptor.address = base58::encode_check(&payload);
        tampers.push(("script_hash (coherent spk+address)", l));

        let mut l = base.clone();
        l.descriptor.script_hash[0] ^= 1;
        tampers.push(("script_hash alone", l));

        let mut l = base.clone();
        l.descriptor.script_pubkey[10] ^= 1;
        tampers.push(("script_pubkey hash byte", l));

        let mut l = base.clone();
        l.descriptor.script_pubkey[22] = 0x88;
        tampers.push(("script_pubkey OP_EQUAL byte", l));

        let mut l = base.clone();
        l.descriptor.address = "tampered-address-not-the-derived-one".to_string();
        tampers.push(("address alone", l));

        let mut l = base.clone();
        l.descriptor.address.push('x');
        tampers.push(("address appended char", l));

        let mut l = base.clone();
        l.descriptor.hashlock[0] ^= 1;
        tampers.push(("hashlock", l));

        let mut l = base.clone();
        l.descriptor.claim_pubkey_33 = sk_from_scalar(5).compressed_pubkey();
        tampers.push(("claim_pubkey swapped for another valid key", l));

        let mut l = base.clone();
        l.descriptor.refund_pubkey_33 = sk_from_scalar(6).compressed_pubkey();
        tampers.push(("refund_pubkey swapped for another valid key", l));

        let mut l = base.clone();
        l.descriptor.refund_pubkey_33 = l.descriptor.claim_pubkey_33;
        tampers.push(("claim == refund pubkey", l));

        let mut l = base.clone();
        l.descriptor.refund_pubkey_33 = sample_pk(b"refund-pk");
        tampers.push(("off-curve refund pubkey", l));

        let mut l = base.clone();
        l.descriptor.locktime_cltv += 1;
        tampers.push(("locktime_cltv + 1", l));

        let mut l = base.clone();
        l.descriptor.locktime_cltv = 0;
        tampers.push(("locktime_cltv = 0", l));

        let mut l = base.clone();
        l.descriptor.locktime_cltv = 500_000_000;
        tampers.push(("locktime_cltv = 500_000_000", l));

        // Chain alone: redeem/hash/spk are chain-independent, so only
        // the address-prefix re-derivation catches a chain swap.
        let mut l = base.clone();
        l.descriptor.chain = if chain == LegacyUtxoChain::DogecoinMainnet {
            LegacyUtxoChain::DashMainnet
        } else {
            LegacyUtxoChain::DogecoinMainnet
        };
        tampers.push(("chain swapped (address prefix)", l));

        let mut l = base.clone();
        l.descriptor.chain = if chain == LegacyUtxoChain::DogecoinMainnet {
            LegacyUtxoChain::DogecoinTestnet
        } else {
            LegacyUtxoChain::BitcoinCashTestnet
        };
        tampers.push(("chain mainnet->testnet (address prefix)", l));

        for (name, leg) in tampers {
            assert!(leg.lock_address().is_err(), "lock_address must reject {name} on {chain:?}");
            assert!(leg.claim_sighash().is_err(), "claim_sighash must reject {name} on {chain:?}");
            assert!(leg.refund_sighash().is_err(), "refund_sighash must reject {name} on {chain:?}");
            assert!(leg.verify_lock(100_000_000).is_err(), "verify_lock must reject {name} on {chain:?}");
            assert!(
                leg.claim_with_secret(&preimage).is_err(),
                "claim_with_secret must reject {name} on {chain:?}"
            );
            assert!(leg.build_refund().is_err(), "build_refund must reject {name} on {chain:?}");
        }
    }

    // Extraction in isolation: a genuine claim artifact from a valid leg,
    // presented to a leg copy whose descriptor `address` (or
    // `script_pubkey`) alone was tampered. Neither field is used by the
    // extraction logic itself, so only `validate_descriptor` running in
    // `extract_secret_from_claim` can reject these.
    let doge_preimage = sha256(b"doge-htlc-secret-v1");
    let good = signed_leg(unsigned_leg(
        LegacyUtxoChain::DogecoinMainnet,
        6,
        6,
        &doge_preimage,
        5_500_100,
    ));
    let claim = good.claim_with_secret(&doge_preimage).unwrap();
    assert_eq!(good.extract_secret_from_claim(&claim).unwrap(), doge_preimage);
    let mut addr_tampered = good.clone();
    addr_tampered.descriptor.address = "tampered-address-not-the-derived-one".to_string();
    assert!(addr_tampered.extract_secret_from_claim(&claim).is_err());
    let mut spk_tampered = good.clone();
    spk_tampered.descriptor.script_pubkey[10] ^= 1;
    assert!(spk_tampered.extract_secret_from_claim(&claim).is_err());
    let mut hash_tampered = good.clone();
    hash_tampered.descriptor.script_hash[0] ^= 1;
    assert!(hash_tampered.extract_secret_from_claim(&claim).is_err());
}
