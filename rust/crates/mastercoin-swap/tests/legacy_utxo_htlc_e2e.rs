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
