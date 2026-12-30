//! Attack tests for Gemini red-team PR #1065 blockers B-1/B-2/B-4/B-5.
//! Each fails on the pre-fix code (mid-file truncation, poison anchor,
//! 0x82 sighash, holder overwrite, bogus P2A) and passes after.
use mastercoin_ledger_core::daemon::{AnchorTracker, ObservedAnchor};
use mastercoin_ledger_core::wal::WalRecord;
use mastercoin_ledger_core::*;
fn acct(seed: u8) -> AccountId { let mut a=[0u8;33]; a[0]=0x02; a[1]=seed; a }
fn fake_sign(account:&AccountId,message:&[u8])->Signature{let mut s=[0u8;64];for i in 0..64{let mut v=account[i%33]^0xA5;for(j,b)in message.iter().enumerate(){if j%64==i{v^=b^(j as u8);}}s[i]=v;}s}

#[test]
fn b1_midfile_checksum_fails_closed_not_truncate() {
    let r1 = WalRecord::EpochAnchored{epoch:0,state_commitment:[1;32],payload_commitment:[2;32],anchor_txid:[3;32]}.encode().unwrap();
    let r2 = WalRecord::EpochAnchored{epoch:1,state_commitment:[4;32],payload_commitment:[5;32],anchor_txid:[6;32]}.encode().unwrap();
    let r3 = WalRecord::EpochAnchored{epoch:2,state_commitment:[7;32],payload_commitment:[8;32],anchor_txid:[9;32]}.encode().unwrap();
    let mut bytes = [r1.clone(), r2.clone(), r3.clone()].concat();
    bytes[r1.len()+6] ^= 0xFF; // corrupt middle record payload
    assert_eq!(recover_wal_bytes(&bytes), Err(LedgerError::WalChecksumMismatch));
}
#[test]
fn b1_zero_tail_is_torn_not_unknown_tag() {
    let r1 = WalRecord::EpochAnchored{epoch:0,state_commitment:[1;32],payload_commitment:[2;32],anchor_txid:[3;32]}.encode().unwrap();
    let mut bytes = r1.clone(); bytes.extend_from_slice(&[0u8;32]);
    let rec = recover_wal_bytes(&bytes).expect("zero tail is torn tail");
    assert_eq!(rec.committed_len, r1.len());
}
#[test]
fn b1_midfile_unknown_tag_fails_closed() {
    let r1 = WalRecord::EpochAnchored{epoch:0,state_commitment:[1;32],payload_commitment:[2;32],anchor_txid:[3;32]}.encode().unwrap();
    let mut bad = WalRecord::EpochAnchored{epoch:1,state_commitment:[4;32],payload_commitment:[5;32],anchor_txid:[6;32]}.encode().unwrap();
    bad[4]=0x7F;
    let r3 = WalRecord::EpochAnchored{epoch:2,state_commitment:[7;32],payload_commitment:[8;32],anchor_txid:[9;32]}.encode().unwrap();
    let bytes=[r1,bad,r3].concat();
    assert!(matches!(recover_wal_bytes(&bytes), Err(LedgerError::WalUnknownTag(0x7F))));
}
#[test]
fn b2_poison_anchor_does_not_brick_honest_winner_for() {
    let mut tr = AnchorTracker::new();
    tr.observe_confirmed(ObservedAnchor::new([0xAA;32],0,[0xFF;32],[0xFF;32],Some(100),Some(1)));
    tr.observe_confirmed(ObservedAnchor::new([0xBB;32],0,[1;32],[2;32],Some(100),Some(2)));
    let w = tr.winner_for(0,&[1;32],&[2;32]).expect("honest winner");
    assert_eq!(w.txid,[0xBB;32]);
    assert_eq!(w.merged_root, merged_anchor_root(&[1;32],&[2;32]));
    assert_ne!(merged_anchor_root(&[1;32],&[2;32]), [0;32]);
}
#[test]
fn b4_sighash_82_and_holder_overwrite_and_empty_funders_refused() {
    let (alice,bob)=(acct(1),acct(2));
    let transfer=Transfer{from:alice,to:bob,asset:31,amount:10,nonce:0};
    let sig=fake_sign(&alice,&transfer.signing_bytes(LedgerNetwork::Signet));
    let signed=SignedTransfer{transfer,signature:sig};
    assert!(RelayEnvelope::new(signed.clone(),0x82,[0xAA;36],[0u8;64]).is_err());
    assert!(RelayEnvelope::new(signed.clone(),0x80,[0xAA;36],[0u8;64]).is_err());
    assert!(RelayEnvelope::new(signed.clone(),u32::MAX,[0xAA;36],[0u8;64]).is_err());
    let auth=fake_sign(&alice,&relay_holder_authorization_message(&signed,SIGHASH_ALL_ANYONECANPAY,&[0xAA;36],LedgerNetwork::Signet));
    let env=RelayEnvelope::new(signed,SIGHASH_ALL_ANYONECANPAY,[0xAA;36],auth).unwrap();
    let pkg=attach_fees(env,FeeAttachment{funder_prevouts:vec![[0xF0;36]],fee_sats:500,via_p2a:false},LedgerNetwork::Signet).unwrap();
    let mut forged=pkg.clone(); forged.envelope.holder_prevout=[0x99;36];
    assert!(verify_relay_package(&forged,LedgerNetwork::Signet).is_err(), "holder_prevout is digest-bound");
    let mut empty=pkg.clone(); empty.attachment.funder_prevouts=vec![]; empty.attachment.via_p2a=false;
    assert!(verify_relay_package(&empty,LedgerNetwork::Signet).is_err());
    let mut dup=pkg.clone(); dup.attachment.funder_prevouts=vec![[0xF0;36],[0xF0;36]];
    assert!(verify_relay_package(&dup,LedgerNetwork::Signet).is_err());
    let mut p2a_mix=pkg.clone(); p2a_mix.attachment.via_p2a=true;
    assert!(verify_relay_package(&p2a_mix,LedgerNetwork::Signet).is_err());
}
#[test]
fn b5_funded_cpfp_carrier_and_der_vbyte_pair() {
    // Superseded by red-team round 2 B-5: the carrier's third
    // output is a funded P2WPKH CPFP output (a 0-sat P2A output is
    // dust-rejected on Core 24.1), and honest 70-72B DER sigs
    // measure in the pinned {195,196} set. P2A_SCRIPT remains only
    // as the relay CPFP marker constant.
    assert_eq!(P2A_SCRIPT,[0x51,0x02,0x4e,0x73]);
    assert!(ANCHOR_CPFP_VALUE_SATS >= 294);
    assert_eq!(anchor_carrier_vbytes(),196);
    assert_eq!(ANCHOR_CARRIER_PINNED_VBYTES,196);
    for n in 70..=72 { assert!(is_pinned_carrier_vbytes(anchor_carrier_vbytes_for_sig_len(n)), "sig len {n}"); }
    assert!(!is_pinned_carrier_vbytes(178));
}
