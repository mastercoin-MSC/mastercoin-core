//! Regression/attack tests for Gemini red-team FAIL on PR #1065 head
//! f174c8f10b (REDTEAM-GEMINI-PR-1065-f174c8f10b), blockers B-1/B-2/B-4/B-5
//! plus B-6 mutation-killers M2/M4. Written against the unmodified head
//! first: every test below failed there (see job evidence) and passes
//! after the fix.
use mastercoin_ledger_core::daemon::{AnchorTracker, FileWalSink, LedgerDaemon, ObservedAnchor, VecWalSink as DaemonVecWalSink};
use mastercoin_ledger_core::wal::WalRecord;
use mastercoin_ledger_core::*;
const ASSET: u32 = 31;
const HEIGHT: i64 = 900_000;
fn acct(seed: u8) -> AccountId { let mut a=[0u8;33]; a[0]=0x02; a[1]=seed; a }
fn fake_sign(account:&AccountId,message:&[u8])->Signature{let mut s=[0u8;64];for i in 0..64{let mut v=account[i%33]^0xA5;for(j,b)in message.iter().enumerate(){if j%64==i{v^=b^(j as u8);}}s[i]=v;}s}
struct FakeVerifier;
impl SignatureVerifier for FakeVerifier { fn verify(&self,a:&AccountId,m:&[u8],s:&Signature)->bool{&fake_sign(a,m)==s} }
#[derive(Default)] struct FakeDeposits{confirmed:Vec<DepositProof>}
impl DepositVerifier for FakeDeposits{fn verify_deposit(&self,p:&DepositProof)->Result<(),LedgerError>{if self.confirmed.iter().any(|d|d==p){Ok(())}else{Err(LedgerError::DepositUnconfirmed)}}}
struct NoL1Exits;
impl L1ExitVerifier for NoL1Exits{fn verify_l1_exit(&self,_:&L1ExitProof)->Result<(),LedgerError>{Err(LedgerError::L1ExitUnconfirmed)}}
fn signed_transfer(net:LedgerNetwork,from:AccountId,to:AccountId,amount:u64,nonce:u64)->SignedTransfer{let t=Transfer{from,to,asset:ASSET,amount,nonce};let signature=fake_sign(&from,&t.signing_bytes(net));SignedTransfer{transfer:t,signature}}
fn funded_daemon(net:LedgerNetwork)->(LedgerDaemon<DaemonVecWalSink>,FakeDeposits){
 let proof=DepositProof{deposit_id:[7u8;36],account:acct(1),asset:ASSET,amount:1_000,l1_height:100,l1_confirmations:MIN_L1_CONFIRMATIONS};
 let deposits=FakeDeposits{confirmed:vec![proof.clone()]};
 let mut d=LedgerDaemon::new(net,DaemonVecWalSink::default());
 d.submit(&Transition::PegInCredit{proof,exit_precommitment:None},HEIGHT,&FakeVerifier,&deposits,&NoL1Exits).expect("fund");
 (d,deposits)}
fn three_records()->(Vec<u8>,Vec<u8>,Vec<u8>,Vec<u8>){
 let r1=WalRecord::EpochAnchored{epoch:0,state_commitment:[1;32],payload_commitment:[2;32],anchor_txid:[3;32]}.encode().unwrap();
 let r2=WalRecord::EpochAnchored{epoch:1,state_commitment:[4;32],payload_commitment:[5;32],anchor_txid:[6;32]}.encode().unwrap();
 let r3=WalRecord::EpochAnchored{epoch:2,state_commitment:[7;32],payload_commitment:[8;32],anchor_txid:[9;32]}.encode().unwrap();
 (vec![r1.clone(),r2.clone(),r3.clone()].concat(),r1,r2,r3)}
// ---- B-1 ----
#[test] fn b1_len_header_bitflip_midfile_fails_closed(){
 let (mut bytes,r1,_,_)=three_records();
 bytes[r1.len()+1]^=0x02; // report poc1a: corrupt Record2 len header
 assert!(recover_wal_bytes(&bytes).is_err(), "mid-file len corruption must fail closed, not truncate committed records");
}
#[test] fn b1_final_record_payload_bitrot_fails_closed(){
 let (mut bytes,r1,r2,_)=three_records();
 bytes[r1.len()+r2.len()+8]^=0x01; // corrupt final committed record payload
 assert_eq!(recover_wal_bytes(&bytes),Err(LedgerError::WalChecksumMismatch));
}
#[test] fn b1_len_zeroed_midfile_fails_closed(){
 let (mut bytes,r1,_,_)=three_records();
 for i in 0..4{bytes[r1.len()+i]=0;}
 assert!(recover_wal_bytes(&bytes).is_err());
}
#[test] fn b1_complete_ff_record_at_eof_fails_i10(){
 let (_,r1,_,_)=three_records();
 // Build a complete frame with unknown tag 0xFF and valid checksum shape:
 // take r1 frame, retag; decode checks tag before checksum (frozen precedence).
 let mut bad=r1.clone(); bad[4]=0xFF;
 let bytes=[r1.clone(),bad].concat();
 assert_eq!(recover_wal_bytes(&bytes),Err(LedgerError::WalUnknownTag(0xFF)));
}
#[test] fn b1_file_recovery_does_not_truncate_corrupt_committed_wal(){
 // Replayable committed records: peg-in 1000, transfer 400, transfer 100.
 let p1=WalRecord::PegInCredited{deposit_id:[7u8;36],account:acct(1),asset:ASSET,amount:1_000,exit_precommitment:None}.encode().unwrap();
 let t1=WalRecord::TransferApplied{from:acct(1),to:acct(2),asset:ASSET,amount:400,nonce:0}.encode().unwrap();
 let t2=WalRecord::TransferApplied{from:acct(1),to:acct(2),asset:ASSET,amount:100,nonce:1}.encode().unwrap();
 let mut bytes=[p1.clone(),t1.clone(),t2.clone()].concat();
 let dir=std::env::temp_dir().join(format!("mcl-b1-{}",std::process::id())); std::fs::create_dir_all(&dir).unwrap();
 let path=dir.join("ledger.wal");
 bytes[p1.len()+t1.len()+10]^=0x01; // bit-rot in final committed record
 std::fs::write(&path,&bytes).unwrap();
 let res=FileWalSink::open_and_recover(&path,LedgerNetwork::Regtest);
 assert!(res.is_err(), "corrupt committed WAL must fail closed");
 assert_eq!(std::fs::metadata(&path).unwrap().len(),bytes.len() as u64,"file must NOT be set_len-truncated on corruption");
 let _=std::fs::remove_dir_all(&dir);
}
#[test] fn b1_incomplete_tail_and_zero_tail_still_recover(){
 let (_,r1,r2,_)=three_records();
 let mut torn=[r1.clone(),r2.clone()].concat(); torn.extend_from_slice(&[0u8;16]);
 assert_eq!(recover_wal_bytes(&torn).unwrap().committed_len,r1.len()+r2.len());
 let third=WalRecord::TransferApplied{from:acct(1),to:acct(2),asset:ASSET,amount:5,nonce:0}.encode().unwrap();
 let mut torn2=[r1.clone(),r2.clone()].concat(); torn2.extend_from_slice(&third[..third.len()/2]);
 assert_eq!(recover_wal_bytes(&torn2).unwrap().committed_len,r1.len()+r2.len());
}
// ---- B-2 ----
#[test] fn b2_winner_works_for_merged_root_only_anchors(){
 let mut tr=AnchorTracker::new();
 let root=merged_anchor_root(&[1;32],&[2;32]);
 tr.observe_confirmed(ObservedAnchor::from_merged_root([0xAA;32],0,root,Some(100),Some(1)));
 assert_eq!(tr.winner(0).map(|a|a.txid),Some([0xAA;32]),"winner must not self-hash-filter merged-only anchors to None");
}
#[test] fn b2_observe_confirmed_rejects_negative_height_and_missing_index(){
 let mut tr=AnchorTracker::new();
 tr.observe_confirmed(ObservedAnchor::new([0xAA;32],0,[1;32],[2;32],Some(-1),Some(0)));
 assert!(tr.winner(0).is_none() && !tr.is_confirmed(&[0xAA;32]),"negative height must never count as confirmed");
 let mut tr2=AnchorTracker::new();
 tr2.observe_confirmed(ObservedAnchor::new([0xBB;32],0,[1;32],[2;32],Some(5),None));
 assert!(!tr2.is_confirmed(&[0xBB;32]));
}
#[test] fn b2_unwound_anchor_stays_dead_after_restart_and_reanchor_works(){
 // Build WAL via core directly: peg-in, anchor epoch0, unwind epoch0.
 let net=LedgerNetwork::Signet; let (alice,_bob)=(acct(1),acct(2));
 let proof=DepositProof{deposit_id:[7u8;36],account:alice,asset:ASSET,amount:1_000,l1_height:100,l1_confirmations:MIN_L1_CONFIRMATIONS};
 let deposits=FakeDeposits{confirmed:vec![proof.clone()]};
 let mut state=LedgerState::with_network(net); let mut wal=DaemonVecWalSink::default();
 state.apply_transition(&Transition::PegInCredit{proof,exit_precommitment:None},&FakeVerifier,&deposits,&NoL1Exits,&mut wal).unwrap();
 let sc=state.state_commitment().unwrap(); let pc=[0xC0;32]; let txid1=[0xD1;32];
 state.apply_transition(&Transition::EpochAnchor{epoch:0,anchor_txid:txid1,state_commitment:sc,payload_commitment:pc},&FakeVerifier,&deposits,&NoL1Exits,&mut wal).unwrap();
 state.apply_transition(&Transition::UnwindEpoch{epoch:0},&FakeVerifier,&deposits,&NoL1Exits,&mut wal).unwrap();
 let (mut loaded,_)=load_daemon_from_wal_bytes(&wal.bytes,net).expect("restart");
 assert!(!loaded.anchors.is_confirmed(&txid1),"unwound anchor must not resurrect as confirmed (0,0)");
 assert_eq!(loaded.anchors.winner(0).map(|a|a.txid),None);
 // Canonical replacement anchor confirms on L1 and must be accepted.
 let txid2=[0xD2;32]; let sc2=loaded.state_commitment().unwrap();
 loaded.anchors.observe_confirmed(ObservedAnchor::new(txid2,0,sc2,pc,Some(900_001),Some(1)));
 loaded.submit(&Transition::EpochAnchor{epoch:0,anchor_txid:txid2,state_commitment:sc2,payload_commitment:pc},HEIGHT,&FakeVerifier,&deposits,&NoL1Exits).expect("canonical re-anchor after unwind+restart");
 assert_eq!(loaded.current_epoch(),1);
}
#[test] fn b2_competing_payloads_same_block_cannot_fork(){
 // poc2b: same state, two payloads confirmed same block, idx1 honest, idx2 garbage.
 // Two independent daemons must not both accept their own anchor.
 let mk=||{let (mut d,dep)=funded_daemon(LedgerNetwork::Signet); let sc=d.state_commitment().unwrap();
   d.anchors.observe_confirmed(ObservedAnchor::new([0xE1;32],0,sc,[0xC0;32],Some(HEIGHT),Some(1)));
   d.anchors.observe_confirmed(ObservedAnchor::new([0xE2;32],0,sc,[0xFF;32],Some(HEIGHT),Some(2)));
   (d,dep,sc)};
 let (mut n1,dep1,sc)=mk();
 assert!(n1.submit(&Transition::EpochAnchor{epoch:0,anchor_txid:[0xE1;32],state_commitment:sc,payload_commitment:[0xC0;32]},HEIGHT,&FakeVerifier,&dep1,&NoL1Exits).is_ok(),"first-valid wins");
 let (mut n2,dep2,sc2)=mk();
 assert_eq!(n2.submit(&Transition::EpochAnchor{epoch:0,anchor_txid:[0xE2;32],state_commitment:sc2,payload_commitment:[0xFF;32]},HEIGHT,&FakeVerifier,&dep2,&NoL1Exits),Err(DaemonError::AnchorNotWinner),"later competing payload must lose FP-4 even if caller prefers it");
 // With a verified-payload registry, an earlier poison payload cannot
 // block the honest verified anchor either.
 let (mut n4,dep4)=funded_daemon(LedgerNetwork::Signet); let sc4=n4.state_commitment().unwrap();
 n4.anchors.observe_confirmed(ObservedAnchor::new([0xE3;32],0,sc4,[0xFF;32],Some(HEIGHT),Some(1)));
 n4.anchors.observe_confirmed(ObservedAnchor::new([0xE4;32],0,sc4,[0xC0;32],Some(HEIGHT),Some(2)));
 n4.register_verified_payload_commitment(0,[0xC0;32]);
 assert!(n4.submit(&Transition::EpochAnchor{epoch:0,anchor_txid:[0xE3;32],state_commitment:sc4,payload_commitment:[0xFF;32]},HEIGHT,&FakeVerifier,&dep4,&NoL1Exits).is_err(),"unverified poison payload refused");
 assert!(n4.submit(&Transition::EpochAnchor{epoch:0,anchor_txid:[0xE4;32],state_commitment:sc4,payload_commitment:[0xC0;32]},HEIGHT,&FakeVerifier,&dep4,&NoL1Exits).is_ok(),"honest verified anchor not blocked by poison");
 // M2 mutation-killer: state commitment mismatch at submit must refuse.
 let (mut n3,dep3,sc3)=mk();
 let mut wrong=sc3; wrong[0]^=1;
 assert!(n3.submit(&Transition::EpochAnchor{epoch:0,anchor_txid:[0xE1;32],state_commitment:wrong,payload_commitment:[0xC0;32]},HEIGHT,&FakeVerifier,&dep3,&NoL1Exits).is_err());
}
// ---- B-4 / M4 (structural part; authorization part added with fix API) ----
fn authorized_env(signed:SignedTransfer,prevout:[u8;36],net:LedgerNetwork,holder:&AccountId)->RelayEnvelope{
 let auth=fake_sign(holder,&relay_holder_authorization_message(&signed,SIGHASH_ALL_ANYONECANPAY,&prevout,net));
 RelayEnvelope::new(signed,SIGHASH_ALL_ANYONECANPAY,prevout,auth).unwrap()}
#[test] fn b4_relayer_cannot_overwrite_holder_prevout(){
 let (alice,bob)=(acct(1),acct(2));
 let (mut daemon,deposits)=funded_daemon(LedgerNetwork::Regtest);
 let signed=signed_transfer(LedgerNetwork::Regtest,alice,bob,300,0);
 // Honest holder envelope (prevout 0x11..) relays fine.
 let honest=attach_fees(authorized_env(signed.clone(),[0x11;36],LedgerNetwork::Regtest,&alice),FeeAttachment{funder_prevouts:vec![[0x22;36]],fee_sats:500,via_p2a:false},LedgerNetwork::Regtest).unwrap();
 daemon.submit_relayed_transfer(&honest,10,&FakeVerifier,&deposits,&NoL1Exits).expect("authorized relay");
 assert_eq!(daemon.balance_of(&bob,ASSET),300);
 // Mallory (no holder key): reuses Alice's authorization made for 0x11..,
 // claims holder prevout is 0x99.., puts Alice's real 0x11.. in funders,
 // recomputes the unkeyed digest via attach_fees. Pre-fix this returned Ok.
 let signed2=signed_transfer(LedgerNetwork::Regtest,alice,bob,300,1);
 let mut forged_env=authorized_env(signed2,[0x11;36],LedgerNetwork::Regtest,&alice);
 forged_env.holder_prevout=[0x99;36];
 let forged=attach_fees(forged_env,FeeAttachment{funder_prevouts:vec![[0x11;36]],fee_sats:500,via_p2a:false},LedgerNetwork::Regtest).unwrap();
 assert!(verify_relay_package(&forged,LedgerNetwork::Regtest).is_ok(),"structural digest alone passes - that was the bug");
 assert!(daemon.submit_relayed_transfer(&forged,10,&FakeVerifier,&deposits,&NoL1Exits).is_err(),"unauthenticated holder_prevout must not bypass FP-1");
 assert_eq!(daemon.balance_of(&bob,ASSET),300);
}
#[test] fn b4_m4_via_p2a_valid_and_funder_cap(){
 let (alice,bob)=(acct(1),acct(2));
 let signed=signed_transfer(LedgerNetwork::Regtest,alice,bob,10,0);
 let env=authorized_env(signed.clone(),[0x11;36],LedgerNetwork::Regtest,&alice);
 let pkg=attach_fees(env.clone(),FeeAttachment{funder_prevouts:vec![],fee_sats:500,via_p2a:true},LedgerNetwork::Regtest).expect("valid via_p2a CPFP relay");
 assert!(verify_relay_package(&pkg,LedgerNetwork::Regtest).is_ok());
 let many:Vec<[u8;36]>=(0..17u8).map(|i|[i.wrapping_add(0x30);36]).collect();
 assert!(attach_fees(env,FeeAttachment{funder_prevouts:many,fee_sats:500,via_p2a:false},LedgerNetwork::Regtest).is_err(),">16 funders refused");
}
// ---- B-5 ----
#[test] fn b5_carrier_funded_and_der_pair(){
 assert!(ANCHOR_CPFP_VALUE_SATS>=294,"funded CPFP output clears P2WPKH dust on Core 24.1");
 assert_eq!(ANCHOR_CARRIER_VBYTES_ALLOWED,[195,196]);
 for n in 70..=72{assert!(is_pinned_carrier_vbytes(anchor_carrier_vbytes_for_sig_len(n)));}
 assert_eq!(anchor_carrier_vbytes_for_sig_len(70),195);
 assert!(!is_pinned_carrier_vbytes(197));
}
// ---- B-1 checkpoint path ----
#[test] fn b1_checkpoint_authoritative_over_torn_garbage_tail(){
 // Simulate FileWalSink: write a WAL through load path twice; second
 // open creates .ckpt. Then append garbage complete-frame tail: with a
 // valid checkpoint it is discarded, not a startup brick (poc1 part 1c).
 let dir=std::env::temp_dir().join(format!("mcl-b1ck-{}",std::process::id())); std::fs::create_dir_all(&dir).unwrap();
 let path=dir.join("ledger.wal");
 let p1=WalRecord::PegInCredited{deposit_id:[7u8;36],account:acct(1),asset:ASSET,amount:1_000,exit_precommitment:None}.encode().unwrap();
 std::fs::write(&path,&p1).unwrap();
 let (_d,_r)=load_daemon_from_file(&path,LedgerNetwork::Regtest).expect("first open creates checkpoint"); drop(_d);
 let mut withgarbage=p1.clone(); let mut bad=p1.clone(); bad[4]=0x7F; withgarbage.extend_from_slice(&bad);
 std::fs::write(&path,&withgarbage).unwrap();
 let (d2,r2)=load_daemon_from_file(&path,LedgerNetwork::Regtest).expect("checkpoint: garbage beyond committed len is tail");
 assert_eq!(r2.committed_len,p1.len()); assert_eq!(d2.balance_of(&acct(1),ASSET),1_000); drop(d2);
 // But corruption INSIDE the checkpointed prefix fails closed & untouched.
 let mut corrupt=std::fs::read(&path).unwrap(); corrupt[10]^=0x01; std::fs::write(&path,&corrupt).unwrap();
 let len_before=corrupt.len();
 assert!(load_daemon_from_file(&path,LedgerNetwork::Regtest).is_err());
 assert_eq!(std::fs::metadata(&path).unwrap().len(),len_before as u64);
 let _=std::fs::remove_dir_all(&dir);
}
// ---- B-2 merged-only anchors need a verified payload ----
#[test] fn b2_merged_only_anchor_requires_registered_payload(){
 let (mut daemon,deposits)=funded_daemon(LedgerNetwork::Signet);
 let sc=daemon.state_commitment().unwrap(); let pc=[0xC0;32]; let txid=[0xF1;32];
 daemon.anchors.observe_confirmed(ObservedAnchor::from_merged_root(txid,0,merged_anchor_root(&sc,&pc),Some(HEIGHT),Some(0)));
 let t=Transition::EpochAnchor{epoch:0,anchor_txid:txid,state_commitment:sc,payload_commitment:pc};
 assert!(daemon.submit(&t,HEIGHT,&FakeVerifier,&deposits,&NoL1Exits).is_err(),"unverified payload half");
 daemon.register_verified_payload_commitment(0,pc);
 daemon.submit(&t,HEIGHT,&FakeVerifier,&deposits,&NoL1Exits).expect("verified payload anchors");
 assert_eq!(daemon.current_epoch(),1);
}
// ---- QA-1 (PR #1090 Muse QA 1-of-2 FAIL): FP-4 fork through the
// merged-root-only branch. Merged-only is the realistic L1 path
// (MCLA payloads carry only (epoch, merged_root)); the merged-only
// race must run over ALL confirmed anchors committing this state
// with a verified payload, not just the submitted payload's own
// root class.
#[test] fn qa1_merged_only_competing_verified_payloads_cannot_fork(){
 // QA probe: epoch 0, one state_commitment, two merged-only anchors
 // P_A at (900000,1) and P_B at (900000,2), both payloads honestly
 // verified (two sponsor batches over one transitions root). Every
 // node must anchor P_A regardless of local submission order.
 let (pa,pb)=([0xA1;32],[0xB2;32]); let (txa,txb)=([0x1A;32],[0x2B;32]);
 let mk=||{let (mut d,dep)=funded_daemon(LedgerNetwork::Signet); let sc=d.state_commitment().unwrap();
   d.anchors.observe_confirmed(ObservedAnchor::from_merged_root(txa,0,merged_anchor_root(&sc,&pa),Some(HEIGHT),Some(1)));
   d.anchors.observe_confirmed(ObservedAnchor::from_merged_root(txb,0,merged_anchor_root(&sc,&pb),Some(HEIGHT),Some(2)));
   d.register_verified_payload_commitment(0,pa);
   d.register_verified_payload_commitment(0,pb);
   (d,dep,sc)};
 // Node 1 submits the tx_index=2 anchor first: must lose to the
 // earlier valid tx_index=1 anchor it already observed.
 let (mut n1,dep1,sc1)=mk();
 assert_eq!(n1.submit(&Transition::EpochAnchor{epoch:0,anchor_txid:txb,state_commitment:sc1,payload_commitment:pb},HEIGHT,&FakeVerifier,&dep1,&NoL1Exits),Err(DaemonError::AnchorNotWinner),"merged-only tx_index=2 must lose FP-4 to earlier verified tx_index=1");
 assert_eq!(n1.current_epoch(),0,"losing anchor must not settle the epoch");
 n1.submit(&Transition::EpochAnchor{epoch:0,anchor_txid:txa,state_commitment:sc1,payload_commitment:pa},HEIGHT,&FakeVerifier,&dep1,&NoL1Exits).expect("earliest verified merged-only anchor wins");
 assert_eq!(n1.current_epoch(),1);
 // Node 2 submits in chain order and anchors the same payload:
 // no fork across submission orders.
 let (mut n2,dep2,sc2)=mk();
 n2.submit(&Transition::EpochAnchor{epoch:0,anchor_txid:txa,state_commitment:sc2,payload_commitment:pa},HEIGHT,&FakeVerifier,&dep2,&NoL1Exits).expect("tx_index=1 anchors on every node");
 assert_eq!(n2.current_epoch(),1);
}
#[test] fn qa1_cross_class_competing_verified_payloads_cannot_fork(){
 // The unified FP-4 field spans anchor representations: an earlier
 // merged-only anchor blocks a later unpacked one and vice versa.
 let (pa,pb)=([0xA1;32],[0xB2;32]); let (txa,txb)=([0x1A;32],[0x2B;32]);
 // Earlier merged-only (P_A, idx1) vs later unpacked (P_B, idx2).
 let (mut n1,dep1)=funded_daemon(LedgerNetwork::Signet); let sc1=n1.state_commitment().unwrap();
 n1.anchors.observe_confirmed(ObservedAnchor::from_merged_root(txa,0,merged_anchor_root(&sc1,&pa),Some(HEIGHT),Some(1)));
 n1.anchors.observe_confirmed(ObservedAnchor::new(txb,0,sc1,pb,Some(HEIGHT),Some(2)));
 n1.register_verified_payload_commitment(0,pa); n1.register_verified_payload_commitment(0,pb);
 assert_eq!(n1.submit(&Transition::EpochAnchor{epoch:0,anchor_txid:txb,state_commitment:sc1,payload_commitment:pb},HEIGHT,&FakeVerifier,&dep1,&NoL1Exits),Err(DaemonError::AnchorNotWinner),"later unpacked anchor loses to earlier merged-only verified anchor");
 n1.submit(&Transition::EpochAnchor{epoch:0,anchor_txid:txa,state_commitment:sc1,payload_commitment:pa},HEIGHT,&FakeVerifier,&dep1,&NoL1Exits).expect("earlier merged-only anchor wins");
 // Earlier unpacked (P_A, idx1) vs later merged-only (P_B, idx2).
 let (mut n2,dep2)=funded_daemon(LedgerNetwork::Signet); let sc2=n2.state_commitment().unwrap();
 n2.anchors.observe_confirmed(ObservedAnchor::new(txa,0,sc2,pa,Some(HEIGHT),Some(1)));
 n2.anchors.observe_confirmed(ObservedAnchor::from_merged_root(txb,0,merged_anchor_root(&sc2,&pb),Some(HEIGHT),Some(2)));
 n2.register_verified_payload_commitment(0,pa); n2.register_verified_payload_commitment(0,pb);
 assert_eq!(n2.submit(&Transition::EpochAnchor{epoch:0,anchor_txid:txb,state_commitment:sc2,payload_commitment:pb},HEIGHT,&FakeVerifier,&dep2,&NoL1Exits),Err(DaemonError::AnchorNotWinner),"later merged-only anchor loses to earlier unpacked verified anchor");
}
#[test] fn qa1_unverified_merged_only_poison_cannot_block_honest_later_anchor(){
 // The unified field only contains anchors committing a VERIFIED
 // payload: an earlier merged-only poison root whose payload this
 // daemon never verified must not brick the honest later anchor.
 let (mut daemon,deposits)=funded_daemon(LedgerNetwork::Signet);
 let sc=daemon.state_commitment().unwrap(); let honest=[0xA1;32];
 daemon.anchors.observe_confirmed(ObservedAnchor::from_merged_root([0x1A;32],0,merged_anchor_root(&sc,&[0xFF;32]),Some(HEIGHT),Some(1)));
 daemon.anchors.observe_confirmed(ObservedAnchor::from_merged_root([0x2B;32],0,merged_anchor_root(&sc,&honest),Some(HEIGHT),Some(2)));
 daemon.register_verified_payload_commitment(0,honest);
 daemon.submit(&Transition::EpochAnchor{epoch:0,anchor_txid:[0x2B;32],state_commitment:sc,payload_commitment:honest},HEIGHT,&FakeVerifier,&deposits,&NoL1Exits).expect("honest verified merged-only anchor not blocked by unverified poison");
 assert_eq!(daemon.current_epoch(),1);
}
