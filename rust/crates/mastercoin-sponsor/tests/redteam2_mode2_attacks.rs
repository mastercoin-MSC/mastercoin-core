//! Regression tests for Gemini red-team B-3 + B-6/M1 on f174c8f10b.
//! Uses real on-curve compressed pubkeys (G and 2G).
use mastercoin_sponsor::mode2::*;
use mastercoin_wire::hash::sha256;
fn fake_sign(pk:&[u8;33],m:&[u8])->[u8;64]{let mut a=pk.to_vec();a.extend_from_slice(m);let mut b=m.to_vec();b.extend_from_slice(pk);let mut o=[0u8;64];o[..32].copy_from_slice(&sha256(&a));o[32..].copy_from_slice(&sha256(&b));o}
struct FakeVerifier;
impl AttributionKeyVerifier for FakeVerifier{fn verify(&self,pk:&[u8;33],m:&[u8],s:&[u8;64])->bool{&fake_sign(pk,m)==s}}
pub const G:[u8;33]=[0x02,0x79,0xbe,0x66,0x7e,0xf9,0xdc,0xbb,0xac,0x55,0xa0,0x62,0x95,0xce,0x87,0x0b,0x07,0x02,0x9b,0xfc,0xdb,0x2d,0xce,0x28,0xd9,0x59,0xf2,0x81,0x5b,0x16,0xf8,0x17,0x98];
pub const G2:[u8;33]=[0x02,0xc6,0x04,0x7f,0x94,0x41,0xed,0x7d,0x6d,0x30,0x45,0x40,0x6e,0x95,0xc0,0x7c,0xd8,0x5c,0x77,0x8e,0x4b,0x8c,0xef,0x3c,0xa7,0xab,0xac,0x09,0xb9,0x5c,0x70,0x9e,0xe5];
const FUNDER:[u8;36]=[0xF0;36]; const FUNDER2:[u8;36]=[0xF1;36]; const HOLDER:[u8;36]=[0xAA;36];
fn valid(root:&[u8;32],fee:u64)->SponsorAttributionV1{
 let dh=sha256(b"x");
 let fs=fake_sign(&G,&funding_message(&FUNDER,root,fee,2,0,&G2,&dh,&G));
 let bs=fake_sign(&G2,&brand_message(root,&fs,&dh,2,0,&G2,&G,&FUNDER,fee));
 SponsorAttributionV1{funding_prevout:FUNDER,funding_pubkey:G,funding_signature:fs,brand_pubkey:G2,brand_signature:bs,dedication_hash:dh,sponsor_fee_sats:fee,network:2,epoch:0}}
fn ev1(fee:u64)->Vec<FunderEvidence>{vec![FunderEvidence{prevout:FUNDER,pubkey:G,fee_contribution_sats:fee}]}
#[test] fn b3_sponsored_pc_verifies_through_single_path(){
 let root=transitions_root(&[[1u8;32]]); let attr=valid(&root,500);
 let pc=verify_sponsored_batch(&attr,&root,&[FUNDER],&[HOLDER],900,400,&FakeVerifier,2,0,&ev1(500)).expect("sponsored");
 let sc=sponsor_commitment(&attr).unwrap();
 assert_eq!(pc,payload_commitment_for(2,0,&root,&sc));
 assert!(verify_payload_commitment(&pc,2,0,&root,&sc).is_ok(),"verify_payload_commitment must accept what verify_sponsored_batch returns");
}
#[test] fn b3_bad_brand_signature_reports_brand_error_and_m1(){
 let root=transitions_root(&[[1u8;32]]); let mut attr=valid(&root,500);
 attr.brand_signature=[0u8;64]; // funding sig remains valid -> reaches brand check (kills M1 deletion)
 assert_eq!(verify_sponsored_batch(&attr,&root,&[FUNDER],&[HOLDER],900,400,&FakeVerifier,2,0,&ev1(500)),Err(Mode2Error::BadBrandSignature));
}
#[test] fn b3_offcurve_pubkeys_and_bad_network_refused(){
 let root=transitions_root(&[[1u8;32]]);
 let mut off=[0u8;33]; off[0]=0x02; // x=0, y^2=7 no root
 let dh=sha256(b"x");
 let fs=fake_sign(&off,&funding_message(&FUNDER,&root,500,2,0,&G2,&dh,&off));
 let bs=fake_sign(&G2,&brand_message(&root,&fs,&dh,2,0,&G2,&off,&FUNDER,500));
 let attr=SponsorAttributionV1{funding_prevout:FUNDER,funding_pubkey:off,funding_signature:fs,brand_pubkey:G2,brand_signature:bs,dedication_hash:dh,sponsor_fee_sats:500,network:2,epoch:0};
 let ev=vec![FunderEvidence{prevout:FUNDER,pubkey:off,fee_contribution_sats:500}];
 assert!(verify_sponsored_batch(&attr,&root,&[FUNDER],&[HOLDER],900,400,&FakeVerifier,2,0,&ev).is_err(),"off-curve funding pubkey");
 let mut badnet=valid(&root,500); badnet.network=99;
 assert!(verify_sponsored_batch(&badnet,&root,&[FUNDER],&[HOLDER],900,400,&FakeVerifier,99,0,&ev1(500)).is_err(),"network 99 unallocated");
}
#[test] fn b3_multi_utxo_single_sponsor_and_evidence_validation(){
 let root=transitions_root(&[[1u8;32]]); let attr=valid(&root,500);
 let ev=vec![FunderEvidence{prevout:FUNDER,pubkey:G,fee_contribution_sats:300},FunderEvidence{prevout:FUNDER2,pubkey:G,fee_contribution_sats:200}];
 assert!(verify_sponsored_batch(&attr,&root,&[FUNDER,FUNDER2],&[HOLDER],900,400,&FakeVerifier,2,0,&ev).is_ok(),"300+200 same-key UTXOs = 500");
 // Duplicate / contradictory evidence, evidence for non-funder, sum mismatch, oversized evidence.
 let dup=vec![FunderEvidence{prevout:FUNDER,pubkey:G,fee_contribution_sats:500},FunderEvidence{prevout:FUNDER,pubkey:G,fee_contribution_sats:500}];
 assert!(verify_sponsored_batch(&attr,&root,&[FUNDER],&[HOLDER],900,400,&FakeVerifier,2,0,&dup).is_err());
 let extra=vec![FunderEvidence{prevout:FUNDER,pubkey:G,fee_contribution_sats:500},FunderEvidence{prevout:[0xEE;36],pubkey:G,fee_contribution_sats:1}];
 assert!(verify_sponsored_batch(&attr,&root,&[FUNDER],&[HOLDER],900,400,&FakeVerifier,2,0,&extra).is_err());
 let short=vec![FunderEvidence{prevout:FUNDER,pubkey:G,fee_contribution_sats:400}];
 assert!(verify_sponsored_batch(&attr,&root,&[FUNDER],&[HOLDER],900,400,&FakeVerifier,2,0,&short).is_err(),"evidence sum must equal stripped");
 let huge:Vec<FunderEvidence>=(0..17).map(|_|FunderEvidence{prevout:FUNDER,pubkey:G,fee_contribution_sats:1}).collect();
 assert!(verify_sponsored_batch(&attr,&root,&[FUNDER],&[HOLDER],900,400,&FakeVerifier,2,0,&huge).is_err());
 // Dust co-funder with different key cannot count toward sponsor fee.
 let mixed=vec![FunderEvidence{prevout:FUNDER,pubkey:G,fee_contribution_sats:300},FunderEvidence{prevout:FUNDER2,pubkey:G2,fee_contribution_sats:200}];
 assert!(verify_sponsored_batch(&attr,&root,&[FUNDER,FUNDER2],&[HOLDER],900,400,&FakeVerifier,2,0,&mixed).is_err(),"other key's 200 cannot claim sponsor subsidy");
}
