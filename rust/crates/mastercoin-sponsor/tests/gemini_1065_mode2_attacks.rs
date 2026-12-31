//! B-3/B-6 attack tests: attribution theft, brand hijack, cross-network
//! replay, dust piggyback, above-floor FP-2 mismatch (M1), empty/dup funders (M2).
use mastercoin_sponsor::mode2::*;
use mastercoin_wire::hash::sha256;
fn fake_sign(pk:&[u8;33],m:&[u8])->[u8;64]{let mut a=pk.to_vec();a.extend_from_slice(m);let mut b=m.to_vec();b.extend_from_slice(pk);let mut o=[0u8;64];o[..32].copy_from_slice(&sha256(&a));o[32..].copy_from_slice(&sha256(&b));o}
struct FakeVerifier;
impl AttributionKeyVerifier for FakeVerifier{fn verify(&self,pk:&[u8;33],m:&[u8],s:&[u8;64])->bool{&fake_sign(pk,m)==s}}
const FUNDER:[u8;36]=[0xF0;36]; const HOLDER:[u8;36]=[0xAA;36];
fn valid(root:&[u8;32])->SponsorAttributionV1{
 let funding_pubkey=[0x02;33]; let brand_pubkey=[0x03;33]; let dedication_hash=sha256(b"x");
 let fs=fake_sign(&funding_pubkey,&funding_message(&FUNDER,root,500,2,0,&brand_pubkey,&dedication_hash,&funding_pubkey));
 let bs=fake_sign(&brand_pubkey,&brand_message(root,&fs,&dedication_hash,2,0,&brand_pubkey,&funding_pubkey,&FUNDER,500));
 SponsorAttributionV1{funding_prevout:FUNDER,funding_pubkey,funding_signature:fs,brand_pubkey,brand_signature:bs,dedication_hash,sponsor_fee_sats:500,network:2,epoch:0}
}
fn ev(fee:u64,pk:[u8;33])->Vec<FunderEvidence>{vec![FunderEvidence{prevout:FUNDER,pubkey:pk,fee_contribution_sats:fee}]}
#[test]
fn b3_theft_brandhijack_replay_dust_and_m1_m2() {
 let root=transitions_root(&[[1u8;32]]);
 let attr=valid(&root);
 // happy
 assert!(verify_sponsored_batch(&attr,&root,&[FUNDER],&[HOLDER],900,400,&FakeVerifier,2,0,&ev(500,[0x02;33])).is_ok());
 // attribution theft: attacker key not bound to prevout evidence
 assert!(verify_sponsored_batch(&attr,&root,&[FUNDER],&[HOLDER],900,400,&FakeVerifier,2,0,&ev(500,[0x03;33])).is_err());
 // brand hijack: swap brand_pubkey after funding sig
 let mut hij=attr.clone(); hij.brand_pubkey=[0x02;33]; hij.brand_pubkey[1]=9;
 assert!(verify_sponsored_batch(&hij,&root,&[FUNDER],&[HOLDER],900,400,&FakeVerifier,2,0,&ev(500,[0x02;33])).is_err());
 // cross-network / cross-epoch replay
 assert!(verify_sponsored_batch(&attr,&root,&[FUNDER],&[HOLDER],900,400,&FakeVerifier,0,0,&ev(500,[0x02;33])).is_err());
 assert!(verify_sponsored_batch(&attr,&root,&[FUNDER],&[HOLDER],900,400,&FakeVerifier,2,9,&ev(500,[0x02;33])).is_err());
 // dust piggyback: evidence contribution 1 != claimed 500
 assert!(verify_sponsored_batch(&attr,&root,&[FUNDER],&[HOLDER],900,400,&FakeVerifier,2,0,&ev(1,[0x02;33])).is_err());
 // M1: above-floor FP-2 mismatch -> SponsorFeeMismatch (stripped 500, package 1000-400=600 claimed 500)
 assert_eq!(verify_sponsored_batch(&attr,&root,&[FUNDER],&[HOLDER],1000,400,&FakeVerifier,2,0,&ev(500,[0x02;33])),
   Err(Mode2Error::SponsorFeeMismatch{stripped_sats:600,claimed_sats:500}));
 // M2: empty and duplicate funders
 assert_eq!(check_exclusive_funder_inputs(&[],&[HOLDER]),Err(Mode2Error::FunderInputsNotExclusive));
 assert_eq!(check_exclusive_funder_inputs(&[FUNDER,FUNDER],&[HOLDER]),Err(Mode2Error::FunderInputsNotExclusive));
}
