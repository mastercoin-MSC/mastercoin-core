//! B-3/B-6 attack tests: attribution theft, brand hijack, cross-network
//! replay, dust piggyback, above-floor FP-2 mismatch (M1), empty/dup funders (M2).
use mastercoin_sponsor::mode2::*;
use mastercoin_wire::hash::sha256;
fn fake_sign(pk:&[u8;33],m:&[u8])->[u8;64]{let mut a=pk.to_vec();a.extend_from_slice(m);let mut b=m.to_vec();b.extend_from_slice(pk);let mut o=[0u8;64];o[..32].copy_from_slice(&sha256(&a));o[32..].copy_from_slice(&sha256(&b));o}
struct FakeVerifier;
impl AttributionKeyVerifier for FakeVerifier{fn verify(&self,pk:&[u8;33],m:&[u8],s:&[u8;64])->bool{&fake_sign(pk,m)==s}}
const G:[u8;33]=[0x02,0x79,0xbe,0x66,0x7e,0xf9,0xdc,0xbb,0xac,0x55,0xa0,0x62,0x95,0xce,0x87,0x0b,0x07,0x02,0x9b,0xfc,0xdb,0x2d,0xce,0x28,0xd9,0x59,0xf2,0x81,0x5b,0x16,0xf8,0x17,0x98]; const G2:[u8;33]=[0x02,0xc6,0x04,0x7f,0x94,0x41,0xed,0x7d,0x6d,0x30,0x45,0x40,0x6e,0x95,0xc0,0x7c,0xd8,0x5c,0x77,0x8e,0x4b,0x8c,0xef,0x3c,0xa7,0xab,0xac,0x09,0xb9,0x5c,0x70,0x9e,0xe5];
const FUNDER:[u8;36]=[0xF0;36]; const HOLDER:[u8;36]=[0xAA;36];
fn valid(root:&[u8;32])->SponsorAttributionV1{
 let funding_pubkey=G; let brand_pubkey=G2; let dedication_hash=sha256(b"x");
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
 assert!(verify_sponsored_batch(&attr,&root,&[FUNDER],&[HOLDER],900,400,&FakeVerifier,2,0,&ev(500,G)).is_ok());
 // attribution theft: attacker key not bound to prevout evidence
 assert!(verify_sponsored_batch(&attr,&root,&[FUNDER],&[HOLDER],900,400,&FakeVerifier,2,0,&ev(500,G2)).is_err());
 // brand hijack: swap brand_pubkey after funding sig
 let mut hij=attr.clone(); hij.brand_pubkey=G;
 assert!(verify_sponsored_batch(&hij,&root,&[FUNDER],&[HOLDER],900,400,&FakeVerifier,2,0,&ev(500,G)).is_err());
 // cross-network / cross-epoch replay
 assert!(verify_sponsored_batch(&attr,&root,&[FUNDER],&[HOLDER],900,400,&FakeVerifier,0,0,&ev(500,G)).is_err());
 assert!(verify_sponsored_batch(&attr,&root,&[FUNDER],&[HOLDER],900,400,&FakeVerifier,2,9,&ev(500,G)).is_err());
 // dust piggyback: evidence contribution 1 != claimed 500
 assert!(verify_sponsored_batch(&attr,&root,&[FUNDER],&[HOLDER],900,400,&FakeVerifier,2,0,&ev(1,G)).is_err());
 // M1: above-floor FP-2 mismatch -> SponsorFeeMismatch (stripped 500, package 1000-400=600 claimed 500)
 assert_eq!(verify_sponsored_batch(&attr,&root,&[FUNDER],&[HOLDER],1000,400,&FakeVerifier,2,0,&ev(500,G)),
   Err(Mode2Error::SponsorFeeMismatch{stripped_sats:600,claimed_sats:500}));
 // M2: empty and duplicate funders
 assert_eq!(check_exclusive_funder_inputs(&[],&[HOLDER]),Err(Mode2Error::FunderInputsNotExclusive));
 assert_eq!(check_exclusive_funder_inputs(&[FUNDER,FUNDER],&[HOLDER]),Err(Mode2Error::FunderInputsNotExclusive));
}
