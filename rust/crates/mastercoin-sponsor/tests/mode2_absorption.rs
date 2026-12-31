//! Slice C sponsor Mode 2 absorption tests (public API surface).
//!
//! New-surface tests: Mode 2 attribution did not exist before
//! Slice C, so these encode the contract rather than a regression
//! against shipped code. Forgery cases: wrong brand key, wrong
//! (non-funding) prevout, funding signature transplanted to another
//! prevout, unstripped CPFP fee claim (FP-2), dust subsidy (FP-3),
//! holder prevout inside the funder set (FP-1). The dedication
//! assertion checks the rule structurally: the canonical
//! attribution bytes carry a 32-byte hash and cannot carry the
//! dedication text.

use mastercoin_sponsor::mode2::{
    brand_message, funding_message, payload_commitment_for, sponsor_commitment, verify_sponsored_batch,
    AttributionKeyVerifier, FunderEvidence, Mode2Error, SponsorAttributionV1,
};
use mastercoin_sponsor::transitions_root;
use mastercoin_wire::hash::sha256;

fn fake_sign(pubkey: &[u8; 33], message: &[u8]) -> [u8; 64] {
    let mut a_in = pubkey.to_vec();
    a_in.extend_from_slice(message);
    let mut b_in = message.to_vec();
    b_in.extend_from_slice(pubkey);
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&sha256(&a_in));
    out[32..].copy_from_slice(&sha256(&b_in));
    out
}

struct FakeVerifier;
impl AttributionKeyVerifier for FakeVerifier {
    fn verify(&self, pubkey: &[u8; 33], message: &[u8], signature: &[u8; 64]) -> bool {
        &fake_sign(pubkey, message) == signature
    }
}

const FUNDER: [u8; 36] = [0xF0; 36];
const HOLDER: [u8; 36] = [0xAA; 36];

fn valid(root: &[u8; 32]) -> SponsorAttributionV1 {
    let funding_pubkey = [0x02; 33];
    let brand_pubkey = [0x03; 33];
    let dedication_hash = sha256(b"dedicated to the night bus drivers");
    let funding_signature =
        fake_sign(&funding_pubkey, &funding_message(&FUNDER, root, 500, 2, 0, &[0x03;33], &dedication_hash, &[0x02;33]));
    let brand_signature = fake_sign(
        &brand_pubkey,
        &brand_message(root, &funding_signature, &dedication_hash, 2, 0, &brand_pubkey, &funding_pubkey, &FUNDER, 500),
    );
    SponsorAttributionV1 {
        funding_prevout: FUNDER,
        funding_pubkey,
        funding_signature,
        brand_pubkey,
        brand_signature,
        dedication_hash,
        sponsor_fee_sats: 500,
        network: 2,
        epoch: 0,
    }
}

fn ev() -> Vec<FunderEvidence> { vec![FunderEvidence{ prevout: FUNDER, pubkey: [0x02;33], fee_contribution_sats: 500 }] }
fn verify(a: &SponsorAttributionV1, root: &[u8; 32]) -> Result<[u8; 32], Mode2Error> {
    verify_sponsored_batch(a, root, &[FUNDER], &[HOLDER], 900, 400, &FakeVerifier, 2, 0, &ev())
}

#[test]
fn sponsor_mode2_absorption_happy_path() {
    let root = transitions_root(&[[1u8; 32], [2u8; 32], [3u8; 32]]);
    let attr = valid(&root);
    let pc = verify(&attr, &root).expect("valid dual-key attribution");
    // The commitment is the two-branch MCL1PAY1 construction.
    assert_eq!(
        pc,
        payload_commitment_for(2, 0, &root, &sponsor_commitment(&attr).unwrap())
    );
    // Dedication: hash only — the text appears nowhere in the
    // canonical bytes that feed the on-chain commitment.
    let bytes = attr.canonical_bytes();
    assert!(!bytes
        .windows(b"night bus".len())
        .any(|w| w == b"night bus"));
    assert_eq!(attr.dedication_hash, sha256(b"dedicated to the night bus drivers"));
}

#[test]
fn sponsor_attribution_forgery_wrong_brand_key_refused() {
    let root = transitions_root(&[[1u8; 32]]);
    let mut forged = valid(&root);
    // Attacker keeps the genuine funding proof but stamps their
    // own brand key on it (signing with the wrong brand key).
    forged.brand_pubkey = [0x02; 33]; forged.brand_pubkey[1]=0x07;
    assert_eq!(verify(&forged, &root), Err(Mode2Error::BadFundingSignature));
}

#[test]
fn sponsor_attribution_forgery_wrong_prevout_refused() {
    let root = transitions_root(&[[1u8; 32]]);
    // Funding signature made for a prevout that never funded
    // anything: the message binds the prevout, and the claimed
    // prevout must be an actual funder input.
    let mut forged = valid(&root);
    forged.funding_prevout = [0xE0; 36];
    assert_eq!(verify(&forged, &root), Err(Mode2Error::BadFundingSignature));

    // Transplant: genuine signature, prevout swapped afterwards.
    let mut transplanted = valid(&root);
    transplanted.funding_prevout = [0xF1; 36];
    assert_eq!(
        verify_sponsored_batch(
            &transplanted, &root, &[[0xF1; 36]], &[HOLDER], 900, 400, &FakeVerifier, 2, 0, &ev(),
        ),
        Err(Mode2Error::BadFundingSignature)
    );
}

#[test]
fn sponsor_fp1_fp2_fp3_refusals() {
    let root = transitions_root(&[[1u8; 32]]);
    let attr = valid(&root);
    // FP-1: holder prevout sneaks into the funder set.
    assert_eq!(
        verify_sponsored_batch(&attr, &root, &[FUNDER, HOLDER], &[HOLDER], 900, 400, &FakeVerifier, 2, 0, &ev()),
        Err(Mode2Error::FunderInputsNotExclusive)
    );
    // FP-2: most of the "sponsor" fee was actually a CPFP child
    // paid by someone else; the stripped remainder (50) neither
    // matches the claimed 500 nor clears the FP-3 floor.
    assert!(matches!(
        verify_sponsored_batch(&attr, &root, &[FUNDER], &[HOLDER], 900, 850, &FakeVerifier, 2, 0, &ev()),
        Err(Mode2Error::BelowSubsidyFloor { stripped_sats: 50 })
    ));
}
