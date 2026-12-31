//! Sponsor Mode 2 absorption into the ledger relay path (Slice C).
//!
//! Mode 2 = a sponsor pays L1 fees for a batch of ledger transfers
//! and receives on-ledger attribution, under the FP rules:
//!
//! * **FP-1 (exclusive funder inputs):** every fee input is the
//!   sponsor's own; no holder prevout may appear as a funder input,
//!   so sponsoring can never spend the holder's coins.
//! * **FP-2 (CPFP attribution strip):** fee credit claimed by an
//!   attribution counts only the sponsor's own parent-tx fee. Any
//!   CPFP child fee (paid by whoever bumped the package) is stripped
//!   before attribution is checked, so a sponsor cannot claim
//!   credit for someone else's bump — and cannot be blamed for it.
//! * **FP-3 (real-subsidy floor):** the stripped sponsor fee must
//!   meet `MIN_REAL_SUBSIDY_SATS`; dust "sponsorship" that buys
//!   attribution without real subsidy is refused.
//! * **FP-4** lives in `mastercoin-ledger-core::daemon`
//!   (`AnchorTracker::winner`); named here only for cross-reference.
//!
//! Payload commitment (two-branch, ONE encoding — red-team B-3):
//! `SHA256("MCL1PAY1" || network(1) || epoch(8 BE) ||
//! transitions_root || sponsor_commitment)`, where the unsponsored
//! branch uses `sponsor_commitment = [0;32]`
//! (`NO_SPONSOR_COMMITMENT`) and the sponsored branch uses
//! `SHA256` of the canonical `SponsorAttributionV1`. The two
//! branches can never collide because a real attribution hash is
//! never the zero commitment (checked in `sponsor_commitment`),
//! and binding `network`/`epoch` in both branches stops
//! cross-network / cross-epoch replay of either one.
//!
//! `SponsorAttributionV1` is dual-key: a *funding* signature bound
//! to the exact funding prevout that paid (proves who paid), plus a
//! separate offline *brand* key signature (proves whose brand the
//! attribution carries). Either one alone is insufficient.
//!
//! Dedication rule (Antony, 22 Dec 2026): dedications live
//! **on-ledger only, as a hash**. This module has no field that can
//! carry dedication text on-chain; `dedication_hash` is the sole
//! dedication datum in the attribution and in every commitment.

use mastercoin_wire::hash::sha256;

/// Domain separator for the two-branch payload commitment.
pub const PAYLOAD_COMMITMENT_DOMAIN: &[u8; 8] = b"MCL1PAY1";
/// Domain separator for the funding-key signature message.
pub const FUNDING_SIG_DOMAIN: &[u8] = b"MCL1SPON-FUND1";
/// Domain separator for the brand-key signature message.
pub const BRAND_SIG_DOMAIN: &[u8] = b"MCL1SPON-BRAND1";
/// The unsponsored branch's sponsor commitment (see module docs).
pub const NO_SPONSOR_COMMITMENT: [u8; 32] = [0u8; 32];
/// FP-3: minimum stripped sponsor fee, in sats, for an attribution
/// to count as real subsidy. One average pinned-anchor fee share at
/// 1 sat/vB is ~179 sats; the floor sits just under that so a real
/// anchor subsidy always clears it and dust never does.
pub const MIN_REAL_SUBSIDY_SATS: u64 = 150;
pub const MAX_FUNDER_INPUTS: usize = 16;
#[derive(Clone,Debug,PartialEq,Eq)] pub struct FunderEvidence { pub prevout: [u8;36], pub pubkey: [u8;33], pub fee_contribution_sats: u64 }

fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut buf = Vec::new();
    for p in parts {
        buf.extend_from_slice(p);
    }
    sha256(&buf)
}

/// Mode 2 refusals. Each names the FP rule it enforces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mode2Error {
    /// FP-1: a holder prevout (or a duplicate) appeared among the
    /// funder inputs, or the funder set is empty.
    FunderInputsNotExclusive,
    /// FP-3: stripped sponsor fee is below `MIN_REAL_SUBSIDY_SATS`
    /// (or the arithmetic does not close).
    BelowSubsidyFloor { stripped_sats: u64 },
    SponsorFeeMismatch { stripped_sats: u64, claimed_sats: u64 },
    /// Funding signature does not verify for the funding key over
    /// the prevout-bound message (wrong key or wrong prevout).
    BadFundingSignature,
    /// Brand signature does not verify for the claimed brand key.
    BadBrandSignature,
    /// The attribution's payload commitment does not match the
    /// transitions root it claims to sponsor.
    PayloadCommitmentMismatch,
    /// Attribution is structurally invalid (zero sponsor commitment
    /// on the sponsored branch, empty brand, …).
    MalformedAttribution,
}

impl std::fmt::Display for Mode2Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Mode2Error {}

/// Signature evidence enters through a trait, mirroring the ledger
/// core's verifier-trait discipline, so this module stays decoupled
/// from any one key backend and is testable with deterministic fakes.
pub trait AttributionKeyVerifier {
    /// Verify `signature` by `pubkey` over `message`
    /// (ECDSA/Schnorr over SHA256(message) in production impls).
    fn verify(&self, pubkey: &[u8; 33], message: &[u8], signature: &[u8; 64]) -> bool;
}

/// Dual-key sponsor attribution (Slice C). On-ledger only; the sole
/// on-chain trace is inside `payload_commitment` as a hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SponsorAttributionV1 {
    /// The exact prevout whose spend paid the fees
    /// (txid(32) || vout LE(4)). The funding signature binds this.
    pub funding_prevout: [u8; 36],
    /// Key controlling `funding_prevout` (online funding key).
    pub funding_pubkey: [u8; 33],
    pub funding_signature: [u8; 64],
    /// Offline brand key; never needs to hold funds.
    pub brand_pubkey: [u8; 33],
    pub brand_signature: [u8; 64],
    /// Hash of the dedication, kept on-ledger only. There is
    /// deliberately no text field anywhere in this struct.
    pub dedication_hash: [u8; 32],
    /// Stripped (FP-2) sponsor fee in sats.
    pub sponsor_fee_sats: u64,
    pub network: u8,
    pub epoch: u64,
}

/// Message the funding key signs: binds the prevout, the batch it
/// pays for, and the fee — so a signature lifted from one sponsored
/// batch (or one prevout) verifies nowhere else.
pub fn funding_message(funding_prevout: &[u8; 36], transitions_root: &[u8; 32], sponsor_fee_sats: u64, network: u8, epoch: u64, brand_pubkey: &[u8;33], dedication_hash: &[u8;32], funding_pubkey: &[u8;33]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(FUNDING_SIG_DOMAIN); out.push(network); out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(funding_prevout); out.extend_from_slice(funding_pubkey); out.extend_from_slice(brand_pubkey); out.extend_from_slice(dedication_hash);
    out.extend_from_slice(transitions_root); out.extend_from_slice(&sponsor_fee_sats.to_be_bytes()); out
}

/// Message the brand key signs: binds the brand to *this* funding
/// signature and dedication hash, not merely to the batch.
pub fn brand_message(transitions_root: &[u8; 32], funding_signature: &[u8; 64], dedication_hash: &[u8; 32], network: u8, epoch: u64, brand_pubkey: &[u8;33], funding_pubkey: &[u8;33], funding_prevout: &[u8;36], sponsor_fee_sats: u64) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(BRAND_SIG_DOMAIN); out.push(network); out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(transitions_root); out.extend_from_slice(funding_signature); out.extend_from_slice(dedication_hash);
    out.extend_from_slice(brand_pubkey); out.extend_from_slice(funding_pubkey); out.extend_from_slice(funding_prevout); out.extend_from_slice(&sponsor_fee_sats.to_be_bytes()); out
}

impl SponsorAttributionV1 {
    /// Canonical bytes hashed into `sponsor_commitment`. Fixed
    /// width; contains hashes and keys only, never free text.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(36 + 33 + 64 + 33 + 64 + 32 + 8 + 1 + 8);
        out.extend_from_slice(&self.funding_prevout);
        out.extend_from_slice(&self.funding_pubkey);
        out.extend_from_slice(&self.funding_signature);
        out.extend_from_slice(&self.brand_pubkey);
        out.extend_from_slice(&self.brand_signature);
        out.extend_from_slice(&self.dedication_hash);
        out.extend_from_slice(&self.sponsor_fee_sats.to_be_bytes()); out.push(self.network); out.extend_from_slice(&self.epoch.to_be_bytes());
        out
    }
}

/// Sponsored-branch commitment: `SHA256(canonical attribution)`.
/// Never the zero commitment by construction of the check below —
/// a hash output equal to zero would be a broken hash, refused
/// rather than allowed to alias the unsponsored branch.
pub fn sponsor_commitment(attribution: &SponsorAttributionV1) -> Result<[u8; 32], Mode2Error> {
    let c = sha256(&attribution.canonical_bytes());
    if c == NO_SPONSOR_COMMITMENT {
        return Err(Mode2Error::MalformedAttribution);
    }
    Ok(c)
}

/// The two-branch payload commitment (the ONLY `MCL1PAY1`
/// encoding): `SHA256("MCL1PAY1" || network || epoch BE ||
/// transitions_root || sponsor_commitment)`. Pass
/// `NO_SPONSOR_COMMITMENT` for the unsponsored branch.
pub fn payload_commitment_for(network: u8, epoch: u64, transitions_root: &[u8; 32], sponsor_commitment: &[u8; 32]) -> [u8; 32] { let mut v = vec![network]; v.extend_from_slice(&epoch.to_be_bytes()); sha256_parts(&[PAYLOAD_COMMITMENT_DOMAIN, &v, transitions_root, sponsor_commitment]) }
pub fn payload_commitment(network: u8, epoch: u64, transitions_root: &[u8; 32], sponsor_commitment: &[u8; 32]) -> [u8; 32] {
    payload_commitment_for(network, epoch, transitions_root, sponsor_commitment)
}

/// Root over an ordered batch of transition digests (e.g. relay
/// `signed_payload_digest`s):
/// `SHA256("MCL1ROOT1" || count(u64 BE) || digests…)`. Order is
/// consensus-relevant; callers pass wire order.
pub fn transitions_root(digests: &[[u8; 32]]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(9 + 8 + digests.len() * 32);
    buf.extend_from_slice(b"MCL1ROOT1");
    buf.extend_from_slice(&(digests.len() as u64).to_be_bytes());
    for d in digests {
        buf.extend_from_slice(d);
    }
    sha256(&buf)
}

/// FP-1: funder inputs must be non-empty, duplicate-free, and
/// disjoint from every holder prevout in the batch.
pub fn check_exclusive_funder_inputs(funder_prevouts: &[[u8; 36]], holder_prevouts: &[[u8; 36]]) -> Result<(), Mode2Error> {
    if funder_prevouts.is_empty() || funder_prevouts.len() > MAX_FUNDER_INPUTS || holder_prevouts.len() > 1024 { return Err(Mode2Error::FunderInputsNotExclusive); }
    let holders: std::collections::BTreeSet<_> = holder_prevouts.iter().collect();
    let mut seen = std::collections::BTreeSet::new();
    for f in funder_prevouts { if holders.contains(f) || !seen.insert(f) { return Err(Mode2Error::FunderInputsNotExclusive); } }
    Ok(())
}

/// FP-2 + FP-3: strip any CPFP child fee from the package fee, then
/// require the remainder (what the sponsor actually paid in the
/// parent) to meet the real-subsidy floor. `package_fee_sats` is
/// parent+child; `cpfp_child_fee_sats` is the child part only.
pub fn stripped_sponsor_fee(
    package_fee_sats: u64,
    cpfp_child_fee_sats: u64,
) -> Result<u64, Mode2Error> {
    let stripped = package_fee_sats
        .checked_sub(cpfp_child_fee_sats)
        .ok_or(Mode2Error::BelowSubsidyFloor { stripped_sats: 0 })?;
    if stripped < MIN_REAL_SUBSIDY_SATS {
        return Err(Mode2Error::BelowSubsidyFloor { stripped_sats: stripped });
    }
    Ok(stripped)
}

/// Verify a Mode 2 sponsored batch end to end and return the
/// payload commitment the epoch anchor must carry:
///
/// FP-1 exclusive funders → FP-2/FP-3 stripped-fee floor (and the
/// attribution must claim exactly that stripped fee) → funding sig
/// bound to `funding_prevout` → brand sig by the offline brand key.
pub fn verify_sponsored_batch(
    attribution: &SponsorAttributionV1, transitions_root: &[u8; 32], funder_prevouts: &[[u8; 36]], holder_prevouts: &[[u8; 36]],
    package_fee_sats: u64, cpfp_child_fee_sats: u64, verifier: &dyn AttributionKeyVerifier,
    network: u8, epoch: u64, funder_evidence: &[FunderEvidence],
) -> Result<[u8; 32], Mode2Error> {
    if attribution.network != network || attribution.epoch != epoch { return Err(Mode2Error::BadFundingSignature); }
    // B-3: allocated network tags are 0..=3 only, and both keys
    // must be real on-curve compressed secp256k1 points.
    if network > 3 { return Err(Mode2Error::MalformedAttribution); }
    if mastercoin_tx::validate_compressed_pubkey(&attribution.funding_pubkey).is_err()
        || mastercoin_tx::validate_compressed_pubkey(&attribution.brand_pubkey).is_err() { return Err(Mode2Error::MalformedAttribution); }
    if !funder_prevouts.contains(&attribution.funding_prevout) { return Err(Mode2Error::BadFundingSignature); }
    check_exclusive_funder_inputs(funder_prevouts, holder_prevouts)?;
    let stripped = stripped_sponsor_fee(package_fee_sats, cpfp_child_fee_sats)?;
    if attribution.sponsor_fee_sats != stripped { return Err(Mode2Error::SponsorFeeMismatch { stripped_sats: stripped, claimed_sats: attribution.sponsor_fee_sats }); }
    // Bind funding_pubkey to L1 prevouts via caller-verified
    // evidence (B-3): capped, exactly 1-to-1 with the funder set,
    // checked-sum == stripped fee, and the sponsor key's own
    // contributions sum to the claimed fee (multi-UTXO honest
    // sponsors pass; a dust co-funder with another key cannot
    // claim or borrow the subsidy).
    if funder_evidence.len() > MAX_FUNDER_INPUTS || funder_evidence.len() != funder_prevouts.len() { return Err(Mode2Error::BadFundingSignature); }
    let mut ev_prevouts = std::collections::BTreeSet::new();
    let mut total: u64 = 0;
    let mut sponsor_total: u64 = 0;
    let mut sponsor_prevout_bound = false;
    for e in funder_evidence {
        if mastercoin_tx::validate_compressed_pubkey(&e.pubkey).is_err() { return Err(Mode2Error::MalformedAttribution); }
        if e.fee_contribution_sats == 0 || !ev_prevouts.insert(e.prevout) { return Err(Mode2Error::BadFundingSignature); }
        total = total.checked_add(e.fee_contribution_sats).ok_or(Mode2Error::BadFundingSignature)?;
        if e.pubkey == attribution.funding_pubkey {
            sponsor_total = sponsor_total.checked_add(e.fee_contribution_sats).ok_or(Mode2Error::BadFundingSignature)?;
            if e.prevout == attribution.funding_prevout { sponsor_prevout_bound = true; }
        }
    }
    let want: std::collections::BTreeSet<_> = funder_prevouts.iter().copied().collect();
    if ev_prevouts != want || total != stripped || sponsor_total != attribution.sponsor_fee_sats || !sponsor_prevout_bound { return Err(Mode2Error::BadFundingSignature); }

    let fmsg = funding_message(&attribution.funding_prevout, transitions_root, attribution.sponsor_fee_sats, network, epoch, &attribution.brand_pubkey, &attribution.dedication_hash, &attribution.funding_pubkey);
    if !verifier.verify(&attribution.funding_pubkey, &fmsg, &attribution.funding_signature) { return Err(Mode2Error::BadFundingSignature); }
    let bmsg = brand_message(transitions_root, &attribution.funding_signature, &attribution.dedication_hash, network, epoch, &attribution.brand_pubkey, &attribution.funding_pubkey, &attribution.funding_prevout, attribution.sponsor_fee_sats);
    if !verifier.verify(&attribution.brand_pubkey, &bmsg, &attribution.brand_signature) { return Err(Mode2Error::BadBrandSignature); }
    Ok(payload_commitment_for(network, epoch, transitions_root, &sponsor_commitment(attribution)?))
}

/// Verify either branch carries the commitment the anchor
/// claims, through the same `(network, epoch)`-bound encoding
/// `verify_sponsored_batch` returns. Keeps both branches on one
/// checked code path at the daemon's anchor-acceptance boundary.
pub fn verify_payload_commitment(
    claimed: &[u8; 32],
    network: u8,
    epoch: u64,
    transitions_root: &[u8; 32],
    sponsor_commitment: &[u8; 32],
) -> Result<(), Mode2Error> {
    if network > 3 { return Err(Mode2Error::MalformedAttribution); }
    if &payload_commitment_for(network, epoch, transitions_root, sponsor_commitment) == claimed {
        Ok(())
    } else {
        Err(Mode2Error::PayloadCommitmentMismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_sign(pubkey: &[u8; 33], message: &[u8]) -> [u8; 64] {
        let a = sha256_parts(&[pubkey, message]);
        let b = sha256_parts(&[message, pubkey]);
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&a);
        out[32..].copy_from_slice(&b);
        out
    }

    struct FakeVerifier;
    impl AttributionKeyVerifier for FakeVerifier {
        fn verify(&self, pubkey: &[u8; 33], message: &[u8], signature: &[u8; 64]) -> bool {
            &fake_sign(pubkey, message) == signature
        }
    }

    pub const G:[u8;33]=[0x02,0x79,0xbe,0x66,0x7e,0xf9,0xdc,0xbb,0xac,0x55,0xa0,0x62,0x95,0xce,0x87,0x0b,0x07,0x02,0x9b,0xfc,0xdb,0x2d,0xce,0x28,0xd9,0x59,0xf2,0x81,0x5b,0x16,0xf8,0x17,0x98];
    pub const G2:[u8;33]=[0x02,0xc6,0x04,0x7f,0x94,0x41,0xed,0x7d,0x6d,0x30,0x45,0x40,0x6e,0x95,0xc0,0x7c,0xd8,0x5c,0x77,0x8e,0x4b,0x8c,0xef,0x3c,0xa7,0xab,0xac,0x09,0xb9,0x5c,0x70,0x9e,0xe5];
    fn ev(fee: u64) -> Vec<FunderEvidence> { vec![FunderEvidence{ prevout: [0xF0;36], pubkey: G, fee_contribution_sats: fee }] }
    fn attribution(root: &[u8; 32], fee: u64) -> SponsorAttributionV1 {
        let funding_prevout = [0xF0; 36];
        let funding_pubkey = G;
        let brand_pubkey = G2;
        let dedication_hash = sha256(b"for the corridor");
        let funding_signature = fake_sign(&funding_pubkey, &funding_message(&funding_prevout, root, fee, 2, 0, &brand_pubkey, &dedication_hash, &funding_pubkey));
        let brand_signature = fake_sign(
            &brand_pubkey,
            &brand_message(root, &funding_signature, &dedication_hash, 2, 0, &brand_pubkey, &funding_pubkey, &funding_prevout, fee),
        );
        SponsorAttributionV1 {
            funding_prevout,
            funding_pubkey,
            funding_signature,
            brand_pubkey,
            brand_signature,
            dedication_hash,
            sponsor_fee_sats: fee,
            network: 2, epoch: 0,
        }
    }

    #[test]
    fn mode2_happy_path_and_two_branches_differ() {
        let root = transitions_root(&[[1u8; 32], [2u8; 32]]);
        let attr = attribution(&root, 500);
        let sponsored = verify_sponsored_batch(
            &attr, &root, &[[0xF0; 36]], &[[0xAA; 36]], 900, 400, &FakeVerifier, 2, 0, &ev(500),
        )
        .expect("valid sponsored batch");
        // FP-2: package 900 - CPFP child 400 = 500 stripped, as claimed.
        let unsponsored = payload_commitment(2, 0, &root, &NO_SPONSOR_COMMITMENT);
        assert_ne!(sponsored, unsponsored);
        assert!(verify_payload_commitment(&unsponsored, 2, 0, &root, &NO_SPONSOR_COMMITMENT).is_ok());
        assert!(verify_payload_commitment(&sponsored, 2, 0, &root, &sponsor_commitment(&attr).unwrap()).is_ok());
        assert!(verify_payload_commitment(&sponsored, 2, 0, &root, &NO_SPONSOR_COMMITMENT).is_err());
        // Cross-network/epoch replay of either branch refuses.
        assert!(verify_payload_commitment(&unsponsored, 0, 0, &root, &NO_SPONSOR_COMMITMENT).is_err());
        assert!(verify_payload_commitment(&sponsored, 2, 9, &root, &sponsor_commitment(&attr).unwrap()).is_err());
    }

    #[test]
    fn mode2_forgeries_and_floors_refused() {
        let root = transitions_root(&[[1u8; 32]]);
        let v = &FakeVerifier;
        // Wrong brand key (funding message binds the brand key,
        // so this is refused at the funding signature)…
        let mut bad = attribution(&root, 500);
        bad.brand_pubkey = G;
        assert_eq!(
            verify_sponsored_batch(&bad, &root, &[[0xF0; 36]], &[], 500, 0, v, 2, 0, &ev(500)),
            Err(Mode2Error::BadFundingSignature)
        );
        // …while a forged brand signature under the right brand
        // key reaches and fails the brand check itself (M1).
        let mut bad_brand = attribution(&root, 500);
        bad_brand.brand_signature = [0u8; 64];
        assert_eq!(
            verify_sponsored_batch(&bad_brand, &root, &[[0xF0; 36]], &[], 500, 0, v, 2, 0, &ev(500)),
            Err(Mode2Error::BadBrandSignature)
        );
        // Wrong prevout: attribution names a prevout that is not a funder input.
        let bad2 = attribution(&root, 500);
        assert_eq!(
            verify_sponsored_batch(&bad2, &root, &[[0xE0; 36]], &[], 500, 0, v, 2, 0, &ev(500)),
            Err(Mode2Error::BadFundingSignature)
        );
        // FP-1: funder set contains the holder's prevout.
        let good = attribution(&root, 500);
        assert_eq!(
            verify_sponsored_batch(&good, &root, &[[0xF0; 36], [0xAA; 36]], &[[0xAA; 36]], 500, 0, v, 2, 0, &ev(500)),
            Err(Mode2Error::FunderInputsNotExclusive)
        );
        // FP-2/FP-3: claiming the unstripped package fee, and dust subsidy.
        assert!(matches!(
            verify_sponsored_batch(&good, &root, &[[0xF0; 36]], &[], 900, 850, v, 2, 0, &ev(500)),
            Err(Mode2Error::BelowSubsidyFloor { .. })
        ));
        let dust = attribution(&root, 10);
        assert!(matches!(
            verify_sponsored_batch(&dust, &root, &[[0xF0; 36]], &[], 10, 0, v, 2, 0, &ev(10)),
            Err(Mode2Error::BelowSubsidyFloor { stripped_sats: 10 })
        ));
    }
}
