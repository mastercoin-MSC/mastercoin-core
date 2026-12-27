#![no_main]
//! Asset surjection proof verification on attacker-controlled bytes.
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use mastercoin_shielded::secp256k1::AffinePoint;
use mastercoin_shielded::surjection::{verify_asset_surjection, AssetSurjectionProof};

fuzz_target!(|data: &[u8]| {
    let Ok(proof) = AssetSurjectionProof::deserialize(data) else {
        return;
    };
    if proof.responses.len() > 16 {
        return; // bound ring size / verifier work
    }
    let mut u = Unstructured::new(data);
    let k = proof.responses.len();
    let allowed: Vec<u32> = (0..k).map(|_| u.arbitrary().unwrap_or(0)).collect();
    let tag = AffinePoint::G;
    let _ = verify_asset_surjection(&allowed, tag, b"fuzz", &proof);
});
