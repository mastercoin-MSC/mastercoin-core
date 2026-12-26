#![no_main]
//! Bulletproofs range-proof verification on attacker-controlled bytes.
//! Contract: never panic/abort/loop unboundedly on any byte string.
use libfuzzer_sys::fuzz_target;
use mastercoin_shielded::bulletproofs::{verify_bulletproof_64, BulletproofRangeProof};
use mastercoin_shielded::secp256k1::AffinePoint;

fuzz_target!(|data: &[u8]| {
    // Layout: commit_pt[33] || proof[BYTE_LEN] || context[..64]
    if data.len() < 33 {
        return;
    }
    let v_commit = AffinePoint::from_bytes(&data[..33]).unwrap_or(AffinePoint::G);
    let rest = &data[33..];
    let plen = BulletproofRangeProof::BYTE_LEN;
    if rest.len() < plen {
        // Still exercise the length-rejecting deserializer.
        let _ = BulletproofRangeProof::deserialize(rest);
        return;
    }
    let Ok(proof) = BulletproofRangeProof::deserialize(&rest[..plen]) else {
        return;
    };
    let ctx = &rest[plen..rest.len().min(plen + 64)];
    let _ = verify_bulletproof_64(v_commit, &proof, ctx);
});
