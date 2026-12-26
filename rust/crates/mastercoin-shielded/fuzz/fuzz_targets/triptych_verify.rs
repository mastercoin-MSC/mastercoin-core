#![no_main]
//! Triptych proof verification on attacker-controlled bytes.
use libfuzzer_sys::fuzz_target;
use mastercoin_shielded::secp256k1::{generator_h, AffinePoint};
use mastercoin_shielded::triptych::{generator_u, verify_triptych, TriptychProof};

fuzz_target!(|data: &[u8]| {
    let Ok(proof) = TriptychProof::deserialize(data) else {
        return;
    };
    // Bound verifier work: depths > 6 need rings > 64 and dominate exec time.
    if proof.depth > 6 {
        return;
    }
    let n = 1usize << proof.depth;
    // Deterministic synthetic ring (no secrets): alternate G / H points.
    let ring: Vec<(AffinePoint, AffinePoint)> = (0..n)
        .map(|i| {
            if i % 2 == 0 {
                (AffinePoint::G, generator_h())
            } else {
                (generator_h(), AffinePoint::G)
            }
        })
        .collect();
    let _ = verify_triptych(&ring, AffinePoint::G, generator_u(), b"fuzz", &proof);
});
