#![no_main]
//! Note / commitment / nullifier deserialization + nullifier derivation
//! across shielded.rs, shielded_v2.rs and shielded_m2.rs public parse paths.
use libfuzzer_sys::fuzz_target;
use mastercoin_shielded::secp256k1::{compute_nullifier, AffinePoint, Scalar};
use mastercoin_shielded::shielded::{
    replay_pool_transcript, verify_shielded_transfer, RangeProof, RingProof, SchnorrProof,
    ShieldedOutput, ShieldedTransfer,
};
use mastercoin_shielded::shielded_m2::ShieldedTransferM2;
use mastercoin_shielded::shielded_v2::ShieldedTransferV2;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    match data[0] % 8 {
        0 => {
            let _ = ShieldedTransfer::deserialize(&data[1..]);
            if let Ok(tx) = ShieldedTransfer::deserialize(&data[1..]) {
                let ring = vec![(AffinePoint::G, AffinePoint::G); 4];
                let _ = verify_shielded_transfer(&ring, &tx);
            }
        }
        1 => {
            let _ = ShieldedTransferV2::deserialize(&data[1..]);
            if let Ok(tx) = ShieldedTransferV2::deserialize(&data[1..]) {
                let ring = vec![(AffinePoint::G, AffinePoint::G); 4];
                let _ = tx.digest(&ring);
            }
        }
        2 => {
            let _ = ShieldedTransferM2::deserialize(&data[1..]);
            if let Ok(tx) = ShieldedTransferM2::deserialize(&data[1..]) {
                let pool = vec![(AffinePoint::G, AffinePoint::G); 4];
                let _ = tx.digest(&pool);
            }
        }
        3 => {
            let _ = RangeProof::deserialize(&data[1..]);
            let _ = RingProof::deserialize(&data[1..]);
            let _ = SchnorrProof::deserialize(&data[1..]);
            let _ = ShieldedOutput::deserialize(&data[1..]);
        }
        4 => {
            // Nullifier derivation: always-valid scalar (mod N) + fuzz point.
            if data.len() >= 65 {
                let mut sb = [0u8; 32];
                sb.copy_from_slice(&data[1..33]);
                let sk = Scalar::from_be_bytes_mod_n(&sb);
                let pk = AffinePoint::from_bytes(&data[33..66.min(data.len())])
                    .unwrap_or(AffinePoint::G);
                let _ = compute_nullifier(sk, pk);
            }
        }
        5 => {
            let _ = replay_pool_transcript(&data[1..]);
        }
        6 => {
            let _ = mastercoin_shielded::shielded_v2::ProveV2Request::deserialize(&data[1..]);
            let _ = mastercoin_shielded::shielded_m2::ProveM2Request::deserialize(&data[1..]);
        }
        _ => {
            let _ = mastercoin_shielded::shielded_v2::InputProofV2::deserialize(&data[1..]);
        }
    }
});
