#![no_main]
//! PQ KEM decapsulation on untrusted ciphertext with a fixed-seed synthetic
//! keypair (no live secrets, no real wallet material).
use libfuzzer_sys::fuzz_target;
use mastercoin_shielded::pq_kem::{
    derive_hybrid_pq_keypair, hybrid_decaps, mlkem768_decaps, mlkem768_encaps, mlkem768_keygen,
    validate_mlkem768_ek, HybridPQKeypair,
};
use std::sync::OnceLock;

fn keypair() -> &'static HybridPQKeypair {
    static KP: OnceLock<HybridPQKeypair> = OnceLock::new();
    KP.get_or_init(|| derive_hybrid_pq_keypair(b"mastercoin-shielded-fuzz-fixed-seed-v1"))
}

fn mlkem_dk() -> &'static Vec<u8> {
    static DK: OnceLock<Vec<u8>> = OnceLock::new();
    DK.get_or_init(|| mlkem768_keygen(&[7u8; 32], &[9u8; 32]).1)
}

fuzz_target!(|data: &[u8]| {
    // ML-KEM-768 decaps on raw fuzz ciphertext (length-checked inside).
    let _ = mlkem768_decaps(mlkem_dk(), data);
    // EK validation + encaps with fuzz message when input is long enough.
    let _ = validate_mlkem768_ek(data);
    if data.len() >= 32 {
        let mut msg = [0u8; 32];
        msg.copy_from_slice(&data[..32]);
        let ek = &keypair().mlkem768_ek;
        let _ = mlkem768_encaps(ek, &msg);
    }
    // Hybrid decaps: fuzz ephemeral pk (32B) || mlkem ct (rest).
    if data.len() >= 32 {
        let mut eph = [0u8; 32];
        eph.copy_from_slice(&data[..32]);
        let _ = hybrid_decaps(keypair(), &eph, &data[32..]);
    }
});
