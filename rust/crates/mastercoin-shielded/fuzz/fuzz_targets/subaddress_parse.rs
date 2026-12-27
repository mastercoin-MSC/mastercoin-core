#![no_main]
//! Subaddress derivation/parsing on attacker-controlled strings/bytes.
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use mastercoin_shielded::secp256k1::{AffinePoint, Scalar};
use mastercoin_shielded::subaddress::{
    ShieldedNetwork, ShieldedSubaddress, SubaddressIndex, SubaddressViewKey,
};

fuzz_target!(|data: &[u8]| {
    // String decode paths (msc1 / tmsc1 / rmsc1, any network).
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = ShieldedSubaddress::decode_unified_any(s);
        let _ = ShieldedSubaddress::decode_unified(s);
        let _ = ShieldedNetwork::parse(s);
    }
    let mut u = Unstructured::new(data);
    // Structured subaddress: validate + re-encode round-trip.
    if data.len() >= 66 {
        let mut spend = [0u8; 33];
        let mut view = [0u8; 33];
        spend.copy_from_slice(&data[..33]);
        view.copy_from_slice(&data[33..66]);
        let ek_len = data.len().min(66 + 1184);
        let addr = ShieldedSubaddress {
            spend_pk: spend,
            view_pk: view,
            mlkem768_ek: data[66..ek_len].to_vec(),
        };
        let _ = addr.validate();
        let _ = addr.encode_unified();
    }
    // View-key derivation with synthetic (fixed-pattern) secrets only.
    // Counter-gated: from_parts precomputes a 4x50 lookahead (~0.25 s);
    // an input-prefix gate fails because mutations preserve the prefix
    // and nearly every offspring takes the slow path (~4 exec/s).
    use std::sync::atomic::{AtomicU64, Ordering};
    static CALLS: AtomicU64 = AtomicU64::new(0);
    if CALLS.fetch_add(1, Ordering::Relaxed) % 1024 == 0 {
        let spend_pk = AffinePoint::G.to_bytes();
        let sk = Scalar::from_u64(2);
        if let Ok(vk) = SubaddressViewKey::from_parts(spend_pk, sk, [5u8; 32]) {
            let idx = SubaddressIndex::new(
                u.int_in_range(0u32..=3).unwrap_or(0),
                u.int_in_range(0u32..=20).unwrap_or(0),
            );
            let _ = vk.derive_subaddress(idx);
        }
    }
});
