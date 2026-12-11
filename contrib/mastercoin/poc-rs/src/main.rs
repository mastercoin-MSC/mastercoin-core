//! CLI entrypoint for the Mastercoin Shielded Layer Rust prover, verifier,
//! and independent pool transcript replayer.
//!
//! Subcommands:
//!   bench [ring_size]         - Benchmark Rust prove & verify times (JSON)
//!   replay-pool <file.bin>    - Independently replay a serialized pool transcript (JSON)
//!   generator-h               - Print compressed hex of Pedersen generator H

mod bulletproofs;
mod secp256k1;
mod sha256;
mod shielded;
mod triptych;

use std::env;
use std::fs;
use std::process::ExitCode;
use std::time::Instant;

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: mastercoin-shielded <bench [ring_size] | replay-pool <file> | generator-h>");
        return ExitCode::FAILURE;
    }

    match args[1].as_str() {
        "generator-h" => {
            println!("{}", to_hex(&secp256k1::generator_h().to_bytes()));
            ExitCode::SUCCESS
        }
        "bench" => {
            let ring_size: usize = args
                .get(2)
                .and_then(|s| s.parse().ok())
                .unwrap_or(19);
            // Warm up precomputed tables
            let _ = secp256k1::generator_h();
            let (ring, tx, prove_ms) = shielded::build_bench_transfer(ring_size);
            let serialized = tx.serialize();
            let t0 = Instant::now();
            let res = shielded::verify_shielded_transfer(&ring, &tx);
            let verify_ms = t0.elapsed().as_secs_f64() * 1000.0;
            if let Err(e) = res {
                eprintln!("Benchmark verification failed: {}", e);
                return ExitCode::FAILURE;
            }
            println!(
                "{{\"ring_size\":{},\"prove_ms\":{:.3},\"verify_ms\":{:.3},\"proof_bytes\":{}}}",
                ring_size,
                prove_ms,
                verify_ms,
                serialized.len()
            );
            ExitCode::SUCCESS
        }
        "replay-pool" => {
            let path = match args.get(2) {
                Some(p) => p,
                None => {
                    eprintln!("replay-pool requires a transcript binary path");
                    return ExitCode::FAILURE;
                }
            };
            let data = match fs::read(path) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("Failed to read {}: {}", path, e);
                    return ExitCode::FAILURE;
                }
            };
            let t0 = Instant::now();
            match shielded::replay_pool_transcript(&data) {
                Ok(r) => {
                    let ms = t0.elapsed().as_secs_f64() * 1000.0;
                    println!(
                        "{{\"passed\":true,\"state_root\":\"{}\",\"total_notes\":{},\"total_nullifiers\":{},\"pegged_in\":{},\"pegged_out\":{},\"verified_transfers\":{},\"replay_ms\":{:.3}}}",
                        r.state_root_hex,
                        r.total_notes,
                        r.total_nullifiers,
                        r.pegged_in,
                        r.pegged_out,
                        r.verified_transfers,
                        ms
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{{\"passed\":false,\"error\":\"{}\"}}", e);
                    ExitCode::FAILURE
                }
            }
        }
        "verify-tx" => {
            use std::io::Read;
            let mut buf = Vec::new();
            if let Err(e) = std::io::stdin().read_to_end(&mut buf) {
                eprintln!("{{\"ok\":false,\"error\":\"stdin read error: {}\"}}", e);
                return ExitCode::FAILURE;
            }
            if buf.len() < 8 {
                eprintln!("{{\"ok\":false,\"error\":\"input too short\"}}");
                return ExitCode::FAILURE;
            }
            let mut pos = 0usize;
            let ring_len = u32::from_be_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + ring_len * 66 + 4 > buf.len() {
                eprintln!("{{\"ok\":false,\"error\":\"truncated ring\"}}");
                return ExitCode::FAILURE;
            }
            let mut ring = Vec::with_capacity(ring_len);
            for _ in 0..ring_len {
                let c_pt = match secp256k1::AffinePoint::from_bytes(&buf[pos..pos + 33]) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("{{\"ok\":false,\"error\":\"ring C: {}\"}}", e);
                        return ExitCode::FAILURE;
                    }
                };
                pos += 33;
                let p_pt = match secp256k1::AffinePoint::from_bytes(&buf[pos..pos + 33]) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("{{\"ok\":false,\"error\":\"ring P: {}\"}}", e);
                        return ExitCode::FAILURE;
                    }
                };
                pos += 33;
                ring.push((c_pt, p_pt));
            }
            let tx_len = u32::from_be_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + tx_len > buf.len() {
                eprintln!("{{\"ok\":false,\"error\":\"truncated tx\"}}");
                return ExitCode::FAILURE;
            }
            let tx = match shielded::ShieldedTransfer::deserialize(&buf[pos..pos + tx_len]) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"deserialize: {}\"}}", e);
                    return ExitCode::FAILURE;
                }
            };
            let t0 = Instant::now();
            match shielded::verify_shielded_transfer(&ring, &tx) {
                Ok(()) => {
                    let ms = t0.elapsed().as_secs_f64() * 1000.0;
                    println!("{{\"ok\":true,\"verify_ms\":{:.3}}}", ms);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e);
                    ExitCode::FAILURE
                }
            }
        }
        "bench-bp" => {
            let v: u64 = 123_456_789_012_345;
            let r = secp256k1::random_scalar_from_urandom();
            let c = secp256k1::pedersen_commit(v, r);
            // Warm up generators
            let _ = bulletproofs::prove_bulletproof_64(0, r, b"warmup");
            let t0 = Instant::now();
            let bp = bulletproofs::prove_bulletproof_64(v, r, b"bench-bp");
            let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let bytes = bp.serialize();
            let t1 = Instant::now();
            let ok = bulletproofs::verify_bulletproof_64(c, &bp, b"bench-bp");
            let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
            if !ok {
                eprintln!("Bulletproof verification failed!");
                return ExitCode::FAILURE;
            }
            println!(
                "{{\"bits\":64,\"prove_ms\":{:.3},\"verify_ms\":{:.3},\"proof_bytes\":{},\"two_output_total_bytes\":{}}}",
                prove_ms,
                verify_ms,
                bytes.len(),
                bytes.len() * 2
            );
            ExitCode::SUCCESS
        }
        "bench-v2" => {
            let ring_size: usize = args
                .get(2)
                .and_then(|s| s.parse().ok())
                .unwrap_or(19);
            // Warm up generators
            let _ = shielded::build_bench_transfer_v2(2, 1, 0);
            let (ring, tx_split, prove_ms) =
                shielded::build_bench_transfer_v2(ring_size, 3_000_000_000, 7_000_000_000);
            let (_, tx_padded, _) =
                shielded::build_bench_transfer_v2(ring_size, 10_000_000_000, 0);
            let bytes_split = tx_split.serialize();
            let bytes_padded = tx_padded.serialize();
            let t0 = Instant::now();
            let res = shielded::verify_shielded_transfer_v2(&ring, &tx_split);
            let verify_ms = t0.elapsed().as_secs_f64() * 1000.0;
            if let Err(e) = res {
                eprintln!("V2 verification failed: {}", e);
                return ExitCode::FAILURE;
            }
            println!(
                "{{\"ring_size\":{},\"prove_ms\":{:.3},\"verify_ms\":{:.3},\"proof_bytes\":{},\"uniform_size_with_dummy_padding\":{}}}",
                ring_size,
                prove_ms,
                verify_ms,
                bytes_split.len(),
                bytes_split.len() == bytes_padded.len()
            );
            ExitCode::SUCCESS
        }
        "bench-triptych" => {
            let depth: usize = args
                .get(2)
                .and_then(|s| s.parse().ok())
                .unwrap_or(6); // default N = 64
            let n = 1usize << depth;
            let secret_idx = n / 3;
            let mut ring = Vec::with_capacity(n);
            let note_sk = secp256k1::random_scalar_from_urandom();
            let input_blind = secp256k1::random_scalar_from_urandom();
            let c_k = secp256k1::pedersen_commit(50_000_000, input_blind);
            let p_k = secp256k1::mul_g(note_sk);
            for i in 0..n {
                if i == secret_idx {
                    ring.push((c_k, p_k));
                } else {
                    ring.push((
                        secp256k1::pedersen_commit(1_000 + i as u64, secp256k1::random_scalar_from_urandom()),
                        secp256k1::mul_g(secp256k1::random_scalar_from_urandom()),
                    ));
                }
            }
            let delta = secp256k1::random_scalar_from_urandom();
            let c_in_blinded = secp256k1::point_add(c_k, secp256k1::mul_g(delta));
            let nf_j = triptych::compute_triptych_nullifier(note_sk);
            // Warm up generators
            let _ = triptych::generator_u();

            let t0 = Instant::now();
            let proof = triptych::prove_triptych(
                &ring,
                depth,
                secret_idx,
                delta,
                note_sk,
                c_in_blinded,
                nf_j,
                b"bench-triptych",
            )
            .unwrap();
            let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let bytes = proof.serialize();
            let t1 = Instant::now();
            let ok = triptych::verify_triptych(&ring, c_in_blinded, nf_j, b"bench-triptych", &proof);
            let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
            if !ok {
                eprintln!("Triptych verification failed!");
                return ExitCode::FAILURE;
            }
            let linear_ring_bytes = 36 + n * 64;
            let full_tx_v3_bytes = bytes.len() + 2 * bulletproofs::BulletproofRangeProof::BYTE_LEN + 2 * (33 + 33 + 96) + 65 + 70;
            println!(
                "{{\"depth\":{},\"anonymity_set\":{},\"prove_ms\":{:.3},\"verify_ms\":{:.3},\"triptych_bytes\":{},\"linear_ring_bytes\":{},\"size_ratio\":{:.2},\"est_full_v3_tx_bytes\":{}}}",
                depth,
                n,
                prove_ms,
                verify_ms,
                bytes.len(),
                linear_ring_bytes,
                linear_ring_bytes as f64 / bytes.len() as f64,
                full_tx_v3_bytes
            );
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("Unknown subcommand: {}", other);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::bulletproofs::*;
    use super::secp256k1::*;
    use super::shielded::*;
    use super::triptych::*;

    #[test]
    fn test_secp256k1_group_laws() {
        let g = AffinePoint::G;
        assert!(g.is_on_curve());
        let g2 = point_add(g, g);
        assert_eq!(g2, mul_g(Scalar::from_u64(2)));
        let g3 = point_add(g2, g);
        assert_eq!(g3, mul_g(Scalar::from_u64(3)));
        assert!(point_add(g, g.neg()).infinity);
        let enc = g3.to_bytes();
        let dec = AffinePoint::from_bytes(&enc).unwrap();
        assert_eq!(g3, dec);
        let a = Scalar::from_u64(123456789);
        assert_eq!(a.mul(a.inv()), Scalar::ONE);
    }

    #[test]
    fn test_range_proof_and_tamper() {
        let r = random_scalar_from_urandom();
        let v = 987_654_321u64;
        let c = pedersen_commit(v, r);
        let rp = prove_range(v, r, b"rust-ctx").unwrap();
        assert!(verify_range(c, &rp, b"rust-ctx"));
        assert!(!verify_range(pedersen_commit(v + 1, r), &rp, b"rust-ctx"));
        assert!(!verify_range(c, &rp, b"wrong-ctx"));
    }

    #[test]
    fn test_bulletproof_64_valid_and_tamper() {
        for &v in &[0u64, 1u64, 42_000_000_000u64, u64::MAX] {
            let r = random_scalar_from_urandom();
            let c = pedersen_commit(v, r);
            let bp = prove_bulletproof_64(v, r, b"bp-test");
            assert_eq!(bp.serialize().len(), BulletproofRangeProof::BYTE_LEN);
            assert!(verify_bulletproof_64(c, &bp, b"bp-test"));
            assert!(!verify_bulletproof_64(pedersen_commit(v.wrapping_add(1), r), &bp, b"bp-test"));
            assert!(!verify_bulletproof_64(c, &bp, b"wrong-ctx"));
        }
    }

    #[test]
    fn test_v2_uniform_size_and_bulletproofs() {
        let (ring_a, tx_split, _) = build_bench_transfer_v2(8, 300_000, 700_000);
        let (ring_b, tx_dummy, _) = build_bench_transfer_v2(8, 1_000_000, 0);
        assert!(verify_shielded_transfer_v2(&ring_a, &tx_split).is_ok());
        assert!(verify_shielded_transfer_v2(&ring_b, &tx_dummy).is_ok());
        assert_eq!(tx_split.serialize().len(), tx_dummy.serialize().len());
    }

    #[test]
    fn test_triptych_valid_and_tamper() {
        let depth = 4usize; // N = 16
        let n = 1usize << depth;
        let secret_idx = 11usize;
        let note_sk = random_scalar_from_urandom();
        let blind = random_scalar_from_urandom();
        let c_k = pedersen_commit(77_777, blind);
        let p_k = mul_g(note_sk);
        let mut ring = Vec::with_capacity(n);
        for i in 0..n {
            if i == secret_idx {
                ring.push((c_k, p_k));
            } else {
                ring.push((
                    pedersen_commit(100 + i as u64, random_scalar_from_urandom()),
                    mul_g(random_scalar_from_urandom()),
                ));
            }
        }
        let delta = random_scalar_from_urandom();
        let c_in_blinded = point_add(c_k, mul_g(delta));
        let nf_j = compute_triptych_nullifier(note_sk);
        let proof = prove_triptych(&ring, depth, secret_idx, delta, note_sk, c_in_blinded, nf_j, b"trip").unwrap();
        assert!(verify_triptych(&ring, c_in_blinded, nf_j, b"trip", &proof));
        // Wrong message must fail
        assert!(!verify_triptych(&ring, c_in_blinded, nf_j, b"other", &proof));
        // Wrong nullifier must fail
        let fake_j = compute_triptych_nullifier(random_scalar_from_urandom());
        assert!(!verify_triptych(&ring, c_in_blinded, fake_j, b"trip", &proof));
        // Wrong blinded value commitment must fail
        let fake_c = point_add(c_in_blinded, generator_h());
        assert!(!verify_triptych(&ring, fake_c, nf_j, b"trip", &proof));
    }

    #[test]
    fn test_transfer_roundtrip_and_tamper() {
        let (ring, tx, _) = build_bench_transfer(5);
        let bytes = tx.serialize();
        let tx2 = ShieldedTransfer::deserialize(&bytes).unwrap();
        assert!(verify_shielded_transfer(&ring, &tx2).is_ok());

        let mut bad = tx2.clone();
        bad.exit_amount = 1;
        bad.exit_address = "mFake".to_string();
        assert!(verify_shielded_transfer(&ring, &bad).is_err());
    }
}
