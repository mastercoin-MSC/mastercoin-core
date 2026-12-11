//! CLI entrypoint for the Mastercoin Shielded Layer Rust prover, verifier,
//! and independent pool transcript replayer.
//!
//! Subcommands:
//!   bench [ring_size]         - Benchmark Rust prove & verify times (JSON)
//!   replay-pool <file.bin>    - Independently replay a serialized pool transcript (JSON)
//!   generator-h               - Print compressed hex of Pedersen generator H

mod secp256k1;
mod sha256;
mod shielded;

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
        other => {
            eprintln!("Unknown subcommand: {}", other);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::secp256k1::*;
    use super::shielded::*;

    #[test]
    fn test_secp256k1_group_laws() {
        let g = AffinePoint::G;
        assert!(g.is_on_curve());
        let g2 = point_add(g, g);
        assert_eq!(g2, mul_g(Scalar::from_u64(2)));
        let g3 = point_add(g2, g);
        assert_eq!(g3, mul_g(Scalar::from_u64(3)));
        // G + (-G) = O
        assert!(point_add(g, g.neg()).infinity);
        // Round-trip SEC1 compression
        let enc = g3.to_bytes();
        let dec = AffinePoint::from_bytes(&enc).unwrap();
        assert_eq!(g3, dec);
        // Scalar inverse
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
