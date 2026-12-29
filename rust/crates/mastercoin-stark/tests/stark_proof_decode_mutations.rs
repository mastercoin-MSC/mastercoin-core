//! Adversarial mutation suite for STARK proof decoding.
//!
//! Feeds truncated, padded, non-canonical, oversized, wrong-version,
//! and FRI-query-flipped encodings through the public verifier entry
//! points that decode untrusted bytes. Every case must return an
//! error and must not panic. This file extends codec coverage; it
//! does not repeat the OOM-bomb vectors in `stark_codec_oom_dos.rs`
//! or the AIR trace-mutation harnesses.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};

use bincode::Options;
use mastercoin_ledger_core::{
    LedgerError, LedgerNetwork, PrivateDeltaMode, PrivateTransferStatement, BABY_BEAR_P,
    MAX_STARK_BATCH_PROOF_BYTES, MAX_STARK_PROOF_BYTES,
};
use mastercoin_stark::batch_codec::{decode_batch_proof, encode_batch_proof, BATCH_PROOF_MAGIC};
use mastercoin_stark::config::{StarkProof, Val};
use mastercoin_stark::inner_codec::{decode_inner_proof, encode_inner_proof, INNER_PROOF_MAGIC};
use mastercoin_stark::inner_config::InnerStarkProof;
use mastercoin_stark::params::MAX_INNER_STARK_PROOF_BYTES;
use mastercoin_stark::poseidon2::empty_root;
use mastercoin_stark::{
    keypair_from_seed, prove_inner_private_transfer, prove_private_batch, prove_private_transfer,
    verify_batch_stark_proof, verify_inner_private_transfer, verify_stark_proof, BatchTransferInput,
    InputNoteWitness, OutputNoteWitness, StarkDigest, TransferWitness,
};
use p3_field::PrimeField32;

const NET: LedgerNetwork = LedgerNetwork::Signet;
const ASSET: u32 = 31;

static MUTATION_CASES: AtomicUsize = AtomicUsize::new(0);

fn bump() {
    MUTATION_CASES.fetch_add(1, Ordering::Relaxed);
}

fn digest_seed(tag: u32) -> StarkDigest {
    StarkDigest([
        tag.wrapping_mul(17).wrapping_add(1) % BABY_BEAR_P,
        tag.wrapping_mul(31).wrapping_add(2) % BABY_BEAR_P,
        tag.wrapping_mul(47).wrapping_add(3) % BABY_BEAR_P,
        tag.wrapping_mul(61).wrapping_add(4) % BABY_BEAR_P,
        tag.wrapping_mul(73).wrapping_add(5) % BABY_BEAR_P,
        tag.wrapping_mul(89).wrapping_add(6) % BABY_BEAR_P,
        tag.wrapping_mul(101).wrapping_add(7) % BABY_BEAR_P,
        tag.wrapping_mul(113).wrapping_add(8) % BABY_BEAR_P,
    ])
}

fn shield_witness(network: LedgerNetwork, tag: u32) -> TransferWitness {
    let (_sk, pk) = keypair_from_seed(network, &[tag as u8; 32]);
    TransferWitness {
        inputs: [
            InputNoteWitness::dummy(digest_seed(tag + 1), digest_seed(tag + 2)),
            InputNoteWitness::dummy(digest_seed(tag + 3), digest_seed(tag + 4)),
        ],
        outputs: [
            OutputNoteWitness {
                amount: 60,
                pk_hash: pk,
                salt: digest_seed(tag + 5),
            },
            OutputNoteWitness {
                amount: 40,
                pk_hash: pk,
                salt: digest_seed(tag + 6),
            },
        ],
    }
}

fn assert_err_no_panic<F>(label: &str, f: F)
where
    F: FnOnce() -> Result<(), LedgerError>,
{
    bump();
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => panic!("{label}: mutated proof verified"),
        Ok(Err(_)) => {}
        Err(_) => panic!("{label}: decoder/verifier panicked"),
    }
}

fn deserialize_v1(bytes: &[u8]) -> StarkProof {
    bincode::options()
        .with_fixint_encoding()
        .with_limit(MAX_STARK_PROOF_BYTES as u64)
        .reject_trailing_bytes()
        .deserialize(bytes)
        .expect("honest v1 proof must deserialize")
}

fn serialize_v1(proof: &StarkProof) -> Vec<u8> {
    bincode::options()
        .with_fixint_encoding()
        .serialize(proof)
        .expect("honest v1 proof must serialize")
}

fn flip_val(v: &mut Val) {
    let flipped = v.as_canonical_u32() ^ 1;
    *v = Val::new(flipped);
}

fn truncation_cuts(len: usize) -> Vec<usize> {
    let mut cuts = vec![0, 1, 3, 4, 8, 16, 32, len / 2, len.saturating_sub(1)];
    cuts.retain(|&c| c < len);
    cuts.sort_unstable();
    cuts.dedup();
    cuts
}

fn poison_noncanonical_word(bytes: &mut [u8], offset: usize) {
    bytes[offset..offset + 4].copy_from_slice(&BABY_BEAR_P.to_le_bytes());
}

struct V1Fixture {
    stmt: PrivateTransferStatement,
    proof: Vec<u8>,
}

struct BatchFixture {
    roots: Vec<[u8; 32]>,
    stmts: Vec<PrivateTransferStatement>,
    proof: Vec<u8>,
}

struct InnerFixture {
    stmt: PrivateTransferStatement,
    proof: Vec<u8>,
}

fn v1_fixture() -> V1Fixture {
    let root = empty_root(NET).to_bytes();
    let witness = shield_witness(NET, 11);
    let (stmt, proof) = prove_private_transfer(
        NET,
        ASSET,
        PrivateDeltaMode::Shield,
        100,
        Some([0x02; 33]),
        root,
        &witness,
    )
    .expect("honest v1 shield proves");
    verify_stark_proof(NET, &stmt, &proof).expect("honest v1 proof verifies");
    V1Fixture { stmt, proof }
}

fn batch_fixture() -> BatchFixture {
    let root = empty_root(NET).to_bytes();
    let item = BatchTransferInput {
        asset: ASSET,
        mode: PrivateDeltaMode::Shield,
        delta_amount: 100,
        bound_account: Some([0x02; 33]),
        merkle_root: root,
        witness: shield_witness(NET, 21),
    };
    let (stmts, proof) =
        prove_private_batch(NET, &[root], &[item]).expect("honest batch shield proves");
    verify_batch_stark_proof(NET, &[root], &stmts, &proof).expect("honest batch proof verifies");
    BatchFixture {
        roots: vec![root],
        stmts,
        proof,
    }
}

fn inner_fixture() -> InnerFixture {
    let root = empty_root(NET).to_bytes();
    let witness = shield_witness(NET, 31);
    let (stmt, proof) = prove_inner_private_transfer(
        NET,
        ASSET,
        PrivateDeltaMode::Shield,
        100,
        Some([0x02; 33]),
        root,
        &witness,
    )
    .expect("honest inner shield proves");
    verify_inner_private_transfer(NET, &stmt, &proof).expect("honest inner proof verifies");
    InnerFixture { stmt, proof }
}

#[test]
fn v1_verifier_rejects_decode_mutations_without_panic() {
    let fx = v1_fixture();
    let before = MUTATION_CASES.load(Ordering::Relaxed);

    for cut in truncation_cuts(fx.proof.len()) {
        let truncated = &fx.proof[..cut];
        assert_err_no_panic(&format!("v1 truncate @{cut}"), || {
            verify_stark_proof(NET, &fx.stmt, truncated)
        });
    }

    let mut trailing = fx.proof.clone();
    trailing.push(0x00);
    assert_err_no_panic("v1 trailing 1 byte", || {
        verify_stark_proof(NET, &fx.stmt, &trailing)
    });
    let mut trailing32 = fx.proof.clone();
    trailing32.extend_from_slice(&[0xA5; 32]);
    assert_err_no_panic("v1 trailing 32 bytes", || {
        verify_stark_proof(NET, &fx.stmt, &trailing32)
    });

    let oversized = vec![0u8; MAX_STARK_PROOF_BYTES + 1];
    assert_err_no_panic("v1 oversized cap+1", || {
        verify_stark_proof(NET, &fx.stmt, &oversized)
    });

    // v1 has no magic prefix. Feeding a later codec version, a
    // rewritten degree word, and a zero blob are the wrong-version
    // / wrong-shape cases for this decoder.
    let mut wrong_magic = fx.proof.clone();
    wrong_magic.splice(0..0, BATCH_PROOF_MAGIC.iter().copied());
    if wrong_magic.len() <= MAX_STARK_PROOF_BYTES {
        assert_err_no_panic("v1 prefixed with P3B2 magic", || {
            verify_stark_proof(NET, &fx.stmt, &wrong_magic)
        });
    }
    let zeros = vec![0u8; 64];
    assert_err_no_panic("v1 zero blob", || {
        verify_stark_proof(NET, &fx.stmt, &zeros)
    });
    let mut flipped_degree = fx.proof.clone();
    flipped_degree[0] ^= 0xFF;
    assert_err_no_panic("v1 flipped degree word", || {
        verify_stark_proof(NET, &fx.stmt, &flipped_degree)
    });

    // Non-canonical BabyBear: rewrite 4-byte windows that currently
    // hold a canonical field word. bincode fixint stores those words
    // as native u32 limbs.
    let mut scanned = 0usize;
    for offset in (0..fx.proof.len().saturating_sub(3)).step_by(4) {
        let word = u32::from_le_bytes(fx.proof[offset..offset + 4].try_into().unwrap());
        if word < BABY_BEAR_P {
            let mut mutated = fx.proof.clone();
            poison_noncanonical_word(&mut mutated, offset);
            assert_err_no_panic(&format!("v1 noncanonical @{offset}"), || {
                verify_stark_proof(NET, &fx.stmt, &mutated)
            });
            scanned += 1;
            if scanned == 8 {
                break;
            }
        }
    }
    assert!(scanned >= 4, "v1 proof must expose canonical field words");

    let mut decoded = deserialize_v1(&fx.proof);
    flip_val(&mut decoded.opening_proof.1.input_openings[0].opened_values[0][0][0]);
    let flipped = serialize_v1(&decoded);
    assert_ne!(flipped, fx.proof, "FRI query opening flip must change bytes");
    assert_err_no_panic("v1 flipped FRI query opening", || {
        verify_stark_proof(NET, &fx.stmt, &flipped)
    });

    let mut decoded = deserialize_v1(&fx.proof);
    flip_val(&mut decoded.opening_proof.1.input_openings[0].opened_values[1][0][0]);
    let flipped_q1 = serialize_v1(&decoded);
    assert_err_no_panic("v1 flipped FRI query 1 opening", || {
        verify_stark_proof(NET, &fx.stmt, &flipped_q1)
    });

    let ran = MUTATION_CASES.load(Ordering::Relaxed) - before;
    eprintln!("v1 verifier mutation cases: {ran}");
    assert!(ran >= 20, "v1 suite too small: {ran}");
}

#[test]
fn batch_verifier_rejects_decode_mutations_without_panic() {
    let fx = batch_fixture();
    let before = MUTATION_CASES.load(Ordering::Relaxed);

    for cut in truncation_cuts(fx.proof.len()) {
        let truncated = &fx.proof[..cut];
        assert_err_no_panic(&format!("batch truncate @{cut}"), || {
            verify_batch_stark_proof(NET, &fx.roots, &fx.stmts, truncated)
        });
    }

    let mut trailing = fx.proof.clone();
    trailing.push(0x00);
    assert_err_no_panic("batch trailing 1 byte", || {
        verify_batch_stark_proof(NET, &fx.roots, &fx.stmts, &trailing)
    });
    let mut trailing32 = fx.proof.clone();
    trailing32.extend_from_slice(&[0xA5; 32]);
    assert_err_no_panic("batch trailing 32 bytes", || {
        verify_batch_stark_proof(NET, &fx.roots, &fx.stmts, &trailing32)
    });

    let oversized = vec![0u8; MAX_STARK_BATCH_PROOF_BYTES + 1];
    assert_err_no_panic("batch oversized cap+1", || {
        verify_batch_stark_proof(NET, &fx.roots, &fx.stmts, &oversized)
    });

    for (label, magic) in [
        ("batch magic P3I3", INNER_PROOF_MAGIC),
        ("batch magic P3A3", *b"P3A3"),
        ("batch magic XXXX", *b"XXXX"),
        ("batch magic p3b2 lowercase", *b"p3b2"),
    ] {
        let mut wrong = fx.proof.clone();
        wrong[0..4].copy_from_slice(&magic);
        assert_err_no_panic(label, || {
            verify_batch_stark_proof(NET, &fx.roots, &fx.stmts, &wrong)
        });
    }

    // degree_bits sits immediately after the 4-byte magic.
    let mut wrong_degree = fx.proof.clone();
    wrong_degree[4] = wrong_degree[4].wrapping_add(1);
    assert_err_no_panic("batch wrong degree/version byte", || {
        verify_batch_stark_proof(NET, &fx.roots, &fx.stmts, &wrong_degree)
    });

    // ood_pow_witness is the first BabyBear word after magic+degree.
    let mut noncanon_ood = fx.proof.clone();
    poison_noncanonical_word(&mut noncanon_ood, 5);
    assert_err_no_panic("batch noncanonical ood_pow_witness", || {
        verify_batch_stark_proof(NET, &fx.roots, &fx.stmts, &noncanon_ood)
    });
    let mut noncanon_max = fx.proof.clone();
    noncanon_max[5..9].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_err_no_panic("batch u32::MAX ood_pow_witness", || {
        verify_batch_stark_proof(NET, &fx.roots, &fx.stmts, &noncanon_max)
    });

    // First opened challenge limb after the three 32-byte SHA-256 caps:
    // magic(4)+degree(1)+ood(4)+caps(96) = 105.
    let mut noncanon_opened = fx.proof.clone();
    poison_noncanonical_word(&mut noncanon_opened, 105);
    assert_err_no_panic("batch noncanonical opened challenge limb", || {
        verify_batch_stark_proof(NET, &fx.roots, &fx.stmts, &noncanon_opened)
    });

    let mut decoded = decode_batch_proof(&fx.proof).expect("honest P3B2 decodes");
    flip_val(&mut decoded.opening_proof.1.input_openings[0].opened_values[0][0][0]);
    let flipped = encode_batch_proof(&decoded).expect("canonical re-encode after FRI flip");
    assert_ne!(flipped, fx.proof);
    assert_err_no_panic("batch flipped FRI query opening", || {
        verify_batch_stark_proof(NET, &fx.roots, &fx.stmts, &flipped)
    });

    let mut decoded = decode_batch_proof(&fx.proof).expect("honest P3B2 decodes");
    flip_val(&mut decoded.opening_proof.1.input_openings[0].opened_values[1][0][0]);
    let flipped_q1 = encode_batch_proof(&decoded).expect("re-encode second query flip");
    assert_err_no_panic("batch flipped FRI query 1 opening", || {
        verify_batch_stark_proof(NET, &fx.roots, &fx.stmts, &flipped_q1)
    });

    let ran = MUTATION_CASES.load(Ordering::Relaxed) - before;
    eprintln!("batch verifier mutation cases: {ran}");
    assert!(ran >= 20, "batch suite too small: {ran}");
}

#[test]
fn inner_verifier_rejects_decode_mutations_without_panic() {
    let fx = inner_fixture();
    let before = MUTATION_CASES.load(Ordering::Relaxed);

    for cut in truncation_cuts(fx.proof.len()) {
        let truncated = &fx.proof[..cut];
        assert_err_no_panic(&format!("inner truncate @{cut}"), || {
            verify_inner_private_transfer(NET, &fx.stmt, truncated)
        });
    }

    let mut trailing = fx.proof.clone();
    trailing.push(0x00);
    assert_err_no_panic("inner trailing 1 byte", || {
        verify_inner_private_transfer(NET, &fx.stmt, &trailing)
    });

    let oversized = vec![0u8; MAX_INNER_STARK_PROOF_BYTES + 1];
    assert_err_no_panic("inner oversized cap+1", || {
        verify_inner_private_transfer(NET, &fx.stmt, &oversized)
    });

    for (label, magic) in [
        ("inner magic P3B2", BATCH_PROOF_MAGIC),
        ("inner magic P3A3", *b"P3A3"),
        ("inner magic XXXX", *b"XXXX"),
    ] {
        let mut wrong = fx.proof.clone();
        wrong[0..4].copy_from_slice(&magic);
        assert_err_no_panic(label, || {
            verify_inner_private_transfer(NET, &fx.stmt, &wrong)
        });
    }

    let mut noncanon_ood = fx.proof.clone();
    poison_noncanonical_word(&mut noncanon_ood, 5);
    assert_err_no_panic("inner noncanonical ood_pow_witness", || {
        verify_inner_private_transfer(NET, &fx.stmt, &noncanon_ood)
    });
    // First Poseidon2 cap lane after magic+degree+ood = 9.
    let mut noncanon_cap = fx.proof.clone();
    poison_noncanonical_word(&mut noncanon_cap, 9);
    assert_err_no_panic("inner noncanonical cap lane", || {
        verify_inner_private_transfer(NET, &fx.stmt, &noncanon_cap)
    });

    let mut decoded: InnerStarkProof = decode_inner_proof(&fx.proof).expect("honest P3I3 decodes");
    flip_val(&mut decoded.opening_proof.1.input_openings[0].opened_values[0][0][0]);
    let flipped = encode_inner_proof(&decoded).expect("canonical re-encode after FRI flip");
    assert_ne!(flipped, fx.proof);
    assert_err_no_panic("inner flipped FRI query opening", || {
        verify_inner_private_transfer(NET, &fx.stmt, &flipped)
    });

    let ran = MUTATION_CASES.load(Ordering::Relaxed) - before;
    eprintln!("inner verifier mutation cases: {ran}");
    assert!(ran >= 16, "inner suite too small: {ran}");
}

#[test]
fn cross_version_proofs_rejected_by_foreign_verifiers_without_panic() {
    let v1 = v1_fixture();
    let batch = batch_fixture();
    let inner = inner_fixture();
    let before = MUTATION_CASES.load(Ordering::Relaxed);

    assert_err_no_panic("v1 verifier given P3B2", || {
        verify_stark_proof(NET, &v1.stmt, &batch.proof)
    });
    assert_err_no_panic("v1 verifier given P3I3", || {
        verify_stark_proof(NET, &v1.stmt, &inner.proof)
    });
    assert_err_no_panic("batch verifier given v1", || {
        verify_batch_stark_proof(NET, &batch.roots, &batch.stmts, &v1.proof)
    });
    assert_err_no_panic("batch verifier given P3I3", || {
        verify_batch_stark_proof(NET, &batch.roots, &batch.stmts, &inner.proof)
    });
    assert_err_no_panic("inner verifier given v1", || {
        verify_inner_private_transfer(NET, &inner.stmt, &v1.proof)
    });
    assert_err_no_panic("inner verifier given P3B2", || {
        verify_inner_private_transfer(NET, &inner.stmt, &batch.proof)
    });

    let ran = MUTATION_CASES.load(Ordering::Relaxed) - before;
    eprintln!("cross-version mutation cases: {ran}");
    assert_eq!(ran, 6);
}
