//! Slice B (#751) liveness + adversarial tests against real proofs.
//! The Slice A suites (`stark_attack_suite.rs` here and
//! `stark_private_attack_suite.rs` in ledger-core) stay untouched.

use mastercoin_ledger_core::{
    LedgerError, LedgerNetwork, PrivateDeltaMode, PrivateProofVerifier, PrivateTransferStatement,
    BABY_BEAR_P, MAX_STARK_PROOF_BYTES,
};
use mastercoin_stark::address::{
    decode_private_address, decode_private_address_for, encode_private_address, AddressError,
    PrivateAddressClass,
};
use mastercoin_stark::air::{NUM_OOD_POINTS, ROW_FINAL, TRACE_ROWS};
use mastercoin_stark::digest::StarkDigest;
use mastercoin_stark::params::FRI_NUM_QUERIES;
use mastercoin_stark::poseidon2::empty_root;
use mastercoin_stark::rng::StarkRng;
use mastercoin_stark::witness::{
    keypair_from_seed, statement_for_witness, InputNoteWitness, NoteTree, OutputNoteWitness,
    TransferWitness,
};
use mastercoin_stark::{prove_private_transfer, verify_stark_proof, Plonky3PrivateVerifier};

const NET: LedgerNetwork = LedgerNetwork::Signet;
const ASSET: u32 = 31;

fn acct() -> [u8; 33] {
    let mut a = [7u8; 33];
    a[0] = 0x02;
    a
}

fn shield_witness(rng: &mut StarkRng, pk: StarkDigest) -> TransferWitness {
    TransferWitness {
        inputs: [
            InputNoteWitness::dummy(rng.next_digest(), rng.next_digest()),
            InputNoteWitness::dummy(rng.next_digest(), rng.next_digest()),
        ],
        outputs: [
            OutputNoteWitness { amount: 60, pk_hash: pk, salt: rng.next_digest() },
            OutputNoteWitness { amount: 40, pk_hash: pk, salt: rng.next_digest() },
        ],
    }
}

fn fresh_shield() -> (PrivateTransferStatement, Vec<u8>, TransferWitness) {
    let mut rng = StarkRng::new([11u8; 32]);
    let (_sk, pk) = keypair_from_seed(NET, &[5u8; 32]);
    let witness = shield_witness(&mut rng, pk);
    let root = empty_root(NET).to_bytes();
    let statement = statement_for_witness(
        NET, ASSET, PrivateDeltaMode::Shield, 100, Some(acct()), root, &witness,
    )
    .expect("statement");
    let proof = prove_private_transfer(NET, &statement, &witness, [9u8; 32]).expect("prove");
    (statement, proof, witness)
}

#[test]
fn liveness_real_proof_verifies_and_sizes_within_cap() {
    let (statement, proof, _w) = fresh_shield();
    assert!(proof.len() <= MAX_STARK_PROOF_BYTES, "proof {} bytes", proof.len());
    assert!(verify_stark_proof(NET, &statement, &proof).is_ok());
    // Same through the ledger verifier trait object surface.
    assert!(Plonky3PrivateVerifier.verify_private_transfer(NET, &statement, &proof).is_ok());
    // Ledger-side Merkle hashing is real and consistent.
    let r = Plonky3PrivateVerifier.empty_merkle_root(NET);
    assert_eq!(r, empty_root(NET).to_bytes());
    let parent = Plonky3PrivateVerifier
        .hash_merkle_node(NET, 0, &[0u8; 32], &[0u8; 32])
        .expect("hash level 0");
    assert_ne!(parent, [0u8; 32]);
}

#[test]
fn attack_bitflipped_proof_bytes_rejected() {
    let (statement, proof, _w) = fresh_shield();
    for offset in [20usize, 100, 1000, 20_000, proof.len() - 1] {
        let mut bad = proof.clone();
        bad[offset] ^= 0x01;
        assert!(
            matches!(verify_stark_proof(NET, &statement, &bad), Err(LedgerError::InvalidStarkProof)),
            "bit flip at {offset} must reject"
        );
    }
    // Truncated and extended proofs reject (fixed-size format).
    assert!(verify_stark_proof(NET, &statement, &proof[..proof.len() - 1]).is_err());
    let mut extended = proof.clone();
    extended.push(0);
    assert!(verify_stark_proof(NET, &statement, &extended).is_err());
    assert!(verify_stark_proof(NET, &statement, &[]).is_err());
    assert!(verify_stark_proof(NET, &statement, b"mock-proof").is_err());
}

#[test]
fn attack_swapped_public_inputs_rejected() {
    let (statement, proof, _w) = fresh_shield();
    let mut swapped_nf = statement.clone();
    swapped_nf.nullifiers.swap(0, 1);
    assert!(matches!(
        verify_stark_proof(NET, &swapped_nf, &proof),
        Err(LedgerError::InvalidStarkProof)
    ));
    let mut swapped_cm = statement.clone();
    swapped_cm.new_commitments.swap(0, 1);
    assert!(verify_stark_proof(NET, &swapped_cm, &proof).is_err());
    let mut other_asset = statement.clone();
    other_asset.asset = ASSET + 1;
    assert!(verify_stark_proof(NET, &other_asset, &proof).is_err());
    let mut other_delta = statement.clone();
    other_delta.delta_amount = 99;
    assert!(verify_stark_proof(NET, &other_delta, &proof).is_err());
    let mut other_account = statement.clone();
    other_account.bound_account = Some([0x03u8; 33]);
    assert!(verify_stark_proof(NET, &other_account, &proof).is_err());
    // Cross-network replay: signet proof verified as regtest/testnet.
    assert!(verify_stark_proof(LedgerNetwork::Regtest, &statement, &proof).is_err());
    assert!(verify_stark_proof(LedgerNetwork::Testnet, &statement, &proof).is_err());
}

#[test]
fn attack_mainnet_always_rejected() {
    let (statement, proof, witness) = fresh_shield();
    assert!(matches!(
        verify_stark_proof(LedgerNetwork::Mainnet, &statement, &proof),
        Err(LedgerError::InvalidStarkProof)
    ));
    assert!(prove_private_transfer(LedgerNetwork::Mainnet, &statement, &witness, [1u8; 32]).is_err());
}

#[test]
fn attack_overflowing_and_noncanonical_values_rejected() {
    let mut rng = StarkRng::new([3u8; 32]);
    let (_sk, pk) = keypair_from_seed(NET, &[5u8; 32]);
    let root = empty_root(NET).to_bytes();
    // Wrap mint: inputs u64::MAX shielded by 1 more, outputs 0.
    let wrap = TransferWitness {
        inputs: [
            InputNoteWitness {
                is_dummy: false,
                amount: u64::MAX,
                secret_key: rng.next_digest(),
                salt: rng.next_digest(),
                path_bits: [false; 20],
                siblings: [StarkDigest::zero(); 20],
            },
            InputNoteWitness::dummy(rng.next_digest(), rng.next_digest()),
        ],
        outputs: [
            OutputNoteWitness { amount: 0, pk_hash: pk, salt: rng.next_digest() },
            OutputNoteWitness { amount: 0, pk_hash: pk, salt: rng.next_digest() },
        ],
    };
    assert!(statement_for_witness(NET, ASSET, PrivateDeltaMode::Shield, 1, Some(acct()), root, &wrap).is_err());
    // Plain mint: outputs exceed shield delta.
    let mut mint = shield_witness(&mut rng, pk);
    mint.outputs[0].amount = 61;
    assert!(statement_for_witness(NET, ASSET, PrivateDeltaMode::Shield, 100, Some(acct()), root, &mint).is_err());
    // Borrow case that Slice A wrongly refused now proves: in the
    // statement layer via conservation (65536 = 65535 + 1).
    assert!(mastercoin_stark::balance::check_conservation_u64(
        [65_536, 0], [65_535, 1], PrivateDeltaMode::Transfer, 0
    )
    .is_ok());
    // Non-canonical root digest refuses before proving.
    let mut bad_root = root;
    bad_root[0..4].copy_from_slice(&BABY_BEAR_P.to_be_bytes());
    let ok_witness = shield_witness(&mut rng, pk);
    assert!(matches!(
        statement_for_witness(NET, ASSET, PrivateDeltaMode::Shield, 100, Some(acct()), bad_root, &ok_witness),
        Err(LedgerError::NonCanonicalFieldEncoding)
    ));
}

#[test]
fn zk_two_proofs_differ_and_witness_not_in_proof() {
    // Perfect witness hiding needs strictly more independent
    // randomizer rows than evaluations a proof opens per column
    // (2 per OOD point, at z and omega*z, plus one per query).
    // Pinning this invariant here fails any future parameter edit
    // that would let an observer interpolate witness columns such
    // as COL_SKC or COL_BITS from the opened evaluations alone.
    assert_eq!(TRACE_ROWS, 128);
    assert_eq!(ROW_FINAL, 52);
    let randomizer_rows = TRACE_ROWS - (ROW_FINAL + 1);
    assert_eq!(randomizer_rows, 75);
    let opened_evals_per_column = 2 * NUM_OOD_POINTS + FRI_NUM_QUERIES;
    assert!(
        randomizer_rows > opened_evals_per_column,
        "randomizer rows {randomizer_rows} must exceed opened evals {opened_evals_per_column}"
    );
    let (statement, proof1, witness) = fresh_shield();
    let proof2 = prove_private_transfer(NET, &statement, &witness, [8u8; 32]).expect("prove again");
    assert_ne!(proof1, proof2, "randomizer rows + hiding salts must randomize the proof");
    assert!(verify_stark_proof(NET, &statement, &proof2).is_ok());
    // Raw witness secrets/salts never appear verbatim in the proof.
    for input in &witness.inputs {
        let sk_bytes = input.secret_key.to_bytes();
        assert!(!proof1.windows(32).any(|w| w == sk_bytes), "sk leaked into proof");
        let salt_bytes = input.salt.to_bytes();
        assert!(!proof1.windows(32).any(|w| w == salt_bytes), "salt leaked into proof");
    }
}

#[test]
fn transfer_with_real_merkle_path_verifies() {
    // Build a tiny tree with one real note and spend it privately.
    let mut rng = StarkRng::new([21u8; 32]);
    let (sk, pk) = keypair_from_seed(NET, &[5u8; 32]);
    let root0 = empty_root(NET).to_bytes();
    let salt_in = rng.next_digest();
    let shield = TransferWitness {
        inputs: [
            InputNoteWitness::dummy(rng.next_digest(), rng.next_digest()),
            InputNoteWitness::dummy(rng.next_digest(), rng.next_digest()),
        ],
        outputs: [
            OutputNoteWitness { amount: 50, pk_hash: pk, salt: salt_in },
            OutputNoteWitness { amount: 0, pk_hash: pk, salt: rng.next_digest() },
        ],
    };
    let shield_st = statement_for_witness(
        NET, ASSET, PrivateDeltaMode::Shield, 50, Some(acct()), root0, &shield,
    )
    .expect("shield statement");
    let mut tree = NoteTree::new(NET);
    for cm in &shield_st.new_commitments {
        tree.push(StarkDigest::from_bytes(cm).expect("canonical cm"));
    }
    let root1 = tree.root().to_bytes();
    let (bits, siblings) = tree.path(0);
    let spend = TransferWitness {
        inputs: [
            InputNoteWitness { is_dummy: false, amount: 50, secret_key: sk, salt: salt_in, path_bits: bits, siblings },
            InputNoteWitness::dummy(rng.next_digest(), rng.next_digest()),
        ],
        outputs: [
            OutputNoteWitness { amount: 35, pk_hash: pk, salt: rng.next_digest() },
            OutputNoteWitness { amount: 15, pk_hash: pk, salt: rng.next_digest() },
        ],
    };
    let spend_st = statement_for_witness(NET, ASSET, PrivateDeltaMode::Transfer, 0, None, root1, &spend)
        .expect("spend statement");
    let proof = prove_private_transfer(NET, &spend_st, &spend, [4u8; 32]).expect("prove spend");
    assert!(verify_stark_proof(NET, &spend_st, &proof).is_ok());
    // Forged path: corrupt one sibling; statement derivation refuses.
    let mut forged = spend.clone();
    forged.inputs[0].siblings[3] = StarkDigest([42; 8]);
    assert!(statement_for_witness(NET, ASSET, PrivateDeltaMode::Transfer, 0, None, root1, &forged).is_err());
}

#[test]
fn rehearsal_end_to_end_signet_and_regtest() {
    for net in [LedgerNetwork::Signet, LedgerNetwork::Regtest] {
        let t = mastercoin_stark::run_rehearsal(net, [42u8; 32]).expect("rehearsal");
        assert_eq!(t.steps.len(), 3);
        assert_eq!(t.replay_rejection, "NullifierAlreadySpent");
        assert_eq!(t.shielded_supply, 90);
        assert_eq!(t.reserve, 1000);
        assert!(t.wal_replay_root_matches);
        assert!(t.alice_address.starts_with("tmscp1"), "{}", t.alice_address);
        for step in &t.steps {
            assert!(step.proof_len <= MAX_STARK_PROOF_BYTES);
            assert_eq!(step.proof_sha256.len(), 64);
        }
        let json = t.to_json();
        assert!(json.contains("NullifierAlreadySpent"));
        // Deterministic: rerun reproduces identical proof hashes.
        let t2 = mastercoin_stark::run_rehearsal(net, [42u8; 32]).expect("rehearsal rerun");
        assert_eq!(t.steps[0].proof_sha256, t2.steps[0].proof_sha256);
        assert_eq!(t.final_root, t2.final_root);
    }
    assert!(mastercoin_stark::run_rehearsal(LedgerNetwork::Mainnet, [42u8; 32]).is_err());
}

#[test]
fn address_roundtrip_and_hrp_rules() {
    let pk = StarkDigest([1, 2, 3, 4, 5, 6, 7, 8]);
    let main = encode_private_address(LedgerNetwork::Mainnet, &pk);
    let signet = encode_private_address(LedgerNetwork::Signet, &pk);
    let regtest = encode_private_address(LedgerNetwork::Regtest, &pk);
    assert!(main.starts_with("mscp1"), "{main}");
    assert!(signet.starts_with("tmscp1"), "{signet}");
    assert!(regtest.starts_with("tmscp1"), "{regtest}");
    assert_eq!(decode_private_address(&main).expect("decode main"), (PrivateAddressClass::Mainnet, pk));
    assert_eq!(decode_private_address(&signet).expect("decode signet").0, PrivateAddressClass::TestNetworks);
    assert_eq!(decode_private_address_for(LedgerNetwork::Mainnet, &main).expect("main for main"), pk);
    assert_eq!(decode_private_address_for(LedgerNetwork::Regtest, &signet).expect("test-class ok"), pk);
    // Uppercase form decodes identically (BIP-350 single case).
    assert_eq!(decode_private_address(&main.to_uppercase()).expect("upper").1, pk);
}

#[test]
fn attack_cross_network_and_bad_checksum_addresses_rejected() {
    let pk = StarkDigest([1, 2, 3, 4, 5, 6, 7, 8]);
    let main = encode_private_address(LedgerNetwork::Mainnet, &pk);
    let signet = encode_private_address(LedgerNetwork::Signet, &pk);
    // Cross-network: mscp1 on signet/regtest/testnet, tmscp1 on mainnet.
    for net in [LedgerNetwork::Signet, LedgerNetwork::Regtest, LedgerNetwork::Testnet] {
        assert_eq!(
            decode_private_address_for(net, &main),
            Err(AddressError::WrongNetworkClass),
            "mainnet address must refuse on {net:?}"
        );
    }
    assert_eq!(
        decode_private_address_for(LedgerNetwork::Mainnet, &signet),
        Err(AddressError::WrongNetworkClass)
    );
    // Bad checksum: flip the last character to another charset member.
    let mut bad: Vec<char> = signet.chars().collect();
    let last = bad.len() - 1;
    bad[last] = if bad[last] == 'q' { 'p' } else { 'q' };
    let bad: String = bad.into_iter().collect();
    assert_eq!(decode_private_address(&bad), Err(AddressError::InvalidChecksum));
    // Mixed case, invalid char, wrong HRP, truncation.
    let mut mixed = signet.clone();
    mixed.replace_range(0..1, "T");
    assert_eq!(decode_private_address(&mixed), Err(AddressError::MixedCase));
    let mut badchar = signet.clone();
    badchar.replace_range(6..7, "b"); // 'b' is not in the Bech32 charset... position 6 is data
    assert!(decode_private_address(&badchar).is_err());
    assert_eq!(
        decode_private_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
        Err(AddressError::InvalidHrp)
    );
    assert!(decode_private_address(&signet[..signet.len() - 3]).is_err());
    assert_eq!(decode_private_address(""), Err(AddressError::Empty));
    // Plain-Bech32 valid string with our HRP shape still fails the
    // Bech32m checksum constant unless it was made as Bech32m.
    assert!(decode_private_address("mscp1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0n2k9m").is_err());
}
