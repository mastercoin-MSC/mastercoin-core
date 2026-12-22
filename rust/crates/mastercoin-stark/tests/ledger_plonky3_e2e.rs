//! B-4 end-to-end coverage (Gemini red-team, PR #757): the real
//! `Plonky3PrivateVerifier` wired into the real `LedgerState`.
//! Before this file, `git grep Plonky3PrivateVerifier` found
//! only its definition and re-export — the ledger attack suite
//! runs on a mock verifier and this crate's attack suite never
//! touched `LedgerState`, so `empty_merkle_root`,
//! `hash_merkle_node`, the ledger frontier's agreement with
//! `witness::NoteTree`, `apply_transition_with_private`, and
//! `replay_for_network_with_private` had zero coverage with
//! the Plonky3 engine.
//!
//! One full lifecycle on signet: peg-in, shield, private
//! transfer (with a tampered-proof refusal and a double-spend
//! refusal at the ledger boundary), unshield, epoch anchor,
//! and WAL replay — asserting frontier-root parity between
//! `LedgerState` and `NoteTree` after every private step, and
//! extended conservation `balances + shielded == reserve`.

use mastercoin_ledger_core::wal::WalRecord;
use mastercoin_ledger_core::{
    shield_signing_bytes, AccountId, DepositProof, DepositVerifier, L1ExitProof,
    L1ExitVerifier, LedgerError, LedgerNetwork, LedgerState, PrivateDeltaMode,
    PrivateProofVerifier, PrivateTransfer, ShieldAuth, Signature, SignatureVerifier,
    Transition, WalSink, MIN_L1_CONFIRMATIONS,
};
use mastercoin_stark::digest::StarkDigest;
use mastercoin_stark::{
    keypair_from_seed, prove_private_transfer, InputNoteWitness, NoteTree,
    OutputNoteWitness, Plonky3PrivateVerifier, TransferWitness,
};

const NET: LedgerNetwork = LedgerNetwork::Signet;
const ASSET: u32 = 31;

fn dg(seed: u32) -> StarkDigest {
    StarkDigest(core::array::from_fn(|i| {
        seed.wrapping_add(i as u32 * 97 + 11) % 1_000_003 + 1
    }))
}

fn acct(seed: u8) -> AccountId {
    let mut a = [seed; 33];
    a[0] = 0x02;
    a
}

// --- trait fakes: external evidence only, same pattern as the
// ledger-core attack suites. The STARK verifier is NOT faked.

fn fake_sign(account: &AccountId, message: &[u8]) -> Signature {
    let mut sig = [0u8; 64];
    for i in 0..64 {
        let mut v = account[i % 33] ^ 0xA5;
        for (j, byte) in message.iter().enumerate() {
            if j % 64 == i {
                v ^= byte ^ (j as u8);
            }
        }
        sig[i] = v;
    }
    sig
}

struct FakeSig;
impl SignatureVerifier for FakeSig {
    fn verify(&self, account: &AccountId, message: &[u8], signature: &Signature) -> bool {
        &fake_sign(account, message) == signature
    }
}

struct FakeDeposits {
    confirmed: Vec<DepositProof>,
}
impl DepositVerifier for FakeDeposits {
    fn verify_deposit(&self, proof: &DepositProof) -> Result<(), LedgerError> {
        if self.confirmed.iter().any(|d| d == proof) {
            Ok(())
        } else {
            Err(LedgerError::DepositUnconfirmed)
        }
    }
}

struct FakeL1Exits;
impl L1ExitVerifier for FakeL1Exits {
    fn verify_l1_exit(&self, _proof: &L1ExitProof) -> Result<(), LedgerError> {
        Err(LedgerError::L1ExitUnconfirmed)
    }
}

#[derive(Default)]
struct VecWal {
    records: Vec<WalRecord>,
}
impl WalSink for VecWal {
    fn append(&mut self, record: &WalRecord) -> Result<(), LedgerError> {
        self.records.push(record.clone());
        Ok(())
    }
}
impl VecWal {
    fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for r in &self.records {
            out.extend_from_slice(&r.encode().expect("encode WAL record"));
        }
        out
    }
}

struct Harness {
    state: LedgerState,
    deposits: FakeDeposits,
    wal: VecWal,
    tree: NoteTree,
}

impl Harness {
    fn new() -> Self {
        Harness {
            state: LedgerState::with_network(NET),
            deposits: FakeDeposits { confirmed: Vec::new() },
            wal: VecWal::default(),
            tree: NoteTree::new(NET),
        }
    }

    fn apply_private(
        &mut self,
        t: &Transition,
    ) -> Result<mastercoin_ledger_core::TransitionReceipt, LedgerError> {
        self.state.apply_transition_with_private(
            t,
            &FakeSig,
            &self.deposits,
            &FakeL1Exits,
            &Plonky3PrivateVerifier,
            &mut self.wal,
        )
    }

    /// After a successful private transition the ledger has
    /// appended `cms` to its frontier; mirroring them into the
    /// witness-side `NoteTree` must land on the same root.
    fn mirror_and_assert_parity(&mut self, cms: &[StarkDigest; 2]) {
        for cm in cms {
            self.tree.push(*cm);
        }
        assert_eq!(
            self.state.current_note_root(),
            Some(self.tree.root().to_bytes()),
            "LedgerState frontier and NoteTree roots must agree"
        );
        assert_eq!(self.state.note_count() as usize, self.tree.len());
        assert_eq!(
            self.state.total_balances(ASSET) + self.state.shielded_supply(ASSET),
            self.state.reserve(ASSET),
            "extended conservation I4' must hold"
        );
    }

    fn fund(&mut self, account: AccountId, amount: u64) {
        let mut deposit_id = [0u8; 36];
        deposit_id[0] = 7;
        deposit_id[1] = 0xDE;
        let proof = DepositProof {
            deposit_id,
            account,
            asset: ASSET,
            amount,
            l1_height: 100,
            l1_confirmations: MIN_L1_CONFIRMATIONS,
        };
        self.deposits.confirmed.push(proof.clone());
        let t = Transition::PegInCredit { proof, exit_precommitment: None };
        self.apply_private(&t).expect("peg-in credit");
        assert_eq!(self.state.balance_of(&account, ASSET), amount);
    }
}

fn spend_input(
    tree: &NoteTree,
    index: usize,
    amount: u64,
    secret_key: StarkDigest,
    salt: StarkDigest,
) -> InputNoteWitness {
    let (path_bits, siblings) = tree.path(index);
    InputNoteWitness { is_dummy: false, amount, secret_key, salt, path_bits, siblings }
}

#[test]
fn ledger_state_plonky3_private_lifecycle() {
    // Empty-root agreement across the trait and the witness tree.
    let empty = Plonky3PrivateVerifier.empty_merkle_root(NET);
    assert_eq!(empty, NoteTree::new(NET).root().to_bytes());
    assert_ne!(
        empty,
        Plonky3PrivateVerifier.empty_merkle_root(LedgerNetwork::Regtest),
        "empty roots are network-separated"
    );
    // One direct Merkle-node check through the trait.
    let node = Plonky3PrivateVerifier
        .hash_merkle_node(NET, 0, &dg(1).to_bytes(), &dg(2).to_bytes())
        .expect("hash node");
    assert_eq!(
        node,
        mastercoin_stark::poseidon2::hash_merkle_digest(NET, 0, &dg(1), &dg(2)).to_bytes()
    );

    let alice = acct(0xA1);
    let bob = acct(0xB0);
    let (sk1, pk1) = keypair_from_seed(NET, &[1u8; 32]);
    let (sk2, pk2) = keypair_from_seed(NET, &[2u8; 32]);
    let (sk3, pk3) = keypair_from_seed(NET, &[3u8; 32]);
    let _ = sk2;

    let mut h = Harness::new();
    h.fund(alice, 100);

    // --- Shield 100: two dummies in, notes of 60 (pk1) + 40 (pk2).
    let salt_a = dg(505);
    let salt_b = dg(606);
    let shield_witness = TransferWitness {
        inputs: [
            InputNoteWitness::dummy(dg(101), dg(202)),
            InputNoteWitness::dummy(dg(303), dg(404)),
        ],
        outputs: [
            OutputNoteWitness { amount: 60, pk_hash: pk1, salt: salt_a },
            OutputNoteWitness { amount: 40, pk_hash: pk2, salt: salt_b },
        ],
    };
    let (stmt, proof) = prove_private_transfer(
        NET,
        ASSET,
        PrivateDeltaMode::Shield,
        100,
        Some(alice),
        h.tree.root().to_bytes(),
        &shield_witness,
    )
    .expect("shield proves");
    let sig = fake_sign(
        &alice,
        &shield_signing_bytes(NET, &alice, ASSET, 100, 0, &stmt.new_commitments),
    );
    let cms: [StarkDigest; 2] = core::array::from_fn(|i| {
        shield_witness.outputs[i].commitment(NET, ASSET)
    });
    assert_eq!(stmt.new_commitments, [cms[0].to_bytes(), cms[1].to_bytes()]);
    let shield_tx = Transition::PrivateTransfer(PrivateTransfer {
        statement: stmt,
        shield_auth: Some(ShieldAuth { from: alice, nonce: 0, signature: sig }),
        stark_proof: proof,
        encrypted_memos: Vec::new(),
    });
    h.apply_private(&shield_tx).expect("shield applies through Plonky3PrivateVerifier");
    assert_eq!(h.state.balance_of(&alice, ASSET), 0);
    assert_eq!(h.state.shielded_supply(ASSET), 100);
    assert_eq!(h.state.nonce_of(&alice), 1);
    h.mirror_and_assert_parity(&cms);

    // --- Transfer: spend the 60-note (leaf 0) to 25 (pk3) + 35 (pk1).
    let salt_c = dg(707);
    let salt_d = dg(808);
    let transfer_witness = TransferWitness {
        inputs: [
            spend_input(&h.tree, 0, 60, sk1, salt_a),
            InputNoteWitness::dummy(dg(909), dg(111)),
        ],
        outputs: [
            OutputNoteWitness { amount: 25, pk_hash: pk3, salt: salt_c },
            OutputNoteWitness { amount: 35, pk_hash: pk1, salt: salt_d },
        ],
    };
    let (tstmt, tproof) = prove_private_transfer(
        NET,
        ASSET,
        PrivateDeltaMode::Transfer,
        0,
        None,
        h.tree.root().to_bytes(),
        &transfer_witness,
    )
    .expect("transfer proves");
    let spent_nf = tstmt.nullifiers[0];
    let transfer_tx = Transition::PrivateTransfer(PrivateTransfer {
        statement: tstmt.clone(),
        shield_auth: None,
        stark_proof: tproof.clone(),
        encrypted_memos: Vec::new(),
    });
    // Tampered proof at the ledger boundary: refused, no change.
    let root_before = h.state.current_note_root();
    let wal_len_before = h.wal.records.len();
    let mut tampered = tproof.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 1;
    let bad_tx = Transition::PrivateTransfer(PrivateTransfer {
        statement: tstmt.clone(),
        shield_auth: None,
        stark_proof: tampered,
        encrypted_memos: Vec::new(),
    });
    assert_eq!(h.apply_private(&bad_tx), Err(LedgerError::InvalidStarkProof));
    assert_eq!(h.state.current_note_root(), root_before);
    assert_eq!(h.wal.records.len(), wal_len_before, "failed transition appends no WAL");
    assert!(!h.state.nullifier_spent(&spent_nf));

    h.apply_private(&transfer_tx).expect("transfer applies");
    assert!(h.state.nullifier_spent(&spent_nf));
    let tcms: [StarkDigest; 2] = core::array::from_fn(|i| {
        transfer_witness.outputs[i].commitment(NET, ASSET)
    });
    h.mirror_and_assert_parity(&tcms);
    // Double-spend replay of the identical transition refuses.
    assert_eq!(
        h.apply_private(&transfer_tx),
        Err(LedgerError::NullifierAlreadySpent)
    );

    // --- Unshield 10 to bob: spend the 25-note (leaf 2) to 10 + 5.
    let unshield_witness = TransferWitness {
        inputs: [
            spend_input(&h.tree, 2, 25, sk3, salt_c),
            InputNoteWitness::dummy(dg(222), dg(333)),
        ],
        outputs: [
            OutputNoteWitness { amount: 10, pk_hash: pk1, salt: dg(444) },
            OutputNoteWitness { amount: 5, pk_hash: pk3, salt: dg(555) },
        ],
    };
    let (ustmt, uproof) = prove_private_transfer(
        NET,
        ASSET,
        PrivateDeltaMode::Unshield,
        10,
        Some(bob),
        h.tree.root().to_bytes(),
        &unshield_witness,
    )
    .expect("unshield proves");
    let unshield_tx = Transition::PrivateTransfer(PrivateTransfer {
        statement: ustmt,
        shield_auth: None,
        stark_proof: uproof,
        encrypted_memos: Vec::new(),
    });
    h.apply_private(&unshield_tx).expect("unshield applies");
    assert_eq!(h.state.balance_of(&bob, ASSET), 10);
    assert_eq!(h.state.shielded_supply(ASSET), 90);
    let ucms: [StarkDigest; 2] = core::array::from_fn(|i| {
        unshield_witness.outputs[i].commitment(NET, ASSET)
    });
    h.mirror_and_assert_parity(&ucms);

    // --- Anchor the epoch, then replay the whole WAL.
    let epoch = h.state.current_epoch();
    let commitment = h.state.state_commitment().expect("state commitment");
    let anchor = Transition::EpochAnchor {
        epoch,
        state_commitment: commitment,
        payload_commitment: [0x50; 32],
        anchor_txid: [0xAA; 32],
    };
    h.apply_private(&anchor).expect("epoch anchors");

    let wal_bytes = h.wal.bytes();
    // Plain replay cannot rebuild a note tree and must say so.
    assert_eq!(
        LedgerState::replay_for_network(&wal_bytes, NET).map(|_| ()),
        Err(LedgerError::PrivateVerifierRequired)
    );
    let replayed = LedgerState::replay_for_network_with_private(
        &wal_bytes,
        NET,
        &Plonky3PrivateVerifier,
    )
    .expect("replay with the real verifier rebuilds state");
    assert_eq!(replayed.balance_of(&alice, ASSET), 0);
    assert_eq!(replayed.balance_of(&bob, ASSET), 10);
    assert_eq!(replayed.shielded_supply(ASSET), 90);
    assert_eq!(replayed.reserve(ASSET), 100);
    assert_eq!(replayed.nonce_of(&alice), 1);
    assert_eq!(replayed.note_count(), 6);
    assert_eq!(replayed.current_note_root(), h.state.current_note_root());
    assert!(replayed.nullifier_spent(&spent_nf), "replay keeps the spent set");
    assert_eq!(
        replayed.state_commitment().expect("replayed commitment"),
        h.state.state_commitment().expect("live commitment"),
        "replayed and live states commit identically"
    );
}
