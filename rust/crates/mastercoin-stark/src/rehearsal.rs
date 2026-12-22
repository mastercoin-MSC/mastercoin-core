//! End-to-end signet/regtest rehearsal for #751: fund a transparent
//! account, shield into private notes with a real STARK proof, make
//! a private transfer, prove that replaying it is refused as a
//! double-spend, unshield back to a transparent account, and replay
//! the whole WAL under the real verifier.
//!
//! The signature/deposit/L1-exit evidence verifiers here are the
//! same deterministic test fakes used across the ledger suites
//! (evidence enters `mastercoin-ledger-core` only via traits); the
//! STARK path under rehearsal — prover, verifier, Merkle hashing,
//! nullifier accounting — is entirely real.

use crate::address::encode_private_address;
use crate::digest::StarkDigest;
use crate::params::private_transfers_activated;
use crate::poseidon2::empty_root;
use crate::prover::prove_private_transfer;
use crate::rng::StarkRng;
use crate::sha256::sha256;
use crate::verifier::Plonky3PrivateVerifier;
use crate::witness::{
    keypair_from_seed, statement_for_witness, InputNoteWitness, NoteTree, OutputNoteWitness,
    TransferWitness,
};
use mastercoin_ledger_core::wal::WalRecord;
use mastercoin_ledger_core::{
    shield_signing_bytes, AccountId, DepositProof, DepositVerifier, L1ExitProof, L1ExitVerifier,
    LedgerError, LedgerNetwork, LedgerState, PrivateDeltaMode, PrivateProofVerifier,
    PrivateTransfer, ShieldAuth, Signature, SignatureVerifier, Transition, WalSink,
    MIN_L1_CONFIRMATIONS,
};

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

struct NoL1Exits;
impl L1ExitVerifier for NoL1Exits {
    fn verify_l1_exit(&self, _proof: &L1ExitProof) -> Result<(), LedgerError> {
        Err(LedgerError::L1ExitUnconfirmed)
    }
}

#[derive(Default)]
struct VecWal {
    bytes: Vec<u8>,
}
impl WalSink for VecWal {
    fn append(&mut self, record: &WalRecord) -> Result<(), LedgerError> {
        let encoded = record.encode().map_err(|_| LedgerError::WalSinkFailed)?;
        self.bytes.extend_from_slice(&encoded);
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct RehearsalStep {
    pub name: String,
    pub mode: PrivateDeltaMode,
    pub delta_amount: u64,
    pub proof_len: usize,
    pub proof_sha256: String,
    pub merkle_root_before: String,
    pub merkle_root_after: String,
    pub nullifiers: [String; 2],
    pub new_commitments: [String; 2],
}

#[derive(Clone, Debug)]
pub struct RehearsalTranscript {
    pub network: LedgerNetwork,
    pub asset: u32,
    pub alice_address: String,
    pub david_address: String,
    pub steps: Vec<RehearsalStep>,
    pub replay_rejection: String,
    pub final_root: String,
    pub shielded_supply: u64,
    pub reserve: u64,
    pub wal_bytes_len: usize,
    pub wal_replay_root_matches: bool,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

const ASSET: u32 = 31;

fn acct(seed: u8) -> AccountId {
    let mut a = [seed; 33];
    a[0] = 0x02;
    a
}

struct Note {
    amount: u64,
    sk: StarkDigest,
    salt: StarkDigest,
    index: usize,
}

pub fn run_rehearsal(
    network: LedgerNetwork,
    seed: [u8; 32],
) -> Result<RehearsalTranscript, LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    let verifier = Plonky3PrivateVerifier;
    let mut rng = StarkRng::new(seed);
    let mut state = LedgerState::with_network(network);
    let mut deposits = FakeDeposits { confirmed: Vec::new() };
    let mut wal = VecWal::default();
    let mut steps = Vec::new();

    let alice_acct = acct(1);
    let david_acct = acct(2);
    let (alice_sk, alice_pk) = keypair_from_seed(network, &sha256(b"alice-wallet-seed"));
    let (david_sk, david_pk) = keypair_from_seed(network, &sha256(b"david-wallet-seed"));
    let alice_address = encode_private_address(network, &alice_pk);
    let david_address = encode_private_address(network, &david_pk);
    let mut tree = NoteTree::new(network);

    // Fund Alice transparently (1000 of ASSET).
    let mut deposit_id = [0u8; 36];
    deposit_id[0] = 0xA1;
    let deposit = DepositProof {
        deposit_id,
        account: alice_acct,
        asset: ASSET,
        amount: 1000,
        l1_height: 100,
        l1_confirmations: MIN_L1_CONFIRMATIONS,
    };
    deposits.confirmed.push(deposit.clone());
    state.apply_transition(
        &Transition::PegInCredit { proof: deposit, exit_precommitment: None },
        &FakeSig,
        &deposits,
        &NoL1Exits,
        &mut wal,
    )?;

    // Helper closures cannot borrow `state` mutably across steps, so
    // each private step is spelled out below.

    // -- Step 1: Shield 100 -> notes (70, 30) for Alice. -----------
    let root0 = verifier.empty_merkle_root(network);
    debug_assert_eq!(root0, empty_root(network).to_bytes());
    let shield_salts = [rng.next_digest(), rng.next_digest()];
    let shield_witness = TransferWitness {
        inputs: [
            InputNoteWitness::dummy(rng.next_digest(), rng.next_digest()),
            InputNoteWitness::dummy(rng.next_digest(), rng.next_digest()),
        ],
        outputs: [
            OutputNoteWitness { amount: 70, pk_hash: alice_pk, salt: shield_salts[0] },
            OutputNoteWitness { amount: 30, pk_hash: alice_pk, salt: shield_salts[1] },
        ],
    };
    let shield_statement = statement_for_witness(
        network, ASSET, PrivateDeltaMode::Shield, 100, Some(alice_acct), root0, &shield_witness,
    )?;
    let shield_proof =
        prove_private_transfer(network, &shield_statement, &shield_witness, rng_seed(&mut rng))?;
    let shield_sig = fake_sign(
        &alice_acct,
        &shield_signing_bytes(network, &alice_acct, ASSET, 100, 0, &shield_statement.new_commitments),
    );
    let shield_tx = Transition::PrivateTransfer(PrivateTransfer {
        statement: shield_statement.clone(),
        shield_auth: Some(ShieldAuth { from: alice_acct, nonce: 0, signature: shield_sig }),
        stark_proof: shield_proof.clone(),
        encrypted_memos: Vec::new(),
    });
    state.apply_transition_with_private(&shield_tx, &FakeSig, &deposits, &NoL1Exits, &verifier, &mut wal)?;
    let idx70 = tree.push(StarkDigest::from_bytes(&shield_statement.new_commitments[0])?);
    let _idx30 = tree.push(StarkDigest::from_bytes(&shield_statement.new_commitments[1])?);
    let root1 = state.current_note_root().ok_or(LedgerError::InvalidStarkProof)?;
    if tree.root().to_bytes() != root1 {
        return Err(LedgerError::InvalidStarkProof);
    }
    steps.push(step("shield-100", &shield_statement, &shield_proof, &root0, &root1));
    let note70 = Note { amount: 70, sk: alice_sk, salt: shield_salts[0], index: idx70 };

    // -- Step 2: Private transfer: spend 70 -> David 40 + change 30.
    let (bits70, sib70) = tree.path(note70.index);
    let transfer_salts = [rng.next_digest(), rng.next_digest()];
    let transfer_witness = TransferWitness {
        inputs: [
            InputNoteWitness {
                is_dummy: false,
                amount: note70.amount,
                secret_key: note70.sk,
                salt: note70.salt,
                path_bits: bits70,
                siblings: sib70,
            },
            InputNoteWitness::dummy(rng.next_digest(), rng.next_digest()),
        ],
        outputs: [
            OutputNoteWitness { amount: 40, pk_hash: david_pk, salt: transfer_salts[0] },
            OutputNoteWitness { amount: 30, pk_hash: alice_pk, salt: transfer_salts[1] },
        ],
    };
    let transfer_statement = statement_for_witness(
        network, ASSET, PrivateDeltaMode::Transfer, 0, None, root1, &transfer_witness,
    )?;
    let transfer_proof =
        prove_private_transfer(network, &transfer_statement, &transfer_witness, rng_seed(&mut rng))?;
    let transfer_tx = Transition::PrivateTransfer(PrivateTransfer {
        statement: transfer_statement.clone(),
        shield_auth: None,
        stark_proof: transfer_proof.clone(),
        encrypted_memos: Vec::new(),
    });
    state.apply_transition_with_private(&transfer_tx, &FakeSig, &deposits, &NoL1Exits, &verifier, &mut wal)?;
    // Nullifiers are recorded: the spent note can never spend again.
    if !state.nullifier_spent(&transfer_statement.nullifiers[0])
        || !state.nullifier_spent(&transfer_statement.nullifiers[1])
    {
        return Err(LedgerError::InvalidStarkProof);
    }
    let _idx_david40 = tree.push(StarkDigest::from_bytes(&transfer_statement.new_commitments[0])?);
    let idx_change30 = tree.push(StarkDigest::from_bytes(&transfer_statement.new_commitments[1])?);
    let root2 = state.current_note_root().ok_or(LedgerError::InvalidStarkProof)?;
    if tree.root().to_bytes() != root2 {
        return Err(LedgerError::InvalidStarkProof);
    }
    steps.push(step("transfer-70-to-40+30", &transfer_statement, &transfer_proof, &root1, &root2));
    let change30 = Note { amount: 30, sk: alice_sk, salt: transfer_salts[1], index: idx_change30 };

    // -- Replay: resubmitting the same transfer must refuse. -------
    let replay = state.apply_transition_with_private(
        &transfer_tx,
        &FakeSig,
        &deposits,
        &NoL1Exits,
        &verifier,
        &mut wal,
    );
    let replay_rejection = match replay {
        Err(e) => format!("{e:?}"),
        Ok(_) => return Err(LedgerError::InvalidStarkProof),
    };

    // -- Step 3: Unshield 10 from the change note to David. ---------
    let (bits_c, sib_c) = tree.path(change30.index);
    let unshield_salts = [rng.next_digest(), rng.next_digest()];
    let unshield_witness = TransferWitness {
        inputs: [
            InputNoteWitness {
                is_dummy: false,
                amount: change30.amount,
                secret_key: change30.sk,
                salt: change30.salt,
                path_bits: bits_c,
                siblings: sib_c,
            },
            InputNoteWitness::dummy(rng.next_digest(), rng.next_digest()),
        ],
        outputs: [
            OutputNoteWitness { amount: 20, pk_hash: alice_pk, salt: unshield_salts[0] },
            OutputNoteWitness { amount: 0, pk_hash: david_pk, salt: unshield_salts[1] },
        ],
    };
    let _ = david_sk; // David's key is only needed to spend his notes later.
    let unshield_statement = statement_for_witness(
        network, ASSET, PrivateDeltaMode::Unshield, 10, Some(david_acct), root2, &unshield_witness,
    )?;
    let unshield_proof =
        prove_private_transfer(network, &unshield_statement, &unshield_witness, rng_seed(&mut rng))?;
    let unshield_tx = Transition::PrivateTransfer(PrivateTransfer {
        statement: unshield_statement.clone(),
        shield_auth: None,
        stark_proof: unshield_proof.clone(),
        encrypted_memos: Vec::new(),
    });
    state.apply_transition_with_private(&unshield_tx, &FakeSig, &deposits, &NoL1Exits, &verifier, &mut wal)?;
    tree.push(StarkDigest::from_bytes(&unshield_statement.new_commitments[0])?);
    tree.push(StarkDigest::from_bytes(&unshield_statement.new_commitments[1])?);
    let root3 = state.current_note_root().ok_or(LedgerError::InvalidStarkProof)?;
    if tree.root().to_bytes() != root3 {
        return Err(LedgerError::InvalidStarkProof);
    }
    steps.push(step("unshield-10", &unshield_statement, &unshield_proof, &root2, &root3));

    // Accounting: transparent 900 (Alice) + 10 (David), pool 90.
    if state.balance_of(&alice_acct, ASSET) != 900
        || state.balance_of(&david_acct, ASSET) != 10
        || state.shielded_supply(ASSET) != 90
        || state.total_balances(ASSET) + state.shielded_supply(ASSET) != state.reserve(ASSET)
    {
        return Err(LedgerError::ConservationViolated);
    }

    // WAL replay under the real verifier must reproduce the state.
    let replayed = LedgerState::replay_for_network_with_private(&wal.bytes, network, &verifier)?;
    let wal_replay_root_matches = replayed.current_note_root() == Some(root3)
        && replayed.nullifier_spent(&transfer_statement.nullifiers[0]);

    Ok(RehearsalTranscript {
        network,
        asset: ASSET,
        alice_address,
        david_address,
        steps,
        replay_rejection,
        final_root: hex(&root3),
        shielded_supply: state.shielded_supply(ASSET),
        reserve: state.reserve(ASSET),
        wal_bytes_len: wal.bytes.len(),
        wal_replay_root_matches,
    })
}

fn rng_seed(rng: &mut StarkRng) -> [u8; 32] {
    let mut out = [0u8; 32];
    rng.fill_bytes(&mut out);
    out
}

fn step(
    name: &str,
    statement: &mastercoin_ledger_core::PrivateTransferStatement,
    proof: &[u8],
    root_before: &[u8; 32],
    root_after: &[u8; 32],
) -> RehearsalStep {
    RehearsalStep {
        name: name.to_string(),
        mode: statement.mode,
        delta_amount: statement.delta_amount,
        proof_len: proof.len(),
        proof_sha256: hex(&sha256(proof)),
        merkle_root_before: hex(root_before),
        merkle_root_after: hex(root_after),
        nullifiers: [hex(&statement.nullifiers[0]), hex(&statement.nullifiers[1])],
        new_commitments: [
            hex(&statement.new_commitments[0]),
            hex(&statement.new_commitments[1]),
        ],
    }
}

impl RehearsalTranscript {
    /// Hand-rolled JSON (std-only workspace) for the #751 transcript.
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str(&format!("  \"network\": \"{:?}\",\n", self.network));
        out.push_str(&format!("  \"asset\": {},\n", self.asset));
        out.push_str(&format!("  \"alice_address\": \"{}\",\n", self.alice_address));
        out.push_str(&format!("  \"david_address\": \"{}\",\n", self.david_address));
        out.push_str("  \"steps\": [\n");
        for (i, s) in self.steps.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str(&format!("      \"name\": \"{}\",\n", s.name));
            out.push_str(&format!("      \"mode\": \"{:?}\",\n", s.mode));
            out.push_str(&format!("      \"delta_amount\": {},\n", s.delta_amount));
            out.push_str(&format!("      \"proof_len\": {},\n", s.proof_len));
            out.push_str(&format!("      \"proof_sha256\": \"{}\",\n", s.proof_sha256));
            out.push_str(&format!("      \"merkle_root_before\": \"{}\",\n", s.merkle_root_before));
            out.push_str(&format!("      \"merkle_root_after\": \"{}\",\n", s.merkle_root_after));
            out.push_str(&format!(
                "      \"nullifiers\": [\"{}\", \"{}\"],\n",
                s.nullifiers[0], s.nullifiers[1]
            ));
            out.push_str(&format!(
                "      \"new_commitments\": [\"{}\", \"{}\"]\n",
                s.new_commitments[0], s.new_commitments[1]
            ));
            out.push_str(if i + 1 == self.steps.len() { "    }\n" } else { "    },\n" });
        }
        out.push_str("  ],\n");
        out.push_str(&format!("  \"replay_rejection\": \"{}\",\n", self.replay_rejection));
        out.push_str(&format!("  \"final_root\": \"{}\",\n", self.final_root));
        out.push_str(&format!("  \"shielded_supply\": {},\n", self.shielded_supply));
        out.push_str(&format!("  \"reserve\": {},\n", self.reserve));
        out.push_str(&format!("  \"wal_bytes_len\": {},\n", self.wal_bytes_len));
        out.push_str(&format!("  \"wal_replay_root_matches\": {}\n", self.wal_replay_root_matches));
        out.push_str("}\n");
        out
    }
}
